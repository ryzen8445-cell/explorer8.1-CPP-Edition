// TDD test for the log-only twinui.pcshell.dll FrameWrapper::SetWindowBand
// vtable-slot hook.
//
// RED: wrp81.dll does not export the formatter/finder/state/installer.
// GREEN: the synthetic fixture puts FrameWrapper::SetWindowBand at the pinned
// vtable slot RVA 0x50EE70. The finder accepts any target inside the module's
// executable section whose low 16 bits are 0x5930 and whose full 30-byte
// prologue matches byte-for-byte; it fails closed on wrong low-16-bit RVAs,
// targets outside the executable section, prologue mismatches, and wrong slots.
// Every rejection log names the candidate targetRva and the failing sub-condition.
// The installer patches only that one slot, and the hook forwards
// this/band/extra register arguments, the returned HRESULT, and GetLastError
// unchanged while logging the required fields.

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Wrp81FrameWrapperSetWindowBandSnapshot {
    ULONG_PTR thisPtr;
    ULONG_PTR vtable;
    ULONG_PTR slotRva;
    ULONG_PTR targetFn;
    ULONG_PTR targetRva;
    DWORD band;
    ULONG_PTR hwnd;
    LONG hr;
    DWORD err;
    DWORD tid;
};

static_assert(sizeof(ULONG_PTR) == 8, "snapshot is x64-only");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, thisPtr) == 0, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, vtable) == 8, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, slotRva) == 16, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, targetFn) == 24, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, targetRva) == 32, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, band) == 40, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, hwnd) == 48, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, hr) == 56, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, err) == 60, "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, tid) == 64, "layout");

using FormatFn = size_t (WINAPI *)(const Wrp81FrameWrapperSetWindowBandSnapshot*,
    wchar_t*, size_t);
using FindRvaFn = ULONG_PTR (WINAPI *)(HMODULE);
using StateFn = LONG (WINAPI *)();
using ResetFn = void (WINAPI *)();
using InstallFn = BOOL (WINAPI *)(HMODULE);
using SetWindowBandFn = LONG (WINAPI *)(ULONG_PTR, DWORD, ULONG_PTR, ULONG_PTR);

constexpr char kFakeModulePath[] = ".\\wrp81_fake_twinui_framewrapper.bin";
constexpr DWORD kFakeImageSize = 0x600000;
constexpr DWORD kPeOffset = 0x80;
constexpr DWORD kVtableRva = 0x50EE40;
constexpr DWORD kSlotOffset = 0x30;
constexpr DWORD kPinnedSlotRva = 0x50EE70;
constexpr DWORD kExpectedTargetRva = 0x1B5930;
constexpr DWORD kAllowedTargetRvaAlt = 0x1F5930;
constexpr DWORD kShiftedTargetRva = 0x235930;
// twinui.pcshell.dll 10.0.19041.7844: the FrameWrapper vtable is +0x1000 from
// the original pin and SetWindowBand's low 16 bits are 0x5CE0, not 0x5930.
constexpr DWORD kNewLayoutVtableRva = 0x50FE40;
constexpr DWORD kNewLayoutSlotRva = 0x50FE70;
constexpr DWORD kNewLayoutTargetRva = 0x1F5CE0;
constexpr DWORD kWrongTargetRva = 0x1F5931;
constexpr DWORD kWrongPageOffsetRva = 0x1F6930;
constexpr DWORD kOutsideExecutableRva = 0x595930;
constexpr DWORD kExecutableSectionRva = 0x1000;
constexpr DWORD kExecutableSectionSize = 0x500000;
constexpr BYTE kExpectedPrologue[] = {
    0x40, 0x53,                         // push rbx
    0x48, 0x83, 0xEC, 0x30,             // sub rsp,30h
    0x4C, 0x8B, 0x51, 0x18,             // mov r10,[rcx+18h]
    0x44, 0x8B, 0xCA,                   // mov r9d,edx
    0x48, 0x8B, 0x51, 0x20,             // mov rdx,[rcx+20h]
    0x45, 0x33, 0xC0,                   // xor r8d,r8d
    0x49, 0x8B, 0xCA,                   // mov rcx,r10
    0x49, 0x8B, 0x02,                   // mov rax,[r10]
    0x48, 0x8B, 0x40, 0x20,             // mov rax,[rax+20h]
};
constexpr DWORD kObjectRva = 0x60000;
constexpr DWORD kDecoyRva = 0x51000;
constexpr ULONG_PTR kNeighbor0 = 0x0000000000001111ULL;
constexpr ULONG_PTR kNeighbor1 = 0x0000000000002222ULL;
constexpr ULONG_PTR kNeighbor2 = 0x0000000000003333ULL;
constexpr ULONG_PTR kNeighbor4 = 0x0000000000004444ULL;
constexpr ULONG_PTR kNeighbor5 = 0x0000000000005555ULL;
constexpr ULONG_PTR kExpectedHwnd = 0x00000000000200D4ULL;
constexpr LONG kExpectedHr = static_cast<LONG>(0x80070005U);

struct ForwardedCall {
    ULONG_PTR thisPtr;
    DWORD band;
    ULONG_PTR arg3;
    ULONG_PTR arg4;
    DWORD count;
};

ForwardedCall g_forwarded = {};
LONG g_fakeHr = kExpectedHr;
DWORD g_fakeLastError = ERROR_ACCESS_DENIED;

LONG WINAPI FakeSetWindowBand(ULONG_PTR thisPtr, DWORD band, ULONG_PTR arg3,
    ULONG_PTR arg4)
{
    ++g_forwarded.count;
    g_forwarded.thisPtr = thisPtr;
    g_forwarded.band = band;
    g_forwarded.arg3 = arg3;
    g_forwarded.arg4 = arg4;
    SetLastError(g_fakeLastError);
    return g_fakeHr;
}

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("FRAMEWRAPPER_HOOK_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const wchar_t* haystack, const wchar_t* needle)
{
    return std::wcsstr(haystack, needle) != nullptr;
}

bool AddressInsideModule(const void* address, HMODULE module)
{
    if (address == nullptr || module == nullptr) {
        return false;
    }
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        reinterpret_cast<const BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto value = reinterpret_cast<const BYTE*>(address);
    const auto base = reinterpret_cast<const BYTE*>(module);
    return value >= base && value < base + nt->OptionalHeader.SizeOfImage;
}

ULONG_PTR* AtRva(HMODULE module, DWORD rva)
{
    return reinterpret_cast<ULONG_PTR*>(reinterpret_cast<BYTE*>(module) + rva);
}

bool WriteSlot(ULONG_PTR* slot, ULONG_PTR value)
{
    DWORD oldProtection = 0;
    if (!VirtualProtect(slot, sizeof(ULONG_PTR), PAGE_READWRITE,
            &oldProtection)) {
        return false;
    }
    *slot = value;
    DWORD ignored = 0;
    VirtualProtect(slot, sizeof(ULONG_PTR), oldProtection, &ignored);
    return *slot == value;
}

bool WriteProbeTarget(HMODULE module, DWORD rva)
{
    BYTE* target = reinterpret_cast<BYTE*>(module) + rva;
    std::memcpy(target, kExpectedPrologue, sizeof(kExpectedPrologue));
    BYTE stub[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        0, 0, 0, 0, 0, 0, 0, 0};
    const ULONG_PTR fakeFunction = reinterpret_cast<ULONG_PTR>(
        &FakeSetWindowBand);
    std::memcpy(stub + 6, &fakeFunction, sizeof(fakeFunction));
    std::memcpy(target + sizeof(kExpectedPrologue), stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), target,
        sizeof(kExpectedPrologue) + sizeof(stub));
    return true;
}

LONG_PTR LogSize()
{
    HANDLE file = CreateFileA("wrp81.log", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return -1;
    }
    LARGE_INTEGER size = {};
    const BOOL ok = GetFileSizeEx(file, &size);
    CloseHandle(file);
    return ok ? static_cast<LONG_PTR>(size.QuadPart) : -1;
}

bool LogContainsSince(LONG_PTR start, const char* needle)
{
    HANDLE file = CreateFileA("wrp81.log", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE || start < 0) {
        return false;
    }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= start ||
        size.QuadPart - start > 0x100000) {
        CloseHandle(file);
        return false;
    }
    LARGE_INTEGER position = {};
    position.QuadPart = start;
    if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) {
        CloseHandle(file);
        return false;
    }
    const DWORD bytes = static_cast<DWORD>(size.QuadPart - start);
    std::string data(bytes, '\0');
    DWORD read = 0;
    const BOOL ok = ReadFile(file, &data[0], bytes, &read, nullptr);
    CloseHandle(file);
    return ok && read == bytes && data.find(needle) != std::string::npos;
}

bool MakeFakeTwinui(HMODULE* module, HANDLE* file, HANDLE* mapping)
{
    *file = CreateFileA(kFakeModulePath,
        GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE, 0,
        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (*file == INVALID_HANDLE_VALUE) {
        return false;
    }

    std::vector<BYTE> image(kFakeImageSize, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = kPeOffset;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(image.data() + kPeOffset);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = kFakeImageSize;
    nt->FileHeader.NumberOfSections = 1;
    auto* section = reinterpret_cast<IMAGE_SECTION_HEADER*>(
        reinterpret_cast<BYTE*>(nt) + sizeof(IMAGE_NT_HEADERS));
    std::memcpy(section->Name, ".text", 5);
    section->VirtualAddress = kExecutableSectionRva;
    section->Misc.VirtualSize = kExecutableSectionSize;
    section->SizeOfRawData = kExecutableSectionSize;
    section->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE |
        IMAGE_SCN_MEM_READ;

    DWORD written = 0;
    if (!WriteFile(*file, image.data(), kFakeImageSize, &written, nullptr) ||
        written != kFakeImageSize) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kFakeModulePath);
        return false;
    }

    *mapping = CreateFileMappingA(*file, nullptr, PAGE_EXECUTE_READWRITE, 0,
        kFakeImageSize, nullptr);
    if (*mapping == nullptr) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kFakeModulePath);
        return false;
    }
    *module = static_cast<HMODULE>(MapViewOfFile(*mapping,
        FILE_MAP_EXECUTE | FILE_MAP_READ | FILE_MAP_WRITE,
        0, 0, kFakeImageSize));
    if (*module == nullptr) {
        CloseHandle(*mapping);
        *mapping = nullptr;
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kFakeModulePath);
        return false;
    }

    // The pin requires a low-16-bit RVA of 0x5930 inside the executable
    // section and exact prologue bytes. Keep the real prologue bytes at
    // targetRva and place an executable jmp-stub immediately after them so
    // forwarding still reaches the fake function.
    BYTE* target = reinterpret_cast<BYTE*>(*module) + kExpectedTargetRva;
    std::memcpy(target, kExpectedPrologue, sizeof(kExpectedPrologue));
    BYTE* trampoline = target + sizeof(kExpectedPrologue);
    BYTE stub[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        0, 0, 0, 0, 0, 0, 0, 0};
    const ULONG_PTR fakeFunction = reinterpret_cast<ULONG_PTR>(
        &FakeSetWindowBand);
    std::memcpy(stub + 6, &fakeFunction, sizeof(fakeFunction));
    std::memcpy(trampoline, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), target,
        sizeof(kExpectedPrologue) + sizeof(stub));

    ULONG_PTR* vtable = AtRva(*module, kVtableRva);
    vtable[0] = kNeighbor0;
    vtable[1] = kNeighbor1;
    vtable[2] = kNeighbor2;
    vtable[kSlotOffset / sizeof(ULONG_PTR)] =
        reinterpret_cast<ULONG_PTR>(*module) + kExpectedTargetRva;
    vtable[4] = kNeighbor4;
    vtable[5] = kNeighbor5;

    // A second pointer to the same prologue elsewhere in the module must not
    // make the finder prefer that decoy over the pinned slot.
    std::memcpy(reinterpret_cast<BYTE*>(*module) + kDecoyRva, kExpectedPrologue,
        sizeof(kExpectedPrologue));
    *AtRva(*module, kDecoyRva) =
        reinterpret_cast<ULONG_PTR>(*module) + kDecoyRva;
    *AtRva(*module, kObjectRva + 0x18) = 0x626D230ULL;
    *AtRva(*module, kObjectRva + 0x20) = kExpectedHwnd;
    return true;
}

} // namespace

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    FARPROC formatProc = GetProcAddress(hooks,
        "Wrp81FormatFrameWrapperSetWindowBandDiagnostic");
    FARPROC findProc = GetProcAddress(hooks,
        "Wrp81FindFrameWrapperSetWindowBandVtableSlotRva");
    FARPROC stateProc = GetProcAddress(hooks,
        "Wrp81GetFrameWrapperSetWindowBandHookState");
    FARPROC resetProc = GetProcAddress(hooks,
        "Wrp81ResetFrameWrapperSetWindowBandHookState");
    FARPROC installProc = GetProcAddress(hooks,
        "Wrp81InstallFrameWrapperSetWindowBandHook");
    if (formatProc == nullptr || findProc == nullptr || stateProc == nullptr ||
        resetProc == nullptr || installProc == nullptr) {
        return Fail("missing FrameWrapper SetWindowBand hook exports");
    }

    FormatFn format = nullptr;
    FindRvaFn findRva = nullptr;
    StateFn state = nullptr;
    ResetFn reset = nullptr;
    InstallFn install = nullptr;
    std::memcpy(&format, &formatProc, sizeof(format));
    std::memcpy(&findRva, &findProc, sizeof(findRva));
    std::memcpy(&state, &stateProc, sizeof(state));
    std::memcpy(&reset, &resetProc, sizeof(reset));
    std::memcpy(&install, &installProc, sizeof(install));

    Wrp81FrameWrapperSetWindowBandSnapshot snapshot = {};
    snapshot.thisPtr = 0x1122334455667788ULL;
    snapshot.vtable = kVtableRva;
    snapshot.slotRva = kPinnedSlotRva;
    snapshot.targetFn = 0x8877665544332211ULL;
    snapshot.targetRva = kExpectedTargetRva;
    snapshot.band = 3;
    snapshot.hwnd = kExpectedHwnd;
    snapshot.hr = kExpectedHr;
    snapshot.err = ERROR_ACCESS_DENIED;
    snapshot.tid = 4242;

    wchar_t formatted[1024] = {0};
    const size_t formattedLength = format(&snapshot, formatted,
        ARRAYSIZE(formatted));
    std::printf("FORMATTER_LENGTH=%zu\n", formattedLength);
    if (formattedLength == 0 ||
        !Contains(formatted, L"tid=4242") ||
        !Contains(formatted, L"this=0x1122334455667788") ||
        !Contains(formatted, L"band=3") ||
        !Contains(formatted, L"hwnd=0x200D4") ||
        !Contains(formatted, L"hr=0x80070005") ||
        !Contains(formatted, L"err=5") ||
        !Contains(formatted, L"slotRva=0x50EE70") ||
        !Contains(formatted, L"targetRva=0x1B5930")) {
        return Fail("formatter omitted required SetWindowBand fields");
    }

    HMODULE fixture = nullptr;
    HANDLE fixtureFile = INVALID_HANDLE_VALUE;
    HANDLE fixtureMapping = nullptr;
    if (!MakeFakeTwinui(&fixture, &fixtureFile, &fixtureMapping)) {
        return Fail("create writable synthetic twinui fixture");
    }

    const ULONG_PTR discoveredRva = findRva(fixture);
    std::printf("DISCOVERED_RVA=0x%llX\n",
        static_cast<unsigned long long>(discoveredRva));
    if (discoveredRva != kPinnedSlotRva) {
        return Fail("finder did not pin slot RVA 0x50EE70 over the decoy");
    }

    ULONG_PTR* slot = AtRva(fixture, kPinnedSlotRva);
    const ULONG_PTR originalSlot = *slot;

    reset();
    if (state() != 0) {
        return Fail("reset did not clear SetWindowBand hook state");
    }
    const BOOL installed = install(fixture);
    const LONG installedState = state();
    const ULONG_PTR hookedSlot = *slot;
    std::printf("INSTALL first=%d state=%ld slot=%p expected_hook_inside=%d\n",
        static_cast<int>(installed), static_cast<long>(installedState),
        reinterpret_cast<void*>(hookedSlot),
        AddressInsideModule(reinterpret_cast<void*>(hookedSlot), hooks) ? 1 : 0);
    std::fflush(stdout);
    if (installed == FALSE || installedState != 1 ||
        hookedSlot == originalSlot ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedSlot), hooks)) {
        return Fail("installer did not patch the pinned slot with wrp81 hook");
    }

    ULONG_PTR* vtable = AtRva(fixture, kVtableRva);
    const bool neighborsUnchanged =
        vtable[0] == kNeighbor0 && vtable[1] == kNeighbor1 &&
        vtable[2] == kNeighbor2 &&
        vtable[4] == kNeighbor4 && vtable[5] == kNeighbor5 &&
        *AtRva(fixture, kDecoyRva) ==
            reinterpret_cast<ULONG_PTR>(fixture) + kDecoyRva;
    std::printf("NEIGHBORS_UNCHANGED=%d\n", neighborsUnchanged ? 1 : 0);
    if (!neighborsUnchanged) {
        return Fail("installer changed slots other than the pinned slot");
    }

    // The hook calls the captured original target pointer. After install has
    // validated the prologue, replace the target with a tiny jmp stub so the
    // forwarding test reaches FakeSetWindowBand without executing the real
    // FrameWrapper prologue against our synthetic object.
    BYTE* target = reinterpret_cast<BYTE*>(fixture) + kExpectedTargetRva;
    BYTE forwardStub[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        0, 0, 0, 0, 0, 0, 0, 0};
    const ULONG_PTR fakeForward = reinterpret_cast<ULONG_PTR>(&FakeSetWindowBand);
    std::memcpy(forwardStub + 6, &fakeForward, sizeof(fakeForward));
    std::memcpy(target, forwardStub, sizeof(forwardStub));
    FlushInstructionCache(GetCurrentProcess(), target, sizeof(forwardStub));

    SetWindowBandFn hookedSetWindowBand = nullptr;
    std::memcpy(&hookedSetWindowBand, &hookedSlot, sizeof(hookedSetWindowBand));
    const ULONG_PTR fakeThis = reinterpret_cast<ULONG_PTR>(
        AtRva(fixture, kObjectRva));
    const ULONG_PTR fakeArg3 = 0xAAAA0000AAAA0000ULL;
    const ULONG_PTR fakeArg4 = 0xBBBB0000BBBB0000ULL;
    char expectedThis[64] = {0};
    std::snprintf(expectedThis, sizeof(expectedThis), "this=0x%llX",
        static_cast<unsigned long long>(fakeThis));
    const LONG_PTR logStart = LogSize();
    const LONG forwardedHr = hookedSetWindowBand(fakeThis, 2, fakeArg3, fakeArg4);
    const DWORD forwardedError = GetLastError();
    std::printf("FORWARD hr=0x%08lX err=%lu calls=%lu\n",
        static_cast<unsigned long>(forwardedHr),
        static_cast<unsigned long>(forwardedError),
        static_cast<unsigned long>(g_forwarded.count));
    if (forwardedHr != kExpectedHr ||
        forwardedError != ERROR_ACCESS_DENIED || g_forwarded.count != 1) {
        return Fail("hook changed forwarded HRESULT/error or forwarder count");
    }
    if (g_forwarded.thisPtr != fakeThis || g_forwarded.band != 2 ||
        g_forwarded.arg3 != fakeArg3 || g_forwarded.arg4 != fakeArg4) {
        return Fail("hook changed forwarded arguments");
    }
    if (!LogContainsSince(logStart,
            "wrp81: twinui FrameWrapper SetWindowBand") ||
        !LogContainsSince(logStart, expectedThis) ||
        !LogContainsSince(logStart, "band=2") ||
        !LogContainsSince(logStart, "hwnd=0x200D4") ||
        !LogContainsSince(logStart, "hr=0x80070005") ||
        !LogContainsSince(logStart, "err=5") ||
        !LogContainsSince(logStart, "slotRva=0x50EE70") ||
        !LogContainsSince(logStart, "targetRva=0x1B5930")) {
        return Fail("hook log omitted required SetWindowBand fields");
    }

    // Case A: observed failure mode - E_ACCESSDENIED on band==3 is overridden to
    // S_OK for compatibility, but the log preserves original hr/err and records
    // the override.
    g_forwarded = {};
    g_fakeHr = static_cast<LONG>(0x80070005U);
    g_fakeLastError = ERROR_ACCESS_DENIED;
    SetLastError(0xDEAD);
    {
        const LONG_PTR ovStart = LogSize();
        const LONG ovHr = hookedSetWindowBand(fakeThis, 3, fakeArg3, fakeArg4);
        const DWORD ovLastErr = GetLastError();
        std::printf("OVERRIDE_A hr=0x%08lX err=%lu calls=%lu\n",
            static_cast<unsigned long>(ovHr),
            static_cast<unsigned long>(ovLastErr),
            static_cast<unsigned long>(g_forwarded.count));
        if (ovHr != S_OK || ovLastErr != ERROR_ACCESS_DENIED ||
            g_forwarded.count != 1 || g_forwarded.band != 3) {
            return Fail("Case A: band==3 E_ACCESSDENIED was not overridden to S_OK");
        }
        if (!LogContainsSince(ovStart, "OVERRIDE") ||
            !LogContainsSince(ovStart, "band=3") ||
            !LogContainsSince(ovStart, "hr=0x80070005") ||
            !LogContainsSince(ovStart, "err=5") ||
            !LogContainsSince(ovStart, "returned=S_OK")) {
            return Fail("Case A: override log missing expected fields");
        }
    }

    // Case B: same HRESULT on a different band must NOT be overridden.
    g_forwarded = {};
    g_fakeHr = static_cast<LONG>(0x80070005U);
    g_fakeLastError = ERROR_ACCESS_DENIED;
    SetLastError(0xBEEF);
    {
        const LONG_PTR ovStart = LogSize();
        const LONG ovHr = hookedSetWindowBand(fakeThis, 2, fakeArg3, fakeArg4);
        const DWORD ovLastErr = GetLastError();
        std::printf("OVERRIDE_B hr=0x%08lX err=%lu calls=%lu\n",
            static_cast<unsigned long>(ovHr),
            static_cast<unsigned long>(ovLastErr),
            static_cast<unsigned long>(g_forwarded.count));
        if (ovHr != static_cast<LONG>(0x80070005U) ||
            ovLastErr != ERROR_ACCESS_DENIED || g_forwarded.count != 1 ||
            g_forwarded.band != 2) {
            return Fail("Case B: E_ACCESSDENIED on band!=3 was incorrectly overridden");
        }
        if (LogContainsSince(ovStart, "OVERRIDE") ||
            !LogContainsSince(ovStart, "band=2") ||
            !LogContainsSince(ovStart, "hr=0x80070005")) {
            return Fail("Case B: unexpected override or missing log fields");
        }
    }

    // Case C: different HRESULT on band==3 must NOT be overridden.
    g_forwarded = {};
    g_fakeHr = static_cast<LONG>(0x80004005U); // E_FAIL
    g_fakeLastError = ERROR_INVALID_PARAMETER;
    SetLastError(0xCAFE);
    {
        const LONG_PTR ovStart = LogSize();
        const LONG ovHr = hookedSetWindowBand(fakeThis, 3, fakeArg3, fakeArg4);
        const DWORD ovLastErr = GetLastError();
        std::printf("OVERRIDE_C hr=0x%08lX err=%lu calls=%lu\n",
            static_cast<unsigned long>(ovHr),
            static_cast<unsigned long>(ovLastErr),
            static_cast<unsigned long>(g_forwarded.count));
        if (ovHr != static_cast<LONG>(0x80004005U) ||
            ovLastErr != ERROR_INVALID_PARAMETER || g_forwarded.count != 1 ||
            g_forwarded.band != 3) {
            return Fail("Case C: non-E_ACCESSDENIED hr was incorrectly overridden");
        }
        if (LogContainsSince(ovStart, "OVERRIDE") ||
            !LogContainsSince(ovStart, "band=3") ||
            !LogContainsSince(ovStart, "hr=0x80004005")) {
            return Fail("Case C: unexpected override or missing log fields");
        }
    }

    // Restore default fake behavior for any remaining checks.
    g_fakeHr = kExpectedHr;
    g_fakeLastError = ERROR_ACCESS_DENIED;
    g_forwarded = {};

    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before wrong-RVA test");
    }
    reset();
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kWrongTargetRva;
    const ULONG_PTR beforeBadRva = *slot;
    const LONG_PTR badRvaLogStart = LogSize();
    const BOOL badRvaInstall = install(fixture);
    const LONG badRvaState = state();
    const ULONG_PTR afterBadRva = *slot;
    std::printf("INSTALL bad_rva=%d state=%ld slot=%p unchanged=%d\n",
        static_cast<int>(badRvaInstall), static_cast<long>(badRvaState),
        reinterpret_cast<void*>(afterBadRva),
        afterBadRva == beforeBadRva ? 1 : 0);
    if (badRvaInstall != FALSE || badRvaState != 3 ||
        afterBadRva != beforeBadRva) {
        return Fail("wrong-RVA install was not terminal or changed the slot");
    }
    if (!LogContainsSince(badRvaLogStart, "rva=0x0 expected=0x50EE70") ||
        !LogContainsSince(badRvaLogStart, "targetRva=0x1F5931") ||
        !LogContainsSince(badRvaLogStart, "reason=wrong_low16")) {
        return Fail("wrong-RVA rejection log omitted candidate targetRva or reason");
    }

    // Known alternate RVA is accepted only when prologue bytes match.
    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before alt-RVA test");
    }
    WriteProbeTarget(fixture, kAllowedTargetRvaAlt);
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kAllowedTargetRvaAlt;
    reset();
    const BOOL altInstall = install(fixture);
    const LONG altState = state();
    const ULONG_PTR altHookedSlot = *slot;
    std::printf("INSTALL alt=%d state=%ld slot=%p inside=%d\n",
        static_cast<int>(altInstall), static_cast<long>(altState),
        reinterpret_cast<void*>(altHookedSlot),
        AddressInsideModule(reinterpret_cast<void*>(altHookedSlot), hooks) ? 1 : 0);
    if (altInstall == FALSE || altState != 1 ||
        !AddressInsideModule(reinterpret_cast<void*>(altHookedSlot), hooks)) {
        return Fail("known alternate RVA with matching prologue was not accepted");
    }

    // A third section shift with the same low-16-bit offset and prologue must
    // be accepted as well.
    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before shifted-RVA test");
    }
    WriteProbeTarget(fixture, kShiftedTargetRva);
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kShiftedTargetRva;
    reset();
    const LONG_PTR shiftedLogStart = LogSize();
    const BOOL shiftedInstall = install(fixture);
    const LONG shiftedState = state();
    const ULONG_PTR shiftedHookedSlot = *slot;
    std::printf("INSTALL shifted=%d state=%ld slot=%p inside=%d\n",
        static_cast<int>(shiftedInstall), static_cast<long>(shiftedState),
        reinterpret_cast<void*>(shiftedHookedSlot),
        AddressInsideModule(reinterpret_cast<void*>(shiftedHookedSlot), hooks) ? 1 : 0);
    if (shiftedInstall == FALSE || shiftedState != 1 ||
        !AddressInsideModule(reinterpret_cast<void*>(shiftedHookedSlot), hooks)) {
        return Fail("third shifted RVA with matching prologue was not accepted");
    }
    if (!LogContainsSince(shiftedLogStart, "targetRva=0x235930")) {
        return Fail("shifted-RVA install log omitted targetRva=0x235930");
    }

    // Correct page-relative offset is required even with a matching prologue.
    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before wrong-page-offset test");
    }
    WriteProbeTarget(fixture, kWrongPageOffsetRva);
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kWrongPageOffsetRva;
    const ULONG_PTR beforeWrongPageOffset = *slot;
    reset();
    const LONG_PTR wrongPageOffsetLogStart = LogSize();
    const BOOL wrongPageOffsetInstall = install(fixture);
    const LONG wrongPageOffsetState = state();
    const ULONG_PTR afterWrongPageOffset = *slot;
    std::printf("INSTALL wrong_page_offset=%d state=%ld slot=%p unchanged=%d\n",
        static_cast<int>(wrongPageOffsetInstall),
        static_cast<long>(wrongPageOffsetState),
        reinterpret_cast<void*>(afterWrongPageOffset),
        afterWrongPageOffset == beforeWrongPageOffset ? 1 : 0);
    if (wrongPageOffsetInstall != FALSE || wrongPageOffsetState != 3 ||
        afterWrongPageOffset != beforeWrongPageOffset) {
        return Fail("wrong low-16-bit RVA was not terminal or changed the slot");
    }
    if (!LogContainsSince(wrongPageOffsetLogStart,
            "rva=0x0 expected=0x50EE70") ||
        !LogContainsSince(wrongPageOffsetLogStart, "targetRva=0x1F6930") ||
        !LogContainsSince(wrongPageOffsetLogStart, "reason=wrong_low16")) {
        return Fail("wrong-page-offset rejection log omitted candidate targetRva or reason");
    }

    // A matching prologue outside the executable section must fail closed.
    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before outside-executable test");
    }
    WriteProbeTarget(fixture, kOutsideExecutableRva);
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kOutsideExecutableRva;
    const ULONG_PTR beforeOutsideExecutable = *slot;
    reset();
    const LONG_PTR outsideExecutableLogStart = LogSize();
    const BOOL outsideExecutableInstall = install(fixture);
    const LONG outsideExecutableState = state();
    const ULONG_PTR afterOutsideExecutable = *slot;
    std::printf("INSTALL outside_executable=%d state=%ld slot=%p unchanged=%d\n",
        static_cast<int>(outsideExecutableInstall),
        static_cast<long>(outsideExecutableState),
        reinterpret_cast<void*>(afterOutsideExecutable),
        afterOutsideExecutable == beforeOutsideExecutable ? 1 : 0);
    if (outsideExecutableInstall != FALSE || outsideExecutableState != 3 ||
        afterOutsideExecutable != beforeOutsideExecutable) {
        return Fail("target outside executable section was not terminal or changed the slot");
    }
    if (!LogContainsSince(outsideExecutableLogStart,
            "rva=0x0 expected=0x50EE70") ||
        !LogContainsSince(outsideExecutableLogStart, "targetRva=0x595930") ||
        !LogContainsSince(outsideExecutableLogStart,
            "reason=not_executable_section")) {
        return Fail("outside-executable rejection log omitted candidate targetRva or reason");
    }

    // Mismatched prologue must fail closed even when RVA is allowlisted.
    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before bad-prologue test");
    }
    reset();
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kAllowedTargetRvaAlt;
    BYTE* badPrologue = reinterpret_cast<BYTE*>(fixture) + kAllowedTargetRvaAlt;
    badPrologue[0] ^= 0x01;
    const ULONG_PTR beforeBadPrologue = *slot;
    const LONG_PTR badPrologueLogStart = LogSize();
    const BOOL badPrologueInstall = install(fixture);
    const LONG badPrologueState = state();
    const ULONG_PTR afterBadPrologue = *slot;
    std::printf("INSTALL bad_prologue=%d state=%ld slot=%p unchanged=%d\n",
        static_cast<int>(badPrologueInstall), static_cast<long>(badPrologueState),
        reinterpret_cast<void*>(afterBadPrologue),
        afterBadPrologue == beforeBadPrologue ? 1 : 0);
    if (badPrologueInstall != FALSE || badPrologueState != 3 ||
        afterBadPrologue != beforeBadPrologue) {
        return Fail("mismatched prologue was not terminal or changed the slot");
    }
    if (!LogContainsSince(badPrologueLogStart, "rva=0x0 expected=0x50EE70") ||
        !LogContainsSince(badPrologueLogStart, "targetRva=0x1F5930") ||
        !LogContainsSince(badPrologueLogStart, "reason=prologue_mismatch")) {
        return Fail("bad-prologue rejection log omitted candidate targetRva or reason");
    }

    // 10.0.19041.7844 layout: the FrameWrapper vtable moved +0x1000 and
    // SetWindowBand's low 16 bits are 0x5CE0. The finder must consult the
    // second candidate slot, accept the prologue-matched target, and the hook
    // must log the real slot RVA rather than the original pin.
    if (!WriteSlot(slot, kNeighbor0)) {
        return Fail("invalidate primary slot before new-layout test");
    }
    WriteProbeTarget(fixture, kNewLayoutTargetRva);
    {
        ULONG_PTR* newVtable = AtRva(fixture, kNewLayoutVtableRva);
        newVtable[0] = kNeighbor0;
        newVtable[1] = kNeighbor1;
        newVtable[2] = kNeighbor2;
        newVtable[kSlotOffset / sizeof(ULONG_PTR)] =
            reinterpret_cast<ULONG_PTR>(fixture) + kNewLayoutTargetRva;
        newVtable[4] = kNeighbor4;
        newVtable[5] = kNeighbor5;
    }
    const ULONG_PTR newLayoutDiscovered = findRva(fixture);
    std::printf("NEW_LAYOUT_DISCOVERED_RVA=0x%llX\n",
        static_cast<unsigned long long>(newLayoutDiscovered));
    if (newLayoutDiscovered != kNewLayoutSlotRva) {
        return Fail("finder did not accept the 10.0.19041.7844 slot RVA");
    }

    ULONG_PTR* newSlot = AtRva(fixture, kNewLayoutSlotRva);
    reset();
    const LONG_PTR newLayoutLogStart = LogSize();
    const BOOL newLayoutInstall = install(fixture);
    const LONG newLayoutState = state();
    const ULONG_PTR newHookedSlot = *newSlot;
    std::printf("INSTALL new_layout=%d state=%ld slot=%p inside=%d\n",
        static_cast<int>(newLayoutInstall), static_cast<long>(newLayoutState),
        reinterpret_cast<void*>(newHookedSlot),
        AddressInsideModule(reinterpret_cast<void*>(newHookedSlot), hooks) ? 1 : 0);
    if (newLayoutInstall == FALSE || newLayoutState != 1 ||
        !AddressInsideModule(reinterpret_cast<void*>(newHookedSlot), hooks)) {
        return Fail("10.0.19041.7844 slot was not patched");
    }
    if (!LogContainsSince(newLayoutLogStart, "installed rva=0x50FE70") ||
        !LogContainsSince(newLayoutLogStart, "targetRva=0x1F5CE0")) {
        return Fail("new-layout install log omitted slot/target RVA");
    }

    BYTE* newTarget = reinterpret_cast<BYTE*>(fixture) + kNewLayoutTargetRva;
    std::memcpy(newTarget, forwardStub, sizeof(forwardStub));
    FlushInstructionCache(GetCurrentProcess(), newTarget, sizeof(forwardStub));

    SetWindowBandFn newHookedSetWindowBand = nullptr;
    std::memcpy(&newHookedSetWindowBand, &newHookedSlot,
        sizeof(newHookedSetWindowBand));
    g_forwarded = {};
    g_fakeHr = kExpectedHr;
    g_fakeLastError = ERROR_ACCESS_DENIED;
    const LONG_PTR newCallLogStart = LogSize();
    const LONG newForwardHr = newHookedSetWindowBand(fakeThis, 2, fakeArg3,
        fakeArg4);
    const DWORD newForwardError = GetLastError();
    std::printf("NEW_LAYOUT_FORWARD hr=0x%08lX err=%lu calls=%lu\n",
        static_cast<unsigned long>(newForwardHr),
        static_cast<unsigned long>(newForwardError),
        static_cast<unsigned long>(g_forwarded.count));
    if (newForwardHr != kExpectedHr ||
        newForwardError != ERROR_ACCESS_DENIED || g_forwarded.count != 1 ||
        g_forwarded.band != 2) {
        return Fail("new-layout hook did not forward arguments/result");
    }
    if (!LogContainsSince(newCallLogStart, "slotRva=0x50FE70") ||
        !LogContainsSince(newCallLogStart, "targetRva=0x1F5CE0")) {
        return Fail("new-layout invocation log omitted slot/target RVA");
    }

    UnmapViewOfFile(fixture);
    CloseHandle(fixtureMapping);
    CloseHandle(fixtureFile);
    DeleteFileA(kFakeModulePath);
    FreeLibrary(hooks);
    std::printf("FRAMEWRAPPER_HOOK_TEST_EXIT=0\n");
    return 0;
}
