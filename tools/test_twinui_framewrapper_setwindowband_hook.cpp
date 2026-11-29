// TDD test for the log-only twinui.pcshell.dll FrameWrapper::SetWindowBand
// vtable-slot hook.
//
// RED: wrp81.dll does not export the formatter/finder/state/installer.
// GREEN: the synthetic fixture puts FrameWrapper::SetWindowBand at the pinned
// vtable slot RVA 0x50EE70 targeting twinui.pcshell.dll+0x1B5930. The finder
// must fail closed on any other target, the installer must patch only that one
// slot, and the hook must forward this/band/extra register arguments, the
// returned HRESULT, and GetLastError unchanged while logging the required
// fields.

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
constexpr DWORD kFakeImageSize = 0x70000;
constexpr DWORD kPeOffset = 0x80;
constexpr DWORD kVtableRva = 0x50EE40;
constexpr DWORD kSlotOffset = 0x30;
constexpr DWORD kPinnedSlotRva = 0x50EE70;
constexpr DWORD kExpectedTargetRva = 0x1B5930;
constexpr DWORD kWrongTargetRva = 0x1F5930;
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

LONG WINAPI FakeSetWindowBand(ULONG_PTR thisPtr, DWORD band, ULONG_PTR arg3,
    ULONG_PTR arg4)
{
    ++g_forwarded.count;
    g_forwarded.thisPtr = thisPtr;
    g_forwarded.band = band;
    g_forwarded.arg3 = arg3;
    g_forwarded.arg4 = arg4;
    SetLastError(ERROR_ACCESS_DENIED);
    return kExpectedHr;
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
    *file = CreateFileA(kFakeModulePath, GENERIC_READ | GENERIC_WRITE, 0,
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

    DWORD written = 0;
    if (!WriteFile(*file, image.data(), kFakeImageSize, &written, nullptr) ||
        written != kFakeImageSize) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kFakeModulePath);
        return false;
    }

    *mapping = CreateFileMappingA(*file, nullptr, PAGE_READWRITE, 0,
        kFakeImageSize, nullptr);
    if (*mapping == nullptr) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kFakeModulePath);
        return false;
    }
    *module = static_cast<HMODULE>(MapViewOfFile(*mapping,
        FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, kFakeImageSize));
    if (*module == nullptr) {
        CloseHandle(*mapping);
        *mapping = nullptr;
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kFakeModulePath);
        return false;
    }

    // The pin requires the slot to hold module+0x1B5930. Put a tiny jmp stub at
    // that RVA so the installer-captured real forwarder really reaches the fake
    // function and forwarding is exercised end to end.
    BYTE* trampoline = reinterpret_cast<BYTE*>(*module) + kExpectedTargetRva;
    DWORD trampolineProtection = 0;
    if (!VirtualProtect(trampoline, 32, PAGE_EXECUTE_READWRITE,
            &trampolineProtection)) {
        return false;
    }
    BYTE stub[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        0, 0, 0, 0, 0, 0, 0, 0};
    const ULONG_PTR fakeFunction = reinterpret_cast<ULONG_PTR>(
        &FakeSetWindowBand);
    std::memcpy(stub + 6, &fakeFunction, sizeof(fakeFunction));
    std::memcpy(trampoline, stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), trampoline, sizeof(stub));

    ULONG_PTR* vtable = AtRva(*module, kVtableRva);
    vtable[0] = kNeighbor0;
    vtable[1] = kNeighbor1;
    vtable[2] = kNeighbor2;
    vtable[kSlotOffset / sizeof(ULONG_PTR)] =
        reinterpret_cast<ULONG_PTR>(*module) + kExpectedTargetRva;
    vtable[4] = kNeighbor4;
    vtable[5] = kNeighbor5;

    // A second pointer to the same function elsewhere in the module must not
    // make the finder prefer that decoy over the pinned slot.
    *AtRva(*module, kDecoyRva) =
        reinterpret_cast<ULONG_PTR>(*module) + kExpectedTargetRva;
    *AtRva(*module, kObjectRva + 0x18) = 0x626D230ULL;
    *AtRva(*module, kObjectRva + 0x20) = kExpectedHwnd;
    return true;
}

} // namespace

int main()
{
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
            reinterpret_cast<ULONG_PTR>(fixture) + kExpectedTargetRva;
    std::printf("NEIGHBORS_UNCHANGED=%d\n", neighborsUnchanged ? 1 : 0);
    if (!neighborsUnchanged) {
        return Fail("installer changed slots other than the pinned slot");
    }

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
    const LONG forwardedHr = hookedSetWindowBand(fakeThis, 3, fakeArg3, fakeArg4);
    const DWORD forwardedError = GetLastError();
    std::printf("FORWARD hr=0x%08lX err=%lu calls=%lu\n",
        static_cast<unsigned long>(forwardedHr),
        static_cast<unsigned long>(forwardedError),
        static_cast<unsigned long>(g_forwarded.count));
    if (forwardedHr != kExpectedHr ||
        forwardedError != ERROR_ACCESS_DENIED || g_forwarded.count != 1) {
        return Fail("hook changed forwarded HRESULT/error or forwarder count");
    }
    if (g_forwarded.thisPtr != fakeThis || g_forwarded.band != 3 ||
        g_forwarded.arg3 != fakeArg3 || g_forwarded.arg4 != fakeArg4) {
        return Fail("hook changed forwarded arguments");
    }
    if (!LogContainsSince(logStart,
            "wrp81: twinui FrameWrapper SetWindowBand") ||
        !LogContainsSince(logStart, expectedThis) ||
        !LogContainsSince(logStart, "band=3") ||
        !LogContainsSince(logStart, "hwnd=0x200D4") ||
        !LogContainsSince(logStart, "hr=0x80070005") ||
        !LogContainsSince(logStart, "err=5") ||
        !LogContainsSince(logStart, "slotRva=0x50EE70") ||
        !LogContainsSince(logStart, "targetRva=0x1B5930")) {
        return Fail("hook log omitted required SetWindowBand fields");
    }

    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before terminal-failure test");
    }
    reset();
    *slot = reinterpret_cast<ULONG_PTR>(fixture) + kWrongTargetRva;
    const ULONG_PTR beforeBadInstall = *slot;
    const BOOL badInstall = install(fixture);
    const LONG badState = state();
    const ULONG_PTR afterBadInstall = *slot;
    std::printf("INSTALL bad=%d state=%ld slot=%p unchanged=%d\n",
        static_cast<int>(badInstall), static_cast<long>(badState),
        reinterpret_cast<void*>(afterBadInstall),
        afterBadInstall == beforeBadInstall ? 1 : 0);
    if (badInstall != FALSE || badState != 3 ||
        afterBadInstall != beforeBadInstall) {
        return Fail("wrong-target install was not terminal or changed the slot");
    }

    UnmapViewOfFile(fixture);
    CloseHandle(fixtureMapping);
    CloseHandle(fixtureFile);
    DeleteFileA(kFakeModulePath);
    FreeLibrary(hooks);
    std::printf("FRAMEWRAPPER_HOOK_TEST_EXIT=0\n");
    return 0;
}
