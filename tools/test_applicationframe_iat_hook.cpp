// TDD test for the log-only ApplicationFrame CreateWindowInBandEx IAT hook.
//
// RED: wrp81.dll does not export the formatter/finder/state/installer.
// GREEN: the synthetic fixture puts CreateWindowInBandEx at a non-zero import
// index, so the finder must return the matched slot RVA rather than the USER32
// descriptor's FirstThunk base; the installer patches only that slot and the
// hook forwards all arguments plus GetLastError unchanged while logging the
// specified fields.

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

struct Wrp81ApplicationFrameIatSnapshot {
    ULONG tid;
    int scope;
    const wchar_t* className;
    const wchar_t* windowName;
    DWORD band;
    DWORD style;
    DWORD exStyle;
    int x;
    int y;
    int width;
    int height;
    HWND hwnd;
    HWND parent;
    HMENU menu;
    HINSTANCE instance;
    void* param;
    DWORD err;
    ULONG_PTR slotRva;
};

static_assert(sizeof(ULONG_PTR) == 8, "ApplicationFrame IAT snapshot is x64-only");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, tid) == 0, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, scope) == 4, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, className) == 8, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, windowName) == 16, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, band) == 24, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, style) == 28, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, exStyle) == 32, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, x) == 36, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, y) == 40, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, width) == 44, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, height) == 48, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, hwnd) == 56, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, parent) == 64, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, menu) == 72, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, instance) == 80, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, param) == 88, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, err) == 96, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, slotRva) == 104, "layout");

using FormatFn = size_t (WINAPI *)(const Wrp81ApplicationFrameIatSnapshot*,
    wchar_t*, size_t);
using FindRvaFn = ULONG_PTR (WINAPI *)(HMODULE);
using StateFn = LONG (WINAPI *)();
using ResetFn = void (WINAPI *)();
using InstallFn = BOOL (WINAPI *)(HMODULE);
using CreateWindowInBandExFn = HWND (WINAPI *)(DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
    void*, DWORD);

constexpr char kFakeModulePath[] = ".\\wrp81_fake_applicationframe_iat.bin";
constexpr DWORD kFakeImageSize = 0x70000;
constexpr DWORD kPeOffset = 0x80;
constexpr DWORD kImportRva = 0x1000;
constexpr DWORD kLookupRva = 0x2000;
constexpr DWORD kDllNameRva = 0x3000;
constexpr DWORD kHintNameRva = 0x4000;
constexpr DWORD kDummyHintNameRvaA = 0x4100;
constexpr DWORD kDummyHintNameRvaB = 0x4120;
constexpr DWORD kPinnedSlotRva = 0x6AE08;
constexpr DWORD kTargetImportIndex = 2;
constexpr DWORD kFirstThunkRva = static_cast<DWORD>(
    kPinnedSlotRva - kTargetImportIndex * sizeof(ULONG_PTR));
constexpr ULONG_PTR kDummyValueA = 0x0000000000001111ULL;
constexpr ULONG_PTR kDummyValueB = 0x0000000000002222ULL;
const HWND kExpectedHwnd = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(0x1234));

struct ForwardedCall {
    DWORD exStyle;
    const wchar_t* className;
    const wchar_t* windowName;
    DWORD style;
    int x;
    int y;
    int width;
    int height;
    HWND parent;
    HMENU menu;
    HINSTANCE instance;
    void* param;
    DWORD band;
    DWORD count;
};

ForwardedCall g_forwarded = {};

HWND WINAPI FakeCreateWindowInBandEx(DWORD exStyle, const wchar_t* className,
    const wchar_t* windowName, DWORD style, int x, int y, int width,
    int height, HWND parent, HMENU menu, HINSTANCE instance, void* param,
    DWORD band)
{
    ++g_forwarded.count;
    g_forwarded.exStyle = exStyle;
    g_forwarded.className = className;
    g_forwarded.windowName = windowName;
    g_forwarded.style = style;
    g_forwarded.x = x;
    g_forwarded.y = y;
    g_forwarded.width = width;
    g_forwarded.height = height;
    g_forwarded.parent = parent;
    g_forwarded.menu = menu;
    g_forwarded.instance = instance;
    g_forwarded.param = param;
    g_forwarded.band = band;
    SetLastError(ERROR_ACCESS_DENIED);
    return kExpectedHwnd;
}

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("APPLICATIONFRAME_IAT_HOOK_TEST_EXIT=1\n");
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

ULONG_PTR* FindSlotInFixture(HMODULE module)
{
    return reinterpret_cast<ULONG_PTR*>(reinterpret_cast<BYTE*>(module) +
        kPinnedSlotRva);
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

bool MakeFakeApplicationFrame(HMODULE* module, HANDLE* file, HANDLE* mapping)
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
    auto& import = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    import.VirtualAddress = kImportRva;
    import.Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;

    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        image.data() + kImportRva);
    descriptor->OriginalFirstThunk = kLookupRva;
    descriptor->Name = kDllNameRva;
    descriptor->FirstThunk = kFirstThunkRva;

    auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA*>(image.data() + kLookupRva);
    lookup[0].u1.AddressOfData = kDummyHintNameRvaA;
    lookup[1].u1.AddressOfData = kDummyHintNameRvaB;
    lookup[2].u1.AddressOfData = kHintNameRva;
    lookup[3].u1.AddressOfData = 0;

    auto* hintName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kHintNameRva);
    hintName->Hint = 0;
    std::strcpy(hintName->Name, "CreateWindowInBandEx");
    auto* dummyA = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyHintNameRvaA);
    dummyA->Hint = 0;
    std::strcpy(dummyA->Name, "DummyImportA");
    auto* dummyB = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyHintNameRvaB);
    dummyB->Hint = 0;
    std::strcpy(dummyB->Name, "DummyImportB");
    std::strcpy(reinterpret_cast<char*>(image.data() + kDllNameRva), "USER32.dll");

    const ULONG_PTR original = reinterpret_cast<ULONG_PTR>(
        &FakeCreateWindowInBandEx);
    std::memcpy(image.data() + kFirstThunkRva, &kDummyValueA,
        sizeof(kDummyValueA));
    std::memcpy(image.data() + kFirstThunkRva + sizeof(ULONG_PTR),
        &kDummyValueB, sizeof(kDummyValueB));
    std::memcpy(image.data() + kPinnedSlotRva, &original, sizeof(original));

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
        "Wrp81FormatApplicationFrameIatDiagnostic");
    FARPROC findProc = GetProcAddress(hooks,
        "Wrp81FindApplicationFrameIatSlotRva");
    FARPROC stateProc = GetProcAddress(hooks,
        "Wrp81GetApplicationFrameIatHookState");
    FARPROC resetProc = GetProcAddress(hooks,
        "Wrp81ResetApplicationFrameIatHookState");
    FARPROC installProc = GetProcAddress(hooks,
        "Wrp81InstallApplicationFrameIatHook");
    if (formatProc == nullptr || findProc == nullptr || stateProc == nullptr ||
        resetProc == nullptr || installProc == nullptr) {
        return Fail("missing ApplicationFrame IAT hook exports");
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

    Wrp81ApplicationFrameIatSnapshot snapshot = {};
    snapshot.tid = 4242;
    snapshot.scope = 0;
    snapshot.className = L"ApplicationFrameWindow";
    snapshot.windowName = L"FrameHost";
    snapshot.band = 12;
    snapshot.style = 0x0000000CU;
    snapshot.exStyle = 0x00000003U;
    snapshot.x = 7;
    snapshot.y = 9;
    snapshot.width = 640;
    snapshot.height = 480;
    snapshot.hwnd = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(0x1234));
    snapshot.parent = nullptr;
    snapshot.menu = nullptr;
    snapshot.instance = GetModuleHandleW(nullptr);
    snapshot.param = nullptr;
    snapshot.err = ERROR_ACCESS_DENIED;
    snapshot.slotRva = kPinnedSlotRva;

    wchar_t formatted[1024] = {0};
    const size_t formattedLength = format(&snapshot, formatted,
        ARRAYSIZE(formatted));
    std::printf("FORMATTER_LENGTH=%zu\n", formattedLength);
    if (formattedLength == 0 ||
        !Contains(formatted, L"tid=4242") ||
        !Contains(formatted, L"scope=0") ||
        !Contains(formatted, L"class=ApplicationFrameWindow") ||
        !Contains(formatted, L"name=FrameHost") ||
        !Contains(formatted, L"band=12") ||
        !Contains(formatted, L"style=0x0000000C") ||
        !Contains(formatted, L"ex=0x00000003") ||
        !Contains(formatted, L"err=5") ||
        !Contains(formatted, L"rva=0x6AE08")) {
        return Fail("formatter omitted required fields");
    }

    HMODULE fixture = nullptr;
    HANDLE fixtureFile = INVALID_HANDLE_VALUE;
    HANDLE fixtureMapping = nullptr;
    if (!MakeFakeApplicationFrame(&fixture, &fixtureFile, &fixtureMapping)) {
        return Fail("create writable synthetic ApplicationFrame fixture");
    }

    const ULONG_PTR discoveredRva = findRva(fixture);
    std::printf("DISCOVERED_RVA=0x%p\n",
        reinterpret_cast<void*>(discoveredRva));
    if (discoveredRva != kPinnedSlotRva) {
        return Fail("finder returned descriptor FirstThunk instead of the "
            "matched non-zero-index slot RVA 0x6AE08");
    }

    ULONG_PTR* slot = FindSlotInFixture(fixture);
    if (slot == nullptr) {
        return Fail("fixture slot pointer missing");
    }
    const ULONG_PTR originalSlot = *slot;

    reset();
    if (state() != 0) {
        return Fail("reset did not clear ApplicationFrame IAT hook state");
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
        return Fail("installer did not patch the fixture slot with wrp81 hook");
    }

    auto* dummySlotA = reinterpret_cast<ULONG_PTR*>(
        reinterpret_cast<BYTE*>(fixture) + kFirstThunkRva);
    auto* dummySlotB = reinterpret_cast<ULONG_PTR*>(
        reinterpret_cast<BYTE*>(fixture) + kFirstThunkRva + sizeof(ULONG_PTR));
    std::printf("FIRST_THUNK_RVA=0x%p TARGET_INDEX=%u DUMMY_SLOTS_UNCHANGED=%d\n",
        reinterpret_cast<void*>(static_cast<ULONG_PTR>(kFirstThunkRva)),
        static_cast<unsigned>(kTargetImportIndex),
        (*dummySlotA == kDummyValueA && *dummySlotB == kDummyValueB) ? 1 : 0);
    if (*dummySlotA != kDummyValueA || *dummySlotB != kDummyValueB) {
        return Fail("installer changed earlier IAT slots instead of only the "
            "matched slot");
    }

    CreateWindowInBandExFn hookedCreate = nullptr;
    std::memcpy(&hookedCreate, &hookedSlot, sizeof(hookedCreate));
    const wchar_t* fakeClass = L"Wrp81FakeApplicationFrameClass";
    HWND parent = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(0x2222));
    HMENU menu = reinterpret_cast<HMENU>(static_cast<ULONG_PTR>(0x3333));
    HINSTANCE instance = reinterpret_cast<HINSTANCE>(static_cast<ULONG_PTR>(0x4444));
    void* param = reinterpret_cast<void*>(static_cast<ULONG_PTR>(0x5555));
    const LONG_PTR logStart = LogSize();
    const HWND forwardedResult = hookedCreate(0x00000003U, fakeClass,
        L"FakeFrame", 0x0000000CU, 7, 9, 640, 480, parent, menu, instance,
        param, 12);
    const DWORD forwardedError = GetLastError();
    std::printf("FORWARD hwnd=%p err=%lu calls=%lu\n",
        reinterpret_cast<void*>(forwardedResult),
        static_cast<unsigned long>(forwardedError),
        static_cast<unsigned long>(g_forwarded.count));
    if (forwardedResult != kExpectedHwnd ||
        forwardedError != ERROR_ACCESS_DENIED || g_forwarded.count != 1) {
        return Fail("hook changed forwarded HWND/error or forwarder count");
    }
    if (g_forwarded.exStyle != 0x00000003U || g_forwarded.className != fakeClass ||
        std::wcscmp(g_forwarded.windowName, L"FakeFrame") != 0 ||
        g_forwarded.style != 0x0000000CU || g_forwarded.x != 7 ||
        g_forwarded.y != 9 || g_forwarded.width != 640 ||
        g_forwarded.height != 480 || g_forwarded.parent != parent ||
        g_forwarded.menu != menu || g_forwarded.instance != instance ||
        g_forwarded.param != param || g_forwarded.band != 12) {
        return Fail("hook changed forwarded arguments");
    }
    if (!LogContainsSince(logStart,
            "wrp81: ApplicationFrame CreateWindowInBandEx") ||
        !LogContainsSince(logStart, "class=Wrp81FakeApplicationFrameClass") ||
        !LogContainsSince(logStart, "band=12") ||
        !LogContainsSince(logStart, "err=5 rva=0x6AE08")) {
        return Fail("hook log omitted required CreateWindowInBandEx fields");
    }

    if (!WriteSlot(slot, originalSlot)) {
        return Fail("restore fixture slot before terminal-failure test");
    }
    reset();
    char* dllName = reinterpret_cast<char*>(
        reinterpret_cast<BYTE*>(fixture) + kDllNameRva);
    dllName[5] = 'X'; // USER32.dll -> USERX2.dll, so the name match must fail.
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
        return Fail("failed install was not terminal or changed the slot");
    }

    UnmapViewOfFile(fixture);
    CloseHandle(fixtureMapping);
    CloseHandle(fixtureFile);
    DeleteFileA(kFakeModulePath);
    FreeLibrary(hooks);
    std::printf("APPLICATIONFRAME_IAT_HOOK_TEST_EXIT=0\n");
    return 0;
}
