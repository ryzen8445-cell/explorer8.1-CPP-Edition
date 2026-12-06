// TDD test for log-only TrackPopupMenuEx / TrackPopupMenu IAT hooks.
//
// RED: wrp81.dll does not export the formatter/state/installer.
// GREEN: a writable synthetic PE imports both APIs at non-zero IAT indices;
// the installer patches only those slots, and each hook forwards every
// argument, return value and GetLastError() while logging the requested fields.

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {

struct Wrp81TrackPopupMenuSnapshot {
    int api;
    HWND hwnd;
    HMENU hmenu;
    int itemCount;
    DWORD flags;
    int x;
    int y;
    BOOL ret;
    DWORD err;
};

static_assert(sizeof(ULONG_PTR) == 8, "TrackPopupMenu snapshot is x64-only");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, api) == 0, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, hwnd) == 8, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, hmenu) == 16, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, itemCount) == 24, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, flags) == 28, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, x) == 32, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, y) == 36, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, ret) == 40, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, err) == 44, "layout");

using FormatFn = size_t (WINAPI *)(const Wrp81TrackPopupMenuSnapshot*,
    wchar_t*, size_t);
using StateFn = LONG (WINAPI *)();
using ResetFn = void (WINAPI *)();
using InstallFn = BOOL (WINAPI *)(HMODULE);
using TrackPopupMenuExFn = BOOL (WINAPI *)(HMENU, UINT, int, int, HWND,
    LPTPMPARAMS);
using TrackPopupMenuFn = BOOL (WINAPI *)(HMENU, UINT, int, int, int, HWND,
    const RECT*);

constexpr char kFakeModulePath[] = ".\\wrp81_fake_trackpopupmenu_iat.bin";
constexpr char kEmptyModulePath[] = ".\\wrp81_fake_no_trackpopupmenu_iat.bin";
constexpr DWORD kFakeImageSize = 0x20000;
constexpr DWORD kPeOffset = 0x80;
constexpr DWORD kImportRva = 0x1000;
constexpr DWORD kLookupRva = 0x2000;
constexpr DWORD kDllNameRva = 0x3000;
constexpr DWORD kDummyNameRvaA = 0x4000;
constexpr DWORD kExNameRva = 0x4020;
constexpr DWORD kDummyNameRvaB = 0x4040;
constexpr DWORD kPlainNameRva = 0x4060;
constexpr DWORD kFirstThunkRva = 0x5000;
constexpr DWORD kExImportIndex = 1;
constexpr DWORD kPlainImportIndex = 3;
constexpr DWORD kExSlotRva = kFirstThunkRva +
    kExImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kPlainSlotRva = kFirstThunkRva +
    kPlainImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr ULONG_PTR kDummyValueA = 0x0000000000001111ULL;
constexpr ULONG_PTR kDummyValueB = 0x0000000000002222ULL;

struct ForwardedExCall {
    HMENU hmenu;
    UINT flags;
    int x;
    int y;
    HWND hwnd;
    LPTPMPARAMS params;
    DWORD count;
};

struct ForwardedPlainCall {
    HMENU hmenu;
    UINT flags;
    int x;
    int y;
    int reserved;
    HWND hwnd;
    const RECT* rect;
    DWORD count;
};

ForwardedExCall g_forwardedEx = {};
ForwardedPlainCall g_forwardedPlain = {};

BOOL WINAPI FakeTrackPopupMenuEx(HMENU hmenu, UINT flags, int x, int y,
    HWND hwnd, LPTPMPARAMS params)
{
    ++g_forwardedEx.count;
    g_forwardedEx.hmenu = hmenu;
    g_forwardedEx.flags = flags;
    g_forwardedEx.x = x;
    g_forwardedEx.y = y;
    g_forwardedEx.hwnd = hwnd;
    g_forwardedEx.params = params;
    SetLastError(ERROR_ACCESS_DENIED);
    return TRUE;
}

BOOL WINAPI FakeTrackPopupMenu(HMENU hmenu, UINT flags, int x, int y,
    int reserved, HWND hwnd, const RECT* rect)
{
    ++g_forwardedPlain.count;
    g_forwardedPlain.hmenu = hmenu;
    g_forwardedPlain.flags = flags;
    g_forwardedPlain.x = x;
    g_forwardedPlain.y = y;
    g_forwardedPlain.reserved = reserved;
    g_forwardedPlain.hwnd = hwnd;
    g_forwardedPlain.rect = rect;
    SetLastError(ERROR_INVALID_PARAMETER);
    return FALSE;
}

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("TRACKPOPUPMENU_IAT_HOOK_TEST_EXIT=1\n");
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
    const auto* value = reinterpret_cast<const BYTE*>(address);
    const auto* base = reinterpret_cast<const BYTE*>(module);
    return value >= base && value < base + nt->OptionalHeader.SizeOfImage;
}

ULONG_PTR* SlotAt(HMODULE module, DWORD rva)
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

bool MakeFakeTrackPopupMenuModule(HMODULE* module, HANDLE* file,
    HANDLE* mapping, bool includeTargets)
{
    const char* path = includeTargets ? kFakeModulePath : kEmptyModulePath;
    *file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0,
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
    lookup[0].u1.AddressOfData = kDummyNameRvaA;
    if (includeTargets) {
        lookup[1].u1.AddressOfData = kExNameRva;
        lookup[2].u1.AddressOfData = kDummyNameRvaB;
        lookup[3].u1.AddressOfData = kPlainNameRva;
    }

    auto* dummyA = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaA);
    dummyA->Hint = 0;
    std::strcpy(dummyA->Name, "DummyImportA");
    auto* exName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kExNameRva);
    exName->Hint = 0;
    std::strcpy(exName->Name, "TrackPopupMenuEx");
    auto* dummyB = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaB);
    dummyB->Hint = 0;
    std::strcpy(dummyB->Name, "DummyImportB");
    auto* plainName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kPlainNameRva);
    plainName->Hint = 0;
    std::strcpy(plainName->Name, "TrackPopupMenu");
    std::strcpy(reinterpret_cast<char*>(image.data() + kDllNameRva),
        "USER32.dll");

    const ULONG_PTR originalEx = reinterpret_cast<ULONG_PTR>(
        &FakeTrackPopupMenuEx);
    const ULONG_PTR originalPlain = reinterpret_cast<ULONG_PTR>(
        &FakeTrackPopupMenu);
    std::memcpy(image.data() + kFirstThunkRva, &kDummyValueA,
        sizeof(kDummyValueA));
    if (includeTargets) {
        std::memcpy(image.data() + kExSlotRva, &originalEx,
            sizeof(originalEx));
        std::memcpy(image.data() + kFirstThunkRva +
            2 * sizeof(ULONG_PTR), &kDummyValueB, sizeof(kDummyValueB));
        std::memcpy(image.data() + kPlainSlotRva, &originalPlain,
            sizeof(originalPlain));
    }

    DWORD written = 0;
    if (!WriteFile(*file, image.data(), kFakeImageSize, &written, nullptr) ||
        written != kFakeImageSize) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(path);
        return false;
    }

    *mapping = CreateFileMappingA(*file, nullptr, PAGE_READWRITE, 0,
        kFakeImageSize, nullptr);
    if (*mapping == nullptr) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(path);
        return false;
    }
    *module = static_cast<HMODULE>(MapViewOfFile(*mapping,
        FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, kFakeImageSize));
    if (*module == nullptr) {
        CloseHandle(*mapping);
        *mapping = nullptr;
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(path);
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
        "Wrp81FormatTrackPopupMenuDiagnostic");
    FARPROC stateProc = GetProcAddress(hooks,
        "Wrp81GetTrackPopupMenuIatHookState");
    FARPROC resetProc = GetProcAddress(hooks,
        "Wrp81ResetTrackPopupMenuIatHookState");
    FARPROC installProc = GetProcAddress(hooks,
        "Wrp81InstallTrackPopupMenuIatHook");
    if (formatProc == nullptr || stateProc == nullptr ||
        resetProc == nullptr || installProc == nullptr) {
        return Fail("missing TrackPopupMenu IAT hook exports");
    }

    FormatFn format = nullptr;
    StateFn state = nullptr;
    ResetFn reset = nullptr;
    InstallFn install = nullptr;
    std::memcpy(&format, &formatProc, sizeof(format));
    std::memcpy(&state, &stateProc, sizeof(state));
    std::memcpy(&reset, &resetProc, sizeof(reset));
    std::memcpy(&install, &installProc, sizeof(install));

    Wrp81TrackPopupMenuSnapshot snapshot = {};
    snapshot.api = 0;
    snapshot.hwnd = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(0x1234));
    snapshot.hmenu = reinterpret_cast<HMENU>(static_cast<ULONG_PTR>(0x5678));
    snapshot.itemCount = 2;
    snapshot.flags = 0x00000457U;
    snapshot.x = 11;
    snapshot.y = 22;
    snapshot.ret = TRUE;
    snapshot.err = ERROR_ACCESS_DENIED;

    wchar_t formatted[512] = {0};
    const size_t exLength = format(&snapshot, formatted, ARRAYSIZE(formatted));
    std::printf("FORMATTER_EX_LENGTH=%zu\n", exLength);
    wchar_t expectedExLine[512] = {0};
    std::swprintf(expectedExLine, ARRAYSIZE(expectedExLine),
        L"wrp81: TrackPopupMenuEx hwnd=0x1234 hmenu=0x5678 itemCount=2 "
        L"flags=0x00000457 x=11 y=22 ret=1 err=5\r\n");
    if (exLength == 0 ||
        !Contains(formatted, L"wrp81: TrackPopupMenuEx hwnd=0x1234") ||
        !Contains(formatted, L"hmenu=0x5678") ||
        !Contains(formatted, L"itemCount=2") ||
        !Contains(formatted, L"flags=0x00000457") ||
        !Contains(formatted, L"x=11 y=22") ||
        !Contains(formatted, L"ret=1 err=5") ||
        exLength != std::wcslen(expectedExLine) ||
        std::wcscmp(formatted, expectedExLine) != 0) {
        return Fail("TrackPopupMenuEx formatter omitted required fields");
    }

    snapshot.api = 1;
    snapshot.ret = FALSE;
    snapshot.err = ERROR_INVALID_PARAMETER;
    const size_t plainLength = format(&snapshot, formatted,
        ARRAYSIZE(formatted));
    std::printf("FORMATTER_PLAIN_LENGTH=%zu\n", plainLength);
    wchar_t expectedPlainLine[512] = {0};
    std::swprintf(expectedPlainLine, ARRAYSIZE(expectedPlainLine),
        L"wrp81: TrackPopupMenu hwnd=0x1234 hmenu=0x5678 itemCount=2 "
        L"flags=0x00000457 x=11 y=22 ret=0 err=87\r\n");
    if (plainLength == 0 ||
        !Contains(formatted, L"wrp81: TrackPopupMenu hwnd=0x1234") ||
        !Contains(formatted, L"itemCount=2") ||
        !Contains(formatted, L"ret=0 err=87") ||
        plainLength != std::wcslen(expectedPlainLine) ||
        std::wcscmp(formatted, expectedPlainLine) != 0) {
        return Fail("TrackPopupMenu formatter omitted required fields");
    }

    HMODULE fixture = nullptr;
    HANDLE fixtureFile = INVALID_HANDLE_VALUE;
    HANDLE fixtureMapping = nullptr;
    if (!MakeFakeTrackPopupMenuModule(&fixture, &fixtureFile,
            &fixtureMapping, true)) {
        return Fail("create writable synthetic TrackPopupMenu fixture");
    }

    ULONG_PTR* exSlot = SlotAt(fixture, kExSlotRva);
    ULONG_PTR* plainSlot = SlotAt(fixture, kPlainSlotRva);
    ULONG_PTR* dummySlotA = SlotAt(fixture, kFirstThunkRva);
    ULONG_PTR* dummySlotB = SlotAt(fixture,
        kFirstThunkRva + 2 * sizeof(ULONG_PTR));
    const ULONG_PTR originalExSlot = *exSlot;
    const ULONG_PTR originalPlainSlot = *plainSlot;

    reset();
    if (state() != 0) {
        return Fail("reset did not clear TrackPopupMenu IAT hook state");
    }
    const LONG_PTR installLogStart = LogSize();
    const BOOL installed = install(fixture);
    const LONG installedState = state();
    if (!LogContainsSince(installLogStart,
            "iat: diag TrackPopupMenu slots ex=1 plain=1")) {
        return Fail("install summary did not match the specified line shape");
    }
    const ULONG_PTR hookedEx = *exSlot;
    const ULONG_PTR hookedPlain = *plainSlot;
    std::printf("INSTALL first=%d state=%ld ex_inside=%d plain_inside=%d\n",
        static_cast<int>(installed), static_cast<long>(installedState),
        AddressInsideModule(reinterpret_cast<void*>(hookedEx), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedPlain), hooks) ? 1 : 0);
    if (installed == FALSE || installedState != 3 ||
        hookedEx == originalExSlot || hookedPlain == originalPlainSlot ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedEx), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedPlain), hooks)) {
        return Fail("installer did not patch both matched slots with wrp81 hooks");
    }
    if (*dummySlotA != kDummyValueA || *dummySlotB != kDummyValueB) {
        return Fail("installer changed non-target IAT slots");
    }

    HMENU menu = CreatePopupMenu();
    if (menu == nullptr ||
        !AppendMenuW(menu, MF_STRING, 100, L"one") ||
        !AppendMenuW(menu, MF_STRING, 101, L"two") ||
        GetMenuItemCount(menu) != 2) {
        return Fail("create two-item synthetic popup menu");
    }

    TPMPARAMS params = {};
    params.cbSize = sizeof(params);
    params.rcExclude.left = 1;
    params.rcExclude.top = 2;
    params.rcExclude.right = 3;
    params.rcExclude.bottom = 4;
    RECT rect = {5, 6, 7, 8};
    const HWND hwnd = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(0x1234));
    const UINT flags = 0x00000457U;

    TrackPopupMenuExFn hookedTrackPopupMenuEx = nullptr;
    TrackPopupMenuFn hookedTrackPopupMenu = nullptr;
    std::memcpy(&hookedTrackPopupMenuEx, &hookedEx,
        sizeof(hookedTrackPopupMenuEx));
    std::memcpy(&hookedTrackPopupMenu, &hookedPlain,
        sizeof(hookedTrackPopupMenu));

    const LONG_PTR exLogStart = LogSize();
    const BOOL exRet = hookedTrackPopupMenuEx(menu, flags, 11, 22, hwnd,
        &params);
    const DWORD exErr = GetLastError();
    std::printf("FORWARD_EX ret=%d err=%lu calls=%lu\n",
        static_cast<int>(exRet), static_cast<unsigned long>(exErr),
        static_cast<unsigned long>(g_forwardedEx.count));
    if (exRet != TRUE || exErr != ERROR_ACCESS_DENIED ||
        g_forwardedEx.count != 1 || g_forwardedEx.hmenu != menu ||
        g_forwardedEx.flags != flags || g_forwardedEx.x != 11 ||
        g_forwardedEx.y != 22 || g_forwardedEx.hwnd != hwnd ||
        g_forwardedEx.params != &params) {
        return Fail("TrackPopupMenuEx hook changed arguments, return or error");
    }

    char expectedEx[320] = {0};
    std::snprintf(expectedEx, sizeof(expectedEx),
        "wrp81: TrackPopupMenuEx hwnd=0x%llX hmenu=0x%llX itemCount=2 "
        "flags=0x00000457 x=11 y=22 ret=1 err=5",
        static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(hwnd)),
        static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(menu)));
    if (!LogContainsSince(exLogStart, expectedEx)) {
        return Fail("TrackPopupMenuEx hook log omitted required fields");
    }

    const LONG_PTR plainLogStart = LogSize();
    const BOOL plainRet = hookedTrackPopupMenu(menu, flags, 33, 44, 0x7777,
        hwnd, &rect);
    const DWORD plainErr = GetLastError();
    std::printf("FORWARD_PLAIN ret=%d err=%lu calls=%lu\n",
        static_cast<int>(plainRet), static_cast<unsigned long>(plainErr),
        static_cast<unsigned long>(g_forwardedPlain.count));
    if (plainRet != FALSE || plainErr != ERROR_INVALID_PARAMETER ||
        g_forwardedPlain.count != 1 || g_forwardedPlain.hmenu != menu ||
        g_forwardedPlain.flags != flags || g_forwardedPlain.x != 33 ||
        g_forwardedPlain.y != 44 || g_forwardedPlain.reserved != 0x7777 ||
        g_forwardedPlain.hwnd != hwnd || g_forwardedPlain.rect != &rect) {
        return Fail("TrackPopupMenu hook changed arguments, return or error");
    }

    char expectedPlain[320] = {0};
    std::snprintf(expectedPlain, sizeof(expectedPlain),
        "wrp81: TrackPopupMenu hwnd=0x%llX hmenu=0x%llX itemCount=2 "
        "flags=0x00000457 x=33 y=44 ret=0 err=87",
        static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(hwnd)),
        static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(menu)));
    if (!LogContainsSince(plainLogStart, expectedPlain)) {
        return Fail("TrackPopupMenu hook log omitted required fields");
    }

    HMODULE emptyFixture = nullptr;
    HANDLE emptyFixtureFile = INVALID_HANDLE_VALUE;
    HANDLE emptyFixtureMapping = nullptr;
    if (!MakeFakeTrackPopupMenuModule(&emptyFixture, &emptyFixtureFile,
            &emptyFixtureMapping, false)) {
        return Fail("create writable no-target USER32 import fixture");
    }
    const BOOL noOpInstall = install(emptyFixture);
    const LONG noOpState = state();
    std::printf("INSTALL no_target=%d state=%ld ex_still_hooked=%d "
        "plain_still_hooked=%d\n",
        static_cast<int>(noOpInstall), static_cast<long>(noOpState),
        AddressInsideModule(reinterpret_cast<void*>(*exSlot), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(*plainSlot), hooks) ? 1 : 0);
    if (noOpInstall != FALSE || noOpState != 3 ||
        *exSlot != hookedEx || *plainSlot != hookedPlain ||
        *dummySlotA != kDummyValueA || *dummySlotB != kDummyValueB) {
        return Fail("no-target install changed existing hooks or state");
    }

    const DWORD exCallsBefore = g_forwardedEx.count;
    const DWORD plainCallsBefore = g_forwardedPlain.count;
    const UINT laterFlags = flags | TPM_NONOTIFY;
    const BOOL exAfterNoOp = hookedTrackPopupMenuEx(menu, laterFlags, 55, 66,
        hwnd, &params);
    const DWORD exErrAfterNoOp = GetLastError();
    const BOOL plainAfterNoOp = hookedTrackPopupMenu(menu, laterFlags, 77, 88,
        0x8888, hwnd, &rect);
    const DWORD plainErrAfterNoOp = GetLastError();
    std::printf("FORWARD_AFTER_NO_TARGET ex_ret=%d err=%lu calls=%lu "
        "plain_ret=%d err=%lu calls=%lu\n",
        static_cast<int>(exAfterNoOp), static_cast<unsigned long>(exErrAfterNoOp),
        static_cast<unsigned long>(g_forwardedEx.count),
        static_cast<int>(plainAfterNoOp),
        static_cast<unsigned long>(plainErrAfterNoOp),
        static_cast<unsigned long>(g_forwardedPlain.count));
    if (exAfterNoOp != TRUE || exErrAfterNoOp != ERROR_ACCESS_DENIED ||
        g_forwardedEx.count != exCallsBefore + 1 ||
        g_forwardedEx.hmenu != menu || g_forwardedEx.flags != laterFlags ||
        g_forwardedEx.x != 55 || g_forwardedEx.y != 66 ||
        g_forwardedEx.hwnd != hwnd || g_forwardedEx.params != &params) {
        return Fail("no-target install disabled existing TrackPopupMenuEx hook");
    }
    if (plainAfterNoOp != FALSE ||
        plainErrAfterNoOp != ERROR_INVALID_PARAMETER ||
        g_forwardedPlain.count != plainCallsBefore + 1 ||
        g_forwardedPlain.hmenu != menu ||
        g_forwardedPlain.flags != laterFlags ||
        g_forwardedPlain.x != 77 || g_forwardedPlain.y != 88 ||
        g_forwardedPlain.reserved != 0x8888 ||
        g_forwardedPlain.hwnd != hwnd || g_forwardedPlain.rect != &rect) {
        return Fail("no-target install disabled existing TrackPopupMenu hook");
    }

    UnmapViewOfFile(emptyFixture);
    CloseHandle(emptyFixtureMapping);
    CloseHandle(emptyFixtureFile);
    DeleteFileA(kEmptyModulePath);

    if (!WriteSlot(exSlot, originalExSlot) ||
        !WriteSlot(plainSlot, originalPlainSlot)) {
        return Fail("restore fixture slots before terminal-failure test");
    }
    reset();
    char* dllName = reinterpret_cast<char*>(fixture) + kDllNameRva;
    dllName[5] = 'X'; // USER32.dll -> USER3X.dll, so the name match must fail.
    const BOOL badInstall = install(fixture);
    const LONG badState = state();
    const ULONG_PTR afterBadEx = *exSlot;
    const ULONG_PTR afterBadPlain = *plainSlot;
    std::printf("INSTALL bad=%d state=%ld slots_unchanged=%d\n",
        static_cast<int>(badInstall), static_cast<long>(badState),
        (afterBadEx == originalExSlot && afterBadPlain == originalPlainSlot)
            ? 1 : 0);
    if (badInstall != FALSE || badState != 0 ||
        afterBadEx != originalExSlot || afterBadPlain != originalPlainSlot) {
        return Fail("failed install changed slots or left a stale state");
    }

    DestroyMenu(menu);
    UnmapViewOfFile(fixture);
    CloseHandle(fixtureMapping);
    CloseHandle(fixtureFile);
    DeleteFileA(kFakeModulePath);
    FreeLibrary(hooks);
    std::printf("TRACKPOPUPMENU_IAT_HOOK_TEST_EXIT=0\n");
    return 0;
}
