// TDD test for the log-only UxTheme IAT probe.
//
// RED: wrp81.dll does not export the theme probe state/installer.
// GREEN: a writable synthetic PE imports OpenThemeData / GetThemePartSize /
// IsThemePartDefined / GetThemeFilename / GetThemeInt / GetThemeMargins /
// GetThemePropertyOrigin from UxTheme.dll at non-zero IAT indices; the
// installer patches only those slots, and every hook forwards arguments,
// return value and GetLastError() while logging the requested fields.
//
// The part-13 diagnostic is a non-reentrant side query: when
// GetThemePartSize succeeds with a 1x1 size for part 13, the hook asks the
// real UxTheme through the stored pointers whether the part is defined and
// what image/count/margins/origin it carries. Other sizes emit no diagnostic.

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace {

using StateFn = LONG (WINAPI *)();
using ResetFn = void (WINAPI *)();
using InstallFn = BOOL (WINAPI *)(HMODULE);
using OpenThemeDataFn = HANDLE (WINAPI *)(HWND, const wchar_t*);
using GetThemePartSizeFn = HRESULT (WINAPI *)(HANDLE, HDC, int, int, RECT*,
    int, SIZE*);
using IsThemePartDefinedFn = BOOL (WINAPI *)(HANDLE, int, int);

// MARGINS-compatible layout: the locked header set does not expose MARGINS.
struct FakeMargins {
    int cxLeftWidth;
    int cxRightWidth;
    int cyTopHeight;
    int cyBottomHeight;
};

using GetThemeFilenameFn = HRESULT (WINAPI *)(HANDLE, int, int, int,
    wchar_t*, int);
using GetThemeIntFn = HRESULT (WINAPI *)(HANDLE, int, int, int, int*);
using GetThemeMarginsFn = HRESULT (WINAPI *)(HANDLE, HDC, int, int, int,
    RECT*, FakeMargins*);
using GetThemePropertyOriginFn = HRESULT (WINAPI *)(HANDLE, int, int, int,
    int*);

constexpr char kFakeModulePath[] = ".\\wrp81_fake_theme_probe.bin";
constexpr char kEmptyModulePath[] = ".\\wrp81_fake_no_theme_probe.bin";
constexpr DWORD kFakeImageSize = 0x20000;
constexpr DWORD kPeOffset = 0x80;
constexpr DWORD kImportRva = 0x1000;
constexpr DWORD kLookupRva = 0x2000;
constexpr DWORD kDllNameRva = 0x3000;
constexpr DWORD kDummyNameRvaA = 0x4000;
constexpr DWORD kOpenNameRva = 0x4020;
constexpr DWORD kDummyNameRvaB = 0x4040;
constexpr DWORD kPartSizeNameRva = 0x4060;
constexpr DWORD kDummyNameRvaC = 0x4080;
constexpr DWORD kPartDefinedNameRva = 0x40A0;
constexpr DWORD kDummyNameRvaD = 0x40C0;
constexpr DWORD kFilenameNameRva = 0x40E0;
constexpr DWORD kDummyNameRvaE = 0x4100;
constexpr DWORD kIntNameRva = 0x4120;
constexpr DWORD kDummyNameRvaF = 0x4140;
constexpr DWORD kMarginsNameRva = 0x4160;
constexpr DWORD kDummyNameRvaG = 0x4180;
constexpr DWORD kOriginNameRva = 0x41A0;
constexpr DWORD kFirstThunkRva = 0x5000;
constexpr DWORD kOpenImportIndex = 1;
constexpr DWORD kPartSizeImportIndex = 3;
constexpr DWORD kPartDefinedImportIndex = 5;
constexpr DWORD kFilenameImportIndex = 7;
constexpr DWORD kIntImportIndex = 9;
constexpr DWORD kMarginsImportIndex = 11;
constexpr DWORD kOriginImportIndex = 13;
constexpr DWORD kOpenSlotRva = kFirstThunkRva +
    kOpenImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kPartSizeSlotRva = kFirstThunkRva +
    kPartSizeImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kPartDefinedSlotRva = kFirstThunkRva +
    kPartDefinedImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kFilenameSlotRva = kFirstThunkRva +
    kFilenameImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kIntSlotRva = kFirstThunkRva +
    kIntImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kMarginsSlotRva = kFirstThunkRva +
    kMarginsImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr DWORD kOriginSlotRva = kFirstThunkRva +
    kOriginImportIndex * static_cast<DWORD>(sizeof(ULONG_PTR));
constexpr ULONG_PTR kDummyValueA = 0x0000000000001111ULL;
constexpr ULONG_PTR kDummyValueB = 0x0000000000002222ULL;
constexpr ULONG_PTR kDummyValueC = 0x0000000000003333ULL;
constexpr ULONG_PTR kDummyValueD = 0x0000000000004444ULL;
constexpr ULONG_PTR kDummyValueE = 0x0000000000005555ULL;
constexpr ULONG_PTR kDummyValueF = 0x0000000000006666ULL;
constexpr ULONG_PTR kDummyValueG = 0x0000000000007777ULL;

struct ForwardedOpenCall {
    HWND hwnd;
    const wchar_t* classList;
    DWORD count;
};

struct ForwardedPartSizeCall {
    HANDLE theme;
    HDC hdc;
    int part;
    int state;
    RECT* rect;
    int sizeType;
    SIZE* size;
    DWORD count;
};

struct ForwardedPartDefinedCall {
    HANDLE theme;
    int part;
    int state;
    DWORD count;
};

struct ForwardedFilenameCall {
    HANDLE theme;
    int part;
    int state;
    int prop;
    wchar_t* file;
    int maxChars;
    DWORD count;
};

struct ForwardedIntCall {
    HANDLE theme;
    int part;
    int state;
    int prop;
    int* value;
    DWORD count;
};

struct ForwardedMarginsCall {
    HANDLE theme;
    HDC hdc;
    int part;
    int state;
    int prop;
    RECT* rect;
    FakeMargins* margins;
    DWORD count;
};

struct ForwardedOriginCall {
    HANDLE theme;
    int part;
    int state;
    int prop;
    int* origin;
    DWORD count;
};

ForwardedOpenCall g_forwardedOpen = {};
ForwardedPartSizeCall g_forwardedPartSize = {};
ForwardedPartDefinedCall g_forwardedPartDefined = {};
ForwardedFilenameCall g_forwardedFilename = {};
ForwardedIntCall g_forwardedInt = {};
ForwardedMarginsCall g_forwardedMargins = {};
ForwardedOriginCall g_forwardedOrigin = {};

HANDLE WINAPI FakeOpenThemeData(HWND hwnd, const wchar_t* classList)
{
    ++g_forwardedOpen.count;
    g_forwardedOpen.hwnd = hwnd;
    g_forwardedOpen.classList = classList;
    SetLastError(ERROR_ACCESS_DENIED);
    return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x1111222233334444ULL));
}

HRESULT WINAPI FakeGetThemePartSize(HANDLE theme, HDC hdc, int part, int state,
    RECT* rect, int sizeType, SIZE* size)
{
    ++g_forwardedPartSize.count;
    g_forwardedPartSize.theme = theme;
    g_forwardedPartSize.hdc = hdc;
    g_forwardedPartSize.part = part;
    g_forwardedPartSize.state = state;
    g_forwardedPartSize.rect = rect;
    g_forwardedPartSize.sizeType = sizeType;
    g_forwardedPartSize.size = size;
    if (size != nullptr) {
        if (part == 13) {
            size->cx = 1;
            size->cy = 1;
        } else {
            size->cx = 70;
            size->cy = 38;
        }
    }
    SetLastError(ERROR_INVALID_PARAMETER);
    return S_OK;
}

BOOL WINAPI FakeIsThemePartDefined(HANDLE theme, int part, int state)
{
    ++g_forwardedPartDefined.count;
    g_forwardedPartDefined.theme = theme;
    g_forwardedPartDefined.part = part;
    g_forwardedPartDefined.state = state;
    SetLastError(ERROR_FILE_NOT_FOUND);
    return TRUE;
}

HRESULT WINAPI FakeGetThemeFilename(HANDLE theme, int part, int state,
    int prop, wchar_t* file, int maxChars)
{
    ++g_forwardedFilename.count;
    g_forwardedFilename.theme = theme;
    g_forwardedFilename.part = part;
    g_forwardedFilename.state = state;
    g_forwardedFilename.prop = prop;
    g_forwardedFilename.file = file;
    g_forwardedFilename.maxChars = maxChars;
    if (file != nullptr && maxChars >= 5) {
        std::wcscpy(file, L"1121");
    }
    SetLastError(ERROR_ACCESS_DENIED);
    return S_OK;
}

HRESULT WINAPI FakeGetThemeInt(HANDLE theme, int part, int state, int prop,
    int* value)
{
    ++g_forwardedInt.count;
    g_forwardedInt.theme = theme;
    g_forwardedInt.part = part;
    g_forwardedInt.state = state;
    g_forwardedInt.prop = prop;
    g_forwardedInt.value = value;
    if (value != nullptr) {
        *value = 3;
    }
    SetLastError(ERROR_FILE_NOT_FOUND);
    return S_OK;
}

HRESULT WINAPI FakeGetThemeMargins(HANDLE theme, HDC hdc, int part, int state,
    int prop, RECT* rect, FakeMargins* margins)
{
    ++g_forwardedMargins.count;
    g_forwardedMargins.theme = theme;
    g_forwardedMargins.hdc = hdc;
    g_forwardedMargins.part = part;
    g_forwardedMargins.state = state;
    g_forwardedMargins.prop = prop;
    g_forwardedMargins.rect = rect;
    g_forwardedMargins.margins = margins;
    if (margins != nullptr) {
        margins->cxLeftWidth = 7;
        margins->cxRightWidth = 4;
        margins->cyTopHeight = 0;
        margins->cyBottomHeight = 35;
    }
    SetLastError(ERROR_INVALID_PARAMETER);
    return S_OK;
}

HRESULT WINAPI FakeGetThemePropertyOrigin(HANDLE theme, int part, int state,
    int prop, int* origin)
{
    ++g_forwardedOrigin.count;
    g_forwardedOrigin.theme = theme;
    g_forwardedOrigin.part = part;
    g_forwardedOrigin.state = state;
    g_forwardedOrigin.prop = prop;
    g_forwardedOrigin.origin = origin;
    if (origin != nullptr) {
        *origin = 2; // PO_CLASS
    }
    SetLastError(ERROR_MOD_NOT_FOUND);
    return S_OK;
}

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("THEME_PROBE_TEST_EXIT=1\n");
    return 1;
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

bool MakeFakeThemeModule(HMODULE* module, HANDLE* file, HANDLE* mapping,
    bool includeTargets)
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
        lookup[1].u1.AddressOfData = kOpenNameRva;
        lookup[2].u1.AddressOfData = kDummyNameRvaB;
        lookup[3].u1.AddressOfData = kPartSizeNameRva;
        lookup[4].u1.AddressOfData = kDummyNameRvaC;
        lookup[5].u1.AddressOfData = kPartDefinedNameRva;
        lookup[6].u1.AddressOfData = kDummyNameRvaD;
        lookup[7].u1.AddressOfData = kFilenameNameRva;
        lookup[8].u1.AddressOfData = kDummyNameRvaE;
        lookup[9].u1.AddressOfData = kIntNameRva;
        lookup[10].u1.AddressOfData = kDummyNameRvaF;
        lookup[11].u1.AddressOfData = kMarginsNameRva;
        lookup[12].u1.AddressOfData = kDummyNameRvaG;
        lookup[13].u1.AddressOfData = kOriginNameRva;
    }

    auto* dummyA = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaA);
    dummyA->Hint = 0;
    std::strcpy(dummyA->Name, "DummyImportA");
    auto* openName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kOpenNameRva);
    openName->Hint = 0;
    std::strcpy(openName->Name, "OpenThemeData");
    auto* dummyB = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaB);
    dummyB->Hint = 0;
    std::strcpy(dummyB->Name, "DummyImportB");
    auto* partSizeName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kPartSizeNameRva);
    partSizeName->Hint = 0;
    std::strcpy(partSizeName->Name, "GetThemePartSize");
    auto* dummyC = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaC);
    dummyC->Hint = 0;
    std::strcpy(dummyC->Name, "DummyImportC");
    auto* partDefinedName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kPartDefinedNameRva);
    partDefinedName->Hint = 0;
    std::strcpy(partDefinedName->Name, "IsThemePartDefined");
    auto* dummyD = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaD);
    dummyD->Hint = 0;
    std::strcpy(dummyD->Name, "DummyImportD");
    auto* filenameName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kFilenameNameRva);
    filenameName->Hint = 0;
    std::strcpy(filenameName->Name, "GetThemeFilename");
    auto* dummyE = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaE);
    dummyE->Hint = 0;
    std::strcpy(dummyE->Name, "DummyImportE");
    auto* intName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kIntNameRva);
    intName->Hint = 0;
    std::strcpy(intName->Name, "GetThemeInt");
    auto* dummyF = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaF);
    dummyF->Hint = 0;
    std::strcpy(dummyF->Name, "DummyImportF");
    auto* marginsName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kMarginsNameRva);
    marginsName->Hint = 0;
    std::strcpy(marginsName->Name, "GetThemeMargins");
    auto* dummyG = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kDummyNameRvaG);
    dummyG->Hint = 0;
    std::strcpy(dummyG->Name, "DummyImportG");
    auto* originName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
        image.data() + kOriginNameRva);
    originName->Hint = 0;
    std::strcpy(originName->Name, "GetThemePropertyOrigin");
    std::strcpy(reinterpret_cast<char*>(image.data() + kDllNameRva),
        "UxTheme.dll");

    const ULONG_PTR originalOpen = reinterpret_cast<ULONG_PTR>(
        &FakeOpenThemeData);
    const ULONG_PTR originalPartSize = reinterpret_cast<ULONG_PTR>(
        &FakeGetThemePartSize);
    const ULONG_PTR originalPartDefined = reinterpret_cast<ULONG_PTR>(
        &FakeIsThemePartDefined);
    const ULONG_PTR originalFilename = reinterpret_cast<ULONG_PTR>(
        &FakeGetThemeFilename);
    const ULONG_PTR originalInt = reinterpret_cast<ULONG_PTR>(&FakeGetThemeInt);
    const ULONG_PTR originalMargins = reinterpret_cast<ULONG_PTR>(
        &FakeGetThemeMargins);
    const ULONG_PTR originalOrigin = reinterpret_cast<ULONG_PTR>(
        &FakeGetThemePropertyOrigin);
    std::memcpy(image.data() + kFirstThunkRva, &kDummyValueA,
        sizeof(kDummyValueA));
    if (includeTargets) {
        std::memcpy(image.data() + kOpenSlotRva, &originalOpen,
            sizeof(originalOpen));
        std::memcpy(image.data() + kFirstThunkRva +
            2 * sizeof(ULONG_PTR), &kDummyValueB, sizeof(kDummyValueB));
        std::memcpy(image.data() + kPartSizeSlotRva, &originalPartSize,
            sizeof(originalPartSize));
        std::memcpy(image.data() + kFirstThunkRva +
            4 * sizeof(ULONG_PTR), &kDummyValueC, sizeof(kDummyValueC));
        std::memcpy(image.data() + kPartDefinedSlotRva, &originalPartDefined,
            sizeof(originalPartDefined));
        std::memcpy(image.data() + kFirstThunkRva +
            6 * sizeof(ULONG_PTR), &kDummyValueD, sizeof(kDummyValueD));
        std::memcpy(image.data() + kFilenameSlotRva, &originalFilename,
            sizeof(originalFilename));
        std::memcpy(image.data() + kFirstThunkRva +
            8 * sizeof(ULONG_PTR), &kDummyValueE, sizeof(kDummyValueE));
        std::memcpy(image.data() + kIntSlotRva, &originalInt,
            sizeof(originalInt));
        std::memcpy(image.data() + kFirstThunkRva +
            10 * sizeof(ULONG_PTR), &kDummyValueF, sizeof(kDummyValueF));
        std::memcpy(image.data() + kMarginsSlotRva, &originalMargins,
            sizeof(originalMargins));
        std::memcpy(image.data() + kFirstThunkRva +
            12 * sizeof(ULONG_PTR), &kDummyValueG, sizeof(kDummyValueG));
        std::memcpy(image.data() + kOriginSlotRva, &originalOrigin,
            sizeof(originalOrigin));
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

    FARPROC stateProc = GetProcAddress(hooks, "Wrp81GetThemeProbeState");
    FARPROC resetProc = GetProcAddress(hooks, "Wrp81ResetThemeProbeState");
    FARPROC installProc = GetProcAddress(hooks, "Wrp81InstallThemeProbe");
    if (stateProc == nullptr || resetProc == nullptr || installProc == nullptr) {
        return Fail("missing theme probe exports");
    }

    StateFn state = nullptr;
    ResetFn reset = nullptr;
    InstallFn install = nullptr;
    std::memcpy(&state, &stateProc, sizeof(state));
    std::memcpy(&reset, &resetProc, sizeof(reset));
    std::memcpy(&install, &installProc, sizeof(install));

    HMODULE fixture = nullptr;
    HANDLE fixtureFile = INVALID_HANDLE_VALUE;
    HANDLE fixtureMapping = nullptr;
    if (!MakeFakeThemeModule(&fixture, &fixtureFile, &fixtureMapping, true)) {
        return Fail("create writable synthetic UxTheme fixture");
    }

    ULONG_PTR* openSlot = SlotAt(fixture, kOpenSlotRva);
    ULONG_PTR* partSizeSlot = SlotAt(fixture, kPartSizeSlotRva);
    ULONG_PTR* partDefinedSlot = SlotAt(fixture, kPartDefinedSlotRva);
    ULONG_PTR* filenameSlot = SlotAt(fixture, kFilenameSlotRva);
    ULONG_PTR* intSlot = SlotAt(fixture, kIntSlotRva);
    ULONG_PTR* marginsSlot = SlotAt(fixture, kMarginsSlotRva);
    ULONG_PTR* originSlot = SlotAt(fixture, kOriginSlotRva);
    ULONG_PTR* dummySlotA = SlotAt(fixture, kFirstThunkRva);
    ULONG_PTR* dummySlotB = SlotAt(fixture,
        kFirstThunkRva + 2 * sizeof(ULONG_PTR));
    ULONG_PTR* dummySlotC = SlotAt(fixture,
        kFirstThunkRva + 4 * sizeof(ULONG_PTR));
    ULONG_PTR* dummySlotD = SlotAt(fixture,
        kFirstThunkRva + 6 * sizeof(ULONG_PTR));
    ULONG_PTR* dummySlotE = SlotAt(fixture,
        kFirstThunkRva + 8 * sizeof(ULONG_PTR));
    ULONG_PTR* dummySlotF = SlotAt(fixture,
        kFirstThunkRva + 10 * sizeof(ULONG_PTR));
    ULONG_PTR* dummySlotG = SlotAt(fixture,
        kFirstThunkRva + 12 * sizeof(ULONG_PTR));
    const ULONG_PTR originalOpenSlot = *openSlot;
    const ULONG_PTR originalPartSizeSlot = *partSizeSlot;
    const ULONG_PTR originalPartDefinedSlot = *partDefinedSlot;
    const ULONG_PTR originalFilenameSlot = *filenameSlot;
    const ULONG_PTR originalIntSlot = *intSlot;
    const ULONG_PTR originalMarginsSlot = *marginsSlot;
    const ULONG_PTR originalOriginSlot = *originSlot;

    reset();
    if (state() != 0) {
        return Fail("reset did not clear theme probe state");
    }
    const LONG_PTR installLogStart = LogSize();
    const BOOL installed = install(fixture);
    const LONG installedState = state();
    const ULONG_PTR hookedOpen = *openSlot;
    const ULONG_PTR hookedPartSize = *partSizeSlot;
    const ULONG_PTR hookedPartDefined = *partDefinedSlot;
    const ULONG_PTR hookedFilename = *filenameSlot;
    const ULONG_PTR hookedInt = *intSlot;
    const ULONG_PTR hookedMargins = *marginsSlot;
    const ULONG_PTR hookedOrigin = *originSlot;
    std::printf("INSTALL first=%d state=%ld open_inside=%d part_size_inside=%d "
        "part_defined_inside=%d filename_inside=%d int_inside=%d "
        "margins_inside=%d origin_inside=%d\n",
        static_cast<int>(installed), static_cast<long>(installedState),
        AddressInsideModule(reinterpret_cast<void*>(hookedOpen), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedPartSize), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedPartDefined), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedFilename), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedInt), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedMargins), hooks) ? 1 : 0,
        AddressInsideModule(reinterpret_cast<void*>(hookedOrigin), hooks) ? 1 : 0);
    if (!LogContainsSince(installLogStart,
            "wrp81: theme probe installed open=1 partSize=1 partDefined=1 "
            "filename=1 int=1 margins=1 origin=1 state=0xFF")) {
        return Fail("install summary did not match the specified line shape");
    }
    if (installed == FALSE || installedState != 0xFF ||
        hookedOpen == originalOpenSlot ||
        hookedPartSize == originalPartSizeSlot ||
        hookedPartDefined == originalPartDefinedSlot ||
        hookedFilename == originalFilenameSlot ||
        hookedInt == originalIntSlot ||
        hookedMargins == originalMarginsSlot ||
        hookedOrigin == originalOriginSlot ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedOpen), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedPartSize), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedPartDefined), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedFilename), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedInt), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedMargins), hooks) ||
        !AddressInsideModule(reinterpret_cast<void*>(hookedOrigin), hooks)) {
        return Fail("installer did not patch all seven matched slots");
    }
    if (*dummySlotA != kDummyValueA || *dummySlotB != kDummyValueB ||
        *dummySlotC != kDummyValueC || *dummySlotD != kDummyValueD ||
        *dummySlotE != kDummyValueE || *dummySlotF != kDummyValueF ||
        *dummySlotG != kDummyValueG) {
        return Fail("installer changed non-target IAT slots");
    }

    const BOOL reinstalled = install(fixture);
    const LONG reinstalledState = state();
    std::printf("INSTALL repeat=%d state=%ld slots_stable=%d\n",
        static_cast<int>(reinstalled), static_cast<long>(reinstalledState),
        (*openSlot == hookedOpen && *partSizeSlot == hookedPartSize &&
            *partDefinedSlot == hookedPartDefined &&
            *filenameSlot == hookedFilename && *intSlot == hookedInt &&
            *marginsSlot == hookedMargins &&
            *originSlot == hookedOrigin) ? 1 : 0);
    if (reinstalled != TRUE || reinstalledState != 0xFF ||
        *openSlot != hookedOpen || *partSizeSlot != hookedPartSize ||
        *partDefinedSlot != hookedPartDefined ||
        *filenameSlot != hookedFilename || *intSlot != hookedInt ||
        *marginsSlot != hookedMargins || *originSlot != hookedOrigin) {
        return Fail("repeat install re-patched slots or changed state");
    }

    OpenThemeDataFn hookedOpenThemeData = nullptr;
    GetThemePartSizeFn hookedGetThemePartSize = nullptr;
    IsThemePartDefinedFn hookedIsThemePartDefined = nullptr;
    GetThemeFilenameFn hookedGetThemeFilename = nullptr;
    GetThemeIntFn hookedGetThemeInt = nullptr;
    GetThemeMarginsFn hookedGetThemeMargins = nullptr;
    GetThemePropertyOriginFn hookedGetThemePropertyOrigin = nullptr;
    std::memcpy(&hookedOpenThemeData, &hookedOpen, sizeof(hookedOpenThemeData));
    std::memcpy(&hookedGetThemePartSize, &hookedPartSize,
        sizeof(hookedGetThemePartSize));
    std::memcpy(&hookedIsThemePartDefined, &hookedPartDefined,
        sizeof(hookedIsThemePartDefined));
    std::memcpy(&hookedGetThemeFilename, &hookedFilename,
        sizeof(hookedGetThemeFilename));
    std::memcpy(&hookedGetThemeInt, &hookedInt, sizeof(hookedGetThemeInt));
    std::memcpy(&hookedGetThemeMargins, &hookedMargins,
        sizeof(hookedGetThemeMargins));
    std::memcpy(&hookedGetThemePropertyOrigin, &hookedOrigin,
        sizeof(hookedGetThemePropertyOrigin));

    const HWND hwnd = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(0x1234));
    const wchar_t* classList = L"TaskBand2";
    const LONG_PTR openLogStart = LogSize();
    const HANDLE openRet = hookedOpenThemeData(hwnd, classList);
    const DWORD openErr = GetLastError();
    std::printf("FORWARD_OPEN ret=%p err=%lu calls=%lu\n",
        openRet, static_cast<unsigned long>(openErr),
        static_cast<unsigned long>(g_forwardedOpen.count));
    if (openRet != reinterpret_cast<HANDLE>(
            static_cast<ULONG_PTR>(0x1111222233334444ULL)) ||
        openErr != ERROR_ACCESS_DENIED || g_forwardedOpen.count != 1 ||
        g_forwardedOpen.hwnd != hwnd ||
        g_forwardedOpen.classList != classList) {
        return Fail("OpenThemeData hook changed arguments, return or error");
    }
    if (!LogContainsSince(openLogStart,
            "wrp81: theme OpenThemeData hwnd=0x1234 class=\"TaskBand2\" "
            "ret=0x1111222233334444 err=5")) {
        return Fail("OpenThemeData hook log omitted required fields");
    }

    const HANDLE theme = reinterpret_cast<HANDLE>(
        static_cast<ULONG_PTR>(0x5678));
    const HDC hdc = reinterpret_cast<HDC>(static_cast<ULONG_PTR>(0x9ABC));
    RECT rect = {1, 2, 3, 4};
    SIZE size = {};
    const LONG_PTR partSizeLogStart = LogSize();
    const HRESULT partSizeHr = hookedGetThemePartSize(theme, hdc, 7, 3, &rect,
        1, &size);
    const DWORD partSizeErr = GetLastError();
    std::printf("FORWARD_PART_SIZE hr=0x%08lX cx=%ld cy=%ld err=%lu calls=%lu\n",
        static_cast<unsigned long>(partSizeHr),
        static_cast<long>(size.cx), static_cast<long>(size.cy),
        static_cast<unsigned long>(partSizeErr),
        static_cast<unsigned long>(g_forwardedPartSize.count));
    if (partSizeHr != S_OK || size.cx != 70 || size.cy != 38 ||
        partSizeErr != ERROR_INVALID_PARAMETER ||
        g_forwardedPartSize.count != 1 ||
        g_forwardedPartSize.theme != theme || g_forwardedPartSize.hdc != hdc ||
        g_forwardedPartSize.part != 7 || g_forwardedPartSize.state != 3 ||
        g_forwardedPartSize.rect != &rect ||
        g_forwardedPartSize.sizeType != 1 ||
        g_forwardedPartSize.size != &size) {
        return Fail("GetThemePartSize hook changed arguments, result or error");
    }
    if (!LogContainsSince(partSizeLogStart,
            "wrp81: theme GetThemePartSize theme=0x5678 hdc=0x9ABC part=7 "
            "state=3 sizeType=1 hr=0x00000000 cx=70 cy=38 err=87")) {
        return Fail("GetThemePartSize hook log omitted required fields");
    }
    if (LogContainsSince(partSizeLogStart, "wrp81: theme part13 diag")) {
        return Fail("non-1x1 part size emitted a part13 diagnostic");
    }

    const LONG_PTR partDefinedLogStart = LogSize();
    const BOOL partDefinedRet = hookedIsThemePartDefined(theme, 7, 3);
    const DWORD partDefinedErr = GetLastError();
    std::printf("FORWARD_PART_DEFINED ret=%d err=%lu calls=%lu\n",
        static_cast<int>(partDefinedRet),
        static_cast<unsigned long>(partDefinedErr),
        static_cast<unsigned long>(g_forwardedPartDefined.count));
    if (partDefinedRet != TRUE || partDefinedErr != ERROR_FILE_NOT_FOUND ||
        g_forwardedPartDefined.count != 1 ||
        g_forwardedPartDefined.theme != theme ||
        g_forwardedPartDefined.part != 7 ||
        g_forwardedPartDefined.state != 3) {
        return Fail("IsThemePartDefined hook changed arguments, return or error");
    }
    if (!LogContainsSince(partDefinedLogStart,
            "wrp81: theme IsThemePartDefined theme=0x5678 part=7 state=3 "
            "ret=1 err=2")) {
        return Fail("IsThemePartDefined hook log omitted required fields");
    }

    wchar_t filename[260] = {0};
    const LONG_PTR filenameLogStart = LogSize();
    const HRESULT filenameHr = hookedGetThemeFilename(theme, 13, 0, 3001,
        filename, 260);
    const DWORD filenameErr = GetLastError();
    std::printf("FORWARD_PART_FILENAME hr=0x%08lX file=\"%ls\" err=%lu "
        "calls=%lu\n",
        static_cast<unsigned long>(filenameHr), filename,
        static_cast<unsigned long>(filenameErr),
        static_cast<unsigned long>(g_forwardedFilename.count));
    if (filenameHr != S_OK || std::wcscmp(filename, L"1121") != 0 ||
        filenameErr != ERROR_ACCESS_DENIED ||
        g_forwardedFilename.count != 1 ||
        g_forwardedFilename.theme != theme ||
        g_forwardedFilename.part != 13 || g_forwardedFilename.state != 0 ||
        g_forwardedFilename.prop != 3001 ||
        g_forwardedFilename.file != filename ||
        g_forwardedFilename.maxChars != 260) {
        return Fail("GetThemeFilename hook changed arguments, return or error");
    }
    if (!LogContainsSince(filenameLogStart,
            "wrp81: theme GetThemeFilename theme=0x5678 part=13 state=0 "
            "prop=3001 hr=0x00000000 file=\"1121\" err=5")) {
        return Fail("GetThemeFilename hook log omitted required fields");
    }

    int imageCount = -1;
    const LONG_PTR intLogStart = LogSize();
    const HRESULT intHr = hookedGetThemeInt(theme, 13, 0, 2401, &imageCount);
    const DWORD intErr = GetLastError();
    std::printf("FORWARD_PART_INT hr=0x%08lX value=%d err=%lu calls=%lu\n",
        static_cast<unsigned long>(intHr), imageCount,
        static_cast<unsigned long>(intErr),
        static_cast<unsigned long>(g_forwardedInt.count));
    if (intHr != S_OK || imageCount != 3 ||
        intErr != ERROR_FILE_NOT_FOUND || g_forwardedInt.count != 1 ||
        g_forwardedInt.theme != theme || g_forwardedInt.part != 13 ||
        g_forwardedInt.state != 0 || g_forwardedInt.prop != 2401 ||
        g_forwardedInt.value != &imageCount) {
        return Fail("GetThemeInt hook changed arguments, return or error");
    }
    if (!LogContainsSince(intLogStart,
            "wrp81: theme GetThemeInt theme=0x5678 part=13 state=0 prop=2401 "
            "hr=0x00000000 value=3 err=2")) {
        return Fail("GetThemeInt hook log omitted required fields");
    }

    RECT marginsRect = {5, 6, 7, 8};
    FakeMargins margins = {};
    const LONG_PTR marginsLogStart = LogSize();
    const HRESULT marginsHr = hookedGetThemeMargins(theme, hdc, 13, 0, 3601,
        &marginsRect, &margins);
    const DWORD marginsErr = GetLastError();
    std::printf("FORWARD_PART_MARGINS hr=0x%08lX l=%d t=%d r=%d b=%d err=%lu "
        "calls=%lu\n",
        static_cast<unsigned long>(marginsHr), margins.cxLeftWidth,
        margins.cyTopHeight, margins.cxRightWidth, margins.cyBottomHeight,
        static_cast<unsigned long>(marginsErr),
        static_cast<unsigned long>(g_forwardedMargins.count));
    if (marginsHr != S_OK || margins.cxLeftWidth != 7 ||
        margins.cxRightWidth != 4 || margins.cyTopHeight != 0 ||
        margins.cyBottomHeight != 35 ||
        marginsErr != ERROR_INVALID_PARAMETER ||
        g_forwardedMargins.count != 1 || g_forwardedMargins.theme != theme ||
        g_forwardedMargins.hdc != hdc || g_forwardedMargins.part != 13 ||
        g_forwardedMargins.state != 0 || g_forwardedMargins.prop != 3601 ||
        g_forwardedMargins.rect != &marginsRect ||
        g_forwardedMargins.margins != &margins) {
        return Fail("GetThemeMargins hook changed arguments, return or error");
    }
    if (!LogContainsSince(marginsLogStart,
            "wrp81: theme GetThemeMargins theme=0x5678 hdc=0x9ABC part=13 "
            "state=0 prop=3601 hr=0x00000000 l=7 t=0 r=4 b=35 err=87")) {
        return Fail("GetThemeMargins hook log omitted required fields");
    }

    int origin = -1;
    const LONG_PTR originLogStart = LogSize();
    const HRESULT originHr = hookedGetThemePropertyOrigin(theme, 13, 0, 3001,
        &origin);
    const DWORD originErr = GetLastError();
    std::printf("FORWARD_PART_ORIGIN hr=0x%08lX origin=%d err=%lu calls=%lu\n",
        static_cast<unsigned long>(originHr), origin,
        static_cast<unsigned long>(originErr),
        static_cast<unsigned long>(g_forwardedOrigin.count));
    if (originHr != S_OK || origin != 2 ||
        originErr != ERROR_MOD_NOT_FOUND || g_forwardedOrigin.count != 1 ||
        g_forwardedOrigin.theme != theme || g_forwardedOrigin.part != 13 ||
        g_forwardedOrigin.state != 0 || g_forwardedOrigin.prop != 3001 ||
        g_forwardedOrigin.origin != &origin) {
        return Fail("GetThemePropertyOrigin hook changed arguments, return or "
            "error");
    }
    if (!LogContainsSince(originLogStart,
            "wrp81: theme GetThemePropertyOrigin theme=0x5678 part=13 "
            "state=0 prop=3001 hr=0x00000000 origin=2 err=126")) {
        return Fail("GetThemePropertyOrigin hook log omitted required fields");
    }

    SIZE tinySize = {};
    const LONG_PTR diagLogStart = LogSize();
    const HRESULT tinyHr = hookedGetThemePartSize(theme, nullptr, 13, 0,
        nullptr, 1, &tinySize);
    const DWORD tinyErr = GetLastError();
    std::printf("FORWARD_PART13_DIAG hr=0x%08lX cx=%ld cy=%ld err=%lu "
        "defined_calls=%lu file_calls=%lu int_calls=%lu margins_calls=%lu "
        "origin_calls=%lu\n",
        static_cast<unsigned long>(tinyHr),
        static_cast<long>(tinySize.cx), static_cast<long>(tinySize.cy),
        static_cast<unsigned long>(tinyErr),
        static_cast<unsigned long>(g_forwardedPartDefined.count),
        static_cast<unsigned long>(g_forwardedFilename.count),
        static_cast<unsigned long>(g_forwardedInt.count),
        static_cast<unsigned long>(g_forwardedMargins.count),
        static_cast<unsigned long>(g_forwardedOrigin.count));
    if (tinyHr != S_OK || tinySize.cx != 1 || tinySize.cy != 1 ||
        tinyErr != ERROR_INVALID_PARAMETER ||
        g_forwardedPartSize.count != 2 ||
        g_forwardedPartDefined.count != 2 ||
        g_forwardedFilename.count != 2 || g_forwardedInt.count != 2 ||
        g_forwardedMargins.count != 2 || g_forwardedOrigin.count != 2) {
        return Fail("1x1 part 13 size did not drive one real-pointer query");
    }
    if (g_forwardedPartDefined.part != 13 ||
        g_forwardedPartDefined.state != 0 ||
        g_forwardedFilename.part != 13 || g_forwardedFilename.prop != 3001 ||
        g_forwardedInt.part != 13 || g_forwardedInt.prop != 2401 ||
        g_forwardedMargins.part != 13 ||
        g_forwardedMargins.prop != 3601 ||
        g_forwardedOrigin.part != 13 || g_forwardedOrigin.prop != 3001) {
        return Fail("part13 diagnostic queried the wrong part or property");
    }
    if (!LogContainsSince(diagLogStart,
            "wrp81: theme part13 diag theme=0x5678 defined=1 file=\"1121\" "
            "count=3 margins=7,0,4,35 origin=2")) {
        return Fail("part13 diagnostic log omitted required fields");
    }

    SIZE laterSize = {};
    const LONG_PTR laterLogStart = LogSize();
    const HRESULT laterHr = hookedGetThemePartSize(theme, hdc, 7, 3, &rect, 1,
        &laterSize);
    if (laterHr != S_OK ||
        GetLastError() != ERROR_INVALID_PARAMETER ||
        laterSize.cx != 70 || laterSize.cy != 38) {
        return Fail("post-diagnostic part size call changed behaviour");
    }
    if (LogContainsSince(laterLogStart, "wrp81: theme part13 diag")) {
        return Fail("diagnostic repeated for a non-1x1 part size");
    }

    HMODULE emptyFixture = nullptr;
    HANDLE emptyFixtureFile = INVALID_HANDLE_VALUE;
    HANDLE emptyFixtureMapping = nullptr;
    if (!MakeFakeThemeModule(&emptyFixture, &emptyFixtureFile,
            &emptyFixtureMapping, false)) {
        return Fail("create writable no-target UxTheme import fixture");
    }
    const BOOL noOpInstall = install(emptyFixture);
    const LONG noOpState = state();
    std::printf("INSTALL no_target=%d state=%ld slots_still_hooked=%d\n",
        static_cast<int>(noOpInstall), static_cast<long>(noOpState),
        (*openSlot == hookedOpen && *partSizeSlot == hookedPartSize &&
            *partDefinedSlot == hookedPartDefined &&
            *filenameSlot == hookedFilename && *intSlot == hookedInt &&
            *marginsSlot == hookedMargins &&
            *originSlot == hookedOrigin) ? 1 : 0);
    if (noOpInstall != FALSE || noOpState != 0xFF ||
        *openSlot != hookedOpen || *partSizeSlot != hookedPartSize ||
        *partDefinedSlot != hookedPartDefined ||
        *filenameSlot != hookedFilename || *intSlot != hookedInt ||
        *marginsSlot != hookedMargins || *originSlot != hookedOrigin ||
        *dummySlotA != kDummyValueA || *dummySlotB != kDummyValueB ||
        *dummySlotC != kDummyValueC || *dummySlotD != kDummyValueD ||
        *dummySlotE != kDummyValueE || *dummySlotF != kDummyValueF ||
        *dummySlotG != kDummyValueG) {
        return Fail("no-target install changed existing hooks or state");
    }

    UnmapViewOfFile(emptyFixture);
    CloseHandle(emptyFixtureMapping);
    CloseHandle(emptyFixtureFile);
    DeleteFileA(kEmptyModulePath);

    if (!WriteSlot(openSlot, originalOpenSlot) ||
        !WriteSlot(partSizeSlot, originalPartSizeSlot) ||
        !WriteSlot(partDefinedSlot, originalPartDefinedSlot) ||
        !WriteSlot(filenameSlot, originalFilenameSlot) ||
        !WriteSlot(intSlot, originalIntSlot) ||
        !WriteSlot(marginsSlot, originalMarginsSlot) ||
        !WriteSlot(originSlot, originalOriginSlot)) {
        return Fail("restore fixture slots before terminal-failure test");
    }
    reset();
    char* dllName = reinterpret_cast<char*>(fixture) + kDllNameRva;
    dllName[5] = 'X'; // UxTheme.dll -> UxThemX.dll, so the name match must fail.
    const BOOL badInstall = install(fixture);
    const LONG badState = state();
    std::printf("INSTALL bad=%d state=%ld slots_unchanged=%d\n",
        static_cast<int>(badInstall), static_cast<long>(badState),
        (*openSlot == originalOpenSlot &&
            *partSizeSlot == originalPartSizeSlot &&
            *partDefinedSlot == originalPartDefinedSlot &&
            *filenameSlot == originalFilenameSlot &&
            *intSlot == originalIntSlot &&
            *marginsSlot == originalMarginsSlot &&
            *originSlot == originalOriginSlot) ? 1 : 0);
    if (badInstall != FALSE || badState != 0 ||
        *openSlot != originalOpenSlot ||
        *partSizeSlot != originalPartSizeSlot ||
        *partDefinedSlot != originalPartDefinedSlot ||
        *filenameSlot != originalFilenameSlot ||
        *intSlot != originalIntSlot ||
        *marginsSlot != originalMarginsSlot ||
        *originSlot != originalOriginSlot) {
        return Fail("failed install changed slots or left a stale state");
    }

    UnmapViewOfFile(fixture);
    CloseHandle(fixtureMapping);
    CloseHandle(fixtureFile);
    DeleteFileA(kFakeModulePath);
    FreeLibrary(hooks);
    std::printf("THEME_PROBE_TEST_EXIT=0\n");
    return 0;
}
