// TDD test for the log-only AppFrame boundary probe.
//
// RED: wrp81.dll does not export Wrp81FormatAppFrameBoundaryDiagnostic.
// GREEN: formatter, patch builders, near-stub builder, state helpers and the
// signature-gated installer all satisfy the pinned contract, and a wrong
// pinned byte leaves the synthetic image untouched.

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

struct Wrp81AppFrameBoundarySnapshot {
    ULONG_PTR siteRva;
    ULONG_PTR thisPtr;
    ULONG_PTR arg2;
    ULONG_PTR arg3;
    ULONG_PTR vtable;
    ULONG_PTR targetFn;
    LONG hr;
    char name[64];
};

static_assert(sizeof(ULONG_PTR) == 8, "AppFrame boundary snapshot is x64-only");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, siteRva) == 0, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, thisPtr) == 8, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, arg2) == 16, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, arg3) == 24, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, vtable) == 32, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, targetFn) == 40, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, hr) == 48, "layout");
static_assert(offsetof(Wrp81AppFrameBoundarySnapshot, name) == 52, "layout");
static_assert(sizeof(Wrp81AppFrameBoundarySnapshot) == 120, "layout");

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("APPFRAME_BOUNDARY_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const char* haystack, const char* needle)
{
    return std::strstr(haystack, needle) != nullptr;
}

bool CheckRel32(const BYTE replacement[], ULONG_PTR callSite,
    ULONG_PTR stub, const char* what)
{
    INT32 rel32 = 0;
    std::memcpy(&rel32, replacement + 1, sizeof(rel32));
    const ULONG_PTR landing = callSite + 5ULL + static_cast<INT64>(rel32);
    if (landing != stub) {
        std::printf("FAIL: %s rel32=0x%08lX landing=0x%p expected=0x%p\n",
            what, static_cast<unsigned long>(static_cast<UINT32>(rel32)),
            reinterpret_cast<void*>(landing), reinterpret_cast<void*>(stub));
        return false;
    }
    return true;
}

constexpr char kFakeModulePath[] = ".\\wrp81_fake_appframe_boundary.bin";
constexpr DWORD kFakeImageSize = 0x400000;

static const BYTE kFactoryExpected[6] = {0xFF, 0x15, 0xEB, 0xA9, 0x18, 0x00};
static const BYTE kNested159Expected[6] = {0xFF, 0x15, 0x06, 0xE8, 0x34, 0x00};
static const BYTE kNested160Expected[5] = {0xE8, 0x43, 0xFC, 0xFF, 0xFF};
static const BYTE kGetFrameExpected[6] = {0xFF, 0x15, 0x9F, 0xA9, 0x18, 0x00};
static const BYTE kGetFrameWindowExpected[6] =
    {0xFF, 0x15, 0x7A, 0xA9, 0x18, 0x00};
static const BYTE kSetShellCloakExpected[6] =
    {0xFF, 0x15, 0xD9, 0xA8, 0x18, 0x00};
static const BYTE kSetShellCloakWrong[6] =
    {0x90, 0x15, 0xD9, 0xA8, 0x18, 0x00};

struct SiteCheck {
    ULONG_PTR rva;
    const BYTE* bytes;
    size_t length;
};

static const SiteCheck kAllSitesWrong[] = {
    {0x3B8607, kFactoryExpected, sizeof(kFactoryExpected)},
    {0x1F47EC, kNested159Expected, sizeof(kNested159Expected)},
    {0x1F4844, kNested160Expected, sizeof(kNested160Expected)},
    {0x3B8653, kGetFrameExpected, sizeof(kGetFrameExpected)},
    {0x3B8678, kGetFrameWindowExpected, sizeof(kGetFrameWindowExpected)},
    {0x3B8719, kSetShellCloakWrong, sizeof(kSetShellCloakWrong)},
};

static const SiteCheck kAllSitesCorrect[] = {
    {0x3B8607, kFactoryExpected, sizeof(kFactoryExpected)},
    {0x1F47EC, kNested159Expected, sizeof(kNested159Expected)},
    {0x1F4844, kNested160Expected, sizeof(kNested160Expected)},
    {0x3B8653, kGetFrameExpected, sizeof(kGetFrameExpected)},
    {0x3B8678, kGetFrameWindowExpected, sizeof(kGetFrameWindowExpected)},
    {0x3B8719, kSetShellCloakExpected, sizeof(kSetShellCloakExpected)},
};

bool SiteMatches(HMODULE module, const SiteCheck& site)
{
    return std::memcmp(reinterpret_cast<const BYTE*>(module) + site.rva,
        site.bytes, site.length) == 0;
}

bool SitePatched(HMODULE module, const SiteCheck& site)
{
    const BYTE* bytes = reinterpret_cast<const BYTE*>(module) + site.rva;
    return bytes[0] == 0xE8 && (site.length != 6 || bytes[5] == 0x90);
}

bool MakeWritableFakeModule(HMODULE* module, HANDLE* file, HANDLE* mapping,
    bool wrongSignature)
{
    *file = CreateFileA(kFakeModulePath, GENERIC_READ | GENERIC_WRITE, 0,
        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (*file == INVALID_HANDLE_VALUE) {
        return false;
    }
    std::vector<BYTE> image(kFakeImageSize, 0);
    image[0] = 'M';
    image[1] = 'Z';
    const DWORD peOffset = 0x80;
    std::memcpy(image.data() + 0x3C, &peOffset, sizeof(peOffset));
    std::memcpy(image.data() + peOffset, "PE\0\0", 4);
    const DWORD sizeOfImage = kFakeImageSize;
    std::memcpy(image.data() + peOffset + 4 + 20 + 56, &sizeOfImage,
        sizeof(sizeOfImage));
    const SiteCheck* sites = wrongSignature ? kAllSitesWrong : kAllSitesCorrect;
    const size_t siteCount = wrongSignature
        ? sizeof(kAllSitesWrong) / sizeof(kAllSitesWrong[0])
        : sizeof(kAllSitesCorrect) / sizeof(kAllSitesCorrect[0]);
    for (size_t i = 0; i < siteCount; ++i) {
        const SiteCheck& site = sites[i];
        std::memcpy(image.data() + site.rva, site.bytes, site.length);
    }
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

    FARPROC formatterProc = GetProcAddress(hooks,
        "Wrp81FormatAppFrameBoundaryDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatAppFrameBoundaryDiagnostic export");
    }
    FARPROC indirectBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildAppFrameIndirect6Patch");
    if (indirectBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildAppFrameIndirect6Patch export");
    }
    FARPROC directBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildAppFrameDirect5Patch");
    if (directBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildAppFrameDirect5Patch export");
    }
    FARPROC stubBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildAppFrameNearStub");
    if (stubBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildAppFrameNearStub export");
    }
    FARPROC stateProc = GetProcAddress(hooks,
        "Wrp81GetAppFrameBoundaryProbeState");
    if (stateProc == nullptr) {
        return Fail("missing Wrp81GetAppFrameBoundaryProbeState export");
    }
    FARPROC resetProc = GetProcAddress(hooks,
        "Wrp81ResetAppFrameBoundaryProbeState");
    if (resetProc == nullptr) {
        return Fail("missing Wrp81ResetAppFrameBoundaryProbeState export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81InstallAppFrameBoundaryProbe");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81InstallAppFrameBoundaryProbe export");
    }
    std::printf("APPFRAME_BOUNDARY_EXPORT_OK=1\n");

    using FormatterFn = size_t (WINAPI *)(
        const Wrp81AppFrameBoundarySnapshot*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    Wrp81AppFrameBoundarySnapshot snapshot = {};
    snapshot.siteRva = 0x3B8607;
    snapshot.thisPtr = 0x00000000035DA2C0ULL;
    snapshot.arg2 = 0x00000000025FF860ULL;
    snapshot.arg3 = 0x0000000000000001ULL;
    snapshot.vtable = 0x00007FFADCCFB0B0ULL;
    snapshot.targetFn = 0x00007FFADB0F47B0ULL;
    snapshot.hr = static_cast<LONG>(0x80070005L);
    std::memcpy(snapshot.name, "CreateFrameWithWrapper",
        sizeof("CreateFrameWithWrapper"));

    char line[1024] = {0};
    const size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("APPFRAME_FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter length");
    }
    for (const char* needle : {
            "site=twinui.pcshell.dll+0x3B8607",
            "name=CreateFrameWithWrapper",
            "this=0x00000000035DA2C0",
            "arg2=0x00000000025FF860",
            "vtable=0x00007FFADCCFB0B0",
            "target=0x00007FFADB0F47B0",
            "-> hr=0x80070005"}) {
        if (!Contains(line, needle)) {
            char what[768] = {0};
            std::snprintf(what, sizeof(what), "formatter missing %s", needle);
            return Fail(what);
        }
    }

    static const struct { ULONG_PTR rva; const char* name; } kPhases[] = {
        {0x3B8653, "name=GetFrame"},
        {0x3B8678, "name=GetFrameWindow"},
        {0x3B8719, "name=SetShellCloak"},
        {0x1F47EC, "name=nested159"},
        {0x1F4844, "name=nested160"},
    };
    for (const auto& phase : kPhases) {
        snapshot.siteRva = phase.rva;
        const char* name = phase.name + 5;
        std::memset(snapshot.name, 0, sizeof(snapshot.name));
        std::memcpy(snapshot.name, name, std::strlen(name) + 1);
        char phaseLine[1024] = {0};
        formatter(&snapshot, phaseLine, sizeof(phaseLine));
        if (!Contains(phaseLine, phase.name)) {
            char what[768] = {0};
            std::snprintf(what, sizeof(what),
                "formatter phase rva=0x%llX want=%s line=%s",
                static_cast<unsigned long long>(phase.rva), phase.name,
                phaseLine);
            return Fail(what);
        }
    }

    using BuilderFn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*);
    BuilderFn indirectBuilder = nullptr;
    std::memcpy(&indirectBuilder, &indirectBuilderProc,
        sizeof(indirectBuilder));
    BuilderFn directBuilder = nullptr;
    std::memcpy(&directBuilder, &directBuilderProc, sizeof(directBuilder));

    const ULONG_PTR stub = 0x1803A0000ULL;
    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    indirectBuilder(0x1803B8607ULL, stub, expected, replacement);
    if (std::memcmp(expected, kFactoryExpected,
            sizeof(kFactoryExpected)) != 0) {
        return Fail("indirect6 builder expected bytes");
    }
    if (replacement[0] != 0xE8 || replacement[5] != 0x90 ||
        !CheckRel32(replacement, 0x1803B8607ULL, stub,
            "indirect6 builder")) {
        return Fail("indirect6 builder replacement");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    directBuilder(0x1801F4844ULL, stub, expected, replacement);
    if (std::memcmp(expected, kNested160Expected,
            sizeof(kNested160Expected)) != 0) {
        return Fail("direct5 builder expected bytes");
    }
    if (replacement[0] != 0xE8 ||
        !CheckRel32(replacement, 0x1801F4844ULL, stub, "direct5 builder")) {
        return Fail("direct5 builder replacement");
    }

    using StubFn = void (WINAPI *)(ULONG_PTR, BYTE*);
    StubFn stubBuilder = nullptr;
    std::memcpy(&stubBuilder, &stubBuilderProc, sizeof(stubBuilder));
    const ULONG_PTR hook = 0x180012345ULL;
    BYTE stubBytes[14] = {0};
    stubBuilder(hook, stubBytes);
    static const BYTE kJumpPrefix[6] =
        {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    if (std::memcmp(stubBytes, kJumpPrefix, sizeof(kJumpPrefix)) != 0) {
        return Fail("near stub jump prefix");
    }
    ULONG_PTR encoded = 0;
    std::memcpy(&encoded, stubBytes + 6, sizeof(encoded));
    if (encoded != hook) {
        return Fail("near stub hook address");
    }

    using StateFn = LONG (WINAPI *)();
    StateFn state = nullptr;
    std::memcpy(&state, &stateProc, sizeof(state));
    using ResetFn = void (WINAPI *)();
    ResetFn reset = nullptr;
    std::memcpy(&reset, &resetProc, sizeof(reset));
    using InstallFn = BOOL (WINAPI *)(HMODULE);
    InstallFn installer = nullptr;
    std::memcpy(&installer, &installerProc, sizeof(installer));

    reset();
    if (state() != 0) {
        return Fail("reset did not clear AppFrame probe state");
    }

    HANDLE fakeFile = INVALID_HANDLE_VALUE;
    HANDLE fakeMapping = nullptr;
    HMODULE fakeModule = nullptr;
    if (!MakeWritableFakeModule(&fakeModule, &fakeFile, &fakeMapping, true)) {
        return Fail("create writable fake twinui pcshell module");
    }

    const BOOL installResult = installer(fakeModule);
    bool allSitesUnchanged = true;
    for (const auto& site : kAllSitesWrong) {
        if (!SiteMatches(fakeModule, site)) {
            allSitesUnchanged = false;
        }
    }
    const LONG failedState = state();
    std::printf("APPFRAME_INSTALL=%ld STATE=%ld ALL_SITES_UNCHANGED=%d\n",
        static_cast<long>(installResult), static_cast<long>(failedState),
        allSitesUnchanged ? 1 : 0);

    UnmapViewOfFile(fakeModule);
    CloseHandle(fakeMapping);
    CloseHandle(fakeFile);
    DeleteFileA(kFakeModulePath);

    if (installResult != FALSE) {
        return Fail("installer accepted one wrong signature");
    }
    if (failedState != 3) {
        return Fail("installer state after signature mismatch");
    }
    if (!allSitesUnchanged) {
        return Fail("signature mismatch wrote at least one site");
    }

    reset();
    if (state() != 0) {
        return Fail("reset did not clear AppFrame probe state before accept");
    }
    fakeFile = INVALID_HANDLE_VALUE;
    fakeMapping = nullptr;
    fakeModule = nullptr;
    if (!MakeWritableFakeModule(&fakeModule, &fakeFile, &fakeMapping, false)) {
        return Fail("create correct fake twinui pcshell module");
    }

    const BOOL acceptedResult = installer(fakeModule);
    bool allSitesPatched = true;
    for (const auto& site : kAllSitesCorrect) {
        if (!SitePatched(fakeModule, site)) {
            allSitesPatched = false;
        }
    }
    const LONG acceptedState = state();
    std::printf("APPFRAME_INSTALL_ACCEPT=%ld STATE=%ld ALL_SITES_PATCHED=%d\n",
        static_cast<long>(acceptedResult), static_cast<long>(acceptedState),
        allSitesPatched ? 1 : 0);

    UnmapViewOfFile(fakeModule);
    CloseHandle(fakeMapping);
    CloseHandle(fakeFile);
    DeleteFileA(kFakeModulePath);

    if (acceptedResult == FALSE) {
        return Fail("installer rejected all-correct signatures");
    }
    if (acceptedState != 1) {
        return Fail("installer state after successful install");
    }
    if (!allSitesPatched) {
        return Fail("successful install did not patch every site");
    }

    FreeLibrary(hooks);
    std::printf("APPFRAME_BOUNDARY_TEST_EXIT=0\n");
    return 0;
}
