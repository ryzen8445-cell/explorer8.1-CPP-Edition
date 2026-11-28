// TDD test for the diagnostic-only, log-and-forward probe around eight
// pinned sub-calls in the twinui.pcshell.dll 9c670 chain.
//
// RED: missing Wrp81FormatTwinui9C670SubcallProbeDiagnostic export.
// Partial GREEN: pure helpers exist, installer export is still missing.
// GREEN: all exports exist, every pinned formatter/patch/GIT contract holds,
// and the signature-mismatched fake module is left completely unwritten.
//
// This test never calls a production hook. It calls only pure exports and the
// installer against a synthetic writable image with one deliberately wrong
// pinned byte.

#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

struct Wrp81Twinui9C670SubcallSnapshot {
    ULONG_PTR siteRva;
    ULONG_PTR arg1;
    ULONG_PTR arg2;
    ULONG_PTR arg3;
    ULONG_PTR arg4;
    ULONG_PTR targetFn;
    ULONG_PTR stateBefore;
    ULONG_PTR stateAfter;
    ULONG_PTR detail;
    char module[128];
    ULONG_PTR moduleRva;
    LONG hr;
};

static_assert(sizeof(ULONG_PTR) == 8, "subcall probe snapshot is x64-only");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, siteRva) == 0, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, arg1) == 8, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, arg2) == 16, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, arg3) == 24, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, arg4) == 32, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, targetFn) == 40, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, stateBefore) == 48, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, stateAfter) == 56, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, detail) == 64, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, module) == 72, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, moduleRva) == 200, "layout");
static_assert(offsetof(Wrp81Twinui9C670SubcallSnapshot, hr) == 208, "layout");
static_assert(sizeof(Wrp81Twinui9C670SubcallSnapshot) == 216, "layout");

const GUID kGitClsid = {0x00000323, 0x0000, 0x0000,
    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kGitIid = {0x00000146, 0x0000, 0x0000,
    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("TWINUI_SUBCALL_PROBE_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const char* haystack, const char* needle)
{
    return std::strstr(haystack, needle) != nullptr;
}

bool CheckRel32(const BYTE replacement[6], ULONG_PTR callSite,
    ULONG_PTR stub, const char* what)
{
    INT32 rel32 = 0;
    std::memcpy(&rel32, replacement + 1, sizeof(rel32));
    const ULONG_PTR landing = callSite + 5ULL +
        static_cast<INT64>(rel32);
    if (landing != stub) {
        std::printf("FAIL: %s rel32=0x%08lX landing=0x%p expected=0x%p\n",
            what, static_cast<unsigned long>(static_cast<UINT32>(rel32)),
            reinterpret_cast<void*>(landing), reinterpret_cast<void*>(stub));
        return false;
    }
    return true;
}

constexpr char kFakeModulePath[] =
    ".\\wrp81_fake_twinui_9c670_subcall.bin";
// Must exceed the installer's 0x4E7200 minimum and cover the highest patch
// site; 0x200000 is too small and caused an out-of-bounds fixture crash.
constexpr DWORD kFakeImageSize = 0x500000;

static const BYTE kHelperExpected[5] =
    {0xE8, 0x04, 0xF3, 0xFF, 0xFF};
static const BYTE kPrimary1Expected[6] =
    {0xFF, 0x15, 0xA9, 0x0B, 0x1F, 0x00};
static const BYTE kRecoveryExpected[6] =
    {0xFF, 0x15, 0x88, 0x0B, 0x1F, 0x00};
static const BYTE kPrimaryRetryExpected[6] =
    {0xFF, 0x15, 0x49, 0x0B, 0x1F, 0x00};
static const BYTE kCoCreateExpected[5] =
    {0xE8, 0xEF, 0xA1, 0xBA, 0xFF};
static const BYTE kGit6da0Expected[5] =
    {0xE8, 0xA4, 0xFB, 0xFF, 0xFF};
static const BYTE kGit7394Expected[5] =
    {0xE8, 0x9C, 0x05, 0x00, 0x00};
static const BYTE kGitQiExpected[6] =
    {0xFF, 0x15, 0xE1, 0xC1, 0x05, 0x00};

// The deliberately mismatched first byte is part of the written fixture; the
// installer must refuse before writing it or any other site.
static const BYTE kPrimary1Written[6] =
    {0x90, 0x15, 0xA9, 0x0B, 0x1F, 0x00};

struct SiteCheck {
    ULONG_PTR rva;
    const BYTE* bytes;
    size_t length;
};

static const SiteCheck kAllSitesWritten[] = {
    {0x3530AF, kHelperExpected, sizeof(kHelperExpected)},
    {0x352449, kPrimary1Written, sizeof(kPrimary1Written)},
    {0x35246A, kRecoveryExpected, sizeof(kRecoveryExpected)},
    {0x3524A9, kPrimaryRetryExpected, sizeof(kPrimaryRetryExpected)},
    {0x4E717B, kCoCreateExpected, sizeof(kCoCreateExpected)},
    {0x4E71F7, kGit6da0Expected, sizeof(kGit6da0Expected)},
    {0x4E6DF3, kGit7394Expected, sizeof(kGit7394Expected)},
    {0x4E6E11, kGitQiExpected, sizeof(kGitQiExpected)},
};

bool SiteMatches(HMODULE module, const SiteCheck& site)
{
    return std::memcmp(reinterpret_cast<const BYTE*>(module) + site.rva,
        site.bytes, site.length) == 0;
}

// Writable mapping: if the installer ignored its signature gate, the test
// would observe overwritten sites rather than merely a VirtualProtect error.
bool MakeWritableFakeTwinuiModule(HMODULE* module, HANDLE* file,
    HANDLE* mapping)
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

    std::memcpy(image.data() + 0x3530AF, kHelperExpected,
        sizeof(kHelperExpected));
    std::memcpy(image.data() + 0x352449, kPrimary1Written,
        sizeof(kPrimary1Written));
    std::memcpy(image.data() + 0x35246A, kRecoveryExpected,
        sizeof(kRecoveryExpected));
    std::memcpy(image.data() + 0x3524A9, kPrimaryRetryExpected,
        sizeof(kPrimaryRetryExpected));
    std::memcpy(image.data() + 0x4E717B, kCoCreateExpected,
        sizeof(kCoCreateExpected));
    std::memcpy(image.data() + 0x4E71F7, kGit6da0Expected,
        sizeof(kGit6da0Expected));
    std::memcpy(image.data() + 0x4E6DF3, kGit7394Expected,
        sizeof(kGit7394Expected));
    std::memcpy(image.data() + 0x4E6E11, kGitQiExpected,
        sizeof(kGitQiExpected));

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
        "Wrp81FormatTwinui9C670SubcallProbeDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatTwinui9C670SubcallProbeDiagnostic export");
    }
    FARPROC directBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670SubcallDirect5Patch");
    if (directBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670SubcallDirect5Patch export");
    }
    FARPROC indirectBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670SubcallIndirect6Patch");
    if (indirectBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670SubcallIndirect6Patch export");
    }
    FARPROC nearStubProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670SubcallNearStub");
    if (nearStubProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670SubcallNearStub export");
    }
    FARPROC stateProc = GetProcAddress(hooks,
        "Wrp81GetTwinui9C670SubcallProbeState");
    if (stateProc == nullptr) {
        return Fail("missing Wrp81GetTwinui9C670SubcallProbeState export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81InstallTwinui9C670SubcallProbe");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81InstallTwinui9C670SubcallProbe export");
    }
    FARPROC gitPredicateProc = GetProcAddress(hooks,
        "Wrp81IsPcshellDiagnosticTarget");
    if (gitPredicateProc == nullptr) {
        return Fail("missing Wrp81IsPcshellDiagnosticTarget export");
    }
    FARPROC gitFormatterProc = GetProcAddress(hooks,
        "Wrp81FormatPcshellCoCreateDiagnostic");
    if (gitFormatterProc == nullptr) {
        return Fail("missing Wrp81FormatPcshellCoCreateDiagnostic export");
    }
    std::printf("TWINUI_SUBCALL_EXPORT_OK=1\n");

    using FormatterFn = size_t (WINAPI *)(
        const Wrp81Twinui9C670SubcallSnapshot*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    Wrp81Twinui9C670SubcallSnapshot snapshot = {};
    snapshot.siteRva = 0x352449;
    snapshot.arg1 = 0x1111;
    snapshot.arg2 = 0xFF;
    snapshot.arg3 = 0x11;
    snapshot.arg4 = 0x44;
    snapshot.targetFn = 0x180003000;
    snapshot.stateBefore = 0x11;
    snapshot.stateAfter = 0x22;
    snapshot.detail = 0x5555;
    std::memcpy(snapshot.module, "twinui.pcshell.dll",
        sizeof("twinui.pcshell.dll"));
    snapshot.moduleRva = 0x352449;
    snapshot.hr = static_cast<LONG>(0x8007139Fu);

    char line[1024] = {0};
    const size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("SUBCALL_FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("subcall formatter length");
    }
    if (!Contains(line, "site=twinui.pcshell.dll+0x352449")) {
        return Fail("subcall formatter site");
    }
    if (!Contains(line, "phase=primary1")) {
        return Fail("subcall formatter phase");
    }
    if (!Contains(line, "arg2=0x00000000000000FF")) {
        return Fail("subcall formatter arg2");
    }
    if (!Contains(line, "arg3=0x0000000000000011")) {
        return Fail("subcall formatter arg3");
    }
    if (!Contains(line, "state_before=0x0000000000000011")) {
        return Fail("subcall formatter state_before");
    }
    if (!Contains(line, "state_after=0x0000000000000022")) {
        return Fail("subcall formatter state_after");
    }
    if (!Contains(line, "-> hr=0x8007139F")) {
        return Fail("subcall formatter hr");
    }

    snapshot.siteRva = 0x35246A;
    std::memcpy(snapshot.module, "twinui.dll", sizeof("twinui.dll"));
    snapshot.moduleRva = 0x3E28B0;
    char recoveryLine[1024] = {0};
    const size_t recoveryUsed = formatter(&snapshot, recoveryLine,
        sizeof(recoveryLine));
    std::printf("RECOVERY_FORMATTER_USED=%zu LINE=%s\n", recoveryUsed,
        recoveryLine);
    if (recoveryUsed == 0 || recoveryUsed >= sizeof(recoveryLine)) {
        return Fail("recovery formatter length");
    }
    if (!Contains(recoveryLine, "site=twinui.pcshell.dll+0x35246A")) {
        return Fail("recovery formatter site");
    }
    if (!Contains(recoveryLine, "target_fn=twinui.dll+0x3E28B0")) {
        return Fail("recovery formatter target module");
    }

    std::memcpy(snapshot.module, "twinui.pcshell.dll",
        sizeof("twinui.pcshell.dll"));
    snapshot.moduleRva = 0x299C30;
    char primaryLine[1024] = {0};
    formatter(&snapshot, primaryLine, sizeof(primaryLine));
    if (!Contains(primaryLine, "target_fn=twinui.pcshell.dll+0x299C30")) {
        return Fail("primary formatter target module");
    }

    static const struct { ULONG_PTR rva; const char* phase; } kPhases[] = {
        {0x3530AF, "phase=helper3523b8"},
        {0x352449, "phase=primary1"},
        {0x35246A, "phase=recovery80"},
        {0x3524A9, "phase=primary-retry"},
        {0x4E717B, "phase=cocreate"},
        {0x4E71F7, "phase=git6da0"},
        {0x4E6DF3, "phase=git7394"},
        {0x4E6E11, "phase=git-qi"},
        {0x1234, "phase=unknown"},
    };
    for (const auto& phase : kPhases) {
        snapshot.siteRva = phase.rva;
        char phaseLine[1024] = {0};
        formatter(&snapshot, phaseLine, sizeof(phaseLine));
        if (!Contains(phaseLine, phase.phase)) {
            char what[768] = {0};
            std::snprintf(what, sizeof(what),
                "subcall formatter phase rva=0x%llX want=%s line=%s",
                static_cast<unsigned long long>(phase.rva), phase.phase,
                phaseLine);
            return Fail(what);
        }
    }

    using BuilderFn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*);
    BuilderFn directBuilder = nullptr;
    std::memcpy(&directBuilder, &directBuilderProc, sizeof(directBuilder));
    BuilderFn indirectBuilder = nullptr;
    std::memcpy(&indirectBuilder, &indirectBuilderProc, sizeof(indirectBuilder));

    // The plan text omitted one hex digit; 0x1803A000 is ~6 GB below the
    // pinned call sites and cannot be reached by E8 rel32. The intended near
    // stub address is 0x1803A0000, which is inside signed 32-bit range.
    const ULONG_PTR stub = 0x1803A0000ULL;
    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    directBuilder(0x1803530AFULL, stub, expected, replacement);
    static const BYTE kHelperBuilderExpected[5] =
        {0xE8, 0x04, 0xF3, 0xFF, 0xFF};
    if (std::memcmp(expected, kHelperBuilderExpected,
            sizeof(kHelperBuilderExpected)) != 0) {
        return Fail("direct5 helper expected bytes");
    }
    if (replacement[0] != 0xE8 || !CheckRel32(replacement, 0x1803530AFULL,
            stub, "direct5 helper builder")) {
        return Fail("direct5 helper replacement");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    indirectBuilder(0x180352449ULL, stub, expected, replacement);
    static const BYTE kPrimary1BuilderExpected[6] =
        {0xFF, 0x15, 0xA9, 0x0B, 0x1F, 0x00};
    if (std::memcmp(expected, kPrimary1BuilderExpected,
            sizeof(kPrimary1BuilderExpected)) != 0) {
        return Fail("indirect6 primary1 expected bytes");
    }
    if (replacement[0] != 0xE8 || replacement[5] != 0x90 ||
        !CheckRel32(replacement, 0x180352449ULL, stub,
            "indirect6 primary1 builder")) {
        return Fail("indirect6 primary1 replacement");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    indirectBuilder(0x18035246AULL, stub, expected, replacement);
    static const BYTE kRecoveryBuilderExpected[6] =
        {0xFF, 0x15, 0x88, 0x0B, 0x1F, 0x00};
    if (std::memcmp(expected, kRecoveryBuilderExpected,
            sizeof(kRecoveryBuilderExpected)) != 0) {
        return Fail("indirect6 recovery expected bytes");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    indirectBuilder(0x1803524A9ULL, stub, expected, replacement);
    static const BYTE kPrimaryRetryBuilderExpected[6] =
        {0xFF, 0x15, 0x49, 0x0B, 0x1F, 0x00};
    if (std::memcmp(expected, kPrimaryRetryBuilderExpected,
            sizeof(kPrimaryRetryBuilderExpected)) != 0) {
        return Fail("indirect6 primary-retry expected bytes");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    directBuilder(0x1804E717BULL, stub, expected, replacement);
    static const BYTE kCoCreateBuilderExpected[5] =
        {0xE8, 0xEF, 0xA1, 0xBA, 0xFF};
    if (std::memcmp(expected, kCoCreateBuilderExpected,
            sizeof(kCoCreateBuilderExpected)) != 0) {
        return Fail("direct5 cocreate expected bytes");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    directBuilder(0x1804E71F7ULL, stub, expected, replacement);
    static const BYTE kGit6da0BuilderExpected[5] =
        {0xE8, 0xA4, 0xFB, 0xFF, 0xFF};
    if (std::memcmp(expected, kGit6da0BuilderExpected,
            sizeof(kGit6da0BuilderExpected)) != 0) {
        return Fail("direct5 git6da0 expected bytes");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    directBuilder(0x1804E6DF3ULL, stub, expected, replacement);
    static const BYTE kGit7394BuilderExpected[5] =
        {0xE8, 0x9C, 0x05, 0x00, 0x00};
    if (std::memcmp(expected, kGit7394BuilderExpected,
            sizeof(kGit7394BuilderExpected)) != 0) {
        return Fail("direct5 git7394 expected bytes");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    indirectBuilder(0x1804E6E11ULL, stub, expected, replacement);
    static const BYTE kGitQiBuilderExpected[6] =
        {0xFF, 0x15, 0xE1, 0xC1, 0x05, 0x00};
    if (std::memcmp(expected, kGitQiBuilderExpected,
            sizeof(kGitQiBuilderExpected)) != 0) {
        return Fail("indirect6 git-qi expected bytes");
    }

    using StubFn = void (WINAPI *)(ULONG_PTR, BYTE*);
    StubFn nearStub = nullptr;
    std::memcpy(&nearStub, &nearStubProc, sizeof(nearStub));
    const ULONG_PTR hook = 0x180012345ULL;
    BYTE stubBytes[14] = {0};
    nearStub(hook, stubBytes);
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

    using PredicateFn = BOOL (WINAPI *)(const GUID*, const GUID*);
    PredicateFn gitPredicate = nullptr;
    std::memcpy(&gitPredicate, &gitPredicateProc, sizeof(gitPredicate));
    if (gitPredicate(&kGitClsid, &kGitIid) != TRUE) {
        return Fail("GIT CoCreate diagnostic pair not recognized");
    }

    using GitFormatterFn = size_t (WINAPI *)(const GUID*, const GUID*, HRESULT,
        const char*, char*, size_t);
    GitFormatterFn gitFormatter = nullptr;
    std::memcpy(&gitFormatter, &gitFormatterProc, sizeof(gitFormatter));

    std::memset(line, 0, sizeof(line));
    const size_t gitSuccessUsed = gitFormatter(&kGitClsid, &kGitIid,
        0x00000000L, "real-CoCreateInstance", line, sizeof(line));
    std::printf("GIT_SUCCESS_FORMATTER_USED=%zu LINE=%s\n", gitSuccessUsed, line);
    if (gitSuccessUsed == 0 || gitSuccessUsed >= sizeof(line)) {
        return Fail("GIT success formatter length");
    }
    if (!Contains(line, "CLSID={00000323-0000-0000-C000-000000000046}")) {
        return Fail("GIT success formatter CLSID");
    }
    if (!Contains(line, "hr=0x00000000")) {
        return Fail("GIT success formatter hr");
    }

    std::memset(line, 0, sizeof(line));
    const size_t gitFailureUsed = gitFormatter(&kGitClsid, &kGitIid,
        0x8007139FL, "real-CoCreateInstance", line, sizeof(line));
    std::printf("GIT_FAILURE_FORMATTER_USED=%zu LINE=%s\n", gitFailureUsed, line);
    if (gitFailureUsed == 0 || gitFailureUsed >= sizeof(line)) {
        return Fail("GIT failure formatter length");
    }
    if (!Contains(line, "IID={00000146-0000-0000-C000-000000000046}")) {
        return Fail("GIT failure formatter IID");
    }
    if (!Contains(line, "hr=0x8007139F")) {
        return Fail("GIT failure formatter hr");
    }

    using StateFn = LONG (WINAPI *)();
    StateFn state = nullptr;
    std::memcpy(&state, &stateProc, sizeof(state));
    std::printf("TWINUI_SUBCALL_STATE_BEFORE=%ld\n",
        static_cast<long>(state()));

    using InstallFn = BOOL (WINAPI *)(HMODULE);
    InstallFn installer = nullptr;
    std::memcpy(&installer, &installerProc, sizeof(installer));

    HANDLE fakeFile = INVALID_HANDLE_VALUE;
    HANDLE fakeMapping = nullptr;
    HMODULE fakeModule = nullptr;
    if (!MakeWritableFakeTwinuiModule(&fakeModule, &fakeFile, &fakeMapping)) {
        return Fail("create writable fake twinui pcshell module");
    }

    const BOOL installResult = installer(fakeModule);
    bool allSitesUnchanged = true;
    for (const auto& site : kAllSitesWritten) {
        if (!SiteMatches(fakeModule, site)) {
            allSitesUnchanged = false;
        }
    }
    const LONG failedState = state();
    std::printf("TWINUI_SUBCALL_INSTALL=%ld STATE=%ld ALL_SITES_UNCHANGED=%d\n",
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

    FreeLibrary(hooks);
    std::printf("TWINUI_SUBCALL_PROBE_TEST_EXIT=0\n");
    return 0;
}
