// TDD test for the diagnostic-only, log-and-forward probe around the two
// twinui.dll FUN_18009c670 branches and the FUN_18009c728 vtable+0x38 call.
//
// RED: missing Wrp81FormatTwinui9C670BranchProbeDiagnostic export.
// After the pure helpers land: missing patch/stub builder exports.
// GREEN: all exports exist and the pinned formatter/patch/stub contracts hold.
//
// This test never calls the real installer or hook. It calls only pure
// formatters and byte builders against hand-derived literals.
#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

struct Wrp81Twinui9C670BranchSnapshot {
    ULONG_PTR siteRva;
    ULONG_PTR param1;
    ULONG_PTR slot2b8;
    ULONG_PTR slot98;
    ULONG_PTR objectPtr;
    ULONG_PTR innerVtable;
    ULONG_PTR targetFn;
    ULONG_PTR arg1;
    ULONG_PTR arg2;
    ULONG_PTR arg3;
    char module[128];
    ULONG_PTR moduleRva;
    LONG hr;
};

static_assert(sizeof(ULONG_PTR) == 8, "probe snapshot is x64-only");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, siteRva) == 0, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, param1) == 8, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, slot2b8) == 16, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, slot98) == 24, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, objectPtr) == 32, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, innerVtable) == 40, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, targetFn) == 48, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, arg1) == 56, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, arg2) == 64, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, arg3) == 72, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, module) == 80, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, moduleRva) == 208, "layout");
static_assert(offsetof(Wrp81Twinui9C670BranchSnapshot, hr) == 216, "layout");
static_assert(sizeof(Wrp81Twinui9C670BranchSnapshot) == 224, "layout");

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("TWINUI_9C670_PROBE_TEST_EXIT=1\n");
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

// Builds a fake module image in a read-only file mapping. The pinned site
// signatures are present, so installer pre-flight succeeds, but VirtualProtect
// cannot make the mapped view writable and every checked code write must fail.
static bool MakeReadOnlyFakeTwinuiModule(HMODULE* module, HANDLE* file,
    HANDLE* mapping)
{
    static const char kPath[] = ".\\wrp81_fake_twinui_9c670.bin";
    *file = CreateFileA(kPath, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (*file == INVALID_HANDLE_VALUE) {
        return false;
    }

    const DWORD imageSize = 0x124200;
    std::vector<BYTE> image(imageSize, 0);
    image[0] = 'M';
    image[1] = 'Z';
    const DWORD peOffset = 0x80;
    std::memcpy(image.data() + 0x3C, &peOffset, sizeof(peOffset));
    std::memcpy(image.data() + peOffset, "PE\0\0", 4);
    const DWORD sizeOfImage = 0x200000;
    std::memcpy(image.data() + peOffset + 4 + 20 + 56, &sizeOfImage,
        sizeof(sizeOfImage));

    static const BYTE kVtableExpected[5] = {0xE8, 0x69, 0x00, 0x00, 0x00};
    static const BYTE kToastExpected[5] = {0xE8, 0x54, 0x81, 0x2B, 0x00};
    static const BYTE kIndirectExpected[6] =
        {0xFF, 0x15, 0x97, 0x5A, 0x3F, 0x00};
    std::memcpy(image.data() + 0x9C6BA, kVtableExpected,
        sizeof(kVtableExpected));
    std::memcpy(image.data() + 0x1241F3, kToastExpected,
        sizeof(kToastExpected));
    std::memcpy(image.data() + 0x9C74B, kIndirectExpected,
        sizeof(kIndirectExpected));

    DWORD written = 0;
    if (!WriteFile(*file, image.data(), imageSize, &written, nullptr) ||
        written != imageSize) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kPath);
        return false;
    }
    *mapping = CreateFileMappingA(*file, nullptr, PAGE_READONLY, 0, imageSize,
        nullptr);
    if (*mapping == nullptr) {
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kPath);
        return false;
    }
    *module = static_cast<HMODULE>(MapViewOfFile(*mapping, FILE_MAP_READ, 0, 0,
        imageSize));
    if (*module == nullptr) {
        CloseHandle(*mapping);
        *mapping = nullptr;
        CloseHandle(*file);
        *file = INVALID_HANDLE_VALUE;
        DeleteFileA(kPath);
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
        "Wrp81FormatTwinui9C670BranchProbeDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatTwinui9C670BranchProbeDiagnostic export");
    }
    FARPROC vtableBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670VtableCallPatch");
    if (vtableBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670VtableCallPatch export");
    }
    FARPROC toastBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670ToastCallPatch");
    if (toastBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670ToastCallPatch export");
    }
    FARPROC indirectBuilderProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C728IndirectCallPatch");
    if (indirectBuilderProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C728IndirectCallPatch export");
    }
    FARPROC nearStubProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670NearStub");
    if (nearStubProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670NearStub export");
    }
    FARPROC toastStubProc = GetProcAddress(hooks,
        "Wrp81BuildTwinui9C670ToastStub");
    if (toastStubProc == nullptr) {
        return Fail("missing Wrp81BuildTwinui9C670ToastStub export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81InstallTwinui9C670BranchProbe");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81InstallTwinui9C670BranchProbe export");
    }
    FARPROC stateProc = GetProcAddress(hooks,
        "Wrp81GetTwinui9C670BranchProbeState");
    if (stateProc == nullptr) {
        return Fail("missing Wrp81GetTwinui9C670BranchProbeState export");
    }
    std::printf("TWINUI_9C670_EXPORT_OK=1\n");

    using FormatterFn = size_t (WINAPI *)(
        const Wrp81Twinui9C670BranchSnapshot*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    Wrp81Twinui9C670BranchSnapshot snapshot = {};
    snapshot.siteRva = 0x9C6BA;
    snapshot.param1 = 0x1111;
    snapshot.slot2b8 = 0x00000005;
    snapshot.slot98 = 0x2B;
    snapshot.objectPtr = 0x2222;
    snapshot.innerVtable = 0x3333;
    snapshot.targetFn = 0x180004444;
    snapshot.arg1 = 0x1;
    snapshot.arg2 = 0x2;
    snapshot.arg3 = 0x3;
    std::memcpy(snapshot.module, "twinui.pcshell.dll",
        sizeof("twinui.pcshell.dll"));
    snapshot.moduleRva = 0x4444;
    snapshot.hr = static_cast<LONG>(0x8007139Fu);

    char line[1024] = {0};
    const size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter length");
    }
    if (!Contains(line, "site=twinui.dll+0x09C6BA")) {
        return Fail("formatter site");
    }
    if (!Contains(line, "branch=vtable38-call")) {
        return Fail("formatter branch vtable38-call");
    }
    if (!Contains(line, "param1=0x0000000000001111")) {
        return Fail("formatter param1");
    }
    if (!Contains(line, "slot2b8=0x0000000000000005")) {
        return Fail("formatter slot2b8");
    }
    if (!Contains(line, "slot98=0x000000000000002B")) {
        return Fail("formatter slot98");
    }
    if (!Contains(line, "object=0x0000000000002222")) {
        return Fail("formatter object");
    }
    if (!Contains(line, "vtable=0x0000000000003333")) {
        return Fail("formatter vtable");
    }
    if (!Contains(line, "target_fn=twinui.pcshell.dll+0x4444")) {
        return Fail("formatter target_fn");
    }
    if (!Contains(line, "target=0x0000000180004444")) {
        return Fail("formatter target");
    }
    if (!Contains(line, "arg1=0x0000000000000001")) {
        return Fail("formatter arg1");
    }
    if (!Contains(line, "arg2=0x0000000000000002")) {
        return Fail("formatter arg2");
    }
    if (!Contains(line, "arg3=0x0000000000000003")) {
        return Fail("formatter arg3");
    }
    if (!Contains(line, "-> hr=0x8007139F")) {
        return Fail("formatter hr");
    }

    static const struct { ULONG_PTR rva; const char* name; } kBranches[] = {
        {0x1241F3, "branch=toast-call"},
        {0x9C74B, "branch=indirect38-call"},
        {0x1234, "branch=unknown"},
    };
    for (const auto& b : kBranches) {
        snapshot.siteRva = b.rva;
        char branchLine[1024] = {0};
        formatter(&snapshot, branchLine, sizeof(branchLine));
        if (!Contains(branchLine, b.name)) {
            char what[512] = {0};
            std::snprintf(what, sizeof(what),
                "formatter branch rva=0x%llX want=%s line=%s",
                static_cast<unsigned long long>(b.rva), b.name, branchLine);
            return Fail(what);
        }
    }

    using Builder5Fn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*);
    using Builder6Fn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*);
    Builder5Fn vtableBuilder = nullptr;
    std::memcpy(&vtableBuilder, &vtableBuilderProc, sizeof(vtableBuilder));
    Builder5Fn toastBuilder = nullptr;
    std::memcpy(&toastBuilder, &toastBuilderProc, sizeof(toastBuilder));
    Builder6Fn indirectBuilder = nullptr;
    std::memcpy(&indirectBuilder, &indirectBuilderProc, sizeof(indirectBuilder));

    const ULONG_PTR vtableSite = 0x18009C6BAULL;
    const ULONG_PTR toastSite = 0x1801241F3ULL;
    const ULONG_PTR indirectSite = 0x18009C74BULL;
    const ULONG_PTR vtableStub = 0x18009D000ULL;
    const ULONG_PTR toastStub = 0x180125000ULL;
    const ULONG_PTR indirectStub = 0x18009D000ULL;

    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    vtableBuilder(vtableSite, vtableStub, expected, replacement);
    static const BYTE kVtableExpected[5] = {0xE8, 0x69, 0x00, 0x00, 0x00};
    if (std::memcmp(expected, kVtableExpected, sizeof(kVtableExpected)) != 0) {
        return Fail("vtable builder expected bytes");
    }
    if (replacement[0] != 0xE8 || !CheckRel32(replacement, vtableSite,
            vtableStub, "vtable builder")) {
        return Fail("vtable builder replacement");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    toastBuilder(toastSite, toastStub, expected, replacement);
    static const BYTE kToastExpected[5] = {0xE8, 0x54, 0x81, 0x2B, 0x00};
    if (std::memcmp(expected, kToastExpected, sizeof(kToastExpected)) != 0) {
        return Fail("toast builder expected bytes");
    }
    if (replacement[0] != 0xE8 || !CheckRel32(replacement, toastSite,
            toastStub, "toast builder")) {
        return Fail("toast builder replacement");
    }

    std::memset(expected, 0, sizeof(expected));
    std::memset(replacement, 0, sizeof(replacement));
    indirectBuilder(indirectSite, indirectStub, expected, replacement);
    static const BYTE kIndirectExpected[6] =
        {0xFF, 0x15, 0x97, 0x5A, 0x3F, 0x00};
    if (std::memcmp(expected, kIndirectExpected,
            sizeof(kIndirectExpected)) != 0) {
        return Fail("indirect builder expected bytes");
    }
    if (replacement[0] != 0xE8 || replacement[5] != 0x90 ||
        !CheckRel32(replacement, indirectSite, indirectStub,
            "indirect builder")) {
        return Fail("indirect builder replacement");
    }

    using StubFn = void (WINAPI *)(ULONG_PTR, BYTE*);
    StubFn nearStub = nullptr;
    std::memcpy(&nearStub, &nearStubProc, sizeof(nearStub));
    StubFn toastStubBuilder = nullptr;
    std::memcpy(&toastStubBuilder, &toastStubProc, sizeof(toastStubBuilder));

    const ULONG_PTR hook = 0x180012345ULL;
    BYTE stub[18] = {0};
    nearStub(hook, stub);
    static const BYTE kJumpPrefix[6] =
        {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    if (std::memcmp(stub, kJumpPrefix, sizeof(kJumpPrefix)) != 0) {
        return Fail("near stub jump prefix");
    }
    ULONG_PTR encoded = 0;
    std::memcpy(&encoded, stub + 6, sizeof(encoded));
    if (encoded != hook) {
        return Fail("near stub hook address");
    }

    std::memset(stub, 0, sizeof(stub));
    toastStubBuilder(hook, stub);
    static const BYTE kToastPrefix[3] = {0x49, 0x89, 0xD9};
    if (std::memcmp(stub, kToastPrefix, sizeof(kToastPrefix)) != 0) {
        return Fail("toast stub MOV R9,RBX prefix");
    }
    if (std::memcmp(stub + 3, kJumpPrefix, sizeof(kJumpPrefix)) != 0) {
        return Fail("toast stub jump prefix");
    }
    encoded = 0;
    std::memcpy(&encoded, stub + 9, sizeof(encoded));
    if (encoded != hook) {
        return Fail("toast stub hook address");
    }

    using StateFn = LONG (WINAPI *)();
    StateFn state = nullptr;
    std::memcpy(&state, &stateProc, sizeof(state));
    std::printf("TWINUI_9C670_STATE=%ld\n", static_cast<long>(state()));

    using InstallFn = BOOL (WINAPI *)(HMODULE);
    InstallFn installer = nullptr;
    std::memcpy(&installer, &installerProc, sizeof(installer));

    HANDLE fakeFile = INVALID_HANDLE_VALUE;
    HANDLE fakeMapping = nullptr;
    HMODULE fakeModule = nullptr;
    if (!MakeReadOnlyFakeTwinuiModule(&fakeModule, &fakeFile, &fakeMapping)) {
        return Fail("create read-only fake twinui module");
    }
    const BOOL installResult = installer(fakeModule);
    static const BYTE kVtableWriteCheck[5] = {0xE8, 0x69, 0x00, 0x00, 0x00};
    const bool siteUnchanged = std::memcmp(
        reinterpret_cast<const BYTE*>(fakeModule) + 0x9C6BA,
        kVtableWriteCheck, sizeof(kVtableWriteCheck)) == 0;
    const LONG failedState = state();
    std::printf("TWINUI_9C670_WRITE_FAILURE_INSTALL=%ld STATE=%ld SITE_UNCHANGED=%d\n",
        static_cast<long>(installResult), static_cast<long>(failedState),
        siteUnchanged ? 1 : 0);
    if (!siteUnchanged) {
        return Fail("read-only fake twinui mapping was unexpectedly writable");
    }
    UnmapViewOfFile(fakeModule);
    CloseHandle(fakeMapping);
    CloseHandle(fakeFile);
    DeleteFileA(".\\wrp81_fake_twinui_9c670.bin");
    if (installResult != FALSE) {
        return Fail("installer reported success after checked write failure");
    }
    if (failedState != 3) {
        return Fail("installer state after checked write failure");
    }

    FreeLibrary(hooks);
    std::printf("TWINUI_9C670_PROBE_TEST_EXIT=0\n");
    return 0;
}
