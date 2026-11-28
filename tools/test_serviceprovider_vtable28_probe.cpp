// TDD test for the windows.immersiveshell.serviceprovider.dll vtable+0x28 ABI
// probe diagnostic.
//
// RED: missing Wrp81FormatServiceProviderProbeDiagnostic export.
// After Task 2: missing Wrp81BuildServiceProviderProbePatch export.
// After Task 3: missing Wrp81InstallServiceProviderProbe export.
// GREEN: SP_PROBE_TEST_EXIT=0.
//
// This test never calls the real probe installer hook; it calls only the pure
// formatter and patch builder. All expectations are hand-derived literals.
#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>

namespace {

// Mirrored layout of the planned production snapshot. Kept local so the test
// does not depend on production headers that do not exist yet.
struct Wrp81ServiceProviderProbeSnapshot {
    ULONG_PTR componentThis;
    ULONG_PTR vtable;
    ULONG_PTR targetFn;
    LONG hr;
    char module[128];
    ULONG_PTR moduleRva;
};

static_assert(sizeof(ULONG_PTR) == 8, "probe snapshot is x64-only");
static_assert(offsetof(Wrp81ServiceProviderProbeSnapshot, componentThis) == 0, "layout");
static_assert(offsetof(Wrp81ServiceProviderProbeSnapshot, vtable) == 8, "layout");
static_assert(offsetof(Wrp81ServiceProviderProbeSnapshot, targetFn) == 16, "layout");
static_assert(offsetof(Wrp81ServiceProviderProbeSnapshot, hr) == 24, "layout");
static_assert(offsetof(Wrp81ServiceProviderProbeSnapshot, module) == 28, "layout");
static_assert(offsetof(Wrp81ServiceProviderProbeSnapshot, moduleRva) == 160, "layout");
static_assert(sizeof(Wrp81ServiceProviderProbeSnapshot) == 168, "layout");

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("SP_PROBE_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const char* haystack, const char* needle)
{
    return std::strstr(haystack, needle) != nullptr;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    // Missing exports are the staged RED failures; check in that order.
    FARPROC formatterProc = GetProcAddress(hooks,
        "Wrp81FormatServiceProviderProbeDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatServiceProviderProbeDiagnostic export");
    }
    FARPROC builderProc = GetProcAddress(hooks,
        "Wrp81BuildServiceProviderProbePatch");
    if (builderProc == nullptr) {
        return Fail("missing Wrp81BuildServiceProviderProbePatch export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81InstallServiceProviderProbe");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81InstallServiceProviderProbe export");
    }
    std::printf("PROBE_EXPORT=%p %p %p\n",
        reinterpret_cast<void*>(formatterProc),
        reinterpret_cast<void*>(builderProc),
        reinterpret_cast<void*>(installerProc));

    using FormatterFn = size_t (WINAPI *)(const Wrp81ServiceProviderProbeSnapshot*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    using BuilderFn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*);
    BuilderFn builder = nullptr;
    std::memcpy(&builder, &builderProc, sizeof(builder));

    Wrp81ServiceProviderProbeSnapshot snapshot = {};
    snapshot.componentThis = 0x1111;
    snapshot.vtable = 0x2222;
    snapshot.targetFn = 0x18000969B;
    snapshot.hr = static_cast<LONG>(0x80070057u);
    std::memcpy(snapshot.module, "windows.immersiveshell.serviceprovider.dll",
                sizeof("windows.immersiveshell.serviceprovider.dll"));
    snapshot.moduleRva = 0x969B;

    char line[512] = {0};
    const size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("FORMATTER_USED=%zu LINE=%s\n", used, line);

    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter length");
    }
    if (!Contains(line, "component_this=0x0000000000001111")) {
        return Fail("formatter component_this");
    }
    if (!Contains(line, "vtable=0x0000000000002222")) {
        return Fail("formatter vtable");
    }
    if (!Contains(line, "target_fn=windows.immersiveshell.serviceprovider.dll+0x969B")) {
        return Fail("formatter target_fn");
    }
    if (!Contains(line, "target=0x000000018000969B")) {
        return Fail("formatter target");
    }
    if (!Contains(line, "-> hr=0x80070057")) {
        return Fail("formatter hr");
    }

    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};
    builder(0x18000969B, 0x1800196A1, expected, replacement);

    static const BYTE kExpected[6] = {0xFF, 0x15, 0xA7, 0x5A, 0x08, 0x00};
    if (std::memcmp(expected, kExpected, sizeof(kExpected)) != 0) {
        return Fail("patch builder expected bytes");
    }
    if (replacement[0] != 0xE8) {
        return Fail("patch builder opcode");
    }
    if (replacement[5] != 0x90) {
        return Fail("patch builder trailing nop");
    }
    INT32 rel32 = 0;
    std::memcpy(&rel32, replacement + 1, sizeof(rel32));
    // E8 rel32 is five bytes; the displacement base (and pushed return
    // address) is callSite + 5, with the trailing 0x90 at that address.
    if (rel32 != 0x00010001) {
        return Fail("patch builder rel32");
    }
    const ULONG_PTR landing = 0x18000969BULL + 5ULL + static_cast<INT64>(rel32);
    if (landing != static_cast<ULONG_PTR>(0x1800196A1ULL)) {
        return Fail("patch builder rel32 target");
    }

    FreeLibrary(hooks);
    std::printf("SP_PROBE_TEST_EXIT=0\n");
    return 0;
}
