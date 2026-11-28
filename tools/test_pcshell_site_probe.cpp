// TDD test for the twinui.pcshell.dll site ABI probe diagnostic.
//
// RED condition: wrp81.dll has no Wrp81FormatSiteProbeDiagnostic,
// Wrp81BuildSiteProbePatch, or Wrp81InstallSiteProbe export. GREEN requires
// the exact formatter line shape and 6-byte patch bytes pinned below.
//
// This test never calls the real probe installer hook; it calls only the pure
// formatter and patch builder.
#include <windows.h>

#include <cstdio>
#include <cstring>

namespace {

// Mirrored layout of the planned production snapshot. Kept local so the test
// does not depend on production headers that do not exist yet.
struct Wrp81SiteProbeSnapshot {
    ULONG_PTR site;
    ULONG_PTR siteVtable;
    ULONG_PTR targetFn;
    ULONG_PTR arg2;
    ULONG_PTR arg3;
    LONG hr;
    char module[128];
    ULONG_PTR moduleRva;
};

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("SITE_PROBE_TEST_EXIT=1\n");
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

    // Missing exports are the RED failure.
    FARPROC formatterProc = GetProcAddress(hooks,
        "Wrp81FormatSiteProbeDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatSiteProbeDiagnostic export");
    }
    FARPROC builderProc = GetProcAddress(hooks,
        "Wrp81BuildSiteProbePatch");
    if (builderProc == nullptr) {
        return Fail("missing Wrp81BuildSiteProbePatch export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81InstallSiteProbe");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81InstallSiteProbe export");
    }
    std::printf("FORMATTER_EXPORT=%p BUILDER_EXPORT=%p INSTALLER_EXPORT=%p\n",
        reinterpret_cast<void*>(formatterProc),
        reinterpret_cast<void*>(builderProc),
        reinterpret_cast<void*>(installerProc));

    using FormatterFn = size_t (WINAPI *)(const Wrp81SiteProbeSnapshot*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    using BuilderFn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, unsigned char*, unsigned char*);
    BuilderFn builder = nullptr;
    std::memcpy(&builder, &builderProc, sizeof(builder));

    Wrp81SiteProbeSnapshot snapshot = {};
    snapshot.site = 0x1111;
    snapshot.siteVtable = 0x2222;
    snapshot.targetFn = 0x18028BC10;
    snapshot.arg2 = 0x3333;
    snapshot.arg3 = 0x4444;
    snapshot.hr = static_cast<LONG>(0x80070057u);
    static const char kModule[] = "twinui.pcshell.dll";
    std::memcpy(snapshot.module, kModule, sizeof(kModule));
    snapshot.moduleRva = 0x28BC10;

    char line[512] = {0};
    const size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("FORMATTER_USED=%zu LINE=%s\n", used, line);

    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter length");
    }
    if (!Contains(line, "site=0x0000000000001111")) {
        return Fail("formatter site");
    }
    if (!Contains(line, "vtable=0x0000000000002222")) {
        return Fail("formatter vtable");
    }
    if (!Contains(line, "target_fn=twinui.pcshell.dll+0x28BC10")) {
        return Fail("formatter target_fn");
    }
    if (!Contains(line, "target=0x000000018028BC10")) {
        return Fail("formatter target");
    }
    if (!Contains(line, "arg2=0x0000000000003333")) {
        return Fail("formatter arg2");
    }
    if (!Contains(line, "arg3=0x0000000000004444")) {
        return Fail("formatter arg3");
    }
    if (!Contains(line, "-> hr=0x80070057")) {
        return Fail("formatter hr");
    }

    unsigned char expected[6] = {0};
    unsigned char replacement[6] = {0};
    builder(0x18028BAEC, 0x180290000, expected, replacement);

    static const unsigned char kExpected[6] = {0xFF, 0x15, 0x06, 0x75, 0x2B, 0x00};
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
    const ULONG_PTR landing = 0x18028BAECULL + 5ULL + static_cast<INT64>(rel32);
    if (landing != static_cast<ULONG_PTR>(0x180290000ULL)) {
        return Fail("patch builder rel32 target");
    }

    FreeLibrary(hooks);
    std::printf("SITE_PROBE_TEST_EXIT=0\n");
    return 0;
}
