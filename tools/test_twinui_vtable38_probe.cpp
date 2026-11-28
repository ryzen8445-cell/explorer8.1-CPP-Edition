// TDD test for the diagnostic-only inline probe at twinui.dll+0x8750E, the
// indirect [DAT_1805bcff8 vtable + 0x38] call in FUN_1800873d0.
//
// RED: missing Wrp81FormatTwinuiVtable38ProbeDiagnostic export.
// After the pure helpers land: missing Wrp81BuildTwinuiVtable38ProbePatch.
// GREEN: all three exports exist and pinned formatter/patch contracts hold.
//
// This test never calls the real installer or hook; it calls only the pure
// formatter and patch builder. All expectations are hand-derived literals.
#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>

namespace {

struct Wrp81TwinuiVtable38ProbeSnapshot {
    ULONG_PTR dat;
    ULONG_PTR rcx;
    ULONG_PTR vtable;
    ULONG_PTR targetFn;
    ULONG_PTR rdxHwnd;
    ULONG_PTR r8;
    ULONG_PTR r9;
    LONG hr;
    char module[128];
    ULONG_PTR moduleRva;
};

static_assert(sizeof(ULONG_PTR) == 8, "probe snapshot is x64-only");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, dat) == 0, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, rcx) == 8, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, vtable) == 16, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, targetFn) == 24, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, rdxHwnd) == 32, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, r8) == 40, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, r9) == 48, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, hr) == 56, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, module) == 60, "layout");
static_assert(offsetof(Wrp81TwinuiVtable38ProbeSnapshot, moduleRva) == 192, "layout");
static_assert(sizeof(Wrp81TwinuiVtable38ProbeSnapshot) == 200, "layout");

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("TWINUI38_PROBE_TEST_EXIT=1\n");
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

    FARPROC formatterProc = GetProcAddress(hooks,
        "Wrp81FormatTwinuiVtable38ProbeDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatTwinuiVtable38ProbeDiagnostic export");
    }
    FARPROC builderProc = GetProcAddress(hooks,
        "Wrp81BuildTwinuiVtable38ProbePatch");
    if (builderProc == nullptr) {
        return Fail("missing Wrp81BuildTwinuiVtable38ProbePatch export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81InstallTwinuiVtable38Probe");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81InstallTwinuiVtable38Probe export");
    }
    std::printf("TWINUI38_PROBE_EXPORT=%p %p %p\n",
        reinterpret_cast<void*>(formatterProc),
        reinterpret_cast<void*>(builderProc),
        reinterpret_cast<void*>(installerProc));

    using FormatterFn = size_t (WINAPI *)(
        const Wrp81TwinuiVtable38ProbeSnapshot*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    Wrp81TwinuiVtable38ProbeSnapshot snapshot = {};
    snapshot.dat = 0x1111;
    snapshot.rcx = 0x1111;
    snapshot.vtable = 0x2222;
    snapshot.targetFn = 0x180001234;
    snapshot.rdxHwnd = 0x200cc;
    snapshot.r8 = 1;
    snapshot.r9 = 9;
    snapshot.hr = static_cast<LONG>(0x80070057u);
    std::memcpy(snapshot.module, "Windows.UI.Core.CoreWindow.dll",
                sizeof("Windows.UI.Core.CoreWindow.dll"));
    snapshot.moduleRva = 0x1234;

    char line[640] = {0};
    const size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter length");
    }
    if (!Contains(line, "dat=0x0000000000001111")) {
        return Fail("formatter dat");
    }
    if (!Contains(line, "rcx=0x0000000000001111")) {
        return Fail("formatter rcx");
    }
    if (!Contains(line, "vtable=0x0000000000002222")) {
        return Fail("formatter vtable");
    }
    if (!Contains(line, "target_fn=Windows.UI.Core.CoreWindow.dll+0x1234")) {
        return Fail("formatter target_fn");
    }
    if (!Contains(line, "target=0x0000000180001234")) {
        return Fail("formatter target");
    }
    if (!Contains(line, "rdx_hwnd=0x00000000000200CC")) {
        return Fail("formatter rdx_hwnd");
    }
    if (!Contains(line, "r8=0x0000000000000001")) {
        return Fail("formatter r8");
    }
    if (!Contains(line, "r9=0x0000000000000009")) {
        return Fail("formatter r9");
    }
    if (!Contains(line, "-> hr=0x80070057")) {
        return Fail("formatter hr");
    }

    using BuilderFn = void (WINAPI *)(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*);
    BuilderFn builder = nullptr;
    std::memcpy(&builder, &builderProc, sizeof(builder));

    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};
    builder(0x18008750EULL, 0x180097514ULL, expected, replacement);

    static const BYTE kExpected[6] = {0xFF, 0x15, 0xD4, 0xAC, 0x40, 0x00};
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
    // E8 rel32 is five bytes; callSite + 5 is the displacement base and the
    // pushed return address, where the trailing 0x90 resumes execution.
    if (rel32 != 0x00010001) {
        return Fail("patch builder rel32");
    }
    const ULONG_PTR landing = 0x18008750EULL + 5ULL +
        static_cast<INT64>(rel32);
    if (landing != static_cast<ULONG_PTR>(0x180097514ULL)) {
        return Fail("patch builder rel32 target");
    }

    FreeLibrary(hooks);
    std::printf("TWINUI38_PROBE_TEST_EXIT=0\n");
    return 0;
}
