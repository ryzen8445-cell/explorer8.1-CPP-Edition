// TDD test for the diagnostic-only twinui.pcshell.dll global +0x98 chain read.
//
// RED condition: wrp81.dll has neither Wrp81FormatPcshellGlobalDiagnostic nor
// Wrp81ReadPcshellGlobalDiagnostic. GREEN requires the exact snapshot layout,
// formatter line shape, guarded-read stage codes and module+RVA resolution.
//
// This test never launches explorer.exe and never patches code. It calls only
// the two exported diagnostic helpers, using a synthetic 6.6 MB fake image to
// exercise the real guarded pointer chain without touching a live process.
#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <new>

namespace {

// Must match src/diagnostic_classes.h Wrp81PcshellGlobalSnapshot byte-for-byte.
struct Wrp81PcshellGlobalSnapshot {
    ULONG_PTR moduleBase;
    ULONG_PTR globalRva;
    ULONG_PTR globalAddress;
    ULONG_PTR objectPtr;
    ULONG_PTR slot98;
    ULONG_PTR vtable;
    ULONG_PTR target;
    ULONG_PTR targetBase;
    ULONG_PTR targetRva;
    char module[128];
    unsigned stage;
};

constexpr ULONG_PTR kGlobalRva = 0x652290;

// Stage codes: 0 ok, 1 no module, 2 unreadable global, 3 null object,
// 4 unreadable slot98, 5 null vtable, 6 unreadable/null target,
// 7 target module resolution failed.
constexpr unsigned kStageOk = 0;
constexpr unsigned kStageNoModule = 1;
constexpr unsigned kStageUnreadableGlobal = 2;

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("PCSHELL_GLOBAL_DIAGNOSTIC_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const char* haystack, const char* needle)
{
    return std::strstr(haystack, needle) != nullptr;
}

// A real function in this test executable so FROM_ADDRESS module resolution
// can be observed without hardcoding its link-time RVA.
extern "C" void WINAPI ProbeTargetFunction()
{
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    FARPROC formatProc = GetProcAddress(hooks,
        "Wrp81FormatPcshellGlobalDiagnostic");
    if (formatProc == nullptr) {
        return Fail("missing Wrp81FormatPcshellGlobalDiagnostic export");
    }
    FARPROC readProc = GetProcAddress(hooks,
        "Wrp81ReadPcshellGlobalDiagnostic");
    if (readProc == nullptr) {
        return Fail("missing Wrp81ReadPcshellGlobalDiagnostic export");
    }
    std::printf("FORMATTER_EXPORT=%p READER_EXPORT=%p\n",
        reinterpret_cast<void*>(formatProc),
        reinterpret_cast<void*>(readProc));

    using FormatterFn = size_t (WINAPI *)(const Wrp81PcshellGlobalSnapshot*,
        char*, size_t);
    using ReaderFn = size_t (WINAPI *)(ULONG_PTR, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatProc, sizeof(formatter));
    ReaderFn reader = nullptr;
    std::memcpy(&reader, &readProc, sizeof(reader));

    // --- Pure formatter, fully resolved chain ------------------------------
    Wrp81PcshellGlobalSnapshot snapshot = {};
    snapshot.moduleBase = 0x00007FFADC430000ULL;
    snapshot.globalRva = kGlobalRva;
    snapshot.globalAddress = snapshot.moduleBase + kGlobalRva;
    snapshot.objectPtr = 0x00007FFADC5FFFF0ULL;
    snapshot.slot98 = 0x00000000062F5120ULL;
    snapshot.vtable = 0x00007FFADC930060ULL;
    snapshot.target = 0x00007FFADC5FC9F0ULL;
    snapshot.targetBase = snapshot.moduleBase;
    snapshot.targetRva = 0x1CC9F0;
    std::strncpy(snapshot.module, "twinui.pcshell.dll",
        sizeof(snapshot.module) - 1);
    snapshot.stage = kStageOk;

    char line[768] = {0};
    size_t used = formatter(&snapshot, line, sizeof(line));
    std::printf("OK_FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter ok length");
    }
    if (!Contains(line, "wrp81: pcshell-global ")) {
        return Fail("formatter prefix");
    }
    if (!Contains(line, "global=0x00007FFADCA82290")) {
        return Fail("formatter global address");
    }
    if (!Contains(line, "obj=0x00007FFADC5FFFF0")) {
        return Fail("formatter object pointer");
    }
    if (!Contains(line, "slot98=0x00000000062F5120")) {
        return Fail("formatter slot98");
    }
    if (!Contains(line, "vtable=0x00007FFADC930060")) {
        return Fail("formatter vtable");
    }
    if (!Contains(line, "target=0x00007FFADC5FC9F0")) {
        return Fail("formatter target");
    }
    if (!Contains(line, "resolved=twinui.pcshell.dll+0x1CC9F0")) {
        return Fail("formatter resolved module+RVA");
    }
    if (!Contains(line, "stage=0")) {
        return Fail("formatter stage ok");
    }

    // --- Pure formatter, guarded failure -----------------------------------
    std::memset(&snapshot, 0, sizeof(snapshot));
    snapshot.globalRva = kGlobalRva;
    snapshot.stage = kStageUnreadableGlobal;
    std::memset(line, 0, sizeof(line));
    used = formatter(&snapshot, line, sizeof(line));
    std::printf("GUARD_FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || !Contains(line, "resolved=?") ||
        !Contains(line, "stage=2")) {
        return Fail("formatter guarded stage");
    }

    // --- Live guarded read over a synthetic fake image ---------------------
    const SIZE_T fakeSize = static_cast<SIZE_T>(kGlobalRva) + 0x1000;
    void* raw = VirtualAlloc(nullptr, fakeSize, MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE);
    if (raw == nullptr) {
        return Fail("VirtualAlloc fake image");
    }
    auto* baseBytes = static_cast<unsigned char*>(raw);
    const ULONG_PTR fakeBase = reinterpret_cast<ULONG_PTR>(raw);

    auto* object = static_cast<ULONG_PTR*>(VirtualAlloc(nullptr, 0x200,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    auto* iface = static_cast<ULONG_PTR*>(VirtualAlloc(nullptr, 0x40,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    auto* vtable = static_cast<ULONG_PTR*>(VirtualAlloc(nullptr, 0x100,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (object == nullptr || iface == nullptr || vtable == nullptr) {
        return Fail("VirtualAlloc fake chain");
    }
    std::memset(object, 0, 0x200);
    std::memset(iface, 0, 0x40);
    std::memset(vtable, 0, 0x100);
    object[0x98 / sizeof(ULONG_PTR)] = reinterpret_cast<ULONG_PTR>(iface);
    iface[0] = reinterpret_cast<ULONG_PTR>(vtable);
    vtable[0x20 / sizeof(ULONG_PTR)] =
        reinterpret_cast<ULONG_PTR>(&ProbeTargetFunction);

    ULONG_PTR* globalSlot = reinterpret_cast<ULONG_PTR*>(
        baseBytes + kGlobalRva);
    *globalSlot = reinterpret_cast<ULONG_PTR>(object);

    std::memset(line, 0, sizeof(line));
    used = reader(fakeBase, line, sizeof(line));
    std::printf("LIVE_READER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("live reader length");
    }
    if (!Contains(line, "stage=0") || !Contains(line, "resolved=") ||
        !Contains(line, ".exe+0x") || Contains(line, "resolved=?")) {
        return Fail("live reader resolution");
    }
    char expected[128] = {0};
    std::snprintf(expected, sizeof(expected), "global=0x%016llX",
        static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(globalSlot)));
    if (!Contains(line, expected)) {
        return Fail("live reader global address");
    }

    VirtualFree(vtable, 0, MEM_RELEASE);
    VirtualFree(iface, 0, MEM_RELEASE);
    VirtualFree(object, 0, MEM_RELEASE);
    VirtualFree(raw, 0, MEM_RELEASE);

    // --- Guarded read with null module --------------------------------------
    std::memset(line, 0, sizeof(line));
    used = reader(0, line, sizeof(line));
    std::printf("NULL_READER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || !Contains(line, "stage=1")) {
        return Fail("null reader stage");
    }

    // --- Guarded read with unmapped global ----------------------------------
    std::memset(line, 0, sizeof(line));
    used = reader(0x1000ULL, line, sizeof(line));
    std::printf("UNMAPPED_READER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || !Contains(line, "stage=2")) {
        return Fail("unmapped reader stage");
    }

    std::printf("PCSHELL_GLOBAL_DIAGNOSTIC_TEST_EXIT=0\n");
    return 0;
}
