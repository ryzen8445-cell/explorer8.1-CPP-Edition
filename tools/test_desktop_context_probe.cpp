// TDD test for the read-only H1 probe lines.
// The lines are emitted by wrp81.dll to show, without touching shell state,
// (a) the desktop context global [explorer+0x171130] and (b) the arguments and
// results seen at shell32 ordinals 200, 254 and 54. Formatting is pure so it can
// be tested without loading the DLL.
#include "../src/desktop_context_probe.h"

#include <cstdio>
#include <cstring>

namespace {

int g_failures = 0;

void CheckEq(const char* what, const char* got, const char* want) {
    if (std::strcmp(got, want) == 0) {
        std::printf("PASS: %s\n", what);
        return;
    }
    std::printf("FAIL: %s\n  want: %s\n  got:  %s\n", what, want, got);
    ++g_failures;
}

void CheckTrue(const char* what, bool value) {
    if (value) {
        std::printf("PASS: %s\n", what);
        return;
    }
    std::printf("FAIL: %s\n", what);
    ++g_failures;
}

}  // namespace

int main() {
    using namespace wrp81;

    char line[512] = {0};

    {
        DesktopContextState state{};
        state.hostBase = 0x140000000ULL;
        state.state = kDesktopContextUnknown;
        const int n = FormatDesktopContextLine(line, sizeof(line), "tray-init", state);
        CheckEq("context slot unknown",
            line,
            "wrp81: desktop-context tag=tray-init "
            "base=0x0000000140000000 slot=0x0000000000000000 state=unknown "
            "value=0x0000000000000000\r\n");
        CheckTrue("unknown line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        DesktopContextState state{};
        state.hostBase = 0x140000000ULL;
        state.slotVa = 0x140171130ULL;
        state.state = kDesktopContextNull;
        state.value = 0;
        const int n = FormatDesktopContextLine(line, sizeof(line), "periodic", state);
        CheckEq("context slot null",
            line,
            "wrp81: desktop-context tag=periodic "
            "base=0x0000000140000000 slot=0x0000000140171130 state=null "
            "value=0x0000000000000000\r\n");
        CheckTrue("null line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        DesktopContextState state{};
        state.hostBase = 0x140000000ULL;
        state.slotVa = 0x140171130ULL;
        state.state = kDesktopContextSet;
        state.value = 0x7FF71F123456ULL;
        const int n = FormatDesktopContextLine(line, sizeof(line), "periodic", state);
        CheckEq("context slot set",
            line,
            "wrp81: desktop-context tag=periodic "
            "base=0x0000000140000000 slot=0x0000000140171130 state=set "
            "value=0x00007FF71F123456\r\n");
        CheckTrue("set line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        OrdinalInstallState state{};
        state.ordinal = 200;
        state.iatSlotVa = 0x140188930ULL;
        state.realTarget = 0x7FFC2D0CC0D0ULL;
        std::strcpy(state.realModule, "shell32.dll");
        state.realRva = 0xCC0D0ULL;
        state.ok = 1;
        const int n = FormatOrdinalInstallLine(line, sizeof(line), state);
        CheckEq("ordinal install line",
            line,
            "wrp81: ordinal-probe install shell32.dll#200 "
            "iat=0x0000000140188930 real=0x00007FFC2D0CC0D0 "
            "real_mod=shell32.dll real_rva=0xCC0D0 ok=1\r\n");
        CheckTrue("install line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        OrdinalCallState state{};
        state.phase = kOrdinalPhaseEnter;
        state.ordinal = 254;
        state.callIndex = 1;
        state.callerRva = 0xD9109ULL;
        state.arg0 = 0x7FF71F121670ULL;
        state.arg0Read = 1;
        state.arg0First = 0x7FFC2DA0AB00ULL;
        std::strcpy(state.arg0Module, "shell32.dll");
        state.arg0Rva = 0x2FAB00ULL;
        const int n = FormatOrdinalCallLine(line, sizeof(line), state);
        CheckEq("ordinal enter line",
            line,
            "wrp81: ordinal-probe phase=enter shell32.dll#254 #1 "
            "caller_rva=0xD9109 arg0=0x00007FF71F121670 arg0_read=1 "
            "arg0_first=0x00007FFC2DA0AB00 arg0_mod=shell32.dll "
            "arg0_rva=0x2FAB00\r\n");
        CheckTrue("enter line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        OrdinalCallState state{};
        state.phase = kOrdinalPhaseExit;
        state.ordinal = 200;
        state.callIndex = 2;
        state.callerRva = 0x3BAA6ULL;
        state.arg0 = 0x140171798ULL;
        state.arg0Read = 1;
        state.arg0First = 0;
        std::strcpy(state.arg0Module, "explorer.exe");
        state.arg0Rva = 0x171798ULL;
        state.result = 0x7FF71F300000ULL;
        state.resultRead = 1;
        state.resultFirst = 0x7FFC2D0A1234ULL;
        std::strcpy(state.resultModule, "shell32.dll");
        state.resultRva = 0xA1234ULL;
        state.contextState = kDesktopContextSet;
        const int n = FormatOrdinalCallLine(line, sizeof(line), state);
        CheckEq("ordinal exit line with readable result",
            line,
            "wrp81: ordinal-probe phase=exit shell32.dll#200 #2 "
            "ret=0x00007FF71F300000 ret_read=1 "
            "ret_first=0x00007FFC2D0A1234 ret_mod=shell32.dll "
            "ret_rva=0xA1234 ctx=set\r\n");
        CheckTrue("exit line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        OrdinalCallState state{};
        state.phase = kOrdinalPhaseExit;
        state.ordinal = 54;
        state.callIndex = 1;
        state.callerRva = 0xD8BBCULL;
        state.arg0 = 0;
        state.arg0Read = 0;
        std::strcpy(state.arg0Module, "null");
        state.result = 0;
        state.resultRead = 0;
        std::strcpy(state.resultModule, "null");
        state.contextState = kDesktopContextNull;
        const int n = FormatOrdinalCallLine(line, sizeof(line), state);
        CheckEq("ordinal exit line with null context and null result",
            line,
            "wrp81: ordinal-probe phase=exit shell32.dll#54 #1 "
            "ret=0x0000000000000000 ret_read=0 "
            "ret_first=0x0000000000000000 ret_mod=null ret_rva=0x0 "
            "ctx=null\r\n");
        CheckTrue("null exit line length matches",
            n == static_cast<int>(std::strlen(line)));
    }

    {
        CheckEq("state name unknown", DesktopContextStateName(0), "unknown");
        CheckEq("state name null", DesktopContextStateName(kDesktopContextNull), "null");
        CheckEq("state name set", DesktopContextStateName(kDesktopContextSet), "set");
        CheckEq("state name out of range", DesktopContextStateName(99), "unknown");
    }

    {
        char tiny[32] = {0};
        DesktopContextState context{};
        OrdinalInstallState install{};
        OrdinalCallState call{};
        CheckTrue("undersized context buffer is rejected",
            FormatDesktopContextLine(tiny, sizeof(tiny), "periodic", context) == -1);
        CheckTrue("undersized install buffer is rejected",
            FormatOrdinalInstallLine(tiny, sizeof(tiny), install) == -1);
        CheckTrue("undersized call buffer is rejected",
            FormatOrdinalCallLine(tiny, sizeof(tiny), call) == -1);
        CheckTrue("null output is rejected",
            FormatDesktopContextLine(nullptr, 64, "periodic", context) == -1);
        CheckTrue("zero capacity is rejected",
            FormatOrdinalCallLine(line, 0, call) == -1);
    }

    if (g_failures == 0) {
        std::printf("all desktop-context-probe formatter checks passed\n");
        return 0;
    }
    std::printf("%d desktop-context-probe formatter check(s) failed\n", g_failures);
    return 1;
}
