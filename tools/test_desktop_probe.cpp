// TDD test for the read-only desktop diagnostic line.
// The line is emitted by wrp81.dll after shell init and once per second during
// a run; it must state whether Progman / SHELLDLL_DefView / SysListView32 exist,
// their owner/visibility, and the list-view item count without changing any
// window state.
#include "../src/desktop_probe.h"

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
        DesktopProbeState state{};
        state.itemCount = kDesktopItemCountAbsent;
        const int n = FormatDesktopProbeLine(line, sizeof(line), "tray-init", state);
        CheckEq("all windows absent",
            line,
            "wrp81: desktop tag=tray-init progman=none defview=none "
            "listview=none items=n/a\r\n");
        CheckTrue("absent line length matches", n == static_cast<int>(std::strlen(line)));
    }

    {
        DesktopProbeState state{};
        state.progman = 0x1234;
        state.progmanPid = 4652;
        state.progmanOurs = 1;
        state.defview = 0x5678;
        state.hostWindow = 0x1234;
        state.defviewHost = kDesktopHostProgman;
        state.defviewPid = 4652;
        state.defviewVisible = 1;
        state.listview = 0x9ABC;
        state.listviewPid = 4652;
        state.listviewVisible = 1;
        state.itemCount = 7;
        const int n = FormatDesktopProbeLine(line, sizeof(line), "periodic", state);
        CheckEq("progman-hosted visible listview with items",
            line,
            "wrp81: desktop tag=periodic "
            "progman=0x0000000000001234 progman_pid=4652 progman_ours=1 "
            "defview=0x0000000000005678 defview_host=progman "
            "hostwin=0x0000000000001234 defview_pid=4652 defview_visible=1 "
            "listview=0x0000000000009ABC listview_pid=4652 listview_visible=1 "
            "items=7\r\n");
        CheckTrue("progman line length matches", n == static_cast<int>(std::strlen(line)));
    }

    {
        DesktopProbeState state{};
        state.progman = 0x1A20;
        state.progmanPid = 4652;
        state.progmanOurs = 1;
        state.defview = 0x3040;
        state.hostWindow = 0x5060;
        state.defviewHost = kDesktopHostWorkerW;
        state.defviewPid = 4652;
        state.defviewVisible = 1;
        state.listview = 0x7080;
        state.listviewPid = 4652;
        state.listviewVisible = 0;
        state.itemCount = 0;
        const int n = FormatDesktopProbeLine(line, sizeof(line), "periodic", state);
        CheckEq("workerw-hosted hidden listview with zero items",
            line,
            "wrp81: desktop tag=periodic "
            "progman=0x0000000000001A20 progman_pid=4652 progman_ours=1 "
            "defview=0x0000000000003040 defview_host=workerw "
            "hostwin=0x0000000000005060 defview_pid=4652 defview_visible=1 "
            "listview=0x0000000000007080 listview_pid=4652 listview_visible=0 "
            "items=0\r\n");
        CheckTrue("workerw line length matches", n == static_cast<int>(std::strlen(line)));
    }

    {
        DesktopProbeState state{};
        state.progman = 0x11;
        state.progmanPid = 42;
        state.progmanOurs = 0;
        state.defview = 0x22;
        state.hostWindow = 0x11;
        state.defviewHost = kDesktopHostProgman;
        state.defviewPid = 42;
        state.defviewVisible = 1;
        state.listview = 0x33;
        state.listviewPid = 42;
        state.listviewVisible = 1;
        state.itemCount = kDesktopItemCountTimedOut;
        const int n = FormatDesktopProbeLine(line, sizeof(line), "tray-task", state);
        CheckEq("item count timeout is reported",
            line,
            "wrp81: desktop tag=tray-task "
            "progman=0x0000000000000011 progman_pid=42 progman_ours=0 "
            "defview=0x0000000000000022 defview_host=progman "
            "hostwin=0x0000000000000011 defview_pid=42 defview_visible=1 "
            "listview=0x0000000000000033 listview_pid=42 listview_visible=1 "
            "items=timeout\r\n");
        CheckTrue("timeout line length matches", n == static_cast<int>(std::strlen(line)));
    }

    {
        DesktopProbeState state{};
        const char small[16] = {0};
        (void)small;
        char tiny[32] = {0};
        const int n = FormatDesktopProbeLine(tiny, sizeof(tiny), "periodic", state);
        CheckTrue("undersized buffer is rejected", n == -1);
    }

    if (g_failures == 0) {
        std::printf("all desktop-probe formatter checks passed\n");
        return 0;
    }
    std::printf("%d desktop-probe formatter check(s) failed\n", g_failures);
    return 1;
}
