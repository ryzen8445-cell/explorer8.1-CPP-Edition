#pragma once

#include <cstdarg>
#include <cstdio>

// Read-only desktop diagnostic line.
//
// Formatting lives in a header so tools/test_desktop_probe.cpp can test it
// without loading the DLL. The live probe (src/dllmain.cpp) only reads window
// state: FindWindowW/FindWindowExW, GetWindowLongPtrW(GWL_STYLE) and
// SendMessageTimeoutW(LVM_GETITEMCOUNT). It never calls ShowWindow, changes
// styles, inserts items, or patches code.
namespace wrp81 {

enum {
    kDesktopItemCountAbsent = -1,   // no SysListView32 found
    kDesktopItemCountTimedOut = -2, // LVM_GETITEMCOUNT did not answer in time
};

enum {
    kDesktopHostNone = 0,
    kDesktopHostProgman = 1,
    kDesktopHostWorkerW = 2,
};

struct DesktopProbeState {
    unsigned long long progman;
    unsigned int progmanPid;
    int progmanOurs;
    unsigned long long defview;
    unsigned long long hostWindow;
    int defviewHost;
    unsigned int defviewPid;
    int defviewVisible;
    unsigned long long listview;
    unsigned int listviewPid;
    int listviewVisible;
    int itemCount;
};

inline int FormatDesktopProbeLine(char* out, unsigned int cap, const char* tag,
    const DesktopProbeState& state) {
    if (out == nullptr || cap == 0) {
        return -1;
    }
    out[0] = '\0';

    unsigned int used = 0;
    auto append = [&](const char* format, ...) -> bool {
        if (used >= cap) {
            return false;
        }
        va_list args;
        va_start(args, format);
        const int n = std::vsnprintf(out + used, cap - used, format, args);
        va_end(args);
        if (n < 0 || static_cast<unsigned int>(n) >= cap - used) {
            out[cap - 1] = '\0';
            return false;
        }
        used += static_cast<unsigned int>(n);
        return true;
    };

    const char* host = "none";
    if (state.defviewHost == kDesktopHostProgman) {
        host = "progman";
    } else if (state.defviewHost == kDesktopHostWorkerW) {
        host = "workerw";
    }

    bool ok = append("wrp81: desktop tag=%s ", tag != nullptr ? tag : "?");
    if (ok && state.progman != 0) {
        ok = append("progman=0x%016llX progman_pid=%u progman_ours=%d ",
            state.progman, state.progmanPid, state.progmanOurs ? 1 : 0);
    } else if (ok) {
        ok = append("progman=none ");
    }
    if (ok && state.defview != 0) {
        ok = append("defview=0x%016llX defview_host=%s hostwin=0x%016llX "
            "defview_pid=%u defview_visible=%d ",
            state.defview, host, state.hostWindow, state.defviewPid,
            state.defviewVisible ? 1 : 0);
    } else if (ok) {
        ok = append("defview=none ");
    }
    if (ok && state.listview != 0) {
        ok = append("listview=0x%016llX listview_pid=%u listview_visible=%d ",
            state.listview, state.listviewPid, state.listviewVisible ? 1 : 0);
    } else if (ok) {
        ok = append("listview=none ");
    }
    if (ok) {
        if (state.itemCount == kDesktopItemCountTimedOut) {
            ok = append("items=timeout\r\n");
        } else if (state.itemCount < 0) {
            ok = append("items=n/a\r\n");
        } else {
            ok = append("items=%d\r\n", state.itemCount);
        }
    }
    if (!ok) {
        return -1;
    }
    return static_cast<int>(used);
}

}  // namespace wrp81
