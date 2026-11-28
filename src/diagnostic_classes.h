#pragma once

#include <windows.h>

#include <cstddef>
#include <cwchar>

// Snapshot captured by the twinui.pcshell.dll site ABI probe hook. Layout must
// match tools/test_pcshell_site_probe.cpp byte-for-byte.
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

// Snapshot captured by the serviceprovider.dll vtable+0x28 ABI probe hook.
// Layout must match tools/test_serviceprovider_vtable28_probe.cpp byte-for-byte.
struct Wrp81ServiceProviderProbeSnapshot {
    ULONG_PTR componentThis;
    ULONG_PTR vtable;
    ULONG_PTR targetFn;
    LONG hr;
    char module[128];
    ULONG_PTR moduleRva;
};

// Snapshot captured by the twinui.dll FUN_1800873d0 vtable+0x38 probe hook.
// Layout must match tools/test_twinui_vtable38_probe.cpp byte-for-byte.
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

// Snapshot captured by the twinui.dll FUN_18009c670 branch probe hooks. Layout
// must match tools/test_twinui_9c670_branch_probe.cpp byte-for-byte.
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

// Snapshot captured by the log-only subcall probe around the pinned
// twinui.pcshell.dll 9c670 chain. The state fields are the value at helper
// object +0x130 at entry to and return from FUN_1803523B8, not the earlier
// state-bit write inside FUN_180353090. Layout must match
// tools/test_twinui_9c670_subcall_probe.cpp byte-for-byte.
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

// Snapshot of the twinui.pcshell.dll global +0x98 -> vtable+0x20 chain that
// FUN_1801cc9f0 dispatches through. Captured read-only immediately before the
// RaiseFailFastException forwarder. Layout must match
// tools/test_pcshell_global_diagnostic.cpp byte-for-byte.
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
    unsigned stage; // 0 ok; 1 no module; 2 global unreadable; 3 null object;
                    // 4 slot98 unreadable/null; 5 vtable unreadable/null;
                    // 6 target unreadable/null; 7 target module unresolved.
};

// Snapshot captured immediately after the real ext-ms-win-ntuser-window-l1-1-4
// ordinal-2564 call. Layout must match tools/test_user32_ordinal2564_shim.cpp
// byte-for-byte. The log-first phase never changes ret or error.
struct Wrp81Ordinal2564Snapshot {
    ULONG_PTR hwnd;
    UINT opcode;
    ULONG_PTR ret;
    DWORD error;
    char className[128];
    char targetModule[128];
    ULONG_PTR iatRva;
};

// Diagnostic-only classification of window classes whose creation and
// creation-message lifecycle wrp81.dll logs. Kept as a pure predicate so the
// exact set is verifiable by tools/test_diagnostic_classes.exe without loading
// the DLL or launching explorer.
//
// FUN_14004cbb0 registers TrayNotifyWnd, TrayClockWClass,
// TrayShowDesktopButtonWClass and TrayInputIndicatorWClass, then calls
// FUN_14005fa10(..., L"TrayNotifyWnd", ...); the returned HWND is stored in
// object+0xe0. Those nested creates, plus the SysPager/ToolbarWindow32 chain
// they own, are the exact windows whose NULL return is under investigation.
inline bool Wrp81IsDiagnosticWindowClass(const wchar_t* cls) noexcept {
    if (cls == nullptr || IS_INTRESOURCE(cls)) {
        return false;
    }
    if (std::wcsncmp(cls, L"Tray", 4) == 0) {
        return true;
    }
    return std::wcscmp(cls, L"Shell_TrayWnd") == 0 ||
           std::wcscmp(cls, L"Progman") == 0 ||
           std::wcscmp(cls, L"SysPager") == 0 ||
           std::wcscmp(cls, L"ToolbarWindow32") == 0 ||
           std::wcscmp(cls, L"NotifyIconOverflowWindow") == 0 ||
           std::wcscmp(cls, L"SysLink") == 0 ||
           std::wcscmp(cls, L"tooltips_class32") == 0;
}
