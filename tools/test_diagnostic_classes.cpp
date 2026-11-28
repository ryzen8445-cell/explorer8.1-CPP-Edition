// TDD test for the diagnostic window-class classifier added for the
// Shell_TrayWnd NULL-return probe. The nested child creates that decide
// object+0xe0 use the Tray* / SysPager / ToolbarWindow32 classes, so every one
// of them must be classified as diagnostic; unrelated shell windows must not.
#include "../src/diagnostic_classes.h"

#include <cstdio>

namespace {

int g_failures = 0;

void Check(bool condition, const char* what) {
    if (condition) {
        std::printf("PASS: %s\n", what);
    } else {
        std::printf("FAIL: %s\n", what);
        ++g_failures;
    }
}

}  // namespace

int main() {
    // Legacy coverage must be preserved.
    Check(Wrp81IsDiagnosticWindowClass(L"Shell_TrayWnd"),
        "Shell_TrayWnd is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"Progman"),
        "Progman is diagnostic");

    // Every registered child of FUN_14004cbb0, plus the nested toolbar chain.
    Check(Wrp81IsDiagnosticWindowClass(L"TrayNotifyWnd"),
        "TrayNotifyWnd is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"TrayClockWClass"),
        "TrayClockWClass is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"TrayShowDesktopButtonWClass"),
        "TrayShowDesktopButtonWClass is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"TrayInputIndicatorWClass"),
        "TrayInputIndicatorWClass is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"SysPager"),
        "SysPager is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"ToolbarWindow32"),
        "ToolbarWindow32 is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"NotifyIconOverflowWindow"),
        "NotifyIconOverflowWindow is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"SysLink"),
        "SysLink is diagnostic");
    Check(Wrp81IsDiagnosticWindowClass(L"tooltips_class32"),
        "tooltips_class32 is diagnostic");

    // Unrelated shell windows stay excluded so the trace stays narrow.
    Check(!Wrp81IsDiagnosticWindowClass(L"Start"),
        "Start is not diagnostic");
    Check(!Wrp81IsDiagnosticWindowClass(L"WorkerW"),
        "WorkerW is not diagnostic");
    Check(!Wrp81IsDiagnosticWindowClass(nullptr),
        "null class is not diagnostic");
    Check(!Wrp81IsDiagnosticWindowClass(reinterpret_cast<const wchar_t*>(1)),
        "integer-resource class is not diagnostic");

    std::printf("RESULT failures=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
