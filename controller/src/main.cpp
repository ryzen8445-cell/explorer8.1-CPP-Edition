#include "cache_installer.h"
#include "crash_logger.h"
#include "log.h"
#include "manifest.h"
#include "shell_monitor.h"
#include "shell_switch.h"
#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

#include <atomic>
#include <deque>
#include <exception>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace wrp81;

constexpr wchar_t kWindowClass[] = L"Wrp81ExplorerAlpha2ControllerWindow";
constexpr int kClientWidth = 920;
constexpr int kClientHeight = 720;

constexpr UINT kMsgLog = WM_APP + 1;
constexpr UINT kMsgStatus = WM_APP + 2;
constexpr UINT kMsgProgress = WM_APP + 3;
constexpr UINT kMsgDone = WM_APP + 4;
constexpr UINT kMsgShellState = WM_APP + 5;

constexpr int kIdBanner = 1001;
constexpr int kIdPathInfo = 1002;
constexpr int kIdStatus = 1003;
constexpr int kIdProgress = 1004;
constexpr int kIdPrepare = 1005;
constexpr int kIdUse = 1006;
constexpr int kIdRestore = 1007;
constexpr int kIdLog = 1008;

enum class Action {
    None = 0,
    Prepare = 1,
    UseExperimental = 2,
    RestoreNative = 3,
};

struct DoneResult {
    Action action = Action::None;
    bool ok = false;
    bool cacheVerified = false;
    std::wstring message;
};

class ControllerWindow {
public:
    ControllerWindow(std::filesystem::path manifestPath,
                     std::filesystem::path cacheDir,
                     std::filesystem::path logPath,
                     std::wstring experimentalName = L"explorer.exe")
        : logger_(logPath),
          monitorSystem_(),
          monitorWatcher_(),
          shellMonitor_(monitorSystem_, monitorWatcher_, logger_,
                        [this](const std::wstring& text) { postStatus(text); },
                        [this](ShellMonitor::State state, uint32_t pid) {
                            postShellState(state, pid);
                        }),
          manifestPath_(std::move(manifestPath)),
          cacheDir_(std::move(cacheDir)),
          logPath_(std::move(logPath)),
          experimentalName_(std::move(experimentalName))
    {
    }

    ~ControllerWindow()
    {
        shellMonitor_.stop();
        cancel_.store(true);
        if (worker_.joinable()) {
            worker_.join();
        }
        uninstallCrashLogger();
        releaseGdi();
    }

    ControllerWindow(const ControllerWindow&) = delete;
    ControllerWindow& operator=(const ControllerWindow&) = delete;

    bool create(HINSTANCE instance, int showCommand)
    {
        instance_ = instance;
        WNDCLASSEXW windowClass = {};
        windowClass.cbSize = sizeof(windowClass);
        windowClass.lpfnWndProc = &ControllerWindow::windowProc;
        windowClass.hInstance = instance;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hbrBackground =
            reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        windowClass.lpszClassName = kWindowClass;
        if (RegisterClassExW(&windowClass) == 0 &&
            GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
            return false;
        }

        RECT rect = {0, 0, kClientWidth, kClientHeight};
        const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU |
                            WS_MINIMIZEBOX;
        AdjustWindowRectEx(&rect, style, FALSE, 0);
        const int width = rect.right - rect.left;
        const int height = rect.bottom - rect.top;
        const int screenWidth = GetSystemMetrics(SM_CXSCREEN);
        const int screenHeight = GetSystemMetrics(SM_CYSCREEN);
        const int x = (screenWidth - width) / 2;
        const int y = (screenHeight - height) / 2;

        hwnd_ = CreateWindowExW(
            0, kWindowClass,
            L"Explorer8.1 Controller Alpha 3 - Experimental Shell Alpha 2 "
            L"(Non-Final)", style,
            x < 0 ? 0 : x, y < 0 ? 0 : y, width, height, nullptr, nullptr,
            instance, this);
        if (hwnd_ == nullptr) {
            return false;
        }
        ShowWindow(hwnd_, showCommand);
        UpdateWindow(hwnd_);
        return true;
    }

    void initialVerify()
    {
        logger_.setSink([this](const std::wstring& line) { enqueueLog(line); });
        logger_.info(L"Controller started. Manifest='" + manifestPath_.wstring() +
                     L"' Cache='" + cacheDir_.wstring() + L"' Log='" +
                     logPath_.wstring() + L"'");
        logger_.info(L"Scope: per-session only. No %WINDIR%, HKLM, or "
                     L"Winlogon\\Shell changes are made.");

        std::wstring crashError;
        if (installCrashLogger(logPath_, crashError)) {
            logger_.info(L"Crash logger installed: pre-opened handle, VEH+UEF, "
                         L"allocation-free fixed buffer");
        } else {
            logger_.warn(L"Crash logger unavailable: " + crashError);
        }

        const std::wstring nativePath = nativeExplorerPath();
        const std::wstring experimentalPath = experimentalExplorerPath();
        WinShellSystem system;
        ShellProcessInfo current;
        std::wstring shellError;
        if (system.resolveCurrentShell(current, shellError)) {
            logger_.info(L"Current shell: PID " +
                         std::to_wstring(current.pid) + L" image='" +
                         current.imagePath + L"'");
            if (samePath(current.imagePath, experimentalPath)) {
                experimentalActive_ = true;
                logger_.warn(L"Experimental Explorer already owns the shell at "
                             L"startup");
            } else if (!samePath(current.imagePath, nativePath)) {
                logger_.warn(L"Current shell image is not a known controller "
                             L"target");
            }
        } else {
            logger_.warn(L"Current shell is unknown/unverified at startup: " +
                         shellError);
        }

        Manifest manifest;
        std::wstring error;
        if (!loadManifest(manifestPath_, manifest, error)) {
            cacheVerified_ = false;
            const std::wstring message = L"Manifest error: " + error;
            logger_.error(message);
            setStatus(message);
            setProgress(0);
            updateButtons();
            return;
        }
        logger_.info(L"Loaded manifest with " +
                     std::to_wstring(manifest.items.size()) + L" pinned items");

        CacheInstaller installer(logger_);
        std::wstring report;
        cacheVerified_ = installer.verifyCache(manifest, cacheDir_, report);
        const std::wstring message =
            L"Verification/hash: " + report;
        if (cacheVerified_) {
            logger_.info(L"Startup cache verification: " + report);
        } else {
            logger_.warn(L"Startup cache verification: " + report);
        }
        setStatus(message);
        setProgress(cacheVerified_ ? 1000 : 0);
        updateButtons();
    }

private:
    static LRESULT CALLBACK windowProc(HWND hwnd, UINT message, WPARAM wParam,
                                       LPARAM lParam)
    {
        ControllerWindow* self = reinterpret_cast<ControllerWindow*>(
            GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (message == WM_NCCREATE) {
            const auto* create =
                reinterpret_cast<const CREATESTRUCTW*>(lParam);
            self = static_cast<ControllerWindow*>(create->lpCreateParams);
            if (self != nullptr) {
                self->hwnd_ = hwnd;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                                  reinterpret_cast<LONG_PTR>(self));
            }
            return DefWindowProcW(hwnd, message, wParam, lParam);
        }
        if (self != nullptr) {
            return self->handleMessage(message, wParam, lParam);
        }
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    LRESULT handleMessage(UINT message, WPARAM wParam, LPARAM lParam)
    {
        switch (message) {
        case WM_CREATE:
            return createControls() ? 0 : -1;
        case WM_COMMAND:
            handleCommand(LOWORD(wParam), HIWORD(wParam));
            return 0;
        case WM_CTLCOLORSTATIC:
            return handleStaticColor(reinterpret_cast<HDC>(wParam),
                                     reinterpret_cast<HWND>(lParam));
        case kMsgLog:
            drainLog();
            return 0;
        case kMsgStatus:
            if (lParam != 0) {
                auto* text = reinterpret_cast<std::wstring*>(lParam);
                setStatus(*text);
                delete text;
            }
            return 0;
        case kMsgProgress:
            setProgress(static_cast<int>(wParam));
            return 0;
        case kMsgDone:
            if (lParam != 0) {
                auto* result = reinterpret_cast<DoneResult*>(lParam);
                handleDone(*result);
                delete result;
            }
            return 0;
        case kMsgShellState: {
            const auto state = static_cast<ShellMonitor::State>(wParam);
            if (state == ShellMonitor::State::CrashedAfterReady ||
                state == ShellMonitor::State::ExitedBeforeReady) {
                experimentalActive_ = false;
                setProgress(0);
                updateButtons();
            }
            return 0;
        }
        case WM_CLOSE:
            return handleClose();
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd_, message, wParam, lParam);
        }
    }

    bool createControls()
    {
        uiFont_ = CreateFontW(
            -15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        bannerFont_ = CreateFontW(
            -15, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        restoreFont_ = CreateFontW(
            -15, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        logFont_ = CreateFontW(
            -13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            FIXED_PITCH | FF_MODERN, L"Consolas");
        bannerBrush_ = CreateSolidBrush(RGB(255, 244, 204));

        banner_ = CreateWindowExW(
            0, L"STATIC",
            L"EXPERIMENTAL \u2014 Explorer8.1 Alpha 2 shell (non-final), "
            L"controller Alpha 3. Per-session shell only.\r\nNever modifies "
            L"%WINDIR%, HKLM, or Winlogon\\Shell. Keep this window open while "
            L"active; Restore Native Explorer is always one click away.",
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 16, 12, 888, 52,
            hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdBanner)),
            instance_, nullptr);
        pathInfo_ = CreateWindowExW(
            0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFTNOWORDWRAP |
                                      SS_ENDELLIPSIS,
            16, 70, 888, 20, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdPathInfo)),
            instance_, nullptr);
        status_ = CreateWindowExW(
            0, L"STATIC",
            L"Verification/hash: cache not checked. Click Prepare Files.",
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 16, 94, 888, 44,
            hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdStatus)),
            instance_, nullptr);
        progress_ = CreateWindowExW(
            0, PROGRESS_CLASSW, nullptr,
            WS_CHILD | WS_VISIBLE | PBS_SMOOTH, 16, 144, 888, 22, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdProgress)),
            instance_, nullptr);
        btnPrepare_ = CreateWindowExW(
            0, L"BUTTON", L"1. Prepare Files",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 16, 176, 190,
            38, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdPrepare)),
            instance_, nullptr);
        btnUse_ = CreateWindowExW(
            0, L"BUTTON", L"2. Use Experimental Explorer 8.1",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 218, 176, 300,
            38, hwnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdUse)),
            instance_, nullptr);
        btnRestore_ = CreateWindowExW(
            0, L"BUTTON", L"3. Restore Native Explorer",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 624, 176,
            280, 38, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdRestore)), instance_,
            nullptr);
        CreateWindowExW(0, L"STATIC", L"Live log:",
                        WS_CHILD | WS_VISIBLE | SS_LEFT, 16, 226, 300, 20,
                        hwnd_, nullptr, instance_, nullptr);
        logEdit_ = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE |
                ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_READONLY,
            16, 250, 888, 454, hwnd_,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdLog)), instance_,
            nullptr);

        if (banner_ == nullptr || pathInfo_ == nullptr || status_ == nullptr ||
            progress_ == nullptr || btnPrepare_ == nullptr ||
            btnUse_ == nullptr || btnRestore_ == nullptr ||
            logEdit_ == nullptr) {
            return false;
        }

        SendMessageW(banner_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(bannerFont_), TRUE);
        SendMessageW(pathInfo_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(uiFont_), TRUE);
        SendMessageW(status_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(uiFont_), TRUE);
        SendMessageW(btnPrepare_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(uiFont_), TRUE);
        SendMessageW(btnUse_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(uiFont_), TRUE);
        SendMessageW(btnRestore_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(restoreFont_), TRUE);
        SendMessageW(logEdit_, WM_SETFONT,
                     reinterpret_cast<WPARAM>(logFont_), TRUE);
        SendMessageW(logEdit_, EM_SETLIMITTEXT, 4 * 1024 * 1024, 0);
        SendMessageW(progress_, PBM_SETRANGE, 0, MAKELPARAM(0, 1000));
        SendMessageW(progress_, PBM_SETPOS, 0, 0);

        const std::wstring info =
            L"Manifest: " + manifestPath_.wstring() + L"   |   Cache: " +
            cacheDir_.wstring() + L"   |   Log: " + logPath_.wstring();
        SetWindowTextW(pathInfo_, info.c_str());
        updateButtons();
        return true;
    }

    LRESULT handleStaticColor(HDC dc, HWND control)
    {
        if (control == banner_) {
            SetBkMode(dc, OPAQUE);
            SetBkColor(dc, RGB(255, 244, 204));
            SetTextColor(dc, RGB(140, 20, 20));
            return reinterpret_cast<LRESULT>(bannerBrush_);
        }
        SetBkMode(dc, OPAQUE);
        SetBkColor(dc, GetSysColor(COLOR_BTNFACE));
        SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
        return reinterpret_cast<LRESULT>(
            GetSysColorBrush(COLOR_BTNFACE));
    }

    std::wstring nativeExplorerPath() const
    {
        return joinPath(getWindowsDirectoryPath(), L"explorer.exe");
    }

    std::wstring experimentalExplorerPath() const
    {
        return (cacheDir_ / experimentalName_).wstring();
    }

    void setStatus(const std::wstring& text)
    {
        if (status_ != nullptr) {
            SetWindowTextW(status_, text.c_str());
        }
    }

    void setProgress(int permille)
    {
        if (progress_ != nullptr) {
            const int clamped = permille < 0 ? 0 : (permille > 1000 ? 1000 : permille);
            SendMessageW(progress_, PBM_SETPOS, static_cast<WPARAM>(clamped), 0);
        }
    }

    void updateButtons()
    {
        if (btnPrepare_ != nullptr) {
            EnableWindow(btnPrepare_, !busy_);
        }
        if (btnUse_ != nullptr) {
            EnableWindow(btnUse_,
                         !busy_ && cacheVerified_ && !experimentalActive_);
        }
        if (btnRestore_ != nullptr) {
            EnableWindow(btnRestore_, TRUE);
        }
    }

    void enqueueLog(const std::wstring& line)
    {
        {
            std::lock_guard<std::mutex> lock(logMutex_);
            logQueue_.push_back(line);
        }
        if (hwnd_ != nullptr) {
            PostMessageW(hwnd_, kMsgLog, 0, 0);
        }
    }

    void drainLog()
    {
        std::deque<std::wstring> pending;
        {
            std::lock_guard<std::mutex> lock(logMutex_);
            pending.swap(logQueue_);
        }
        if (pending.empty() || logEdit_ == nullptr) {
            return;
        }
        std::wstring batch;
        for (const std::wstring& line : pending) {
            batch += line;
            batch += L"\r\n";
        }
        const int length = GetWindowTextLengthW(logEdit_);
        SendMessageW(logEdit_, EM_SETSEL, static_cast<WPARAM>(length),
                     static_cast<LPARAM>(length));
        SendMessageW(logEdit_, EM_REPLACESEL, FALSE,
                     reinterpret_cast<LPARAM>(batch.c_str()));
        SendMessageW(logEdit_, EM_SCROLLCARET, 0, 0);
    }

    void postStatus(const std::wstring& text)
    {
        auto* copy = new std::wstring(text);
        if (hwnd_ == nullptr ||
            !PostMessageW(hwnd_, kMsgStatus, 0,
                          reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    }

    void postShellState(ShellMonitor::State state, uint32_t pid)
    {
        if (hwnd_ != nullptr) {
            PostMessageW(hwnd_, kMsgShellState,
                         static_cast<WPARAM>(state),
                         static_cast<LPARAM>(pid));
        }
    }

    void postProgress(int permille)
    {
        if (hwnd_ != nullptr) {
            PostMessageW(hwnd_, kMsgProgress,
                         static_cast<WPARAM>(permille), 0);
        }
    }

    void postDone(DoneResult result)
    {
        auto* copy = new DoneResult(std::move(result));
        if (hwnd_ == nullptr ||
            !PostMessageW(hwnd_, kMsgDone, 0,
                          reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    }

    void handleCommand(int id, int notification)
    {
        if (notification != BN_CLICKED) {
            return;
        }
        switch (id) {
        case kIdPrepare:
            onPrepareClicked();
            break;
        case kIdUse:
            onUseClicked();
            break;
        case kIdRestore:
            onRestoreClicked();
            break;
        default:
            break;
        }
    }

    void onPrepareClicked()
    {
        if (busy_) {
            return;
        }
        logger_.info(L"User clicked Prepare Files");
        startWorker(Action::Prepare);
    }

    void onUseClicked()
    {
        if (busy_ || !cacheVerified_ || experimentalActive_) {
            return;
        }
        const std::wstring warning =
            L"Experimental Windows 8.1 Explorer (Alpha 2, non-final)\r\n\r\n"
            L"This controller changes the Explorer shell only for your current "
            L"signed-in session. It never modifies %WINDIR%, HKLM, or "
            L"Winlogon\\Shell.\r\n\r\n"
            L"This build is experimental and non-final: known alpha-2 "
            L"behavior leaves the taskbar/tray without normal buttons and the "
            L"desktop without icons. You may lose normal desktop controls "
            L"until recovery completes.\r\n\r\n"
            L"Recovery is one click: Restore Native Explorer. Keep this "
            L"controller open while experimental Explorer is active.\r\n\r\n"
            L"Use the experimental Windows 8.1 Explorer for this session?";
        const int answer = MessageBoxW(
            hwnd_, warning.c_str(),
            L"Confirm Experimental Explorer 8.1 (Alpha 2, Non-Final)",
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
        if (answer != IDYES) {
            logger_.info(L"Experimental Explorer switch cancelled by user");
            return;
        }
        logger_.info(L"User confirmed experimental Explorer switch");
        startWorker(Action::UseExperimental);
    }

    void onRestoreClicked()
    {
        if (busy_) {
            pendingRestore_ = true;
            if (action_ == Action::Prepare) {
                cancel_.store(true);
            }
            logger_.warn(L"Restore Native Explorer requested while busy; "
                         L"queued restore after current action finishes");
            setStatus(L"Restore queued - waiting for current operation to "
                      L"stop, then launching native Explorer");
            updateButtons();
            return;
        }
        logger_.info(L"User clicked Restore Native Explorer");
        startWorker(Action::RestoreNative);
    }

    void startWorker(Action action)
    {
        if (busy_) {
            return;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        if (action == Action::UseExperimental ||
            action == Action::RestoreNative) {
            shellMonitor_.stop();
        }
        busy_ = true;
        action_ = action;
        cancel_.store(false);
        if (action == Action::Prepare) {
            setStatus(L"Prepare started: checking pinned manifest items...");
            setProgress(0);
        } else if (action == Action::UseExperimental) {
            setStatus(L"SwitchShell: verifying cache before switching...");
            setProgress(0);
        } else {
            setStatus(L"Restoring native Windows Explorer...");
            setProgress(0);
        }
        updateButtons();
        try {
            worker_ = std::thread([this, action]() {
                DoneResult result;
                result.action = action;
                try {
                    switch (action) {
                    case Action::Prepare:
                        runPrepare(result);
                        break;
                    case Action::UseExperimental:
                        runUseExperimental(result);
                        break;
                    case Action::RestoreNative:
                        runRestoreNative(result);
                        break;
                    default:
                        result.message = L"Unknown action";
                        break;
                    }
                } catch (const std::exception& ex) {
                    bool ok = false;
                    const std::wstring what = wideFromUtf8(ex.what(), &ok);
                    logger_.error(L"Worker exception: " +
                                  (ok ? what : L"<non-UTF8 exception>"));
                    result.ok = false;
                    result.message = L"Action failed with an exception; see log";
                } catch (...) {
                    logger_.error(L"Worker failed with an unknown exception");
                    result.ok = false;
                    result.message = L"Action failed; see log";
                }
                postDone(std::move(result));
            });
        } catch (const std::exception& ex) {
            busy_ = false;
            action_ = Action::None;
            bool ok = false;
            const std::wstring what = wideFromUtf8(ex.what(), &ok);
            const std::wstring text = L"Could not start worker thread: " +
                                      (ok ? what : L"<non-UTF8 exception>");
            logger_.error(text);
            setStatus(text);
            updateButtons();
        }
    }

    void runPrepare(DoneResult& result)
    {
        Manifest manifest;
        std::wstring error;
        if (!loadManifest(manifestPath_, manifest, error)) {
            const std::wstring message = L"Manifest error: " + error;
            logger_.error(message);
            result.ok = false;
            result.cacheVerified = false;
            result.message = message;
            return;
        }
        CacheInstaller installer(logger_);
        WinHttpTransport transport;
        const auto status = [this](const std::wstring& text) {
            postStatus(L"Verification/hash: " + text);
        };
        const auto progress = [this](int permille) {
            postProgress(permille);
        };
        const bool prepared =
            installer.prepare(manifest, cacheDir_, transport, cancel_, status,
                              progress, error);
        std::wstring report;
        const bool verified = installer.verifyCache(manifest, cacheDir_, report);
        result.cacheVerified = verified;
        if (prepared && verified) {
            result.ok = true;
            result.message = L"Verification/hash: cache " + report;
            return;
        }
        result.ok = false;
        if (cancel_.load()) {
            result.message = L"Prepare canceled - partial temp deleted; cache "
                             L"verification: " + report;
            logger_.warn(result.message);
        } else {
            result.message = L"Prepare failed: " +
                             (error.empty() ? report : error);
            logger_.error(result.message);
        }
    }

    void runUseExperimental(DoneResult& result)
    {
        Manifest manifest;
        std::wstring error;
        if (!loadManifest(manifestPath_, manifest, error)) {
            const std::wstring message = L"Manifest error: " + error;
            logger_.error(message);
            result.ok = false;
            result.cacheVerified = false;
            result.message = message;
            return;
        }
        CacheInstaller installer(logger_);
        std::wstring report;
        if (!installer.verifyCache(manifest, cacheDir_, report)) {
            logger_.error(L"Use aborted: cache verification failed: " + report);
            result.ok = false;
            result.cacheVerified = false;
            result.message = L"Cache verification failed: " + report;
            return;
        }
        result.cacheVerified = true;
        logger_.info(L"Cache re-verified before SwitchShell: " + report);

        WinShellSystem system;
        const std::wstring nativePath = nativeExplorerPath();
        const std::wstring experimentalPath = experimentalExplorerPath();
        ShellSwitcher switcher(
            system, logger_, nativePath, experimentalPath,
            [this](const std::wstring& text) { postStatus(text); });
        uint32_t experimentalPid = 0;
        const bool switched = switcher.switchToExperimental(&experimentalPid);
        result.ok = switched;
        if (switched) {
            if (experimentalPid != 0) {
                std::wstring monitorError;
                if (!shellMonitor_.start(experimentalPid, experimentalPath,
                                         ShellMonitor::kReadinessDelayMs,
                                         &monitorError, nativePath)) {
                    logger_.warn(L"SHELL_MONITOR_START_FAILED pid=" +
                                 std::to_wstring(experimentalPid) + L": " +
                                 monitorError);
                }
            } else {
                logger_.warn(L"SHELL_MONITOR_START_FAILED pid=0: switch "
                             L"reported success without a shell PID");
            }
            result.message =
                L"Experimental Explorer 8.1 active (Alpha 2, non-final). Keep "
                L"this controller open; Restore Native Explorer is available.";
            logger_.info(L"Use experimental Explorer: switch succeeded");
            return;
        }
        ShellProcessInfo current;
        std::wstring resolveError;
        if (system.resolveCurrentShell(current, resolveError) &&
            samePath(current.imagePath, nativePath)) {
            result.message =
                L"Experimental switch failed; native Explorer is active after "
                L"fallback. See log for details.";
        } else {
            result.message =
                L"Experimental switch failed; current shell is not confirmed. "
                L"Use Restore Native Explorer and see log.";
        }
        logger_.error(result.message);
    }

    void runRestoreNative(DoneResult& result)
    {
        WinShellSystem system;
        ShellSwitcher switcher(
            system, logger_, nativeExplorerPath(), experimentalExplorerPath(),
            [this](const std::wstring& text) { postStatus(text); });
        const bool restored = switcher.restoreNative();
        result.ok = restored;
        if (restored) {
            result.message = L"Native Windows Explorer active.";
            logger_.info(L"Restore native Explorer: succeeded");
        } else {
            result.message =
                L"Restore failed - see log. Restore Native Explorer remains "
                L"available; if shell ownership is unknown, recovery may need "
                L"a fresh sign-in.";
            logger_.error(L"Restore native Explorer: failed");
        }
    }

    void handleDone(const DoneResult& result)
    {
        if (worker_.joinable()) {
            worker_.join();
        }
        busy_ = false;
        action_ = Action::None;
        if (result.action == Action::Prepare) {
            cacheVerified_ = result.cacheVerified;
            setProgress(result.ok ? 1000 : 0);
        } else if (result.action == Action::UseExperimental) {
            cacheVerified_ = result.cacheVerified;
            experimentalActive_ = result.ok;
            setProgress(result.ok ? 1000 : 0);
        } else if (result.action == Action::RestoreNative) {
            if (result.ok) {
                experimentalActive_ = false;
                setProgress(1000);
            }
        }
        setStatus(result.message);
        updateButtons();
        if (pendingRestore_) {
            pendingRestore_ = false;
            logger_.info(L"Running queued Restore Native Explorer");
            startWorker(Action::RestoreNative);
        }
    }

    LRESULT handleClose()
    {
        if (busy_) {
            MessageBoxW(hwnd_,
                        L"An operation is still running. Wait for it to finish "
                        L"before closing the controller.",
                        L"Explorer8.1 Controller", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (experimentalActive_) {
            const int answer = MessageBoxW(
                hwnd_,
                L"Experimental Explorer 8.1 (Alpha 2, non-final) is active.\r\n"
                L"\r\nClosing this controller removes one-click recovery for "
                L"this session. Keep it open unless you have another way to "
                L"restore native Explorer.\r\n\r\nClose anyway?",
                L"Experimental Explorer Active",
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
            if (answer != IDYES) {
                logger_.warn(L"Controller close cancelled while experimental "
                             L"Explorer active");
                return 0;
            }
        }
        logger_.info(L"Controller closing");
        DestroyWindow(hwnd_);
        return 0;
    }

    void releaseGdi()
    {
        if (uiFont_ != nullptr) {
            DeleteObject(uiFont_);
            uiFont_ = nullptr;
        }
        if (bannerFont_ != nullptr) {
            DeleteObject(bannerFont_);
            bannerFont_ = nullptr;
        }
        if (restoreFont_ != nullptr) {
            DeleteObject(restoreFont_);
            restoreFont_ = nullptr;
        }
        if (logFont_ != nullptr) {
            DeleteObject(logFont_);
            logFont_ = nullptr;
        }
        if (bannerBrush_ != nullptr) {
            DeleteObject(bannerBrush_);
            bannerBrush_ = nullptr;
        }
    }

    HINSTANCE instance_ = nullptr;
    HWND hwnd_ = nullptr;
    HWND banner_ = nullptr;
    HWND pathInfo_ = nullptr;
    HWND status_ = nullptr;
    HWND progress_ = nullptr;
    HWND btnPrepare_ = nullptr;
    HWND btnUse_ = nullptr;
    HWND btnRestore_ = nullptr;
    HWND logEdit_ = nullptr;
    HFONT uiFont_ = nullptr;
    HFONT bannerFont_ = nullptr;
    HFONT restoreFont_ = nullptr;
    HFONT logFont_ = nullptr;
    HBRUSH bannerBrush_ = nullptr;

    Logger logger_;
    WinShellSystem monitorSystem_;
    WinProcessWatcher monitorWatcher_;
    ShellMonitor shellMonitor_;
    std::filesystem::path manifestPath_;
    std::filesystem::path cacheDir_;
    std::filesystem::path logPath_;
    std::wstring experimentalName_;

    bool cacheVerified_ = false;
    bool experimentalActive_ = false;
    bool busy_ = false;
    bool pendingRestore_ = false;
    Action action_ = Action::None;
    std::atomic<bool> cancel_{false};
    std::thread worker_;

    std::mutex logMutex_;
    std::deque<std::wstring> logQueue_;
};

std::filesystem::path absolutePath(const std::wstring& value)
{
    std::error_code ec;
    std::filesystem::path path = std::filesystem::absolute(
        std::filesystem::path(value), ec);
    if (ec) {
        return std::filesystem::path(value).lexically_normal();
    }
    return path.lexically_normal();
}

void showUsage(const wchar_t* error)
{
    std::wstring text;
    if (error != nullptr) {
        text += error;
        text += L"\r\n\r\n";
    }
    text += L"Usage: explorer81_controller.exe [--manifest <file>] "
            L"[--cache <dir>] [--log <file>] "
            L"[--experimental-name <file>]\r\n\r\n"
            L"Defaults:\r\n"
            L"  manifest          = <exe folder>\\manifest.txt\r\n"
            L"  cache             = %LocalAppData%\\Explorer8.1\\cache\r\n"
            L"  log               = %LocalAppData%\\Explorer8.1\\controller.log\r\n"
            L"  experimental-name = explorer.exe";
    MessageBoxW(nullptr, text.c_str(), L"Explorer8.1 Controller Alpha 3",
                MB_OK | (error != nullptr ? MB_ICONERROR : MB_ICONINFORMATION));
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int showCommand)
{
    INITCOMMONCONTROLSEX controls = {};
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&controls);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::filesystem::path manifestPath =
        std::filesystem::path(getModuleDirectory()) / L"manifest.txt";
    std::filesystem::path cacheDir =
        std::filesystem::path(getLocalAppDataDirectory()) /
        L"Explorer8.1" / L"cache";
    std::filesystem::path logPath =
        std::filesystem::path(getLocalAppDataDirectory()) /
        L"Explorer8.1" / L"controller.log";
    std::wstring experimentalName = L"explorer.exe";

    if (argv != nullptr) {
        for (int i = 1; i < argc; ++i) {
            const std::wstring arg = argv[i];
            if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
                showUsage(nullptr);
                LocalFree(argv);
                return 0;
            }
            if (arg == L"--manifest" || arg == L"--cache" ||
                arg == L"--log" || arg == L"--experimental-name") {
                if (i + 1 >= argc) {
                    showUsage((L"Missing value for " + arg).c_str());
                    LocalFree(argv);
                    return 2;
                }
                const std::wstring value = argv[++i];
                if (arg == L"--manifest") {
                    manifestPath = absolutePath(value);
                } else if (arg == L"--cache") {
                    cacheDir = absolutePath(value);
                } else if (arg == L"--log") {
                    logPath = absolutePath(value);
                } else {
                    if (value.empty() ||
                        value.find_first_of(L"\\/:") != std::wstring::npos ||
                        value == L"." || value == L"..") {
                        showUsage(L"Invalid value for --experimental-name "
                                  L"(expected a plain filename)");
                        LocalFree(argv);
                        return 2;
                    }
                    experimentalName = value;
                }
                continue;
            }
            showUsage((L"Unknown argument: " + arg).c_str());
            LocalFree(argv);
            return 2;
        }
        LocalFree(argv);
    }

    ControllerWindow controller(manifestPath, cacheDir, logPath,
                                std::move(experimentalName));
    if (!controller.create(instance, showCommand)) {
        MessageBoxW(nullptr,
                    L"Failed to create the Explorer8.1 controller window.",
                    L"Explorer8.1 Controller", MB_OK | MB_ICONERROR);
        return 1;
    }
    controller.initialVerify();

    MSG message = {};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return static_cast<int>(message.wParam);
}
