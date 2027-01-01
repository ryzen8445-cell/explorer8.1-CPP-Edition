#include "shell_switch.h"

#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commctrl.h>

#include <algorithm>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <utility>
#include <vector>

namespace wrp81 {

namespace {

constexpr DWORD kWrp81DwmwaCloaked = 14;

bool queryProcessImage(HANDLE process, std::wstring& image,
                       std::wstring& error);

using DwmGetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, PVOID, DWORD);

DwmGetWindowAttributeFn resolveDwmGetWindowAttribute()
{
    HMODULE dwm = GetModuleHandleW(L"dwmapi.dll");
    if (dwm == nullptr) {
        dwm = LoadLibraryW(L"dwmapi.dll");
    }
    if (dwm == nullptr) {
        return nullptr;
    }
    FARPROC proc = GetProcAddress(dwm, "DwmGetWindowAttribute");
    DwmGetWindowAttributeFn fn = nullptr;
    static_assert(sizeof(fn) == sizeof(proc), "function pointer size");
    std::memcpy(&fn, &proc, sizeof(fn));
    return fn;
}

struct TextInputEnumContext {
    std::vector<ShellTextInputWindowDiagnostic>* out = nullptr;
    DwmGetWindowAttributeFn dwmGetWindowAttribute = nullptr;
};

BOOL CALLBACK EnumTextInputWindowsProc(HWND window, LPARAM lParam)
{
    auto* context = reinterpret_cast<TextInputEnumContext*>(lParam);
    if (context == nullptr || context->out == nullptr) {
        return TRUE;
    }
    if (context->out->size() >= 8) {
        return FALSE;
    }
    wchar_t className[128] = {};
    const int classLength =
        GetClassNameW(window, className, ARRAYSIZE(className));
    if (classLength <= 0) {
        return TRUE;
    }
    wchar_t title[256] = {};
    const int titleLength =
        GetWindowTextW(window, title, ARRAYSIZE(title));

    const bool coreClass =
        toLowerAscii(className) == L"windows.ui.core.corewindow";
    const bool titleMatch =
        titleLength > 0 &&
        toLowerAscii(std::wstring(title, titleLength)) ==
            L"microsoft text input application";

    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid == 0) {
        return TRUE;
    }
    std::wstring image;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process != nullptr) {
        std::wstring queryError;
        if (!queryProcessImage(process, image, queryError)) {
            image.clear();
        }
        CloseHandle(process);
    }
    const bool hostImage =
        !image.empty() && toLowerAscii(fileNameOf(image)) == L"textinputhost.exe";

    // Log only the TextInputHost CoreWindow or the exact Text Input
    // Application title so unrelated CoreWindows do not flood the log.
    if (!titleMatch && !hostImage) {
        return TRUE;
    }

    ShellTextInputWindowDiagnostic diagnostic;
    diagnostic.pid = static_cast<uint32_t>(pid);
    diagnostic.imagePath = image;
    diagnostic.className.assign(className, static_cast<size_t>(classLength));
    if (titleLength > 0) {
        diagnostic.title.assign(title, static_cast<size_t>(titleLength));
    }
    diagnostic.visible = IsWindowVisible(window) != FALSE;
    const LONG_PTR exStyle = GetWindowLongPtrW(window, GWL_EXSTYLE);
    diagnostic.toolWindow = (exStyle & WS_EX_TOOLWINDOW) != 0;
    if (context->dwmGetWindowAttribute != nullptr) {
        DWORD cloaked = 0;
        if (SUCCEEDED(context->dwmGetWindowAttribute(
                window, kWrp81DwmwaCloaked, &cloaked, sizeof(cloaked)))) {
            diagnostic.cloakedKnown = true;
            diagnostic.cloaked = cloaked != 0;
        }
    }
    context->out->push_back(std::move(diagnostic));
    (void)coreClass;
    return TRUE;
}

void appendDiagnostics(std::vector<ShellTextInputWindowDiagnostic>& out)
{
    TextInputEnumContext context;
    context.out = &out;
    context.dwmGetWindowAttribute = resolveDwmGetWindowAttribute();
    EnumWindows(&EnumTextInputWindowsProc, reinterpret_cast<LPARAM>(&context));
}

bool isVisibleWindow(HWND window)
{
    return window != nullptr && IsWindow(window) && IsWindowVisible(window);
}

HWND findChildByClass(HWND parent, const wchar_t* className)
{
    return parent != nullptr
               ? FindWindowExW(parent, nullptr, className, nullptr)
               : nullptr;
}

HWND findStartButton(HWND taskbar)
{
    HWND start = findChildByClass(taskbar, L"Start");
    if (start == nullptr) {
        start = findChildByClass(taskbar, L"StartButton");
    }
    if (start == nullptr) {
        start = FindWindowW(L"Start", nullptr);
    }
    return start;
}

HWND findTrayClock(HWND taskbar)
{
    HWND notify = findChildByClass(taskbar, L"TrayNotifyWnd");
    HWND clock = findChildByClass(notify, L"TrayClockWClass");
    if (clock == nullptr) {
        clock = findChildByClass(notify, L"TrayClockW");
    }
    if (clock == nullptr) {
        clock = FindWindowW(L"TrayClockWClass", nullptr);
    }
    return clock;
}

HWND findDesktopIconView()
{
    HWND progman = FindWindowW(L"Progman", L"Program Manager");
    HWND defView = findChildByClass(progman, L"SHELLDLL_DefView");
    if (defView == nullptr) {
        HWND worker = nullptr;
        for (;;) {
            worker = FindWindowExW(nullptr, worker, L"WorkerW", nullptr);
            if (worker == nullptr) {
                break;
            }
            defView = findChildByClass(worker, L"SHELLDLL_DefView");
            if (defView != nullptr) {
                break;
            }
        }
    }
    return findChildByClass(defView, L"SysListView32");
}

int countTaskbarWindows(HWND taskbar)
{
    HWND rebar = findChildByClass(taskbar, L"ReBarWindow32");
    HWND taskList = findChildByClass(rebar, L"MSTaskListWClass");
    if (taskList == nullptr) {
        taskList = findChildByClass(taskbar, L"MSTaskListWClass");
    }
    if (taskList == nullptr) {
        return 0;
    }
    const LRESULT count = SendMessageW(taskList, TB_BUTTONCOUNT, 0, 0);
    return count > 0 ? static_cast<int>(count) : 0;
}

bool queryProcessImage(HANDLE process, std::wstring& image,
                       std::wstring& error)
{
    std::vector<wchar_t> buffer(1024);
    for (;;) {
        DWORD size = static_cast<DWORD>(buffer.size());
        if (QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) {
            image.assign(buffer.data(), size);
            return true;
        }
        const DWORD code = GetLastError();
        if (code == ERROR_INSUFFICIENT_BUFFER && buffer.size() < 32768) {
            buffer.resize(buffer.size() * 2);
            continue;
        }
        error = L"QueryFullProcessImageNameW failed: " +
                win32ErrorText(code);
        return false;
    }
}

} // namespace

bool ShellTextInputWindowDiagnostic::isTextInputHost() const
{
    return !imagePath.empty() &&
           toLowerAscii(fileNameOf(imagePath)) == L"textinputhost.exe";
}

bool ShellTextInputWindowDiagnostic::isCoreWindow() const
{
    return toLowerAscii(className) == L"windows.ui.core.corewindow";
}

std::wstring ShellTextInputWindowDiagnostic::describe() const
{
    return L"pid=" + std::to_wstring(pid) + L" image='" + imagePath +
           L"' class='" + className + L"' title='" + title + L"' visible=" +
           (visible ? L"1" : L"0") + L" toolwindow=" +
           (toolWindow ? L"1" : L"0") + L" cloaked=" +
           (cloaked ? L"1" : L"0") + L" cloaked_known=" +
           (cloakedKnown ? L"1" : L"0");
}

std::wstring ShellReadiness::describe() const
{
    return L"start=" + std::wstring(startButton ? L"1" : L"0") +
           L" tray_clock=" + std::wstring(trayClock ? L"1" : L"0") +
           L" desktop_icons=" + std::wstring(desktopIcons ? L"1" : L"0") +
           L" taskbar=" + std::wstring(taskbarPresent ? L"1" : L"0") +
           L" taskbar_windows=" + std::to_wstring(taskbarWindowCount) +
           L" textinput_windows=" +
           std::to_wstring(textInputDiagnostics.size());
}

bool WinShellSystem::resolveCurrentShell(ShellProcessInfo& shell,
                                         std::wstring& error)
{
    HWND shellWindow = GetShellWindow();
    if (shellWindow == nullptr || !IsWindow(shellWindow)) {
        error = L"GetShellWindow returned no valid shell window";
        return false;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(shellWindow, &pid);
    if (pid == 0) {
        error = L"GetWindowThreadProcessId returned PID 0";
        return false;
    }
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process == nullptr) {
        error = L"OpenProcess(PID " + std::to_wstring(pid) + L") failed: " +
                win32ErrorText(GetLastError());
        return false;
    }
    std::wstring image;
    std::wstring queryError;
    const bool queried = queryProcessImage(process, image, queryError);
    CloseHandle(process);
    if (!queried) {
        error = queryError;
        return false;
    }

    HWND recheck = GetShellWindow();
    DWORD recheckPid = 0;
    if (recheck != shellWindow || recheck == nullptr) {
        error = L"Shell window changed while resolving its process";
        return false;
    }
    GetWindowThreadProcessId(recheck, &recheckPid);
    if (recheckPid != pid) {
        error = L"Shell PID changed while resolving its process";
        return false;
    }
    if (image.empty()) {
        error = L"Shell process image path is empty";
        return false;
    }

    shell.pid = static_cast<uint32_t>(pid);
    shell.imagePath = image;
    return true;
}

bool WinShellSystem::requestGracefulExit(const ShellProcessInfo& shell,
                                         std::wstring& error)
{
    ShellProcessInfo current;
    if (!resolveCurrentShell(current, error)) {
        return false;
    }
    if (current.pid != shell.pid || !samePath(current.imagePath, shell.imagePath)) {
        error = L"Shell ownership changed before graceful exit request";
        return false;
    }
    HWND shellWindow = GetShellWindow();
    if (shellWindow == nullptr || !IsWindow(shellWindow)) {
        error = L"Shell window disappeared before WM_CLOSE";
        return false;
    }
    if (!PostMessageW(shellWindow, WM_CLOSE, 0, 0)) {
        error = L"PostMessageW(WM_CLOSE) failed: " +
                win32ErrorText(GetLastError());
        return false;
    }
    return true;
}

bool WinShellSystem::waitForExit(uint32_t pid, uint32_t timeoutMs)
{
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                                 FALSE, pid);
    if (process == nullptr) {
        return GetLastError() == ERROR_INVALID_PARAMETER;
    }
    const DWORD wait = WaitForSingleObject(process, timeoutMs);
    CloseHandle(process);
    return wait == WAIT_OBJECT_0;
}

bool WinShellSystem::terminateVerifiedProcess(
    uint32_t pid, const std::wstring& expectedImagePath, std::wstring& error)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION |
                                     PROCESS_TERMINATE | SYNCHRONIZE,
                                 FALSE, pid);
    if (process == nullptr) {
        const DWORD code = GetLastError();
        if (code == ERROR_INVALID_PARAMETER) {
            return true;
        }
        error = L"OpenProcess(PID " + std::to_wstring(pid) + L") failed: " +
                win32ErrorText(code);
        return false;
    }

    const DWORD handlePid = GetProcessId(process);
    if (handlePid != pid) {
        error = L"Process handle PID mismatch; refusing to stop it";
        CloseHandle(process);
        return false;
    }

    std::wstring actualImage;
    std::wstring queryError;
    if (!queryProcessImage(process, actualImage, queryError)) {
        error = queryError;
        CloseHandle(process);
        return false;
    }
    if (!samePath(actualImage, expectedImagePath)) {
        error = L"Refusing to stop PID " + std::to_wstring(pid) +
                L": actual image '" + actualImage + L"' does not match '" +
                expectedImagePath + L"'";
        CloseHandle(process);
        return false;
    }

    DWORD exitCode = 0;
    if (GetExitCodeProcess(process, &exitCode) && exitCode != STILL_ACTIVE) {
        CloseHandle(process);
        return true;
    }
    if (!TerminateProcess(process, 1)) {
        error = L"TerminateProcess(PID " + std::to_wstring(pid) +
                L") failed: " + win32ErrorText(GetLastError());
        CloseHandle(process);
        return false;
    }
    WaitForSingleObject(process, 3000);
    CloseHandle(process);
    return true;
}

namespace {

std::vector<wchar_t> buildExperimentalEnvBlock(const std::wstring& workingDirectory)
{
    auto hasKey = [](const std::vector<std::wstring>& entries,
                     const std::wstring& key) -> bool {
        const std::wstring prefix = key + L"=";
        for (const auto& e : entries) {
            if (e.size() >= prefix.size() &&
                _wcsnicmp(e.c_str(), prefix.c_str(), prefix.size()) == 0) {
                return true;
            }
        }
        return false;
    };

    std::vector<std::wstring> entries;
    if (LPWCH raw = GetEnvironmentStringsW()) {
        const wchar_t* p = raw;
        while (*p != L'\0') {
            std::wstring entry(p);
            p += entry.size() + 1;
            entries.push_back(std::move(entry));
        }
        FreeEnvironmentStringsW(raw);
    }

    auto ensureDefault = [&](const wchar_t* key, const std::wstring& value) {
        if (!hasKey(entries, key)) {
            entries.push_back(std::wstring(key) + L"=" + value);
        }
    };

    ensureDefault(L"EXPLORER81_CLOCK_LIVE_DRAW", L"1");
    ensureDefault(L"EXPLORER81_CLOCK_ALPHA_DRAW", L"1");
    ensureDefault(L"EXPLORER81_START_BUTTON_DRAW", L"1");
    ensureDefault(L"EXPLORER81_LOG_BUFFERED", L"1");
    ensureDefault(L"EXPLORER81_TASKBAR_BLUR", L"1");
    if (!workingDirectory.empty()) {
        const std::filesystem::path themeDir =
            std::filesystem::path(workingDirectory) / L"themes" / L"win81";
        const std::wstring aeroPath = (themeDir / L"aero.msstyles").wstring();
        const std::wstring aerolitePath =
            (themeDir / L"aerolite.msstyles").wstring();
        if (fileExistsRegular(aeroPath)) {
            ensureDefault(L"EXPLORER81_THEME_PATH", aeroPath);
        } else if (fileExistsRegular(aerolitePath)) {
            ensureDefault(L"EXPLORER81_THEME_PATH", aerolitePath);
        }
    }

    std::vector<wchar_t> block;
    for (const auto& e : entries) {
        block.insert(block.end(), e.begin(), e.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

}  // namespace

bool WinShellSystem::launchProcess(const std::wstring& imagePath,
                                   const std::wstring& workingDirectory,
                                   uint32_t& pid, std::wstring& error)
{
    if (!fileExistsRegular(imagePath)) {
        error = L"Executable does not exist: " + imagePath;
        return false;
    }
    if (!workingDirectory.empty() && !directoryExists(workingDirectory)) {
        error = L"Working directory does not exist: " + workingDirectory;
        return false;
    }

    const bool isNative =
        _wcsicmp(imagePath.c_str(), L"C:\\Windows\\explorer.exe") == 0;
    std::vector<wchar_t> envBlock;
    LPVOID envPtr = nullptr;
    if (!isNative) {
        envBlock = buildExperimentalEnvBlock(workingDirectory);
        if (!envBlock.empty()) {
            envPtr = envBlock.data();
        }
    }

    std::wstring commandLine = L"\"" + imagePath + L"\"";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process = {};
    const wchar_t* workingDir =
        workingDirectory.empty() ? nullptr : workingDirectory.c_str();
    if (!CreateProcessW(imagePath.c_str(), commandLine.data(), nullptr, nullptr,
                        FALSE, CREATE_UNICODE_ENVIRONMENT, envPtr, workingDir,
                        &startup, &process)) {
        error = L"CreateProcessW failed for '" + imagePath + L"': " +
                win32ErrorText(GetLastError());
        return false;
    }
    pid = static_cast<uint32_t>(process.dwProcessId);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}

bool WinShellSystem::waitForShellOwnership(uint32_t pid,
                                           const std::wstring& expectedImagePath,
                                           uint32_t timeoutMs,
                                           std::wstring& error)
{
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    std::wstring lastState = L"no shell resolution attempted";
    for (;;) {
        ShellProcessInfo current;
        std::wstring resolveError;
        if (resolveCurrentShell(current, resolveError)) {
            if (current.pid == pid &&
                samePath(current.imagePath, expectedImagePath)) {
                return true;
            }
            lastState = L"shell held by PID " + std::to_wstring(current.pid) +
                        L" image '" + current.imagePath + L"'";
        } else {
            lastState = resolveError;
        }
        if (GetTickCount64() >= deadline) {
            break;
        }
        Sleep(100);
    }
    error = L"Timed out after " + std::to_wstring(timeoutMs) +
            L" ms waiting for PID " + std::to_wstring(pid) +
            L" ('" + expectedImagePath + L"') to own the shell; last state: " +
            lastState;
    return false;
}

bool WinShellSystem::isProcessAliveWithImage(uint32_t pid,
                                             const std::wstring& expectedImagePath)
{
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                 FALSE, pid);
    if (process == nullptr) {
        return false;
    }
    DWORD exitCode = 0;
    bool alive = GetExitCodeProcess(process, &exitCode) && exitCode == STILL_ACTIVE;
    std::wstring actualImage;
    std::wstring error;
    if (alive) {
        alive = queryProcessImage(process, actualImage, error) &&
                samePath(actualImage, expectedImagePath);
    }
    CloseHandle(process);
    return alive;
}

bool WinShellSystem::fileExists(const std::wstring& path)
{
    return fileExistsRegular(path);
}

ShellReadiness WinShellSystem::probeReadiness()
{
    ShellReadiness readiness;
    HWND taskbar = FindWindowW(L"Shell_TrayWnd", nullptr);
    readiness.taskbarPresent = isVisibleWindow(taskbar);
    readiness.startButton = isVisibleWindow(findStartButton(taskbar));
    readiness.trayClock = isVisibleWindow(findTrayClock(taskbar));
    readiness.desktopIcons = isVisibleWindow(findDesktopIconView());
    readiness.taskbarWindowCount = countTaskbarWindows(taskbar);
    appendDiagnostics(readiness.textInputDiagnostics);
    return readiness;
}

ShellSwitcher::ShellSwitcher(ShellSystem& system, Logger& logger,
                             std::wstring nativeExplorerPath,
                             std::wstring experimentalExplorerPath,
                             StatusCallback status)
    : system_(system),
      logger_(logger),
      nativeExplorerPath_(std::move(nativeExplorerPath)),
      experimentalExplorerPath_(std::move(experimentalExplorerPath)),
      status_(std::move(status))
{
}

void ShellSwitcher::setStatus(const std::wstring& status)
{
    if (status_) {
        status_(status);
    }
}

bool ShellSwitcher::validateCurrentShell(ShellProcessInfo& shell, bool& isNative,
                                         bool& isExperimental)
{
    std::wstring error;
    if (!system_.resolveCurrentShell(shell, error)) {
        logger_.error(L"ABORT: current shell is unknown/unverified: " + error);
        setStatus(L"Aborted: current shell could not be verified");
        return false;
    }
    isNative = samePath(shell.imagePath, nativeExplorerPath_);
    isExperimental = samePath(shell.imagePath, experimentalExplorerPath_);
    if (!isNative && !isExperimental) {
        logger_.error(L"ABORT: current shell image is unknown/unverified: PID " +
                      std::to_wstring(shell.pid) + L" image='" +
                      shell.imagePath + L"'");
        setStatus(L"Aborted: current shell image is not a verified explorer.exe");
        return false;
    }
    return true;
}

bool ShellSwitcher::stopVerifiedShell(const ShellProcessInfo& shell)
{
    const std::wstring label = L"PID " + std::to_wstring(shell.pid) +
                               L" image='" + shell.imagePath + L"'";
    setStatus(L"Requesting graceful exit from verified shell " + label);
    logger_.info(L"SwitchShell: requesting graceful exit from " + label);

    std::wstring gracefulError;
    if (!system_.requestGracefulExit(shell, gracefulError)) {
        logger_.warn(L"Graceful exit request failed (continuing bounded wait): " +
                     gracefulError);
    }

    if (system_.waitForExit(shell.pid, kGracefulWaitMs)) {
        logger_.info(L"SwitchShell: verified shell exited gracefully within " +
                     std::to_wstring(kGracefulWaitMs) + L" ms");
        return true;
    }

    logger_.warn(L"SwitchShell: shell still alive after " +
                 std::to_wstring(kGracefulWaitMs) +
                 L" ms; stopping only the verified PID");
    setStatus(L"Graceful wait expired; stopping only verified PID " +
              std::to_wstring(shell.pid));
    std::wstring terminateError;
    if (!system_.terminateVerifiedProcess(shell.pid, shell.imagePath,
                                          terminateError)) {
        logger_.error(L"ABORT: failed to stop verified shell PID " +
                      std::to_wstring(shell.pid) + L": " + terminateError);
        setStatus(L"Aborted: could not safely stop current shell");
        return false;
    }
    logger_.info(L"SwitchShell: stopped verified shell PID " +
                 std::to_wstring(shell.pid) +
                 L" after graceful wait expired");
    return true;
}

bool ShellSwitcher::fallbackToNative()
{
    logger_.warn(L"SwitchShell fallback: relaunching native Windows Explorer");
    setStatus(L"Fallback: relaunching native Windows Explorer");
    uint32_t nativePid = 0;
    std::wstring error;
    if (!system_.launchProcess(nativeExplorerPath_,
                               parentPath(nativeExplorerPath_), nativePid,
                               error)) {
        logger_.error(L"Fallback failed: could not launch native Explorer: " +
                      error);
        setStatus(L"Recovery failed: launch native Explorer manually");
        return false;
    }
    logger_.info(L"Fallback launched native Explorer PID " +
                 std::to_wstring(nativePid));
    if (!system_.waitForShellOwnership(nativePid, nativeExplorerPath_,
                                       kOwnershipWaitMs, error)) {
        logger_.error(L"Fallback failed: native Explorer did not own shell: " +
                      error);
        setStatus(L"Recovery failed: native shell ownership not confirmed");
        return false;
    }
    logger_.info(L"Fallback succeeded: native Explorer PID " +
                 std::to_wstring(nativePid) + L" owns the shell");
    setStatus(L"Native Windows Explorer restored after fallback");
    return true;
}

bool ShellSwitcher::switchToExperimental(uint32_t* launchedPid)
{
    if (launchedPid != nullptr) {
        *launchedPid = 0;
    }
    if (!system_.fileExists(experimentalExplorerPath_)) {
        logger_.error(L"ABORT: cached experimental Explorer is missing: " +
                      experimentalExplorerPath_);
        setStatus(L"Aborted: cached experimental Explorer is missing");
        return false;
    }
    if (!system_.fileExists(nativeExplorerPath_)) {
        logger_.error(L"ABORT: native Explorer is missing: " +
                      nativeExplorerPath_);
        setStatus(L"Aborted: native Explorer is missing");
        return false;
    }

    ShellProcessInfo current;
    bool isNative = false;
    bool isExperimental = false;
    if (!validateCurrentShell(current, isNative, isExperimental)) {
        return false;
    }
    if (isExperimental) {
        logger_.info(L"SwitchShell: experimental Explorer already owns the "
                     L"shell (PID " + std::to_wstring(current.pid) + L")");
        setStatus(L"Experimental Explorer already active (Alpha 2, non-final)");
        if (launchedPid != nullptr) {
            *launchedPid = current.pid;
        }
        return true;
    }

    logger_.info(L"SwitchShell begin target=experimental current_pid=" +
                 std::to_wstring(current.pid) + L" current_image='" +
                 current.imagePath + L"' experimental='" +
                 experimentalExplorerPath_ + L"'");
    if (!stopVerifiedShell(current)) {
        return false;
    }

    uint32_t experimentalPid = 0;
    std::wstring error;
    setStatus(L"Launching private experimental Explorer (Alpha 2)...");
    if (!system_.launchProcess(experimentalExplorerPath_,
                               parentPath(experimentalExplorerPath_),
                               experimentalPid, error)) {
        logger_.error(L"Experimental Explorer launch failed: " + error);
        fallbackToNative();
        return false;
    }
    logger_.info(L"SwitchShell: launched experimental Explorer PID " +
                 std::to_wstring(experimentalPid));
    setStatus(L"Waiting up to 10000 ms for experimental shell ownership...");

    if (system_.waitForShellOwnership(experimentalPid,
                                      experimentalExplorerPath_,
                                      kOwnershipWaitMs, error)) {
        logger_.info(L"SwitchShell complete: experimental Explorer PID " +
                     std::to_wstring(experimentalPid) +
                     L" owns the shell (Alpha 2, non-final)");
        setStatus(L"Experimental Explorer active (Alpha 2, non-final) - keep "
                  L"controller open");
        if (launchedPid != nullptr) {
            *launchedPid = experimentalPid;
        }
        return true;
    }

    logger_.error(L"Experimental Explorer did not acquire shell ownership: " +
                  error);
    setStatus(L"Experimental ownership failed; stopping only matching PID and "
              L"restoring native Explorer");
    if (system_.isProcessAliveWithImage(experimentalPid,
                                        experimentalExplorerPath_)) {
        std::wstring terminateError;
        if (system_.terminateVerifiedProcess(experimentalPid,
                                             experimentalExplorerPath_,
                                             terminateError)) {
            logger_.info(L"Stopped verified launched experimental PID " +
                         std::to_wstring(experimentalPid));
        } else {
            logger_.error(L"Could not stop launched experimental PID " +
                          std::to_wstring(experimentalPid) + L": " +
                          terminateError);
        }
    } else {
        logger_.warn(L"Launched experimental PID " +
                     std::to_wstring(experimentalPid) +
                     L" is no longer alive with the expected image; not "
                     L"stopping it");
    }

    fallbackToNative();
    return false;
}

bool ShellSwitcher::restoreNative(uint32_t* launchedPid)
{
    if (launchedPid != nullptr) {
        *launchedPid = 0;
    }
    if (!system_.fileExists(nativeExplorerPath_)) {
        logger_.error(L"ABORT: native Explorer is missing: " +
                      nativeExplorerPath_);
        setStatus(L"Aborted: native Explorer is missing");
        return false;
    }

    // Restore is the recovery path. Unlike switchToExperimental(), it must not
    // abort just because GetShellWindow() is NULL, the owner process has died,
    // or a foreign process owns the shell. In those cases log the observed
    // state, do not stop anything unverified, and launch native Explorer.
    ShellProcessInfo current;
    std::wstring ownerError;
    const bool ownerKnown = system_.resolveCurrentShell(current, ownerError);
    const bool isNative =
        ownerKnown && samePath(current.imagePath, nativeExplorerPath_);
    const bool isExperimental =
        ownerKnown && samePath(current.imagePath, experimentalExplorerPath_);

    if (ownerKnown) {
        logger_.info(L"Restore pre-owner: pid=" +
                     std::to_wstring(current.pid) + L" image='" +
                     current.imagePath + L"' classification=" +
                     (isNative ? L"native"
                               : (isExperimental ? L"experimental"
                                                 : L"foreign")));
    } else {
        logger_.warn(L"Restore pre-owner: unknown/absent shell (" +
                     ownerError + L"); continuing with native launch");
    }

    if (isNative) {
        logger_.info(L"Restore no-op: native Explorer already owns the shell "
                     L"(PID " + std::to_wstring(current.pid) + L")");
        setStatus(L"Native Windows Explorer already active");
        if (launchedPid != nullptr) {
            *launchedPid = current.pid;
        }
        return true;
    }

    if (isExperimental) {
        logger_.info(L"Restore begin target=native current_pid=" +
                     std::to_wstring(current.pid) + L" current_image='" +
                     current.imagePath + L"' native='" + nativeExplorerPath_ +
                     L"'");
        if (!stopVerifiedShell(current)) {
            logger_.warn(L"Restore: verified experimental shell could not be "
                         L"stopped; continuing with native Explorer launch");
        }
    } else if (ownerKnown) {
        logger_.warn(L"Restore: foreign shell owner PID " +
                     std::to_wstring(current.pid) + L" image='" +
                     current.imagePath +
                     L"' will not be stopped; launching native Explorer");
    } else {
        logger_.warn(L"Restore: no verified current shell to stop; launching "
                     L"native Explorer");
    }

    uint32_t nativePid = 0;
    std::wstring error;
    setStatus(L"Launching native Windows Explorer...");
    if (!system_.launchProcess(nativeExplorerPath_,
                               parentPath(nativeExplorerPath_), nativePid,
                               error)) {
        logger_.error(L"Restore failed: native Explorer launch failed: " +
                      error);
        setStatus(L"Restore failed: could not launch native Explorer");
        return false;
    }
    logger_.info(L"Restore: launched native Explorer PID " +
                 std::to_wstring(nativePid));
    setStatus(L"Waiting up to 10000 ms for native shell ownership...");
    if (!system_.waitForShellOwnership(nativePid, nativeExplorerPath_,
                                       kOwnershipWaitMs, error)) {
        logger_.error(L"Restore failed: native Explorer did not own shell: " +
                      error);
        ShellProcessInfo failedOwner;
        std::wstring failedError;
        if (system_.resolveCurrentShell(failedOwner, failedError)) {
            logger_.warn(L"Restore post-owner (unconfirmed): pid=" +
                         std::to_wstring(failedOwner.pid) + L" image='" +
                         failedOwner.imagePath + L"'");
        } else {
            logger_.warn(L"Restore post-owner: unresolved after failed "
                         L"ownership wait (" + failedError + L")");
        }
        setStatus(L"Restore failed: native shell ownership not confirmed");
        return false;
    }

    ShellProcessInfo postOwner;
    std::wstring postError;
    if (system_.resolveCurrentShell(postOwner, postError)) {
        logger_.info(L"Restore post-owner: pid=" +
                     std::to_wstring(postOwner.pid) + L" image='" +
                     postOwner.imagePath + L"'");
    } else {
        logger_.warn(L"Restore post-owner: unresolved after ownership wait (" +
                     postError + L")");
    }
    logger_.info(L"Restore complete: native Windows Explorer PID " +
                 std::to_wstring(nativePid) + L" owns the shell");
    setStatus(L"Native Windows Explorer active");
    if (launchedPid != nullptr) {
        *launchedPid = nativePid;
    }
    return true;
}

} // namespace wrp81
