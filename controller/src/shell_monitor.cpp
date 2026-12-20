#include "shell_monitor.h"

#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <exception>
#include <utility>

namespace wrp81 {

namespace {

std::wstring hex32(uint32_t value)
{
    static const wchar_t digits[] = L"0123456789ABCDEF";
    wchar_t buffer[11] = L"0x00000000";
    for (int i = 0; i < 8; ++i) {
        buffer[9 - i] = digits[value & 0x0F];
        value >>= 4;
    }
    return std::wstring(buffer);
}

std::wstring describeOwner(ShellSystem& system)
{
    ShellProcessInfo owner;
    std::wstring error;
    if (system.resolveCurrentShell(owner, error)) {
        return L"pid=" + std::to_wstring(owner.pid) + L" image='" +
               owner.imagePath + L"'";
    }
    return L"unknown (" + error + L")";
}

} // namespace

WinProcessWatcher::~WinProcessWatcher()
{
    close();
}

bool WinProcessWatcher::open(uint32_t pid, std::wstring& error)
{
    close();
    HANDLE handle = OpenProcess(
        SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (handle == nullptr) {
        error = L"OpenProcess(PID " + std::to_wstring(pid) + L") failed: " +
                win32ErrorText(GetLastError());
        return false;
    }
    handle_ = handle;
    return true;
}

bool WinProcessWatcher::wait(uint32_t timeoutMs, bool& exited,
                             std::wstring& error)
{
    if (handle_ == nullptr) {
        error = L"Process watcher has no open process handle";
        return false;
    }
    const DWORD result = WaitForSingleObject(
        static_cast<HANDLE>(handle_), timeoutMs);
    if (result == WAIT_OBJECT_0) {
        exited = true;
        return true;
    }
    if (result == WAIT_TIMEOUT) {
        exited = false;
        return true;
    }
    error = L"WaitForSingleObject(process) failed: " +
            win32ErrorText(GetLastError());
    return false;
}

bool WinProcessWatcher::exitCode(uint32_t& code, std::wstring& error)
{
    if (handle_ == nullptr) {
        error = L"Process watcher has no open process handle";
        return false;
    }
    DWORD value = 0;
    if (!GetExitCodeProcess(static_cast<HANDLE>(handle_), &value)) {
        error = L"GetExitCodeProcess failed: " + win32ErrorText(GetLastError());
        return false;
    }
    code = static_cast<uint32_t>(value);
    return true;
}

void WinProcessWatcher::close()
{
    if (handle_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
}

ShellMonitor::ShellMonitor(ShellSystem& system, ProcessWatcher& watcher,
                           Logger& logger, StatusCallback status)
    : system_(system),
      watcher_(watcher),
      logger_(logger),
      status_(std::move(status))
{
}

ShellMonitor::~ShellMonitor()
{
    stop();
}

bool ShellMonitor::start(uint32_t pid, std::wstring imagePath,
                         uint32_t readinessDelayMs, std::wstring* error)
{
    stop();
    if (pid == 0) {
        if (error != nullptr) {
            *error = L"Refusing to monitor PID 0";
        }
        return false;
    }

    std::wstring openError;
    if (!watcher_.open(pid, openError)) {
        if (error != nullptr) {
            *error = openError;
        }
        logger_.error(L"SHELL_MONITOR_OPEN_FAILED pid=" +
                      std::to_wstring(pid) + L": " + openError);
        return false;
    }

    stop_.store(false);
    active_.store(true);
    pid_.store(pid);
    logger_.info(L"SHELL_MONITOR_START pid=" + std::to_wstring(pid) +
                 L" image='" + imagePath + L"' readiness_delay_ms=" +
                 std::to_wstring(readinessDelayMs));
    try {
        thread_ = std::thread([this, pid, imagePath, readinessDelayMs]() {
            run(pid, imagePath, readinessDelayMs);
        });
    } catch (const std::exception& ex) {
        bool ok = false;
        const std::wstring what = wideFromUtf8(ex.what(), &ok);
        const std::wstring message =
            L"SHELL_MONITOR_THREAD_FAILED pid=" + std::to_wstring(pid) +
            L": " + (ok ? what : L"<non-UTF8 exception>");
        logger_.error(message);
        active_.store(false);
        pid_.store(0);
        watcher_.close();
        if (error != nullptr) {
            *error = message;
        }
        return false;
    }
    return true;
}

void ShellMonitor::stop()
{
    stop_.store(true);
    if (thread_.joinable()) {
        thread_.join();
    }
    active_.store(false);
    pid_.store(0);
}

void ShellMonitor::run(uint32_t pid, std::wstring imagePath,
                       uint32_t readinessDelayMs)
{
    const ULONGLONG started = GetTickCount64();
    const ULONGLONG readinessAt = started + readinessDelayMs;
    bool readinessReported = false;

    logger_.info(L"SHELL_MONITOR_WAIT pid=" + std::to_wstring(pid) +
                 L" image='" + imagePath + L"'");

    for (;;) {
        if (stop_.load()) {
            logger_.info(L"SHELL_MONITOR_STOP pid=" + std::to_wstring(pid) +
                         L" elapsed_ms=" +
                         std::to_wstring(GetTickCount64() - started));
            break;
        }

        if (!readinessReported && GetTickCount64() >= readinessAt) {
            readinessReported = true;
            const ShellReadiness readiness = system_.probeReadiness();
            const std::wstring detail = readiness.describe();
            if (readiness.ready()) {
                logger_.info(L"SHELL_READY pid=" + std::to_wstring(pid) +
                             L" " + detail);
            } else {
                const std::wstring message =
                    L"SHELL_PARTIAL_INIT pid=" + std::to_wstring(pid) + L" " +
                    detail + L" recovery=Restore Native Explorer";
                logger_.warn(message);
                setStatus(message);
            }
        }

        bool exited = false;
        std::wstring waitError;
        if (!watcher_.wait(200, exited, waitError)) {
            logger_.error(L"SHELL_MONITOR_ERROR pid=" +
                          std::to_wstring(pid) + L": " + waitError);
            setStatus(L"SHELL_MONITOR_ERROR pid=" + std::to_wstring(pid));
            break;
        }
        if (exited) {
            if (stop_.load()) {
                logger_.info(L"SHELL_MONITOR_STOP pid=" +
                             std::to_wstring(pid) + L" elapsed_ms=" +
                             std::to_wstring(GetTickCount64() - started));
                break;
            }
            uint32_t code = 0;
            std::wstring codeError;
            std::wstring codeText = L"unknown";
            if (watcher_.exitCode(code, codeError)) {
                codeText = std::to_wstring(code) + L" (" + hex32(code) + L")";
            } else {
                codeText = L"unknown (" + codeError + L")";
            }
            const std::wstring message =
                L"SHELL_CHILD_EXIT pid=" + std::to_wstring(pid) +
                L" exit_code=" + codeText + L" elapsed_ms=" +
                std::to_wstring(GetTickCount64() - started) +
                L" shell_owner=" + describeOwner(system_);
            logger_.warn(message);
            setStatus(message);
            break;
        }
    }

    watcher_.close();
    active_.store(false);
    pid_.store(0);
}

void ShellMonitor::setStatus(const std::wstring& status)
{
    if (status_) {
        status_(status);
    }
}

} // namespace wrp81
