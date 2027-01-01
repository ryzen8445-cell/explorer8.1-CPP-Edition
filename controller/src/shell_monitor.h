#pragma once

#include "log.h"
#include "shell_switch.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace wrp81 {

class ProcessWatcher {
public:
    virtual ~ProcessWatcher() = default;

    virtual bool open(uint32_t pid, std::wstring& error) = 0;
    virtual bool wait(uint32_t timeoutMs, bool& exited, std::wstring& error) = 0;
    virtual bool exitCode(uint32_t& code, std::wstring& error) = 0;
    virtual void close() = 0;
};

class WinProcessWatcher final : public ProcessWatcher {
public:
    ~WinProcessWatcher() override;

    bool open(uint32_t pid, std::wstring& error) override;
    bool wait(uint32_t timeoutMs, bool& exited, std::wstring& error) override;
    bool exitCode(uint32_t& code, std::wstring& error) override;
    void close() override;

private:
    void* handle_ = nullptr;
};

class ShellMonitor {
public:
    enum class State {
        Ready,
        PartialInit,
        CrashedAfterReady,
        ExitedBeforeReady,
        MonitorError,
    };

    using StatusCallback = std::function<void(const std::wstring& status)>;
    using StateCallback = std::function<void(State state, uint32_t pid)>;

    static constexpr uint32_t kReadinessDelayMs = 7000;
    static constexpr uint32_t kRecoveryOwnershipWaitMs = 10000;

    ShellMonitor(ShellSystem& system, ProcessWatcher& watcher, Logger& logger,
                 StatusCallback status = {}, StateCallback state = {});
    ~ShellMonitor();

    ShellMonitor(const ShellMonitor&) = delete;
    ShellMonitor& operator=(const ShellMonitor&) = delete;

    bool start(uint32_t pid, std::wstring imagePath,
               uint32_t readinessDelayMs = kReadinessDelayMs,
               std::wstring* error = nullptr,
               std::wstring nativeExplorerPath = {});
    void stop();
    bool running() const { return active_.load(); }
    uint32_t pid() const { return pid_.load(); }

private:
    void run(uint32_t pid, std::wstring imagePath, uint32_t readinessDelayMs,
             std::wstring nativeExplorerPath);
    void setStatus(const std::wstring& status);
    void setState(State state, uint32_t pid);

    ShellSystem& system_;
    ProcessWatcher& watcher_;
    Logger& logger_;
    StatusCallback status_;
    StateCallback state_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> active_{false};
    std::atomic<uint32_t> pid_{0};
};

using ShellMonitorState = ShellMonitor::State;

} // namespace wrp81
