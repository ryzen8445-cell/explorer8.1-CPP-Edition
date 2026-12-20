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
    using StatusCallback = std::function<void(const std::wstring& status)>;

    static constexpr uint32_t kReadinessDelayMs = 7000;

    ShellMonitor(ShellSystem& system, ProcessWatcher& watcher, Logger& logger,
                 StatusCallback status = {});
    ~ShellMonitor();

    ShellMonitor(const ShellMonitor&) = delete;
    ShellMonitor& operator=(const ShellMonitor&) = delete;

    bool start(uint32_t pid, std::wstring imagePath,
               uint32_t readinessDelayMs = kReadinessDelayMs,
               std::wstring* error = nullptr);
    void stop();
    bool running() const { return active_.load(); }
    uint32_t pid() const { return pid_.load(); }

private:
    void run(uint32_t pid, std::wstring imagePath, uint32_t readinessDelayMs);
    void setStatus(const std::wstring& status);

    ShellSystem& system_;
    ProcessWatcher& watcher_;
    Logger& logger_;
    StatusCallback status_;
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> active_{false};
    std::atomic<uint32_t> pid_{0};
};

} // namespace wrp81
