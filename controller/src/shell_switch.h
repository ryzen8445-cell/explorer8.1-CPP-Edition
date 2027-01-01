#pragma once

#include "log.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace wrp81 {

struct ShellProcessInfo {
    uint32_t pid = 0;
    std::wstring imagePath;
};

// Diagnostic-only snapshot of a shell-hosted CoreWindow (for example the
// "Microsoft Text Input Application" window owned by TextInputHost.exe).
struct ShellTextInputWindowDiagnostic {
    uint32_t pid = 0;
    std::wstring imagePath;
    std::wstring className;
    std::wstring title;
    bool visible = false;
    bool toolWindow = false;
    bool cloaked = false;
    bool cloakedKnown = false;

    bool isTextInputHost() const;
    bool isCoreWindow() const;
    std::wstring describe() const;
};

struct ShellReadiness {
    bool startButton = false;
    bool trayClock = false;
    bool desktopIcons = false;
    bool taskbarPresent = false;
    int taskbarWindowCount = 0;
    std::vector<ShellTextInputWindowDiagnostic> textInputDiagnostics;

    bool ready() const
    {
        return startButton && trayClock && desktopIcons && taskbarPresent;
    }

    std::wstring describe() const;
};

class ShellSystem {
public:
    virtual ~ShellSystem() = default;

    virtual bool resolveCurrentShell(ShellProcessInfo& shell,
                                     std::wstring& error) = 0;
    virtual bool requestGracefulExit(const ShellProcessInfo& shell,
                                     std::wstring& error) = 0;
    virtual bool waitForExit(uint32_t pid, uint32_t timeoutMs) = 0;
    virtual bool terminateVerifiedProcess(uint32_t pid,
                                          const std::wstring& expectedImagePath,
                                          std::wstring& error) = 0;
    virtual bool launchProcess(const std::wstring& imagePath,
                               const std::wstring& workingDirectory,
                               uint32_t& pid, std::wstring& error) = 0;
    virtual bool waitForShellOwnership(uint32_t pid,
                                       const std::wstring& expectedImagePath,
                                       uint32_t timeoutMs,
                                       std::wstring& error) = 0;
    virtual bool isProcessAliveWithImage(uint32_t pid,
                                         const std::wstring& expectedImagePath) = 0;
    virtual bool fileExists(const std::wstring& path) = 0;
    virtual ShellReadiness probeReadiness() = 0;
};

class WinShellSystem final : public ShellSystem {
public:
    bool resolveCurrentShell(ShellProcessInfo& shell,
                             std::wstring& error) override;
    bool requestGracefulExit(const ShellProcessInfo& shell,
                             std::wstring& error) override;
    bool waitForExit(uint32_t pid, uint32_t timeoutMs) override;
    bool terminateVerifiedProcess(uint32_t pid,
                                  const std::wstring& expectedImagePath,
                                  std::wstring& error) override;
    bool launchProcess(const std::wstring& imagePath,
                       const std::wstring& workingDirectory, uint32_t& pid,
                       std::wstring& error) override;
    bool waitForShellOwnership(uint32_t pid,
                               const std::wstring& expectedImagePath,
                               uint32_t timeoutMs, std::wstring& error) override;
    bool isProcessAliveWithImage(uint32_t pid,
                                 const std::wstring& expectedImagePath) override;
    bool fileExists(const std::wstring& path) override;
    ShellReadiness probeReadiness() override;
};

class ShellSwitcher {
public:
    using StatusCallback = std::function<void(const std::wstring& status)>;

    static constexpr uint32_t kGracefulWaitMs = 2500;
    static constexpr uint32_t kOwnershipWaitMs = 10000;

    ShellSwitcher(ShellSystem& system, Logger& logger,
                  std::wstring nativeExplorerPath,
                  std::wstring experimentalExplorerPath,
                  StatusCallback status = {});

    bool switchToExperimental(uint32_t* launchedPid = nullptr);
    bool restoreNative(uint32_t* launchedPid = nullptr);

private:
    bool validateCurrentShell(ShellProcessInfo& shell, bool& isNative,
                              bool& isExperimental);
    bool stopVerifiedShell(const ShellProcessInfo& shell);
    bool fallbackToNative();
    void setStatus(const std::wstring& status);

    ShellSystem& system_;
    Logger& logger_;
    std::wstring nativeExplorerPath_;
    std::wstring experimentalExplorerPath_;
    StatusCallback status_;
};

} // namespace wrp81
