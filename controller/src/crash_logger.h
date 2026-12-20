#pragma once

#include <filesystem>
#include <string>

namespace wrp81 {

// Installs a process-wide VEH + UEF crash logger. The log handle is opened
// before any crash and the exception path uses only a fixed static buffer,
// Win32 calls, WriteFile and FlushFileBuffers. GetModuleHandleExW pins this
// module and identifies the faulting module base without allocating.
bool installCrashLogger(const std::filesystem::path& logPath,
                        std::wstring& error);

void uninstallCrashLogger();

} // namespace wrp81
