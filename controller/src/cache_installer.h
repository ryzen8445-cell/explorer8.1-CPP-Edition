#pragma once

#include "log.h"
#include "manifest.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>

namespace wrp81 {

struct DownloadSink {
    virtual ~DownloadSink() = default;
    virtual bool write(const uint8_t* data, size_t length,
                       std::wstring& error) = 0;
};

class DownloadTransport {
public:
    virtual ~DownloadTransport() = default;
    virtual bool download(const std::wstring& url, DownloadSink& sink,
                          const std::atomic<bool>& cancel,
                          std::wstring& error) = 0;
};

class WinHttpTransport final : public DownloadTransport {
public:
    bool download(const std::wstring& url, DownloadSink& sink,
                  const std::atomic<bool>& cancel,
                  std::wstring& error) override;
};

class CacheInstaller {
public:
    using StatusCallback = std::function<void(const std::wstring& status)>;
    using ProgressCallback = std::function<void(int permille)>;

    explicit CacheInstaller(Logger& logger);

    bool verifyCache(const Manifest& manifest,
                     const std::filesystem::path& cacheDir,
                     std::wstring& report) const;

    bool prepare(const Manifest& manifest,
                 const std::filesystem::path& cacheDir,
                 DownloadTransport& transport,
                 const std::atomic<bool>& cancel,
                 const StatusCallback& onStatus,
                 const ProgressCallback& onProgress,
                 std::wstring& error) const;

private:
    Logger& logger_;
};

} // namespace wrp81
