#include "cache_installer.h"

#include "sha256.h"
#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <vector>

namespace wrp81 {

namespace {

std::wstring joinRelative(const std::filesystem::path& root,
                          const std::wstring& relative)
{
    std::filesystem::path result = root;
    result /= std::filesystem::path(relative);
    return result.lexically_normal().wstring();
}

std::wstring temporaryPathFor(const std::wstring& target)
{
    static std::atomic<uint64_t> counter{0};
    const uint64_t id = counter.fetch_add(1);
    std::filesystem::path path(target);
    const std::wstring name =
        path.filename().wstring() + L".wrp81-tmp-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(id) +
        L".part";
    path.replace_filename(name);
    return path.wstring();
}

class TempFile {
public:
    TempFile() = default;
    ~TempFile() { cleanup(); }

    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    bool create(const std::wstring& target, std::wstring& error)
    {
        cleanup();
        for (int attempt = 0; attempt < 8; ++attempt) {
            path_ = temporaryPathFor(target);
            handle_ = CreateFileW(
                path_.c_str(), GENERIC_WRITE | SYNCHRONIZE, FILE_SHARE_READ,
                nullptr, CREATE_NEW,
                FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
                nullptr);
            if (handle_ != INVALID_HANDLE_VALUE) {
                return true;
            }
            const DWORD code = GetLastError();
            if (code != ERROR_FILE_EXISTS && code != ERROR_ALREADY_EXISTS) {
                error = L"Cannot create temp file for '" + target +
                        L"': " + win32ErrorText(code);
                path_.clear();
                return false;
            }
        }
        error = L"Cannot allocate unique temp file for '" + target + L"'";
        path_.clear();
        return false;
    }

    bool writeAll(const uint8_t* data, size_t length, std::wstring& error)
    {
        size_t offset = 0;
        while (offset < length) {
            const DWORD chunk = static_cast<DWORD>(
                std::min<size_t>(length - offset, 1u << 20));
            DWORD written = 0;
            if (!WriteFile(handle_, data + offset, chunk, &written, nullptr) ||
                written == 0) {
                error = L"WriteFile failed for temp file: " +
                        win32ErrorText(GetLastError());
                return false;
            }
            offset += written;
        }
        return true;
    }

    bool flushAndClose(std::wstring& error)
    {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return true;
        }
        bool ok = true;
        if (!FlushFileBuffers(handle_)) {
            error = L"FlushFileBuffers failed for temp file: " +
                    win32ErrorText(GetLastError());
            ok = false;
        }
        if (!CloseHandle(handle_)) {
            if (ok) {
                error = L"CloseHandle failed for temp file: " +
                        win32ErrorText(GetLastError());
            }
            ok = false;
        }
        handle_ = INVALID_HANDLE_VALUE;
        return ok;
    }

    bool commit(const std::wstring& target, std::wstring& error)
    {
        if (!MoveFileExW(path_.c_str(), target.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            error = L"Atomic move failed for '" + target + L"': " +
                    win32ErrorText(GetLastError());
            return false;
        }
        committed_ = true;
        path_.clear();
        return true;
    }

    const std::wstring& path() const { return path_; }

private:
    void cleanup()
    {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
        if (!committed_ && !path_.empty()) {
            DeleteFileW(path_.c_str());
            path_.clear();
        }
        committed_ = false;
    }

    std::wstring path_;
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    bool committed_ = false;
};

class BoundedHashSink final : public DownloadSink {
public:
    BoundedHashSink(TempFile& file, uint64_t expectedSize,
                    const std::function<void(uint64_t)>& onBytes)
        : file_(file), expectedSize_(expectedSize), onBytes_(onBytes)
    {
    }

    bool initialize(std::wstring& error) { return hasher_.init(error); }

    bool write(const uint8_t* data, size_t length,
               std::wstring& error) override
    {
        if (length > expectedSize_ - received_) {
            error = L"Download exceeds pinned byte size " +
                    std::to_wstring(expectedSize_);
            return false;
        }
        if (!file_.writeAll(data, length, error)) {
            return false;
        }
        if (!hasher_.update(data, length, error)) {
            return false;
        }
        received_ += length;
        if (onBytes_) {
            onBytes_(received_);
        }
        return true;
    }

    bool finalize(std::wstring& sha256, std::wstring& error)
    {
        return hasher_.finalHex(sha256, error);
    }

    uint64_t received() const { return received_; }

private:
    TempFile& file_;
    uint64_t expectedSize_ = 0;
    uint64_t received_ = 0;
    Sha256 hasher_;
    std::function<void(uint64_t)> onBytes_;
};

bool openUrlComponents(const std::wstring& url, std::wstring& host, WORD& port,
                       std::wstring& object, std::wstring& error)
{
    wchar_t hostBuffer[256] = {};
    wchar_t pathBuffer[4096] = {};
    wchar_t extraBuffer[4096] = {};
    URL_COMPONENTS components = {};
    components.dwStructSize = sizeof(components);
    components.lpszHostName = hostBuffer;
    components.dwHostNameLength = static_cast<DWORD>(_countof(hostBuffer));
    components.lpszUrlPath = pathBuffer;
    components.dwUrlPathLength = static_cast<DWORD>(_countof(pathBuffer));
    components.lpszExtraInfo = extraBuffer;
    components.dwExtraInfoLength = static_cast<DWORD>(_countof(extraBuffer));
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0,
                         &components)) {
        error = L"WinHttpCrackUrl failed: " + win32ErrorText(GetLastError());
        return false;
    }
    if (components.nScheme != INTERNET_SCHEME_HTTPS) {
        error = L"Refusing non-HTTPS URL: " + url;
        return false;
    }
    host.assign(hostBuffer, components.dwHostNameLength);
    object.assign(pathBuffer, components.dwUrlPathLength);
    if (components.dwExtraInfoLength > 0) {
        object.append(extraBuffer, components.dwExtraInfoLength);
    }
    port = components.nPort;
    if (host.empty()) {
        error = L"URL has no host: " + url;
        return false;
    }
    return true;
}

} // namespace

bool WinHttpTransport::download(const std::wstring& url, DownloadSink& sink,
                                const std::atomic<bool>& cancel,
                                std::wstring& error)
{
    if (cancel.load()) {
        error = L"Download canceled";
        return false;
    }

    std::wstring host;
    WORD port = 0;
    std::wstring object;
    if (!openUrlComponents(url, host, port, object, error)) {
        return false;
    }

    HINTERNET session = WinHttpOpen(
        L"Explorer8.1Alpha2Controller/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        error = L"WinHttpOpen failed: " + win32ErrorText(GetLastError());
        return false;
    }
    WinHttpSetTimeouts(session, 10000, 10000, 10000, 30000);

    HINTERNET connect = WinHttpConnect(session, host.c_str(), port, 0);
    if (connect == nullptr) {
        error = L"WinHttpConnect failed: " + win32ErrorText(GetLastError());
        WinHttpCloseHandle(session);
        return false;
    }

    HINTERNET request = WinHttpOpenRequest(
        connect, L"GET", object.c_str(), nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (request == nullptr) {
        error = L"WinHttpOpenRequest failed: " +
                win32ErrorText(GetLastError());
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy,
                     sizeof(redirectPolicy));

    bool ok = false;
    do {
        if (cancel.load()) {
            error = L"Download canceled";
            break;
        }
        if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
            error = L"WinHttpSendRequest failed: " +
                    win32ErrorText(GetLastError());
            break;
        }
        if (!WinHttpReceiveResponse(request, nullptr)) {
            error = L"WinHttpReceiveResponse failed: " +
                    win32ErrorText(GetLastError());
            break;
        }

        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        if (!WinHttpQueryHeaders(
                request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize,
                WINHTTP_NO_HEADER_INDEX)) {
            error = L"WinHttpQueryHeaders(status) failed: " +
                    win32ErrorText(GetLastError());
            break;
        }
        if (statusCode != 200) {
            error = L"HTTPS server returned HTTP " +
                    std::to_wstring(statusCode) + L" for " + url;
            break;
        }

        std::vector<uint8_t> buffer(64 * 1024);
        bool readOk = true;
        for (;;) {
            if (cancel.load()) {
                error = L"Download canceled";
                readOk = false;
                break;
            }
            DWORD read = 0;
            if (!WinHttpReadData(request, buffer.data(),
                                 static_cast<DWORD>(buffer.size()), &read)) {
                error = L"WinHttpReadData failed: " +
                        win32ErrorText(GetLastError());
                readOk = false;
                break;
            }
            if (read == 0) {
                break;
            }
            if (!sink.write(buffer.data(), read, error)) {
                readOk = false;
                break;
            }
        }
        ok = readOk;
    } while (false);

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return ok;
}

CacheInstaller::CacheInstaller(Logger& logger) : logger_(logger) {}

bool CacheInstaller::verifyCache(const Manifest& manifest,
                                 const std::filesystem::path& cacheDir,
                                 std::wstring& report) const
{
    if (manifest.items.empty()) {
        report = L"FAILED - manifest has no items";
        return false;
    }
    size_t verified = 0;
    for (const ManifestItem& item : manifest.items) {
        const std::wstring path = joinRelative(cacheDir, item.relativePath);
        const FileVerifyResult check =
            verifyFileExact(path, item.size, item.sha256);
        if (check.status != FileVerifyStatus::Ok) {
            report = L"FAILED - " + item.relativePath + L": " + check.detail;
            return false;
        }
        ++verified;
    }
    report = L"OK - " + std::to_wstring(verified) + L"/" +
             std::to_wstring(manifest.items.size()) +
             L" items verified (exact size + SHA-256)";
    return true;
}

bool CacheInstaller::prepare(const Manifest& manifest,
                             const std::filesystem::path& cacheDir,
                             DownloadTransport& transport,
                             const std::atomic<bool>& cancel,
                             const StatusCallback& onStatus,
                             const ProgressCallback& onProgress,
                             std::wstring& error) const
{
    error.clear();
    if (manifest.items.empty()) {
        error = L"Manifest has no items to prepare";
        return false;
    }

    std::wstring dirError;
    if (!ensureDirectory(cacheDir.wstring(), dirError)) {
        error = dirError;
        logger_.error(L"Prepare failed: " + error);
        return false;
    }

    auto status = [&](const std::wstring& text) {
        if (onStatus) {
            onStatus(text);
        }
    };
    auto progress = [&](int permille) {
        permille = std::max(0, std::min(1000, permille));
        if (onProgress) {
            onProgress(permille);
        }
    };

    const size_t totalItems = manifest.items.size();
    progress(0);
    logger_.info(L"Prepare begin items=" + std::to_wstring(totalItems) +
                 L" cache=" + cacheDir.wstring());

    for (size_t index = 0; index < totalItems; ++index) {
        const ManifestItem& item = manifest.items[index];
        const int slotBegin = static_cast<int>((index * 1000) / totalItems);
        const int slotEnd = static_cast<int>(((index + 1) * 1000) / totalItems);
        if (cancel.load()) {
            error = L"Prepare canceled before " + item.relativePath;
            logger_.warn(error);
            status(L"Canceled");
            return false;
        }

        const std::wstring target = joinRelative(cacheDir, item.relativePath);
        const std::wstring label = L"[" + std::to_wstring(index + 1) + L"/" +
                                   std::to_wstring(totalItems) + L"] " +
                                   item.relativePath;
        status(L"Checking " + label);
        logger_.info(L"Checking cache item " + label);

        const FileVerifyResult existing =
            verifyFileExact(target, item.size, item.sha256);
        if (existing.status == FileVerifyStatus::Ok) {
            logger_.info(L"Already verified; skipping download " + label);
            status(L"Already verified " + label);
            progress(slotEnd);
            continue;
        }
        if (existing.status != FileVerifyStatus::Missing) {
            logger_.warn(L"Existing cache item is invalid (" + existing.detail +
                         L"); it will be replaced only after a verified "
                         L"download: " + label);
        }

        const std::wstring parent = parentPath(target);
        std::wstring parentError;
        if (!ensureDirectory(parent, parentError)) {
            error = parentError;
            logger_.error(L"Prepare failed: " + error);
            return false;
        }

        TempFile temp;
        std::wstring tempError;
        if (!temp.create(target, tempError)) {
            error = tempError;
            logger_.error(L"Prepare failed: " + error);
            return false;
        }

        uint64_t lastReportedBytes = 0;
        ULONGLONG lastTick = 0;
        BoundedHashSink sink(temp, item.size, [&](uint64_t received) {
            const ULONGLONG now = GetTickCount64();
            if (received != item.size && lastReportedBytes != 0 &&
                now - lastTick < 60) {
                return;
            }
            lastReportedBytes = received;
            lastTick = now;
            int within = 0;
            if (item.size > 0) {
                within = static_cast<int>(
                    std::min<uint64_t>(1000, (received * 1000) / item.size));
            }
            progress(slotBegin + ((slotEnd - slotBegin) * within) / 1000);
        });

        std::wstring sinkError;
        if (!sink.initialize(sinkError)) {
            error = L"SHA-256 initialization failed: " + sinkError;
            logger_.error(L"Prepare failed: " + error);
            return false;
        }

        status(L"Downloading " + label);
        logger_.info(L"Downloading " + label + L" url=" + item.url);
        std::wstring downloadError;
        if (!transport.download(item.url, sink, cancel, downloadError)) {
            error = L"Download failed for " + item.relativePath + L": " +
                    (downloadError.empty() ? L"unknown error" : downloadError);
            logger_.error(L"Prepare failed; partial temp deleted: " + error);
            status(L"Download failed - temp removed");
            return false;
        }

        if (cancel.load()) {
            error = L"Prepare canceled during " + item.relativePath;
            logger_.warn(error + L"; partial temp deleted");
            status(L"Canceled - temp removed");
            return false;
        }

        if (sink.received() != item.size) {
            error = L"Size mismatch for " + item.relativePath + L": got " +
                    std::to_wstring(sink.received()) + L" bytes (expected " +
                    std::to_wstring(item.size) + L"); temp deleted";
            logger_.error(L"Prepare failed: " + error);
            status(L"Size mismatch - temp removed");
            return false;
        }

        std::wstring actualHash;
        std::wstring hashError;
        if (!sink.finalize(actualHash, hashError)) {
            error = L"SHA-256 finalization failed for " + item.relativePath +
                    L": " + hashError;
            logger_.error(L"Prepare failed: " + error);
            return false;
        }
        if (!constantTimeHexEqual(actualHash, item.sha256)) {
            error = L"SHA-256 mismatch for " + item.relativePath + L": got " +
                    actualHash + L" (expected " + item.sha256 +
                    L"); temp deleted, cache target not modified";
            logger_.error(L"Prepare failed: " + error);
            status(L"SHA-256 mismatch - temp removed");
            return false;
        }

        std::wstring finishError;
        if (!temp.flushAndClose(finishError)) {
            error = finishError;
            logger_.error(L"Prepare failed: " + error);
            return false;
        }
        std::wstring commitError;
        if (!temp.commit(target, commitError)) {
            error = commitError + L"; verified temp deleted";
            logger_.error(L"Prepare failed: " + error);
            return false;
        }

        logger_.info(L"Installed verified cache item " + label + L" size=" +
                     std::to_wstring(item.size) + L" sha256=" + actualHash);
        status(L"Verified and installed " + label);
        progress(slotEnd);
    }

    std::wstring report;
    if (!verifyCache(manifest, cacheDir, report)) {
        error = L"Final cache verification failed: " + report;
        logger_.error(L"Prepare failed: " + error);
        status(L"Final verification failed");
        return false;
    }
    progress(1000);
    status(L"Cache " + report);
    logger_.info(L"Prepare complete: " + report);
    return true;
}

} // namespace wrp81
