#include "log.h"

#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <chrono>
#include <thread>

namespace wrp81 {

namespace {

std::wstring sanitizeLine(const std::wstring& message)
{
    std::wstring clean;
    clean.reserve(message.size());
    for (wchar_t ch : message) {
        if (ch == L'\r' || ch == L'\n') {
            if (!clean.empty() && clean.back() != L' ') {
                clean += L" | ";
            }
        } else {
            clean.push_back(ch);
        }
    }
    return trimWhitespace(clean);
}

} // namespace

Logger::Logger(std::filesystem::path logPath) : path_(std::move(logPath))
{
    std::error_code ec;
    if (!path_.parent_path().empty()) {
        std::filesystem::create_directories(path_.parent_path(), ec);
    }
}

void Logger::setSink(Sink sink)
{
    std::lock_guard<std::mutex> lock(mutex_);
    sink_ = std::move(sink);
}

void Logger::info(const std::wstring& message)
{
    writeLine(L"INFO", message);
}

void Logger::warn(const std::wstring& message)
{
    writeLine(L"WARN", message);
}

void Logger::error(const std::wstring& message)
{
    writeLine(L"ERROR", message);
}

void Logger::writeLine(const wchar_t* level, const std::wstring& message)
{
    const std::wstring clean = sanitizeLine(message);
    const std::wstring full =
        L"[" + formatTimestamp() + L"] [" + level + L"] " + clean;

    bool fileOk = false;
    bool ok = false;
    std::string utf8 = utf8FromWide(full + L"\r\n", &ok);
    if (ok) {
        std::lock_guard<std::mutex> fileLock(fileMutex_);
        fileOk = appendLineToFile(utf8);
    }

    Sink sinkCopy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sinkCopy = sink_;
    }
    if (fileOk) {
        if (sinkCopy) {
            sinkCopy(full);
        }
    } else {
        const std::wstring flagged = full + L" [LOG_FILE_WRITE_FAILED]";
        if (sinkCopy) {
            sinkCopy(flagged);
        }
        OutputDebugStringW((flagged + L"\r\n").c_str());
    }
}

bool Logger::appendLineToFile(const std::string& line)
{
    const std::wstring pathW = path_.wstring();
    for (int attempt = 0; attempt < 15; ++attempt) {
        HANDLE file = CreateFileW(
            pathW.c_str(), FILE_APPEND_DATA | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            continue;
        }

        bool success = true;
        size_t offset = 0;
        while (offset < line.size()) {
            const DWORD remaining =
                static_cast<DWORD>(std::min<size_t>(line.size() - offset, 1u << 20));
            DWORD written = 0;
            if (!WriteFile(file, line.data() + offset, remaining, &written,
                           nullptr) ||
                written == 0) {
                success = false;
                break;
            }
            offset += written;
        }
        if (success && !FlushFileBuffers(file)) {
            success = false;
        }
        CloseHandle(file);
        if (success) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return false;
}

} // namespace wrp81
