#pragma once

#include <filesystem>
#include <functional>
#include <mutex>
#include <string>

namespace wrp81 {

class Logger {
public:
    using Sink = std::function<void(const std::wstring&)>;

    explicit Logger(std::filesystem::path logPath);
    ~Logger() = default;

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    void setSink(Sink sink);
    void info(const std::wstring& message);
    void warn(const std::wstring& message);
    void error(const std::wstring& message);

    const std::filesystem::path& path() const { return path_; }

private:
    void writeLine(const wchar_t* level, const std::wstring& message);
    bool appendLineToFile(const std::string& line);

    std::filesystem::path path_;
    std::mutex mutex_;
    std::mutex fileMutex_;
    Sink sink_;
};

} // namespace wrp81
