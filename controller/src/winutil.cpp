#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <vector>

namespace wrp81 {

namespace {

std::wstring fromWideBuffer(const wchar_t* value)
{
    return value ? std::wstring(value) : std::wstring();
}

std::wstring getEnvironmentPath(const wchar_t* name)
{
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) {
        return std::wstring();
    }
    std::wstring value(needed, L'\0');
    DWORD written = GetEnvironmentVariableW(name, value.data(), needed);
    if (written == 0 || written >= needed) {
        return std::wstring();
    }
    value.resize(written);
    return value;
}

} // namespace

std::wstring win32ErrorText(uint32_t errorCode)
{
    wchar_t* buffer = nullptr;
    DWORD length = FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS |
            FORMAT_MESSAGE_ALLOCATE_BUFFER,
        nullptr, errorCode, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring result;
    if (length != 0 && buffer != nullptr) {
        result.assign(buffer, length);
        LocalFree(buffer);
    } else {
        result = L"Windows error " + std::to_wstring(errorCode);
    }
    while (!result.empty() &&
           (result.back() == L'\r' || result.back() == L'\n' || result.back() == L' ')) {
        result.pop_back();
    }
    return result;
}

std::wstring trimWhitespace(const std::wstring& text)
{
    size_t begin = 0;
    while (begin < text.size() && std::iswspace(text[begin])) {
        ++begin;
    }
    size_t end = text.size();
    while (end > begin && std::iswspace(text[end - 1])) {
        --end;
    }
    return text.substr(begin, end - begin);
}

std::wstring toLowerAscii(std::wstring text)
{
    for (wchar_t& ch : text) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    return text;
}

std::wstring normalizePathForCompare(std::wstring path)
{
    while (!path.empty() && (path.front() == L'"' || path.front() == L' ')) {
        path.erase(path.begin());
    }
    while (!path.empty() && (path.back() == L'"' || path.back() == L' ')) {
        path.pop_back();
    }
    if (path.rfind(L"\\\\?\\", 0) == 0) {
        path.erase(0, 4);
    }
    std::replace(path.begin(), path.end(), L'/', L'\\');
    while (path.size() > 3 && path.back() == L'\\') {
        path.pop_back();
    }
    return toLowerAscii(path);
}

bool samePath(const std::wstring& a, const std::wstring& b)
{
    return normalizePathForCompare(a) == normalizePathForCompare(b);
}

std::wstring getModulePath()
{
    std::vector<wchar_t> buffer(512);
    for (;;) {
        DWORD copied = GetModuleFileNameW(nullptr, buffer.data(),
                                          static_cast<DWORD>(buffer.size()));
        if (copied == 0) {
            return std::wstring();
        }
        if (copied < buffer.size() - 1) {
            return std::wstring(buffer.data(), copied);
        }
        buffer.resize(buffer.size() * 2);
    }
}

std::wstring getModuleDirectory()
{
    return parentPath(getModulePath());
}

std::wstring getLocalAppDataDirectory()
{
    std::wstring local = getEnvironmentPath(L"LOCALAPPDATA");
    if (!local.empty()) {
        return local;
    }
    std::wstring profile = getEnvironmentPath(L"USERPROFILE");
    if (!profile.empty()) {
        return joinPath(joinPath(profile, L"AppData"), L"Local");
    }
    wchar_t temp[MAX_PATH + 1] = {};
    DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length > 0) {
        return fromWideBuffer(temp);
    }
    return L".";
}

std::wstring getWindowsDirectoryPath()
{
    std::vector<wchar_t> buffer(MAX_PATH + 1);
    UINT length = GetWindowsDirectoryW(buffer.data(),
                                       static_cast<UINT>(buffer.size()));
    if (length == 0) {
        return L"C:\\Windows";
    }
    if (length >= buffer.size()) {
        buffer.resize(length + 1);
        length = GetWindowsDirectoryW(buffer.data(),
                                      static_cast<UINT>(buffer.size()));
        if (length == 0 || length >= buffer.size()) {
            return L"C:\\Windows";
        }
    }
    return std::wstring(buffer.data(), length);
}

std::wstring joinPath(const std::wstring& base, const std::wstring& child)
{
    std::filesystem::path result(base);
    result /= std::filesystem::path(child);
    return result.lexically_normal().wstring();
}

std::wstring parentPath(const std::wstring& path)
{
    std::filesystem::path p(path);
    return p.parent_path().wstring();
}

std::wstring fileNameOf(const std::wstring& path)
{
    std::filesystem::path p(path);
    return p.filename().wstring();
}

bool fileExistsRegular(const std::wstring& path)
{
    DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool directoryExists(const std::wstring& path)
{
    DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool ensureDirectory(const std::wstring& path, std::wstring& error)
{
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path), ec);
    if (!ec && directoryExists(path)) {
        return true;
    }
    if (ec) {
        error = L"Cannot create directory '" + path + L"': " +
                wideFromUtf8(ec.message());
    } else {
        error = L"Path exists but is not a directory: " + path;
    }
    return false;
}

std::wstring wideFromUtf8(const std::string& text, bool* ok)
{
    if (ok) {
        *ok = true;
    }
    if (text.empty()) {
        return std::wstring();
    }
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                     static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) {
        if (ok) {
            *ok = false;
        }
        return std::wstring();
    }
    std::wstring result(static_cast<size_t>(needed), L'\0');
    int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                      static_cast<int>(text.size()), result.data(),
                                      needed);
    if (written <= 0) {
        if (ok) {
            *ok = false;
        }
        return std::wstring();
    }
    result.resize(static_cast<size_t>(written));
    return result;
}

std::string utf8FromWide(const std::wstring& text, bool* ok)
{
    if (ok) {
        *ok = true;
    }
    if (text.empty()) {
        return std::string();
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                     static_cast<int>(text.size()), nullptr, 0,
                                     nullptr, nullptr);
    if (needed <= 0) {
        if (ok) {
            *ok = false;
        }
        return std::string();
    }
    std::string result(static_cast<size_t>(needed), '\0');
    int written = WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                      static_cast<int>(text.size()), result.data(),
                                      needed, nullptr, nullptr);
    if (written <= 0) {
        if (ok) {
            *ok = false;
        }
        return std::string();
    }
    result.resize(static_cast<size_t>(written));
    return result;
}

std::wstring formatTimestamp()
{
    SYSTEMTIME local = {};
    GetLocalTime(&local);
    wchar_t buffer[64] = {};
    swprintf_s(buffer, L"%04u-%02u-%02uT%02u:%02u:%02u.%03u",
               local.wYear, local.wMonth, local.wDay, local.wHour,
               local.wMinute, local.wSecond, local.wMilliseconds);
    return std::wstring(buffer);
}

} // namespace wrp81
