#include "manifest.h"

#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <charconv>
#include <set>
#include <sstream>

namespace wrp81 {

namespace {

bool readUtf8File(const std::filesystem::path& path, std::string& bytes,
                  std::wstring& error)
{
    HANDLE file = CreateFileW(path.wstring().c_str(), GENERIC_READ,
                              FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = L"Cannot open manifest '" + path.wstring() + L"': " +
                win32ErrorText(GetLastError());
        return false;
    }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size)) {
        error = L"Cannot size manifest: " + win32ErrorText(GetLastError());
        CloseHandle(file);
        return false;
    }
    if (size.QuadPart < 0 || size.QuadPart > 4 * 1024 * 1024) {
        error = L"Manifest is empty or too large";
        CloseHandle(file);
        return false;
    }
    bytes.assign(static_cast<size_t>(size.QuadPart), '\0');
    size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD read = 0;
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(bytes.size() - offset, 1u << 20));
        if (!ReadFile(file, bytes.data() + offset, chunk, &read, nullptr)) {
            error = L"Cannot read manifest: " + win32ErrorText(GetLastError());
            CloseHandle(file);
            return false;
        }
        if (read == 0) {
            break;
        }
        offset += read;
    }
    bytes.resize(offset);
    CloseHandle(file);
    if (bytes.size() >= 3 &&
        static_cast<unsigned char>(bytes[0]) == 0xEF &&
        static_cast<unsigned char>(bytes[1]) == 0xBB &&
        static_cast<unsigned char>(bytes[2]) == 0xBF) {
        bytes.erase(0, 3);
    }
    return true;
}

bool isHex64(const std::wstring& value)
{
    if (value.size() != 64) {
        return false;
    }
    for (wchar_t ch : value) {
        const bool digit = ch >= L'0' && ch <= L'9';
        const bool lower = ch >= L'a' && ch <= L'f';
        const bool upper = ch >= L'A' && ch <= L'F';
        if (!digit && !lower && !upper) {
            return false;
        }
    }
    return true;
}

bool parseSize(const std::wstring& token, uint64_t& value)
{
    if (token.empty()) {
        return false;
    }
    std::string ascii;
    ascii.reserve(token.size());
    for (wchar_t ch : token) {
        if (ch < L'0' || ch > L'9') {
            return false;
        }
        ascii.push_back(static_cast<char>(ch));
    }
    uint64_t parsed = 0;
    const auto result =
        std::from_chars(ascii.data(), ascii.data() + ascii.size(), parsed);
    if (result.ec != std::errc() || result.ptr != ascii.data() + ascii.size()) {
        return false;
    }
    value = parsed;
    return true;
}

bool isHttpsUrl(const std::wstring& url, std::wstring& error)
{
    if (url.rfind(L"https://", 0) != 0) {
        error = L"URL must use https:// (got '" + url + L"')";
        return false;
    }
    URL_COMPONENTS components = {};
    components.dwStructSize = sizeof(components);
    wchar_t host[256] = {};
    wchar_t path[4096] = {};
    wchar_t extra[4096] = {};
    components.lpszHostName = host;
    components.dwHostNameLength = static_cast<DWORD>(_countof(host));
    components.lpszUrlPath = path;
    components.dwUrlPathLength = static_cast<DWORD>(_countof(path));
    components.lpszExtraInfo = extra;
    components.dwExtraInfoLength = static_cast<DWORD>(_countof(extra));
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0,
                         &components)) {
        error = L"Invalid URL '" + url + L"': " +
                win32ErrorText(GetLastError());
        return false;
    }
    if (components.nScheme != INTERNET_SCHEME_HTTPS) {
        error = L"URL is not HTTPS: '" + url + L"'";
        return false;
    }
    if (components.dwHostNameLength == 0) {
        error = L"URL has no host: '" + url + L"'";
        return false;
    }
    return true;
}

} // namespace

bool isValidRelativeManifestPath(const std::wstring& rawPath,
                                 std::wstring& normalized, std::wstring& error)
{
    if (rawPath.empty()) {
        error = L"Empty artifact path";
        return false;
    }
    std::wstring path = rawPath;
    for (wchar_t& ch : path) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    if (path.front() == L'\\' || path.back() == L'\\') {
        error = L"Artifact path must be relative: '" + rawPath + L"'";
        return false;
    }
    size_t start = 0;
    size_t count = 0;
    while (start <= path.size()) {
        size_t end = path.find(L'\\', start);
        if (end == std::wstring::npos) {
            end = path.size();
        }
        const std::wstring segment = path.substr(start, end - start);
        if (segment.empty() || segment == L"." || segment == L"..") {
            error = L"Artifact path contains an unsafe segment: '" + rawPath +
                    L"'";
            return false;
        }
        for (wchar_t ch : segment) {
            if (ch == L':' || ch == L'<' || ch == L'>' || ch == L'"' ||
                ch == L'|' || ch == L'?' || ch == L'*' || ch < 0x20) {
                error = L"Artifact path contains an invalid character: '" +
                        rawPath + L"'";
                return false;
            }
        }
        ++count;
        if (end == path.size()) {
            break;
        }
        start = end + 1;
    }
    if (count == 0) {
        error = L"Empty artifact path";
        return false;
    }
    normalized = path;
    return true;
}

bool loadManifest(const std::filesystem::path& path, Manifest& manifest,
                  std::wstring& error)
{
    manifest = Manifest();
    manifest.sourcePath = path;

    std::string bytes;
    if (!readUtf8File(path, bytes, error)) {
        return false;
    }
    bool utf8ok = false;
    const std::wstring text = wideFromUtf8(bytes, &utf8ok);
    if (!utf8ok) {
        error = L"Manifest is not valid UTF-8";
        return false;
    }

    std::wistringstream stream(text);
    std::wstring line;
    int lineNumber = 0;
    std::set<std::wstring> seenPaths;
    while (std::getline(stream, line)) {
        ++lineNumber;
        if (!line.empty() && line.back() == L'\r') {
            line.pop_back();
        }
        const std::wstring trimmed = trimWhitespace(line);
        if (trimmed.empty() || trimmed[0] == L'#') {
            continue;
        }
        std::wistringstream fields(trimmed);
        std::wstring sizeToken;
        std::wstring hashToken;
        std::wstring urlToken;
        std::wstring pathToken;
        std::wstring extraToken;
        if (!(fields >> sizeToken >> hashToken >> urlToken >> pathToken) ||
            (fields >> extraToken)) {
            error = L"Manifest line " + std::to_wstring(lineNumber) +
                    L": expected exactly: <size> <sha256> <https-url> "
                    L"<relative-path>";
            return false;
        }

        ManifestItem item;
        if (!parseSize(sizeToken, item.size)) {
            error = L"Manifest line " + std::to_wstring(lineNumber) +
                    L": invalid byte size '" + sizeToken + L"'";
            return false;
        }
        if (!isHex64(hashToken)) {
            error = L"Manifest line " + std::to_wstring(lineNumber) +
                    L": SHA-256 must be 64 hexadecimal characters";
            return false;
        }
        item.sha256 = toLowerAscii(hashToken);
        std::wstring urlError;
        if (!isHttpsUrl(urlToken, urlError)) {
            error = L"Manifest line " + std::to_wstring(lineNumber) + L": " +
                    urlError;
            return false;
        }
        item.url = urlToken;
        std::wstring pathError;
        if (!isValidRelativeManifestPath(pathToken, item.relativePath,
                                         pathError)) {
            error = L"Manifest line " + std::to_wstring(lineNumber) + L": " +
                    pathError;
            return false;
        }
        const std::wstring key = toLowerAscii(item.relativePath);
        if (!seenPaths.insert(key).second) {
            error = L"Manifest line " + std::to_wstring(lineNumber) +
                    L": duplicate artifact path '" + item.relativePath + L"'";
            return false;
        }
        manifest.items.push_back(std::move(item));
    }

    if (manifest.items.empty()) {
        error = L"Manifest contains no artifact entries";
        return false;
    }
    return true;
}

} // namespace wrp81
