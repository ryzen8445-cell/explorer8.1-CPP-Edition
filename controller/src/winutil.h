#pragma once

#include <cstdint>
#include <string>

namespace wrp81 {

std::wstring win32ErrorText(uint32_t errorCode);
std::wstring trimWhitespace(const std::wstring& text);
std::wstring toLowerAscii(std::wstring text);
std::wstring normalizePathForCompare(std::wstring path);
bool samePath(const std::wstring& a, const std::wstring& b);

std::wstring getModulePath();
std::wstring getModuleDirectory();
std::wstring getLocalAppDataDirectory();
std::wstring getWindowsDirectoryPath();
std::wstring joinPath(const std::wstring& base, const std::wstring& child);
std::wstring parentPath(const std::wstring& path);
std::wstring fileNameOf(const std::wstring& path);

bool fileExistsRegular(const std::wstring& path);
bool directoryExists(const std::wstring& path);
bool ensureDirectory(const std::wstring& path, std::wstring& error);

std::wstring wideFromUtf8(const std::string& text, bool* ok = nullptr);
std::string utf8FromWide(const std::wstring& text, bool* ok = nullptr);
std::wstring formatTimestamp();

} // namespace wrp81
