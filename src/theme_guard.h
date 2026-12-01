// Policy for keeping a Windows 8.1 visual style applied instead of letting
// Windows fall back to the shipped Windows 10/11 styles.
//
// Design rules, all enforced by tools/test_theme_guard.cpp:
//   * the 8.1 asset is installed side by side under
//     <Windows>/Resources/Themes/Win81Wrp and is never written over a stock
//     aero/Win8 style;
//   * a stock style on disk is classified as "wrong build" and therefore can
//     never satisfy the genuine-asset requirement;
//   * if no genuine 6.3.9600 style exists the guard does nothing at all
//     (BlockedNoGenuineAsset) instead of re-applying something fake;
//   * a revert is any state where the active theme, the active style module or
//     the per-user theme cache no longer points at the side-by-side install.

#pragma once

#include <windows.h>
#include <winver.h>

#include <string>

namespace wrp81::theme {

struct Build {
    unsigned major;
    unsigned minor;
    unsigned build;
};

enum class AssetKind {
    Missing,
    GenuineWin81,
    WrongBuild,
};

enum class Action {
    None,
    Reapply,
    ReinstallThenReapply,
    BlockedNoGenuineAsset,
};

// A snapshot of everything the guard needs to decide what to do next. The
// caller fills this in from the file system and the theme registry.
struct State {
    bool genuineAssetAvailable = false;
    bool sideBySideCopyMatches = false;
    bool themeFilePointsAtSideBySide = false;
    bool currentThemeIsOurs = false;
    bool activeStyleIsOurs = false;
    bool staleCachePresent = false;
};

inline std::wstring Utf8ToWide(const char* text)
{
    if (text == nullptr) {
        return std::wstring();
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text, -1, nullptr, 0);
    if (size <= 0) {
        return std::wstring();
    }
    std::wstring wide(static_cast<size_t>(size - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text, -1, wide.data(), size);
    return wide;
}

inline bool FileExists(const std::wstring& path)
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES
        && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

inline AssetKind ClassifyBuild(const Build& build)
{
    // Windows 8.1 is 6.3.9600. Anything else (7, 8.0, 10, 11) is not the style
    // this project needs, even if the file is named aero.msstyles.
    if (build.major == 6 && build.minor == 3 && build.build == 9600) {
        return AssetKind::GenuineWin81;
    }
    return AssetKind::WrongBuild;
}

inline AssetKind ClassifyMsstylesFile(const std::wstring& path)
{
    if (!FileExists(path)) {
        return AssetKind::Missing;
    }

    const DWORD ignored = GetFileVersionInfoSizeW(path.c_str(), nullptr);
    if (ignored == 0) {
        return AssetKind::WrongBuild;
    }

    std::wstring buffer(static_cast<size_t>(ignored) / sizeof(wchar_t) + 1, L'\0');
    if (!GetFileVersionInfoW(path.c_str(), 0, ignored, buffer.data())) {
        return AssetKind::WrongBuild;
    }

    VS_FIXEDFILEINFO* fixed = nullptr;
    UINT fixedSize = 0;
    if (!VerQueryValueW(buffer.data(), L"\\", reinterpret_cast<void**>(&fixed), &fixedSize)
        || fixed == nullptr || fixedSize < sizeof(VS_FIXEDFILEINFO)) {
        return AssetKind::WrongBuild;
    }

    const Build build{
        HIWORD(fixed->dwFileVersionMS),
        LOWORD(fixed->dwFileVersionMS),
        HIWORD(fixed->dwFileVersionLS),
    };
    return ClassifyBuild(build);
}

inline std::wstring SideBySideThemeDir(const std::wstring& windowsDir)
{
    return windowsDir + L"\\Resources\\Themes\\Win81Wrp";
}

inline std::wstring SideBySideMsstylesPath(const std::wstring& windowsDir)
{
    return SideBySideThemeDir(windowsDir) + L"\\aero81.msstyles";
}

inline std::wstring SideBySideThemeFilePath(const std::wstring& windowsDir)
{
    return SideBySideThemeDir(windowsDir) + L"\\Win81Wrp.theme";
}

inline bool StartsWithNoCase(const std::wstring& text, const std::wstring& prefix)
{
    if (text.size() < prefix.size()) {
        return false;
    }
    return CompareStringOrdinal(text.c_str(), static_cast<int>(prefix.size()),
               prefix.c_str(), static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL;
}

// True for the styles shipped by Windows itself. These must never be
// overwritten, renamed or replaced by this project.
inline bool IsStockThemePath(const std::wstring& path)
{
    if (StartsWithNoCase(path, L"\\\\?\\")) {
        return IsStockThemePath(path.substr(4));
    }
    return StartsWithNoCase(path, L"C:\\Windows\\Resources\\Themes\\aero\\")
        || StartsWithNoCase(path, L"C:\\Windows\\Resources\\Themes\\Win8\\")
        || StartsWithNoCase(path, L"%SystemRoot%\\Resources\\Themes\\aero\\")
        || StartsWithNoCase(path, L"%SystemRoot%\\Resources\\Themes\\Win8\\");
}

inline bool CanWriteDestination(const std::wstring& path, const std::wstring& windowsDir)
{
    if (!StartsWithNoCase(path, SideBySideThemeDir(windowsDir) + L"\\")) {
        return false;
    }
    return !IsStockThemePath(path);
}

inline Action DecideAction(const State& state)
{
    // Honesty rule first: with no genuine 8.1 style staged there is nothing to
    // protect and nothing may be re-applied.
    if (!state.genuineAssetAvailable) {
        return Action::BlockedNoGenuineAsset;
    }
    if (!state.sideBySideCopyMatches) {
        return Action::ReinstallThenReapply;
    }
    if (!state.themeFilePointsAtSideBySide
        || !state.currentThemeIsOurs
        || !state.activeStyleIsOurs
        || state.staleCachePresent) {
        return Action::Reapply;
    }
    return Action::None;
}

inline std::wstring BuildThemeFile(const std::wstring& msstylesPath, const std::wstring& displayName)
{
    std::wstring text;
    text += L"; Generated by wrp81 theme guard.\r\n";
    text += L"; Points at the side-by-side Windows 8.1 style, never at the stock aero style.\r\n";
    text += L"\r\n[Theme]\r\n";
    text += L"DisplayName=" + displayName + L"\r\n";
    text += L"SetLogonBackground=0\r\n";
    text += L"\r\n[VisualStyles]\r\n";
    text += L"Path=" + msstylesPath + L"\r\n";
    text += L"ColorStyle=NormalColor\r\n";
    text += L"Size=NormalSize\r\n";
    text += L"AutoColorization=0\r\n";
    text += L"SystemMode=Dark\r\n";
    text += L"\r\n[MasterThemeSelector]\r\n";
    text += L"MTSM=RJSPBS\r\n";
    return text;
}

} // namespace wrp81::theme
