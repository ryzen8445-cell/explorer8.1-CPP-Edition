// TDD guard test for the Windows 8.1 visual-style anti-revert policy.
//
// The policy is intentionally pure data-in/data-out so it can be exercised
// without touching the live theme configuration of whatever machine runs it.

#include "../src/theme_guard.h"

#include <windows.h>

#include <cstdio>
#include <string>

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(const char* name, bool ok)
{
    ++g_checks;
    if (!ok) {
        ++g_failures;
    }
    std::printf("CHECK name=%s ok=%d\n", name, ok ? 1 : 0);
}

void CheckName(const char* name, const std::wstring& actual, const std::wstring& expected)
{
    const bool ok = actual == expected;
    ++g_checks;
    if (!ok) {
        ++g_failures;
    }
    std::printf("CHECK name=%s ok=%d actual=\"%ls\" expected=\"%ls\"\n",
        name, ok ? 1 : 0, actual.c_str(), expected.c_str());
}

bool Contains(const std::wstring& haystack, const wchar_t* needle)
{
    return haystack.find(needle) != std::wstring::npos;
}

} // namespace

int main(int argc, char** argv)
{
    using namespace wrp81::theme;

    // --- build classification -------------------------------------------------
    Check("build_6_3_9600_is_genuine_win81",
        ClassifyBuild(Build{6, 3, 9600}) == AssetKind::GenuineWin81);
    Check("build_10_0_19041_is_wrong_build",
        ClassifyBuild(Build{10, 0, 19041}) == AssetKind::WrongBuild);
    Check("build_6_2_9200_is_wrong_build",
        ClassifyBuild(Build{6, 2, 9200}) == AssetKind::WrongBuild);
    Check("build_6_3_7601_is_wrong_build",
        ClassifyBuild(Build{6, 3, 7601}) == AssetKind::WrongBuild);

    // --- on-disk classification (skipped when the sample is not present) ------
    const std::wstring win81Sample = (argc > 1)
        ? std::wstring(Utf8ToWide(argv[1]))
        : std::wstring(L"D:\\WINDOWS ISOS\\Resources\\Themes\\aero\\aero.msstyles");
    const std::wstring win10Sample = (argc > 2)
        ? std::wstring(Utf8ToWide(argv[2]))
        : std::wstring(L"C:\\Windows\\Resources\\Themes\\aero\\aero.msstyles");

    if (FileExists(win81Sample)) {
        Check("file_win81_aero_is_genuine",
            ClassifyMsstylesFile(win81Sample) == AssetKind::GenuineWin81);
    } else {
        std::printf("SKIP name=file_win81_aero_missing path=\"%ls\"\n", win81Sample.c_str());
    }
    if (FileExists(win10Sample)) {
        Check("file_win10_aero_is_wrong_build",
            ClassifyMsstylesFile(win10Sample) == AssetKind::WrongBuild);
    } else {
        std::printf("SKIP name=file_win10_aero_missing path=\"%ls\"\n", win10Sample.c_str());
    }
    Check("file_missing_is_missing",
        ClassifyMsstylesFile(L"Z:\\definitely-not-here\\aero.msstyles") == AssetKind::Missing);

    // --- side-by-side layout --------------------------------------------------
    const std::wstring windowsDir = L"C:\\Windows";
    CheckName("side_by_side_dir", SideBySideThemeDir(windowsDir),
        L"C:\\Windows\\Resources\\Themes\\Win81Wrp");
    CheckName("side_by_side_msstyles", SideBySideMsstylesPath(windowsDir),
        L"C:\\Windows\\Resources\\Themes\\Win81Wrp\\aero81.msstyles");
    CheckName("side_by_side_theme_file", SideBySideThemeFilePath(windowsDir),
        L"C:\\Windows\\Resources\\Themes\\Win81Wrp\\Win81Wrp.theme");

    // --- the stock-theme invariant: never write over the shipped styles --------
    Check("stock_aero_is_protected",
        IsStockThemePath(L"C:\\Windows\\Resources\\Themes\\aero\\aero.msstyles"));
    Check("stock_aerolite_is_protected",
        IsStockThemePath(L"C:\\Windows\\Resources\\Themes\\aero\\aerolite.msstyles"));
    Check("stock_win8_is_protected",
        IsStockThemePath(L"C:\\Windows\\Resources\\Themes\\Win8\\Win8.msstyles"));
    Check("side_by_side_is_not_stock",
        !IsStockThemePath(SideBySideMsstylesPath(windowsDir)));
    Check("can_write_side_by_side",
        CanWriteDestination(SideBySideMsstylesPath(windowsDir), windowsDir));
    Check("cannot_write_stock_style",
        !CanWriteDestination(L"C:\\Windows\\Resources\\Themes\\aero\\aero.msstyles", windowsDir));

    // --- decision table -------------------------------------------------------
    State healthy{};
    healthy.genuineAssetAvailable = true;
    healthy.sideBySideCopyMatches = true;
    healthy.themeFilePointsAtSideBySide = true;
    healthy.currentThemeIsOurs = true;
    healthy.activeStyleIsOurs = true;
    healthy.staleCachePresent = false;
    Check("decision_healthy_is_none", DecideAction(healthy) == Action::None);

    State missingAsset = healthy;
    missingAsset.genuineAssetAvailable = false;
    Check("decision_missing_asset_is_blocked",
        DecideAction(missingAsset) == Action::BlockedNoGenuineAsset);

    State missingCopy = healthy;
    missingCopy.sideBySideCopyMatches = false;
    Check("decision_missing_copy_is_reinstall",
        DecideAction(missingCopy) == Action::ReinstallThenReapply);

    State revertedTheme = healthy;
    revertedTheme.currentThemeIsOurs = false;
    Check("decision_reverted_theme_is_reapply",
        DecideAction(revertedTheme) == Action::Reapply);

    State revertedStyle = healthy;
    revertedStyle.activeStyleIsOurs = false;
    Check("decision_reverted_style_is_reapply",
        DecideAction(revertedStyle) == Action::Reapply);

    State staleCache = healthy;
    staleCache.staleCachePresent = true;
    Check("decision_stale_cache_is_reapply",
        DecideAction(staleCache) == Action::Reapply);

    // A blocked asset must win over every other signal, otherwise the guard
    // would keep re-applying a build that is not 8.1.
    State blockedAndReverted = missingAsset;
    blockedAndReverted.currentThemeIsOurs = false;
    blockedAndReverted.staleCachePresent = true;
    Check("decision_blocked_wins",
        DecideAction(blockedAndReverted) == Action::BlockedNoGenuineAsset);

    // --- generated .theme content --------------------------------------------
    const std::wstring themeText = BuildThemeFile(
        SideBySideMsstylesPath(windowsDir), L"Windows 8.1 (wrp81)");
    Check("theme_has_visual_styles_section", Contains(themeText, L"[VisualStyles]"));
    Check("theme_points_at_side_by_side",
        Contains(themeText, L"Path=C:\\Windows\\Resources\\Themes\\Win81Wrp\\aero81.msstyles"));
    Check("theme_has_display_name", Contains(themeText, L"DisplayName=Windows 8.1 (wrp81)"));
    Check("theme_is_not_a_stock_theme", Contains(themeText, L"\\Win81Wrp\\"));
    Check("theme_does_not_reference_stock_aero",
        !Contains(themeText, L"\\Themes\\aero\\aero.msstyles"));

    std::printf("CHECKS=%d FAILURES=%d\n", g_checks, g_failures);
    std::printf("THEME_GUARD_TEST_EXIT=%d\n", g_failures == 0 ? 0 : 1);
    return g_failures == 0 ? 0 : 1;
}
