#requires -Version 5.1
<#
Regression harness for tools/theme/Apply-Win81Theme.ps1.

Every case runs against a throwaway -TargetRoot under %TEMP%, so the live
Windows theme of the machine is never read or written. The install, the
revert detection and the repair path are all exercised for real.

Usage:
    powershell -NoProfile -ExecutionPolicy Bypass -File tools/theme/Test-ThemeGuard.ps1
    powershell ... -AssetDir <staged win81 assets>   # defaults to the payload copy
#>
[CmdletBinding()]
param(
    [string]$AssetDir = '',
    [string]$Root = ''
)

$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$apply = Join-Path $here 'Apply-Win81Theme.ps1'
if (-not $AssetDir) {
    $AssetDir = Join-Path (Split-Path -Parent (Split-Path -Parent $here)) 'sandbox\payload\themes\win81'
}
if (-not $Root) {
    $Root = Join-Path $env:TEMP ('wrp81_theme_guard_test_' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
}
$log = Join-Path $Root 'theme_guard_test.log'
$ourDir = Join-Path $Root 'Resources\Themes\Win81Wrp'
$ourStyle = Join-Path $ourDir 'aero81.msstyles'
$ourTheme = Join-Path $ourDir 'Win81Wrp.theme'
$sourceStyle = Join-Path $AssetDir 'aero.msstyles'
if (-not (Test-Path -LiteralPath $sourceStyle)) { $sourceStyle = Join-Path $AssetDir 'aero81.msstyles' }

$script:checks = 0
$script:failures = 0

function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    $script:checks++
    if (-not $Ok) { $script:failures++ }
    $suffix = if ($Detail) { ' detail=' + $Detail } else { '' }
    Write-Output ('CHECK name={0} ok={1}{2}' -f $Name, [int]$Ok, $suffix)
}

function Invoke-Guard([string]$Mode, [int]$CycleLimit = 0, [switch]$Force) {
    $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $apply,
        '-Mode', $Mode, '-AssetDir', $AssetDir, '-TargetRoot', $Root, '-LogPath', $log)
    if ($CycleLimit -gt 0) { $args += @('-CycleLimit', $CycleLimit, '-IntervalSeconds', 1) }
    if ($Force) { $args += '-ForceApply' }
    $output = & powershell.exe @args 2>&1 | ForEach-Object { $_.ToString() }
    return [pscustomobject]@{ Text = ($output -join "`n"); Lines = $output; Exit = $LASTEXITCODE }
}

Write-Output ('THEME_GUARD_TEST_BEGIN ASSET_DIR=' + $AssetDir + ' ROOT=' + $Root)
Write-Output ('THEME_GUARD_TEST_APPLY=' + $apply)

# --- asset preconditions ---------------------------------------------------
if (-not (Test-Path -LiteralPath $sourceStyle)) {
    Write-Output 'THEME_GUARD_TEST_SKIP=1 REASON=NO_STAGED_WIN81_ASSETS'
    Write-Output 'THEME_GUARD_TEST_EXIT=3'
    exit 3
}
$srcHash = (Get-FileHash -LiteralPath $sourceStyle -Algorithm SHA256).Hash

# --- 1. Check is read-only and reports the install plan --------------------
$check = Invoke-Guard 'Check'
Check 'check_exit_zero' ($check.Exit -eq 0) ('exit=' + $check.Exit)
Check 'check_reports_reinstall' ($check.Text -match 'ACTION=ReinstallThenReapply') ''
Check 'check_writes_nothing' (-not (Test-Path -LiteralPath $ourDir)) ''

# --- 2. Apply installs the style and the theme file ------------------------
$apply1 = Invoke-Guard 'Apply'
Check 'apply_exit_zero' ($apply1.Exit -eq 0) ('exit=' + $apply1.Exit)
Check 'apply_reports_reapplied' ($apply1.Text -match 'THEME_GUARD_RESULT=Reapplied') ''
Check 'apply_plans_user_dllname' ($apply1.Text -match '(?m)THEME_REGISTRY_PLAN .*USER_DLLNAME=.*aero81\.msstyles') ''
Check 'apply_plans_machine_dllname' ($apply1.Text -match '(?m)THEME_REGISTRY_PLAN .*MACHINE_DLLNAME=.*aero81\.msstyles') ''
Check 'apply_installed_style' ((Test-Path -LiteralPath $ourStyle) -and
    ((Get-FileHash -LiteralPath $ourStyle -Algorithm SHA256).Hash -eq $srcHash)) ''
Check 'apply_installed_theme' (Test-Path -LiteralPath $ourTheme) ''

# --- 3. Second apply is a no-op -------------------------------------------
$apply2 = Invoke-Guard 'Apply'
Check 'second_apply_is_none' ($apply2.Text -match 'THEME_GUARD_RESULT=None') ''
Check 'second_apply_does_not_reinstall' (-not ($apply2.Text -match 'THEME_INSTALLED=')) ''

# --- 3b. Forced apply still broadcasts when the registry is already ours -----
$forced = Invoke-Guard 'Apply' -Force
Check 'forced_apply_marks_forced' ($forced.Text -match 'THEME_FORCE_APPLY=1') ''
Check 'forced_apply_reapplies' ($forced.Text -match 'THEME_GUARD_RESULT=Reapplied') ''
Check 'forced_apply_keeps_style' ((Get-FileHash -LiteralPath $ourStyle -Algorithm SHA256).Hash -eq $srcHash) ''

# --- 4. Deleted style file is reinstalled ---------------------------------
Remove-Item -LiteralPath $ourStyle -Force
$apply3 = Invoke-Guard 'Apply'
Check 'deleted_style_detected' ($apply3.Text -match 'ACTION=ReinstallThenReapply') ''
Check 'deleted_style_repaired' ($apply3.Text -match 'THEME_GUARD_RESULT=Reapplied') ''
Check 'deleted_style_hash_restored' ((Test-Path -LiteralPath $ourStyle) -and
    ((Get-FileHash -LiteralPath $ourStyle -Algorithm SHA256).Hash -eq $srcHash)) ''

# --- 5. Theme file reset to the stock style is rewritten ------------------
(Get-Content -LiteralPath $ourTheme) -replace '^Path=.*$', 'Path=C:\Windows\Resources\Themes\aero\aero.msstyles' |
    Set-Content -LiteralPath $ourTheme -Encoding ASCII
Check 'revert_prepared' ((Select-String -LiteralPath $ourTheme -Pattern '^Path=C:\\Windows\\Resources\\Themes\\aero\\aero\.msstyles$') -ne $null) ''
$apply4 = Invoke-Guard 'Apply'
Check 'stock_path_detected' ($apply4.Text -match 'ACTION=Reapply') ''
Check 'stock_path_repaired' ($apply4.Text -match 'THEME_GUARD_RESULT=Reapplied') ''
Check 'theme_path_restored' ((Select-String -LiteralPath $ourTheme -SimpleMatch ('Path=' + $ourStyle)) -ne $null) ''

# --- 6. Watch loop stays quiet when nothing drifts -----------------------
$watch = Invoke-Guard 'Watch' 3
Check 'watch_exit_zero' ($watch.Exit -eq 0) ('exit=' + $watch.Exit)
Check 'watch_no_reapplies' ($watch.Text -match 'THEME_GUARD_REAPPLIES=0') ''
Check 'watch_all_cycles_none' (-not ($watch.Text -match 'ACTION=(Reapply|ReinstallThenReapply)')) ''

# --- 7. Missing asset directory blocks without writing -------------------
$missing = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $apply -Mode Apply `
    -AssetDir (Join-Path $Root 'no-such-assets') -TargetRoot (Join-Path $Root 'blocked-root') `
    -LogPath (Join-Path $Root 'blocked.log') 2>&1 | ForEach-Object { $_.ToString() }
$missingExit = $LASTEXITCODE
Check 'missing_asset_blocks' (($missing -join "`n") -match 'THEME_GUARD_BLOCKED=1') ''
Check 'missing_asset_exit_three' ($missingExit -eq 3) ('exit=' + $missingExit)
Check 'missing_asset_writes_nothing' (-not (Test-Path -LiteralPath (Join-Path $Root 'blocked-root\Resources'))) ''

Write-Output ('CHECKS=' + $script:checks + ' FAILURES=' + $script:failures)
Write-Output ('THEME_GUARD_TEST_EXIT=' + $(if ($script:failures -eq 0) { 0 } else { 1 }))
exit $(if ($script:failures -eq 0) { 0 } else { 1 })
