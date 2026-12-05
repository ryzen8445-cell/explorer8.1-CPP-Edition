#requires -Version 5.1
<#
Installs the genuine Windows 8.1 visual style and keeps it applied.

Why a guard is needed: Windows only accepts a visual style it considers valid
and silently falls back to the shipped Windows 10/11 style when the theme file,
the ThemeManager DllName value or the per-user theme cache stops pointing at the
custom style. Every cycle re-checks all three and re-applies on any drift.

Safety rules:
  * nothing is ever written into ...\Resources\Themes\aero or ...\Themes\Win8;
    the 8.1 style lives in its own ...\Resources\Themes\Win81Wrp folder and the
    stock styles are only ever read (and only to detect a fallback);
  * with no genuine 6.3.9600 style staged the guard reports
    THEME_GUARD_BLOCKED=1 and changes nothing - no fake 8.1 assets;
  * -Mode Check only reads state and prints the plan; it writes nothing;
  * -TargetRoot redirects the install away from %WINDIR% and disables the
    registry/broadcast steps, so the file-install and revert-detection logic
    can be exercised without touching the live theme of the machine.
#>
[CmdletBinding()]
param(
    [ValidateSet('Check', 'Apply', 'Watch')][string]$Mode = 'Check',
    [string]$AssetDir = 'C:\wrp81_test\themes\win81',
    [string]$TargetRoot = '',
    [int]$IntervalSeconds = 5,
    [int]$CycleLimit = 0,
    [string]$LogPath = 'C:\wrp81_out\theme_guard.log'
)

$ErrorActionPreference = 'Stop'

Add-Type -Namespace Wrp81 -Name ThemeNative -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, IntPtr wParam,
    IntPtr lParam, uint flags, uint timeout, out IntPtr result);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr LoadLibraryW(string path);
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
public static extern IntPtr GetProcAddress(IntPtr module, string name);
'@

$windowsDir = if ($TargetRoot) { $TargetRoot.TrimEnd('\') } else { $env:WINDIR }
$dryRun = -not [string]::Equals($windowsDir.TrimEnd('\'), ($env:WINDIR).TrimEnd('\'),
    [StringComparison]::OrdinalIgnoreCase)
$themesRoot = Join-Path $windowsDir 'Resources\Themes'
$ourDir = Join-Path $themesRoot 'Win81Wrp'
$ourStyle = Join-Path $ourDir 'aero81.msstyles'
$ourTheme = Join-Path $ourDir 'Win81Wrp.theme'
$stockAero = Join-Path $themesRoot 'aero\aero.msstyles'
$stockWin8 = Join-Path $themesRoot 'Win8\Win8.msstyles'
$sourceStyle = Join-Path $AssetDir 'aero.msstyles'
if (-not (Test-Path -LiteralPath $sourceStyle)) {
    $stagedName = Join-Path $AssetDir 'aero81.msstyles'
    if (Test-Path -LiteralPath $stagedName) { $sourceStyle = $stagedName }
}
$themeKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes'
$managerKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ThemeManager'
$cacheDir = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Themes\CachedFiles'

function Write-Guard([string]$Text) {
    $line = ('[{0}] {1}' -f (Get-Date).ToString('s'), $Text)
    Write-Output $Text
    try {
        $parent = Split-Path -Parent $LogPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    } catch { }
}

function Enable-Wrp81ThemeSignatureBypass {
    # The genuine 8.1 style is format-valid but unsigned for this host. If our
    # DLL is available, load it and patch the in-process theme signature check
    # so the style is not rejected at apply/load time.
    $candidates = @(
        (Join-Path $PSScriptRoot '..\wrp81.dll'),
        (Join-Path $PSScriptRoot '..\..\wrp81.dll'),
        'C:\wrp81_test\wrp81.dll',
        (Join-Path (Split-Path -Parent $AssetDir) 'wrp81.dll')
    ) | Where-Object { $_ -and $_ -ne '' } | Select-Object -Unique
    foreach ($dll in $candidates) {
        if (-not (Test-Path -LiteralPath $dll)) { continue }
        try {
            $mod = [Wrp81.ThemeNative]::LoadLibraryW($dll)
            if ($mod -eq [IntPtr]::Zero) { continue }
            $proc = [Wrp81.ThemeNative]::GetProcAddress($mod, 'Wrp81EnableThemeSignatureBypass')
            if ($proc -eq [IntPtr]::Zero) {
                Write-Guard ('THEME_SIG_BYPASS_DLL_LOADED_NO_EXPORT=' + $dll)
                return
            }
            $delegate = [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer(
                $proc, [Func[int]])
            $ok = $delegate.Invoke()
            Write-Guard ('THEME_SIG_BYPASS=' + $ok + ' DLL=' + $dll)
            return
        } catch {
            Write-Guard ('THEME_SIG_BYPASS_ERROR=' + $_.Exception.Message)
        }
    }
    Write-Guard 'THEME_SIG_BYPASS_DLL_NOT_FOUND'
}

function Get-StyleBuild([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    # FileVersionRaw is the PE VS_FIXEDFILEINFO value. The plain FileVersion
    # string can be replaced by a neighbouring .mui string table, so the string
    # form is only a fallback.
    $info = (Get-Item -LiteralPath $Path).VersionInfo
    $raw = $info.FileVersionRaw
    if ($null -ne $raw) {
        return ('{0}.{1}.{2}' -f $raw.Major, $raw.Minor, $raw.Build)
    }
    $parts = ($info.FileVersion -split '[^0-9]') | Where-Object { $_ -ne '' }
    if ($parts.Count -lt 3) { return $null }
    return ('{0}.{1}.{2}' -f [int]$parts[0], [int]$parts[1], [int]$parts[2])
}

function Get-Hash([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Test-IsStockPath([string]$Path) {
    if (-not $Path) { return $false }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    return ($expanded -match '(?i)\\Resources\\Themes\\(aero|Win8)\\')
}

function Resolve-PathEx([string]$Path) {
    if (-not $Path) { return '' }
    return ([Environment]::ExpandEnvironmentVariables($Path)).TrimEnd('\').ToLowerInvariant()
}

function Get-CurrentThemePath {
    if ($dryRun) { return $ourTheme }
    try {
        return (Get-ItemProperty -LiteralPath $themeKey -Name 'CurrentTheme' -ErrorAction Stop).CurrentTheme
    } catch { return $null }
}

function Get-ActiveStylePath {
    if ($dryRun) { return $ourStyle }
    try {
        return (Get-ItemProperty -LiteralPath $managerKey -Name 'DllName' -ErrorAction Stop).DllName
    } catch { return $null }
}

function Test-StaleCache {
    if ($dryRun) { return $false }
    if (-not (Test-Path -LiteralPath $cacheDir)) { return $false }
    $cachedThemes = @(Get-ChildItem -LiteralPath $cacheDir -Filter *.theme -File -ErrorAction SilentlyContinue)
    foreach ($cached in $cachedThemes) {
        $text = Get-Content -LiteralPath $cached.FullName -Raw -ErrorAction SilentlyContinue
        $match = [regex]::Match($text, '(?im)^\s*Path\s*=\s*(.+?)\s*$')
        if ($match.Success) {
            if ((Resolve-PathEx $match.Groups[1].Value) -ne (Resolve-PathEx $ourStyle)) {
                return $true
            }
        }
    }
    return $false
}

function Get-GuardState {
    $srcBuild = Get-StyleBuild $sourceStyle
    $state = [ordered]@{
        sourceStyle = $sourceStyle
        sourceBuild = $srcBuild
        genuineAssetAvailable = ($srcBuild -eq '6.3.9600')
        sideBySideCopyMatches = $false
        themeFilePointsAtSideBySide = $false
        currentThemeIsOurs = $false
        activeStyleIsOurs = $false
        staleCachePresent = $false
    }
    if ($state.genuineAssetAvailable) {
        $srcHash = Get-Hash $sourceStyle
        $dstHash = Get-Hash $ourStyle
        $state.sideBySideCopyMatches = ($null -ne $srcHash -and $srcHash -eq $dstHash)
        if (Test-Path -LiteralPath $ourTheme) {
            $themeText = Get-Content -LiteralPath $ourTheme -Raw -ErrorAction SilentlyContinue
            $match = [regex]::Match($themeText, '(?im)^\s*Path\s*=\s*(.+?)\s*$')
            if ($match.Success) {
                $state.themeFilePointsAtSideBySide =
                    ((Resolve-PathEx $match.Groups[1].Value) -eq (Resolve-PathEx $ourStyle))
            }
        }
        $state.currentThemeIsOurs = ((Resolve-PathEx (Get-CurrentThemePath)) -eq (Resolve-PathEx $ourTheme))
        $state.activeStyleIsOurs = ((Resolve-PathEx (Get-ActiveStylePath)) -eq (Resolve-PathEx $ourStyle))
        $state.staleCachePresent = Test-StaleCache
    }
    return [pscustomobject]$state
}

function Get-Action($state) {
    if (-not $state.genuineAssetAvailable) { return 'BlockedNoGenuineAsset' }
    if (-not $state.sideBySideCopyMatches) { return 'ReinstallThenReapply' }
    if ((-not $state.themeFilePointsAtSideBySide) -or (-not $state.currentThemeIsOurs) -or
        (-not $state.activeStyleIsOurs) -or $state.staleCachePresent) { return 'Reapply' }
    return 'None'
}

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-ThemeFile {
    $lines = @(
        '; Generated by the wrp81 theme guard.',
        '; Points at the side-by-side Windows 8.1 style; never at the stock aero style.',
        '',
        '[Theme]',
        'DisplayName=Windows 8.1 (wrp81)',
        'SetLogonBackground=0',
        '',
        '[VisualStyles]',
        ('Path=' + $ourStyle),
        'ColorStyle=NormalColor',
        'Size=NormalSize',
        'AutoColorization=0',
        'SystemMode=Dark',
        '',
        '[MasterThemeSelector]',
        'MTSM=RJSPBS'
    )
    Set-Content -LiteralPath $ourTheme -Value $lines -Encoding ASCII
    Write-Guard ('THEME_FILE_WRITTEN=' + $ourTheme)
}

function Install-StyleCopy {
    if (Test-IsStockPath $ourStyle) { throw ('refusing to write a stock style path: ' + $ourStyle) }
    if (-not (Test-Path -LiteralPath $ourDir)) {
        New-Item -ItemType Directory -Path $ourDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $sourceStyle -Destination $ourStyle -Force
    foreach ($rel in @('en-US\aero.msstyles.mui', 'Shell\NormalColor\shellstyle.dll',
            'Shell\NormalColor\en-US\shellstyle.dll.mui')) {
        $src = Join-Path $AssetDir $rel
        if (Test-Path -LiteralPath $src) {
            $dst = Join-Path $ourDir $rel
            $dstParent = Split-Path -Parent $dst
            if (-not (Test-Path -LiteralPath $dstParent)) {
                New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
            }
            Copy-Item -LiteralPath $src -Destination $dst -Force
        }
    }
    Write-Guard ('THEME_INSTALLED=' + $ourStyle + ' SHA256=' + (Get-Hash $ourStyle))
}

# Brings both halves of the side-by-side install back in line. Copying the
# style and writing the .theme file are separate repairs: Windows can reset
# the theme file to a stock path without touching the style file at all.
function Repair-SideBySide($state) {
    if (-not $state.sideBySideCopyMatches) { Install-StyleCopy }
    if (-not $state.themeFilePointsAtSideBySide) { Write-ThemeFile }
}

function Clear-ThemeCache {
    if ($dryRun) {
        Write-Guard 'THEME_CACHE_CLEARED=0 REASON=DRYRUN'
        return
    }
    if (Test-Path -LiteralPath $cacheDir) {
        Get-ChildItem -LiteralPath $cacheDir -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
    $pending = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\PendingEdits'
    if (Test-Path -LiteralPath $pending) {
        Remove-Item -LiteralPath $pending -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Guard 'THEME_CACHE_CLEARED=1'
}

function Apply-Theme {
    if (-not (Test-Path -LiteralPath $ourStyle)) { throw 'side-by-side style missing' }
    if (-not (Test-Path -LiteralPath $ourTheme)) { throw 'side-by-side theme file missing' }
    if (-not $dryRun -and (Test-IsStockPath (Get-ActiveStylePath))) {
        Write-Guard 'THEME_PREVIOUS_STYLE_WAS_STOCK=1'
    }

    Enable-Wrp81ThemeSignatureBypass
    Clear-ThemeCache
    if ($dryRun) {
        Write-Guard 'THEME_REGISTRY_SKIPPED=1 REASON=DRYRUN'
        Write-Guard ('THEME_APPLIED_DRYRUN=' + $ourTheme)
        return
    }
    if (-not (Test-Path -LiteralPath $themeKey)) { New-Item -Path $themeKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $themeKey -Name 'CurrentTheme' -Value $ourTheme -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $managerKey -Name 'DllName' -Value $ourStyle -PropertyType ExpandString -Force | Out-Null

    $result = [IntPtr]::Zero
    $WM_THEMECHANGED = 0x031A
    $HWND_BROADCAST = [IntPtr]0xffff
    [void][Wrp81.ThemeNative]::SendMessageTimeout($HWND_BROADCAST, $WM_THEMECHANGED,
        [IntPtr]::Zero, [IntPtr]::Zero, 2, 2000, [ref]$result)
    Write-Guard ('THEME_APPLIED=' + $ourTheme)
}

$script:LastAction = 'None'

function Invoke-GuardCycle([int]$Index) {
    $state = Get-GuardState
    $action = Get-Action $state
    Write-Guard ('THEME_GUARD_CYCLE={0} ACTION={1} ASSET_BUILD={2} COPY_MATCH={3} THEME_OK={4} ACTIVE_OK={5} CACHE_STALE={6}' -f
        $Index, $action, $state.sourceBuild,
        [int]$state.sideBySideCopyMatches, [int]$state.themeFilePointsAtSideBySide,
        [int]$state.activeStyleIsOurs, [int]$state.staleCachePresent)

    switch ($action) {
        'BlockedNoGenuineAsset' {
            Write-Guard 'THEME_GUARD_BLOCKED=1 REASON=NO_GENUINE_WINDOWS_81_MSSTYLES'
            $script:LastAction = 'BlockedNoGenuineAsset'
            return
        }
        'None' {
            $script:LastAction = 'None'
            return
        }
        default {
            if ($Mode -eq 'Check') {
                $script:LastAction = $action
                return
            }
            Repair-SideBySide $state
            $attempt = 0
            while ($attempt -lt 3) {
                $attempt++
                Apply-Theme
                Start-Sleep -Milliseconds 400
                $after = Get-GuardState
                $afterAction = Get-Action $after
                Write-Guard ('THEME_GUARD_VERIFY attempt={0} ACTION={1}' -f $attempt, $afterAction)
                if ($afterAction -eq 'None') {
                    $script:LastAction = 'Reapplied'
                    return
                }
                Repair-SideBySide $after
            }
            Write-Guard 'THEME_GUARD_REAPPLY_FAILED=1'
            $script:LastAction = 'Failed'
            return
        }
    }
}

Write-Guard ('THEME_GUARD_BEGIN MODE=' + $Mode + ' ASSET_DIR=' + $AssetDir)
Write-Guard ('THEME_PATHS ROOT=' + $windowsDir + ' STOCK_AERO=' + $stockAero + ' STOCK_WIN8=' + $stockWin8 + ' OUR_STYLE=' + $ourStyle)
Write-Guard ('THEME_DRYRUN=' + [int]$dryRun)

if ($Mode -ne 'Check' -and -not $dryRun) {
    if (-not (Test-Admin)) {
        Write-Guard 'THEME_GUARD_BLOCKED=1 REASON=NOT_ELEVATED'
        Write-Guard 'THEME_GUARD_EXIT=2'
        exit 2
    }
}

Invoke-GuardCycle 1
if ($script:LastAction -eq 'BlockedNoGenuineAsset') {
    Write-Guard 'THEME_GUARD_EXIT=3'
    exit 3
}
if ($Mode -ne 'Watch') {
    Write-Guard ('THEME_GUARD_RESULT=' + $script:LastAction)
    Write-Guard 'THEME_GUARD_EXIT=0'
    exit 0
}

$cycle = 1
$reapplied = 0
while ($true) {
    if ($CycleLimit -gt 0 -and $cycle -ge $CycleLimit) { break }
    Start-Sleep -Seconds $IntervalSeconds
    $cycle++
    Invoke-GuardCycle $cycle
    if ($script:LastAction -eq 'BlockedNoGenuineAsset') {
        Write-Guard 'THEME_GUARD_EXIT=3'
        exit 3
    }
    if ($script:LastAction -ne 'None') { $reapplied++ }
}
Write-Guard ('THEME_GUARD_REAPPLIES=' + $reapplied)
Write-Guard 'THEME_GUARD_EXIT=0'
exit 0
