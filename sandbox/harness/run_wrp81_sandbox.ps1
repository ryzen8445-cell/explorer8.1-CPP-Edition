#requires -Version 5.1
$ErrorActionPreference = 'Continue'

$testDir = 'C:\wrp81_test'
$outDir  = 'C:\wrp81_out'
$exe     = Join-Path $testDir 'explorer.exe'
$log     = Join-Path $testDir 'wrp81.log'
$summary = Join-Path $outDir 'sandbox_summary.txt'
$capture = Join-Path $outDir 'desktop_capture.bmp'
$screenshot1 = Join-Path $outDir 'screenshot_shell_1.png'
$screenshot2 = Join-Path $outDir 'screenshot_shell_2.png'
$runStart = Get-Date

function Write-Line([string]$Text) {
    Add-Content -LiteralPath $summary -Value $Text -Encoding UTF8
    Write-Output $Text
}

# Saves the visible guest desktop as a PNG and records path, size, resolution
# and an explicit error flag. Used twice: right after the shell is up and again
# after the optional theme guard has settled, so both states are inspectable
# without relying on the BMP copy taken at the very end of the run.
function Save-Screenshot([string]$Path, [string]$Tag) {
    try {
        Add-Type -AssemblyName System.Drawing
        Add-Type -AssemblyName System.Windows.Forms
        $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $shot = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
        $gfx = [System.Drawing.Graphics]::FromImage($shot)
        try {
            $gfx.CopyFromScreen($bounds.X, $bounds.Y, 0, 0, $shot.Size)
            $shot.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally {
            $gfx.Dispose()
            $shot.Dispose()
        }
        Write-Line ($Tag + '_PATH=' + $Path)
        Write-Line ($Tag + '_BYTES=' + (Get-Item -LiteralPath $Path).Length)
        Write-Line ($Tag + '_RESOLUTION=' + $bounds.Width + 'x' + $bounds.Height)
        Write-Line ($Tag + '_ERROR=0')
    } catch {
        Write-Line ($Tag + '_ERROR=1 ' + $_.Exception.Message)
    }
}

# Optional Windows 8.1 visual-style guard. Off unless the run opts in, and a
# no-op when no genuine 6.3.9600 style was staged (tools/theme/Stage-Win81Theme.ps1).
# It runs once before the shell starts (so the shell measures its themed children
# against the 8.1 part/state set) and once after, to repair any reset the shell
# performs while starting.
$themeGuardScript = Join-Path $testDir 'theme\Apply-Win81Theme.ps1'
$themeGuardAssets = Join-Path $testDir 'themes\win81'
$themeGuardOn = ($env:WRP81_THEME_GUARD -eq '1')
$guardLog = Join-Path $outDir 'theme_guard.log'
$script:ThemeGuardLogReset = $false
$script:ThemeGuardExit = 0

function Invoke-ThemeGuard([string]$Mode, [string]$Tag, [switch]$ForceApply) {
    if (-not $themeGuardOn) { return }
    if (-not (Test-Path -LiteralPath $themeGuardScript)) {
        Write-Line ('THEME_GUARD_SCRIPT_MISSING=' + $themeGuardScript)
        $script:ThemeGuardExit = 1
        return
    }
    if (-not $script:ThemeGuardLogReset) {
        $guardLogResetOk = $false
        try {
            if (Test-Path -LiteralPath $guardLog) {
                Remove-Item -LiteralPath $guardLog -Force -ErrorAction Stop
            }
            $guardLogResetOk = -not (Test-Path -LiteralPath $guardLog)
        } catch {
            Write-Line ('THEME_GUARD_LOG_RESET_ERROR=' + $_.Exception.Message)
        }
        Write-Line ('THEME_GUARD_LOG_RESET=' + [int]$guardLogResetOk)
        $script:ThemeGuardLogReset = $true
    }
    $guardArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $themeGuardScript,
        '-Mode', $Mode, '-AssetDir', $themeGuardAssets, '-LogPath', $guardLog)
    if ($ForceApply) { $guardArgs += '-ForceApply' }
    $guardOutput = & powershell.exe @guardArgs 2>&1
    foreach ($line in $guardOutput) { Write-Line ($Tag + ' ' + $line) }
    $script:ThemeGuardExit = $LASTEXITCODE
    Write-Line ($Tag + '_EXIT=' + $script:ThemeGuardExit)
}

function Write-ThemeRegistryState([string]$Tag) {
    $entries = @(
        @('HKCU_DLLNAME', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ThemeManager', 'DllName'),
        @('HKCU_THEMEACTIVE', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ThemeManager', 'ThemeActive'),
        @('HKLM_DLLNAME', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\ThemeManager', 'DllName'),
        @('CURRENTTHEME', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes', 'CurrentTheme')
    )
    foreach ($entry in $entries) {
        $value = '<missing>'
        try {
            $value = (Get-ItemProperty -LiteralPath $entry[1] -Name $entry[2] -ErrorAction Stop).$($entry[2])
        } catch { }
        Write-Line ($Tag + '_REG_' + $entry[0] + '=' + $value)
    }
}

Set-Content -LiteralPath $summary -Encoding UTF8 -Value @(
    'WRP81_SANDBOX_RUN_BEGIN',
    ('RUN_AT=' + (Get-Date).ToString('o')),
    ('WER_SCAN_SINCE=' + $runStart.ToString('o')),
    ('USER=' + $env:USERNAME),
    ('COMPUTER=' + $env:COMPUTERNAME)
)

if ($env:USERNAME -ne 'WDAGUtilityAccount') {
    Write-Line 'GUARD_FAIL_NOT_SANDBOX=1'
    Write-Line 'RUN_ABORTED=1'
    exit 2
}

foreach ($p in @($testDir, $outDir)) {
    if (-not (Test-Path -LiteralPath $p)) {
        Write-Line ('MISSING_PATH=' + $p)
        Write-Line 'RUN_ABORTED=1'
        exit 3
    }
}
if (-not (Test-Path -LiteralPath $exe)) {
    Write-Line 'MISSING_EXE=1'
    Write-Line 'RUN_ABORTED=1'
    exit 4
}

$dumpDir = Join-Path $outDir 'dumps'
try {
    New-Item -ItemType Directory -Path $dumpDir -Force | Out-Null
    $configuredKey = $null
    $lastError = $null
    foreach ($keyPath in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\explorer.exe',
        'HKCU:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\explorer.exe'
    )) {
        try {
            New-Item -Path (Split-Path -Parent $keyPath) -Force | Out-Null
            New-Item -Path $keyPath -Force | Out-Null
            New-ItemProperty -Path $keyPath -Name 'DumpFolder' -Value $dumpDir -PropertyType ExpandString -Force | Out-Null
            New-ItemProperty -Path $keyPath -Name 'DumpCount' -Value 5 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $keyPath -Name 'DumpType' -Value 1 -PropertyType DWord -Force | Out-Null
            $configuredKey = $keyPath
            break
        } catch {
            $lastError = $_.Exception.Message
        }
    }
    if ($configuredKey) {
        Write-Line ('LOCALDUMPS_CONFIGURED=1 KEY=' + $configuredKey + ' DUMP_FOLDER=' + $dumpDir + ' DUMP_TYPE=1 DUMP_COUNT=5')
    } else {
        Write-Line ('LOCALDUMPS_ERROR=' + $lastError)
    }
} catch {
    Write-Line ('LOCALDUMPS_ERROR=' + $_.Exception.Message)
}

$before = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
Write-Line ('SANDBOX_EXPLORER_BEFORE=' + ($before -join ','))
for ($i = 0; $i -lt 5; $i++) {
    Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 100
}
$after = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
Write-Line ('SANDBOX_EXPLORER_AFTER=' + ($after -join ','))

$logResetOk = $false
try {
    if (Test-Path -LiteralPath $log) {
        Remove-Item -LiteralPath $log -Force -ErrorAction Stop
    }
    $logResetOk = -not (Test-Path -LiteralPath $log)
} catch {
    Write-Line ('LOG_RESET_ERROR=' + $_.Exception.Message)
}
Write-Line ('LOG_RESET=' + [int]$logResetOk)

Write-Line ('THEME_GUARD_ENABLED=' + [int]$themeGuardOn)
if ($themeGuardOn) {
    Invoke-ThemeGuard -Mode Apply -Tag 'THEME_GUARD_PRELAUNCH'
    Write-Line ('THEME_PRELAUNCH_APPLIED=' + [int]($script:ThemeGuardExit -eq 0))
    Write-ThemeRegistryState 'THEME_PRELAUNCH'
    # Let the theme service and any pending styles settle before the shell maps.
    Start-Sleep -Seconds 2
}

try {
    $proc = Start-Process -FilePath $exe -WorkingDirectory $testDir -PassThru -ErrorAction Stop
} catch {
    Write-Line ('LAUNCH_ERROR=' + $_.Exception.Message)
    Write-Line 'RUN_ABORTED=1'
    exit 5
}
Write-Line ('LAUNCH_PID=' + $proc.Id)
try {
    $targetProcess = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = " + $proc.Id) -ErrorAction Stop
    Write-Line ('TARGET_COMMANDLINE=' + $targetProcess.CommandLine)
    Write-Line ('TARGET_PARENT_PID=' + $targetProcess.ParentProcessId)
} catch {
    Write-Line ('TARGET_PROCESS_QUERY_ERROR=' + $_.Exception.Message)
}
for ($i = 0; $i -lt 10; $i++) {
    $others = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $proc.Id })
    foreach ($o in $others) {
        Stop-Process -Id $o.Id -Force -ErrorAction SilentlyContinue
    }
    if ($others.Count -eq 0) { break }
    Start-Sleep -Milliseconds 100
}
$othersAfter = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $proc.Id })
Write-Line ('OTHER_EXPLORER_PIDS=' + ($othersAfter -join ','))
Start-Sleep -Seconds 8
if ($proc.HasExited) {
    Write-Line ('TARGET_EXITED=1 EXIT_CODE=0x{0:X8}' -f ($proc.ExitCode -band 0xFFFFFFFF))
} else {
    Write-Line 'TARGET_EXITED=0'
}

Save-Screenshot -Path $screenshot1 -Tag 'SCREENSHOT_1'

# The 8.1 style was already installed before launch; re-apply after the shell is
# up to repair any reset it performed while starting, then let it settle before
# the second screenshot.
if ($themeGuardOn) {
    Invoke-ThemeGuard -Mode Apply -Tag 'THEME_GUARD' -ForceApply
    Write-Line ('THEME_GUARD_POSTLAUNCH_APPLIED=' + [int]($script:ThemeGuardExit -eq 0))
    Write-ThemeRegistryState 'THEME_POSTLAUNCH'
}

Start-Sleep -Seconds 3
Save-Screenshot -Path $screenshot2 -Tag 'SCREENSHOT_2'

try {
    $explorers = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -ErrorAction Stop)
    foreach ($ep in $explorers) {
        Write-Line ('EXPLORER_PROCESS pid=' + $ep.ProcessId + ' parent=' + $ep.ParentProcessId + ' cmd=' + $ep.CommandLine)
    }
} catch {
    Write-Line ('EXPLORER_PROCESS_QUERY_ERROR=' + $_.Exception.Message)
}

try {
    $rawEvents = @()
    $noMatchingEvents = $false
    try {
        $rawEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $runStart } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            throw
        }
        $noMatchingEvents = $true
    }
    $events = @($rawEvents |
        Where-Object { $_.TimeCreated -ge $runStart } |
        Where-Object { $_.Message -match 'explorer' -or $_.ProviderName -match 'Application Error|Windows Error Reporting|Application Hang' } |
        Select-Object -First 20)
    foreach ($ev in $events) {
        $msg = ($ev.Message -replace '\s+', ' ')
        if ($msg.Length -gt 700) { $msg = $msg.Substring(0, 700) }
        Write-Line ('EVENTLOG time=' + $ev.TimeCreated.ToString('o') + ' provider=' + $ev.ProviderName + ' id=' + $ev.Id + ' level=' + $ev.LevelDisplayName + ' msg=' + $msg)
        try {
            $xml = ($ev.ToXml() -replace '\s+', ' ')
            if ($xml.Length -gt 4000) { $xml = $xml.Substring(0, 4000) }
            Write-Line ('EVENTLOG_XML time=' + $ev.TimeCreated.ToString('o') + ' provider=' + $ev.ProviderName + ' id=' + $ev.Id + ' xml=' + $xml)
        } catch {
            Write-Line ('EVENTLOG_XML_ERROR id=' + $ev.Id + ' ' + $_.Exception.Message)
        }
    }
    Write-Line ('EVENTLOG_RAW_COUNT=' + $rawEvents.Count)
    Write-Line ('EVENTLOG_NO_MATCH=' + [int]$noMatchingEvents)
    Write-Line ('EVENTLOG_COUNT=' + $events.Count)
} catch {
    Write-Line ('EVENTLOG_ERROR=' + $_.Exception.Message)
}

try {
    $werRoots = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportQueue'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportArchive'),
        'C:\ProgramData\Microsoft\Windows\WER\ReportQueue',
        'C:\ProgramData\Microsoft\Windows\WER\ReportArchive',
        'C:\ProgramData\Microsoft\Windows\WER\Temp'
    )
    $werCount = 0
    foreach ($werRoot in $werRoots) {
        if (-not (Test-Path -LiteralPath $werRoot)) { continue }
        $werFiles = @(Get-ChildItem -LiteralPath $werRoot -Recurse -File -ErrorAction SilentlyContinue)
        foreach ($wf in $werFiles) {
            if ($wf.LastWriteTime -lt $runStart) { continue }
            $werText = Get-Content -LiteralPath $wf.FullName -Raw -ErrorAction SilentlyContinue
            if ([string]::IsNullOrWhiteSpace($werText)) { continue }
            if ($werText -notmatch 'explorer|twinui|80270233') { continue }
            $flat = ($werText -replace '\s+', ' ')
            if ($flat.Length -gt 4000) { $flat = $flat.Substring(0, 4000) }
            Write-Line ('WER_FILE path=' + $wf.FullName + ' mtime=' + $wf.LastWriteTime.ToString('o') + ' bytes=' + $wf.Length + ' content=' + $flat)
            $infoLines = @($werText -split "`r?`n" | Where-Object { $_ -match 'ExceptionInformation|Exception Code|Exception Offset|Sig\[\d+\]\.Name=|Sig\[\d+\]\.Value=' })
            foreach ($infoLine in $infoLines) {
                $one = ($infoLine -replace '\s+', ' ')
                if ($one.Length -gt 1200) { $one = $one.Substring(0, 1200) }
                Write-Line ('WER_FILE_LINE path=' + $wf.FullName + ' line=' + $one)
            }
            $werCount++
        }
    }
    Write-Line ('WER_FILE_COUNT=' + $werCount)
} catch {
    Write-Line ('WER_FILE_ERROR=' + $_.Exception.Message)
}

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class Wrp81WinEnum
{
    private delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool EnumWindows(EnumProc cb, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hWnd, StringBuilder text, int maxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int maxCount);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

    [DllImport("user32.dll")]
    public static extern int GetSystemMetrics(int index);

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int L; public int T; public int R; public int B; }

    private static string ClassOf(IntPtr h)
    {
        var sb = new StringBuilder(256);
        GetClassName(h, sb, sb.Capacity);
        return sb.ToString();
    }

    private static string TextOf(IntPtr h)
    {
        var sb = new StringBuilder(512);
        GetWindowText(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string[] Capture(uint targetPid)
    {
        var lines = new List<string>();
        var tops = new List<IntPtr>();
        EnumWindows((h, l) => { tops.Add(h); return true; }, IntPtr.Zero);

        int top = 0, child = 0, visibleTop = 0, visibleChild = 0, targetWindows = 0;
        bool tray = false, trayTarget = false, progman = false, worker = false;

        foreach (var h in tops)
        {
            string cls = ClassOf(h);
            string title = TextOf(h);
            bool vis = IsWindowVisible(h);
            RECT r;
            bool ok = GetWindowRect(h, out r);
            uint pid;
            GetWindowThreadProcessId(h, out pid);
            top++;
            if (vis) visibleTop++;
            if (pid == targetPid) targetWindows++;
            if (cls == "Shell_TrayWnd") { tray = true; if (pid == targetPid) trayTarget = true; }
            if (cls == "Progman") progman = true;
            if (cls == "WorkerW") worker = true;
            lines.Add(String.Format(
                "WINDOW level=0 parent=0x0 hwnd=0x{0:X} pid={1} class={2} title={3} visible={4} rect=({5},{6})-({7},{8}) rect_ok={9}",
                h.ToInt64(), pid, cls, title, vis ? 1 : 0, r.L, r.T, r.R, r.B, ok ? 1 : 0));
        }

        foreach (var h in tops)
        {
            var kids = new List<IntPtr>();
            EnumChildWindows(h, (c, l) => { kids.Add(c); return true; }, IntPtr.Zero);
            foreach (var c in kids)
            {
                string cls = ClassOf(c);
                string title = TextOf(c);
                bool vis = IsWindowVisible(c);
                RECT r;
                bool ok = GetWindowRect(c, out r);
                uint pid;
                GetWindowThreadProcessId(c, out pid);
                child++;
                if (vis) visibleChild++;
                if (pid == targetPid) targetWindows++;
                if (cls == "Shell_TrayWnd") { tray = true; if (pid == targetPid) trayTarget = true; }
                lines.Add(String.Format(
                    "WINDOW level=1 parent=0x{0:X} hwnd=0x{1:X} pid={2} class={3} title={4} visible={5} rect=({6},{7})-({8},{9}) rect_ok={10}",
                    h.ToInt64(), c.ToInt64(), pid, cls, title, vis ? 1 : 0, r.L, r.T, r.R, r.B, ok ? 1 : 0));
            }
        }

        lines.Add(String.Format("ENUM_COUNTS top={0} child={1} visible_top={2} visible_child={3} target_windows={4}", top, child, visibleTop, visibleChild, targetWindows));
        lines.Add("CLASS Progman=" + (progman ? "FOUND" : "ABSENT"));
        lines.Add("CLASS Shell_TrayWnd=" + (tray ? "FOUND" : "ABSENT"));
        lines.Add("TRAY_OWNED_BY_TARGET=" + (trayTarget ? "1" : "0"));
        lines.Add("CLASS WorkerW=" + (worker ? "FOUND" : "ABSENT"));
        return lines.ToArray();
    }
}
"@

function Get-WindowRectFromEnum([string[]]$Lines, [string]$ClassName) {
    $pattern = 'class=' + [regex]::Escape($ClassName) + '\s.*?rect=\((-?\d+),(-?\d+)\)-\((-?\d+),(-?\d+)\)'
    foreach ($line in $Lines) {
        $m = [regex]::Match($line, $pattern)
        if ($m.Success) {
            return [pscustomobject]@{
                L = [int]$m.Groups[1].Value
                T = [int]$m.Groups[2].Value
                R = [int]$m.Groups[3].Value
                B = [int]$m.Groups[4].Value
            }
        }
    }
    return $null
}

$startRect = $null
$sysPagerRect = $null
$clockRect = $null
try {
    $winEnumLines = [Wrp81WinEnum]::Capture([uint32]$proc.Id)
    foreach ($line in $winEnumLines) {
        Write-Line ('WIN_ENUM ' + $line)
    }
    $startRect = Get-WindowRectFromEnum $winEnumLines 'Start'
    $sysPagerRect = Get-WindowRectFromEnum $winEnumLines 'SysPager'
    $clockRect = Get-WindowRectFromEnum $winEnumLines 'TrayClockWClass'
    Write-Line ('START_WIDTH=' + $(if ($startRect) { $startRect.R - $startRect.L } else { -1 }))
    Write-Line ('SYS_PAGER_WIDTH=' + $(if ($sysPagerRect) { $sysPagerRect.R - $sysPagerRect.L } else { -1 }))
    if ($clockRect) {
        Write-Line ('TRAYCLOCK_RECT=' + $clockRect.L + ',' + $clockRect.T + ',' + $clockRect.R + ',' + $clockRect.B)
    }
} catch {
    Write-Line ('WIN_ENUM_ERROR=' + $_.Exception.Message)
    Write-Line 'START_WIDTH=-1'
    Write-Line 'SYS_PAGER_WIDTH=-1'
}

try {
    Add-Type -AssemblyName System.Drawing
    $w = [Wrp81WinEnum]::GetSystemMetrics(0)
    $h = [Wrp81WinEnum]::GetSystemMetrics(1)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
    $gfx.CopyFromScreen(0, 0, 0, 0, $bmp.Size)
    $bmp.Save($capture, [System.Drawing.Imaging.ImageFormat]::Bmp)
    $gfx.Dispose()
    $bmp.Dispose()
    Write-Line ('CAPTURE_RESOLUTION=' + $w + 'x' + $h)
    Write-Line ('CAPTURE_FILE=' + $capture)
    Write-Line ('CAPTURE_BYTES=' + (Get-Item -LiteralPath $capture).Length)
    Write-Line 'CAPTURE_ERROR=0'
} catch {
    Write-Line ('CAPTURE_ERROR=1 ' + $_.Exception.Message)
}

# Clock readability metric: count pixels inside the TrayClockWClass rect that
# differ from the rect's dominant colour. A blank panel yields 0; rendered text
# yields a positive count regardless of whether the glyphs are dark or light.
$clockInk = -1
if ($null -ne $clockRect) {
    try {
        if (Test-Path -LiteralPath $capture) {
            $shotBmp = [System.Drawing.Bitmap]::FromFile($capture)
            try {
                $left = [Math]::Max(0, $clockRect.L)
                $top = [Math]::Max(0, $clockRect.T)
                $right = [Math]::Min($shotBmp.Width - 1, $clockRect.R - 1)
                $bottom = [Math]::Min($shotBmp.Height - 1, $clockRect.B - 1)
                if ($right -ge $left -and $bottom -ge $top) {
                    $counts = @{}
                    for ($y = $top; $y -le $bottom; $y++) {
                        for ($x = $left; $x -le $right; $x++) {
                            $c = $shotBmp.GetPixel($x, $y)
                            $key = ('{0},{1},{2}' -f $c.R, $c.G, $c.B)
                            if ($counts.ContainsKey($key)) { $counts[$key]++ } else { $counts[$key] = 1 }
                        }
                    }
                    $dominant = $counts.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 1
                    $parts = $dominant.Key -split ','
                    $dr = [int]$parts[0]; $dg = [int]$parts[1]; $db = [int]$parts[2]
                    $ink = 0
                    for ($y = $top; $y -le $bottom; $y++) {
                        for ($x = $left; $x -le $right; $x++) {
                            $c = $shotBmp.GetPixel($x, $y)
                            if ([Math]::Abs($c.R - $dr) -gt 24 -or [Math]::Abs($c.G - $dg) -gt 24 -or [Math]::Abs($c.B - $db) -gt 24) {
                                $ink++
                            }
                        }
                    }
                    $clockInk = $ink
                }
            } finally {
                $shotBmp.Dispose()
            }
        }
    } catch {
        Write-Line ('TRAYCLOCK_METRIC_ERROR=' + $_.Exception.Message)
    }
}
Write-Line ('TRAYCLOCK_DARK_PIXELS=' + $clockInk)

$copiedLog = Join-Path $outDir 'wrp81.log'
try {
    if (Test-Path -LiteralPath $log) {
        Copy-Item -LiteralPath $log -Destination $copiedLog -Force
        Write-Line ('LOG_COPY_BYTES=' + (Get-Item -LiteralPath $copiedLog).Length)
    } else {
        Write-Line 'LOG_COPY_MISSING=1'
    }
} catch {
    Write-Line ('LOG_COPY_ERROR=' + $_.Exception.Message)
}

if (-not $proc.HasExited) {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Write-Line 'TARGET_STOPPED=1'
} else {
    Write-Line 'TARGET_STOPPED=0_ALREADY_EXITED'
}

Write-Line 'RUN_COMPLETE=1'
Start-Sleep -Seconds 2
try {
    & "$env:WINDIR\System32\shutdown.exe" /s /t 5 /c "wrp81 sandbox capture complete" | Out-Null
    Write-Line ('SHUTDOWN_EXIT=' + $LASTEXITCODE)
    Write-Line 'SHUTDOWN_REQUESTED=1'
} catch {
    Write-Line ('SHUTDOWN_ERROR=' + $_.Exception.Message)
}
