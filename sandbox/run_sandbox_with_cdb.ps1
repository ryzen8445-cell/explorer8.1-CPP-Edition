#requires -Version 5.1
$ErrorActionPreference = 'Continue'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDir = Join-Path $scriptDir 'output'
$wsb = Join-Path $scriptDir 'wrp81_sandbox.wsb'
$analyzer = Join-Path $scriptDir 'analyze_cdb_dumps.ps1'
$summary = Join-Path $outDir 'sandbox_summary.txt'
$hostLog = Join-Path $outDir 'host_cdb_launch.log'
$once = Join-Path $outDir '.sandbox_run_once'
$sandboxExe = Join-Path $env:WINDIR 'System32\WindowsSandbox.exe'
$deadlineSeconds = 1200

function Write-HostLine([string]$Text) {
    Write-Output $Text
    Add-Content -LiteralPath $hostLog -Value $Text -Encoding UTF8 -ErrorAction SilentlyContinue
}

if (Test-Path -LiteralPath $once) {
    $prior = (Get-Content -LiteralPath $once -Raw -ErrorAction SilentlyContinue).Trim()
    Write-Output 'RUN_ALREADY_PERFORMED=1'
    Write-Output ('PRIOR_RUN_MARKER=' + $prior)
    Add-Content -LiteralPath $hostLog -Value 'RUN_ALREADY_PERFORMED=1' -Encoding UTF8 -ErrorAction SilentlyContinue
    Write-Output 'HOST_LAUNCH_ABORTED=1'
    exit 1
}

Set-Content -LiteralPath $hostLog -Encoding UTF8 -Value @(
    'HOST_CDB_LAUNCH_BEGIN',
    ('HOST_LAUNCH_AT=' + (Get-Date).ToString('o')),
    ('HOST_USER=' + $env:USERNAME)
)

if ($env:USERNAME -eq 'WDAGUtilityAccount') {
    Write-HostLine 'HOST_GUARD_FAIL_IN_SANDBOX=1'
    Write-HostLine 'HOST_LAUNCH_ABORTED=1'
    exit 2
}
if (-not (Test-Path -LiteralPath $sandboxExe)) {
    Write-HostLine ('HOST_SANDBOX_EXE_MISSING=' + $sandboxExe)
    Write-HostLine 'HOST_LAUNCH_ABORTED=1'
    exit 3
}
foreach ($path in @($wsb, $analyzer)) {
    if (-not (Test-Path -LiteralPath $path)) {
        Write-HostLine ('HOST_MISSING_PATH=' + $path)
        Write-HostLine 'HOST_LAUNCH_ABORTED=1'
        exit 4
    }
}

New-Item -ItemType Directory -Path $outDir -Force | Out-Null
Set-Content -LiteralPath $once -Encoding UTF8 -Value ('SANDBOX_RUN_ONCE=1 AT=' + (Get-Date).ToString('o'))
$dumpDir = Join-Path $outDir 'dumps'
New-Item -ItemType Directory -Path $dumpDir -Force | Out-Null
foreach ($path in @($summary, (Join-Path $outDir 'wrp81.log'), (Join-Path $outDir 'desktop_capture.bmp'),
                   (Join-Path $outDir 'screenshot_shell_1.png'), (Join-Path $outDir 'screenshot_shell_2.png'),
                   (Join-Path $outDir 'theme_guard.log'))) {
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}
Get-ChildItem -LiteralPath $dumpDir -Filter '*.dmp' -File -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
Get-ChildItem -LiteralPath $outDir -Filter 'cdb_analysis_*.txt' -File -ErrorAction SilentlyContinue |
    Remove-Item -Force -ErrorAction SilentlyContinue
$launchFailed = $false

Write-HostLine ('HOST_SANDBOX_EXE=' + $sandboxExe)
Write-HostLine ('HOST_WSB=' + $wsb)
try {
    $proc = Start-Process -FilePath $sandboxExe -ArgumentList ('"' + $wsb + '"') -PassThru -ErrorAction Stop
} catch {
    Write-HostLine ('HOST_LAUNCH_ERROR=' + $_.Exception.Message)
    Write-HostLine 'HOST_LAUNCH_ABORTED=1'
    exit 5
}
Write-HostLine ('SANDBOX_LAUNCH_PID=' + $proc.Id)

$complete = $false
$watch = [System.Diagnostics.Stopwatch]::StartNew()
while ($watch.Elapsed.TotalSeconds -lt $deadlineSeconds) {
    if (Test-Path -LiteralPath $summary) {
        $text = Get-Content -LiteralPath $summary -Raw -ErrorAction SilentlyContinue
        if ($text -and $text.Contains('RUN_COMPLETE=1')) {
            $complete = $true
            break
        }
    }
    Start-Sleep -Seconds 5
}
$watch.Stop()

if ($complete) {
    Write-HostLine 'SANDBOX_COMPLETE=1'
} else {
    $launchFailed = $true
    Write-HostLine ('SANDBOX_TIMEOUT=1 SECONDS=' + [int]$watch.Elapsed.TotalSeconds)
}
try {
    if ($proc.HasExited) {
        Write-HostLine ('SANDBOX_EXIT=' + ($proc.ExitCode -band 0xFFFFFFFF))
    } else {
        Write-HostLine 'SANDBOX_EXIT=STILL_RUNNING'
    }
} catch {
    Write-HostLine ('SANDBOX_EXIT_ERROR=' + $_.Exception.Message)
}

$analyzerExit = 1
try {
    & $analyzer
    $analyzerExit = $LASTEXITCODE
    Write-HostLine ('ANALYZER_EXIT=' + $analyzerExit)
} catch {
    Write-HostLine ('ANALYZER_ERROR=' + $_.Exception.Message)
}
if ($analyzerExit -ne 0) {
    $launchFailed = $true
    Write-HostLine ('ANALYZER_NONZERO=1 EXIT=' + $analyzerExit)
}
Write-HostLine 'HOST_CDB_ATTEMPT_COMPLETE=1'
if ($launchFailed) {
    Write-HostLine 'HOST_CDB_LAUNCH_FAILED=1'
    exit 1
}
Write-HostLine 'HOST_CDB_LAUNCH_COMPLETE=1'
exit 0
