#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $toolsDir
$runner = Join-Path $root 'sandbox\run_wrp81_sandbox.ps1'
$analyzer = Join-Path $root 'sandbox\analyze_cdb_dumps.ps1'
$launcher = Join-Path $root 'sandbox\run_sandbox_with_cdb.ps1'
$wsb = Join-Path $root 'sandbox\wrp81_sandbox.wsb'
$harnessRunner = Join-Path $root 'sandbox\harness\run_wrp81_sandbox.ps1'
$symbolPath = 'srv*C:\Symbols*https://msdl.microsoft.com/download/symbols'

$failures = @()
function Fail([string]$Message) {
    $script:failures += $Message
}

if (-not (Test-Path -LiteralPath $runner)) {
    Fail "missing sandbox runner: $runner"
} else {
    $text = Get-Content -LiteralPath $runner -Raw
    foreach ($needle in @('LocalDumps', 'DumpFolder', 'DumpCount', 'DumpType', 'DUMP_TYPE=1', 'LOCALDUMPS_CONFIGURED=1')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner"
        }
    }
    foreach ($needle in @("DumpCount' -Value 5", "DumpType' -Value 1", '-PropertyType ExpandString')) {
        if (-not $text.Contains($needle)) {
            Fail "missing value-level assertion $needle in sandbox runner"
        }
    }
    foreach ($needle in @('Remove-Item -LiteralPath $log', 'LOG_RESET=')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner"
        }
    }
    $logReset = $text.IndexOf('Remove-Item -LiteralPath $log')
    $resetReport = $text.IndexOf('LOG_RESET=')
    $targetLaunch = $text.IndexOf('Start-Process -FilePath $exe')
    if ($logReset -ge 0 -and $targetLaunch -ge 0 -and $logReset -gt $targetLaunch) {
        Fail 'sandbox log reset appears after target launch'
    }
    if ($resetReport -ge 0 -and $targetLaunch -ge 0 -and $resetReport -gt $targetLaunch) {
        Fail 'sandbox log reset report appears after target launch'
    }
    foreach ($needle in @('Remove-Item -LiteralPath $guardLog', 'THEME_GUARD_LOG_RESET=')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner"
        }
    }
    $guardLogReset = $text.IndexOf('Remove-Item -LiteralPath $guardLog')
    $guardLogReport = $text.IndexOf('THEME_GUARD_LOG_RESET=')
    $themeInvoke = $text.IndexOf('-File $themeGuardScript')
    if ($guardLogReset -ge 0 -and $themeInvoke -ge 0 -and $guardLogReset -gt $themeInvoke) {
        Fail 'theme guard log reset appears after theme guard invocation'
    }
    if ($guardLogReport -ge 0 -and $themeInvoke -ge 0 -and $guardLogReport -gt $themeInvoke) {
        Fail 'theme guard log reset report appears after theme guard invocation'
    }
    # Test A: the 8.1 style must be applied before the shell starts so the shell
    # measures its themed children against the 8.1 part/state set, and the guest
    # summary must report the child layout/paint metrics that prove it.
    foreach ($needle in @('$themeGuardOn = ($env:WRP81_THEME_GUARD -eq ''1'')',
                          'if (-not $themeGuardOn) { return }',
                          'Invoke-ThemeGuard -Mode Apply -Tag ''THEME_GUARD_PRELAUNCH''',
                          'THEME_PRELAUNCH_APPLIED=',
                          'START_WIDTH=',
                          'SYS_PAGER_WIDTH=',
                          'TRAYCLOCK_DARK_PIXELS=',
                          'Get-WindowRectFromEnum',
                          'TrayClockWClass')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner theme/layout wiring"
        }
    }
    $themeGate = $text.IndexOf('if (-not $themeGuardOn) { return }')
    $preLaunchApply = $text.IndexOf('Invoke-ThemeGuard -Mode Apply -Tag ''THEME_GUARD_PRELAUNCH''')
    $launchForTheme = $text.IndexOf('Start-Process -FilePath $exe')
    if ($preLaunchApply -ge 0 -and $launchForTheme -ge 0 -and $preLaunchApply -gt $launchForTheme) {
        Fail 'pre-launch theme application appears after target launch'
    }
    if ($themeGate -ge 0 -and $preLaunchApply -ge 0 -and $themeGate -gt $preLaunchApply) {
        Fail 'theme guard opt-in gate appears after the pre-launch application'
    }
    foreach ($needle in @('[string]::IsNullOrWhiteSpace($werText)')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner"
        }
    }
    $werEmptyGuard = $text.IndexOf('[string]::IsNullOrWhiteSpace($werText)')
    $werFilter = $text.IndexOf("werText -notmatch 'explorer|twinui|80270233'")
    if ($werEmptyGuard -ge 0 -and $werFilter -ge 0 -and $werEmptyGuard -gt $werFilter) {
        Fail 'WER empty-content guard appears after the content filter'
    }
    foreach ($needle in @('Sig\[\d+\]\.Value=')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner WER evidence filter"
        }
    }
    foreach ($needle in @('$runStart = Get-Date', 'WER_SCAN_SINCE=', 'LastWriteTime -lt $runStart', 'mtime=')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner WER time scope"
        }
    }
    $runStartDecl = $text.IndexOf('$runStart = Get-Date')
    $launchForTime = $text.IndexOf('Start-Process -FilePath $exe')
    if ($runStartDecl -ge 0 -and $launchForTime -ge 0 -and $runStartDecl -gt $launchForTime) {
        Fail 'run start timestamp is captured after target launch'
    }
    $werTimeFilter = $text.IndexOf('LastWriteTime -lt $runStart')
    $werRead = $text.IndexOf('$werText = Get-Content')
    if ($werTimeFilter -ge 0 -and $werRead -ge 0 -and $werTimeFilter -gt $werRead) {
        Fail 'WER time filter appears after the file is read'
    }
    foreach ($needle in @('StartTime = $runStart', 'TimeCreated -ge $runStart')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner event log scope"
        }
    }
    if ($text.Contains('AddMinutes(-5)')) {
        Fail 'event log scan still uses a relative five-minute window'
    }
    $eventScope = $text.IndexOf('StartTime = $runStart')
    $eventCount = $text.IndexOf('EVENTLOG_COUNT=')
    if ($eventScope -ge 0 -and $eventCount -ge 0 -and $eventScope -gt $eventCount) {
        Fail 'event log time scope appears after event counting'
    }
    foreach ($needle in @('NoMatchingEventsFound', 'EVENTLOG_RAW_COUNT=')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner event log handling"
        }
    }
    $noMatch = $text.IndexOf('NoMatchingEventsFound')
    $eventError = $text.IndexOf('EVENTLOG_ERROR=')
    if ($noMatch -ge 0 -and $eventError -ge 0 -and $noMatch -gt $eventError) {
        Fail 'no-matching-events handling appears after the event log error path'
    }
    foreach ($needle in @('screenshot_shell_1.png', 'screenshot_shell_2.png',
                          'ImageFormat]::Png', 'CopyFromScreen', '$Tag + ''_ERROR=0''')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in sandbox runner screenshot capture"
        }
    }
    $shot1Call = $text.IndexOf("Save-Screenshot -Path `$screenshot1 -Tag 'SCREENSHOT_1'")
    $shot2Call = $text.IndexOf("Save-Screenshot -Path `$screenshot2 -Tag 'SCREENSHOT_2'")
    if ($shot1Call -lt 0) { Fail 'missing screenshot 1 capture call in sandbox runner' }
    if ($shot2Call -lt 0) { Fail 'missing screenshot 2 capture call in sandbox runner' }
    $launchForShot = $text.IndexOf('Start-Process -FilePath $exe')
    if ($shot1Call -ge 0 -and $launchForShot -ge 0 -and $shot1Call -lt $launchForShot) {
        Fail 'screenshot 1 capture call appears before target launch'
    }
    $themeForShot = $text.IndexOf('-File $themeGuardScript')
    if ($shot2Call -ge 0 -and $themeForShot -ge 0 -and $shot2Call -lt $themeForShot) {
        Fail 'screenshot 2 capture call appears before the theme guard runs'
    }
    $teardownForShot = $text.IndexOf('Stop-Process -Id $proc.Id')
    if ($shot2Call -ge 0 -and $teardownForShot -ge 0 -and $shot2Call -gt $teardownForShot) {
        Fail 'screenshot 2 capture call appears after target teardown'
    }
    $marker = $text.IndexOf('LOCALDUMPS_CONFIGURED=1')
    $launch = $text.IndexOf('Start-Process -FilePath $exe')
    if ($marker -ge 0 -and $launch -ge 0 -and $marker -gt $launch) {
        Fail 'LOCALDUMPS_CONFIGURED=1 appears after target launch'
    }
}

if (-not (Test-Path -LiteralPath $analyzer)) {
    Fail "missing cdb analyzer: $analyzer"
} else {
    $text = Get-Content -LiteralPath $analyzer -Raw
    foreach ($needle in @('_NT_SYMBOL_PATH', $symbolPath, 'Get-AppxPackage', '!analyze -v', 'r r9',
                          'CDB_ANALYSIS_NO_DUMP=1', 'CDB_NOT_FOUND=1', 'sandbox_summary.txt',
                          'wrp81_cdb_runtime', 'CDB_LAUNCH_MODE=COPIED', 'Exact matches:',
                          'CDB_COMMAND_ANALYZE=1', 'CDB_COMMAND_R_R9=1', 'CDB_COMMAND_K=1',
                          'cdb_analysis_*.txt', 'exit 1')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in cdb analyzer"
        }
    }
    foreach ($offset in @('0x3bb880', '0x3bb5d4', '0x3b85c8', '0x3bb81f')) {
        if (-not [regex]::IsMatch($text, '(?m)ln\s+twinui\.pcshell\.dll\+' + [regex]::Escape($offset))) {
            Fail "missing ln command for $offset in cdb analyzer"
        }
    }
    if (-not [regex]::IsMatch($text, '(?m)^\s*k\s*$')) {
        Fail 'missing standalone k command line in cdb analyzer'
    }
}

if (-not (Test-Path -LiteralPath $launcher)) {
    Fail "missing cdb launcher: $launcher"
} else {
    $text = Get-Content -LiteralPath $launcher -Raw
    foreach ($needle in @('WindowsSandbox.exe', 'wrp81_sandbox.wsb', 'RUN_COMPLETE=1', 'analyze_cdb_dumps.ps1',
                          'WDAGUtilityAccount', 'HOST_CDB_LAUNCH_COMPLETE=1', '.sandbox_run_once',
                          'RUN_ALREADY_PERFORMED=1', 'HOST_CDB_ATTEMPT_COMPLETE=1', 'ANALYZER_NONZERO=1',
                          'cdb_analysis_*.txt', 'SANDBOX_TIMEOUT=1')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in cdb launcher"
        }
    }
    $guard = $text.IndexOf('RUN_ALREADY_PERFORMED=1')
    $logReset = $text.IndexOf('Set-Content -LiteralPath $hostLog')
    if ($guard -ge 0 -and $logReset -ge 0 -and $guard -gt $logReset) {
        Fail 'one-run guard appears after host log reset'
    }
    $onceWrites = @([regex]::Matches($text, 'Set-Content -LiteralPath \$once')).Count
    if ($onceWrites -ne 1) {
        Fail "expected exactly one sentinel write, found $onceWrites"
    }
    foreach ($needle in @('screenshot_shell_1.png', 'screenshot_shell_2.png', 'theme_guard.log')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in cdb launcher stale-output cleanup"
        }
    }
}

if (-not (Test-Path -LiteralPath $wsb)) {
    Fail "missing sandbox config: $wsb"
} else {
    $wsbText = Get-Content -LiteralPath $wsb -Raw
    foreach ($needle in @('C:\wrp81_harness\run_wrp81_sandbox.ps1', 'C:\wrp81_test', 'C:\wrp81_out')) {
        if (-not $wsbText.Contains($needle)) {
            Fail "missing $needle in sandbox config"
        }
    }
    if (-not $wsbText.Contains('WRP81_THEME_GUARD=1')) {
        Fail 'sandbox config does not opt in to the theme guard'
    }
    if ($wsbText.Contains('WIN81SHELL CPP EDITION')) {
        Fail 'sandbox config still maps the main checkout'
    }
}

if (-not (Test-Path -LiteralPath $harnessRunner)) {
    Fail "missing in-VM harness runner: $harnessRunner"
} elseif (Test-Path -LiteralPath $runner) {
    $runnerHash = (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash
    $harnessHash = (Get-FileHash -LiteralPath $harnessRunner -Algorithm SHA256).Hash
    if ($harnessHash -ne $runnerHash) {
        Fail 'in-VM harness runner differs from sandbox runner'
    }
}

$payloadRunner = Join-Path $root 'sandbox\payload\run_wrp81_sandbox.ps1'
if (Test-Path -LiteralPath $payloadRunner) {
    $payloadHash = (Get-FileHash -LiteralPath $payloadRunner -Algorithm SHA256).Hash
    $runnerHash = (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash
    if ($payloadHash -ne $runnerHash) {
        Fail 'payload runner differs from sandbox runner'
    }
    $payloadText = Get-Content -LiteralPath $payloadRunner -Raw
    foreach ($needle in @('screenshot_shell_1.png', 'screenshot_shell_2.png', 'ImageFormat]::Png')) {
        if (-not $payloadText.Contains($needle)) {
            Fail "missing $needle in payload runner screenshot capture"
        }
    }
}

foreach ($path in @($runner, $analyzer, $launcher, $harnessRunner)) {
    if (-not (Test-Path -LiteralPath $path)) {
        continue
    }
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
    if (@($errors).Count -gt 0) {
        Fail "parse errors in $path : $(@($errors).Count)"
    }
}

foreach ($source in @(Get-ChildItem -LiteralPath (Join-Path $root 'tools') -Filter 'test_*.cpp' -File)) {
    $sourceText = Get-Content -LiteralPath $source.FullName -Raw
    if ($sourceText -match 'Desktop[\\/]{1,2}WIN81SHELL') {
        Fail "test source hardcodes an external checkout path: $($source.Name)"
    }
}
$taskbarTest = Join-Path $root 'tools\test_taskbar_com_proxy.cpp'
if (Test-Path -LiteralPath $taskbarTest) {
    $taskbarText = Get-Content -LiteralPath $taskbarTest -Raw
    foreach ($needle in @('GetModuleFileNameW')) {
        if (-not $taskbarText.Contains($needle)) {
            Fail "missing $needle in taskbar proxy test"
        }
    }
}

if ($failures.Count -gt 0) {
    foreach ($failure in $failures) {
        "FAIL $failure"
    }
    exit 1
}

'PASS cdb dump wiring'
exit 0
