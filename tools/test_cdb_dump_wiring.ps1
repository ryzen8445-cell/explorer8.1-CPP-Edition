#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $toolsDir
$runner = Join-Path $root 'sandbox\run_wrp81_sandbox.ps1'
$analyzer = Join-Path $root 'sandbox\analyze_cdb_dumps.ps1'
$launcher = Join-Path $root 'sandbox\run_sandbox_with_cdb.ps1'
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
                          'CDB_ANALYSIS_NO_DUMP=1', 'CDB_NOT_FOUND=1', 'sandbox_summary.txt')) {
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
                          'WDAGUtilityAccount', 'HOST_CDB_LAUNCH_COMPLETE=1')) {
        if (-not $text.Contains($needle)) {
            Fail "missing $needle in cdb launcher"
        }
    }
}

foreach ($path in @($runner, $analyzer, $launcher)) {
    if (-not (Test-Path -LiteralPath $path)) {
        continue
    }
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
    if (@($errors).Count -gt 0) {
        Fail "parse errors in $path : $(@($errors).Count)"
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
