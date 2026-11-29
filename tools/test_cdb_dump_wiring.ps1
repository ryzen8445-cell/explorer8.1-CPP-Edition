#requires -Version 5.1
$ErrorActionPreference = 'Stop'

$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $toolsDir
$runner = Join-Path $root 'sandbox\run_wrp81_sandbox.ps1'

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

if ($failures.Count -gt 0) {
    foreach ($failure in $failures) {
        "FAIL $failure"
    }
    exit 1
}

'PASS cdb dump wiring'
exit 0
