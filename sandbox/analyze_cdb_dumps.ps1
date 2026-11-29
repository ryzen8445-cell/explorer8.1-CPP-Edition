#requires -Version 5.1
param(
    [string]$OutDir
)

$ErrorActionPreference = 'Continue'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $OutDir) { $OutDir = Join-Path $scriptDir 'output' }
$summary = Join-Path $OutDir 'sandbox_summary.txt'
$dumpDir = Join-Path $OutDir 'dumps'
$symbolPath = 'srv*C:\Symbols*https://msdl.microsoft.com/download/symbols'
$env:_NT_SYMBOL_PATH = $symbolPath

function Add-Summary([string]$Text) {
    Add-Content -LiteralPath $summary -Value $Text -Encoding UTF8
    Write-Output $Text
}

function Find-Cdb {
    $cmd = Get-Command cdb.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    try {
        $pkgs = @(Get-AppxPackage -Name Microsoft.WinDbg -ErrorAction Stop)
        foreach ($pkg in $pkgs) {
            $candidate = Join-Path $pkg.InstallLocation 'amd64\cdb.exe'
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    } catch {
        Add-Summary ('APPX_QUERY_ERROR=' + $_.Exception.Message)
    }
    foreach ($candidate in @(
        'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
        'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe'
    )) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

if (-not (Test-Path -LiteralPath $summary)) {
    try {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
        Set-Content -LiteralPath $summary -Encoding UTF8 -Value 'CDB_ANALYSIS_STANDALONE=1'
    } catch {
        Write-Output ('SUMMARY_ERROR=' + $_.Exception.Message)
        exit 2
    }
}

$dumps = @()
if (Test-Path -LiteralPath $dumpDir) {
    $dumps = @(Get-ChildItem -LiteralPath $dumpDir -Filter '*.dmp' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
}

if ($dumps.Count -eq 0) {
    Add-Summary 'CDB_ANALYSIS_NO_DUMP=1'
    exit 0
}

$cdb = Find-Cdb
if (-not $cdb) {
    Add-Summary 'CDB_NOT_FOUND=1'
    exit 3
}
Add-Summary ('CDB_PATH=' + $cdb)
Add-Summary ('CDB_SYMBOL_PATH=' + $env:_NT_SYMBOL_PATH)
Add-Summary ('CDB_DUMP_COUNT=' + $dumps.Count)

$commandFile = Join-Path $OutDir 'cdb_commands.txt'
$cdbCommands = @'
.sympath srv*C:\Symbols*https://msdl.microsoft.com/download/symbols
!sym noisy
.reload /f twinui.pcshell.dll
!analyze -v
r r9
k
ln twinui.pcshell.dll+0x3bb880
ln twinui.pcshell.dll+0x3bb5d4
ln twinui.pcshell.dll+0x3b85c8
ln twinui.pcshell.dll+0x3bb81f
q
'@
Set-Content -LiteralPath $commandFile -Encoding ASCII -Value $cdbCommands

$selectedPattern = ' BugCheck|FAILURE_BUCKET_ID|SYMBOL_NAME|MODULE_NAME|IMAGE_NAME|STACK_TEXT|STACK_COMMAND|FOLLOWUP_IP|PROCESS_NAME|EXCEPTION_CODE|DEFAULT_BUCKET_ID|twinui|pcshell|r9=|r9:|^r9|\+0x|child sp|RetAddr|Args to Child|WARNING|Unable to load|PDB'

foreach ($dump in $dumps) {
    $analysisPath = Join-Path $OutDir ('cdb_analysis_' + $dump.BaseName + '.txt')
    Add-Summary 'CDB_ANALYSIS_BEGIN'
    Add-Summary ('CDB_DUMP_PATH=' + $dump.FullName)
    Add-Summary ('CDB_DUMP_BYTES=' + $dump.Length)
    try {
        $raw = @(& $cdb '-y' $env:_NT_SYMBOL_PATH '-z' $dump.FullName '-cf' $commandFile 2>&1)
        $raw | Set-Content -LiteralPath $analysisPath -Encoding UTF8
        Add-Summary ('CDB_ANALYSIS_PATH=' + $analysisPath)
        Add-Summary ('CDB_OUTPUT_LINES=' + $raw.Count)
        $selected = @($raw | Where-Object { $_ -match $selectedPattern } | Select-Object -First 60)
        foreach ($line in $selected) {
            $one = [string]$line
            $one = $one -replace '\s+', ' '
            if ($one.Length -gt 500) { $one = $one.Substring(0, 500) }
            Add-Summary ('CDB_ANALYSIS ' + $one)
        }
        Add-Summary ('CDB_EXIT=' + $LASTEXITCODE)
    } catch {
        Add-Summary ('CDB_ANALYSIS_ERROR=' + $_.Exception.Message)
    }
    Add-Summary 'CDB_ANALYSIS_END'
}

exit 0
