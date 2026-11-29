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
    Get-ChildItem -LiteralPath $OutDir -Filter 'cdb_analysis_*.txt' -File -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Add-Summary 'CDB_ANALYSIS_NO_DUMP=1 STALE_ANALYSIS_CLEARED=1'
    exit 0
}

$cdb = Find-Cdb
if (-not $cdb) {
    Add-Summary 'CDB_NOT_FOUND=1'
    exit 1
}
Add-Summary ('CDB_PATH=' + $cdb)
Add-Summary ('CDB_SYMBOL_PATH=' + $env:_NT_SYMBOL_PATH)
Add-Summary ('CDB_DUMP_COUNT=' + $dumps.Count)

$cdbRuntimeDir = Join-Path $env:TEMP 'wrp81_cdb_runtime'
$cdbExe = $cdb
try {
    if (Test-Path -LiteralPath $cdbRuntimeDir) {
        Remove-Item -LiteralPath $cdbRuntimeDir -Recurse -Force -ErrorAction Stop
    }
    New-Item -ItemType Directory -Path $cdbRuntimeDir -Force -ErrorAction Stop | Out-Null
    Copy-Item -Path (Join-Path (Split-Path -Parent $cdb) '*') -Destination $cdbRuntimeDir -Recurse -Force -ErrorAction Stop
    $copiedExe = Join-Path $cdbRuntimeDir 'cdb.exe'
    if (-not (Test-Path -LiteralPath $copiedExe)) {
        throw 'copied cdb.exe not found'
    }
    $cdbExe = $copiedExe
    Add-Summary ('CDB_LAUNCH_MODE=COPIED CDB_COPY_DIR=' + $cdbRuntimeDir)
} catch {
    Add-Summary ('CDB_COPY_ERROR=' + $_.Exception.Message + ' CDB_LAUNCH_MODE=DIRECT')
}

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
Add-Summary 'CDB_COMMAND_ANALYZE=1 !analyze -v'
Add-Summary 'CDB_COMMAND_R_R9=1 r r9'
Add-Summary 'CDB_COMMAND_K=1 k'
Add-Summary 'CDB_COMMAND_LN_COUNT=4'

$analysisFailed = $false
$selectedPattern = ' BugCheck|FAILURE_BUCKET_ID|SYMBOL_NAME|MODULE_NAME|IMAGE_NAME|STACK_TEXT|STACK_COMMAND|FOLLOWUP_IP|PROCESS_NAME|EXCEPTION_CODE|DEFAULT_BUCKET_ID|twinui|pcshell|r9=|r9:|^r9|\+0x|child sp|RetAddr|Args to Child|WARNING|Unable to load|PDB'
$priorityPattern = 'ln twinui\.pcshell\.dll\+0x|Exact matches:|twinui_pcshell!TouchKeyboardExperienceManager|twinui_pcshell!wil::details|^r9=|ExceptionAddress:|Subcode:|FAILURE_BUCKET_ID|SYMBOL_NAME|IMAGE_NAME|MODULE_NAME|PROCESS_NAME|STACK_COMMAND|Child-SP'

foreach ($dump in $dumps) {
    $analysisPath = Join-Path $OutDir ('cdb_analysis_' + $dump.BaseName + '.txt')
    Add-Summary 'CDB_ANALYSIS_BEGIN'
    Add-Summary ('CDB_DUMP_PATH=' + $dump.FullName)
    Add-Summary ('CDB_DUMP_BYTES=' + $dump.Length)
    try {
        $raw = @(& $cdbExe '-y' $env:_NT_SYMBOL_PATH '-z' $dump.FullName '-cf' $commandFile 2>&1)
        $raw | Set-Content -LiteralPath $analysisPath -Encoding UTF8
        Add-Summary ('CDB_ANALYSIS_PATH=' + $analysisPath)
        Add-Summary ('CDB_OUTPUT_LINES=' + $raw.Count)
        $priority = @($raw | Where-Object { $_ -match $priorityPattern } | Select-Object -First 80)
        $general = @($raw | Where-Object { $_ -match $selectedPattern } | Select-Object -First 20)
        $selected = @($priority + $general | Select-Object -Unique | Select-Object -First 100)
        foreach ($line in $selected) {
            $one = [string]$line
            $one = $one -replace '\s+', ' '
            if ($one.Length -gt 500) { $one = $one.Substring(0, 500) }
            Add-Summary ('CDB_ANALYSIS ' + $one)
        }
        Add-Summary ('CDB_EXIT=' + $LASTEXITCODE)
        if ($LASTEXITCODE -ne 0) {
            $analysisFailed = $true
        }
    } catch {
        $analysisFailed = $true
        Add-Summary ('CDB_ANALYSIS_ERROR=' + $_.Exception.Message)
    }
    Add-Summary 'CDB_ANALYSIS_END'
}

if ($analysisFailed) {
    Add-Summary 'CDB_ANALYSIS_FAILED=1'
    exit 1
}
Add-Summary 'CDB_ANALYSIS_SUCCESS=1'
exit 0
