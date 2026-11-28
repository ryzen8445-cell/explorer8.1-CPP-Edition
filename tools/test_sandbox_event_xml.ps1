param(
    [string]$SummaryPath = (Join-Path $PSScriptRoot '..\sandbox\output\sandbox_summary.txt')
)

$content = Get-Content -LiteralPath $SummaryPath -Raw -ErrorAction Stop
$eventXmlLines = @($content -split "`r?`n" | Where-Object { $_ -match '^EVENTLOG_XML ' })
$werFileLines = @($content -split "`r?`n" | Where-Object { $_ -match '^WER_FILE ' })

if ($eventXmlLines.Count -eq 0) {
    'FAIL no EVENTLOG_XML line in sandbox summary'
    exit 1
}
if ($werFileLines.Count -eq 0) {
    'FAIL no WER_FILE line in sandbox summary'
    exit 2
}
if ($content -notmatch '(?m)^WER_FILE_COUNT=[1-9][0-9]*\r?$') {
    'FAIL WER_FILE_COUNT is zero or missing'
    exit 3
}

'PASS sandbox summary contains EVENTLOG_XML and WER_FILE diagnostics'
exit 0
