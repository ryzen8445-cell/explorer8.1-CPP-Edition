#requires -Version 5.1
<#
Stages the genuine Windows 8.1 visual style into the sandbox payload.

The source must be a real 6.3.9600 style extracted from a Windows 8.1 x64
image. Nothing is downloaded and nothing is invented: if the source is missing
or belongs to another build, this script copies nothing and exits 2.

The staged file is renamed aero81.msstyles so it can never be confused with, or
written over, the Windows 10/11 aero.msstyles that ships in System32.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Destination,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Get-StyleBuild([string]$Path) {
    # FileVersionRaw comes from the PE VS_FIXEDFILEINFO in the file itself. The
    # plain FileVersion string can be replaced by a neighbouring .mui string
    # table (the 8.1 ISO's en-US\aero.msstyles.mui reports 17031 for the same
    # bytes), so never classify on the string form.
    $info = (Get-Item -LiteralPath $Path).VersionInfo
    $raw = $info.FileVersionRaw
    if ($null -ne $raw) {
        return ('{0}.{1}.{2}' -f $raw.Major, $raw.Minor, $raw.Build)
    }
    $parts = ($info.FileVersion -split '[^0-9]') | Where-Object { $_ -ne '' }
    if ($parts.Count -lt 3) { return $null }
    return ('{0}.{1}.{2}' -f [int]$parts[0], [int]$parts[1], [int]$parts[2])
}

Write-Output ('STAGE_SOURCE=' + $Source)
Write-Output ('STAGE_DEST=' + $Destination)

$aero = Join-Path $Source 'aero.msstyles'
if (-not (Test-Path -LiteralPath $aero)) {
    Write-Output 'STAGE_BLOCKED=1 REASON=SOURCE_MSSTYLES_MISSING'
    Write-Output ('STAGE_MISSING=' + $aero)
    Write-Output 'STAGE_EXIT=2'
    exit 2
}

$build = Get-StyleBuild $aero
Write-Output ('STAGE_SOURCE_BUILD=' + $build)
if ($build -ne '6.3.9600') {
    Write-Output 'STAGE_BLOCKED=1 REASON=SOURCE_NOT_WINDOWS_81'
    Write-Output 'STAGE_EXIT=2'
    exit 2
}

$files = @(
    @{ Rel = 'aero.msstyles'; Dest = 'aero81.msstyles' },
    @{ Rel = 'en-US\aero.msstyles.mui'; Dest = 'en-US\aero.msstyles.mui' },
    @{ Rel = 'Shell\NormalColor\shellstyle.dll'; Dest = 'Shell\NormalColor\shellstyle.dll' },
    @{ Rel = 'Shell\NormalColor\en-US\shellstyle.dll.mui'; Dest = 'Shell\NormalColor\en-US\shellstyle.dll.mui' }
)

$manifest = New-Object System.Collections.Generic.List[string]
$manifest.Add('# wrp81 Windows 8.1 visual style asset manifest')
$manifest.Add(('SOURCE=' + $Source))
$manifest.Add(('STAGED_AT=' + (Get-Date).ToString('o')))
$copied = 0

foreach ($entry in $files) {
    $srcPath = Join-Path $Source $entry.Rel
    if (-not (Test-Path -LiteralPath $srcPath)) {
        Write-Output ('STAGE_OPTIONAL_MISSING=' + $srcPath)
        continue
    }
    $dstPath = Join-Path $Destination $entry.Dest
    $dstDir = Split-Path -Parent $dstPath
    if (-not (Test-Path -LiteralPath $dstDir)) {
        New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    }
    if ((Test-Path -LiteralPath $dstPath) -and -not $Force) {
        $srcHash = (Get-FileHash -LiteralPath $srcPath -Algorithm SHA256).Hash
        $dstHash = (Get-FileHash -LiteralPath $dstPath -Algorithm SHA256).Hash
        if ($srcHash -ne $dstHash) {
            Write-Output ('STAGE_BLOCKED=1 REASON=DEST_DIFFERS_USE_FORCE FILE=' + $dstPath)
            Write-Output 'STAGE_EXIT=2'
            exit 2
        }
        Write-Output ('STAGE_UNCHANGED=' + $dstPath + ' SHA256=' + $dstHash)
        $manifest.Add(('{0}\t{1}\t{2}\t{3}' -f $entry.Dest, $dstHash, (Get-Item -LiteralPath $dstPath).Length, (Get-Item -LiteralPath $dstPath).VersionInfo.FileVersion))
        continue
    }
    Copy-Item -LiteralPath $srcPath -Destination $dstPath -Force
    $hash = (Get-FileHash -LiteralPath $dstPath -Algorithm SHA256).Hash
    $len = (Get-Item -LiteralPath $dstPath).Length
    $ver = (Get-Item -LiteralPath $dstPath).VersionInfo.FileVersion
    Write-Output ('STAGE_COPIED=' + $dstPath + ' SHA256=' + $hash + ' BYTES=' + $len + ' VER=' + $ver)
    $manifest.Add(('{0}\t{1}\t{2}\t{3}' -f $entry.Dest, $hash, $len, $ver))
    $copied++
}

$manifestPath = Join-Path $Destination 'asset_manifest.txt'
Set-Content -LiteralPath $manifestPath -Value $manifest -Encoding UTF8
Write-Output ('STAGE_MANIFEST=' + $manifestPath)
Write-Output ('STAGE_COPIED_COUNT=' + $copied)
Write-Output 'STAGE_EXIT=0'
exit 0
