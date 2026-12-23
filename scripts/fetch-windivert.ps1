#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

$Version = '2.2.2'
$ArchiveName = "WinDivert-$Version-A.zip"
$Url = "https://github.com/basil00/WinDivert/releases/download/v$Version/$ArchiveName"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VendorDir = Join-Path $RepoRoot 'vendor\windivert'
$ZipPath = Join-Path $VendorDir $ArchiveName
$ExtractDir = Join-Path $VendorDir "WinDivert-$Version-A"

New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null

if (-not (Test-Path $ZipPath)) {
    Write-Host "Downloading WinDivert $Version from $Url ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $Url -OutFile $ZipPath -UseBasicParsing
}

if (-not (Test-Path $ExtractDir)) {
    Write-Host "Extracting $ArchiveName ..."
    Expand-Archive -Path $ZipPath -DestinationPath $VendorDir -Force
}

$X64Dir = Join-Path $ExtractDir 'x64'
$DllSrc = Join-Path $X64Dir 'WinDivert.dll'
$SysSrc = Join-Path $X64Dir 'WinDivert64.sys'

if (-not (Test-Path $DllSrc) -or -not (Test-Path $SysSrc)) {
    throw "Expected x64 WinDivert files not found in $X64Dir"
}

$RuntimeDir = Join-Path $RepoRoot 'runtime'
New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
Copy-Item $DllSrc -Destination (Join-Path $RuntimeDir 'WinDivert.dll') -Force
Copy-Item $SysSrc -Destination (Join-Path $RuntimeDir 'WinDivert64.sys') -Force

Write-Host "WinDivert $Version ready:"
Write-Host "  DLL: $(Join-Path $RuntimeDir 'WinDivert.dll')"
Write-Host "  SYS: $(Join-Path $RuntimeDir 'WinDivert64.sys')"
Write-Host "  Header: $(Join-Path $ExtractDir 'include\windivert.h')"
