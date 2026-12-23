#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

$Version = '1.0.0'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ShareRoot = Join-Path $RepoRoot 'share'
$PkgName = "Slipstream-v$Version-win64"
$PkgDir = Join-Path $ShareRoot $PkgName
$ZipPath = Join-Path $ShareRoot "$PkgName.zip"

$DllSrc = Join-Path $RepoRoot 'runtime\WinDivert.dll'
$SysSrc = Join-Path $RepoRoot 'runtime\WinDivert64.sys'
$LicenseSrc = Join-Path $RepoRoot 'vendor\windivert\WinDivert-2.2.2-A\LICENSE'

if (-not (Test-Path $DllSrc) -or -not (Test-Path $SysSrc)) {
    & (Join-Path $PSScriptRoot 'fetch-windivert.ps1')
}

Push-Location $RepoRoot
try {
    Write-Host "Running unit tests..."
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    Write-Host "Building Slipstream v$Version release binary..."
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
} finally {
    Pop-Location
}

$ExeSrc = Join-Path $RepoRoot 'target\release\Slipstream.exe'
if (-not (Test-Path $ExeSrc)) {
    throw "Expected release binary not found at $ExeSrc"
}

Get-Process -Name 'Slipstream' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

if (Test-Path $PkgDir) {
    Remove-Item $PkgDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $PkgDir | Out-Null

Copy-Item $ExeSrc -Destination (Join-Path $PkgDir 'Slipstream.exe') -Force
Copy-Item $DllSrc -Destination (Join-Path $PkgDir 'WinDivert.dll') -Force
Copy-Item $SysSrc -Destination (Join-Path $PkgDir 'WinDivert64.sys') -Force

if (Test-Path $LicenseSrc) {
    Copy-Item $LicenseSrc -Destination (Join-Path $PkgDir 'LICENSE-WinDivert.txt') -Force
}

$Guide = @"
Slipstream v$Version
Zero-touch adaptive DPI bypass for Windows

Quick start:
1. Keep Slipstream.exe, WinDivert.dll, and WinDivert64.sys in the same folder.
   Close any other DPI tool (GoodbyeDPI, Zapret, Vol2Dpi, etc.) before starting.

2. Double-click Slipstream.exe and approve the Windows Administrator (UAC) prompt.
   - Runs quietly in the system tray.
   - Opens the local dashboard automatically at http://127.0.0.1:17777.

3. In the dashboard:
   - Click "Run Line Test (Auto-Tune)" or choose an ISP preset.
   - Optionally enable "Start automatically on Windows logon (no UAC prompt)".

Notes:
- Normal websites (banking, games, CDNs) pass through untouched.
- Blocked domains are learned automatically via Auto-Hostlist and saved to rules.json.
- Double-clicking Slipstream.exe while already running opens the dashboard directly.
- Right-click the Slipstream tray icon -> "Exit (Clean Shutdown)" to stop cleanly.
"@

[System.IO.File]::WriteAllText((Join-Path $PkgDir 'USAGE.txt'), ($Guide -replace "`r?`n", "`r`n"), [System.Text.Encoding]::UTF8)

if (Test-Path $ZipPath) {
    Remove-Item $ZipPath -Force
}
Compress-Archive -Path $PkgDir -DestinationPath $ZipPath -CompressionLevel Optimal

Write-Host ""
Write-Host "Release package ready:" -ForegroundColor Green
Write-Host "  Folder : $PkgDir"
Write-Host "  Zip    : $ZipPath"
Get-ChildItem $PkgDir | Select-Object Name, Length
