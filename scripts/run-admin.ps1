#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $RepoRoot 'target\release\Slipstream.exe'
$Dll = Join-Path $RepoRoot 'runtime\WinDivert.dll'

if (-not (Test-Path $Dll)) {
    & (Join-Path $PSScriptRoot 'fetch-windivert.ps1')
}

if (-not (Test-Path $Exe)) {
    Push-Location $RepoRoot
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    } finally {
        Pop-Location
    }
}

$ReleaseDir = Split-Path -Parent $Exe
Copy-Item (Join-Path $RepoRoot 'runtime\WinDivert.dll') -Destination $ReleaseDir -Force
Copy-Item (Join-Path $RepoRoot 'runtime\WinDivert64.sys') -Destination $ReleaseDir -Force

Start-Process -FilePath $Exe -WorkingDirectory $ReleaseDir
