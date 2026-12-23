#Requires -Version 5.1
param(
    [switch]$NoStart
)
$ErrorActionPreference = 'Stop'

$IsAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    $argList = "-ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($NoStart) { $argList += " -NoStart" }
    Start-Process powershell.exe -ArgumentList $argList -Verb RunAs -Wait
    exit $LASTEXITCODE
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ExeSrc = Join-Path $RepoRoot 'target\release\Slipstream.exe'
$DllSrc = Join-Path $RepoRoot 'runtime\WinDivert.dll'
$SysSrc = Join-Path $RepoRoot 'runtime\WinDivert64.sys'
$DistDir = Join-Path $RepoRoot 'dist'
$TaskName = 'Slipstream'

if (-not (Test-Path $DllSrc) -or -not (Test-Path $SysSrc)) {
    & (Join-Path $PSScriptRoot 'fetch-windivert.ps1')
}

if (-not (Test-Path $ExeSrc)) {
    Push-Location $RepoRoot
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
    } finally {
        Pop-Location
    }
}

Get-Process -Name 'Slipstream' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
Copy-Item $ExeSrc -Destination (Join-Path $DistDir 'Slipstream.exe') -Force
Copy-Item $DllSrc -Destination (Join-Path $DistDir 'WinDivert.dll') -Force
Copy-Item $SysSrc -Destination (Join-Path $DistDir 'WinDivert64.sys') -Force

$DistExe = Join-Path $DistDir 'Slipstream.exe'
$CurrentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name

$Action = New-ScheduledTaskAction -Execute $DistExe -Argument '--silent' -WorkingDirectory $DistDir
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType Interactive -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Description "Slipstream: Zero-Touch Adaptive DPI Bypass" `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Force | Out-Null

Write-Host "Installed Windows logon autostart task '$TaskName' ($DistExe)." -ForegroundColor Green

if (-not $NoStart) {
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 1
    Start-Process "http://127.0.0.1:17777"
}
