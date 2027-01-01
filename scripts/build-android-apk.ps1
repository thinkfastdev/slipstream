#Requires -Version 5.1
param(
    [switch]$DebugBuild,
    [switch]$SkipRust
)

$ErrorActionPreference = 'Stop'

$Version = '1.2.2'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$AndroidDir = Join-Path $RepoRoot 'android'
$JniLibsDir = Join-Path $AndroidDir 'app\src\main\jniLibs'
$ShareRoot = Join-Path $RepoRoot 'share'

# Locate Android SDK & NDK
$SdkDir = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
if (-not (Test-Path $SdkDir)) {
    throw "Android SDK not found at $SdkDir. Set ANDROID_HOME or install Android SDK."
}

$NdkDir = if ($env:ANDROID_NDK_HOME) {
    $env:ANDROID_NDK_HOME
} else {
    $ndkRoot = Join-Path $SdkDir 'ndk'
    if (Test-Path $ndkRoot) {
        (Get-ChildItem $ndkRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName
    }
}
if (-not $NdkDir -or -not (Test-Path $NdkDir)) {
    throw "Android NDK not found under $SdkDir\ndk. Install NDK (e.g. ndk;27.2.12479018)."
}

$env:ANDROID_HOME = $SdkDir
$env:ANDROID_SDK_ROOT = $SdkDir
$env:ANDROID_NDK_HOME = $NdkDir

# Ensure local.properties points to SDK
$escapedSdk = $SdkDir -replace '\\', '\\' -replace ':', '\:'
Set-Content -Path (Join-Path $AndroidDir 'local.properties') -Value "sdk.dir=$escapedSdk" -Encoding ASCII

if (-not $SkipRust) {
    Write-Host "Building Rust native libraries (arm64-v8a, armeabi-v7a, x86_64)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $JniLibsDir | Out-Null

    Push-Location $RepoRoot
    try {
        $profileArgs = if ($DebugBuild) { @() } else { @('--release') }
        cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P 24 -o $JniLibsDir build -p slipstream-android @profileArgs
        if ($LASTEXITCODE -ne 0) { throw "cargo ndk build failed" }
    } finally {
        Pop-Location
    }
}

$GradleTask = if ($DebugBuild) { ':app:assembleDebug' } else { ':app:assembleRelease' }
Write-Host "Building Android APK ($GradleTask)..." -ForegroundColor Cyan

Push-Location $AndroidDir
try {
    & (Join-Path $AndroidDir 'gradlew.bat') $GradleTask
    if ($LASTEXITCODE -ne 0) { throw "Gradle build failed" }
} finally {
    Pop-Location
}

$ApkSrc = if ($DebugBuild) {
    Join-Path $AndroidDir 'app\build\outputs\apk\debug\app-debug.apk'
} else {
    Join-Path $AndroidDir 'app\build\outputs\apk\release\app-release.apk'
}

if (-not (Test-Path $ApkSrc)) {
    throw "Expected APK not found at $ApkSrc"
}

New-Item -ItemType Directory -Force -Path $ShareRoot | Out-Null
$Flavor = if ($DebugBuild) { 'debug' } else { 'release' }
$ApkDst = Join-Path $ShareRoot "Slipstream-v$Version-android-$Flavor.apk"
Copy-Item $ApkSrc -Destination $ApkDst -Force

Write-Host ""
Write-Host "Android APK ready:" -ForegroundColor Green
Write-Host "  Output : $ApkDst"
Get-Item $ApkDst | Select-Object Name, @{N='SizeMB';E={[math]::Round($_.Length/1MB, 2)}}
