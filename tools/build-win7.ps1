#!/usr/bin/env pwsh
# Builds Windows 7 SP1+ compatible 32-bit binaries (wkProbeMonitor.dll embedded inside WormKitExtreme.exe).
param(
    [switch]$DevTarget
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

if ($DevTarget) {
    $target = "i686-pc-windows-msvc"
    $cargoPrefix = @("cargo")
} else {
    $target = "i686-win7-windows-msvc"
    $env:RUSTC_BOOTSTRAP = "1"
    $cargoPrefix = @("cargo", "-Z", "build-std=std,panic_abort")
}

Write-Host "[1/3] Building wkProbeMonitor.dll for $target..." -ForegroundColor Cyan
& $cargoPrefix[0] @($cargoPrefix[1..($cargoPrefix.Length - 1)]) build --release -p wk-probe-monitor --target $target
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$probeDll = Join-Path $repo "target\$target\release\wkProbeMonitor.dll"
if (-not (Test-Path $probeDll)) {
    throw "Expected $probeDll after build"
}

Write-Host "[2/3] Building wkExPrivateCfg.dll for $target..." -ForegroundColor Cyan
& $cargoPrefix[0] @($cargoPrefix[1..($cargoPrefix.Length - 1)]) build --release -p wk-private-cfg --target $target
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$privateCfgDll = Join-Path $repo "target\$target\release\wkExPrivateCfg.dll"
if (-not (Test-Path $privateCfgDll)) {
    throw "Expected $privateCfgDll after build"
}

$env:WK_EMBED_PROBE_DLL = $probeDll
$env:WK_EMBED_PRIVATE_CFG_DLL = $privateCfgDll
Write-Host "[3/3] Building WormKitExtreme.exe and WormKitSimple.exe (with embedded DLLs) for $target..." -ForegroundColor Cyan
& $cargoPrefix[0] @($cargoPrefix[1..($cargoPrefix.Length - 1)]) build --release -p wk-manager --target $target
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$distDir = Join-Path $repo "dist"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
Copy-Item -Force (Join-Path $repo "target\$target\release\WormKitExtreme.exe") (Join-Path $distDir "WormKitExtreme.exe")
Copy-Item -Force (Join-Path $repo "target\$target\release\WormKitSimple.exe") (Join-Path $distDir "WormKitSimple.exe")
Copy-Item -Force $probeDll (Join-Path $distDir "wkProbeMonitor.dll")
Copy-Item -Force $privateCfgDll (Join-Path $distDir "wkExPrivateCfg.dll")

Write-Host "Built successfully:" -ForegroundColor Green
Get-Item (Join-Path $distDir "WormKitSimple.exe"), (Join-Path $distDir "WormKitExtreme.exe"), (Join-Path $distDir "wkProbeMonitor.dll"), (Join-Path $distDir "wkExPrivateCfg.dll") | Select-Object Name, Length, LastWriteTime
