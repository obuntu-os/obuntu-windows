<#
.SYNOPSIS
    Builds the versioned Inno Setup installer (C:\Program Files\Obuntu\), computes its
    immutable SHA-256, updates the winget-pkgs manifests, and validates them with `winget validate`.
.EXAMPLE
    .\packaging\winget\publish-winget-release.ps1 -Version 0.1.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$IssPath  = Join-Path $RepoRoot "packaging\inno\obuntu-windows.iss"
$OutExe   = Join-Path $RepoRoot "dist\installer\ObuntuWindows-Setup-v$Version-x64.exe"

$Iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $Iscc) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install via: winget install JRSoftware.InnoSetup"
}

Write-Host "[winget] Building $OutExe via Inno Setup 6..." -ForegroundColor Cyan
& $Iscc "/DMyAppVersion=$Version" $IssPath
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $OutExe)) {
    throw "ISCC build failed (exit $LASTEXITCODE)"
}

$Sha = (Get-FileHash -Path $OutExe -Algorithm SHA256).Hash.ToUpperInvariant()
$Today = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
Write-Host "[winget] SHA256: $Sha" -ForegroundColor Green

$ManifestDir = Join-Path $RepoRoot "packaging\winget"
foreach ($f in @("Obuntu.ObuntuWindows.yaml", "Obuntu.ObuntuWindows.installer.yaml", "Obuntu.ObuntuWindows.locale.en-US.yaml")) {
    $p = Join-Path $ManifestDir $f
    $txt = Get-Content -Raw -Path $p
    $txt = $txt -replace '(?m)^PackageVersion: .*$', "PackageVersion: $Version"
    $txt = $txt -replace '(?m)^ReleaseDate: .*$', "ReleaseDate: $Today"
    $txt = $txt -replace 'releases/download/v[^/]+/ObuntuWindows-Setup-v[^-]+-x64\.exe', "releases/download/v$Version/ObuntuWindows-Setup-v$Version-x64.exe"
    $txt = $txt -replace '(?m)^    InstallerSha256: .*$', "    InstallerSha256: $Sha"
    [System.IO.File]::WriteAllText($p, $txt, (New-Object System.Text.UTF8Encoding($false)))
}

$Winget = Get-Command winget.exe -ErrorAction SilentlyContinue
if ($Winget) {
    Write-Host "[winget] Running 'winget validate' on $ManifestDir..." -ForegroundColor Cyan
    & winget.exe validate --manifest $ManifestDir
}

Write-Host ""
Write-Host "[winget] Ready to publish:" -ForegroundColor Green
Write-Host "  1. Sign $OutExe with Authenticode (Azure Trusted Signing / SignPath)"
Write-Host "  2. gh release create v$Version $OutExe -R obuntu-os/obuntu-windows --title 'Obuntu for Windows v$Version'"
Write-Host "  3. Submit packaging/winget/*.yaml to https://github.com/microsoft/winget-pkgs (manifests/o/Obuntu/ObuntuWindows/$Version/)"
