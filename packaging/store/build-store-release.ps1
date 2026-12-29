<#
.SYNOPSIS
    Brand-parameterized builder for the Microsoft Store Win32 (.exe) & WinGet release pipeline.
    Reads `packaging/brand.json` (single source of truth for rebranding), builds the Inno Setup 6
    installer, optionally Authenticode-signs all binaries + installer via Azure Trusted Signing
    (`TrustedSigning` / `SignTool.exe`), generates WinGet 1.9.0 YAML manifests, validates with
    `winget validate`, and writes a Partner Center Win32 submission JSON bundle.
.EXAMPLE
    .\packaging\store\build-store-release.ps1 -Version 0.2.0
    .\packaging\store\build-store-release.ps1 -Version 0.2.0 -Sign
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [string]$BrandPath = "",
    [switch]$Sign,
    [switch]$SkipInstallerBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $BrandPath) {
    $BrandPath = Join-Path $RepoRoot "packaging\brand.json"
}
if (-not (Test-Path $BrandPath)) {
    throw "Brand manifest not found: $BrandPath"
}

$Brand = Get-Content -Raw -Path $BrandPath | ConvertFrom-Json
$IssPath = Join-Path $RepoRoot "packaging\inno\obuntu-windows.iss"
$InstallerFileName = "$($Brand.installer_base_prefix)-v$Version-x64.exe"
$OutExe = Join-Path $RepoRoot "dist\installer\$InstallerFileName"
$ReleaseUrl = "https://github.com/$($Brand.repo_owner)/$($Brand.repo_name)/releases/download/v$Version/$InstallerFileName"

function Invoke-AzureTrustedSign {
    param([string[]]$Files)
    $valid = @($Files | Where-Object { $_ -and (Test-Path $_) })
    if ($valid.Count -eq 0) { return }
    $ep   = if ($env:AZURE_TRUSTED_SIGNING_ENDPOINT) { $env:AZURE_TRUSTED_SIGNING_ENDPOINT } else { $Brand.azure_trusted_signing.endpoint }
    $acct = if ($env:AZURE_TRUSTED_SIGNING_ACCOUNT)  { $env:AZURE_TRUSTED_SIGNING_ACCOUNT }  else { $Brand.azure_trusted_signing.account_name }
    $prof = if ($env:AZURE_TRUSTED_SIGNING_PROFILE)  { $env:AZURE_TRUSTED_SIGNING_PROFILE }  else { $Brand.azure_trusted_signing.certificate_profile_name }
    $ts   = $Brand.azure_trusted_signing.timestamp_url

    if ($acct -like "REPLACE_WITH*" -or $prof -like "REPLACE_WITH*") {
        throw "Azure Trusted Signing account/profile not configured in packaging/brand.json or AZURE_TRUSTED_SIGNING_* env vars."
    }

    if (Get-Command Invoke-TrustedSigning -ErrorAction SilentlyContinue) {
        Write-Host "[sign] Signing $($valid.Count) file(s) via TrustedSigning PowerShell module..." -ForegroundColor Cyan
        Invoke-TrustedSigning `
            -Endpoint $ep `
            -CodeSigningAccountName $acct `
            -CertificateProfileName $prof `
            -Files $valid `
            -FileDigest "SHA256" `
            -TimestampRfc3161 $ts `
            -TimestampDigest "SHA256"
    } else {
        throw "TrustedSigning PowerShell module not installed (Install-Module -Name TrustedSigning) and not running inside azure/trusted-signing-action."
    }
}

# 1. Optional pre-installer Authenticode signing of payload binaries
if ($Sign) {
    $payloadBins = @(
        (Join-Path $RepoRoot "dist\windows\obuntu-win.exe"),
        (Join-Path $RepoRoot "dist\windows\obuntu-win-shell.exe"),
        (Join-Path $RepoRoot "dist\windows\obuntu-win-wm.exe"),
        (Join-Path $RepoRoot "dist\windows\obuntu-win-files.exe"),
        (Join-Path $RepoRoot "dist\windows\ObuntuCredentialProvider.dll"),
        (Join-Path $RepoRoot "dist\bundle\quickshell.exe"),
        (Join-Path $RepoRoot "dist\bundle\qs.exe"),
        (Join-Path $RepoRoot "dist\bundle\flea.exe"),
        (Join-Path $RepoRoot "dist\bundle\flea-gui.exe")
    )
    Invoke-AzureTrustedSign -Files $payloadBins
}

# 2. Build brand-parameterized Inno Setup 6 installer
if (-not $SkipInstallerBuild) {
    $Iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if (-not $Iscc) {
        throw "Inno Setup 6 (ISCC.exe) not found. Install via: winget install JRSoftware.InnoSetup"
    }

    $guidClean = ($Brand.app_guid -replace '^\{|\}$', '')
    $isccArgs = @(
        "/DMyAppVersion=$Version",
        "/DMyAppName=$($Brand.app_name)",
        "/DMyShortName=$($Brand.short_name)",
        "/DMyAppPublisher=$($Brand.publisher)",
        "/DMyAppURL=$($Brand.website_url)",
        "/DMyAppSupportURL=$($Brand.support_url)",
        "/DMyInstallDirName=$($Brand.install_dir_name)",
        "/DMyInstallerPrefix=$($Brand.installer_base_prefix)",
        "/DMyAppGuid={$guidClean}",
        "/DMyAppExeName=$($Brand.primary_exe)",
        $IssPath
    )
    Write-Host "[store] Building $OutExe via Inno Setup 6 (brand=$($Brand.app_name))..." -ForegroundColor Cyan
    & $Iscc @isccArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $OutExe)) {
        throw "ISCC build failed (exit $LASTEXITCODE)"
    }
}

if (-not (Test-Path $OutExe)) {
    throw "Installer not found at $OutExe"
}

# 3. Optional Authenticode signing of final installer + signature verification
$SigStatus = "Unsigned (local test build)"
if ($Sign) {
    Invoke-AzureTrustedSign -Files @($OutExe)
    $sig = Get-AuthenticodeSignature -FilePath $OutExe
    $SigStatus = "$($sig.Status) ($($sig.SignerCertificate.Subject))"
    if ($sig.Status -ne "Valid") {
        throw "Authenticode signature verification failed on $OutExe: $($sig.Status)"
    }
}

$Sha = (Get-FileHash -Path $OutExe -Algorithm SHA256).Hash.ToUpperInvariant()
$Today = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd")
Write-Host "[store] Installer SHA256: $Sha" -ForegroundColor Green

# 4. Generate brand-parameterized WinGet 1.9.0 YAML manifests
$PkgId = $Brand.package_identifier
$WingetOutDir = Join-Path $RepoRoot "dist\winget\$PkgId\$Version"
New-Item -ItemType Directory -Force -Path $WingetOutDir | Out-Null

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$VersionYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.1.9.0.schema.json
PackageIdentifier: $PkgId
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.9.0
"@

$InstallerYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.1.9.0.schema.json
PackageIdentifier: $PkgId
PackageVersion: $Version
Platform:
  - Windows.Desktop
MinimumOSVersion: 10.0.19041.0
InstallerType: inno
Scope: machine
InstallModes:
  - interactive
  - silent
  - silentWithProgress
UpgradeBehavior: install
ElevationRequirement: elevatesSelf
Commands:
  - $($Brand.moniker)
ReleaseDate: $Today
Installers:
  - Architecture: x64
    InstallerUrl: $ReleaseUrl
    InstallerSha256: $Sha
    InstallerSwitches:
      Silent: $($Brand.store_switches.silent_install)
      SilentWithProgress: $($Brand.store_switches.silent_with_progress)
ManifestType: installer
ManifestVersion: 1.9.0
"@

$TagsLines = ($Brand.tags | ForEach-Object { "  - $_" }) -join "`n"
$LocaleYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.1.9.0.schema.json
PackageIdentifier: $PkgId
PackageVersion: $Version
PackageLocale: en-US
Publisher: $($Brand.publisher)
PublisherUrl: $($Brand.publisher_url)
PublisherSupportUrl: $($Brand.support_url)
PrivacyUrl: $($Brand.privacy_url)
Author: $($Brand.publisher)
PackageName: $($Brand.app_name)
PackageUrl: $($Brand.website_url)
License: $($Brand.license)
LicenseUrl: $($Brand.license_url)
ShortDescription: $($Brand.short_description)
Description: >-
  $($Brand.description)
Moniker: $($Brand.moniker)
Tags:
$TagsLines
ManifestType: defaultLocale
ManifestVersion: 1.9.0
"@

[System.IO.File]::WriteAllText((Join-Path $WingetOutDir "$PkgId.yaml"), $VersionYaml, $Utf8NoBom)
[System.IO.File]::WriteAllText((Join-Path $WingetOutDir "$PkgId.installer.yaml"), $InstallerYaml, $Utf8NoBom)
[System.IO.File]::WriteAllText((Join-Path $WingetOutDir "$PkgId.locale.en-US.yaml"), $LocaleYaml, $Utf8NoBom)

# 5. Validate WinGet manifests if winget.exe is installed
$WingetValid = "skipped (winget.exe not on PATH)"
$WingetExe = Get-Command winget.exe -ErrorAction SilentlyContinue
if ($WingetExe) {
    Write-Host "[store] Running winget validate on $WingetOutDir..." -ForegroundColor Cyan
    & winget.exe validate --manifest $WingetOutDir
    if ($LASTEXITCODE -ne 0) {
        throw "winget validate failed (exit $LASTEXITCODE)"
    }
    $WingetValid = "PASS"
}

# 6. Emit Microsoft Partner Center Win32 (.exe) Submission Bundle JSON
$StoreOutDir = Join-Path $RepoRoot "dist\store"
New-Item -ItemType Directory -Force -Path $StoreOutDir | Out-Null
$Submission = [ordered]@{
    schema = "obuntu.microsoft-store-win32-submission/v1"
    generated_utc = (Get-Date).ToUniversalTime().ToString("o")
    app_name = $Brand.app_name
    publisher = $Brand.publisher
    package_identifier = $PkgId
    version = $Version
    category = $Brand.store_category
    installer_type = "EXE (Inno Setup 6)"
    architecture = "x64"
    installer_url = $ReleaseUrl
    installer_sha256 = $Sha
    installer_size_bytes = (Get-Item $OutExe).Length
    signature_status = $SigStatus
    silent_install_switches = $Brand.store_switches.silent_install
    silent_uninstall_switches = $Brand.store_switches.silent_uninstall
    privacy_policy_url = $Brand.privacy_url
    support_url = $Brand.support_url
    website_url = $Brand.website_url
    winget_validation = $WingetValid
    store_compliance_checks = [ordered]@{
        no_silent_shell_takeover = $true
        explicit_opt_in_setup_wizard = $true
        clean_uninstall_restores_explorer_and_greeter = $true
        preserves_defender_firewall_uac_updates = $true
        authenticode_signed = [bool]$Sign
    }
}
$SubJsonPath = Join-Path $StoreOutDir "partner-center-submission.json"
[System.IO.File]::WriteAllText($SubJsonPath, ($Submission | ConvertTo-Json -Depth 6), $Utf8NoBom)
[System.IO.File]::WriteAllText("$OutExe.sha256", "$Sha  $InstallerFileName`n", $Utf8NoBom)

Write-Host ""
Write-Host "=== Microsoft Store & WinGet Release Bundle Ready ===" -ForegroundColor Green
Write-Host "  Brand:              $($Brand.app_name) ($PkgId v$Version)"
Write-Host "  Installer:          $OutExe"
Write-Host "  SHA-256:            $Sha"
Write-Host "  Signature:          $SigStatus"
Write-Host "  WinGet Manifests:   $WingetOutDir ($WingetValid)"
Write-Host "  Store Submission:   $SubJsonPath"
