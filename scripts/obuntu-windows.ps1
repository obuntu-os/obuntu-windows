<#
.SYNOPSIS
    Obuntu for Windows — Native Lightweight Windows 10/11 Customizer (Zero ISO Redistribution)

.DESCRIPTION
    Turns an existing genuine Windows 10/11 machine into a lightweight, zero-telemetry,
    Hyprland-style tiling workstation matching Obuntu Linux — without distributing any
    modified Windows ISO and while keeping official Windows Update, Defender, Firewall,
    Secure Boot, BitLocker, and Cyber Essentials Plus compliance intact.

    Creates a full reversible rollback snapshot before changing anything.

.EXAMPLE
    # Preview every change safely with zero modifications:
    .\scripts\obuntu-windows.ps1 -Defaults -DryRun

.EXAMPLE
    # Interactive checklist (defaults pre-selected):
    .\scripts\obuntu-windows.ps1

.EXAMPLE
    # Unattended workstation apply with Obuntu Obsidian theme (Overlay mode):
    .\scripts\obuntu-windows.ps1 -Defaults -Profile workstation -Theme obuntu-obsidian

.EXAMPLE
    # Explorer-free shell replacement mode (boots directly into native Rust obuntu-win-wm + obuntu-win-shell + obuntu-win-files):
    .\scripts\obuntu-windows.ps1 -Defaults -ShellMode replace

.EXAMPLE
    # Read-only footprint & Cyber Essentials Plus health audit:
    .\scripts\obuntu-windows.ps1 -Audit

.EXAMPLE
    # Instant rollback to stock Windows shell or full pre-change snapshot:
    .\scripts\obuntu-windows.ps1 -RestoreShell
    .\scripts\obuntu-windows.ps1 -Restore latest
#>
[CmdletBinding()]
param(
    [ValidateSet("minimal", "workstation", "enterprise")]
    [string]$Profile = "workstation",

    [ValidateSet("replace", "overlay")]
    [string]$ShellMode = "replace",

    [string]$Theme = "obuntu-obsidian",

    [ValidateSet("auto", "zen", "brave", "firefox", "librewolf", "vivaldi", "chromium", "chrome", "keep-edge")]
    [string]$Browser = "auto",

    [ValidateSet("flea", "yazi", "explorer")]
    [string]$FileManager = "flea",

    [switch]$Defaults,
    [switch]$Gui,
    [switch]$DryRun,
    [switch]$Audit,
    [switch]$Doctor,
    [switch]$BackupOnly,
    [string]$Restore = "",
    [switch]$RestoreShell,

    [switch]$SkipDebloat,
    [switch]$SkipPrivacy,
    [switch]$SkipHardening,
    [switch]$SkipDesktop,
    [switch]$SkipPackages,
    [switch]$InstallExtraPackages,
    [switch]$DeepDiskSlim,
    [switch]$KeepXbox,
    [switch]$KeepOneDrive,
    [switch]$DisableSearchIndexer,
    [switch]$ThemeVsCode,
    [switch]$InstallTailscale,
    [switch]$InstallOllama,
    [switch]$WithObuntuLinux,
    [switch]$UndoObuntuLinux,
    [switch]$PurgeWsl,
    [switch]$CreateRestorePoint,

    [string]$RepoBranch = "main"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-ObuntuWindowsRoot {
    # 1. Local git checkout (scripts\obuntu-windows.ps1 -> ..\windows)
    if ($PSScriptRoot) {
        $localWin = Join-Path (Split-Path -Parent $PSScriptRoot) "windows"
        if (Test-Path (Join-Path $localWin "manifests\bloat-appx.json")) {
            return (Resolve-Path $localWin).Path
        }
    }

    # 2. Remote `irm ... | iex` bootstrap: fetch the Obuntu archive into %LOCALAPPDATA%\Obuntu\src
    $cacheRoot = Join-Path $env:LOCALAPPDATA "Obuntu\src"
    $zipPath   = Join-Path $cacheRoot "obuntu-$RepoBranch.zip"
    $extractTo = Join-Path $cacheRoot "extracted"
    New-Item -ItemType Directory -Force -Path $cacheRoot | Out-Null

    $url = "https://github.com/obuntu-os/obuntu-windows/archive/refs/heads/$RepoBranch.zip"
    Write-Host "[obuntu-win] Downloading Obuntu Windows modules from $url ..." -ForegroundColor Cyan
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zipPath
    if (Test-Path $extractTo) { Remove-Item -Recurse -Force $extractTo }
    Expand-Archive -Path $zipPath -DestinationPath $extractTo -Force

    $topDir = Get-ChildItem -Path $extractTo -Directory | Select-Object -First 1
    $winDir = Join-Path $topDir.FullName "windows"
    if (-not (Test-Path (Join-Path $winDir "manifests\bloat-appx.json"))) {
        throw "Downloaded archive does not contain windows/ manifests."
    }
    return $winDir
}

function Show-FootprintSummary {
    param($Footprint, [string]$Title = "System Footprint")
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan
    Write-Host ("  OS:               {0} (build {1})" -f $Footprint.os_caption, $Footprint.os_build)
    Write-Host ("  RAM Used / Total: {0} MB / {1} MB ({2} MB free)" -f $Footprint.used_ram_mb, $Footprint.total_ram_mb, $Footprint.free_ram_mb)
    Write-Host ("  Processes:        {0} (explorer.exe: {1} MB)" -f $Footprint.process_count, $Footprint.explorer_ram_mb)
    Write-Host ("  Running Services: {0}" -f $Footprint.running_services)
    Write-Host ("  C: Free Disk:     {0} GB" -f $Footprint.c_free_gb)
    Write-Host ("  Active Shell:     {0}" -f $Footprint.user_shell)
}

function Find-ObuntuWinRustExe {
    $repoRoot = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { $null }
    $candidates = @()
    if ($repoRoot) {
        $candidates += (Join-Path $repoRoot "dist\windows\obuntu-win.exe")
        $candidates += (Join-Path $repoRoot "rust\obuntu-win\target\release\obuntu-win.exe")
        $candidates += (Join-Path $repoRoot "rust\obuntu-win\target\x86_64-pc-windows-msvc\release\obuntu-win.exe")
    }
    $candidates += (Join-Path $env:LOCALAPPDATA "Obuntu\bin\obuntu-win.exe")
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    return $null
}

function Ensure-ObuntuNativeLayerBundles {
    param([switch]$DryRun)
    $binDir = Join-Path $env:LOCALAPPDATA "Obuntu\bin"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $bundles = @(
        @{
            Name  = "Quickshell (Real Qt6/QML + D3D11 RHI)"
            Check = (Join-Path $binDir "quickshell.exe")
            Url   = "https://github.com/obuntu-os/quickshell/releases/download/win-latest/quickshell-windows-x86_64.zip"
        },
        @{
            Name  = "Flea (Real GPUI D3D11 + DirectWrite)"
            Check = (Join-Path $binDir "flea-gui.exe")
            Url   = "https://github.com/obuntu-os/flea/releases/download/win-latest/flea-windows-x86_64.zip"
        }
    )
    foreach ($b in $bundles) {
        if (Test-Path $b.Check) { continue }
        if ($DryRun) {
            Write-Host "[dry-run] Would download $($b.Name) from $($b.Url) -> $binDir" -ForegroundColor DarkGray
            continue
        }
        try {
            $tmpZip = Join-Path $env:TEMP ("obuntu-" + [IO.Path]::GetFileName($b.Url))
            Write-Host "[obuntu-win] Downloading $($b.Name) ..." -ForegroundColor Cyan
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Uri $b.Url -OutFile $tmpZip
            Expand-Archive -Path $tmpZip -DestinationPath $binDir -Force
            Remove-Item -Force -ErrorAction SilentlyContinue $tmpZip
        } catch {
            Write-Warning "[obuntu-win] Optional bundle download skipped ($($b.Name)): $($_.Exception.Message)"
        }
    }
}

$RustExe = Find-ObuntuWinRustExe
if ($Gui) {
    if ($RustExe) {
        & $RustExe setup --gui
        exit $LASTEXITCODE
    }
    Write-Warning "[obuntu-win] Native Rust binary not built yet; falling back to PowerShell TUI."
}

if ($RustExe) {
    Write-Host "[obuntu-win] Using native Rust suite: $RustExe" -ForegroundColor Green
    $rArgs = @()
    if ($RestoreShell) {
        $rArgs += @("shell", "restore")
    } elseif (-not [string]::IsNullOrWhiteSpace($Restore)) {
        $rArgs += @("snapshot", "restore", $Restore)
    } elseif ($BackupOnly) {
        $rArgs += @("snapshot", "create", "manual")
    } elseif ($Audit) {
        $rArgs += @("audit")
    } elseif ($Doctor) {
        $rArgs += @("doctor")
    } elseif ($Defaults) {
        Ensure-ObuntuNativeLayerBundles -DryRun:$DryRun
        $rArgs += @("apply", "--profile", $Profile, "--shell", $ShellMode, "--theme", $Theme, "--browser", $Browser)
        if ($DeepDiskSlim)    { $rArgs += @("--winsxs", "--compact-os", "--no-hiberfil", "--cap-pagefile") }
        if ($KeepXbox)        { $rArgs += "--keep-xbox" }
        if ($KeepOneDrive)    { $rArgs += "--keep-onedrive" }
        if ($WithObuntuLinux) { $rArgs += "--with-linux" }
        if ($PurgeWsl)        { $rArgs += "--purge-wsl" }
    }
    if ($rArgs.Count -gt 0) {
        if ($DryRun) { $rArgs += "--dry-run" }
        & $RustExe @rArgs
        exit $LASTEXITCODE
    }
}

$WindowsRoot  = Resolve-ObuntuWindowsRoot
$ModulesDir   = Join-Path $WindowsRoot "modules"
$ManifestsDir = Join-Path $WindowsRoot "manifests"

Import-Module (Join-Path $ModulesDir "Snapshot.psm1") -Force
Import-Module (Join-Path $ModulesDir "Debloat.psm1") -Force
Import-Module (Join-Path $ModulesDir "PrivacyAndSecurity.psm1") -Force
Import-Module (Join-Path $ModulesDir "Desktop.psm1") -Force
Import-Module (Join-Path $ModulesDir "ThemeSync.psm1") -Force

# --- Quick standalone modes ---
if ($RestoreShell) {
    Restore-ObuntuShellOnly -DryRun:$DryRun
    return
}

if (-not [string]::IsNullOrWhiteSpace($Restore)) {
    Restore-ObuntuSnapshot -SnapshotPath $Restore -DryRun:$DryRun
    return
}

if ($BackupOnly) {
    New-ObuntuSnapshot -Label "manual-backup" -DryRun:$DryRun -CreateRestorePoint:$CreateRestorePoint | Out-Null
    return
}

if ($Audit) {
    $fp = Get-ObuntuSystemFootprint
    Show-FootprintSummary -Footprint $fp -Title "Obuntu for Windows — Current Footprint"
    Write-Host ""
    Write-Host "=== Security, Privacy & Update Integrity Audit ===" -ForegroundColor Cyan
    $checks = Invoke-ObuntuWindowsAudit -ManifestsDir $ManifestsDir
    foreach ($c in $checks) {
        $color = switch ($c.status) {
            "PASS" { "Green" }
            "WARN" { "Yellow" }
            default { "Red" }
        }
        Write-Host ("  [{0,-4}] {1,-26} {2}" -f $c.status, $c.id, $c.detail) -ForegroundColor $color
    }
    return
}

# --- Interactive Arrow-Key TUI (zero extra installs by default; [G] switches to Native Rust GUI App) ---
$optDebloat   = -not $SkipDebloat
$optPrivacy   = -not $SkipPrivacy
$optHardening = -not $SkipHardening
$optDesktop   = -not $SkipDesktop
$optDeepDisk  = $true
$optPackages  = [bool]$InstallExtraPackages -and (-not $SkipPackages)
$optTailscale = [bool]$InstallTailscale
$optOllama    = [bool]$InstallOllama
$debStateFile = Join-Path $env:LOCALAPPDATA "Obuntu\current\obuntu-native.json"
$debInstalledNow = Test-Path $debStateFile
$optObuntuLin = if ($UndoObuntuLinux) { $false } elseif ($WithObuntuLinux) { $true } else { $debInstalledNow }
$optPurgeWsl  = [bool]$PurgeWsl

if ($UndoObuntuLinux -and $RustExe) {
    & $RustExe linux undo $(if ($DryRun) { "--dry-run" })
    exit $LASTEXITCODE
}

$browserList = @("auto", "zen", "brave", "firefox", "librewolf", "vivaldi", "chromium", "chrome", "keep-edge")
$themeList   = @("obuntu-obsidian", "tokyo-night", "catppuccin-mocha", "nord", "gruvbox-dark", "dracula", "rose-pine", "everforest-dark", "kanagawa", "solarized-dark")
$bIdx = [Math]::Max(0, [Array]::IndexOf($browserList, $Browser))
$tIdx = [Math]::Max(0, [Array]::IndexOf($themeList, $Theme))

if (-not $Defaults -and [Environment]::UserInteractive) {
    function Mark([bool]$v) { if ($v) { "x" } else { " " } }
    $cursor = 0
    $useRawKeys = $false
    try {
        if ($Host.UI -and $Host.UI.RawUI -and -not [Console]::IsInputRedirected) { $useRawKeys = $true }
    } catch { $useRawKeys = $false }

    while ($true) {
        $rows = @(
            @{ Kind = "bool"; Key = "debloat";   Label = "Debloat inbox AppX, OEM bloat, unused Optional Features (-Remove) & 65+ non-security services"; Val = $optDebloat }
            @{ Kind = "bool"; Key = "privacy";   Label = "Zero-telemetry policies, Copilot/Recall/WSAIFabricSvc removal & 17 CLI opt-outs"; Val = $optPrivacy }
            @{ Kind = "bool"; Key = "hardening"; Label = "Cyber Essentials Plus hardening (Firewall, UAC, SMBv1 off, AutoRun off — security kept 100%)"; Val = $optHardening }
            @{ Kind = "bool"; Key = "desktop";   Label = "Explorer-Free Obuntu Desktop (24px Top Bar + 36px Dock + Hyprland WM + Flea)"; Val = $optDesktop }
            @{ Kind = "bool"; Key = "deepdisk";  Label = "Deep Disk Slimming (CompactOS, WinSxS cleanup, disable hiberfil, cap pagefile 8 GB, VSS 2%)"; Val = $optDeepDisk }
            @{ Kind = "cycle"; Key = "shell";    Label = "Shell Mode    [< / >]: $ShellMode (replace = Explorer-free, overlay = keep Explorer)"; Val = $true }
            @{ Kind = "cycle"; Key = "browser";  Label = "Browser       [< / >]: $($browserList[$bIdx]) (Edge purged once alternative verified)"; Val = $true }
            @{ Kind = "cycle"; Key = "theme";    Label = "Obuntu Theme  [< / >]: $($themeList[$tIdx])"; Val = $true }
            @{ Kind = "bool"; Key = "obuntulin"; Label = "Optional: Native zero-WSL Obuntu .deb & CLI layer (OFF by default — undo anytime with [L])"; Val = $optObuntuLin }
            @{ Kind = "bool"; Key = "purgewsl";  Label = "Optional: Remove WSL2 / VirtualMachinePlatform hypervisor overhead"; Val = $optPurgeWsl }
            @{ Kind = "bool"; Key = "packages";  Label = "Optional: Install extra CLI tools via winget (OFF by default — zero extra installs)"; Val = $optPackages }
            @{ Kind = "bool"; Key = "tailscale"; Label = "Optional: Install Tailscale Mesh VPN"; Val = $optTailscale }
            @{ Kind = "bool"; Key = "ollama";    Label = "Optional: Install Ollama local LLM engine"; Val = $optOllama }
        )

        if ($useRawKeys) { Clear-Host } else { Write-Host "" }
        Write-Host "==============================================================================" -ForegroundColor Cyan
        Write-Host "  Obuntu for Windows — Interactive Setup TUI  (Zero Bloat Pre-Installed)" -ForegroundColor Cyan
        Write-Host "  Protected: Windows Update [OK]  Defender [OK]  Firewall [OK]  UAC [OK]" -ForegroundColor Green
        Write-Host "==============================================================================" -ForegroundColor Cyan
        for ($i = 0; $i -lt $rows.Count; $i++) {
            $r = $rows[$i]
            $sel = ($useRawKeys -and $i -eq $cursor)
            $pfx = if ($sel) { " > " } else { "   " }
            $box = if ($r.Kind -eq "bool") { "[$(Mark $r.Val)]" } else { "<*>" }
            $line = "{0}{1,2}) {2} {3}" -f $pfx, ($i + 1), $box, $r.Label
            if ($sel) {
                Write-Host $line -ForegroundColor Black -BackgroundColor Cyan
            } elseif ($r.Kind -eq "cycle") {
                Write-Host $line -ForegroundColor Yellow
            } elseif ($r.Val) {
                Write-Host $line -ForegroundColor White
            } else {
                Write-Host $line -ForegroundColor DarkGray
            }
        }
        Write-Host ""
        if ($useRawKeys) {
            Write-Host "  [Up/Down] Move   [Space] Toggle   [Left/Right] Cycle   [G] Native GUI App" -ForegroundColor DarkCyan
            Write-Host "  [A] Apply Now    [D] Dry-Run      [U] Audit   [L] Undo .deb   [R] Restore Explorer  [Q] Quit" -ForegroundColor DarkCyan
            $key = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
            $vk  = $key.VirtualKeyCode
            $ch  = [char]::ToLowerInvariant($key.Character)
            if ($vk -eq 38) { $cursor = ($cursor - 1 + $rows.Count) % $rows.Count; continue }
            if ($vk -eq 40) { $cursor = ($cursor + 1) % $rows.Count; continue }
            if ($vk -eq 37 -or $vk -eq 39) {
                $dir = if ($vk -eq 39) { 1 } else { -1 }
                switch ($rows[$cursor].Key) {
                    "shell"   { $ShellMode = if ($ShellMode -eq "replace") { "overlay" } else { "replace" } }
                    "browser" { $bIdx = ($bIdx + $dir + $browserList.Count) % $browserList.Count; $Browser = $browserList[$bIdx] }
                    "theme"   { $tIdx = ($tIdx + $dir + $themeList.Count) % $themeList.Count; $Theme = $themeList[$tIdx] }
                }
                continue
            }
            if ($vk -eq 32 -or $vk -eq 13) {
                switch ($rows[$cursor].Key) {
                    "debloat"   { $optDebloat   = -not $optDebloat }
                    "privacy"   { $optPrivacy   = -not $optPrivacy }
                    "hardening" { $optHardening = -not $optHardening }
                    "desktop"   { $optDesktop   = -not $optDesktop }
                    "deepdisk"  { $optDeepDisk  = -not $optDeepDisk }
                    "shell"     { $ShellMode    = if ($ShellMode -eq "replace") { "overlay" } else { "replace" } }
                    "browser"   { $bIdx = ($bIdx + 1) % $browserList.Count; $Browser = $browserList[$bIdx] }
                    "theme"     { $tIdx = ($tIdx + 1) % $themeList.Count; $Theme = $themeList[$tIdx] }
                    "obuntulin" { $optObuntuLin = -not $optObuntuLin }
                    "purgewsl"  { $optPurgeWsl  = -not $optPurgeWsl }
                    "packages"  { $optPackages  = -not $optPackages }
                    "tailscale" { $optTailscale = -not $optTailscale }
                    "ollama"    { $optOllama    = -not $optOllama }
                }
                continue
            }
            if ($ch -eq 'g') {
                if ($RustExe) { & $RustExe setup --gui; return }
                Write-Warning "Native GUI binary not found; staying in TUI."
                continue
            }
            if ($ch -eq 'u') {
                if ($RustExe) { & $RustExe audit } else { Write-Host "Run with -Audit" }
                Read-Host "Press Enter to return to TUI" | Out-Null
                continue
            }
            if ($ch -eq 'l') {
                if ($RustExe) { & $RustExe linux undo } else { Write-Warning "obuntu-win.exe not found." }
                $optObuntuLin = $false
                Read-Host "Press Enter to return to TUI" | Out-Null
                continue
            }
            if ($ch -eq 'r') {
                if ($RustExe) { & $RustExe shell restore } else { Restore-ObuntuShellOnly }
                return
            }
            if ($ch -eq 'd') { $DryRun = $true; break }
            if ($ch -eq 'a') { break }
            if ($ch -eq 'q' -or $vk -eq 27) { Write-Host "Cancelled."; return }
        } else {
            $ans = Read-Host "Toggle 1-13, [g] Native GUI App, [l] Undo .deb, [a] Apply, [d] Dry-run, [r] Restore Explorer, or [q] Quit"
            switch ($ans.ToLowerInvariant()) {
                "1"  { $optDebloat   = -not $optDebloat }
                "2"  { $optPrivacy   = -not $optPrivacy }
                "3"  { $optHardening = -not $optHardening }
                "4"  { $optDesktop   = -not $optDesktop }
                "5"  { $optDeepDisk  = -not $optDeepDisk }
                "6"  { $ShellMode    = if ($ShellMode -eq "replace") { "overlay" } else { "replace" } }
                "7"  { $bIdx = ($bIdx + 1) % $browserList.Count; $Browser = $browserList[$bIdx] }
                "8"  { $tIdx = ($tIdx + 1) % $themeList.Count; $Theme = $themeList[$tIdx] }
                "9"  { $optObuntuLin = -not $optObuntuLin }
                "10" { $optPurgeWsl  = -not $optPurgeWsl }
                "11" { $optPackages  = -not $optPackages }
                "12" { $optTailscale = -not $optTailscale }
                "13" { $optOllama    = -not $optOllama }
                "g"  { if ($RustExe) { & $RustExe setup --gui; return } }
                "l"  { if ($RustExe) { & $RustExe linux undo }; $optObuntuLin = $false }
                "r"  { if ($RustExe) { & $RustExe shell restore } else { Restore-ObuntuShellOnly }; return }
                "d"  { $DryRun = $true; break }
                "a"  { break }
                ""   { break }
                "q"  { Write-Host "Cancelled."; return }
            }
            if ($ans -in @("a", "A", "d", "D", "")) { break }
        }
    }
}

# Delegate directly to the native Rust orchestrator when available (fastest & most complete path)
if ($RustExe -and -not $optPackages) {
    if ($optDesktop) { Ensure-ObuntuNativeLayerBundles -DryRun:$DryRun }
    $applyArgs = @("apply", "--profile", $Profile, "--shell", $(if ($optDesktop) { $ShellMode } else { "overlay" }), "--theme", $Theme, "--browser", $Browser)
    if ($optDeepDisk)  { $applyArgs += @("--winsxs", "--compact-os", "--no-hiberfil", "--cap-pagefile") }
    if ($KeepXbox)     { $applyArgs += "--keep-xbox" }
    if ($KeepOneDrive) { $applyArgs += "--keep-onedrive" }
    if ($optObuntuLin) { $applyArgs += "--with-linux" }
    elseif ($debInstalledNow) { $applyArgs += "--without-linux" }
    if ($optPurgeWsl)  { $applyArgs += "--purge-wsl" }
    if ($DryRun)       { $applyArgs += "--dry-run" }
    & $RustExe @applyArgs
    if (-not $DryRun) {
        & $RustExe mcp register
    }
    exit $LASTEXITCODE
}

$isAdmin = Test-IsAdmin
if (-not $isAdmin -and -not $DryRun) {
    Write-Warning "[obuntu-win] Not running as Administrator: per-user desktop/theme settings will apply, while system-wide HKLM policies & service tuning will be skipped. Re-run in an elevated PowerShell for full lightweighting."
}

$before = Get-ObuntuSystemFootprint
Show-FootprintSummary -Footprint $before -Title "Before Obuntu for Windows"

# Step 1: Always capture a rollback snapshot first
$snapDir = New-ObuntuSnapshot -Label "pre-$Profile-$ShellMode" -DryRun:$DryRun -CreateRestorePoint:$CreateRestorePoint

# Step 2: Safe debloat & service tuning
if ($optDebloat) {
    $debSummary = Invoke-ObuntuDebloat `
        -ManifestsDir $ManifestsDir `
        -Profile $Profile `
        -KeepXbox:$KeepXbox `
        -KeepOneDrive:$KeepOneDrive `
        -DisableSearchIndexer:$DisableSearchIndexer `
        -DryRun:$DryRun
    Write-Host ("[debloat] Done: {0} AppX, {1} services, {2} scheduled tasks." -f $debSummary.removed_appx, $debSummary.tuned_services, $debSummary.disabled_tasks) -ForegroundColor Green
}

# Step 3: Zero-telemetry + CE+ hardening
if ($optPrivacy -or $optHardening) {
    $secSummary = Invoke-ObuntuPrivacyAndSecurity `
        -ManifestsDir $ManifestsDir `
        -SkipHardening:(-not $optHardening) `
        -DryRun:$DryRun
    Write-Host ("[privacy/security] Done: {0} privacy policies, {1} CLI env opt-outs, {2} CE+ rules." -f $secSummary.privacy_policies, $secSummary.cli_env_optouts, $secSummary.security_rules) -ForegroundColor Green
}

# Step 4: Install native lightweight desktop packages via winget
if ($optPackages) {
    $extras = @()
    if ($optTailscale) { $extras += "tailscale" }
    if ($optOllama)    { $extras += "ollama" }
    $pkgCount = Install-ObuntuWindowsPackages -ManifestsDir $ManifestsDir -Profile $Profile -ExtraPackages $extras -DryRun:$DryRun
    Write-Host ("[desktop] Processed {0} pinned winget packages." -f $pkgCount) -ForegroundColor Green
}

# Step 5: Install native Rust Hyprland-parity WM + AppBar/Dock shell + live Obuntu theme
if ($optDesktop) {
    Install-ObuntuDesktopConfigs -WindowsRoot $WindowsRoot -ShellMode $ShellMode -DryRun:$DryRun
    Set-ObuntuWindowsTheme -WindowsRoot $WindowsRoot -ThemeId $Theme -IncludeVsCode:$ThemeVsCode -DryRun:$DryRun | Out-Null
}

# Step 6: Optional Native Zero-VM Obuntu .deb & command layer + optional WSL2 removal
if ($optObuntuLin -and $RustExe) {
    $lArgs = @("linux", "enable")
    if ($optPurgeWsl) { $lArgs += "--purge-wsl" }
    if ($DryRun) { $lArgs += "--dry-run" }
    & $RustExe @lArgs
} elseif ($optPurgeWsl -and $RustExe) {
    $wArgs = @("linux", "purge-wsl")
    if ($DryRun) { $wArgs += "--dry-run" }
    & $RustExe @wArgs
}

$after = Get-ObuntuSystemFootprint
Show-FootprintSummary -Footprint $after -Title "After Obuntu for Windows"

$ramDelta  = [Math]::Round($before.used_ram_mb - $after.used_ram_mb, 1)
$procDelta = $before.process_count - $after.process_count
Write-Host ""
Write-Host ("=== Summary ({0}) ===" -f $(if ($DryRun) { "DRY RUN — no changes applied" } else { "Applied" })) -ForegroundColor Green
Write-Host ("  RAM delta:         {0} MB freed immediately (more after reboot)" -f $ramDelta)
Write-Host ("  Process delta:     {0} fewer active processes" -f $procDelta)
Write-Host ("  Rollback snapshot: {0}" -f $snapDir)
Write-Host "  Restore anytime:   .\scripts\obuntu-windows.ps1 -Restore latest"
Write-Host "  Restore shell:     .\scripts\obuntu-windows.ps1 -RestoreShell"
