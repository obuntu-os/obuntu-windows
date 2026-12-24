# Obuntu for Windows

**Genuine Windows 10/11 underneath. Zero `explorer.exe`, zero WebView2, zero .NET, zero WSL2 VM bloat — running the real Obuntu QML desktop (`quickshell.exe`), real GPU-accelerated GPUI Flea (`flea-gui.exe`), Hyprland-parity WM (`obuntu-win-wm.exe`), and pure native Rust Windows subsystem replacements on top.**

Canonical themes, CLI/SDK privacy opt-outs, Hyprland configs, **all 72 real Obuntu Quickshell `.qml` files**, and Flea plugins are **pulled directly from [`obuntu-os/obuntu`](https://github.com/obuntu-os/obuntu)** via [`scripts/sync-from-obuntu.py`](scripts/sync-from-obuntu.py), keeping Windows and Linux Obuntu 1:1 in lockstep.

## Multi-Repo Native Platform Layers (Zero Separate UIs)

| Component | Repository & Branch | What Runs on Windows |
|---|---|---|
| **Real Quickshell (All 72 `.qml` Files)** | [`obuntu-os/quickshell`](https://github.com/obuntu-os/quickshell/pull/1) (`feat/windows-layer`) | Native Windows Qt6/QML (`quickshell.exe` + `qs.exe`, Direct3D 11 RHI + Win32 AppBar + `Quickshell.Hyprland` IPC) running Obuntu's exact `shell.qml`, `TopBar.qml`, `Dock.qml`, `SecurityCenter.qml`, `QuickPanel.qml`, `NotifyCenter.qml`, `Late.qml`, `center.qml`, `setup-gui.qml`, and `~/.config/quickshell/obuntu/plugins/*/shell.qml`. |
| **Real GPUI Flea 0.6.0** | [`obuntu-os/flea`](https://github.com/obuntu-os/flea/pull/1) (`feat/windows-layer`) + [`obuntu-os/gpui-omarchy`](https://github.com/obuntu-os/gpui-omarchy) (`feat/windows-platform`) | 100% real GPU-accelerated GPUI `flea-gui.exe` (Direct3D 11 + DirectWrite) + native Windows `flea.exe --backend` (live recursive NTFS folder sizes, Recycle Bin, `ShellExecuteW`, Plugin Protocol v1, official `obuntu.tailscale` / `obuntu.android` / `obuntu.appimage` plugins). |
| **Hyprland WM, Rust Subsystems & Extreme Slimming** | [`obuntu-os/obuntu-windows`](https://github.com/obuntu-os/obuntu-windows) (`main`) | Native Rust `obuntu-win.exe`, `obuntu-win-wm.exe`, `obuntu-win-shell.exe`, `obuntu-win-files.exe` (Phases 1–6 + Rebootless Patching + 63 QML/Linux command shims). |

## Highlights

- **Real Obuntu QML Desktop & Hyprland Config Parity (`~/.config/...`)**:
  - Supervisor launches real **`quickshell.exe -p %LOCALAPPDATA%\Obuntu\quickshell\shell.qml`** alongside `--wallpaper` (`hyprpaper` twin with all 12 official Obuntu wallpapers, zero desktop icons, and `Inter` / `JetBrains Mono` / `Symbols Nerd Font Mono` fonts) and UIPI-free **`obuntu-win-wm.exe`** (`-RunLevel Highest` watchdog).
  - **63 Zero-VM Native Shims** (`wpctl`, `brightnessctl`, `nmcli`, `wl-copy`/`wl-paste`, `xdg-open`, `notify-send`, `obuntu-security`, `obuntu-secureboot`, `obuntu-malware`, `obuntu-netinfo`, `obuntu-display`, `obuntu-window`, `obuntu-dock`, `obuntu-theme-set`, `hyprctl`, `qs`, `quickshell`, `flea`, `apt`, `dpkg`, `systemctl`, ...) drive all 72 Obuntu `.qml` files at sub-2ms latency via direct Win32/COM APIs.
- **Extreme Security-Safe RAM (< 3 GB OS Baseline), Process & Disk Slimming (`obuntu-win slim`)**:
  - Consolidates `svchost.exe` (`SvcHostSplitThresholdInKB`), disables `MMAgent` (`Memory Compression` / `PageCombining` / `ApplicationPreLaunch`) per-flag, flushes OS standby page lists via native NTDLL `NtSetSystemInformation(SystemMemoryListInformation)`, tunes kernel memory management (`DisablePagingExecutive=0`, `LargeSystemCache=0`, `EnablePrefetcher=0`, `EnableTransparency=0`), strips 65+ non-security services, 11 per-user `*UserSvc` templates, 57 bloat scheduled tasks, 11 telemetry ETW AutoLoggers, superseded OEM DriverStore packages (`--prune-drivers`), and optionally runs `DISM /StartComponentCleanup`, `CompactOS`, `powercfg /h off`, and `pagefile.sys` cap.
  - **Native Rust Subsystem Replacements (Phases 1–6 + Rebootless Patching)**:
    - AVX2/SSE4.2 SIMD NTFS MFT/USN indexer (`obuntu-win index` / `search`, replaces `WSearch`)
    - RAM-only 25-item clipboard ring (`obuntu-win clip`, replaces `cbdhsvc`) & local notify pipe (`obuntu-win notify`, replaces `WpnService`)
    - Sub-2ms Win32 Core Audio COM (`obuntu-win sys audio|power|network`), `bloat-audit`, `startup`, `logs`, `display` (Kelvin Night Light), `netstat`, `storage` (SSE4.2 CRC32C dupes), `service`, `hw`, `devices` (safe Win32 USB eject), `env`, `tasks`, `firewall`, `apps`, and `update|patch` (rebootless patching & zero-drop hot-reload).
  - **Hard Security Invariants 100% Intact**: Windows Update (`wuauserv`/`UsoSvc`/`DoSvc`/`TrustedInstaller`), Microsoft Defender (`WinDefend`/`SecHealthUI`), Firewall (`mpssvc`/`BFE`), UAC (`EnableLUA=1`/`Appinfo`), Windows Hello (`WbioSrvc`), BitLocker (`BDESVC`), Secure Boot, `EdgeWebView`, and rollback snapshots.
- **AI Control, 19-Tool Local MCP & Complete Windows AI Removal**:
  - Strips Windows built-in AI (22 HKCU/HKLM policies + Copilot, Recall, Click to Do, Paint/Notepad AI, AIFabric); provides opt-in local stdio JSON-RPC 2.0 MCP server (`obuntu-win mcp --computer`), PII redactor, mouse-yank override, and `obuntu-win ai diagnose`.
- **Zero Windows ISO Redistribution**: Local BYO-ISO slimmer in [`windows/scripts/build-slim-iso.ps1`](windows/scripts/build-slim-iso.ps1).

## Quick Start — Native GUI Setup App OR PowerShell Arrow-Key TUI

```powershell
# Option A: Interactive PowerShell Arrow-Key TUI (auto-fetches real Quickshell + GPUI Flea bundles; [G] switches to Native GUI App)
.\scripts\obuntu-windows.ps1

# Option B: Unattended Explorer-Free Apply with Real Quickshell + Real GPUI Flea
.\scripts\obuntu-windows.ps1 -Defaults -Profile workstation -ShellMode replace -Theme obuntu-obsidian -Browser auto -DeepDiskSlim

# Option C: Direct Rust CLI
.\dist\windows\obuntu-win.exe doctor
.\dist\windows\obuntu-win.exe slim --no-hiberfil --cap-pagefile 8192 --prune-drivers
.\dist\windows\obuntu-win.exe bloat-audit
.\dist\windows\obuntu-win.exe update --check
.\dist\windows\obuntu-win.exe linux enable
```

See [docs/OBUNTU-WINDOWS.md](docs/OBUNTU-WINDOWS.md), [docs/RUST-SUBSYSTEMS-AND-EXTREME-SLIM-PLAN.md](docs/RUST-SUBSYSTEMS-AND-EXTREME-SLIM-PLAN.md), and [docs/REBOOTLESS-PATCHING.md](docs/REBOOTLESS-PATCHING.md) for full details.
