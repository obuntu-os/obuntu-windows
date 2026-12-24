# Obuntu for Windows

**Genuine Windows 10/11 underneath. Zero `explorer.exe`, zero WebView2, zero .NET, zero WSL2 VM bloat — pure native Rust Obuntu desktop, Flea 0.6.0, Hyprland-parity WM, and zero-VM Obuntu native layer on top.**

Canonical themes, CLI/SDK privacy opt-outs, Hyprland configs, Quickshell UI tokens, and Flea plugins are **pulled directly from [`obuntu-os/obuntu`](https://github.com/obuntu-os/obuntu)** via [`scripts/sync-from-obuntu.py`](scripts/sync-from-obuntu.py), keeping Windows and Linux Obuntu 1:1 in lockstep.

## Highlights

- **Exact Obuntu Linux UI/UX & Customization Config Parity (`~/.config/...`)**:
  - **24px Flush Obsidian Top Bar** (`TopBar.qml` parity), **36px Monochrome Vector Command Dock** (`Dock.qml` parity with real Win32 `HICON` app icons), and **Native Obuntu Wallpaper Surface** (`--wallpaper` `hyprpaper` twin with all 12 official Obuntu wallpapers, zero desktop icons, and `Inter` / `JetBrains Mono` / `Symbols Nerd Font Mono` fonts) hot-reloading `~/.config/obuntu/{bar,dock,dock-settings,appearance}.json` & `current/shell.json`
  - **Hyprland-Parity Win32/DWM Tiling WM** running UIPI-free (`-RunLevel Highest` watchdog) so even elevated Admin windows tile cleanly, parsing real `~/.config/hypr/hyprland.conf`, `user.conf`, `windowrules.conf`, and `bindings.conf` (`Alt+Shift+R` live reload), with `special:minimized` hiding (zero Win95 bottom-left stub!) and **Obuntu Print Screen Snipping** (`Print` region `--snip`, `Shift+Print` full screen, `Ctrl+Print` active window -> clipboard + `Pictures\Screenshots\obuntu-*.bmp`)
  - **Flea 0.6.0 Native Windows Layer ([`obuntu-os/flea` `feat/windows-layer`](https://github.com/obuntu-os/flea/tree/feat/windows-layer))**: Builds official `flea.exe` + `flea-gui.exe` directly from the Flea fork (`crates/flea-windows/` + `packaging/windows/`, embedding canonical `keys.toml` and `i18n/en/flea.json`, with live async recursive folder sizes, `Modified` column, and Obuntu typography), automatically preferred by the Dock, WM (`Alt+E`), `flea` shim, and directory handler (with built-in `obuntu-win-files.exe` fallback). Reads flat `~/.config/flea/colors.toml`, `config.toml`, `tags.json`, and `~/.config/flea/plugins/<id>/manifest.json` (Plugin Protocol v1 `rail-section` & `menu-action`).
  - **Portable Plugins**: Auto-discovers `~/.config/quickshell/obuntu/plugins/` (both `plugin.json` and `shell.qml` fallback)
- **Extreme Security-Safe RAM, Process & Disk Slimming (`obuntu-win slim`)**:
  - Consolidates `svchost.exe` process sprawl (`SvcHostSplitThresholdInKB` -> collapses ~90 `svchost` down to ~20), disables `MMAgent` (`Memory Compression` / pre-launch waste), strips 48+ non-security Windows services + 11 per-user `*UserSvc` templates + 18 OEM telemetry daemons, disables DWM transparency/animations + NTFS LastAccess writes, sweeps unused Optional Capabilities, and optionally runs `DISM /StartComponentCleanup`, official Microsoft `CompactOS` (`compact /CompactOS:always`), and `powercfg /h off` (`--no-hiberfil`)
  - Self-healing Task Scheduler watchdog (`ObuntuWinShellWatchdog`), close-protected Top Bar & Dock, instant rollback (`obuntu-win shell restore` / `snapshot restore latest`)
  - Browser selector (`zen`, `brave`, `firefox`, `librewolf`, `vivaldi`, `chromium`, `chrome`) + safe Microsoft Edge & IE11 removal once an alternative browser is verified
  - Windows Update (`wuauserv`/`UsoSvc`/`DoSvc`/`TrustedInstaller`), Windows Defender (`WinDefend`/`SecHealthUI`), Firewall (`mpssvc`/`BFE`), UAC (`EnableLUA=1`/`Appinfo`), Windows Hello (`WbioSrvc`), BitLocker (`BDESVC`), and Secure Boot remain **100% intact**
- **AI Control, 19-Tool Local MCP & Complete Windows AI Removal**:
  - Strips Windows built-in AI (22 HKCU/HKLM policies + Copilot, Recall, Click to Do, Paint/Notepad AI, AIFabric)
  - Opt-in local stdio JSON-RPC 2.0 MCP server (`obuntu-win mcp --computer`), PII redactor, mouse-yank override, and `obuntu-win ai diagnose`
- **Optional Zero-VM Obuntu Native Layer (Like WSL Should Have Been)**:
  - Enable once with `obuntu-win linux enable` (or interactive setup option `9)`): **0 MB `vmmemWSL`**, no Hyper-V VM, direct NTFS & `127.0.0.1` localhost, instant startup
  - Native `obuntu` POSIX shell + 37 command shims (`obuntu`, `bash`, `sh`, `apt`, `dpkg`, `sudo`, `systemctl`, `journalctl`, `ls`, `grep`, `free`, `df`, `uname`, `flea`, `obuntu-*`) + native Rust `.deb` package engine + optional `obuntu-win linux purge-wsl`
- **Zero Windows ISO Redistribution**: Local BYO-ISO slimmer in [`windows/scripts/build-slim-iso.ps1`](windows/scripts/build-slim-iso.ps1).

## Quick Start — Native GUI Setup App OR PowerShell Arrow-Key TUI

```powershell
# Option A: Native Rust GUI Setup App (zero WebView2 / zero Electron / zero extra installs)
.\dist\windows\obuntu-win.exe setup
# (or from PowerShell: .\scripts\obuntu-windows.ps1 -Gui)

# Option B: Interactive PowerShell Arrow-Key TUI ([G] switches to Native GUI App anytime)
.\scripts\obuntu-windows.ps1

# Option C: Direct CLI
.\dist\windows\obuntu-win.exe doctor
.\dist\windows\obuntu-win.exe apply --profile workstation --shell replace --theme obuntu-obsidian --browser auto
.\dist\windows\obuntu-win.exe slim --winsxs --compact-os --no-hiberfil --cap-pagefile 8192
.\dist\windows\obuntu-win.exe linux enable                 # Optional: enable zero-VM native Obuntu shell & commands
```

## Syncing Customizations from `obuntu-os/obuntu`

```bash
# Pull latest 27 themes, CLI privacy opt-outs, Hyprland configs, Quickshell tokens & Flea plugins:
python3 scripts/sync-from-obuntu.py

# Or sync from a local checkout:
python3 scripts/sync-from-obuntu.py --obuntu-repo ../obuntu
```

## Building From Source

```bash
# On Linux (cross-compiles all 4 static MSVC PE32+ EXEs into dist/windows/):
./scripts/build-obuntu-windows.sh

# On Windows (native MSVC):
cd rust\obuntu-win
cargo test --workspace
cargo build --release --workspace
```

See [docs/OBUNTU-WINDOWS.md](docs/OBUNTU-WINDOWS.md) and [windows/flea/PORTING-PLAN.md](windows/flea/PORTING-PLAN.md) for full details.
