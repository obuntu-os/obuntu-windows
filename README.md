# Obuntu for Windows

**Genuine Windows 10/11 underneath. Zero `explorer.exe`, zero WebView2, zero .NET, zero WSL2 VM bloat — pure native Rust Obuntu desktop, Flea 0.6.0, Hyprland-parity WM, and zero-VM Obuntu native layer on top.**

Canonical themes, CLI/SDK privacy opt-outs, Hyprland configs, Quickshell UI tokens, and Flea plugins are **pulled directly from [`obuntu-os/obuntu`](https://github.com/obuntu-os/obuntu)** via [`scripts/sync-from-obuntu.py`](scripts/sync-from-obuntu.py), keeping Windows and Linux Obuntu 1:1 in lockstep.

## Highlights

- **Exact Obuntu Linux UI/UX & Customization Config Parity (`~/.config/...`)**:
  - **24px Flush Obsidian Top Bar** (`TopBar.qml` parity) + **36px Monochrome Vector Command Dock** (`Dock.qml` parity) hot-reloading `~/.config/obuntu/{bar,dock,dock-settings,appearance}.json` & `current/shell.json`
  - **Hyprland-Parity Win32/DWM Tiling WM** parsing real `~/.config/hypr/hyprland.conf`, `user.conf`, `windowrules.conf`, and `bindings.conf` (`Alt+Shift+R` live reload)
  - **Flea 0.6.0 File Manager & Plugin Protocol v1** (`obuntu-win-files.exe` / `flea`) reading flat `~/.config/flea/colors.toml`, `config.toml`, `tags.json`, and `~/.config/flea/plugins/<id>/manifest.json` (`rail-section` & `menu-action` JSON-lines stdio, List/Grid/Miller Columns/Dual-Pane, Tabs, Breadcrumbs, Shelf, inline GDI+ Quick Look)
  - **Portable Plugins**: Auto-discovers `~/.config/quickshell/obuntu/plugins/` (both `plugin.json` and `shell.qml` fallback)
- **Explorer-Free RAM & Disk Stripping (Zero Security Compromises)**:
  - Self-healing Task Scheduler watchdog (`ObuntuWinShellWatchdog`), close-protected Top Bar & Dock, instant rollback (`obuntu-win shell restore` / `snapshot restore latest`)
  - Browser selector (`zen`, `brave`, `firefox`, `librewolf`, `vivaldi`, `chromium`, `chrome`) + safe Microsoft Edge & IE11 removal once an alternative browser is verified
  - Windows Update (`wuauserv`/`UsoSvc`/`TrustedInstaller`), Windows Defender (`WinDefend`/`SecHealthUI`), Firewall (`mpssvc`), UAC (`EnableLUA=1`), BitLocker (`BDESVC`), and Secure Boot remain **100% intact**
- **AI Control, 19-Tool Local MCP & Complete Windows AI Removal**:
  - Strips Windows built-in AI (22 HKCU/HKLM policies + Copilot, Recall, Click to Do, Paint/Notepad AI, AIFabric)
  - Opt-in local stdio JSON-RPC 2.0 MCP server (`obuntu-win mcp --computer`), PII redactor, mouse-yank override, and `obuntu-win ai diagnose`
- **Optional Zero-VM Obuntu Native Layer (Like WSL Should Have Been)**:
  - Enable once with `obuntu-win linux enable` (or interactive setup option `9)`): **0 MB `vmmemWSL`**, no Hyper-V VM, direct NTFS & `127.0.0.1` localhost, instant startup
  - Native `obuntu` POSIX shell + 37 command shims (`obuntu`, `bash`, `sh`, `apt`, `dpkg`, `sudo`, `systemctl`, `journalctl`, `ls`, `grep`, `free`, `df`, `uname`, `flea`, `obuntu-*`) + native Rust `.deb` package engine + optional `obuntu-win linux purge-wsl`
- **Zero Windows ISO Redistribution**: Local BYO-ISO slimmer in [`windows/scripts/build-slim-iso.ps1`](windows/scripts/build-slim-iso.ps1).

## Quick Start

```powershell
# Interactive setup (defaults pre-selected; optional zero-VM Obuntu layer is toggle 9)
.\scripts\obuntu-windows.ps1

# Or directly with the native Rust CLI:
.\dist\windows\obuntu-win.exe doctor
.\dist\windows\obuntu-win.exe apply --profile workstation --shell replace --theme obuntu-obsidian --browser auto
.\dist\windows\obuntu-win.exe linux enable          # Optional: enable zero-VM native Obuntu shell & commands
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
