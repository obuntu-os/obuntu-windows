# Flea File Manager — Native Windows Platform Layer (`obuntu-os/flea` `crates/flea-windows/`)

Upstream **Flea** (`github.com/thisisgm/flea` / fork [`github.com/obuntu-os/flea`](https://github.com/obuntu-os/flea), MIT) is Obuntu's default native Rust file manager (packaged for Obuntu Linux in `packaging/flea-deb`, Fedora in `packaging/flea.spec`, and NixOS in `packaging/nix/`).

We implemented the **official Windows platform layer directly on the `obuntu-os/flea` fork** ([`feat/windows-layer` / PR #1](https://github.com/obuntu-os/flea/pull/1)):
- **`crates/flea-windows/`** — standalone Rust crate producing native MSVC **`flea.exe`** (CLI) and **`flea-gui.exe`** (Win32/DWM/GDI+ GUI) while directly embedding canonical upstream `keys.toml` and `i18n/en/flea.json` via `include_str!`.
- **`packaging/windows/build-windows.ps1`** & **`packaging/windows/install.ps1`** — mirrors Linux distro packaging (`packaging/flea-deb`, `packaging/flea.spec`, `packaging/nix/`, `packaging/install.sh`), producing `dist/windows/{flea.exe,flea-gui.exe,SHA256SUMS,plugins/}`.
- **`.github/workflows/windows.yml`** — CI-verified 100% GREEN on `windows-latest` ([run 51624137985](https://github.com/obuntu-os/flea/actions/runs/51624137985)), verifying canonical `keys.toml` and upstream `examples/plugins/checksums` Plugin Protocol v1 handshake (`hello -> ready`).

**Obuntu for Windows** automatically prefers official `flea-gui.exe` / `flea.exe` in `%LOCALAPPDATA%\Obuntu\bin\` (Dock, WM `Alt+E`, `HKCU\Software\Classes\Directory\shell\open\command`, `obuntu-win open`, and `flea` shim), falling back seamlessly to the bundled `obuntu-win-files.exe` if absent.

## Shipped Windows Native Parity Matrix

| Flea Component | Role | Windows Native Implementation (`obuntu-os/flea` `crates/flea-windows/`) | Status |
|---|---|---|---|
| `flea-gui.exe` (views & navigation) | Tabs (`Ctrl+T`/`Ctrl+W`), Back/Forward/Up, clickable Breadcrumbs, List (`1`), Grid (`2`), Miller Columns (`3`), Dual-Pane (`F3`/`Tab`/`F5`), instant `/` or `Ctrl+F` fuzzy filter, Shelf staging bar (`S`), Color Tags (`Ctrl+1..6`), crisp vector icons | Double-buffered Win32/DWM GUI (`crates/flea-windows/src/win_gui.rs`) + `flea.exe` CLI | **Shipped & CI-Verified** |
| Canonical `keys.toml` & `i18n/en/flea.json` | Single source of truth keybindings & labels | Directly embedded from `obuntu-os/flea` root via `include_str!("../../../keys.toml")` | **Shipped & CI-Verified** |
| Flea Plugin Protocol v1 (`PLUGINS.md`) | `manifest.json` (`schemaVersion: 1`), JSON-lines stdio `protocolVersion: 1` (`hello` -> `ready`, `section` -> `rail-section` sidebar rows, `run` -> `menu-action` context menu items), Settings > Plugins drawer (`Ctrl+,`) | `crates/flea-windows/src/compat.rs` + `flea plugin list|validate|add|enable|disable|remove` (verified with `examples/plugins/checksums`) | **Shipped & CI-Verified** |
| Quick Look & Image Viewer | Inline image thumbnails + text/hex preview (`Space`) + standalone viewer (replaces Windows Photos & Paint) | Dynamic `gdiplus.dll` inline preview + `flea.exe --view <image>` (PNG/JPG/BMP/GIF/TIFF/ICO) | **Shipped & CI-Verified** |
| `flea-udisks` (`udisks2`) | Mounted drives & free disk capacity | Live Win32 `GetLogicalDrives` + `GetDiskFreeSpaceExW` in sidebar | **Shipped & CI-Verified** |
| XDG Trash (`~/.local/share/Trash`) | Safe delete | Windows Recycle Bin (`SHFileOperationW` with `FO_DELETE \| FOF_ALLOWUNDO`) | **Shipped & CI-Verified** |
| `flea-portal` / `FileManager1` | Default folder handler | `HKCU\Software\Classes\Directory\shell\open\command` -> `flea-gui.exe "%1"` (keeping `shell32.dll` / `IFileDialog` intact) | **Shipped & CI-Verified** |
| Config & Theme sync | Exact flat `~/.config/flea/colors.toml` + `config.toml` + `tags.json` | Reads/hot-reloads `~/.config/flea/colors.toml` + `%APPDATA%\flea\colors.toml` | **Shipped & CI-Verified** |
| Network shares (`smb://`) | UNC / SMB share browsing & `rail-section` links | Converts `smb://host/share` to native Windows UNC (`\\host\share`) | **Shipped & CI-Verified** |
