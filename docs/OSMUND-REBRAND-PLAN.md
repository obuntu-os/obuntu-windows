# OSmund for Windows — Rebrand Preparation & Cutover Blueprint

This document prepares the zero-breakage rebrand from **Obuntu for Windows** -> **OSmund for Windows** (`osmund.uk` / `osmund.dev` / `osmundos.com`) across packaging, Windows runtime, login greeter, Quickshell bridge, MCP servers, WinGet, and Microsoft Store.

## 1. Ready Now (Zero Breaking Changes Before Cutover)
- **[packaging/brand.osmund.json](../packaging/brand.osmund.json)** — complete **OSmund for Windows** brand profile (`OSmund.OSmundForWindows`, `osmund-win`, `C:\Program Files\OSmund`, `OSmund-Windows-Setup-vX.Y.Z-x64.exe`, `https://osmund.uk`, `https://osmund.dev/support`, `https://osmund.uk/privacy`, Azure Trusted Signing profile `osmund-signing` / `osmund-public-trust`).
- **[.github/workflows/release-store.yml](../.github/workflows/release-store.yml)** accepts `brand_file: packaging/brand.osmund.json` so you can dry-run signed **OSmund** Store + WinGet bundles immediately before renaming repositories.

## 2. Clean Cutover Checklist (When Switching All Repos to `osmund-os/*`)

| Layer | Current (`Obuntu`) | Target (`OSmund`) | Backward-Compat Strategy |
| :--- | :--- | :--- | :--- |
| **Brand Config** | `packaging/brand.json` | Copy `packaging/brand.osmund.json` -> `packaging/brand.json` | Single source of truth for Inno Setup, WinGet, Store JSON & signing |
| **GitHub Org & Repos** | `obuntu-os/obuntu-windows`, `obuntu-os/quickshell`, `obuntu-os/flea` | `osmund-os/osmund-windows`, `osmund-os/quickshell`, `osmund-os/flea` | GitHub auto-redirects old URLs until refs updated |
| **Install & State Dirs** | `C:\Program Files\Obuntu\`, `%LOCALAPPDATA%\Obuntu\`, `C:\ProgramData\Obuntu\` | `C:\Program Files\OSmund\`, `%LOCALAPPDATA%\OSmund\`, `C:\ProgramData\OSmund\` | Auto-migrate existing snapshots/themes/wallpapers on first launch; fallback read old dir |
| **Binaries & CLI** | `obuntu-win.exe`, `obuntu-win-shell.exe`, `obuntu-win-wm.exe`, `obuntu-win-files.exe` | `osmund-win.exe`, `osmund-win-shell.exe`, `osmund-win-wm.exe`, `osmund-win-files.exe` | Ship thin `obuntu-win.cmd` / symlink alias for 1 release cycle |
| **Scheduled Tasks** | `ObuntuWinShellWatchdog`, `ObuntuWinLivePatchTask` | `OSmundShellWatchdog`, `OSmundLivePatchTask` | Auto-unregister legacy `ObuntuWin*` tasks during upgrade |
| **LogonUI Greeter** | `ObuntuCredentialProvider.dll` (`"Obuntu for Windows · Sign in"`) | `OSmundCredentialProvider.dll` (`"OSmund for Windows · Sign in"`) | Keep same CLSID or cleanly swap & restore on uninstall; Authenticode-sign via Azure Trusted Signing for HVCI |
| **Named Pipes & Runtime** | `obuntu-qs-ipc`, `obuntu-win-wm`, `obuntu-win-notify`, `obuntu-win-clip`, `run/obuntu/computer/hud.json` | Coordinate rename in lockstep with canonical `osmund-os/osmund` `.qml` tree! | **Do NOT rename pipes/paths in Windows until canonical Linux QML switches**, so all 72 `.qml` files stay 100% verbatim! |
| **MCP Servers** | `obuntu-local`, `obuntu-computer` | `osmund-local`, `osmund-computer` | Register new names + keep tool schemas aligned with Linux `osmund-mcp` |
| **Microsoft Store & WinGet** | *(Hold submission until OSmund cutover!)* | Submit `OSmund.OSmundForWindows` to `microsoft/winget-pkgs` & Partner Center Win32 (`.exe`) under **OSmund** publisher | Avoids creating a throwaway Store listing or WinGet ID under the old name |

## 3. Recommended Order of Operations
1. Lock down **`osmund.uk`**, **`osmund.dev`**, and **`osmundos.com`** in Cloudflare Registrar (currently being staged in [Look at this project and all the obuntu threads in...](t3-thread://v2/40cd1f4a-7030-48c3-a11a-04ff2ee4062a/ca6a4071-48fa-4ca9-9424-1fe12c1cd38c)).
2. Register the **OSmund** Partner Center developer account ($0) and **Azure Trusted Signing** account (`osmund-signing` / `osmund-public-trust`) under the verified legal entity.
3. Flip canonical Linux `osmund` QML + Windows repos (`osmund-windows`, `quickshell`, `flea`) together in one coordinated cutover PR so QML parity stays 100% verbatim.
4. Run `.github/workflows/release-store.yml` with `brand_file=packaging/brand.osmund.json`, `require_signing=true`, `publish_release=true` -> submit signed `OSmund-Windows-Setup-v1.0.0-x64.exe` straight to **WinGet** and **Microsoft Store** under the clean **OSmund** brand!
