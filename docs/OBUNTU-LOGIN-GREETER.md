# Obuntu Login & Lock Screen Experience on Windows 11 (Zero Security Compromise)

Obuntu for Windows delivers an Obsidian-themed, ad-free, instant-handoff Windows login and lock screen experience **without ever bypassing or weakening Windows Hello, PIN, password, BitLocker, UAC, or Winlogon security**.

## Tier 1 — Production Default (`obuntu-win lockscreen apply`)
Applied automatically by `obuntu-win apply` and `obuntu-win lockscreen apply`:

1. **Obuntu Theme Wallpaper Sync**:
   - Copies the active Obuntu theme wallpaper (default: `obuntu-obsidian.jpg`) to `C:\ProgramData\Obuntu\wallpapers\obuntu-lockscreen.jpg`.
   - Sets both `HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization\LockScreenImage` and `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP\LockScreenImagePath` (works across Windows 11 Home & Pro).
   - Enables `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\Background\OEMBackground = 1`.
   - Explicitly keeps `NoLockScreen = 0` so Windows authentication is **never** bypassed.
2. **Zero Spotlight / Ads / Tips / Camera Clutter**:
   - `NoLockScreenSlideshow = 1`, `NoLockScreenCamera = 1` (also CE+ privacy win).
   - `DisableLockScreenAppNotifications = 1`, `RotatingLockScreenEnabled = 0`, `RotatingLockScreenOverlayEnabled = 0`, `SubscribedContent-338387Enabled = 0`.
   - Frosted dark Acrylic blur over the Obuntu Obsidian wallpaper (`DisableAcrylicBackgroundOnLogon = 0`, matching `hyprlock`).
3. **Zero-Flash, <1 Second Post-Logon Handoff**:
   - Sets `HKEY_USERS\.DEFAULT\Control Panel\Colors\Background` to the active theme's Obsidian RGB (`10 11 14`) and `.DEFAULT\Control Panel\Desktop\Wallpaper` so there is zero white/blue Windows flash during transition.
   - Disables `EnableFirstLogonAnimation = 0`, sets `StartupDelayInMSec = 0` and `WaitForIdleState = 0`.
   - Launches `"%LOCALAPPDATA%\Obuntu\bin\obuntu-win-shell.exe" --supervisor` directly via `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, skipping `explorer.exe`'s 7–18s shell init delay completely.

## Tier 2 — Experimental Credential Provider v2 Prototype (`windows/greeter/ObuntuCredentialProvider/`)
A minimal C++20 COM `ICredentialProvider` + `ICredentialProviderCredential2` implementation (`CLSID {7E4D8B12-4F3A-4E81-9C25-0B0A7010B011}`) that renders an Obuntu tile inside official `LogonUI.exe` and delegates credential verification directly to Windows LSA (`KERB_INTERACTIVE_UNLOCK_LOGON` / `NEGOSSP_NAME_A`).

### Why Tier 2 is Opt-In Only (`--experimental-credential-provider`)
- Custom Credential Providers execute inside `LogonUI.exe` as `NT AUTHORITY\SYSTEM`.
- On Windows 11 26H2 with HVCI / LSA Protection / Windows Hello NGC PINs, an unsigned third-party Credential Provider DLL should not be blindly registered on a daily workstation without Authenticode signing and recovery testing.
- Tier 1 (`obuntu-win lockscreen apply`) gives full Obuntu Obsidian Lock/LogonUI styling + `<1s` Explorer-free handoff with **100% Microsoft-signed authentication providers intact**.
- Developers testing Tier 2 can build `windows/greeter/ObuntuCredentialProvider` with CMake + MSVC, copy the signed DLL to `C:\ProgramData\Obuntu\greeter\ObuntuCredentialProvider.dll`, and run:
  ```powershell
  obuntu-win greeter install-experimental --experimental-credential-provider
  ```
  and revert at any time via `obuntu-win greeter uninstall`.
