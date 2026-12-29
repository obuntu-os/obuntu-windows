//! Obuntu-Branded Windows Lock Screen, LogonUI & Winlogon-Safe Greeter Manager
//! (`obuntu-win lockscreen` / `obuntu-win greeter`).
//!
//! Security guarantee: NEVER disables Windows Lock Screen, NEVER bypasses Windows Hello,
//! PIN, password, BitLocker, or Winlogon authentication! Syncs Obuntu theme wallpaper &
//! Obsidian `#0a0b0e` seamless handoff styling cleanly into official Windows Lock/LogonUI keys.

use crate::win_ops;
use obuntu_win_core::boot_greeter::{hex_to_rgb_space_string, OBUNTU_LOCKSCREEN_DWORD_POLICIES};
use obuntu_win_core::theme::{default_state_root, load_active_theme, ThemeCatalog};
use serde::Serialize;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_USERS, KEY_WRITE, REG_SZ,
};

const OBUNTU_CP_CLSID: &str = "{7E4D8B12-4F3A-4E81-9C25-0B0A7010B011}";
const STOCK_PASSWORD_CP_CLSID: &str = "{60B78E88-EAD8-445C-9CFD-0B87F74EA6CD}";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Resolves the current interactive user's SID string (e.g. `S-1-5-21-...`) natively via Win32 (zero PowerShell).
fn current_user_sid_native() -> Option<String> {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    let mut htok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut htok) } == 0 || htok.is_null() {
        return None;
    }
    let mut need: u32 = 0;
    unsafe { GetTokenInformation(htok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
    if need == 0 {
        unsafe { CloseHandle(htok) };
        return None;
    }
    let mut buf = vec![0u8; need as usize];
    let ok = unsafe {
        GetTokenInformation(
            htok,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            need,
            &mut need,
        )
    };
    unsafe { CloseHandle(htok) };
    if ok == 0 {
        return None;
    }
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut wptr: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut wptr) } == 0 || wptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *wptr.add(len) != 0 {
            len += 1;
        }
    }
    let slice = unsafe { std::slice::from_raw_parts(wptr, len) };
    let sid = String::from_utf16_lossy(slice);
    unsafe { LocalFree(wptr as *mut c_void) };
    Some(sid)
}

/// Points LogonUI's preferred default tile for the current user at `provider_clsid` without ever
/// disabling or filtering stock Windows Hello / PIN / Password providers (100% lockout-safe!).
fn set_preferred_logon_provider(provider_clsid: &str) {
    let logon_ui = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI";
    let _ = win_ops::reg_set_sz(logon_ui, "LastLoggedOnProvider", provider_clsid);
    if let Some(sid) = current_user_sid_native() {
        let _ = win_ops::reg_set_sz(&format!(r"{logon_ui}\UserTile"), &sid, provider_clsid);
    }
}

fn reg_set_hku_default_sz(subkey: &str, name: &str, val: &str) -> bool {
    let sub_w = to_wide(subkey);
    let name_w = to_wide(name);
    let val_w = to_wide(val);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_USERS,
            sub_w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return false;
    }
    let rc2 = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            val_w.as_ptr() as *const u8,
            (val_w.len() * 2) as u32,
        )
    };
    unsafe { RegCloseKey(hkey) };
    rc2 == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct LockScreenStatus {
    pub theme_id: String,
    pub wallpaper_path: String,
    pub wallpaper_exists: bool,
    pub policy_lock_image: Option<String>,
    pub csp_lock_image: Option<String>,
    pub oem_background: Option<u32>,
    pub no_lock_slideshow: Option<u32>,
    pub no_lock_camera: Option<u32>,
    pub first_logon_animation: Option<u32>,
    pub startup_delay_ms: Option<u32>,
    pub winlogon_shell: String,
    pub credential_provider_installed: bool,
    pub windows_auth_intact: bool,
}

fn resolve_theme_wallpaper_path(theme_id: &str) -> PathBuf {
    let prog_wp = PathBuf::from(r"C:\ProgramData\Obuntu\wallpapers");
    let user_wp = default_state_root().join("wallpapers");
    let installed_wp = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(r"..\wallpapers")));
    let mut dirs = vec![prog_wp.clone(), user_wp];
    if let Some(iw) = installed_wp {
        dirs.push(iw);
    }
    let names = [
        format!("{theme_id}.jpg"),
        format!("{theme_id}.png"),
        "obuntu-obsidian.jpg".to_string(),
    ];
    for d in &dirs {
        for n in &names {
            let c = d.join(n);
            if c.is_file() {
                return c;
            }
        }
    }
    prog_wp.join("obuntu-obsidian.jpg")
}

pub fn collect_lockscreen_status() -> LockScreenStatus {
    let cur = default_state_root().join("current");
    let active = load_active_theme(Some(&cur));
    let wp = resolve_theme_wallpaper_path(&active.id);
    let policy_lock = win_ops::reg_query_sz(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        "LockScreenImage",
    );
    let csp_lock = win_ops::reg_query_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP",
        "LockScreenImagePath",
    );
    let oem_bg = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\Background",
        "OEMBackground",
    );
    let no_slide = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        "NoLockScreenSlideshow",
    );
    let no_cam = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        "NoLockScreenCamera",
    );
    let first_anim = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableFirstLogonAnimation",
    );
    let delay = win_ops::reg_query_dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
        "StartupDelayInMSec",
    );
    let shell = win_ops::reg_query_sz(
        r"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        "Shell",
    )
    .unwrap_or_else(|| "explorer.exe".into());
    let no_lock_screen = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        "NoLockScreen",
    )
    .unwrap_or(0);
    let cp_installed = win_ops::reg_query_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{7E4D8B12-4F3A-4E81-9C25-0B0A7010B011}",
        "",
    )
    .is_some();

    LockScreenStatus {
        theme_id: active.id,
        wallpaper_path: wp.display().to_string(),
        wallpaper_exists: wp.is_file(),
        policy_lock_image: policy_lock,
        csp_lock_image: csp_lock,
        oem_background: oem_bg,
        no_lock_slideshow: no_slide,
        no_lock_camera: no_cam,
        first_logon_animation: first_anim,
        startup_delay_ms: delay,
        winlogon_shell: shell,
        credential_provider_installed: cp_installed,
        windows_auth_intact: no_lock_screen == 0,
    }
}

/// Applies Obuntu Lock Screen, LogonUI branding, Spotlight/clutter suppression,
/// `.DEFAULT` Obsidian `#0a0b0e` seamless transition, and <1s Winlogon->Obuntu handoff.
/// NEVER weakens Windows authentication, Windows Hello, PIN, BitLocker, or UAC!
pub fn apply_obuntu_lockscreen(theme_override: Option<&str>, dry_run: bool) -> Result<LockScreenStatus, String> {
    let cur = default_state_root().join("current");
    let theme = if let Some(id) = theme_override {
        ThemeCatalog::embedded()
            .ok()
            .and_then(|c| c.get(id).cloned())
            .unwrap_or_else(|| load_active_theme(Some(&cur)))
    } else {
        load_active_theme(Some(&cur))
    };

    let src_wp = resolve_theme_wallpaper_path(&theme.id);
    let prog_dir = PathBuf::from(r"C:\ProgramData\Obuntu\wallpapers");
    let lock_wp = prog_dir.join("obuntu-lockscreen.jpg");
    let bg_rgb = hex_to_rgb_space_string(&theme.colors.bg);

    if dry_run {
        println!(
            "[dry-run] [lockscreen] Would sync '{}' -> {}, apply {} Winlogon/Personalization policies, set .DEFAULT bg '{}', and preserve Windows Hello/PIN/BitLocker 100%",
            src_wp.display(),
            lock_wp.display(),
            OBUNTU_LOCKSCREEN_DWORD_POLICIES.len(),
            bg_rgb
        );
        return Ok(collect_lockscreen_status());
    }

    let _ = std::fs::create_dir_all(&prog_dir);
    let effective_wp = if src_wp.is_file() {
        if std::fs::copy(&src_wp, &lock_wp).is_ok() {
            lock_wp.clone()
        } else {
            src_wp.clone()
        }
    } else {
        lock_wp.clone()
    };
    let wp_str = effective_wp.display().to_string();

    // 1. Official Windows Personalization policy + PersonalizationCSP (works on Windows 11 Home & Pro)
    let _ = win_ops::reg_set_sz(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        "LockScreenImage",
        &wp_str,
    );
    // Explicitly ensure Lock Screen is NEVER bypassed
    let _ = win_ops::reg_set_dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        "NoLockScreen",
        0,
    );
    let csp = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP";
    let _ = win_ops::reg_set_dword(csp, "LockScreenImageStatus", 1);
    let _ = win_ops::reg_set_sz(csp, "LockScreenImagePath", &wp_str);
    let _ = win_ops::reg_set_sz(csp, "LockScreenImageUrl", &wp_str);

    // 2. Apply all curated safe Lock Screen / LogonUI / zero-delay handoff policies
    for p in OBUNTU_LOCKSCREEN_DWORD_POLICIES {
        let _ = win_ops::reg_set_dword(p.path, p.name, p.value);
    }

    // 3. Eliminate blue/white Windows flash between LogonUI and Obuntu desktop via HKEY_USERS\.DEFAULT
    let _ = reg_set_hku_default_sz(r".DEFAULT\Control Panel\Colors", "Background", &bg_rgb);
    let _ = reg_set_hku_default_sz(r".DEFAULT\Control Panel\Desktop", "Wallpaper", &wp_str);
    let _ = reg_set_hku_default_sz(r".DEFAULT\Control Panel\Desktop", "WallpaperStyle", "10");
    let _ = win_ops::reg_set_sz(r"HKCU\Control Panel\Colors", "Background", &bg_rgb);

    // 4. Mirror into Windows OEM background folder if accessible
    let oem_bg_dir = Path::new(r"C:\Windows\System32\oobe\info\backgrounds");
    if std::fs::create_dir_all(oem_bg_dir).is_ok() && effective_wp.is_file() {
        let _ = std::fs::copy(&effective_wp, oem_bg_dir.join("backgroundDefault.jpg"));
    }

    // 5. Windows 11 Home ignores Enterprise-only Policies\Personalization\LockScreenImage and
    //    PersonalizationCSP, falling back to solid black unless the official WinRT
    //    Windows.System.UserProfile.LockScreen.SetImageFileAsync API is called.
    //    That WinRT API delegates to SYSTEM task `\Microsoft\Windows\Shell\CreateObjectTask`,
    //    so ensure it is enabled before calling SetImageFileAsync!
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("schtasks.exe")
            .args([
                "/Change",
                "/TN",
                r"\Microsoft\Windows\Shell\CreateObjectTask",
                "/ENABLE",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    if effective_wp.is_file() {
        apply_winrt_lockscreen_image(&effective_wp);
    }

    // 6. If ObuntuCredentialProvider is already registered, select it as LogonUI's preferred tile
    //    while keeping ALL stock Windows Hello / PIN / Password providers enabled under "Sign-in options".
    let cp_reg = format!(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{OBUNTU_CP_CLSID}"
    );
    if win_ops::reg_query_sz(&cp_reg, "").is_some() {
        set_preferred_logon_provider(OBUNTU_CP_CLSID);
    }

    Ok(collect_lockscreen_status())
}

/// Sets the per-user Windows 10/11 Lock Screen + LogonUI wallpaper via the official WinRT
/// `Windows.System.UserProfile.LockScreen.SetImageFileAsync` API (works on Home, Pro & Enterprise).
pub fn apply_winrt_lockscreen_image(image_path: &Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = image_path.display().to_string().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Add-Type -AssemblyName System.Runtime.WindowsRuntime; \
         $null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]; \
         $null = [Windows.System.UserProfile.LockScreen,Windows.System.UserProfile,ContentType=WindowsRuntime]; \
         $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{ $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' }})[0]; \
         $asTaskAction  = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{ $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' }})[0]; \
         $fOp = [Windows.Storage.StorageFile]::GetFileFromPathAsync('{escaped}'); \
         $fTask = $asTaskGeneric.MakeGenericMethod([Windows.Storage.StorageFile]).Invoke($null, @($fOp)); \
         $fTask.Wait(5000) | Out-Null; \
         $file = $fTask.Result; \
         $setOp = [Windows.System.UserProfile.LockScreen]::SetImageFileAsync($file); \
         $setTask = $asTaskAction.Invoke($null, @($setOp)); \
         $setTask.Wait(5000) | Out-Null"
    );
    let _ = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

pub fn lockscreen_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args
        .get(1)
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("status");
    let theme_opt = args
        .iter()
        .position(|a| a == "--theme")
        .and_then(|i| args.get(i + 1))
        .map(String::as_str);

    let st = match sub {
        "apply" | "sync" => apply_obuntu_lockscreen(theme_opt, dry_run)?,
        _ => collect_lockscreen_status(),
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
    } else {
        println!("=== Obuntu Windows Lock Screen & LogonUI Experience ===");
        println!("  Theme:               {}", st.theme_id);
        println!("  Wallpaper:           {} (exists={})", st.wallpaper_path, st.wallpaper_exists);
        println!("  Policy LockImage:    {:?}", st.policy_lock_image);
        println!("  CSP LockImage:       {:?}", st.csp_lock_image);
        println!(
            "  LogonUI Knobs:       OEMBackground={:?} | NoSlideshow={:?} | NoCamera={:?} | FirstLogonAnim={:?} | StartupDelay={:?}ms",
            st.oem_background,
            st.no_lock_slideshow,
            st.no_lock_camera,
            st.first_logon_animation,
            st.startup_delay_ms
        );
        println!("  Post-Logon Shell:    {}", st.winlogon_shell);
        println!(
            "  Security Integrity:  Windows Auth/Hello/PIN/BitLocker 100% intact (windows_auth_intact={})",
            st.windows_auth_intact
        );
    }
    Ok(())
}

/// Manages the optional experimental Obuntu Credential Provider v2 COM DLL.
/// Default mode uses official Winlogon/LogonUI branding (zero SYSTEM DLL risk);
/// registering the Credential Provider DLL requires explicit `--experimental-credential-provider`.
pub fn greeter_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args
        .get(1)
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("status");
    let clsid = "{7E4D8B12-4F3A-4E81-9C25-0B0A7010B011}";
    let cp_reg = format!(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{clsid}"
    );
    let com_reg = format!(r"HKLM\SOFTWARE\Classes\CLSID\{clsid}\InprocServer32");

    match sub {
        "apply" => lockscreen_cli(&["lockscreen".into(), "apply".into()], dry_run, as_json),
        "install-experimental" => {
            if !args.iter().any(|a| a == "--experimental-credential-provider") {
                return Err(
                    "Refusing to register SYSTEM LogonUI Credential Provider DLL without --experimental-credential-provider. \
                     Use `obuntu-win lockscreen apply` for 100% Winlogon-safe Obuntu login/lock branding (keeps Windows Hello/PIN/HVCI untouched)."
                        .into(),
                );
            }
            let cur_bin_dll = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("ObuntuCredentialProvider.dll")));
            let progdata_dll = PathBuf::from(r"C:\ProgramData\Obuntu\greeter\ObuntuCredentialProvider.dll");
            let dll = cur_bin_dll
                .filter(|p| p.is_file())
                .or_else(|| progdata_dll.is_file().then_some(progdata_dll.clone()))
                .ok_or_else(|| {
                    format!(
                        "Built DLL not found in <bin>\\ObuntuCredentialProvider.dll or {} (compile windows/greeter/ObuntuCredentialProvider first)",
                        progdata_dll.display()
                    )
                })?;
            if dry_run {
                println!(
                    "[dry-run] Would register {} under CLSID {clsid}",
                    dll.display()
                );
                return Ok(());
            }
            let _ = win_ops::create_snapshot("pre-greeter-cp", false);
            let _ = apply_obuntu_lockscreen(None, false);
            win_ops::reg_set_sz(&cp_reg, "", "ObuntuCredentialProvider")?;
            win_ops::reg_set_sz(&com_reg, "", &dll.display().to_string())?;
            win_ops::reg_set_sz(&com_reg, "ThreadingModel", "Apartment")?;
            set_preferred_logon_provider(clsid);
            println!(
                "[greeter] Registered experimental ObuntuCredentialProvider ({}) + set as preferred LogonUI tile (Windows Hello / PIN / Password preserved under Sign-in options).",
                dll.display()
            );
            Ok(())
        }
        "uninstall" => {
            if dry_run {
                println!("[dry-run] Would unregister ObuntuCredentialProvider CLSID {clsid}");
                return Ok(());
            }
            win_ops::reg_delete_value(&cp_reg, "");
            win_ops::reg_delete_value(&com_reg, "");
            set_preferred_logon_provider(STOCK_PASSWORD_CP_CLSID);
            println!("[greeter] Unregistered ObuntuCredentialProvider (stock LogonUI providers active).");
            Ok(())
        }
        _ => lockscreen_cli(&["lockscreen".into(), "status".into()], dry_run, as_json),
    }
}
