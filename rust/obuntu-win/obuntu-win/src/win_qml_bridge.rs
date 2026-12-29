//! Phase 6 Native Win32 Bridge for All 72 Real Obuntu Quickshell `.qml` Files.
//!
//! Dispatches Linux desktop CLI commands invoked by real Obuntu `.qml` `Process` blocks
//! (`wl-copy`, `wl-paste`, `xdg-open`, `obuntu-launch`, `wpctl`, `brightnessctl`, `nmcli`,
//! `notify-send`, `obuntu-osd`, `obuntu-secureboot`, `obuntu-malware`, `obuntu-netinfo`,
//! `obuntu-network`, `obuntu-vpn`, `obuntu-tailscale`, `obuntu-notify-ctl`, `obuntu-display`,
//! `obuntu-window`, `obuntu-dock`, `obuntu-theme-set`, `obuntu-mem`, `pkill`) directly to
//! native Rust Win32 APIs (<2 ms, zero WSL2, zero PowerShell bloat).

use crate::{win_native, win_ops, win_phase4, win_sys};
use obuntu_win_core::ipc::{decode_line, encode_line, WmCommand, WmResponse};
use obuntu_win_core::obuntu_config::{obuntu_config_dir, AppearanceConfig, BarConfig, DockSettings};
use obuntu_win_core::qml_bridge::{
    build_cooling_qml_json, build_display_qml_json, build_malware_qml_json,
    build_netinfo_active_json, build_pactl_sinks_json, build_secureboot_qml_json,
    escape_nmcli_terse, format_brightnessctl_machine, format_wpctl_volume,
    map_scheme_to_powerprofilesctl, parse_netsh_wifi_scan, parse_windows_ping_ms,
    parse_wpctl_volume_target,
};
use obuntu_win_core::subsystems::{
    ClipPipeRequest, ClipPipeResponse, NotifyUrgency, CLIPBOARD_PIPE_NAME,
};
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

const CF_UNICODETEXT: u32 = 13;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn win32_clipboard_set(text: &str) -> Result<(), String> {
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let bytes = wide.len() * 2;
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("OpenClipboard failed".into());
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if !hmem.is_null() {
            let dst = GlobalLock(hmem) as *mut u16;
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                GlobalUnlock(hmem);
                SetClipboardData(CF_UNICODETEXT, hmem);
            }
        }
        CloseClipboard();
    }
    Ok(())
}

fn win32_clipboard_get() -> String {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return String::new();
        }
        let h = GetClipboardData(CF_UNICODETEXT);
        let mut out = String::new();
        if !h.is_null() {
            let ptr = GlobalLock(h) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while *ptr.add(len) != 0 && len < 262_144 {
                    len += 1;
                }
                out = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        out
    }
}

/// Attempts to handle any real-Quickshell `.qml` Linux command natively in Rust.
/// Returns `Some(Result)` if handled, or `None` to fall through to `win_linux::run_native_linux_cmd`.
pub fn dispatch_qml_shim(cmd: &str, args: &[String]) -> Option<Result<(), String>> {
    match cmd {
        "wl-copy" => Some(handle_wl_copy(args)),
        "wl-paste" => Some(handle_wl_paste(args)),
        "xdg-open" => Some(handle_xdg_open(args)),
        "obuntu-launch" => Some(handle_obuntu_launch(args)),
        "wpctl" => Some(handle_wpctl(args)),
        "brightnessctl" => Some(handle_brightnessctl(args)),
        "nmcli" => Some(handle_nmcli(args)),
        "notify-send" => Some(handle_notify_send(args)),
        "obuntu-osd" => Some(handle_obuntu_osd(args)),
        "obuntu-secureboot" => Some(handle_obuntu_secureboot(args)),
        "obuntu-malware" => Some(handle_obuntu_malware(args)),
        "obuntu-netinfo" => Some(handle_obuntu_netinfo(args)),
        "obuntu-network" => Some(handle_obuntu_network(args)),
        "obuntu-vpn" => Some(handle_obuntu_vpn(args)),
        "obuntu-tailscale" => Some(handle_obuntu_tailscale(args)),
        "obuntu-notify-ctl" => Some(handle_obuntu_notify_ctl(args)),
        "obuntu-display" => Some(handle_obuntu_display(args)),
        "obuntu-window" => Some(handle_obuntu_window(args)),
        "obuntu-dock" => Some(handle_obuntu_dock(args)),
        "obuntu-theme-set" => Some(handle_obuntu_theme_set(args)),
        "obuntu-mem" => Some(handle_obuntu_mem()),
        "pkill" => Some(handle_pkill(args)),
        "obuntu-menu" => Some(handle_obuntu_menu(args)),
        "obuntu-cooling" => Some(handle_obuntu_cooling(args)),
        "obuntu-wallpaper" => Some(handle_obuntu_wallpaper(args)),
        "obuntu-bar" => Some(handle_obuntu_bar(args)),
        "obuntu-titlebars" => Some(handle_obuntu_titlebars(args)),
        "obuntu-font" => Some(handle_obuntu_font(args)),
        "obuntu-expose" => Some(handle_obuntu_expose(args)),
        "obuntu-app" => Some(handle_obuntu_app(args)),
        "cliphist" => Some(handle_cliphist(args)),
        "pactl" => Some(handle_pactl(args)),
        "powerprofilesctl" => Some(handle_powerprofilesctl(args)),
        "obuntu-ai" => Some(handle_obuntu_ai(args)),
        "obuntu-ai-usage" => Some(crate::win_qml_extra::handle_obuntu_ai_usage(args)),
        "obuntu-ai-setup" | "obuntu-ai-accounts" | "obuntu-ai-signin" | "obuntu-ai-studio"
        | "obuntu-agent-layer" => Some(crate::win_qml_extra::handle_obuntu_ai_aux(cmd, args)),
        "obuntu-setup" => Some(handle_obuntu_setup(args)),
        "obuntu-quick-actions" => Some(handle_obuntu_menu(&[])),
        "obuntu-awake" => Some(handle_obuntu_awake(args)),
        "obuntu-toggle" => Some(handle_obuntu_toggle(args)),
        "obuntu-clipboard" => Some(handle_obuntu_clipboard(args)),
        "obuntu-hotkeys" => Some(handle_obuntu_hotkeys(args)),
        "obuntu-icons" => Some(crate::win_qml_extra::handle_obuntu_icons(args)),
        "obuntu-heavy" => Some(crate::win_qml_extra::handle_obuntu_heavy(args)),
        "obuntu-computer" => Some(crate::win_ai::handle_obuntu_computer_cli(args)),
        "obuntu-computer-esc" => Some(crate::win_ai::computer_stop(true)),
        "obuntu-default-apps" => Some(handle_obuntu_default_apps(args)),
        "obuntu-restart" => Some(handle_obuntu_restart(args)),
        "obuntu-power" => Some(handle_obuntu_power(args)),
        "hyprlock" => Some(handle_obuntu_power(&["lock".into()])),
        "obuntu-update" => Some(handle_obuntu_update(args)),
        "obuntu-diag" => Some(crate::win_ai::run_ai_diagnose(false, args.iter().any(|a| a == "--json"))),
        "obuntu-appgrid" => Some(handle_obuntu_menu(&["grid".into()])),
        "obuntu-spacedock" => Some(handle_obuntu_setup(&["appearance".into()])),
        "obuntu-pkg" => Some(handle_obuntu_pkg(args)),
        "obuntu-install-item" => Some(handle_obuntu_install_item(args)),
        "obuntu-apps-setup" => Some(handle_obuntu_apps_setup()),
        "obuntu-deb-install" => Some(handle_obuntu_deb_install(args)),
        "obuntu-webapp" => Some(handle_obuntu_webapp(args)),
        "obuntu-win-tool" => Some(handle_obuntu_win_tool(args)),
        "obuntu-winapp" => Some(handle_obuntu_winapp(args)),
        "obuntu-mic-level" => Some(handle_obuntu_mic_level(args)),
        "obuntu-voice" => Some(crate::win_qml_extra::handle_obuntu_voice(args)),
        "obuntu-voice-models" => Some(crate::win_qml_extra::handle_obuntu_voice_models(args)),
        "obuntu-voice-profiles" => Some(crate::win_qml_extra::handle_obuntu_voice_profiles(args)),
        "obuntu-dictate" => Some(crate::win_qml_extra::handle_obuntu_dictate(args)),
        "obuntu-phone" => Some(crate::win_qml_extra::handle_obuntu_phone(args)),
        "obuntu-share-picker" => Some(crate::win_qml_extra::handle_obuntu_share_picker(args)),
        "obuntu-lockwatch" => Some(crate::win_qml_extra::handle_obuntu_lockwatch(args)),
        "obuntu-zoom" => Some(crate::win_qml_extra::handle_obuntu_zoom(args)),
        "obuntu-desktop" => Some(crate::win_qml_extra::handle_obuntu_desktop(args)),
        "obuntu-enterprise" => Some(crate::win_qml_extra::handle_obuntu_enterprise(args)),
        "obuntu-form" => Some(crate::win_qml_extra::handle_obuntu_form(args)),
        "obuntu-project" => Some(crate::win_qml_extra::handle_obuntu_project(args)),
        "obuntu-remote" => Some(crate::win_qml_extra::handle_obuntu_remote(args)),
        "obuntu-trivy" => Some(crate::win_qml_extra::handle_obuntu_trivy(args)),
        _ => None,
    }
}

fn handle_wl_copy(args: &[String]) -> Result<(), String> {
    let mut parts = Vec::new();
    let mut after_sep = false;
    for a in args {
        if !after_sep && a == "--" {
            after_sep = true;
            continue;
        }
        if !after_sep && a.starts_with('-') {
            continue;
        }
        parts.push(a.as_str());
    }
    let text = if !parts.is_empty() {
        parts.join(" ")
    } else {
        let mut s = String::new();
        let _ = std::io::stdin().read_to_string(&mut s);
        s
    };
    win32_clipboard_set(&text)
}

fn handle_wl_paste(args: &[String]) -> Result<(), String> {
    let no_nl = args.iter().any(|a| a == "-n" || a == "--no-newline");
    let txt = win32_clipboard_get();
    if no_nl {
        print!("{txt}");
    } else {
        println!("{txt}");
    }
    Ok(())
}

fn handle_xdg_open(args: &[String]) -> Result<(), String> {
    let target = args.first().map(String::as_str).unwrap_or("");
    if target.is_empty() {
        return Ok(());
    }
    win_ops::smart_open(target)
}

fn spawn_gui_detached(exe: &std::path::Path, args: &[&str]) -> bool {
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    Command::new(exe)
        .args(args)
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .is_ok()
}

fn spawn_console_window(exe: &std::path::Path, args: &[&str]) -> bool {
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .is_ok()
}

fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() || arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

fn shell_execute_verb(verb: &str, exe: &str, params: &str) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let op: Vec<u16> = std::ffi::OsStr::new(verb)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let file: Vec<u16> = std::ffi::OsStr::new(exe)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let param_w: Vec<u16> = std::ffi::OsStr::new(params)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let p_ptr = if params.is_empty() {
        std::ptr::null()
    } else {
        param_w.as_ptr()
    };
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            p_ptr,
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (res as isize) > 32
}

fn terminal_pref_path() -> std::path::PathBuf {
    obuntu_win_core::theme::default_state_root()
        .join("current")
        .join("terminal.txt")
}

pub fn preferred_terminal_mode() -> String {
    std::fs::read_to_string(terminal_pref_path())
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".into())
}

/// Locates an optional Ghostty-compatible native Windows terminal (`ghostty.exe`,
/// `noctty.exe` [AmanThanvi.noctty], or `ghostwin.exe`).
pub fn find_ghostty_exe() -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let prog_files = std::env::var("ProgramFiles").unwrap_or_default();
    let sys_bin = obuntu_win_core::theme::default_bin_dir();
    let local_bin = obuntu_win_core::theme::default_state_root().join("bin");

    for dir in [sys_bin, local_bin] {
        for name in ["ghostty.exe", "noctty.exe", "ghostwin.exe"] {
            candidates.push(dir.join(name));
        }
    }
    if !local_app.is_empty() {
        let la = std::path::PathBuf::from(&local_app);
        candidates.push(la.join("Microsoft").join("WindowsApps").join("ghostty.exe"));
        candidates.push(la.join("Microsoft").join("WindowsApps").join("noctty.exe"));
        candidates.push(la.join("Programs").join("Noctty").join("noctty.exe"));
        candidates.push(la.join("Programs").join("Ghostty").join("ghostty.exe"));
        candidates.push(la.join("Programs").join("GhostWin").join("ghostwin.exe"));
        candidates.push(la.join("Noctty").join("noctty.exe"));
        candidates.push(la.join("GhostWin").join("ghostwin.exe"));
    }
    if !prog_files.is_empty() {
        let pf = std::path::PathBuf::from(&prog_files);
        candidates.push(pf.join("Ghostty").join("ghostty.exe"));
        candidates.push(pf.join("Noctty").join("noctty.exe"));
        candidates.push(pf.join("GhostWin").join("ghostwin.exe"));
    }
    if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
        return Some(found);
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for name in ["ghostty.exe", "noctty.exe", "ghostwin.exe"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn find_wt_exe() -> Option<std::path::PathBuf> {
    std::env::var("LOCALAPPDATA")
        .ok()
        .map(|l| {
            std::path::PathBuf::from(l)
                .join("Microsoft")
                .join("WindowsApps")
                .join("wt.exe")
        })
        .filter(|p| p.exists())
}

pub fn handle_terminal_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => {
            let pref = preferred_terminal_mode();
            let ghostty = find_ghostty_exe();
            let wt = find_wt_exe();
            let active = match pref.as_str() {
                "ghostty" | "noctty" | "ghostwin" if ghostty.is_some() => "ghostty",
                "pwsh" => "pwsh",
                _ if wt.is_some() => "wt",
                _ if ghostty.is_some() => "ghostty",
                _ => "powershell",
            };
            let ghostty_cfg = std::env::var("APPDATA")
                .ok()
                .map(|a| std::path::PathBuf::from(a).join("ghostty").join("config"));
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "preferred": pref,
                        "active": active,
                        "ghostty_installed": ghostty.is_some(),
                        "ghostty_path": ghostty.as_ref().map(|p| p.to_string_lossy().to_string()),
                        "wt_installed": wt.is_some(),
                        "wt_path": wt.as_ref().map(|p| p.to_string_lossy().to_string()),
                        "ghostty_config": ghostty_cfg.as_ref().map(|p| p.to_string_lossy().to_string()),
                    }))
                    .unwrap()
                );
            } else {
                println!("=== Obuntu for Windows — Terminal ===");
                println!("  Preferred: {}", pref);
                println!("  Active:    {}", active);
                println!(
                    "  Ghostty:   {}",
                    ghostty
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "not installed (optional: `obuntu-win terminal install ghostty`)".into())
                );
                println!(
                    "  WinTerm:   {}",
                    wt.as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "wt.exe (PATH)".into())
                );
            }
            Ok(())
        }
        "set" => {
            let choice = args
                .get(1)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "auto".into());
            match choice.as_str() {
                "auto" | "wt" | "ghostty" | "noctty" | "ghostwin" | "pwsh" => {}
                other => {
                    return Err(format!(
                        "unknown terminal '{other}' (expected: auto | ghostty | noctty | ghostwin | wt | pwsh)"
                    ));
                }
            }
            let p = terminal_pref_path();
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&p, format!("{choice}\n"))
                .map_err(|e| format!("write {}: {e}", p.display()))?;
            if matches!(choice.as_str(), "ghostty" | "noctty" | "ghostwin") {
                let cur_dir = obuntu_win_core::theme::default_state_root().join("current");
                let theme = obuntu_win_core::theme::load_active_theme(Some(&cur_dir));
                if let Ok(appdata) = std::env::var("APPDATA") {
                    let _ = theme.sync_ghostty_dir(&std::path::PathBuf::from(appdata).join("ghostty"));
                }
                if find_ghostty_exe().is_none() {
                    println!("[terminal] Preference saved as '{choice}', but no Ghostty/Noctty binary was detected yet.");
                    println!("[terminal] Install optional Noctty (native libghostty-vt for Windows): obuntu-win terminal install ghostty");
                    return Ok(());
                }
            }
            println!("[terminal] Default Obuntu terminal set to '{choice}'.");
            Ok(())
        }
        "install" => {
            let target = args
                .get(1)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "ghostty".into());
            if !matches!(target.as_str(), "ghostty" | "noctty" | "ghostwin") {
                return Err(format!(
                    "unsupported optional terminal '{target}' (use: obuntu-win terminal install ghostty)"
                ));
            }
            println!("[terminal] Installing optional Ghostty-compatible terminal ({target})...");
            install_native_app_cli(&target)?;
            let _ = handle_terminal_cli(&["set".into(), target], false);
            Ok(())
        }
        "uninstall" | "remove" => {
            let _ = handle_terminal_cli(&["set".into(), "wt".into()], false);
            if let Some(wg) = find_winget_exe() {
                let _ = Command::new(wg)
                    .args(["uninstall", "--id", "AmanThanvi.noctty", "--silent"])
                    .status();
            }
            println!("[terminal] Reverted default terminal to Windows Terminal (`wt`).");
            Ok(())
        }
        other => Err(format!(
            "unknown terminal subcommand '{other}' (expected: status | set | install | uninstall)"
        )),
    }
}

fn try_qs_ipc(target: &str, func: &str, args: &[&str]) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    };
    let pipe_w: Vec<u16> = std::ffi::OsStr::new(r"\\.\pipe\obuntu-qs-ipc")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    let payload = serde_json::json!({
        "target": target,
        "fn": func,
        "args": args,
    });
    let mut wire = payload.to_string();
    wire.push('\n');
    let mut written = 0u32;
    let ok_w = unsafe {
        WriteFile(
            handle,
            wire.as_ptr(),
            wire.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    let mut success = false;
    if ok_w != 0 {
        let mut buf = [0u8; 512];
        let mut read_n = 0u32;
        if unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut read_n,
                std::ptr::null_mut(),
            )
        } != 0
            && read_n > 0
        {
            let txt = String::from_utf8_lossy(&buf[..read_n as usize]);
            success = txt.contains("\"ok\":true");
        }
    }
    unsafe { CloseHandle(handle) };
    success
}

/// Scans top-level windows belonging to `target_exe` (e.g. `zen.exe`) and rescues any
/// hidden (`SW_HIDE`) or minimized (`IsIconic`) browser window by uncloaking, showing,
/// restoring, focusing, and registering it with `obuntu-win-wm`.
fn rescue_and_focus_running_browser(target_exe: &str) -> bool {
    use windows_sys::Win32::Foundation::{BOOL, CloseHandle, HWND, LPARAM};
    use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_CLOAK};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowTextW, GetWindowThreadProcessId, IsIconic,
        IsWindowVisible, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    struct Ctx {
        want_exe: String,
        found: Option<HWND>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return 1;
        }
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if hproc.is_null() {
            return 1;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(hproc);
        if !ok || len == 0 {
            return 1;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        let exe = std::path::Path::new(&full)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if exe != ctx.want_exe {
            return 1;
        }
        let mut cls_buf = [0u16; 256];
        let cls_len = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        let cls = String::from_utf16_lossy(&cls_buf[..cls_len.max(0) as usize]);
        if cls.contains("Hidden")
            || cls.contains("Remote")
            || cls.contains("Shadow")
            || cls.contains("Battery")
            || cls.contains("Shortcuts")
            || cls.contains("DeviceInfo")
            || cls.contains("Compositor")
        {
            return 1;
        }
        let mut title_buf = [0u16; 256];
        let title_len = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32);
        if title_len <= 0 {
            return 1;
        }
        ctx.found = Some(hwnd);
        0
    }

    let want_exe = std::path::Path::new(target_exe)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if want_exe.is_empty() {
        return false;
    }
    let mut ctx = Ctx {
        want_exe,
        found: None,
    };
    unsafe {
        EnumWindows(Some(enum_cb), &mut ctx as *mut Ctx as LPARAM);
    }
    let Some(hwnd) = ctx.found else {
        return false;
    };
    unsafe {
        let cloak_off: BOOL = 0;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK as u32,
            &cloak_off as *const BOOL as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
        if IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOW);
        }
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
        // Verify the window actually surfaced; if blocked by Windows UIPI (e.g. an older
        // High-IL elevated browser window when shell/WM runs at LeastPrivilege Medium IL)
        // or a hidden zombie HWND, return false so obuntu-launch spawns a fresh visible window.
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return false;
        }
    }
    let _ = win_ops::send_wm_ipc(&WmCommand::FocusWindow {
        hwnd: hwnd as usize as u64,
    });
    true
}

fn handle_obuntu_launch(args: &[String]) -> Result<(), String> {
    let mut admin = false;
    let mut rest: Vec<String> = Vec::new();
    for a in args {
        if rest.is_empty() && (a == "--admin" || a == "--runas") {
            admin = true;
        } else {
            rest.push(a.clone());
        }
    }
    let app = rest.first().map(String::as_str).unwrap_or("");
    match app.to_ascii_lowercase().as_str() {
        "monitor" => {
            if admin {
                let sys_bin = obuntu_win_core::theme::default_bin_dir();
                let btop = sys_bin.join("btop4win.exe");
                if btop.is_file() && shell_execute_verb("runas", &btop.to_string_lossy(), "") {
                    return Ok(());
                }
                let _ = shell_execute_verb("runas", "Taskmgr.exe", "");
                return Ok(());
            }
            if spawn_gui_detached(std::path::Path::new("btop4win.exe"), &[]) {
                return Ok(());
            }
            if try_qs_ipc("panel", "toggle", &["perf"]) {
                return Ok(());
            }
            let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--perf"]);
            Ok(())
        }
        "terminal" | "ghostty" | "noctty" | "ghostwin" | "kitty" | "foot" | "alacritty" => {
            // Check for embedded tool commands like `obuntu-launch terminal --float btop` or `nvim`
            let mut inner: Vec<&str> = Vec::new();
            let mut i = 1usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--float" | "--" => i += 1,
                    "--admin" | "--runas" => {
                        admin = true;
                        i += 1;
                    }
                    "--title" => i += 2,
                    other => {
                        inner.push(other);
                        i += 1;
                    }
                }
            }
            let verb = if admin { "runas" } else { "open" };
            if inner.first().copied() == Some("btop") {
                if !admin && spawn_gui_detached(std::path::Path::new("btop4win.exe"), &[]) {
                    return Ok(());
                }
                if admin {
                    let sys_bin = obuntu_win_core::theme::default_bin_dir();
                    let btop = sys_bin.join("btop4win.exe");
                    if btop.is_file() && shell_execute_verb("runas", &btop.to_string_lossy(), "") {
                        return Ok(());
                    }
                }
                if !admin && try_qs_ipc("panel", "toggle", &["perf"]) {
                    return Ok(());
                }
                let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--perf"]);
                return Ok(());
            }
            let params = if !inner.is_empty() && inner[0] != "bash" && inner[0] != "sh" {
                inner
                    .iter()
                    .map(|a| quote_win_arg(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                String::new()
            };

            // Optional Ghostty / Noctty / GhostWin support when explicitly invoked or selected
            let pref = preferred_terminal_mode();
            let want_ghostty = matches!(
                app.to_ascii_lowercase().as_str(),
                "ghostty" | "noctty" | "ghostwin"
            ) || matches!(pref.as_str(), "ghostty" | "noctty" | "ghostwin");
            if want_ghostty {
                if let Some(gexe) = find_ghostty_exe() {
                    let gparams = if params.is_empty() {
                        String::new()
                    } else {
                        format!("-e {params}")
                    };
                    if shell_execute_verb(verb, &gexe.to_string_lossy(), &gparams) {
                        return Ok(());
                    }
                }
            }

            // Windows Terminal (`wt.exe`) is an MSIX App Execution Alias (`AppExecLink`) —
            // `ShellExecuteW("open" / "runas", ...)` reliably resolves the alias and spawns a visible
            // `WindowsTerminal.exe` window (unlike `CreateProcess` with `DETACHED_PROCESS`).
            if pref != "pwsh" {
                if let Some(wt_path) = find_wt_exe() {
                    if shell_execute_verb(verb, &wt_path.to_string_lossy(), &params) {
                        return Ok(());
                    }
                }
                if shell_execute_verb(verb, "wt.exe", &params) {
                    return Ok(());
                }
            }
            if admin {
                if shell_execute_verb("runas", "pwsh.exe", &params)
                    || shell_execute_verb("runas", "powershell.exe", &params)
                {
                    return Ok(());
                }
            }
            // Fallback to native console shell with CREATE_NEW_CONSOLE (never DETACHED_PROCESS!).
            let ps_args: Vec<&str> = if !inner.is_empty() && inner[0] != "bash" && inner[0] != "sh" {
                inner.clone()
            } else {
                vec!["-NoLogo"]
            };
            if !spawn_console_window(std::path::Path::new("pwsh.exe"), &ps_args) {
                let _ = spawn_console_window(std::path::Path::new("powershell.exe"), &ps_args);
            }
            Ok(())
        }
        "browser" | "browser-private" => {
            let private = app.eq_ignore_ascii_case("browser-private");
            let cur = obuntu_win_core::theme::default_state_root().join("current");
            if let Some(b) = obuntu_win_core::browsers::resolve_preferred_browser(&cur) {
                if !admin && !private && rescue_and_focus_running_browser(&b.exe_path) {
                    return Ok(());
                }
                let low = b.exe_path.to_ascii_lowercase();
                let flag_str = if !private {
                    ""
                } else if low.contains("firefox") || low.contains("zen") {
                    "--private-window"
                } else {
                    "--incognito"
                };
                if admin {
                    if shell_execute_verb("runas", &b.exe_path, flag_str) {
                        return Ok(());
                    }
                } else {
                    let flag: &[&str] = if flag_str.is_empty() { &[] } else { &[flag_str] };
                    if spawn_gui_detached(std::path::Path::new(&b.exe_path), flag) {
                        return Ok(());
                    }
                }
            }
            // Clean Windows 11 PCs without a third-party browser installed yet: launch Edge directly
            // so the Dock Browser button always works out of the box even without explorer.exe.
            for edge_path in [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            ] {
                let ep = std::path::Path::new(edge_path);
                if ep.is_file() {
                    if !admin && !private && rescue_and_focus_running_browser(edge_path) {
                        return Ok(());
                    }
                    let flag_str = if private { "--inprivate" } else { "" };
                    if admin {
                        if shell_execute_verb("runas", edge_path, flag_str) {
                            return Ok(());
                        }
                    } else {
                        let flag: &[&str] = if private { &["--inprivate"] } else { &[] };
                        if spawn_gui_detached(ep, flag) {
                            return Ok(());
                        }
                    }
                }
            }
            win_ops::smart_open("https://")
        }
        "files" | "flea" => {
            let sys_bin = obuntu_win_core::theme::default_bin_dir();
            let local_bin = obuntu_win_core::theme::default_state_root().join("bin");
            let flea_standalone = std::env::var("LOCALAPPDATA")
                .map(|l| std::path::PathBuf::from(l).join("Flea").join("flea-gui.exe"))
                .unwrap_or_default();
            let exe = [
                sys_bin.join("flea-gui.exe"),
                flea_standalone,
                local_bin.join("flea-gui.exe"),
                sys_bin.join("obuntu-win-files.exe"),
                local_bin.join("obuntu-win-files.exe"),
            ]
            .into_iter()
            .find(|p| p.is_file())
            .unwrap_or_else(|| local_bin.join("obuntu-win-files.exe"));
            if admin {
                let _ = shell_execute_verb("runas", &exe.to_string_lossy(), "");
            } else {
                let _ = spawn_gui_detached(&exe, &[]);
            }
            Ok(())
        }
        "email" => win_ops::smart_open("mailto:"),
        "settings" => win_ops::smart_open("ms-settings:"),
        "" => Ok(()),
        other => {
            if admin {
                let _ = shell_execute_verb("runas", other, "");
                Ok(())
            } else {
                win_ops::smart_open(other)
            }
        }
    }
}

fn handle_wpctl(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("get-volume");
    match sub {
        "get-volume" => {
            let st = win_sys::query_audio_status();
            println!("{}", format_wpctl_volume(&st));
            Ok(())
        }
        "set-volume" => {
            // wpctl set-volume [-l 1.0] @DEFAULT_AUDIO_SINK@ 5%+
            let cur = win_sys::query_audio_status();
            let val_tok = args.last().map(String::as_str).unwrap_or("50%");
            if let Some(target) = parse_wpctl_volume_target(val_tok, cur.volume_pct) {
                let _ = win_sys::set_audio_volume_pct(target);
            }
            Ok(())
        }
        "set-mute" => {
            let cur = win_sys::query_audio_status();
            let mode = args.last().map(String::as_str).unwrap_or("toggle");
            let next = match mode {
                "1" | "true" | "mute" => true,
                "0" | "false" | "unmute" => false,
                _ => !cur.muted,
            };
            let _ = win_sys::set_audio_mute(next);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn handle_brightnessctl(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a.contains("kbd_backlight")) {
        // Most Windows laptops do not expose WMI keyboard backlight; return empty cleanly
        return Ok(());
    }
    if let Some(pos) = args.iter().position(|a| a == "set" || a == "s") {
        let raw = args.get(pos + 1).map(String::as_str).unwrap_or("70%");
        let pct = raw.trim_end_matches('%').parse::<u8>().unwrap_or(70).min(100);
        let _ = win_phase4::display_cli(&["display".into(), "brightness".into(), pct.to_string()], false);
        return Ok(());
    }
    let cur = win_native::get_monitor_brightness_native().unwrap_or(100);
    println!("{}", format_brightnessctl_machine(cur));
    Ok(())
}

fn handle_nmcli(args: &[String]) -> Result<(), String> {
    let joined = args.join(" ").to_ascii_lowercase();
    let net = win_sys::query_network_status();

    if joined.contains("radio wifi") {
        println!("{}", if net.wifi_ssid.is_some() || net.connected { "enabled" } else { "disabled" });
        return Ok(());
    }
    if joined.contains("connection show") {
        if let Some(ts) = &net.tailscale_ip {
            if !ts.is_empty() {
                println!("wireguard:activated");
            }
        }
        return Ok(());
    }
    if joined.contains("wifi list") {
        let out = Command::new("netsh.exe")
            .args(["wlan", "show", "networks", "mode=bssid"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        for l in parse_netsh_wifi_scan(&out, net.wifi_ssid.as_deref()) {
            println!("{l}");
        }
        return Ok(());
    }
    if joined.contains("dev wifi") || joined.contains("device wifi") {
        if let Some(ssid) = &net.wifi_ssid {
            println!("yes:{}", escape_nmcli_terse(ssid));
        }
        return Ok(());
    }
    // Generic `nmcli -t -f DEVICE,TYPE[,STATE,CONNECTION] device`
    let has_state = joined.contains("state");
    if has_state {
        if let Some(ssid) = &net.wifi_ssid {
            println!("Wi-Fi:wifi:connected:{}", escape_nmcli_terse(ssid));
        } else {
            println!("Wi-Fi:wifi:disconnected:");
        }
        println!(
            "Ethernet:ethernet:{}:{}",
            if net.ethernet_up { "connected" } else { "disconnected" },
            if net.ethernet_up { "Ethernet" } else { "" }
        );
    } else {
        println!("Wi-Fi:wifi");
        println!("Ethernet:ethernet");
    }
    Ok(())
}

fn notify_store_path() -> std::path::PathBuf {
    obuntu_win_core::theme::default_state_root()
        .join("state")
        .join("notify.json")
}

fn load_notify_store() -> serde_json::Value {
    let p = notify_store_path();
    std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({ "dnd": false, "next_id": 1, "items": [] }))
}

fn save_notify_store(val: &serde_json::Value) {
    let p = notify_store_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&p, serde_json::to_string_pretty(val).unwrap_or_default());
}

fn handle_notify_send(args: &[String]) -> Result<(), String> {
    let mut urgency = NotifyUrgency::Normal;
    let mut app_name = "Obuntu".to_string();
    let mut pos = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-u" | "--urgency" => {
                if let Some(v) = args.get(i + 1) {
                    urgency = NotifyUrgency::parse(v);
                }
                i += 2;
            }
            "-a" | "--app-name" => {
                if let Some(v) = args.get(i + 1) {
                    app_name = v.clone();
                }
                i += 2;
            }
            "-i" | "--icon" | "-t" | "--expire-time" | "-c" | "--category" | "-h" | "--hint" => {
                i += 2;
            }
            s if s.starts_with('-') => i += 1,
            other => {
                pos.push(other);
                i += 1;
            }
        }
    }
    let title = pos.first().copied().unwrap_or("Obuntu");
    let body = if pos.len() > 1 { pos[1..].join(" ") } else { String::new() };

    let mut store = load_notify_store();
    let dnd = store.get("dnd").and_then(|v| v.as_bool()).unwrap_or(false);
    let id = store.get("next_id").and_then(|v| v.as_u64()).unwrap_or(1);
    store["next_id"] = serde_json::json!(id + 1);
    let urg_num = match urgency {
        NotifyUrgency::Normal => 1,
        NotifyUrgency::Warn => 1,
        NotifyUrgency::Critical => 2,
    };
    if let Some(arr) = store.get_mut("items").and_then(|v| v.as_array_mut()) {
        arr.insert(
            0,
            serde_json::json!({
                "id": id,
                "app": app_name,
                "summary": title,
                "body": body,
                "urgency": urg_num,
                "on_screen": !dnd,
                "desktop_entry": ""
            }),
        );
        arr.truncate(50);
    }
    save_notify_store(&store);

    if dnd && !matches!(urgency, NotifyUrgency::Critical) {
        return Ok(());
    }
    win_ops::send_local_notification(title, &body, urgency)
}

fn handle_obuntu_osd(args: &[String]) -> Result<(), String> {
    let kind = args.first().map(String::as_str).unwrap_or("");
    let quiet = args.iter().any(|a| a == "--quiet");
    if kind == "brightness" && args.get(1).map(String::as_str) == Some("set") {
        if let Some(v) = args.get(2) {
            let _ = win_phase4::display_cli(&["display".into(), "brightness".into(), v.clone()], false);
            if !quiet {
                let _ = win_ops::send_local_notification("Brightness", &format!("{v}%"), NotifyUrgency::Normal);
            }
        }
        return Ok(());
    }
    if !quiet && !args.is_empty() {
        let _ = win_ops::send_local_notification("Obuntu", &args.join(" "), NotifyUrgency::Normal);
    }
    Ok(())
}

fn handle_obuntu_secureboot(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "firmware" => {
            let _ = Command::new("shutdown.exe").args(["/r", "/fw", "/t", "5"]).spawn();
            Ok(())
        }
        "restart" => {
            let _ = Command::new("shutdown.exe").args(["/r", "/t", "5"]).spawn();
            Ok(())
        }
        _ => {
            let sec = win_ops::collect_security_summary();
            println!("{}", build_secureboot_qml_json(sec.secure_boot_enabled));
            Ok(())
        }
    }
}

fn handle_obuntu_malware(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "quarantine" => {
            println!("[]");
            Ok(())
        }
        "update" => {
            let mp = r"C:\Program Files\Windows Defender\MpCmdRun.exe";
            let _ = Command::new(mp)
                .arg("-SignatureUpdate")
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            Ok(())
        }
        _ => {
            let sec = win_ops::collect_security_summary();
            println!("{}", build_malware_qml_json(sec.defender_service_ok));
            Ok(())
        }
    }
}

fn handle_obuntu_netinfo(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("active");
    if sub == "ping" {
        let host = args.get(1).map(String::as_str).unwrap_or("1.1.1.1");
        let out = Command::new("ping.exe")
            .args(["-n", "1", "-w", "1000", host])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let (ok, ms) = parse_windows_ping_ms(&out);
        println!("{}", serde_json::json!({ "ok": ok, "ms": ms }));
        return Ok(());
    }
    let net = win_sys::query_network_status();
    println!("{}", build_netinfo_active_json(&net));
    Ok(())
}

fn handle_obuntu_network(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("radio") {
        let net = win_sys::query_network_status();
        println!("{}", serde_json::json!({ "airplane": false, "wifi": net.wifi_ssid.is_some() || net.connected }));
        return Ok(());
    }
    win_ops::smart_open("ms-settings:network")
}

fn handle_obuntu_vpn(_args: &[String]) -> Result<(), String> {
    let net = win_sys::query_network_status();
    println!(
        "{}",
        serde_json::json!({
            "active": net.tailscale_ip.is_some(),
            "provider": if net.tailscale_ip.is_some() { "tailscale" } else { "none" },
            "ip": net.tailscale_ip,
            "connections": []
        })
    );
    Ok(())
}

fn handle_obuntu_tailscale(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("accounts");
    if sub == "multi" {
        println!("[]");
        return Ok(());
    }
    let net = win_sys::query_network_status();
    println!(
        "{}",
        serde_json::json!({
            "installed": net.tailscale_ip.is_some(),
            "ip": net.tailscale_ip,
            "accounts": []
        })
    );
    Ok(())
}

fn handle_obuntu_notify_ctl(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("history");
    let mut store = load_notify_store();
    match sub {
        "dnd" => {
            let cur = store.get("dnd").and_then(|v| v.as_bool()).unwrap_or(false);
            let mode = args.get(1).map(String::as_str).unwrap_or("status");
            let next = match mode {
                "on" | "1" | "true" => true,
                "off" | "0" | "false" => false,
                "toggle" => !cur,
                _ => {
                    println!("{}", if cur { "on" } else { "off" });
                    return Ok(());
                }
            };
            store["dnd"] = serde_json::json!(next);
            save_notify_store(&store);
            println!("{}", if next { "on" } else { "off" });
            Ok(())
        }
        "history" => {
            let items = store.get("items").cloned().unwrap_or_else(|| serde_json::json!([]));
            println!("{}", serde_json::to_string(&items).unwrap_or_else(|_| "[]".into()));
            Ok(())
        }
        "remove" => {
            if let Some(id_s) = args.get(1) {
                if let Ok(id) = id_s.parse::<u64>() {
                    if let Some(arr) = store.get_mut("items").and_then(|v| v.as_array_mut()) {
                        arr.retain(|x| x.get("id").and_then(|v| v.as_u64()) != Some(id));
                    }
                    save_notify_store(&store);
                }
            }
            Ok(())
        }
        "dismiss-all" | "clear" => {
            store["items"] = serde_json::json!([]);
            save_notify_store(&store);
            Ok(())
        }
        "dismiss" => {
            if let Some(arr) = store.get_mut("items").and_then(|v| v.as_array_mut()) {
                if !arr.is_empty() {
                    arr.remove(0);
                }
            }
            save_notify_store(&store);
            Ok(())
        }
        "center" => {
            let _ = try_qs_ipc("notifications", "toggle", &[]);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn handle_obuntu_display(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("state");
    match sub {
        "night" | "night-light" => {
            let mode = args.get(1).map(String::as_str).unwrap_or("on");
            let (enabled, k) = match mode {
                "off" | "0" => (false, 6500),
                "on" | "1" => (true, 3600),
                other => {
                    let parsed = other.parse::<u32>().unwrap_or(3600);
                    (parsed < 6000, parsed)
                }
            };
            let _ = win_phase4::apply_night_light_kelvin(k);
            let nl_path = obuntu_win_core::theme::default_state_root().join("current/nightlight.json");
            if let Some(p) = nl_path.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let _ = std::fs::write(
                &nl_path,
                serde_json::json!({ "enabled": enabled, "kelvin": k }).to_string(),
            );
            Ok(())
        }
        _ => {
            let displays = win_phase4::enumerate_displays();
            println!("{}", build_display_qml_json(&displays));
            Ok(())
        }
    }
}

fn parse_hwnd_arg(raw: &str) -> Option<u64> {
    let cleaned = raw
        .trim()
        .trim_start_matches("address:")
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    u64::from_str_radix(cleaned, 16)
        .ok()
        .or_else(|| cleaned.parse::<u64>().ok())
}

fn handle_obuntu_window(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("layout");
    match sub {
        "layout" => {
            let arg1 = args.get(1).map(String::as_str).unwrap_or("");
            match arg1 {
                "status" => {
                    let lay = match win_ops::send_wm_ipc(&WmCommand::GetState) {
                        Some(WmResponse::Ok { state: Some(st) }) => match st.layout {
                            obuntu_win_core::layout::LayoutMode::Dwindle => "tiling",
                            obuntu_win_core::layout::LayoutMode::Master => "master",
                            _ => "floating",
                        },
                        _ => "tiling",
                    };
                    println!("{}", serde_json::json!({ "layout": lay }));
                }
                "tiling" | "dwindle" => {
                    let _ = win_ops::send_wm_ipc(&WmCommand::SetLayout {
                        mode: obuntu_win_core::layout::LayoutMode::Dwindle,
                    });
                    let _ = std::fs::create_dir_all(obuntu_config_dir());
                    let _ = std::fs::write(obuntu_config_dir().join("window-layout.conf"), "# obuntu-layout: tiling\n");
                }
                "master" | "stacked" => {
                    let _ = win_ops::send_wm_ipc(&WmCommand::SetLayout {
                        mode: obuntu_win_core::layout::LayoutMode::Master,
                    });
                    let _ = std::fs::create_dir_all(obuntu_config_dir());
                    let _ = std::fs::write(
                        obuntu_config_dir().join("window-layout.conf"),
                        format!("# obuntu-layout: {arg1}\n"),
                    );
                }
                "floating" | "float" | "freedom" => {
                    let _ = win_ops::send_wm_ipc(&WmCommand::SetLayout {
                        mode: obuntu_win_core::layout::LayoutMode::Floating,
                    });
                    let _ = std::fs::create_dir_all(obuntu_config_dir());
                    let _ = std::fs::write(obuntu_config_dir().join("window-layout.conf"), "# obuntu-layout: freedom\n");
                }
                _ => {
                    let _ = win_ops::send_wm_ipc(&WmCommand::CycleLayout);
                }
            }
            Ok(())
        }
        "minimise" | "minimize" => {
            let hwnd = args.get(1).and_then(|s| parse_hwnd_arg(s));
            let _ = win_ops::send_wm_ipc(&WmCommand::MinimizeWindow { hwnd });
            Ok(())
        }
        "restore" => {
            if let Some(hwnd) = args.get(1).and_then(|s| parse_hwnd_arg(s)) {
                let _ = win_ops::send_wm_ipc(&WmCommand::FocusWindow { hwnd });
            } else {
                let _ = win_ops::send_wm_ipc(&WmCommand::RestoreLastMinimized);
            }
            Ok(())
        }
        "restore-all" => {
            let _ = win_ops::send_wm_ipc(&WmCommand::RestoreAllMinimized);
            Ok(())
        }
        "list" => {
            let mut out = Vec::new();
            if let Some(WmResponse::Ok { state: Some(st) }) =
                win_ops::send_wm_ipc(&WmCommand::GetState)
            {
                for w in st.windows.iter().filter(|w| w.minimized) {
                    out.push(serde_json::json!({
                        "address": format!("0x{:x}", w.hwnd),
                        "title": w.title,
                        "class": w.process_name.strip_suffix(".exe").unwrap_or(&w.process_name)
                    }));
                }
            }
            println!("{}", serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()));
            Ok(())
        }
        "desktop" => {
            let _ = win_ops::send_wm_ipc(&WmCommand::ToggleShowDesktop);
            Ok(())
        }
        "float-pin" => {
            let hwnd = args.get(1).and_then(|s| parse_hwnd_arg(s));
            let _ = win_ops::send_wm_ipc(&WmCommand::FloatPin { hwnd });
            Ok(())
        }
        "maximize" => {
            let _ = win_ops::send_wm_ipc(&WmCommand::SnapWindow {
                hwnd: None,
                zone: "maximize".into(),
            });
            Ok(())
        }
        "snap" => {
            let zone = args.get(1).map(String::as_str).unwrap_or("center").to_string();
            let _ = win_ops::send_wm_ipc(&WmCommand::SnapWindow { hwnd: None, zone });
            Ok(())
        }
        "aspect" => {
            let _ = win_ops::send_wm_ipc(&WmCommand::ToggleAspectCenter);
            Ok(())
        }
        "close" => {
            if let Some(hwnd) = args.get(1).and_then(|s| parse_hwnd_arg(s)) {
                let _ = win_ops::send_wm_ipc(&WmCommand::CloseWindow { hwnd });
            } else {
                let _ = win_ops::send_wm_ipc(&WmCommand::CloseActive);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn handle_obuntu_dock(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("get");
    let cfg_path = obuntu_config_dir().join("dock-settings.json");
    let mut cfg = DockSettings::load();
    match sub {
        "pin" | "unpin" => {
            if let Some(entry_id) = args.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let dock_path = obuntu_config_dir().join("dock.json");
                let mut pins: Vec<serde_json::Value> = std::fs::read_to_string(&dock_path)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default();
                if sub == "unpin" {
                    pins.retain(|p| {
                        p.get("entryId").and_then(|v| v.as_str()) != Some(entry_id)
                            && p.get("name")
                                .and_then(|v| v.as_str())
                                .map(|n| !n.eq_ignore_ascii_case(entry_id))
                                .unwrap_or(true)
                    });
                } else if !pins.iter().any(|p| p.get("entryId").and_then(|v| v.as_str()) == Some(entry_id)) {
                    let pretty = entry_id
                        .replace('-', " ")
                        .split_whitespace()
                        .map(|w| {
                            let mut cs = w.chars();
                            match cs.next() {
                                Some(c) => format!("{}{}", c.to_uppercase(), cs.as_str()),
                                None => String::new(),
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    pins.push(serde_json::json!({
                        "name": pretty,
                        "entryId": entry_id,
                        "cmd": format!("obuntu-launch {entry_id}"),
                        "appIds": [entry_id],
                    }));
                }
                let _ = std::fs::create_dir_all(obuntu_config_dir());
                let _ = std::fs::write(&dock_path, serde_json::to_string_pretty(&pins).unwrap_or_default());
            }
            println!("{}", serde_json::json!({ "ok": true }));
            return Ok(());
        }
        "set" => {
            if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
                match k.as_str() {
                    "size" => cfg.size = v.clone(),
                    "autohide" => {
                        cfg.autohide = if v == "toggle" {
                            if cfg.autohide == "off" { "smart".into() } else { "off".into() }
                        } else {
                            v.clone()
                        };
                    }
                    "style" => {
                        cfg.style = if v == "toggle" {
                            if cfg.style == "spacedock" { "obuntu".into() } else { "spacedock".into() }
                        } else {
                            v.clone()
                        };
                    }
                    _ => {}
                }
                let _ = std::fs::create_dir_all(obuntu_config_dir());
                let _ = std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap_or_default());
            }
        }
        _ => {}
    }
    println!("{}", serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into()));
    Ok(())
}

fn handle_obuntu_theme_set(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--extras-json") {
        println!("{{}}");
        return Ok(());
    }
    if let Some(pos) = args.iter().position(|a| a == "--mode") {
        let mode = args.get(pos + 1).map(String::as_str).unwrap_or("toggle");
        let cur_dir = obuntu_win_core::theme::default_state_root().join("current");
        let active = obuntu_win_core::theme::load_active_theme(Some(&cur_dir));
        let want_light = match mode {
            "light" => true,
            "dark" => false,
            _ => !active.is_light(),
        };
        let target = if want_light { "obuntu-paper" } else { "obuntu-obsidian" };
        return win_ops::apply_theme(target, false).map(|_| ());
    }
    if args.iter().any(|a| a == "--list") {
        let cur_dir = obuntu_win_core::theme::default_state_root().join("current");
        let active = obuntu_win_core::theme::load_active_theme(Some(&cur_dir));
        let cat = obuntu_win_core::theme::ThemeCatalog::embedded().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for t in cat.themes.values() {
            out.push(serde_json::json!({
                "id": t.id,
                "name": t.name,
                "appearance": if t.is_light() { "light" } else { "dark" },
                "current": t.id == active.id,
                "colors": t.colors,
            }));
        }
        println!("{}", serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()));
        return Ok(());
    }
    if args.iter().any(|a| a == "--cycle") {
        let cur_dir = obuntu_win_core::theme::default_state_root().join("current");
        let active = obuntu_win_core::theme::load_active_theme(Some(&cur_dir));
        let cat = obuntu_win_core::theme::ThemeCatalog::embedded().map_err(|e| e.to_string())?;
        let ids: Vec<&str> = cat.themes.keys().map(String::as_str).collect();
        let pos = ids.iter().position(|&id| id == active.id).unwrap_or(0);
        let next = ids.get((pos + 1) % ids.len().max(1)).copied().unwrap_or("obuntu-obsidian");
        return win_ops::apply_theme(next, false).map(|_| ());
    }
    let id = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("obuntu-obsidian");
    win_ops::apply_theme(id, false).map(|_| ())
}

fn handle_obuntu_mem() -> Result<(), String> {
    let fp = win_ops::collect_footprint();
    println!(
        "{}",
        serde_json::json!({
            "used_mb": fp.used_ram_mb,
            "total_mb": fp.total_ram_mb,
            "free_mb": fp.free_ram_mb,
            "svchost_count": fp.svchost_count,
            "svchost_mb": fp.svchost_ram_mb,
            "mem_compression_mb": fp.mem_compression_mb,
            "explorer_mb": fp.explorer_ram_mb,
        })
    );
    Ok(())
}

fn handle_pkill(args: &[String]) -> Result<(), String> {
    let target = args
        .iter()
        .rfind(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("");
    if target.is_empty() {
        return Ok(());
    }
    let low = target.to_ascii_lowercase();
    // Never allow pkill to touch core OS/security processes
    if matches!(
        low.as_str(),
        "csrss" | "lsass" | "wininit" | "services" | "smss" | "msmpeng" | "nissrv" | "securityhealthservice" | "svchost"
    ) {
        return Err(format!("[security-guard] refused pkill on protected process '{target}'"));
    }
    let img = if low.ends_with(".exe") {
        target.to_string()
    } else {
        format!("{target}.exe")
    };
    let _ = Command::new("taskkill.exe")
        .args(["/IM", &img, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok(())
}

fn obuntu_shell_exe() -> std::path::PathBuf {
    let bin = obuntu_win_core::theme::default_state_root().join("bin");
    let cand = bin.join("obuntu-win-shell.exe");
    if cand.is_file() {
        cand
    } else {
        std::path::PathBuf::from("obuntu-win-shell.exe")
    }
}

fn handle_obuntu_menu(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("root");
    let low = sub.to_ascii_lowercase();
    if low == "emoji" {
        // Trigger native Windows Emoji Picker (Win+.) cleanly
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, VK_LWIN,
            VK_OEM_PERIOD,
        };
        unsafe {
            let mk = |vk: u16, flags: u32| INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let seq = [
                mk(VK_LWIN, 0),
                mk(VK_OEM_PERIOD, 0),
                mk(VK_OEM_PERIOD, KEYEVENTF_KEYUP),
                mk(VK_LWIN, KEYEVENTF_KEYUP),
            ];
            SendInput(seq.len() as u32, seq.as_ptr(), std::mem::size_of::<INPUT>() as i32);
        }
        return Ok(());
    }
    let handled = match low.as_str() {
        "system" | "power" => try_qs_ipc("panel", "toggle", &["session"]),
        "themes" | "appearance" | "look" => try_qs_ipc("appearance", "open", &["theme"]),
        "grid" => try_qs_ipc("appgrid", "open", &[]) || try_qs_ipc("launcher", "open", &["apps"]),
        "apps" => try_qs_ipc("launcher", "open", &["apps"]),
        "setup" | "settings" => try_qs_ipc("launcher", "open", &["root"]),
        other => try_qs_ipc("launcher", "open", &[other]),
    };
    if handled {
        return Ok(());
    }
    let shell = obuntu_shell_exe();
    match low.as_str() {
        "system" | "power" => {
            let _ = spawn_gui_detached(&shell, &["--power"]);
        }
        "setup" | "settings" => {
            let _ = spawn_gui_detached(&shell, &["--setup"]);
        }
        "trigger.capture" | "capture" => {
            let _ = spawn_gui_detached(&shell, &["--snip"]);
        }
        _ => {
            let _ = spawn_gui_detached(&shell, &["--palette"]);
        }
    }
    Ok(())
}

fn handle_obuntu_cooling(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    if sub == "set" {
        let mode = args.get(1).map(String::as_str).unwrap_or("balanced");
        let scheme = match mode.to_ascii_lowercase().as_str() {
            "quiet" | "saver" | "low" => "saver",
            "performance" | "perf" | "high" => "performance",
            _ => "balanced",
        };
        let _ = win_sys::set_power_scheme(scheme);
    }
    let st = win_sys::query_power_status();
    println!("{}", build_cooling_qml_json(&st.active_scheme));
    Ok(())
}

fn set_windows_wallpaper_file(path: &str) {
    let _ = win_ops::reg_set_sz(r"HKCU\Control Panel\Desktop", "Wallpaper", path);
    let wp_w: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::SystemParametersInfoW(
            0x0014,
            0,
            wp_w.as_ptr() as *mut _,
            0x0001 | 0x0002,
        );
    }
}

fn handle_obuntu_wallpaper(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let wp_dir = obuntu_win_core::theme::default_state_root().join("wallpapers");
    match sub {
        "set" => {
            if let Some(path) = args.get(1) {
                set_windows_wallpaper_file(path);
            }
            Ok(())
        }
        "next" => {
            let mut files: Vec<String> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&wp_dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file() {
                        files.push(p.display().to_string());
                    }
                }
            }
            files.sort();
            if !files.is_empty() {
                let cur = win_ops::reg_query_sz(r"HKCU\Control Panel\Desktop", "Wallpaper")
                    .unwrap_or_default();
                let pos = files.iter().position(|f| f.eq_ignore_ascii_case(&cur)).unwrap_or(0);
                let next = &files[(pos + 1) % files.len()];
                set_windows_wallpaper_file(next);
            }
            Ok(())
        }
        "theme" => {
            let cur = obuntu_win_core::theme::default_state_root().join("current");
            let theme = obuntu_win_core::theme::load_active_theme(Some(&cur));
            win_ops::install_obuntu_wallpapers_and_fonts(&theme.id, false, false, false);
            Ok(())
        }
        _ => {
            let mut items = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&wp_dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file() {
                        let name = p
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("wallpaper")
                            .to_string();
                        items.push(serde_json::json!({
                            "kind": "image",
                            "name": name,
                            "path": p.display().to_string(),
                        }));
                    }
                }
            }
            println!("{}", serde_json::to_string(&items).unwrap_or_else(|_| "[]".into()));
            Ok(())
        }
    }
}

fn handle_obuntu_bar(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("get");
    let mut cfg = BarConfig::load();
    match sub {
        "toggle" => {
            cfg.visible = !cfg.visible;
            let _ = std::fs::create_dir_all(obuntu_config_dir());
            let _ = std::fs::write(
                obuntu_config_dir().join("bar.json"),
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }
        "settings" => {
            let _ = try_qs_ipc("barsettings", "toggle", &[]);
            return Ok(());
        }
        "set" => {
            if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
                match k.as_str() {
                    "visible" => cfg.visible = if v == "toggle" { !cfg.visible } else { v == "true" || v == "1" },
                    "autohide" => cfg.autohide = if v == "toggle" { !cfg.autohide } else { v == "true" || v == "1" },
                    "clock" => cfg.clock = v.clone(),
                    "date" => cfg.date = v.clone(),
                    "seconds" => cfg.seconds = if v == "toggle" { !cfg.seconds } else { v == "true" || v == "1" },
                    _ => {}
                }
                let _ = std::fs::create_dir_all(obuntu_config_dir());
                let _ = std::fs::write(
                    obuntu_config_dir().join("bar.json"),
                    serde_json::to_string_pretty(&cfg).unwrap_or_default(),
                );
            }
        }
        _ => {}
    }
    println!("{}", serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into()));
    Ok(())
}

fn handle_obuntu_titlebars(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("get");
    let p = obuntu_config_dir().join("titlebars.json");
    let mut obj: serde_json::Map<String, serde_json::Value> = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| {
            let mut m = serde_json::Map::new();
            m.insert("enabled".into(), serde_json::Value::Bool(true));
            m.insert("dark".into(), serde_json::Value::Bool(true));
            m
        });
    if sub == "set" {
        if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
            let parsed = if v == "true" {
                serde_json::Value::Bool(true)
            } else if v == "false" {
                serde_json::Value::Bool(false)
            } else {
                serde_json::Value::String(v.clone())
            };
            obj.insert(k.clone(), parsed);
            let _ = std::fs::create_dir_all(obuntu_config_dir());
            let _ = std::fs::write(
                &p,
                serde_json::to_string_pretty(&serde_json::Value::Object(obj.clone())).unwrap_or_default(),
            );
            let _ = win_ops::send_wm_ipc(&WmCommand::ReloadConfig);
        }
    }
    println!(
        "{}",
        serde_json::to_string(&serde_json::Value::Object(obj)).unwrap_or_else(|_| "{}".into())
    );
    Ok(())
}

fn handle_obuntu_font(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let p = obuntu_config_dir().join("appearance.json");
    let mut app = AppearanceConfig::load();
    match sub {
        "set" => {
            let kind = args.get(1).map(String::as_str).unwrap_or("ui");
            if let Some(fam) = args.get(2) {
                if kind == "mono" {
                    app.mono_font = fam.clone();
                } else {
                    app.ui_font = fam.clone();
                }
                let _ = std::fs::create_dir_all(obuntu_config_dir());
                let _ = std::fs::write(&p, serde_json::to_string_pretty(&app).unwrap_or_default());
            }
            Ok(())
        }
        "reset" => {
            app = AppearanceConfig::default();
            let _ = std::fs::create_dir_all(obuntu_config_dir());
            let _ = std::fs::write(&p, serde_json::to_string_pretty(&app).unwrap_or_default());
            Ok(())
        }
        _ => {
            println!(
                "{}",
                serde_json::json!({
                    "ui": app.ui_font,
                    "mono": app.mono_font,
                    "families": ["Inter", "JetBrains Mono", "Segoe UI", "Cascadia Mono", "Consolas"]
                })
            );
            Ok(())
        }
    }
}

fn handle_obuntu_expose(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("toggle");
    let fn_name = match sub {
        "app" => "app",
        "all" => "all",
        "close" => "close",
        _ => "toggle",
    };
    if try_qs_ipc("expose", fn_name, &[]) {
        return Ok(());
    }
    let shell = obuntu_shell_exe();
    let _ = spawn_gui_detached(&shell, &["--switcher"]);
    Ok(())
}

fn handle_obuntu_app(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    let target = args.get(1).map(String::as_str).unwrap_or("");
    if sub == "uninstall" && !target.is_empty() {
        let (prot, _) = obuntu_win_core::win_phase5_core::classify_installed_app(target, "");
        if prot {
            return Err(format!("[security-guard] refused to uninstall protected app '{target}'"));
        }
        if let Some(wg) = find_winget_exe() {
            let _ = Command::new(wg)
                .args(["uninstall", "--name", target, "--silent"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        return Ok(());
    }
    let (protected, _) = obuntu_win_core::win_phase5_core::classify_installed_app(target, "");
    let is_builtin_win = target.starts_with("win-") || target.starts_with("obuntu-");
    let removable = !protected && !is_builtin_win;
    println!(
        "{}",
        serde_json::json!({
            "id": target,
            "name": target,
            "what": target,
            "package": target,
            "source": "windows",
            "source_label": if is_builtin_win { "Windows / Obuntu System" } else { "Windows App" },
            "scope": if is_builtin_win { "system" } else { "user" },
            "removable": removable,
            "reason": if removable { "" } else { "Core Windows or Obuntu system component." },
            "data_note": "Your personal files and project folders are kept.",
            "needs_root": false
        })
    );
    Ok(())
}

fn query_clip_pipe(req: &ClipPipeRequest) -> Option<ClipPipeResponse> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    };
    let pipe_w: Vec<u16> = std::ffi::OsStr::new(CLIPBOARD_PIPE_NAME)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            pipe_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let wire = encode_line(req).ok()?;
    let mut written = 0u32;
    let ok_w = unsafe {
        WriteFile(handle, wire.as_ptr(), wire.len() as u32, &mut written, std::ptr::null_mut())
    };
    let mut resp = None;
    if ok_w != 0 {
        let mut buf = vec![0u8; 65536];
        let mut read_n = 0u32;
        let ok_r = unsafe {
            ReadFile(handle, buf.as_mut_ptr(), buf.len() as u32, &mut read_n, std::ptr::null_mut())
        };
        if ok_r != 0 && read_n > 0 {
            let s = String::from_utf8_lossy(&buf[..read_n as usize]);
            resp = decode_line::<ClipPipeResponse>(&s).ok();
        }
    }
    unsafe { CloseHandle(handle) };
    resp
}

fn handle_cliphist(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "wipe" => {
            let _ = query_clip_pipe(&ClipPipeRequest::Wipe);
            let _ = win32_clipboard_set("");
            Ok(())
        }
        "decode" => {
            let idx = args
                .get(1)
                .and_then(|s| s.split('\t').next())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if let Some(resp) = query_clip_pipe(&ClipPipeRequest::List) {
                if let Some(item) = resp.entries.get(idx) {
                    print!("{}", item.text);
                    return Ok(());
                }
            }
            print!("{}", win32_clipboard_get());
            Ok(())
        }
        _ => {
            if let Some(resp) = query_clip_pipe(&ClipPipeRequest::List) {
                for (i, e) in resp.entries.iter().enumerate() {
                    println!("{i}\t{}", e.redacted_preview);
                }
            } else {
                let cur = win32_clipboard_get();
                if !cur.is_empty() {
                    println!("0\t{}", cur.replace(['\r', '\n'], " ").chars().take(160).collect::<String>());
                }
            }
            Ok(())
        }
    }
}

fn handle_pactl(args: &[String]) -> Result<(), String> {
    let joined = args.join(" ").to_ascii_lowercase();
    if joined.contains("list sinks") {
        let st = win_sys::query_audio_status();
        println!("{}", build_pactl_sinks_json(&st));
    }
    Ok(())
}

fn handle_powerprofilesctl(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("get");
    match sub {
        "set" => {
            let p = args.get(1).map(String::as_str).unwrap_or("balanced");
            let scheme = match p {
                "power-saver" | "saver" => "saver",
                "performance" => "performance",
                _ => "balanced",
            };
            let _ = win_sys::set_power_scheme(scheme);
            Ok(())
        }
        "list" => {
            let cur = map_scheme_to_powerprofilesctl(&win_sys::query_power_status().active_scheme);
            for prof in ["performance", "balanced", "power-saver"] {
                println!("{} {prof}:", if prof == cur { "*" } else { " " });
            }
            Ok(())
        }
        _ => {
            let st = win_sys::query_power_status();
            println!("{}", map_scheme_to_powerprofilesctl(&st.active_scheme));
            Ok(())
        }
    }
}

// ============================================================================
// Phase 8: Complete Zero-Dead-Click Obuntu Desktop Shims (AI, Setup, Awake,
// Toggle, Clipboard, Hotkeys, Power, Restart, Icons, Optional Panels)
// ============================================================================

fn handle_obuntu_ai(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("panel");
    match sub {
        "panel" => {
            if !try_qs_ipc("aihub", "toggle", &["providers"]) {
                let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--ai"]);
            }
            Ok(())
        }
        "threads" => {
            if !try_qs_ipc("aihub", "toggle", &["threads"]) {
                let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--ai"]);
            }
            Ok(())
        }
        "overlay" => {
            let prefix = args.get(1).map(String::as_str).unwrap_or("");
            let trig = std::env::temp_dir().join("obuntu-qs-ai.trigger");
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = std::fs::write(
                &trig,
                serde_json::json!({ "query": prefix, "ts": ts }).to_string(),
            );
            if !try_qs_ipc("ai", "open", &[prefix]) {
                let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--ai"]);
            }
            Ok(())
        }
        "providers" | "status" => {
            let inv = crate::win_ai::collect_ai_inventory();
            let has_ollama = !inv.ollama_models.is_empty()
                || inv.providers_detected.iter().any(|p| p.eq_ignore_ascii_case("ollama"));
            let providers: Vec<serde_json::Value> = inv
                .providers_detected
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "id": p.to_ascii_lowercase(),
                        "label": p,
                        "kind": if p.eq_ignore_ascii_case("ollama") { "local" } else { "subscription" },
                        "installed": true,
                        "connected": true,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "policy": {
                        "mode": if inv.policy.enabled { "hybrid" } else { "local" },
                        "allow_cloud_providers": inv.policy.enabled,
                        "allow_subscriptions": true,
                        "redact_pii": true,
                    },
                    "backend": if has_ollama { "ollama" } else { "local" },
                    "providers": providers,
                    "routes": { "ask": inv.policy.default_provider, "cmd": "auto", "computer": "auto" },
                })
            );
            Ok(())
        }
        "usage" => {
            println!(
                "{}",
                serde_json::json!({
                    "requests_24h": 0, "requests_7d": 0,
                    "est_tokens_24h": 0, "est_tokens_7d": 0,
                    "computer_actions_24h": 0, "by_provider": {}
                })
            );
            Ok(())
        }
        "routes" => {
            println!("{}", serde_json::json!({ "ask": "auto", "cmd": "auto", "computer": "auto" }));
            Ok(())
        }
        "ask" => {
            let prompt = args.last().map(String::as_str).unwrap_or("");
            let (safe_prompt, _) = obuntu_win_core::redact::redact_secrets(prompt);
            println!(
                "{}",
                serde_json::json!({
                    "backend": "local",
                    "response": format!("PII-redacted query received: \"{}\". Install Ollama (`obuntu-win apt install ollama`) or connect a provider in AI Hub (Super+Ctrl+X).", safe_prompt),
                    "command": ""
                })
            );
            Ok(())
        }
        _ => {
            let mut full = vec!["ai".to_string()];
            full.extend_from_slice(args);
            crate::win_ai::ai_cli(&full, false, args.iter().any(|a| a == "--json"))
        }
    }
}

pub fn try_qs_ipc_pub(target: &str, method: &str, args: &[&str]) -> bool {
    try_qs_ipc(target, method, args)
}

fn handle_obuntu_setup(args: &[String]) -> Result<(), String> {
    let sec = args.first().map(String::as_str).unwrap_or("appearance");
    if try_qs_ipc("panel", "toggle", &[sec]) {
        return Ok(());
    }
    let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--setup"]);
    Ok(())
}

fn signal_awake_watcher() {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    let name: Vec<u16> = std::ffi::OsStr::new(obuntu_win_core::awake::AWAKE_SYNC_EVENT_NAME)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    if !h.is_null() {
        unsafe {
            let _ = SetEvent(h);
            CloseHandle(h);
        }
    }
}

fn eval_live_awake_status(
    paths: &obuntu_win_core::awake::AwakePaths,
) -> obuntu_win_core::awake::AwakeStatus {
    use windows_sys::Win32::Foundation::{BOOL, CloseHandle, HWND, INVALID_HANDLE_VALUE, LPARAM};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowTextLengthW, GetWindowTextW, IsWindowVisible,
    };

    let _ = paths.ensure_defaults();
    let mut sps: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    let on_ac = if unsafe { GetSystemPowerStatus(&mut sps) } != 0 {
        sps.ACLineStatus == 1 || (sps.BatteryFlag & 128) != 0
    } else {
        true
    };
    let mode = paths.read_mode();
    let force = paths.is_force_on();
    let keep_display = paths.is_keep_display();
    let rules = paths.read_rules();

    let mut procs = Vec::new();
    let mut titles = Vec::new();
    if !force
        && !rules.is_empty()
        && (mode == obuntu_win_core::awake::AwakeMode::Always || on_ac)
    {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    if len > 0 {
                        procs.push(String::from_utf16_lossy(&entry.szExeFile[..len]));
                    }
                    if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                        break;
                    }
                }
            }
            unsafe { CloseHandle(snap) };
        }
        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let out = &mut *(lparam as *mut Vec<String>);
            let tlen = GetWindowTextLengthW(hwnd);
            if tlen > 0 && tlen < 512 {
                let mut buf = vec![0u16; (tlen + 1) as usize];
                let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
                if got > 0 {
                    out.push(String::from_utf16_lossy(&buf[..got as usize]));
                }
            }
            let mut cbuf = [0u16; 128];
            let clen = GetClassNameW(hwnd, cbuf.as_mut_ptr(), cbuf.len() as i32);
            if clen > 0 {
                out.push(String::from_utf16_lossy(&cbuf[..clen as usize]));
            }
            1
        }
        unsafe {
            let _ = EnumWindows(Some(enum_cb), &mut titles as *mut Vec<String> as LPARAM);
        }
    }

    let status = obuntu_win_core::awake::evaluate_policy(
        mode,
        on_ac,
        force,
        keep_display,
        &rules,
        &procs,
        &titles,
        &paths.apps_file,
    );
    if status.active {
        paths.write_active_label(Some(&status.label));
    } else {
        paths.write_active_label(None);
    }
    status
}

pub fn handle_obuntu_awake(args: &[String]) -> Result<(), String> {
    let paths = obuntu_win_core::awake::AwakePaths::default_paths();
    paths.ensure_defaults()?;
    let as_json = args.iter().any(|a| a == "--json");
    let short = args.iter().any(|a| a == "--short");
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let sub = pos.first().copied().unwrap_or("status");

    match sub {
        "add" => {
            let app = pos.get(1..).map(|s| s.join(" ")).unwrap_or_default();
            let added = paths.add_rule(&app)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if added {
                let _ = crate::win_ops::send_local_notification(
                    "Keep-Awake Added",
                    &format!("'{}' will keep this PC awake ({} mode; screen still locks)", app.trim(), st.mode),
                    obuntu_win_core::subsystems::NotifyUrgency::Normal,
                );
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else if added {
                println!("Added '{}' to {}", app.trim(), paths.apps_file.display());
            } else {
                println!("'{}' is already in {}", app.trim(), paths.apps_file.display());
            }
        }
        "remove" | "rm" => {
            let app = pos.get(1..).map(|s| s.join(" ")).unwrap_or_default();
            let removed = paths.remove_rule(&app)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if removed {
                let _ = crate::win_ops::send_local_notification(
                    "Keep-Awake Removed",
                    &format!("Removed '{}' from Keep-Awake list", app.trim()),
                    obuntu_win_core::subsystems::NotifyUrgency::Normal,
                );
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else if removed {
                println!("Removed '{}'", app.trim());
            } else {
                println!("'{}' was not in {}", app.trim(), paths.apps_file.display());
            }
        }
        "force" => {
            let act = pos.get(1).copied().unwrap_or("toggle");
            let next = match act {
                "on" => true,
                "off" => false,
                _ => !paths.is_force_on(),
            };
            paths.set_force(next)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            let msg = if next {
                "Manual Stay-Awake ON (screen still locks for CE+)"
            } else {
                "Manual Stay-Awake OFF (automatic app rules active)"
            };
            let _ = crate::win_ops::send_local_notification(
                "Keep-Awake",
                msg,
                obuntu_win_core::subsystems::NotifyUrgency::Normal,
            );
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!("{msg}");
            }
        }
        "on" => {
            paths.set_force(true)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!("Keep-Awake manual override ON");
            }
        }
        "off" => {
            paths.set_force(false)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!("Keep-Awake manual override OFF");
            }
        }
        "toggle" | "menu" => {
            let next = !paths.is_force_on();
            paths.set_force(next)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            let msg = if next {
                "Manual Stay-Awake ON (screen still locks for CE+)"
            } else if let Some(ref r) = st.reason {
                return {
                    let note = format!("Manual override OFF; still staying awake for '{r}'");
                    let _ = crate::win_ops::send_local_notification(
                        "Keep-Awake",
                        &note,
                        obuntu_win_core::subsystems::NotifyUrgency::Normal,
                    );
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                    } else {
                        println!("{note}");
                    }
                    Ok(())
                };
            } else {
                "Stay-Awake OFF (normal sleep enabled)"
            };
            let _ = crate::win_ops::send_local_notification(
                "Keep-Awake",
                msg,
                obuntu_win_core::subsystems::NotifyUrgency::Normal,
            );
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!("{msg}");
            }
        }
        "mode" => {
            let m = pos.get(1).copied().unwrap_or("ac");
            if m != "ac" && m != "always" {
                return Err("Mode must be 'ac' or 'always'".into());
            }
            paths.set_mode(obuntu_win_core::awake::AwakeMode::parse(m))?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            let _ = crate::win_ops::send_local_notification(
                "Keep-Awake Mode",
                &format!("Set to: {m} (AC-only recommended for laptops)"),
                obuntu_win_core::subsystems::NotifyUrgency::Normal,
            );
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!("Keep-Awake mode set to '{m}'");
            }
        }
        "display" | "lock" => {
            let act = pos.get(1).copied().unwrap_or("toggle");
            // `lock off` or `display on` -> keep_display = true
            let next = match (sub, act) {
                ("lock", "off") | ("display", "on") => true,
                ("lock", "on") | ("display", "off") => false,
                _ => !paths.is_keep_display(),
            };
            paths.set_keep_display(next)?;
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!(
                    "Keep-Awake display lock: {}",
                    if next { "OFF (screen stays awake)" } else { "ON (CE+ screen lock active)" }
                );
            }
        }
        "sync" => {
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            }
        }
        "list" | "status" | _ => {
            let st = eval_live_awake_status(&paths);
            signal_awake_watcher();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else if short {
                if !st.label.is_empty() {
                    println!("{}", st.label);
                }
            } else {
                println!(
                    "State: {}",
                    if st.active {
                        format!("ACTIVE ({})", st.label)
                    } else {
                        "idle".to_string()
                    }
                );
                println!(
                    "Mode:  {} | AC power: {} | Screen lock: {}",
                    st.mode,
                    if st.on_ac { "yes" } else { "no" },
                    if st.keep_display { "off" } else { "enforced (CE+)" }
                );
                println!("Rules ({}):", st.apps_file);
                if st.rules.is_empty() {
                    println!("  (none — add with `obuntu-win awake add \"T3 Code\"`)");
                } else {
                    for r in &st.rules {
                        println!("  - {r}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn handle_obuntu_toggle(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "layout" => {
            if args.get(1).map(String::as_str) == Some("floating") {
                let _ = win_ops::send_wm_ipc(&WmCommand::SetLayout {
                    mode: obuntu_win_core::layout::LayoutMode::Floating,
                });
            } else {
                let _ = win_ops::send_wm_ipc(&WmCommand::CycleLayout);
            }
        }
        "gaps" => {
            let _ = win_ops::send_wm_ipc(&WmCommand::ToggleGaps);
        }
        "dock" => {
            let p = obuntu_config_dir().join("dock-hidden");
            let hidden = std::fs::read_to_string(&p)
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
            let _ = std::fs::create_dir_all(obuntu_config_dir());
            let _ = std::fs::write(&p, if hidden { "0\n" } else { "1\n" });
        }
        "nightlight" => {
            let nl_path = obuntu_win_core::theme::default_state_root().join("current/nightlight.json");
            let cur_on = std::fs::read_to_string(&nl_path)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()))
                .unwrap_or(false);
            let mode = if cur_on { "off" } else { "on" };
            let _ = handle_obuntu_display(&["night".into(), mode.into()]);
        }
        "presentation" => {
            let _ = handle_obuntu_notify_ctl(&["dnd".into(), "toggle".into()]);
        }
        "corners" => {
            println!("{}", serde_json::json!({ "tl": "off", "tr": "off", "bl": "off", "br": "off" }));
        }
        _ => {}
    }
    Ok(())
}

fn handle_obuntu_clipboard(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("pick");
    match sub {
        "pick" => {
            // Use Windows' instant native Clipboard History popup (Win+V)
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
                SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, VK_LWIN,
            };
            unsafe {
                let mk = |vk: u16, flags: u32| INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: vk,
                            wScan: 0,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                let seq = [
                    mk(VK_LWIN, 0),
                    mk(b'V' as u16, 0),
                    mk(b'V' as u16, KEYEVENTF_KEYUP),
                    mk(VK_LWIN, KEYEVENTF_KEYUP),
                ];
                SendInput(seq.len() as u32, seq.as_ptr(), std::mem::size_of::<INPUT>() as i32);
            }
            Ok(())
        }
        "wipe" => {
            let _ = query_clip_pipe(&ClipPipeRequest::Wipe);
            let _ = win32_clipboard_set("");
            println!("{}", serde_json::json!({ "ok": true }));
            Ok(())
        }
        "redact" => {
            let cur = win32_clipboard_get();
            if !cur.is_empty() {
                let (redacted, _) = obuntu_win_core::redact::redact_secrets(&cur);
                let _ = win32_clipboard_set(&redacted);
            }
            Ok(())
        }
        "prune" | "list" => {
            let entries = query_clip_pipe(&ClipPipeRequest::List)
                .map(|r| r.entries)
                .unwrap_or_default();
            let mut out = Vec::new();
            for (i, e) in entries.iter().enumerate() {
                let (_, red_cnt) = obuntu_win_core::redact::redact_secrets(&e.text);
                let has_sec = red_cnt > 0;
                out.push(serde_json::json!({
                    "id": i.to_string(),
                    "kind": "text",
                    "summary": e.redacted_preview,
                    "mime": "text/plain",
                    "size_hint": format!("{} B", e.text.len()),
                    "has_secrets": has_sec,
                    "secret_categories": if has_sec { vec!["secret"] } else { Vec::<&str>::new() },
                }));
            }
            if out.is_empty() {
                let cur = win32_clipboard_get();
                if !cur.is_empty() {
                    let (redacted, red_cnt) = obuntu_win_core::redact::redact_secrets(&cur);
                    out.push(serde_json::json!({
                        "id": "0",
                        "kind": "text",
                        "summary": redacted.replace(['\r', '\n'], " ").chars().take(120).collect::<String>(),
                        "mime": "text/plain",
                        "size_hint": format!("{} B", cur.len()),
                        "has_secrets": red_cnt > 0,
                        "secret_categories": if red_cnt > 0 { vec!["secret"] } else { Vec::<&str>::new() },
                    }));
                }
            }
            println!("{}", serde_json::to_string(&out).unwrap_or_else(|_| "[]".into()));
            Ok(())
        }
        "preview" => {
            let id = args.get(1).map(String::as_str).unwrap_or("0");
            let idx = id.parse::<usize>().unwrap_or(0);
            let txt = query_clip_pipe(&ClipPipeRequest::List)
                .and_then(|r| r.entries.get(idx).map(|e| e.text.clone()))
                .unwrap_or_else(win32_clipboard_get);
            let (redacted, red_cnt) = obuntu_win_core::redact::redact_secrets(&txt);
            println!(
                "{}",
                serde_json::json!({
                    "id": id,
                    "kind": "text",
                    "text": txt,
                    "redacted": redacted,
                    "bytes": txt.len(),
                    "has_secrets": red_cnt > 0,
                    "secret_matches": if red_cnt > 0 { vec!["secret"] } else { Vec::<&str>::new() },
                })
            );
            Ok(())
        }
        "copy" => {
            let idx = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            if let Some(resp) = query_clip_pipe(&ClipPipeRequest::List) {
                if let Some(item) = resp.entries.get(idx) {
                    let _ = win32_clipboard_set(&item.text);
                }
            }
            println!("{}", serde_json::json!({ "ok": true }));
            Ok(())
        }
        "redact-entry" => {
            let idx = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            let _ = query_clip_pipe(&ClipPipeRequest::Redact { index: idx });
            println!("{}", serde_json::json!({ "ok": true }));
            Ok(())
        }
        "inbox" | "targets" => {
            println!("[]");
            Ok(())
        }
        _ => {
            println!("{}", serde_json::json!({ "ok": true }));
            Ok(())
        }
    }
}

fn handle_obuntu_hotkeys(args: &[String]) -> Result<(), String> {
    use obuntu_win_core::hotkeys::{
        apply_add_shortcut, apply_disable_shortcut, apply_enable_shortcut, apply_reset_shortcut,
        apply_set_shortcut, build_actions_json, build_list_json, format_plain_shortcuts,
        load_keys_state, resolve_live_bindings, save_keys_state, ConflictMode, RemapOutcome,
    };
    use obuntu_win_core::theme::default_state_root;
    use obuntu_win_core::wm_config::WmUserConfig;

    let sub = args.first().map(String::as_str).unwrap_or("");
    let flag_val = |name: &str| -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == name)
            .map(|w| w[1].clone())
    };
    let conflict_mode = || -> ConflictMode {
        if args.iter().any(|a| a == "--replace") {
            ConflictMode::Replace
        } else if args.iter().any(|a| a == "--swap") {
            ConflictMode::Swap
        } else if args.iter().any(|a| a == "--keep") {
            ConflictMode::Keep
        } else {
            ConflictMode::Ask
        }
    };

    match sub {
        "list" => {
            let cur_dir = default_state_root().join("current");
            let wm_cfg = WmUserConfig::load_or_create(&cur_dir);
            let st = load_keys_state();
            let payload = build_list_json(&st, &wm_cfg.custom_unbinds, &wm_cfg.custom_binds);
            println!("{}", serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()));
            Ok(())
        }
        "disabled" => {
            let cur_dir = default_state_root().join("current");
            let wm_cfg = WmUserConfig::load_or_create(&cur_dir);
            let st = load_keys_state();
            let (_, off) = resolve_live_bindings(&st, &wm_cfg.custom_unbinds, &wm_cfg.custom_binds);
            println!("{}", serde_json::to_string(&off).unwrap_or_else(|_| "[]".into()));
            Ok(())
        }
        "actions" => {
            let acts = build_actions_json();
            println!("{}", serde_json::to_string(&acts).unwrap_or_else(|_| "[]".into()));
            Ok(())
        }
        "--plain" | "plain" => {
            let cur_dir = default_state_root().join("current");
            let wm_cfg = WmUserConfig::load_or_create(&cur_dir);
            let st = load_keys_state();
            print!("{}", format_plain_shortcuts(&st, &wm_cfg.custom_unbinds, &wm_cfg.custom_binds));
            Ok(())
        }
        "set" => {
            let id = args.get(1).map(String::as_str).unwrap_or("");
            let to = flag_val("--to").unwrap_or_default();
            let mut st = load_keys_state();
            match apply_set_shortcut(&mut st, id, &to, conflict_mode()) {
                RemapOutcome::Ok { combo } => {
                    save_keys_state(&st)?;
                    let _ = win_ops::send_wm_ipc(&WmCommand::ReloadConfig);
                    println!(
                        "{}",
                        serde_json::json!({ "ok": true, "combo": combo, "sourced": true })
                    );
                    Ok(())
                }
                RemapOutcome::Conflict { combo, conflicts } => {
                    println!(
                        "{}",
                        serde_json::json!({ "ok": false, "combo": combo, "conflicts": conflicts })
                    );
                    std::process::exit(3);
                }
                RemapOutcome::Error(err) => {
                    println!("{}", serde_json::json!({ "ok": false, "error": err }));
                    Err(err)
                }
            }
        }
        "add" => {
            let to = flag_val("--to").unwrap_or_default();
            let dispatcher = flag_val("--dispatcher").unwrap_or_else(|| "exec".into());
            let arg = flag_val("--arg").unwrap_or_default();
            let desc = flag_val("--desc").unwrap_or_else(|| arg.clone());
            let category = flag_val("--category").unwrap_or_else(|| "Your shortcuts".into());
            let mut st = load_keys_state();
            match apply_add_shortcut(&mut st, &to, &dispatcher, &arg, &desc, &category, conflict_mode()) {
                RemapOutcome::Ok { combo } => {
                    save_keys_state(&st)?;
                    let _ = win_ops::send_wm_ipc(&WmCommand::ReloadConfig);
                    println!(
                        "{}",
                        serde_json::json!({ "ok": true, "combo": combo, "sourced": true })
                    );
                    Ok(())
                }
                RemapOutcome::Conflict { combo, conflicts } => {
                    println!(
                        "{}",
                        serde_json::json!({ "ok": false, "combo": combo, "conflicts": conflicts })
                    );
                    std::process::exit(3);
                }
                RemapOutcome::Error(err) => {
                    println!("{}", serde_json::json!({ "ok": false, "error": err }));
                    Err(err)
                }
            }
        }
        "disable" => {
            let id = args.get(1).map(String::as_str).unwrap_or("");
            let mut st = load_keys_state();
            match apply_disable_shortcut(&mut st, id) {
                Ok(()) => {
                    save_keys_state(&st)?;
                    let _ = win_ops::send_wm_ipc(&WmCommand::ReloadConfig);
                    println!("{}", serde_json::json!({ "ok": true, "sourced": true }));
                    Ok(())
                }
                Err(err) => {
                    println!("{}", serde_json::json!({ "ok": false, "error": err }));
                    Err(err)
                }
            }
        }
        "enable" => {
            let ident = args.get(1).map(String::as_str).unwrap_or("");
            let mut st = load_keys_state();
            match apply_enable_shortcut(&mut st, ident) {
                Ok(()) => {
                    save_keys_state(&st)?;
                    let _ = win_ops::send_wm_ipc(&WmCommand::ReloadConfig);
                    println!("{}", serde_json::json!({ "ok": true, "sourced": true }));
                    Ok(())
                }
                Err(err) => {
                    println!("{}", serde_json::json!({ "ok": false, "error": err }));
                    Err(err)
                }
            }
        }
        "reset" => {
            let id = args.get(1).map(String::as_str).unwrap_or("--all");
            let mut st = load_keys_state();
            match apply_reset_shortcut(&mut st, id) {
                Ok(()) => {
                    save_keys_state(&st)?;
                    let _ = win_ops::send_wm_ipc(&WmCommand::ReloadConfig);
                    println!("{}", serde_json::json!({ "ok": true, "sourced": true }));
                    Ok(())
                }
                Err(err) => {
                    println!("{}", serde_json::json!({ "ok": false, "error": err }));
                    Err(err)
                }
            }
        }
        "capture-guard" => {
            let timeout = flag_val("--timeout")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(10);
            let _ = win_ops::send_wm_ipc(&WmCommand::SetKeyCapture {
                enabled: true,
                timeout_secs: timeout,
            });
            Ok(())
        }
        "capture-end" => {
            let _ = win_ops::send_wm_ipc(&WmCommand::SetKeyCapture {
                enabled: false,
                timeout_secs: 0,
            });
            Ok(())
        }
        _ => {
            if !try_qs_ipc("shortcuts", "toggle", &[]) {
                let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--cheatsheet"]);
            }
            Ok(())
        }
    }
}

fn handle_obuntu_default_apps(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("sync") {
        return Ok(());
    }
    win_ops::smart_open("ms-settings:defaultapps")
}

fn handle_obuntu_restart(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("bar") {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent};
        let ev_w: Vec<u16> = std::ffi::OsStr::new(obuntu_win_core::updates::HOT_SWAP_EVENT_NAME)
            .encode_wide()
            .chain(Some(0))
            .collect();
        unsafe {
            let h = OpenEventW(0x0002 /* EVENT_MODIFY_STATE */, 0, ev_w.as_ptr());
            if !h.is_null() {
                SetEvent(h);
                CloseHandle(h);
            }
        }
    }
    Ok(())
}

fn handle_obuntu_power(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("lock");
    match sub {
        "lock" => {
            unsafe { windows_sys::Win32::System::Shutdown::LockWorkStation() };
        }
        "suspend" | "sleep" => {
            let _ = Command::new("rundll32.exe")
                .args(["powrprof.dll,SetSuspendState", "0,1,0"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        "reboot" | "restart" => {
            let _ = Command::new("shutdown.exe")
                .args(["/r", "/t", "0"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        "poweroff" | "shutdown" => {
            let _ = Command::new("shutdown.exe")
                .args(["/s", "/t", "0"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        "logout" | "logoff" => {
            let _ = Command::new("shutdown.exe")
                .args(["/l"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        _ => {}
    }
    Ok(())
}

fn handle_obuntu_update(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--interactive") {
        let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--updates"]);
        return Ok(());
    }
    let _ = crate::win_update::run_update_cli(crate::win_update::UpdateOptions {
        check_only: !args.iter().any(|a| a == "--now"),
        live_only: args.iter().any(|a| a == "--now"),
        ..Default::default()
    });
    Ok(())
}

fn handle_obuntu_mic_level(args: &[String]) -> Result<(), String> {
    use std::io::Write;
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let state_path = obuntu_win_core::theme::default_state_root().join("state/mic-level.json");
    let mut enabled = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()))
        .unwrap_or(true);
    match sub {
        "on" | "off" => {
            enabled = sub == "on";
            if let Some(p) = state_path.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let _ = std::fs::write(&state_path, serde_json::json!({ "enabled": enabled }).to_string());
            println!("{}", serde_json::json!({ "ok": true, "enabled": enabled }));
            Ok(())
        }
        "test" => {
            let secs = args
                .iter()
                .position(|a| a == "--seconds")
                .and_then(|i| args.get(i + 1))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(5)
                .clamp(1, 15);
            let ticks = secs * 10;
            let mut max_db = -120.0f32;
            let mut total_clipped = 0u32;
            let mut out = std::io::stdout().lock();
            for _ in 0..ticks {
                let (_, db) = win_native::sample_default_mic_peak_dbfs().unwrap_or((0.0, -120.0));
                if db > max_db {
                    max_db = db;
                }
                let clip = u32::from(db >= -1.0);
                total_clipped += clip;
                let _ = writeln!(out, "{}", serde_json::json!({ "level": (db * 10.0).round() / 10.0, "clipped": clip }));
                let _ = out.flush();
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let verdict = if total_clipped > 0 {
                format!("Microphone clipped ({total_clipped} peak(s), max {:.1} dBFS). Lower input gain slightly.", max_db)
            } else if max_db < -50.0 {
                "Very quiet: no microphone signal detected. Check mute or input device.".into()
            } else {
                format!("Microphone sounds clear (peak {:.1} dBFS, zero clipping).", max_db)
            };
            let _ = writeln!(out, "{}", serde_json::json!({ "text": verdict }));
            let _ = out.flush();
            Ok(())
        }
        _ => {
            let available = win_native::sample_default_mic_peak_dbfs().is_some();
            println!(
                "{}",
                serde_json::json!({
                    "available": available,
                    "enabled": enabled,
                    "cards": if available {
                        vec![serde_json::json!({ "name": "Windows Core Audio Capture", "codec": "WASAPI" })]
                    } else {
                        Vec::new()
                    }
                })
            );
            Ok(())
        }
    }
}

fn handle_obuntu_win_tool(args: &[String]) -> Result<(), String> {
    let tool = args.first().map(String::as_str).unwrap_or("control");
    let tool_low = tool.to_ascii_lowercase();
    let (file, params): (&str, Option<&str>) = match tool_low.as_str() {
        "control" | "control-panel" => ("control.exe", None),
        "firewall" | "wf" => ("wf.msc", None),
        "firewall-cpl" => ("control.exe", Some("/name Microsoft.WindowsFirewall")),
        "settings" => ("ms-settings:", None),
        "security" | "defender" => ("windowsdefender:", None),
        "taskmgr" | "tasks" => ("taskmgr.exe", None),
        "devmgmt" | "devices" => ("devmgmt.msc", None),
        "services" => ("services.msc", None),
        "ncpa" | "network" => ("ncpa.cpl", None),
        "diskmgmt" | "disks" => ("diskmgmt.msc", None),
        "appwiz" | "programs" => ("appwiz.cpl", None),
        "mmsys" | "sound" => ("mmsys.cpl", None),
        "sysdm" | "system" => ("sysdm.cpl", None),
        "eventvwr" | "events" => ("eventvwr.msc", None),
        "regedit" => ("regedit.exe", None),
        "update" | "updates" => ("ms-settings:windowsupdate", None),
        other => (other, None),
    };
    win_ops::shell_execute_open(file, params)
}

fn map_obuntu_item_to_winget(item: &str) -> Option<&'static str> {
    match item.to_ascii_lowercase().as_str() {
        "zen" | "zen-browser" => Some("Zen-Team.Zen-Browser"),
        "firefox" => Some("Mozilla.Firefox"),
        "brave" | "brave-browser" => Some("Brave.Brave"),
        "librewolf" => Some("LibreWolf.LibreWolf"),
        "vivaldi" => Some("Vivaldi.Vivaldi"),
        "google-chrome" | "chrome" => Some("Google.Chrome"),
        "chromium" | "chromium-browser" => Some("Hibbiki.Chromium"),
        "signal" => Some("OpenWhisperSystems.Signal"),
        "slack" => Some("SlackTechnologies.Slack"),
        "teams" | "ms-teams" | "microsoft-teams" | "teams-for-linux" => Some("Microsoft.Teams"),
        "notion" => Some("Notion.Notion"),
        "whatsapp" => Some("9NKSQGP7F2NH"),
        "telegram" | "telegram-desktop" => Some("Telegram.TelegramDesktop"),
        "zoom" => Some("Zoom.Zoom"),
        "figma" => Some("Figma.Figma"),
        "obsidian" => Some("Obsidian.Obsidian"),
        "linear" => Some("Linear.Linear"),
        "chatgpt" => Some("9NT1R1C2HH7J"),
        "claude" => Some("Anthropic.Claude"),
        "outlook" | "office" | "microsoft365" | "m365" => Some("Microsoft.Office"),
        "thunderbird" => Some("Mozilla.Thunderbird"),
        "libreoffice" => Some("TheDocumentFoundation.LibreOffice"),
        "remmina" => Some("RustDesk.RustDesk"),
        "ghostty" | "noctty" => Some("AmanThanvi.noctty"),
        "cursor" => Some("Anysphere.Cursor"),
        "windsurf" => Some("Codeium.Windsurf"),
        "gimp" => Some("GIMP.GIMP.3"),
        "inkscape" => Some("Inkscape.Inkscape"),
        "blender" => Some("BlenderFoundation.Blender"),
        "postman" => Some("Postman.Postman"),
        "btop" => Some("aristocratos.btop4win"),
        "dropbox" => Some("Dropbox.Dropbox"),
        "bitwarden" => Some("Bitwarden.Bitwarden"),
        "keepassxc" => Some("KeePassXCTeam.KeePassXC"),
        "1password" => Some("AgileBits.1Password"),
        "neovim" | "nvim" => Some("Neovim.Neovim"),
        "helix" => Some("Helix.Helix"),
        "vscode" | "code" => Some("Microsoft.VisualStudioCode"),
        "zed" => Some("ZedIndustries.Zed"),
        "python-uv" | "uv" => Some("astral-sh.uv"),
        "node" | "nodejs" => Some("OpenJS.NodeJS.LTS"),
        "rust" | "rustup" => Some("Rustlang.Rustup"),
        "golang-go" | "go" => Some("GoLang.Go"),
        "openjdk-21-jdk" | "java" => Some("EclipseAdoptium.Temurin.21.JDK"),
        "clang" | "llvm" => Some("LLVM.LLVM"),
        "dotnet" => Some("Microsoft.DotNet.SDK.9"),
        "ruby" => Some("RubyInstallerTeam.RubyWithDevKit.3.3"),
        "php" => Some("PHP.PHP.8.4"),
        "bun" => Some("Oven-sh.Bun"),
        "deno" => Some("DenoLand.Deno"),
        "mise" => Some("jdx.mise"),
        "elixir" => Some("ElixirLang.Elixir"),
        "zig" => Some("zig.zig"),
        "ocaml" => Some("OCaml.opam"),
        "clojure" => Some("Clojure.Clojure"),
        "scala" => Some("VirtusLab.ScalaCLI"),
        "kotlin" => Some("JetBrains.Kotlin"),
        "gh" => Some("GitHub.cli"),
        "docker.io" | "docker" => Some("Docker.DockerDesktop"),
        "podman" => Some("RedHat.Podman-Desktop"),
        "qemu-kvm" | "qemu" => Some("SoftwareFreedomConservancy.QEMU"),
        "postgresql-client" | "postgres" | "postgresql" => Some("PostgreSQL.PostgreSQL.17"),
        "redis-tools" | "redis" => Some("Redis.RedisInsight"),
        "steam" => Some("Valve.Steam"),
        "lutris" => Some("Playnite.Playnite"),
        "heroic" => Some("HeroicGamesLauncher.HeroicGamesLauncher"),
        "retroarch" => Some("Libretro.RetroArch"),
        "minecraft" => Some("Mojang.MinecraftLauncher"),
        "moonlight" => Some("MoonlightGameStreamingProject.Moonlight"),
        "sunshine" => Some("LizardByte.Sunshine"),
        "geforce-now" => Some("Nvidia.GeForceNow"),
        "xbox-cloud" | "xbox" => Some("9MV0B5HZVK9Z"),
        "discord" => Some("Discord.Discord"),
        "vlc" => Some("VideoLAN.VLC"),
        "spotify" => Some("Spotify.Spotify"),
        "obs-studio" | "obs" => Some("OBSProject.OBSStudio"),
        "ollama" => Some("Ollama.Ollama"),
        "git" => Some("Git.Git"),
        "tailscale" => Some("Tailscale.Tailscale"),
        "7zip" => Some("7zip.7zip"),
        _ => None,
    }
}

/// Launches an executable with exact Win32 argv directly inside the user's preferred terminal
/// (Ghostty -> resolved full-path Windows Terminal `wt.exe --` -> direct `CREATE_NEW_CONSOLE`),
/// completely bypassing `cmd.exe /K` quote-stripping and `\"` mangling on paths with spaces
/// such as `C:\Program Files\Obuntu\bin\obuntu-win.exe`!
fn spawn_terminal_argv(title: &str, exe: &std::path::Path, args: &[&str]) {
    let exe_str = exe.to_string_lossy().to_string();
    let pref = preferred_terminal_mode();
    if matches!(pref.as_str(), "ghostty" | "noctty" | "ghostwin") {
        if let Some(gexe) = find_ghostty_exe() {
            let mut argv: Vec<&str> = Vec::with_capacity(args.len() + 2);
            argv.push("-e");
            argv.push(&exe_str);
            argv.extend_from_slice(args);
            if spawn_gui_detached(&gexe, &argv) {
                return;
            }
        }
    }
    if let Some(wt) = find_wt_exe() {
        let mut argv: Vec<&str> = Vec::with_capacity(args.len() + 4);
        argv.push("--title");
        argv.push(title);
        argv.push("--");
        argv.push(&exe_str);
        argv.extend_from_slice(args);
        if spawn_gui_detached(&wt, &argv) {
            return;
        }
    }
    // Direct native console window fallback (exact Win32 argv, zero cmd.exe middleman!)
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let _ = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn();
}

fn spawn_terminal_cmd(title: &str, ps_script: &str) {
    spawn_terminal_argv(
        title,
        std::path::Path::new("powershell.exe"),
        &["-NoProfile", "-NoExit", "-Command", ps_script],
    );
}

/// Resolves `winget.exe` reliably even from elevated `C:\Windows\System32>` shells where
/// `%LOCALAPPDATA%\Microsoft\WindowsApps` is absent from System `PATH`.
pub fn find_winget_exe() -> Option<std::path::PathBuf> {
    if let Ok(la) = std::env::var("LOCALAPPDATA") {
        let p = std::path::PathBuf::from(la)
            .join("Microsoft")
            .join("WindowsApps")
            .join("winget.exe");
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let winapps = std::path::PathBuf::from(pf).join("WindowsApps");
        if let Ok(rd) = std::fs::read_dir(&winapps) {
            let mut dirs: Vec<std::path::PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("Microsoft.DesktopAppInstaller_") && n.contains("_x64__"))
                        .unwrap_or(false)
                })
                .collect();
            dirs.sort();
            for d in dirs.into_iter().rev() {
                let exe = d.join("winget.exe");
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join("winget.exe");
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Bootstraps official Microsoft `winget` (`AppInstaller`) if missing on a clean/minimal Windows PC.
pub fn bootstrap_winget() -> Option<std::path::PathBuf> {
    if let Some(p) = find_winget_exe() {
        return Some(p);
    }
    println!("[install] winget.exe not found; bootstrapping Microsoft AppInstaller (https://aka.ms/getwinget)...");
    let ps = "$ErrorActionPreference='SilentlyContinue'; \
              $tmp = Join-Path $env:TEMP 'obuntu-winget.msixbundle'; \
              curl.exe -fsSL -L 'https://aka.ms/getwinget' -o $tmp; \
              if (Test-Path $tmp) { Add-AppxPackage -Path $tmp; Remove-Item $tmp -Force }";
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
        .status();
    find_winget_exe()
}

enum DirectNativeSource {
    Url { url: &'static str, filename: &'static str, args: &'static [&'static str] },
    GithubRelease { repo: &'static str },
}

fn map_direct_native_source(item_low: &str) -> Option<DirectNativeSource> {
    match item_low {
        "ghostty" | "noctty" => Some(DirectNativeSource::GithubRelease { repo: "amanthanvi/noctty" }),
        "ghostwin" => Some(DirectNativeSource::GithubRelease { repo: "shiweis/ghostwin" }),
        "flea" => Some(DirectNativeSource::GithubRelease { repo: "osmund-os/flea" }),
        "zen" | "zen-browser" => Some(DirectNativeSource::GithubRelease { repo: "zen-browser/desktop" }),
        "t3-code" => Some(DirectNativeSource::GithubRelease { repo: "pingdotgg/t3code" }),
        "openwhispr" | "whisper" => Some(DirectNativeSource::GithubRelease { repo: "HeroTools/open-whispr" }),
        "obsidian" => Some(DirectNativeSource::GithubRelease { repo: "obsidianmd/obsidian-releases" }),
        "btop" => Some(DirectNativeSource::GithubRelease { repo: "aristocratos/btop4win" }),
        "git" => Some(DirectNativeSource::GithubRelease { repo: "git-for-windows/git" }),
        "remmina" => Some(DirectNativeSource::GithubRelease { repo: "rustdesk/rustdesk" }),
        "moonlight" => Some(DirectNativeSource::GithubRelease { repo: "moonlight-stream/moonlight-qt" }),
        "sunshine" => Some(DirectNativeSource::GithubRelease { repo: "LizardByte/Sunshine" }),
        "heroic" => Some(DirectNativeSource::GithubRelease { repo: "Heroic-Games-Launcher/HeroicGamesLauncher" }),
        "lutris" => Some(DirectNativeSource::GithubRelease { repo: "JosefNemec/Playnite" }),
        "zed" => Some(DirectNativeSource::GithubRelease { repo: "zed-industries/zed" }),
        "neovim" | "nvim" => Some(DirectNativeSource::GithubRelease { repo: "neovim/neovim" }),
        "helix" => Some(DirectNativeSource::GithubRelease { repo: "helix-editor/helix" }),
        "gh" => Some(DirectNativeSource::GithubRelease { repo: "cli/cli" }),
        "mise" => Some(DirectNativeSource::GithubRelease { repo: "jdx/mise" }),
        "bitwarden" => Some(DirectNativeSource::GithubRelease { repo: "bitwarden/clients" }),
        "keepassxc" => Some(DirectNativeSource::GithubRelease { repo: "keepassxreboot/keepassxc" }),
        "teams" | "ms-teams" | "microsoft-teams" | "teams-for-linux" => Some(DirectNativeSource::Url {
            url: "https://go.microsoft.com/fwlink/?linkid=2196106",
            filename: "teamsbootstrapper.exe",
            args: &["-p"],
        }),
        "notion" => Some(DirectNativeSource::Url {
            url: "https://www.notion.so/desktop/windows/download",
            filename: "Notion-Setup.exe",
            args: &["/S"],
        }),
        "vscode" | "code" => Some(DirectNativeSource::Url {
            url: "https://code.visualstudio.com/sha/download?build=stable&os=win32-x64-user",
            filename: "VSCodeUserSetup-x64.exe",
            args: &["/VERYSILENT", "/NORESTART"],
        }),
        "discord" => Some(DirectNativeSource::Url {
            url: "https://discord.com/api/downloads/distributions/app/installers/latest?channel=stable&platform=win&arch=x64",
            filename: "DiscordSetup.exe",
            args: &["-s"],
        }),
        "spotify" => Some(DirectNativeSource::Url {
            url: "https://download.scdn.co/SpotifySetup.exe",
            filename: "SpotifySetup.exe",
            args: &[],
        }),
        "telegram" | "telegram-desktop" => Some(DirectNativeSource::Url {
            url: "https://telegram.org/dl/desktop/win64",
            filename: "tsetup-x64.exe",
            args: &["/VERYSILENT", "/NORESTART"],
        }),
        "slack" => Some(DirectNativeSource::Url {
            url: "https://slack.com/ssb/download-win64-msi",
            filename: "SlackSetup.msi",
            args: &[],
        }),
        "zoom" => Some(DirectNativeSource::Url {
            url: "https://zoom.us/client/latest/ZoomInstallerFull.exe",
            filename: "ZoomInstallerFull.exe",
            args: &["/silent"],
        }),
        "firefox" => Some(DirectNativeSource::Url {
            url: "https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=en-US",
            filename: "FirefoxSetup.exe",
            args: &["/S"],
        }),
        "brave" | "brave-browser" => Some(DirectNativeSource::Url {
            url: "https://laptop-updates.brave.com/latest/winx64",
            filename: "BraveBrowserSetup.exe",
            args: &[],
        }),
        "google-chrome" | "chrome" => Some(DirectNativeSource::Url {
            url: "https://dl.google.com/chrome/install/latest/chrome_installer.exe",
            filename: "ChromeSetup.exe",
            args: &["/silent", "/install"],
        }),
        "steam" => Some(DirectNativeSource::Url {
            url: "https://cdn.fastly.steamstatic.com/client/installer/SteamSetup.exe",
            filename: "SteamSetup.exe",
            args: &["/S"],
        }),
        "signal" => Some(DirectNativeSource::Url {
            url: "https://updates.signal.org/desktop/signal-desktop-win-x64-latest.exe",
            filename: "SignalSetup.exe",
            args: &["/S"],
        }),
        "tailscale" => Some(DirectNativeSource::Url {
            url: "https://pkgs.tailscale.com/stable/tailscale-setup-latest.exe",
            filename: "tailscale-setup.exe",
            args: &["/quiet"],
        }),
        "ollama" => Some(DirectNativeSource::Url {
            url: "https://ollama.com/download/OllamaSetup.exe",
            filename: "OllamaSetup.exe",
            args: &["/VERYSILENT", "/NORESTART"],
        }),
        "7zip" => Some(DirectNativeSource::Url {
            url: "https://www.7-zip.org/a/7z2409-x64.exe",
            filename: "7z-x64.exe",
            args: &["/S"],
        }),
        _ => None,
    }
}

fn install_from_github_release(repo: &str) -> Result<(), String> {
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    println!("[install] Fetching latest Windows x64 release from GitHub ({repo})...");
    let out = Command::new("curl.exe")
        .args(["-fsSL", "-H", "User-Agent: obuntu-win/0.2", &api_url])
        .output()
        .map_err(|e| format!("curl.exe failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("GitHub API lookup failed for {repo}"));
    }
    let val: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid GitHub JSON: {e}"))?;
    let assets = val
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or_else(|| format!("no release assets found in {repo}"))?;

    // Score Windows x64 assets: prefer .exe/.msi installer over portable .zip
    let mut best: Option<(i32, String, String)> = None;
    for a in assets {
        let name = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let url = a
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let low = name.to_ascii_lowercase();
        if url.is_empty()
            || low.contains("arm64")
            || low.contains("aarch64")
            || low.contains("linux")
            || low.contains("macos")
            || low.contains("darwin")
            || low.ends_with(".sha256")
            || low.ends_with(".sig")
            || low.ends_with(".blockmap")
            || low.ends_with(".pdb")
        {
            continue;
        }
        let mut score = 0i32;
        if low.ends_with(".exe") {
            score += 40;
        } else if low.ends_with(".msi") {
            score += 35;
        } else if low.ends_with(".zip") && (low.contains("win") || low.contains("x64") || low.contains("x86_64")) {
            score += 20;
        } else {
            continue;
        }
        if low.contains("setup") || low.contains("installer") {
            score += 15;
        }
        if low.contains("x64") || low.contains("x86_64") || low.contains("win64") || low.contains("windows") {
            score += 10;
        }
        if best.as_ref().map_or(true, |(bs, _, _)| score > *bs) {
            best = Some((score, name.to_string(), url.to_string()));
        }
    }
    let (_, fname, dl_url) =
        best.ok_or_else(|| format!("no Windows x64 installer asset found in {repo}"))?;
    install_from_direct_url(&dl_url, &fname, &[])
}

fn install_from_direct_url(url: &str, filename: &str, args: &[&str]) -> Result<(), String> {
    let dir = std::env::temp_dir().join("obuntu-install");
    let _ = std::fs::create_dir_all(&dir);
    let dest = dir.join(filename);
    println!("[install] Downloading native Windows package: {filename}...");
    let dl = Command::new("curl.exe")
        .args(["-fsSL", "-L", url, "-o", &dest.to_string_lossy()])
        .status()
        .map_err(|e| format!("curl.exe failed: {e}"))?;
    if !dl.success() || !dest.is_file() {
        return Err(format!("download failed for {url}"));
    }
    let low = filename.to_ascii_lowercase();
    if low.ends_with(".msi") {
        println!("[install] Running MSI installer {filename}...");
        let st = Command::new("msiexec.exe")
            .args(["/i", &dest.to_string_lossy(), "/passive", "/norestart"])
            .status()
            .map_err(|e| format!("msiexec failed: {e}"))?;
        let _ = std::fs::remove_file(&dest);
        if !st.success() {
            return Err(format!("msiexec exited with {:?}", st.code()));
        }
        return Ok(());
    }
    if low.ends_with(".zip") {
        let app_dir = obuntu_win_core::theme::default_state_root()
            .join("apps")
            .join(filename.trim_end_matches(".zip"));
        let _ = std::fs::create_dir_all(&app_dir);
        println!("[install] Extracting portable archive to {}...", app_dir.display());
        let ps = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            dest.display().to_string().replace('\'', "''"),
            app_dir.display().to_string().replace('\'', "''"),
        );
        let st = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &ps])
            .status()
            .map_err(|e| format!("Expand-Archive failed: {e}"))?;
        let _ = std::fs::remove_file(&dest);
        if !st.success() {
            return Err(format!("archive extraction failed ({:?})", st.code()));
        }
        // Copy any top-level .exe into %LOCALAPPDATA%\Obuntu\bin so it is immediately on PATH
        let local_bin = obuntu_win_core::theme::default_state_root().join("bin");
        let _ = std::fs::create_dir_all(&local_bin);
        if let Ok(rd) = std::fs::read_dir(&app_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("exe")).unwrap_or(false) {
                    if let Some(n) = p.file_name() {
                        let _ = std::fs::copy(&p, local_bin.join(n));
                    }
                }
            }
        }
        println!("[install] Installed portable app into {}", app_dir.display());
        return Ok(());
    }
    println!("[install] Running native installer {filename}...");
    let st = Command::new(&dest)
        .args(args)
        .status()
        .map_err(|e| format!("failed to launch {filename}: {e}"))?;
    let _ = std::fs::remove_file(&dest);
    if !st.success() {
        return Err(format!("{filename} exited with {:?}", st.code()));
    }
    println!("[install] Installed {filename} cleanly.");
    Ok(())
}

/// Winget exit codes that mean the app is already installed or succeeded cleanly.
fn is_winget_install_ok(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(0)
            | Some(-1978335189) // 0x8A15002B APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE (already up to date)
            | Some(-1978335135) // 0x8A150061 APPINSTALLER_CLI_ERROR_PACKAGE_ALREADY_INSTALLED
            | Some(-1978335216) // 0x8A150010 APPINSTALLER_CLI_ERROR_NO_APPLICABLE_UPDATE
    )
}

/// Ensures `%LOCALAPPDATA%\Microsoft\WindowsApps` is present in User `PATH` whenever `winget.exe`
/// or `wt.exe` exists there, so typing `winget` or `wt` directly in terminals never fails.
fn ensure_windowsapps_in_user_path() {
    let Ok(la) = std::env::var("LOCALAPPDATA") else { return };
    let winapps = std::path::PathBuf::from(&la)
        .join("Microsoft")
        .join("WindowsApps");
    if !winapps.join("winget.exe").exists() && !winapps.join("wt.exe").exists() {
        return;
    }
    let dir_str = winapps.to_string_lossy().to_string();
    let cur = crate::win_ops::reg_query_sz(r"HKCU\Environment", "Path").unwrap_or_default();
    let already = cur
        .split(';')
        .any(|p| p.trim().trim_end_matches('\\').eq_ignore_ascii_case(dir_str.trim_end_matches('\\')));
    if !already {
        let next = if cur.trim().is_empty() {
            dir_str
        } else {
            format!("{};{dir_str}", cur.trim_end_matches(';'))
        };
        let _ = crate::win_ops::reg_set_sz(r"HKCU\Environment", "Path", &next);
    }
}

/// Unified native Windows CLI installer (`obuntu-win install <app|winget-id|owner/repo>`):
/// 1. Handles built-in Windows/Obuntu features & Python/Node CLI tools cleanly
/// 2. Prefers resolved `winget.exe` full path with exact `--source` (`winget` vs `msstore`)
///    and already-installed exit-code recognition (auto-bootstrapping AppInstaller if missing)
/// 3. Falls back seamlessly to our built-in direct HTTPS / GitHub Releases native installer
///    so apps NEVER fail with `'winget' is not recognized` or `cmd.exe` quote errors!
pub fn install_native_app_cli(raw_item: &str) -> Result<(), String> {
    let item = raw_item.trim();
    if item.is_empty() {
        return Err("usage: obuntu-win install <app|winget-id|github-owner/repo>".into());
    }
    ensure_windowsapps_in_user_path();
    if item.eq_ignore_ascii_case("--bootstrap-winget") {
        return match bootstrap_winget() {
            Some(p) => {
                println!("[install] winget ready at {}", p.display());
                Ok(())
            }
            None => Err("could not bootstrap winget.exe automatically".into()),
        };
    }
    let low = item.to_ascii_lowercase();

    // Built-in Obuntu for Windows equivalents (already active natively — never error!)
    match low.as_str() {
        "aide" | "lynis" => {
            println!("[install] Obuntu for Windows already provides native security auditing & integrity protection via Windows Defender + `obuntu-win audit`.");
            return Ok(());
        }
        "usbguard" => {
            println!("[install] Obuntu for Windows includes native USB device protection via `obuntu-win usb` + Defender Device Control.");
            return Ok(());
        }
        "hyprscrolling" => {
            println!("[install] Window tiling, layouts, and scrolling workspaces are already built into `obuntu-win-wm`.");
            return Ok(());
        }
        "obuntu-console" | "obuntu-gliff" => {
            println!("[install] '{item}' is already built into Obuntu for Windows (`obuntu-win terminal` / `obuntu-win-shell`).");
            return Ok(());
        }
        "aider" | "ansible" => {
            let pkg = if low == "aider" { "aider-chat" } else { "ansible" };
            println!("[install] Installing '{pkg}' via uv / pip...");
            if Command::new("uv.exe")
                .args(["tool", "install", pkg])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                println!("[install] Installed '{pkg}' via uv.");
                return Ok(());
            }
            if Command::new("py.exe")
                .args(["-m", "pip", "install", "--user", pkg])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
                || Command::new("python.exe")
                    .args(["-m", "pip", "install", "--user", pkg])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            {
                println!("[install] Installed '{pkg}' via pip.");
                return Ok(());
            }
            println!("[install] uv/pip not found yet — installing uv first...");
            let _ = install_native_app_cli("python-uv");
            return Err(format!("uv was installed; re-run `obuntu-win install {low}` in a new terminal to finish installing {pkg}."));
        }
        "pi-agent" => {
            println!("[install] Installing Pi Agent (@mariozechner/pi-coding-agent) via npm...");
            if Command::new("npm.cmd")
                .args(["install", "-g", "@mariozechner/pi-coding-agent"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                println!("[install] Installed Pi Agent cleanly via npm.");
                return Ok(());
            }
            println!("[install] Node.js/npm not found yet — installing Node.js LTS first...");
            let _ = install_native_app_cli("node");
            return Err("Node.js LTS was installed; re-run `obuntu-win install pi-agent` in a new terminal.".into());
        }
        _ => {}
    }

    // Direct GitHub owner/repo shorthand (e.g. `obuntu-win install amanthanvi/noctty`)
    if item.contains('/') && !item.contains(' ') && !item.starts_with("http") {
        return install_from_github_release(item);
    }

    // Tier 1: Resolved full-path winget.exe (auto-bootstrap once if absent)
    let wg_id = map_obuntu_item_to_winget(&low).or_else(|| {
        if item.contains('.') && !item.contains(' ') {
            Some(item)
        } else {
            None
        }
    });
    if let Some(id) = wg_id {
        if let Some(wg_exe) = find_winget_exe().or_else(bootstrap_winget) {
            let is_msstore = !id.contains('.') && id.len() == 12 && id.chars().all(|c| c.is_ascii_alphanumeric());
            let source = if is_msstore { "msstore" } else { "winget" };
            println!(
                "[install] Installing native Windows app '{id}' via {} (source={source})...",
                wg_exe.display()
            );
            let run_wg = || {
                Command::new(&wg_exe)
                    .args([
                        "install",
                        "--id",
                        id,
                        "-e",
                        "--source",
                        source,
                        "--accept-package-agreements",
                        "--accept-source-agreements",
                    ])
                    .status()
            };
            if let Ok(s) = run_wg() {
                if is_winget_install_ok(s.code()) {
                    println!("[install] '{id}' is installed and ready.");
                    return Ok(());
                }
                // Refresh winget source index once on failure and retry before direct fallback
                println!("[install] Refreshing winget source index and retrying '{id}'...");
                let _ = Command::new(&wg_exe)
                    .args(["source", "update", "--accept-source-agreements"])
                    .status();
                if let Ok(s2) = run_wg() {
                    if is_winget_install_ok(s2.code()) {
                        println!("[install] '{id}' is installed and ready.");
                        return Ok(());
                    }
                }
            }
            println!("[install] winget install did not complete; trying Obuntu direct native installer...");
        }
    }

    // Tier 2: Built-in direct HTTPS / GitHub Releases native Windows installer
    if let Some(src) = map_direct_native_source(&low) {
        return match src {
            DirectNativeSource::Url { url, filename, args } => {
                install_from_direct_url(url, filename, args)
            }
            DirectNativeSource::GithubRelease { repo } => install_from_github_release(repo),
        };
    }

    // Tier 3: Generic winget name search install if winget exists
    if let Some(wg_exe) = find_winget_exe() {
        let st = Command::new(&wg_exe)
            .args([
                "install",
                item,
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .status()
            .map_err(|e| format!("winget failed: {e}"))?;
        if is_winget_install_ok(st.code()) {
            println!("[install] '{item}' is installed and ready.");
            return Ok(());
        }
    }

    Err(format!(
        "no native Windows installer found for '{item}'. Try `obuntu-win install <winget-id>` or `obuntu-win install <github-owner/repo>`."
    ))
}

fn handle_obuntu_install_item(args: &[String]) -> Result<(), String> {
    let item = args.first().map(String::as_str).unwrap_or("").trim();
    if item.is_empty() {
        return handle_obuntu_apps_setup();
    }
    let _ = win_ops::send_local_notification(
        "App Store",
        &format!("Installing native Windows app: {item}…"),
        NotifyUrgency::Normal,
    );
    let self_exe = std::env::current_exe()
        .unwrap_or_else(|_| obuntu_win_core::theme::default_bin_dir().join("obuntu-win.exe"));
    spawn_terminal_argv(&format!("Install {item}"), &self_exe, &["install", item, "--pause"]);
    Ok(())
}

fn handle_obuntu_pkg(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("interactive-install");
    match sub {
        "interactive-install" | "store" => {
            let ps = "Write-Host 'Obuntu Native App Installer (winget + direct GitHub/vendor fallback)' -ForegroundColor Cyan; \
                      Write-Host 'Examples:'; \
                      Write-Host '  obuntu-win install brave'; \
                      Write-Host '  obuntu-win install teams'; \
                      Write-Host '  obuntu-win install notion'; \
                      Write-Host '  obuntu-win install ghostty'; \
                      Write-Host '  obuntu-win install owner/repo'";
            spawn_terminal_cmd("Obuntu App Store", ps);
            Ok(())
        }
        "search" => {
            let q = args.get(1).map(String::as_str).unwrap_or("");
            if let Some(wg) = find_winget_exe() {
                let _ = Command::new(wg)
                    .args(["search", q, "--accept-source-agreements"])
                    .status();
            } else {
                println!("winget.exe not installed yet — run `obuntu-win install --bootstrap-winget` or `obuntu-win install {q}`");
            }
            Ok(())
        }
        "install" => handle_obuntu_install_item(&args[1..]),
        "remove" | "uninstall" => {
            if let Some(pkg) = args.get(1) {
                let _ = handle_obuntu_app(&["uninstall".into(), pkg.clone()]);
            }
            Ok(())
        }
        _ => handle_obuntu_apps_setup(),
    }
}

fn handle_obuntu_apps_setup() -> Result<(), String> {
    let _ = spawn_gui_detached(&obuntu_shell_exe(), &["--setup"]);
    Ok(())
}

fn handle_obuntu_deb_install(args: &[String]) -> Result<(), String> {
    let self_exe = std::env::current_exe()
        .unwrap_or_else(|_| obuntu_win_core::theme::default_bin_dir().join("obuntu-win.exe"));
    if let Some(deb) = args.first().filter(|s| !s.is_empty()) {
        spawn_terminal_argv("Install .deb Package", &self_exe, &["dpkg", "-i", deb]);
    } else {
        spawn_terminal_cmd(
            "Install .deb Package (Zero-WSL)",
            "Write-Host 'Install a .deb package natively via Obuntu zero-VM dpkg:' -ForegroundColor Cyan; Write-Host '  obuntu-win dpkg -i C:\\path\\to\\package.deb'",
        );
    }
    Ok(())
}

/// Prefer installed native Windows applications over browser web-app wrappers whenever
/// a native Windows client exists (e.g. Microsoft Teams, Notion, Slack, Discord, WhatsApp,
/// Spotify, Telegram, Zoom, Figma, Claude Desktop, ChatGPT, Obsidian).
fn try_launch_native_windows_app(app_key: &str) -> bool {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let pf = std::env::var("ProgramFiles").unwrap_or_default();
    let la = std::path::PathBuf::from(&local);
    let pfb = std::path::PathBuf::from(&pf);

    let exe_candidates: Vec<std::path::PathBuf> = match app_key {
        "teams" | "ms-teams" | "microsoft-teams" | "teams-for-linux" => vec![
            la.join("Microsoft").join("WindowsApps").join("ms-teams.exe"),
            la.join("Microsoft").join("Teams").join("current").join("Teams.exe"),
        ],
        "notion" => vec![
            la.join("Programs").join("Notion").join("Notion.exe"),
            pfb.join("Notion").join("Notion.exe"),
        ],
        "slack" => vec![
            la.join("slack").join("slack.exe"),
            la.join("Microsoft").join("WindowsApps").join("slack.exe"),
            pfb.join("Slack").join("slack.exe"),
        ],
        "discord" => vec![
            la.join("Discord").join("Update.exe"),
        ],
        "spotify" => vec![
            la.join("Microsoft").join("WindowsApps").join("Spotify.exe"),
            std::env::var("APPDATA")
                .map(|a| std::path::PathBuf::from(a).join("Spotify").join("Spotify.exe"))
                .unwrap_or_default(),
        ],
        "telegram" | "telegram-desktop" => vec![
            std::env::var("APPDATA")
                .map(|a| std::path::PathBuf::from(a).join("Telegram Desktop").join("Telegram.exe"))
                .unwrap_or_default(),
            la.join("Microsoft").join("WindowsApps").join("Telegram.exe"),
        ],
        "whatsapp" => vec![
            la.join("Microsoft").join("WindowsApps").join("WhatsApp.exe"),
        ],
        "zoom" => vec![
            std::env::var("APPDATA")
                .map(|a| std::path::PathBuf::from(a).join("Zoom").join("bin").join("Zoom.exe"))
                .unwrap_or_default(),
            pfb.join("Zoom").join("bin").join("Zoom.exe"),
        ],
        "figma" => vec![
            la.join("Figma").join("Figma.exe"),
        ],
        "obsidian" => vec![
            la.join("Programs").join("obsidian").join("Obsidian.exe"),
            la.join("Obsidian").join("Obsidian.exe"),
        ],
        "claude" => vec![
            la.join("AnthropicClaude").join("claude.exe"),
            la.join("Programs").join("Claude").join("Claude.exe"),
        ],
        "chatgpt" => vec![
            la.join("Microsoft").join("WindowsApps").join("ChatGPT.exe"),
        ],
        _ => Vec::new(),
    };
    for p in exe_candidates {
        if p.is_file() {
            if p.file_name().and_then(|n| n.to_str()) == Some("Update.exe") && app_key == "discord" {
                if spawn_gui_detached(&p, &["--processStart", "Discord.exe"]) {
                    return true;
                }
            } else if shell_execute_verb("open", &p.to_string_lossy(), "") {
                return true;
            }
        }
    }
    // URI protocol fallback for MSIX Store native apps when alias isn't in WindowsApps
    let uri = match app_key {
        "teams" | "ms-teams" | "microsoft-teams" | "teams-for-linux" => Some("msteams:"),
        "whatsapp" => Some("whatsapp:"),
        "spotify" => Some("spotify:"),
        "slack" => Some("slack:"),
        "discord" => Some("discord:"),
        "notion" => Some("notion:"),
        "figma" => Some("figma:"),
        "obsidian" => Some("obsidian:"),
        "telegram" | "telegram-desktop" => Some("tg:"),
        _ => None,
    };
    if let Some(u) = uri {
        if shell_execute_verb("open", u, "") {
            return true;
        }
    }
    false
}

fn handle_obuntu_webapp(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("menu");
    let target = args.get(1).map(String::as_str).unwrap_or("");
    let target_low = target.to_ascii_lowercase();

    // On Windows, always prefer the native desktop app over a browser web-app wrapper!
    if sub == "launch" && !target_low.is_empty() && !target_low.starts_with("http://") && !target_low.starts_with("https://") {
        if try_launch_native_windows_app(&target_low) {
            return Ok(());
        }
    }
    if (sub == "install" || sub == "add") && !target_low.is_empty() {
        return handle_obuntu_install_item(&[target.to_string()]);
    }

    let url = match (sub, target_low.as_str()) {
        ("launch", "claude") => "https://claude.ai",
        ("launch", "chatgpt") => "https://chatgpt.com",
        ("launch", "notion") => "https://www.notion.so",
        ("launch", "teams" | "ms-teams" | "microsoft-teams") => "https://teams.microsoft.com",
        ("launch", "whatsapp") => "https://web.whatsapp.com",
        ("launch", "slack") => "https://app.slack.com",
        ("launch", "discord") => "https://discord.com/app",
        ("launch", "spotify") => "https://open.spotify.com",
        ("launch", "gemini") => "https://gemini.google.com",
        ("install-presets", _) => {
            spawn_terminal_cmd(
                "Install Native Windows Apps",
                "Write-Host 'Obuntu for Windows installs native Windows apps (winget + direct fallback):' -ForegroundColor Cyan; \
                 Write-Host '  obuntu-win install brave'; \
                 Write-Host '  obuntu-win install teams'; \
                 Write-Host '  obuntu-win install notion'; \
                 Write-Host '  obuntu-win install slack'; \
                 Write-Host '  obuntu-win install discord'; \
                 Write-Host '  obuntu-win install spotify'; \
                 Write-Host '  obuntu-win install ghostty'",
            );
            return Ok(());
        }
        ("launch", other) if other.starts_with("http://") || other.starts_with("https://") => other,
        _ => "https://www.microsoft365.com",
    };
    win_ops::smart_open(url)
}

fn handle_obuntu_winapp(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("open-with") {
        if let Some(path) = args.get(1) {
            let _ = Command::new("rundll32.exe")
                .args(["shell32.dll,OpenAs_RunDLL", path])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
            return Ok(());
        }
    }
    win_ops::shell_execute_open("ms-settings:appsfeatures", None)
}
