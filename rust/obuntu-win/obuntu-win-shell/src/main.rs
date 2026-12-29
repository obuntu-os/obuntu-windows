#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
mod security_center;
#[cfg(windows)]
mod setup_app;
#[cfg(windows)]
mod snip;
#[cfg(windows)]
mod wallpaper;
#[cfg(windows)]
mod win_shell;

#[cfg(windows)]
fn apply_power_throttling(eco_qos: bool) {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, ProcessPowerThrottling, SetProcessInformation,
        PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        PROCESS_POWER_THROTTLING_STATE,
    };
    const IGNORE_TIMER_RES: u32 = 0x4;
    let mask = if eco_qos {
        IGNORE_TIMER_RES | PROCESS_POWER_THROTTLING_EXECUTION_SPEED
    } else {
        IGNORE_TIMER_RES
    };
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: mask,
        StateMask: mask,
    };
    unsafe {
        let _ = SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            &state as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("obuntu-win-shell {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    #[cfg(windows)]
    {
        let is_bg_daemon = args.iter().any(|a| a == "--supervisor" || a == "--wallpaper");
        apply_power_throttling(is_bg_daemon);
        win_shell::enable_dpi_awareness();
        let res = if args.iter().any(|a| a == "--supervisor") {
            win_shell::run_supervisor()
        } else if args.iter().any(|a| a == "--security") {
            security_center::run_security_center_popup()
        } else if args.iter().any(|a| a == "--setup") {
            setup_app::run_setup_app()
        } else if args.iter().any(|a| a == "--snip") {
            let ram_only = args.iter().any(|a| a == "--ram-only");
            snip::run_snip_overlay(!ram_only)
        } else if args.iter().any(|a| a == "--wallpaper") {
            wallpaper::run_wallpaper()
        } else if args.iter().any(|a| a == "--palette") {
            win_shell::run_palette()
        } else if args.iter().any(|a| a == "--dock") {
            win_shell::run_dock()
        } else if args.iter().any(|a| a == "--perf") {
            win_shell::run_perf_overlay()
        } else if args.iter().any(|a| a == "--clipboard") {
            win_shell::run_clipboard_overlay()
        } else if args.iter().any(|a| a == "--switcher") {
            win_shell::run_switcher_overlay()
        } else if args.iter().any(|a| a == "--ai") {
            win_shell::run_ai_overlay()
        } else if args.iter().any(|a| a == "--updates") {
            win_shell::run_updates_overlay()
        } else if let Some(pos) = args.iter().position(|a| a == "--notes") {
            let file = args.get(pos + 1).filter(|a| !a.starts_with('-')).map(std::path::PathBuf::from);
            win_shell::run_notes_overlay(file)
        } else if args.iter().any(|a| a == "--cheatsheet") {
            win_shell::run_cheatsheet_overlay()
        } else if args.iter().any(|a| a == "--power") {
            win_shell::run_power_overlay()
        } else if let Some(pos) = args.iter().position(|a| a == "--osd") {
            let text = args
                .get(pos + 1..)
                .map(|s| s.join(" "))
                .unwrap_or_else(|| "Obuntu".into());
            win_shell::run_osd_toast(&text)
        } else {
            win_shell::run_topbar()
        };
        if let Err(e) = res {
            eprintln!("obuntu-win-shell error: {e}");
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        println!(
            "obuntu-win-shell {} (Native Win32 AppBar top bar + Alt+Space palette + Explorer-free supervisor)",
            env!("CARGO_PKG_VERSION")
        );
    }
}
