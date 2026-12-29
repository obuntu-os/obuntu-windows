#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
mod win_wm;

#[cfg(windows)]
fn enable_timer_coalescing() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, ProcessPowerThrottling, SetProcessInformation,
        PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_STATE,
    };
    const IGNORE_TIMER_RES: u32 = 0x4;
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: IGNORE_TIMER_RES,
        StateMask: IGNORE_TIMER_RES,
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
        println!("obuntu-win-wm {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    #[cfg(windows)]
    {
        enable_timer_coalescing();
        if let Err(e) = win_wm::run() {
            eprintln!("obuntu-win-wm error: {e}");
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        println!(
            "obuntu-win-wm {} (Win32/DWM tiling WM — cross-compile with --target x86_64-pc-windows-gnullvm to run on Windows)",
            env!("CARGO_PKG_VERSION")
        );
    }
}
