//! Native Win32/DWM Hyprland-parity tiling window manager implementation.

use obuntu_win_core::ipc::{
    decode_line, encode_line, WindowInfo, WmCommand, WmResponse, WmStateSnapshot, WorkspaceInfo,
    WM_PIPE_NAME,
};
use obuntu_win_core::layout::{find_neighbor, Direction, Rect, WorkspaceManager, WORKSPACE_COUNT};
use obuntu_win_core::theme::{default_state_root, hex_to_colorref, load_active_theme, Theme};
use obuntu_win_core::wm_config::WmUserConfig;
use std::collections::{HashSet, VecDeque};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{
    GetLastError, BOOL, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, HANDLE, HWND, LPARAM, LRESULT,
    RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{
    DwmGetWindowAttribute, DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CLOAK, DWMWA_CLOAKED,
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BeginDeferWindowPos, CreateWindowExW, DefWindowProcW, DeferWindowPos, DispatchMessageW,
    EndDeferWindowPos, EnumWindows, GetClassNameW, GetForegroundWindow, GetMessageW,
    GetSystemMetrics, GetWindowLongW, GetWindowRect, GetWindowTextW, GetWindowThreadProcessId,
    IsIconic, IsWindow, IsWindowVisible, PostMessageW, PostQuitMessage, PostThreadMessageW,
    RegisterClassW, SetForegroundWindow, SetWindowLongW, SetWindowPos, ShowWindow,
    SystemParametersInfoW, TranslateMessage, EVENT_OBJECT_CREATE, EVENT_OBJECT_DESTROY,
    EVENT_OBJECT_HIDE, EVENT_OBJECT_SHOW, EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MINIMIZEEND,
    EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MOVESIZEEND, GWL_EXSTYLE, GWL_STYLE, HWND_MESSAGE,
    MSG, SM_CYSCREEN, SPI_GETWORKAREA, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, WINEVENT_OUTOFCONTEXT, WM_APP, WM_CLOSE,
    WM_HOTKEY, WM_QUIT, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};

const DWMWA_CAPTION_COLOR_VAL: u32 = 35;
const DWMWA_TEXT_COLOR_VAL: u32 = 36;

const WM_OBUNTU_REAPPLY: u32 = WM_APP + 10;
const WM_OBUNTU_IPC_WAKE: u32 = WM_APP + 11;

// Hotkey IDs
const HK_TERM: i32 = 1;
const HK_FILES: i32 = 2;
const HK_PALETTE: i32 = 3;
const HK_CLOSE_W: i32 = 4;
const HK_CLOSE_Q: i32 = 5;
const HK_FLOAT: i32 = 6;
const HK_FLOAT_V: i32 = 53;
const HK_FULLSCREEN: i32 = 7;
const HK_LAYOUT: i32 = 8;
const HK_DESKTOP: i32 = 9;
const HK_RELOAD: i32 = 10;
const HK_EXIT: i32 = 11;
const HK_SCRATCH_TOGGLE: i32 = 12;
const HK_SCRATCH_SEND: i32 = 13;
const HK_MASTER_SHRINK: i32 = 14;
const HK_MASTER_GROW: i32 = 15;
const HK_PERF: i32 = 16;
const HK_CLIPBOARD: i32 = 17;
const HK_SWITCHER: i32 = 18;
const HK_CAPTURE: i32 = 19;
const HK_PRINT_REGION: i32 = 47;
const HK_PRINT_FULL: i32 = 48;
const HK_PRINT_WINDOW: i32 = 49;
const HK_MINIMIZE: i32 = 50;
const HK_RESTORE_MIN: i32 = 51;
const HK_UPDATES: i32 = 52;
const HK_NOTES: i32 = 40;
const HK_CHEATSHEET: i32 = 41;
const HK_POWER: i32 = 42;
const HK_BROWSER: i32 = 43;
const HK_AI_PANEL: i32 = 44;
const HK_AI_STOP: i32 = 45;
const HK_BORDERLESS: i32 = 46;

const HK_FOCUS_L: i32 = 20;
const HK_FOCUS_R: i32 = 21;
const HK_FOCUS_U: i32 = 22;
const HK_FOCUS_D: i32 = 23;
const HK_FOCUS_AL: i32 = 24;
const HK_FOCUS_AR: i32 = 25;
const HK_FOCUS_AU: i32 = 26;
const HK_FOCUS_AD: i32 = 27;

const HK_SWAP_L: i32 = 30;
const HK_SWAP_R: i32 = 31;
const HK_SWAP_U: i32 = 32;
const HK_SWAP_D: i32 = 33;

const HK_WS_BASE: i32 = 100; // 101..109
const HK_MOVE_WS_BASE: i32 = 200; // 201..209

struct WmRuntime {
    manager: WorkspaceManager,
    theme: Theme,
    user_cfg: WmUserConfig,
    borderless_ids: HashSet<u64>,
    minimized_ids: Vec<u64>,
    ui_thread_id: u32,
    pending_cmds: VecDeque<WmCommand>,
}

static STATE: OnceLock<Mutex<WmRuntime>> = OnceLock::new();
static IS_APPLYING: AtomicBool = AtomicBool::new(false);

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn hwnd_to_id(hwnd: HWND) -> u64 {
    hwnd as usize as u64
}

fn id_to_hwnd(id: u64) -> HWND {
    id as usize as HWND
}

fn get_window_title(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize])
}

fn get_window_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize])
}

fn get_window_process_name(hwnd: HWND) -> String {
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    if pid == 0 {
        return String::new();
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { windows_sys::Win32::Foundation::CloseHandle(h) };
    if ok == 0 || len == 0 {
        return String::new();
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    std::path::Path::new(&full)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}

fn is_cloaked(hwnd: HWND) -> bool {
    let mut cloaked: u32 = 0;
    let hr = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED as u32,
            &mut cloaked as *mut u32 as *mut _,
            std::mem::size_of::<u32>() as u32,
        )
    };
    hr == 0 && cloaked != 0
}

fn is_manageable_window(hwnd: HWND, allow_cloaked: bool) -> bool {
    if hwnd.is_null() {
        return false;
    }
    unsafe {
        if IsWindow(hwnd) == 0 || IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return false;
        }
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (style & WS_CHILD) != 0 {
            return false;
        }
        if (style & WS_CAPTION) == 0 {
            return false;
        }
        if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0 {
            return false;
        }
    }
    if !allow_cloaked && is_cloaked(hwnd) {
        return false;
    }
    let class = get_window_class(hwnd);
    if matches!(
        class.as_str(),
        "Progman"
            | "WorkerW"
            | "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "Windows.UI.Core.CoreWindow"
            | "ApplicationFrameWindow"
            | "ObuntuTopBarClass"
            | "ObuntuDockClass"
            | "ObuntuWallpaperClass"
            | "ObuntuSnipOverlayClass"
            | "ObuntuSetupAppClass"
            | "ObuntuPaletteClass"
            | "ObuntuPerfClass"
            | "ObuntuClipClass"
            | "ObuntuSwitcherClass"
            | "ObuntuNotesClass"
            | "ObuntuCheatClass"
            | "ObuntuPowerClass"
            | "ObuntuAiPanelClass"
            | "#32770"
    ) {
        return false;
    }
    let title = get_window_title(hwnd);
    !title.trim().is_empty()
}

fn get_work_area_for_cfg(cfg: &WmUserConfig) -> Rect {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1080,
    };
    unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rc as *mut RECT as *mut _, 0);
    }
    let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(600);
    let top = rc.top.max(cfg.top_bar_height.max(24));
    let bottom = rc
        .bottom
        .min((screen_h - cfg.bottom_dock_height - 6).max(top + 240));
    Rect::new(
        rc.left,
        top,
        (rc.right - rc.left).max(320),
        (bottom - top).max(240),
    )
}

fn get_work_area() -> Rect {
    if let Some(lock) = STATE.get() {
        if let Ok(rt) = lock.lock() {
            return get_work_area_for_cfg(&rt.user_cfg);
        }
    }
    get_work_area_for_cfg(&WmUserConfig::default())
}

fn set_window_cloaked(hwnd: HWND, cloak: bool) {
    let val: BOOL = if cloak { 1 } else { 0 };
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK as u32,
            &val as *const BOOL as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
        // Also hide/show as fallback on VMs without hardware DWM composition
        if cloak {
            ShowWindow(hwnd, SW_HIDE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
        }
    }
}

fn style_window_dwm(hwnd: HWND, theme: &Theme, focused: bool) {
    let border = hex_to_colorref(if focused {
        &theme.colors.accent
    } else {
        &theme.colors.border
    });
    let caption_bg = hex_to_colorref(&theme.colors.bg);
    let caption_fg = hex_to_colorref(&theme.colors.fg);
    let dark_mode: BOOL = if theme.is_light() { 0 } else { 1 };
    let corner: u32 = DWMWCP_ROUND as u32;
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as u32,
            &border as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR_VAL,
            &caption_bg as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR_VAL,
            &caption_fg as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &corner as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark_mode as *const BOOL as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
    }
}

fn set_window_borderless(hwnd: HWND, strip: bool) {
    unsafe {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let next = if strip {
            style & !WS_CAPTION
        } else {
            style | WS_CAPTION
        };
        if next != style {
            SetWindowLongW(hwnd, GWL_STYLE, next as i32);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

/// Snapshot of window operations computed under `STATE` lock and executed
/// completely WITHOUT holding the lock (preventing WinEvent re-entrancy deadlocks).
struct LayoutPlan {
    hidden_ids: Vec<u64>,
    minimized_ids: Vec<u64>,
    active_ids: Vec<u64>,
    placements: Vec<(u64, Rect)>,
    focused: Option<u64>,
    theme: Theme,
}

fn build_layout_plan_locked(rt: &mut WmRuntime) -> LayoutPlan {
    // Prune closed windows
    let all_ids: Vec<u64> = rt
        .manager
        .workspaces
        .values()
        .flat_map(|v| v.iter().copied())
        .collect();
    for id in all_ids {
        if unsafe { IsWindow(id_to_hwnd(id)) == 0 } {
            rt.manager.remove_window(id);
        }
    }
    rt.minimized_ids
        .retain(|&id| unsafe { IsWindow(id_to_hwnd(id)) != 0 });

    let work_area = get_work_area_for_cfg(&rt.user_cfg);
    LayoutPlan {
        hidden_ids: rt.manager.hidden_workspace_windows(),
        minimized_ids: rt.minimized_ids.clone(),
        active_ids: rt.manager.active_workspace_windows(),
        placements: rt.manager.solve_active(work_area),
        focused: rt.manager.focused,
        theme: rt.theme.clone(),
    }
}

/// Compensates for Windows 10/11's invisible ~7px DWM resize shadow frame so tiled windows
/// sit pixel-flush against Obuntu's exact `gaps_out=8` / `gaps_in=4` grid.
unsafe fn adjust_for_dwm_frame(hwnd: HWND, rect: Rect) -> Rect {
    let mut win_rc: RECT = std::mem::zeroed();
    let mut ext_rc: RECT = std::mem::zeroed();
    if windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(hwnd, &mut win_rc) != 0
        && DwmGetWindowAttribute(
            hwnd,
            windows_sys::Win32::Graphics::Dwm::DWMWA_EXTENDED_FRAME_BOUNDS as u32,
            &mut ext_rc as *mut RECT as *mut _,
            std::mem::size_of::<RECT>() as u32,
        ) == 0
    {
        let dl = (ext_rc.left - win_rc.left).clamp(0, 16);
        let dt = (ext_rc.top - win_rc.top).clamp(0, 16);
        let dr = (win_rc.right - ext_rc.right).clamp(0, 16);
        let db = (win_rc.bottom - ext_rc.bottom).clamp(0, 16);
        return Rect::new(
            rect.x - dl,
            rect.y - dt,
            rect.width + dl + dr,
            rect.height + dt + db,
        );
    }
    rect
}

fn execute_layout_plan(plan: LayoutPlan) {
    IS_APPLYING.store(true, Ordering::SeqCst);

    for hidden_id in &plan.hidden_ids {
        set_window_cloaked(id_to_hwnd(*hidden_id), true);
    }
    // Keep minimized windows strictly cloaked + hidden (Obuntu `special:minimized`, zero Win95 bottom-left stub!)
    for min_id in &plan.minimized_ids {
        set_window_cloaked(id_to_hwnd(*min_id), true);
    }
    for active_id in &plan.active_ids {
        set_window_cloaked(id_to_hwnd(*active_id), false);
    }

    if !plan.placements.is_empty() {
        unsafe {
            let mut hdwp = BeginDeferWindowPos(plan.placements.len() as i32);
            for &(id, raw_rect) in &plan.placements {
                let hwnd = id_to_hwnd(id);
                if IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_RESTORE);
                }
                let rect = adjust_for_dwm_frame(hwnd, raw_rect);
                if !hdwp.is_null() {
                    hdwp = DeferWindowPos(
                        hdwp,
                        hwnd,
                        std::ptr::null_mut(),
                        rect.x,
                        rect.y,
                        rect.width,
                        rect.height,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
                if hdwp.is_null() {
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        rect.x,
                        rect.y,
                        rect.width,
                        rect.height,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            if !hdwp.is_null() {
                EndDeferWindowPos(hdwp);
            }
        }
    }

    for id in &plan.active_ids {
        style_window_dwm(id_to_hwnd(*id), &plan.theme, plan.focused == Some(*id));
    }

    IS_APPLYING.store(false, Ordering::SeqCst);
}

fn apply_layout() {
    let plan = {
        let Some(lock) = STATE.get() else { return };
        let Ok(mut rt) = lock.lock() else { return };
        build_layout_plan_locked(&mut rt)
    };
    execute_layout_plan(plan);
}

fn uncloak_all() {
    let (all_ids, stripped): (Vec<u64>, Vec<u64>) = {
        let Some(lock) = STATE.get() else { return };
        let Ok(mut rt) = lock.lock() else { return };
        let mut all: Vec<u64> = rt
            .manager
            .workspaces
            .values()
            .flat_map(|l| l.iter().copied())
            .collect();
        all.extend(rt.minimized_ids.drain(..));
        let bl: Vec<u64> = rt.borderless_ids.drain().collect();
        (all, bl)
    };
    IS_APPLYING.store(true, Ordering::SeqCst);
    for id in stripped {
        let hwnd = id_to_hwnd(id);
        if unsafe { IsWindow(hwnd) != 0 } {
            set_window_borderless(hwnd, false);
        }
    }
    for id in all_ids {
        let hwnd = id_to_hwnd(id);
        if unsafe { IsWindow(hwnd) != 0 } {
            set_window_cloaked(hwnd, false);
        }
    }
    IS_APPLYING.store(false, Ordering::SeqCst);
}

fn snapshot_locked(rt: &WmRuntime) -> WmStateSnapshot {
    let focused_hwnd = rt.manager.focused.unwrap_or(0);
    let focused_title = if focused_hwnd != 0 {
        get_window_title(id_to_hwnd(focused_hwnd))
    } else {
        "Desktop".into()
    };
    let mut workspaces = Vec::with_capacity(WORKSPACE_COUNT as usize);
    let mut windows = Vec::new();
    let mut managed_count = 0usize;
    for ws in 1..=WORKSPACE_COUNT {
        let list = rt.manager.workspaces.get(&ws);
        let count = list.map_or(0, Vec::len);
        managed_count += count;
        workspaces.push(WorkspaceInfo {
            id: ws,
            active: ws == rt.manager.active_workspace,
            window_count: count,
        });
        if let Some(ids) = list {
            for &id in ids {
                let h = id_to_hwnd(id);
                windows.push(WindowInfo {
                    hwnd: id,
                    title: get_window_title(h),
                    process_name: get_window_process_name(h),
                    workspace: ws,
                    focused: id == focused_hwnd,
                    minimized: false,
                });
            }
        }
    }
    for &id in &rt.minimized_ids {
        let h = id_to_hwnd(id);
        if unsafe { IsWindow(h) != 0 } {
            windows.push(WindowInfo {
                hwnd: id,
                title: get_window_title(h),
                process_name: get_window_process_name(h),
                workspace: rt.manager.active_workspace,
                focused: false,
                minimized: true,
            });
        }
    }
    WmStateSnapshot {
        active_workspace: rt.manager.active_workspace,
        layout: rt.manager.layout,
        focused_title,
        focused_hwnd,
        managed_count,
        theme_id: rt.theme.id.clone(),
        workspaces,
        windows,
    }
}

fn sibling_exe(name: &str) -> PathBuf {
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let cand = dir.join(name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from(name)
}

fn spawn_detached(program: &str, args: &[&str]) {
    let _ = Command::new(program).args(args).spawn();
}

fn launch_terminal() {
    if Command::new("wt.exe").spawn().is_err() {
        spawn_detached("powershell.exe", &["-NoLogo"]);
    }
}

fn launch_files() {
    let flea_gui = sibling_exe("flea-gui.exe");
    let exe = if flea_gui.is_file() {
        flea_gui
    } else {
        sibling_exe("obuntu-win-files.exe")
    };
    if exe.is_file() {
        let _ = Command::new(exe).spawn();
    } else {
        spawn_detached("powershell.exe", &["-NoLogo", "-Command", "yazi"]);
    }
}

fn launch_palette() {
    let exe = sibling_exe("obuntu-win-shell.exe");
    if exe.is_file() {
        let _ = Command::new(exe).arg("--palette").spawn();
    }
}

fn launch_shell_overlay(flag: &str) {
    let exe = sibling_exe("obuntu-win-shell.exe");
    if exe.is_file() {
        let _ = Command::new(exe).arg(flag).spawn();
    }
}

fn launch_capture_snip() {
    launch_shell_overlay("--snip");
}

fn launch_capture_full() {
    let exe = sibling_exe("obuntu-win.exe");
    if exe.is_file() {
        let _ = Command::new(exe).args(["capture", "--save-default"]).spawn();
    }
}

fn launch_capture_window() {
    let exe = sibling_exe("obuntu-win.exe");
    if exe.is_file() {
        let _ = Command::new(exe)
            .args(["capture", "--window", "--save-default"])
            .spawn();
    }
}

fn add_window_with_rules(rt: &mut WmRuntime, hwnd: HWND, id: u64) {
    let existed = rt.manager.find_window_workspace(id).is_some();
    rt.manager.add_window(id);
    if !existed {
        let title = get_window_title(hwnd);
        let cls = get_window_class(hwnd);
        if rt.user_cfg.should_float(&title, &cls) {
            rt.manager.toggle_floating(id);
        }
        if let Some(ws) = rt.user_cfg.workspace_rule_for(&title, &cls) {
            rt.manager.move_window_to_workspace(id, ws);
        }
    }
}

unsafe extern "system" fn enum_windows_cb(hwnd: HWND, _lparam: LPARAM) -> BOOL {
    if is_manageable_window(hwnd, false) {
        if let Some(lock) = STATE.get() {
            if let Ok(mut rt) = lock.lock() {
                add_window_with_rules(&mut rt, hwnd, hwnd_to_id(hwnd));
            }
        }
    } else if IsWindow(hwnd) != 0 && IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) != 0 {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (style & WS_CHILD) == 0
            && (style & WS_CAPTION) != 0
            && (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) == 0
            && !get_window_title(hwnd).trim().is_empty()
        {
            if let Some(lock) = STATE.get() {
                if let Ok(mut rt) = lock.lock() {
                    let id = hwnd_to_id(hwnd);
                    if !rt.minimized_ids.contains(&id) {
                        rt.minimized_ids.push(id);
                    }
                }
            }
        }
    }
    1
}

unsafe extern "system" fn win_event_cb(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    _id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    if id_object != 0 || hwnd.is_null() || IS_APPLYING.load(Ordering::SeqCst) {
        return;
    }
    let Some(lock) = STATE.get() else { return };
    let Ok(mut rt) = lock.lock() else { return };
    let id = hwnd_to_id(hwnd);

    let mut changed = false;
    match event {
        EVENT_OBJECT_CREATE | EVENT_OBJECT_SHOW | EVENT_SYSTEM_MINIMIZEEND => {
            if is_manageable_window(hwnd, false) {
                rt.minimized_ids.retain(|&x| x != id);
                add_window_with_rules(&mut rt, hwnd, id);
                changed = true;
            }
        }
        EVENT_SYSTEM_MINIMIZESTART => {
            // Obuntu `special:minimized`: hide immediately (kills ugly Win95 bottom-left stub!) & keep in Dock
            rt.manager.remove_window(id);
            if !rt.minimized_ids.contains(&id) {
                rt.minimized_ids.push(id);
            }
            changed = true;
        }
        EVENT_OBJECT_DESTROY | EVENT_OBJECT_HIDE => {
            if event == EVENT_OBJECT_DESTROY {
                rt.minimized_ids.retain(|&x| x != id);
            }
            if rt.manager.find_window_workspace(id).is_some() {
                if event == EVENT_OBJECT_DESTROY || rt.manager.find_window_workspace(id) == Some(rt.manager.active_workspace) && !rt.manager.show_desktop {
                    rt.manager.remove_window(id);
                    changed = true;
                }
            }
        }
        EVENT_SYSTEM_FOREGROUND => {
            if rt.manager.find_window_workspace(id).is_some() {
                rt.manager.focused = Some(id);
                changed = true;
            } else if is_manageable_window(hwnd, false) {
                rt.manager.add_window(id);
                changed = true;
            }
        }
        EVENT_SYSTEM_MOVESIZEEND => {
            if rt.manager.find_window_workspace(id).is_some() {
                if rt.manager.floating.contains(&id) {
                    // User dragged or resized an already-floating window: preserve their exact geometry!
                    changed = false;
                } else {
                    // Check if the user intentionally dragged/resized this tiled window smaller or moved it.
                    // If so, promote it to floating at the exact size/position they dragged it to instead of snapping it back!
                    let wa = get_work_area_for_cfg(&rt.user_cfg);
                    let placements = rt.manager.solve_active(wa);
                    if let Some((_, solved)) = placements.iter().find(|&&(wid, _)| wid == id) {
                        let mut rc = RECT {
                            left: 0,
                            top: 0,
                            right: 0,
                            bottom: 0,
                        };
                        if GetWindowRect(hwnd, &mut rc) != 0 {
                            let actual_w = rc.right - rc.left;
                            let actual_h = rc.bottom - rc.top;
                            let dw = (actual_w - solved.width).abs();
                            let dh = (actual_h - solved.height).abs();
                            let dx = (rc.left - solved.x).abs();
                            let dy = (rc.top - solved.y).abs();
                            if dw > 24 || dh > 24 || dx > 40 || dy > 40 {
                                rt.manager.floating.insert(id);
                                changed = true; // Re-tile any remaining tiled windows cleanly while leaving `id` at its dragged rect
                            } else {
                                changed = true;
                            }
                        } else {
                            changed = true;
                        }
                    }
                }
            }
        }
        _ => {}
    }

    if changed {
        let tid = rt.ui_thread_id;
        drop(rt);
        PostThreadMessageW(tid, WM_OBUNTU_REAPPLY, 0, 0);
    }
}

fn handle_hotkey(hotkey_id: i32) {
    match hotkey_id {
        HK_TERM => {
            launch_terminal();
            return;
        }
        HK_FILES => {
            launch_files();
            return;
        }
        HK_PALETTE => {
            launch_palette();
            return;
        }
        HK_PERF => {
            launch_shell_overlay("--perf");
            return;
        }
        HK_CLIPBOARD => {
            launch_shell_overlay("--clipboard");
            return;
        }
        HK_SWITCHER => {
            launch_shell_overlay("--switcher");
            return;
        }
        HK_CAPTURE | HK_PRINT_REGION => {
            launch_capture_snip();
            return;
        }
        HK_PRINT_FULL => {
            launch_capture_full();
            return;
        }
        HK_PRINT_WINDOW => {
            launch_capture_window();
            return;
        }
        HK_NOTES => {
            launch_shell_overlay("--notes");
            return;
        }
        HK_CHEATSHEET => {
            launch_shell_overlay("--cheatsheet");
            return;
        }
        HK_POWER => {
            launch_shell_overlay("--power");
            return;
        }
        HK_BROWSER => {
            let cur_dir = default_state_root().join("current");
            if let Some(b) = obuntu_win_core::browsers::resolve_preferred_browser(&cur_dir) {
                let _ = Command::new(&b.exe_path).spawn();
            } else {
                launch_shell_overlay("--palette");
            }
            return;
        }
        HK_AI_PANEL => {
            launch_shell_overlay("--ai");
            return;
        }
        HK_UPDATES => {
            launch_shell_overlay("--updates");
            return;
        }
        HK_AI_STOP => {
            let exe = sibling_exe("obuntu-win.exe");
            if exe.is_file() {
                let _ = Command::new(exe).args(["ai", "stop"]).spawn();
            }
            return;
        }
        HK_BORDERLESS => {
            let toggle: Option<(u64, bool)> = STATE.get().and_then(|l| l.lock().ok()).and_then(|mut rt| {
                let fg = unsafe { GetForegroundWindow() };
                let id = if !fg.is_null() { Some(hwnd_to_id(fg)) } else { rt.manager.focused }?;
                let now_strip = if rt.borderless_ids.contains(&id) {
                    rt.borderless_ids.remove(&id);
                    false
                } else {
                    rt.borderless_ids.insert(id);
                    true
                };
                Some((id, now_strip))
            });
            if let Some((id, strip)) = toggle {
                set_window_borderless(id_to_hwnd(id), strip);
                apply_layout();
            }
            return;
        }
        HK_EXIT => {
            uncloak_all();
            unsafe { PostQuitMessage(0) };
            return;
        }
        _ => {}
    }

    let mut need_apply = false;
    let mut focus_after: Option<u64> = None;
    let mut float_rect_after: Option<(u64, Rect)> = None;

    {
        let Some(lock) = STATE.get() else { return };
        let Ok(mut rt) = lock.lock() else { return };

        let fg = unsafe { GetForegroundWindow() };
        let focused_id = if !fg.is_null() && rt.manager.find_window_workspace(hwnd_to_id(fg)).is_some() {
            Some(hwnd_to_id(fg))
        } else {
            rt.manager.focused
        };

        match hotkey_id {
            HK_CLOSE_W | HK_CLOSE_Q => {
                if let Some(id) = focused_id {
                    let h = id_to_hwnd(id);
                    let cls = get_window_class(h);
                    if !cls.starts_with("ObuntuTopBar") && !cls.starts_with("ObuntuDock") {
                        unsafe { PostMessageW(h, WM_CLOSE, 0, 0) };
                    }
                }
            }
            HK_FLOAT | HK_FLOAT_V => {
                if let Some(id) = focused_id {
                    let is_now_floating = rt.manager.toggle_floating(id);
                    if is_now_floating {
                        let wa = get_work_area();
                        let fw = (wa.width * 70 / 100).max(640);
                        let fh = (wa.height * 72 / 100).max(420);
                        let fx = wa.x + (wa.width - fw) / 2;
                        let fy = wa.y + (wa.height - fh) / 2;
                        float_rect_after = Some((id, Rect::new(fx, fy, fw, fh)));
                    }
                    need_apply = true;
                }
            }
            HK_FULLSCREEN => {
                if let Some(id) = focused_id {
                    rt.manager.toggle_fullscreen(id);
                    need_apply = true;
                }
            }
            HK_LAYOUT => {
                rt.manager.layout = rt.manager.layout.next();
                need_apply = true;
            }
            HK_DESKTOP => {
                rt.manager.show_desktop = !rt.manager.show_desktop;
                need_apply = true;
            }
            HK_MINIMIZE => {
                if let Some(id) = focused_id {
                    rt.manager.remove_window(id);
                    if !rt.minimized_ids.contains(&id) {
                        rt.minimized_ids.push(id);
                    }
                    need_apply = true;
                }
            }
            HK_RESTORE_MIN => {
                if let Some(id) = rt.minimized_ids.pop() {
                    if unsafe { IsWindow(id_to_hwnd(id)) != 0 } {
                        rt.manager.add_window(id);
                        rt.manager.focused = Some(id);
                        focus_after = Some(id);
                        need_apply = true;
                    }
                }
            }
            HK_SCRATCH_TOGGLE => {
                rt.manager.toggle_scratchpad();
                focus_after = rt.manager.focused;
                need_apply = true;
            }
            HK_SCRATCH_SEND => {
                if let Some(id) = focused_id {
                    rt.manager.send_to_scratchpad(id);
                    need_apply = true;
                }
            }
            HK_MASTER_SHRINK => {
                rt.manager.resize_master(-5);
                need_apply = true;
            }
            HK_MASTER_GROW => {
                rt.manager.resize_master(5);
                need_apply = true;
            }
            HK_RELOAD => {
                let cur_dir = default_state_root().join("current");
                rt.theme = load_active_theme(Some(&cur_dir));
                rt.user_cfg = WmUserConfig::load_or_create(&cur_dir);
                rt.manager.config = rt.user_cfg.to_layout_config();
                need_apply = true;
            }
            HK_FOCUS_L | HK_FOCUS_AL | HK_FOCUS_R | HK_FOCUS_AR | HK_FOCUS_U | HK_FOCUS_AU
            | HK_FOCUS_D | HK_FOCUS_AD => {
                let dir = match hotkey_id {
                    HK_FOCUS_L | HK_FOCUS_AL => Direction::Left,
                    HK_FOCUS_R | HK_FOCUS_AR => Direction::Right,
                    HK_FOCUS_U | HK_FOCUS_AU => Direction::Up,
                    _ => Direction::Down,
                };
                if let Some(cur) = focused_id {
                    let placements = rt.manager.solve_active(get_work_area());
                    if let Some(next_id) = find_neighbor(&placements, cur, dir) {
                        rt.manager.focused = Some(next_id);
                        focus_after = Some(next_id);
                        need_apply = true;
                    }
                }
            }
            HK_SWAP_L | HK_SWAP_R | HK_SWAP_U | HK_SWAP_D => {
                let dir = match hotkey_id {
                    HK_SWAP_L => Direction::Left,
                    HK_SWAP_R => Direction::Right,
                    HK_SWAP_U => Direction::Up,
                    _ => Direction::Down,
                };
                if let Some(cur) = focused_id {
                    let placements = rt.manager.solve_active(get_work_area());
                    if let Some(next_id) = find_neighbor(&placements, cur, dir) {
                        rt.manager.swap_windows(cur, next_id);
                        need_apply = true;
                    }
                }
            }
            id if (HK_WS_BASE + 1..=HK_WS_BASE + WORKSPACE_COUNT as i32).contains(&id) => {
                let ws = (id - HK_WS_BASE) as u8;
                if rt.manager.switch_workspace(ws) {
                    focus_after = rt.manager.focused;
                    need_apply = true;
                }
            }
            id if (HK_MOVE_WS_BASE + 1..=HK_MOVE_WS_BASE + WORKSPACE_COUNT as i32).contains(&id) => {
                let ws = (id - HK_MOVE_WS_BASE) as u8;
                if let Some(cur) = focused_id {
                    if rt.manager.move_window_to_workspace(cur, ws) {
                        focus_after = Some(cur);
                        need_apply = true;
                    }
                }
            }
            _ => {}
        }
    }

    if let Some((id, r)) = float_rect_after {
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::SetWindowPos(
                id_to_hwnd(id),
                std::ptr::null_mut(),
                r.x,
                r.y,
                r.width,
                r.height,
                SWP_NOZORDER,
            );
        }
    }
    if need_apply {
        apply_layout();
    }
    if let Some(f) = focus_after {
        unsafe { SetForegroundWindow(id_to_hwnd(f)) };
    }
}

fn spawn_ipc_server() {
    std::thread::spawn(|| {
        let pipe_w = to_wide(WM_PIPE_NAME);
        let pipe: HANDLE = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                8,
                8192,
                8192,
                0,
                std::ptr::null(),
            )
        };
        if pipe.is_null() || pipe == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return;
        }
        loop {
            let ok_conn = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
            let connected = ok_conn != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if connected {
                let mut buf = [0u8; 4096];
                let mut read_n = 0u32;
                let ok = unsafe {
                    ReadFile(
                        pipe,
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read_n,
                        std::ptr::null_mut(),
                    )
                };
                if ok != 0 && read_n > 0 {
                    let req = String::from_utf8_lossy(&buf[..read_n as usize]);
                    let resp = match decode_line::<WmCommand>(&req) {
                        Ok(cmd) => process_ipc_command(cmd),
                        Err(e) => WmResponse::Error { message: e },
                    };
                    if let Ok(line) = encode_line(&resp) {
                        let mut written = 0u32;
                        unsafe {
                            WriteFile(
                                pipe,
                                line.as_ptr(),
                                line.len() as u32,
                                &mut written,
                                std::ptr::null_mut(),
                            );
                            FlushFileBuffers(pipe);
                        }
                    }
                }
                unsafe { DisconnectNamedPipe(pipe) };
            } else {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    });
}

fn process_ipc_command(cmd: WmCommand) -> WmResponse {
    let Some(lock) = STATE.get() else {
        return WmResponse::Error {
            message: "wm not initialized".into(),
        };
    };
    let Ok(mut rt) = lock.lock() else {
        return WmResponse::Error {
            message: "wm lock poisoned".into(),
        };
    };
    match cmd {
        WmCommand::GetState => WmResponse::Ok {
            state: Some(snapshot_locked(&rt)),
        },
        other => {
            let tid = rt.ui_thread_id;
            rt.pending_cmds.push_back(other);
            drop(rt);
            unsafe { PostThreadMessageW(tid, WM_OBUNTU_IPC_WAKE, 0, 0) };
            WmResponse::Ok { state: None }
        }
    }
}

fn drain_pending_ipc_cmds() {
    let cmds: Vec<WmCommand> = {
        let Some(lock) = STATE.get() else { return };
        let Ok(mut rt) = lock.lock() else { return };
        rt.pending_cmds.drain(..).collect()
    };

    let mut need_apply = false;
    let mut focus_after: Option<u64> = None;
    let mut should_exit = false;

    for cmd in cmds {
        match cmd {
            WmCommand::FocusWorkspace { workspace } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if rt.manager.switch_workspace(workspace) {
                            focus_after = rt.manager.focused;
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::FocusWindow { hwnd } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if rt.minimized_ids.contains(&hwnd) {
                            rt.minimized_ids.retain(|&x| x != hwnd);
                            rt.manager.add_window(hwnd);
                            rt.manager.focused = Some(hwnd);
                            focus_after = Some(hwnd);
                            need_apply = true;
                        } else if let Some(ws) = rt.manager.find_window_workspace(hwnd) {
                            rt.manager.switch_workspace(ws);
                            rt.manager.focused = Some(hwnd);
                            focus_after = Some(hwnd);
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::CycleLayout => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.layout = rt.manager.layout.next();
                        need_apply = true;
                    }
                }
            }
            WmCommand::ToggleFloating => {
                let mut float_rect: Option<(u64, Rect)> = None;
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let fg = unsafe { GetForegroundWindow() };
                        let target = if !fg.is_null()
                            && rt.manager.find_window_workspace(hwnd_to_id(fg)).is_some()
                        {
                            Some(hwnd_to_id(fg))
                        } else {
                            rt.manager.focused
                        };
                        if let Some(id) = target {
                            if rt.manager.toggle_floating(id) {
                                let wa = get_work_area_for_cfg(&rt.user_cfg);
                                let fw = (wa.width * 70 / 100).max(640);
                                let fh = (wa.height * 72 / 100).max(420);
                                let fx = wa.x + (wa.width - fw) / 2;
                                let fy = wa.y + (wa.height - fh) / 2;
                                float_rect = Some((id, Rect::new(fx, fy, fw, fh)));
                            }
                            need_apply = true;
                        }
                    }
                }
                if let Some((id, r)) = float_rect {
                    unsafe {
                        SetWindowPos(
                            id_to_hwnd(id),
                            std::ptr::null_mut(),
                            r.x,
                            r.y,
                            r.width,
                            r.height,
                            SWP_NOZORDER,
                        );
                    }
                }
            }
            WmCommand::ReloadTheme { theme_id } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if let Ok(cat) = obuntu_win_core::theme::ThemeCatalog::embedded() {
                            if let Some(t) = cat.get(&theme_id) {
                                rt.theme = t.clone();
                            } else {
                                let cur_dir = default_state_root().join("current");
                                rt.theme = load_active_theme(Some(&cur_dir));
                            }
                        }
                        need_apply = true;
                    }
                }
            }
            WmCommand::ToggleShowDesktop => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.show_desktop = !rt.manager.show_desktop;
                        need_apply = true;
                    }
                }
            }
            WmCommand::HotReload => {
                if let Some(lock) = STATE.get() {
                    if let Ok(rt) = lock.lock() {
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let snap = obuntu_win_core::updates::WmHotReloadSnapshot {
                            saved_unix: ts,
                            active_workspace: rt.manager.active_workspace,
                            workspaces: rt.manager.workspaces.clone(),
                            floating: rt.manager.floating.iter().copied().collect(),
                            minimized: rt.minimized_ids.clone(),
                            focused: rt.manager.focused,
                        };
                        let cur_dir = default_state_root().join("current");
                        let _ = std::fs::create_dir_all(&cur_dir);
                        if let Ok(j) = serde_json::to_string(&snap) {
                            let _ = std::fs::write(
                                cur_dir.join(obuntu_win_core::updates::WM_HOTRELOAD_FILENAME),
                                j,
                            );
                        }
                    }
                }
                // Exit with EXIT_CODE_HOT_RELOAD (43) WITHOUT uncloaking windows so
                // run_supervisor() immediately respawns the swapped binary with zero flicker!
                std::process::exit(obuntu_win_core::updates::EXIT_CODE_HOT_RELOAD);
            }
            WmCommand::Exit => {
                should_exit = true;
            }
            WmCommand::GetState => {}
        }
    }

    if should_exit {
        uncloak_all();
        unsafe { PostQuitMessage(0) };
        return;
    }
    if need_apply {
        apply_layout();
    }
    if let Some(f) = focus_after {
        unsafe { SetForegroundWindow(id_to_hwnd(f)) };
    }
}

fn register_hotkeys(hwnd: HWND) {
    let alt = MOD_ALT | MOD_NOREPEAT;
    let alt_shift = MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
    let pairs: &[(i32, u32, u32)] = &[
        (HK_TERM, alt, 0x0D),        // Alt+Enter
        (HK_FILES, alt, b'E' as u32),
        (HK_PALETTE, alt, 0x20),     // Alt+Space
        (HK_CLOSE_W, alt, b'W' as u32),
        (HK_CLOSE_Q, alt, b'Q' as u32),
        (HK_FLOAT, alt, b'T' as u32),
        (HK_FLOAT_V, alt, b'V' as u32),
        (HK_FULLSCREEN, alt, b'F' as u32),
        (HK_LAYOUT, alt_shift, b'L' as u32),
        (HK_DESKTOP, alt, b'D' as u32),
        (HK_RELOAD, alt_shift, b'R' as u32),
        (HK_EXIT, alt_shift, b'Q' as u32),
        (HK_SCRATCH_TOGGLE, alt, b'S' as u32),
        (HK_SCRATCH_SEND, alt_shift, b'S' as u32),
        (HK_MASTER_SHRINK, alt, 0xBD), // Alt+-
        (HK_MASTER_GROW, alt, 0xBB),   // Alt+=
        (HK_PERF, alt_shift, b'P' as u32),
        (HK_CLIPBOARD, alt_shift, b'V' as u32),
        (HK_SWITCHER, alt, 0xC0),      // Alt+` (tilde/grave)
        (HK_CAPTURE, alt_shift, b'C' as u32),
        (HK_PRINT_REGION, MOD_NOREPEAT, 0x2C),                // Print Screen -> Interactive Region Snip (copy + save)
        (HK_PRINT_FULL, MOD_SHIFT | MOD_NOREPEAT, 0x2C),      // Shift+Print -> Full Screen Screenshot (copy + save)
        (HK_PRINT_WINDOW, MOD_CONTROL | MOD_NOREPEAT, 0x2C),  // Ctrl+Print -> Active Window Screenshot (copy + save)
        (HK_MINIMIZE, alt, b'M' as u32),                      // Alt+M -> Minimise to hidden workspace (Obuntu Super+M)
        (HK_RESTORE_MIN, alt_shift, b'M' as u32),             // Alt+Shift+M -> Restore last minimised (Obuntu Super+Shift+M)
        (HK_NOTES, alt_shift, b'N' as u32),
        (HK_CHEATSHEET, alt, 0x70),    // Alt+F1
        (HK_POWER, alt_shift, b'E' as u32),
        (HK_BROWSER, alt, b'B' as u32),
        (HK_AI_PANEL, alt_shift, b'A' as u32),
        (HK_UPDATES, alt_shift, b'U' as u32),
        (HK_AI_STOP, alt_shift, 0x1B), // Alt+Shift+Escape = instant human takeover
        (HK_BORDERLESS, alt_shift, b'B' as u32),
        (HK_FOCUS_L, alt, b'H' as u32),
        (HK_FOCUS_R, alt, b'L' as u32),
        (HK_FOCUS_U, alt, b'K' as u32),
        (HK_FOCUS_D, alt, b'J' as u32),
        (HK_FOCUS_AL, alt, 0x25),    // Left
        (HK_FOCUS_AU, alt, 0x26),    // Up
        (HK_FOCUS_AR, alt, 0x27),    // Right
        (HK_FOCUS_AD, alt, 0x28),    // Down
        (HK_SWAP_L, alt_shift, b'H' as u32),
        (HK_SWAP_R, alt_shift, b'L' as u32),
        (HK_SWAP_U, alt_shift, b'K' as u32),
        (HK_SWAP_D, alt_shift, b'J' as u32),
    ];
    unsafe {
        for &(id, mods, vk) in pairs {
            RegisterHotKey(hwnd, id, mods, vk);
        }
        for ws in 1..=WORKSPACE_COUNT {
            let vk = b'0' as u32 + ws as u32;
            RegisterHotKey(hwnd, HK_WS_BASE + ws as i32, alt, vk);
            RegisterHotKey(hwnd, HK_MOVE_WS_BASE + ws as i32, alt_shift, vk);
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_HOTKEY {
        handle_hotkey(wparam as i32);
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub fn run() -> Result<(), String> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    // Single-instance guard so duplicate WM instances never compete for hotkeys or IPC pipe
    let mutex_name = to_wide("Local\\ObuntuWinWmSingleton");
    let _singleton = unsafe { CreateMutexW(std::ptr::null(), 1, mutex_name.as_ptr()) };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        std::process::exit(42);
    }

    let ui_thread_id = unsafe { GetCurrentThreadId() };
    let cur_dir = default_state_root().join("current");
    let theme = load_active_theme(Some(&cur_dir));
    let user_cfg = WmUserConfig::load_or_create(&cur_dir);
    let mut manager = WorkspaceManager::default();
    manager.config = user_cfg.to_layout_config();
    manager.layout = user_cfg.parsed_layout_mode();

    STATE
        .set(Mutex::new(WmRuntime {
            manager,
            theme,
            user_cfg,
            borderless_ids: HashSet::new(),
            minimized_ids: Vec::new(),
            ui_thread_id,
            pending_cmds: VecDeque::new(),
        }))
        .map_err(|_| "wm state already initialized")?;

    let class_name = to_wide("ObuntuWinWmMessageClass");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wnd_proc),
        lpszClassName: class_name.as_ptr(),
        ..unsafe { std::mem::zeroed() }
    };
    unsafe { RegisterClassW(&wc) };

    let msg_hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if msg_hwnd.is_null() {
        return Err("CreateWindowExW for WM message window failed".into());
    }

    register_hotkeys(msg_hwnd);
    spawn_ipc_server();

    // Enumerate currently open top-level windows & apply initial tiling
    unsafe { EnumWindows(Some(enum_windows_cb), 0) };

    // Restore saved workspaces if we were just spawned by an atomic binary hot-reload!
    let hotreload_path = default_state_root()
        .join("current")
        .join(obuntu_win_core::updates::WM_HOTRELOAD_FILENAME);
    if let Ok(raw) = std::fs::read_to_string(&hotreload_path) {
        let _ = std::fs::remove_file(&hotreload_path);
        if let Ok(snap) = serde_json::from_str::<obuntu_win_core::updates::WmHotReloadSnapshot>(&raw) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now.saturating_sub(snap.saved_unix) <= 20 {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.active_workspace = snap.active_workspace;
                        for (ws, ids) in snap.workspaces {
                            for id in ids {
                                if unsafe { IsWindow(id_to_hwnd(id)) != 0 } {
                                    rt.manager.move_window_to_workspace(id, ws);
                                }
                            }
                        }
                        for id in snap.floating {
                            if unsafe { IsWindow(id_to_hwnd(id)) != 0 } {
                                rt.manager.floating.insert(id);
                            }
                        }
                        rt.minimized_ids = snap
                            .minimized
                            .into_iter()
                            .filter(|&id| unsafe { IsWindow(id_to_hwnd(id)) != 0 })
                            .collect();
                        if let Some(f) = snap.focused {
                            if unsafe { IsWindow(id_to_hwnd(f)) != 0 } {
                                rt.manager.focused = Some(f);
                            }
                        }
                    }
                }
            }
        }
    }

    apply_layout();

    // Hook window lifecycle and foreground changes
    let hook1 = unsafe {
        SetWinEventHook(
            EVENT_OBJECT_CREATE,
            EVENT_OBJECT_HIDE,
            std::ptr::null_mut(),
            Some(win_event_cb),
            0,
            0,
            WINEVENT_OUTOFCONTEXT,
        )
    };
    let hook2 = unsafe {
        SetWinEventHook(
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_MINIMIZEEND,
            std::ptr::null_mut(),
            Some(win_event_cb),
            0,
            0,
            WINEVENT_OUTOFCONTEXT,
        )
    };

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        if msg.message == WM_OBUNTU_REAPPLY {
            apply_layout();
            continue;
        }
        if msg.message == WM_OBUNTU_IPC_WAKE {
            drain_pending_ipc_cmds();
            continue;
        }
        if msg.message == WM_QUIT {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    unsafe {
        if !hook1.is_null() {
            UnhookWinEvent(hook1);
        }
        if !hook2.is_null() {
            UnhookWinEvent(hook2);
        }
        for id in [
            HK_TERM, HK_FILES, HK_PALETTE, HK_CLOSE_W, HK_CLOSE_Q, HK_FLOAT, HK_FLOAT_V,
            HK_FULLSCREEN, HK_LAYOUT, HK_DESKTOP, HK_RELOAD, HK_EXIT, HK_FOCUS_L, HK_FOCUS_R,
            HK_FOCUS_U, HK_FOCUS_D, HK_FOCUS_AL, HK_FOCUS_AR, HK_FOCUS_AU, HK_FOCUS_AD,
            HK_SWAP_L, HK_SWAP_R, HK_SWAP_U, HK_SWAP_D, HK_CAPTURE, HK_PRINT_REGION,
            HK_PRINT_FULL, HK_PRINT_WINDOW, HK_MINIMIZE, HK_RESTORE_MIN, HK_UPDATES,
        ] {
            UnregisterHotKey(msg_hwnd, id);
        }
        for ws in 1..=WORKSPACE_COUNT {
            UnregisterHotKey(msg_hwnd, HK_WS_BASE + ws as i32);
            UnregisterHotKey(msg_hwnd, HK_MOVE_WS_BASE + ws as i32);
        }
    }

    uncloak_all();
    Ok(())
}
