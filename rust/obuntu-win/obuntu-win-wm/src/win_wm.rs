//! Native Win32/DWM Hyprland-parity tiling window manager implementation.

use obuntu_win_core::hotkeys::{
    is_protected_windows_combo, is_repeatable_hotkey, load_keys_state, match_super_hotkey,
    mods_to_mask, resolve_live_bindings, ResolvedBind, RuntimeKeymap, HK_AI_ASK, HK_AI_COPILOT,
    HK_AI_HUB, HK_AI_PANEL, HK_AI_PILOT, HK_AI_PILOT_PANEL, HK_AI_SCRATCHPAD, HK_AI_SELECTION,
    HK_AI_STOP, HK_ASPECT_CENTER, HK_BAR_TOGGLE, HK_BORDERLESS, HK_BROWSER, HK_BROWSER_PRIVATE, HK_CAPTURE,
    HK_CHEATSHEET, HK_CLIPBOARD, HK_CLIPBOARD_REDACT, HK_CLIPBOARD_WIPE, HK_CLOSE_Q, HK_CLOSE_W,
    HK_DESKTOP, HK_DESKTOP_MENU, HK_DIAGNOSTICS, HK_DOCK_SLOT_BASE, HK_EXIT, HK_EXPOSE,
    HK_EXPOSE_APP, HK_FILES, HK_FLOAT, HK_FLOAT_PIN, HK_FLOAT_V, HK_FOCUS_AD, HK_FOCUS_AL,
    HK_FOCUS_AR, HK_FOCUS_AU, HK_FOCUS_D, HK_FOCUS_L, HK_FOCUS_R, HK_FOCUS_U, HK_FULLSCREEN,
    HK_GAPS_TOGGLE, HK_HEIGHT_GROW, HK_HEIGHT_SHRINK, HK_LAUNCHER_APPS, HK_LAYOUT, HK_LAYOUT_FLOAT,
    HK_LOCK_SCREEN, HK_MASTER_GROW, HK_MASTER_SHRINK, HK_MINIMIZE, HK_MONITOR, HK_MOVE_MON_D,
    HK_MOVE_MON_L, HK_MOVE_MON_R, HK_MOVE_MON_U, HK_MOVE_WS_BASE, HK_MOVE_WS_SILENT_BASE,
    HK_NIGHTLIGHT_TOGGLE, HK_NOTES, HK_NOTIFY_CENTER, HK_NOTIFY_DISMISS, HK_NOTIFY_DISMISS_ALL,
    HK_NOTIFY_DND, HK_NOTIFY_RESTORE, HK_PALETTE, HK_PANEL_AUDIO, HK_PANEL_BLUETOOTH,
    HK_PANEL_CAPTURE, HK_PANEL_DISPLAY, HK_PANEL_EMOJI, HK_PANEL_HARDWARE, HK_PANEL_NETWORK,
    HK_PANEL_POWER, HK_PANEL_THEMES, HK_PANEL_TOGGLES, HK_PERF, HK_PIN, HK_POWER, HK_PRINT_FULL,
    HK_PRINT_REGION, HK_PRINT_WINDOW, HK_RELOAD, HK_RESTART_BAR, HK_RESTORE_MIN, HK_SCRATCH_SEND,
    HK_SCRATCH_TOGGLE, HK_SECURITY_CENTER, HK_SETUP_HUB, HK_SNAP_CENTER, HK_SNAP_LEFT, HK_SNAP_MAX,
    HK_SNAP_RIGHT, HK_SWAP_D, HK_SWAP_L, HK_SWAP_R, HK_SWAP_U, HK_SWITCHER, HK_TERM,
    HK_THEME_CYCLE, HK_TOGGLE_SPLIT, HK_UPDATES, HK_WALLPAPER_NEXT, HK_WS_BASE, HK_WS_NEXT,
    HK_WS_PREV, HK_WS_PREV_USED, VK_LWIN, VK_RWIN,
};
use obuntu_win_core::ipc::{
    decode_line, encode_line, WindowInfo, WmCommand, WmResponse, WmStateSnapshot, WorkspaceInfo,
    WM_PIPE_NAME,
};
use obuntu_win_core::layout::{
    detect_edge_snap_zone, find_neighbor, find_neighbor_monitor, is_nchittest_resize_border,
    is_window_move_drag, is_window_resize_drag, solve_aspect_center_rect, solve_snap_zone,
    Direction, LayoutMode, Rect, WorkspaceManager, WORKSPACE_COUNT,
};
use obuntu_win_core::theme::{default_state_root, hex_to_colorref, load_active_theme, Theme};
use obuntu_win_core::wm_config::WmUserConfig;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, HANDLE, HWND,
    INVALID_HANDLE_VALUE, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{
    DwmGetWindowAttribute, DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CLOAK, DWMWA_CLOAKED,
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND, DWMWCP_ROUND,
    DWMWCP_ROUNDSMALL,
};
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, MonitorFromPoint, MonitorFromWindow, HDC, HMONITOR,
    MONITORINFO, MONITOR_DEFAULTTONEAREST,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Shutdown::LockWorkStation;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, GetCurrentThread, GetCurrentThreadId,
    OpenProcess, QueryFullProcessImageNameW, SetEvent, SetPriorityClass, SetProcessWorkingSetSize, SetThreadPriority,
    HIGH_PRIORITY_CLASS, PROCESS_QUERY_LIMITED_INFORMATION, THREAD_PRIORITY_TIME_CRITICAL,
};
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, RegisterHotKey, SendInput, UnregisterHotKey, INPUT, INPUT_0, INPUT_KEYBOARD,
    KEYBDINPUT, KEYEVENTF_KEYUP, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_CONTROL,
    VK_MENU, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BeginDeferWindowPos, CallNextHookEx, CreateWindowExW, DefWindowProcW, DeferWindowPos,
    DispatchMessageW, EndDeferWindowPos, EnumWindows, GetAncestor, GetClassNameW, GetCursorPos,
    GetForegroundWindow, GetMessageW, GetSystemMetrics, GetWindowLongW, GetWindowRect,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, PostMessageW,
    PostQuitMessage, PostThreadMessageW, RegisterClassW, SendMessageTimeoutW, SetForegroundWindow,
    SetWindowLongW, SetWindowPos, SetWindowsHookExW, ShowWindowAsync, SystemParametersInfoW,
    TranslateMessage, UnhookWindowsHookEx, WindowFromPoint, EVENT_OBJECT_CREATE,
    EVENT_OBJECT_DESTROY, EVENT_OBJECT_HIDE, EVENT_OBJECT_SHOW, EVENT_SYSTEM_FOREGROUND,
    EVENT_SYSTEM_MINIMIZEEND, EVENT_SYSTEM_MINIMIZESTART, EVENT_SYSTEM_MOVESIZEEND,
    EVENT_SYSTEM_MOVESIZESTART, GA_ROOT, GWL_EXSTYLE, GWL_STYLE, HC_ACTION, HHOOK, HWND_NOTOPMOST,
    HWND_TOP, HWND_TOPMOST, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT, SMTO_ABORTIFHUNG, SM_CYSCREEN,
    SPI_GETWORKAREA, SWP_ASYNCWINDOWPOS, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, EVENT_OBJECT_NAMECHANGE, KillTimer, SetTimer,
    WM_TIMER, WH_KEYBOARD_LL, WH_MOUSE_LL, WINEVENT_OUTOFCONTEXT, WM_APP, WM_CLOSE,
    WM_DISPLAYCHANGE, WM_HOTKEY, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCHITTEST, WM_QUIT, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETTINGCHANGE,
    WM_SYSKEYDOWN, WM_SYSKEYUP, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW, WS_POPUP,
};

const DWMWA_CAPTION_COLOR_VAL: u32 = 35;
const DWMWA_TEXT_COLOR_VAL: u32 = 36;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const WM_OBUNTU_REAPPLY: u32 = WM_APP + 10;
const WM_OBUNTU_IPC_WAKE: u32 = WM_APP + 11;
const WM_OBUNTU_SUPER_HOTKEY: u32 = WM_APP + 12;
const WM_OBUNTU_KEYMAP_ACTION: u32 = WM_APP + 13;
const WM_OBUNTU_SUPER_DRAG_START: u32 = WM_APP + 14;
const WM_OBUNTU_MOUSE_HOOK_ENABLE: u32 = WM_APP + 15;
const WM_OBUNTU_MOUSE_HOOK_DISABLE: u32 = WM_APP + 16;
const WM_OBUNTU_MONITORS: u32 = WM_APP + 17;

/// Unique extra-info marker so our own Start-menu-suppression dummy key never recurses.
const OBUNTU_INJECTED_EXTRA: usize = 0x4F42_554E;
/// Unassigned Win32 VK (`0xE8`, same mask key used by AutoHotkey `#MenuMaskKey`) so Windows
/// reliably cancels the bare-Win Start Menu gesture without triggering any app or IME behavior.
const VK_MENU_MASK_DUMMY: u16 = 0xE8;

// Lock-free atomics accessed exclusively inside the sub-10us WH_KEYBOARD_LL / WH_MOUSE_LL hooks
static HOOK_UI_TID: AtomicU32 = AtomicU32::new(0);
static HOOK_THREAD_ID: AtomicU32 = AtomicU32::new(0);
static LWIN_DOWN: AtomicBool = AtomicBool::new(false);
static RWIN_DOWN: AtomicBool = AtomicBool::new(false);
static LWIN_DOWN_TIME: AtomicU32 = AtomicU32::new(0);
static SUPER_COMBO_FIRED: AtomicBool = AtomicBool::new(false);
/// Unix timestamp (ms) until which global hotkey interception is paused for ShortcutsPanel capture.
static KEY_CAPTURE_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
/// Lock-free runtime keymap pointer (compiled from `keys.json` + `user.conf`, swapped on ReloadConfig).
static KEYMAP_PTR: AtomicPtr<RuntimeKeymap> = AtomicPtr::new(std::ptr::null_mut());

// Super+Mouse drag state (0 = idle, 1 = move via Win+LMB, 2 = resize via Win+RMB)
static MOUSE_DRAG_MODE: AtomicU8 = AtomicU8::new(0);
static MOUSE_DRAG_HWND: AtomicU64 = AtomicU64::new(0);
static MOUSE_DRAG_START_X: AtomicI32 = AtomicI32::new(0);
static MOUSE_DRAG_START_Y: AtomicI32 = AtomicI32::new(0);
static MOUSE_DRAG_WIN_X: AtomicI32 = AtomicI32::new(0);
static MOUSE_DRAG_WIN_Y: AtomicI32 = AtomicI32::new(0);
static MOUSE_DRAG_WIN_W: AtomicI32 = AtomicI32::new(0);
static MOUSE_DRAG_WIN_H: AtomicI32 = AtomicI32::new(0);

// Live mouse-drag Aero Snap preview state (drives SnapOverlay.qml over \\.\pipe\obuntu-qs-ipc)
static ACTIVE_DRAG_HWND: AtomicU64 = AtomicU64::new(0);
/// Latched `true` whenever the current `MOVESIZE` session is a border/corner resize rather than a move.
/// Resizing a window into a screen edge or corner must NEVER trigger Aero Snap previews or snapping.
static ACTIVE_DRAG_IS_RESIZE: AtomicBool = AtomicBool::new(false);
static ACTIVE_DRAG_START_X: AtomicI32 = AtomicI32::new(0);
static ACTIVE_DRAG_START_Y: AtomicI32 = AtomicI32::new(0);
static ACTIVE_DRAG_START_W: AtomicI32 = AtomicI32::new(0);
static ACTIVE_DRAG_START_H: AtomicI32 = AtomicI32::new(0);
static ACTIVE_SNAP_ZONE: OnceLock<Mutex<Option<(String, Rect)>>> = OnceLock::new();
/// Zero-wakeup Condvar signaling the snap preview worker ONLY while a window drag is active.
static SNAP_WAKE: OnceLock<(Mutex<u64>, Condvar)> = OnceLock::new();
/// Coalesces bursts of WinEvents into a single `WM_OBUNTU_REAPPLY` message (0 wasted DWM passes).
static REAPPLY_PENDING: AtomicBool = AtomicBool::new(false);
static MONITORS_PENDING: AtomicBool = AtomicBool::new(false);
static DISPLAY_CHANGED: AtomicBool = AtomicBool::new(false);

/// Handle of [`WM_STATE_EVENT_NAME`] (0 until created; the WM then reports `push: false`).
static STATE_EVENT: AtomicU64 = AtomicU64::new(0);
/// `EVENT_OBJECT_NAMECHANGE` hook scoped to the focused window's thread (UI thread only).
static TITLE_HOOK: AtomicU64 = AtomicU64::new(0);
static TITLE_HOOK_TID: AtomicU32 = AtomicU32::new(0);
/// Set when a title changed and the rate-limiting timer is armed.
static TITLE_PENDING: AtomicBool = AtomicBool::new(false);
static TITLE_HWND: AtomicU64 = AtomicU64::new(0);
static MSG_HWND: AtomicU64 = AtomicU64::new(0);
const TIMER_TITLE_NOTIFY: usize = 0x71;
/// Apps animate their titles (spinners, progress %): wake the shell at most this often for them.
const TITLE_NOTIFY_MS: u32 = 500;

fn signal_state_changed() {
    let h = STATE_EVENT.load(Ordering::Acquire);
    if h != 0 {
        unsafe { SetEvent(h as usize as HANDLE) };
    }
}

unsafe extern "system" fn title_event_cb(
    _hook: HWINEVENTHOOK,
    _event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    _event_thread: u32,
    _event_time: u32,
) {
    if id_object != 0 || id_child != 0 || hwnd_to_id(hwnd) != TITLE_HWND.load(Ordering::Relaxed) {
        return;
    }
    if !TITLE_PENDING.swap(true, Ordering::AcqRel) {
        let mh = id_to_hwnd(MSG_HWND.load(Ordering::Acquire));
        if SetTimer(mh, TIMER_TITLE_NOTIFY, TITLE_NOTIFY_MS, None) == 0 {
            TITLE_PENDING.store(false, Ordering::Release);
            signal_state_changed();
        }
    }
}

/// Follows the focused window with a title hook limited to its own thread. A system-wide
/// NAMECHANGE hook would wake the WM for every control in every app.
fn track_focused_title(focused: Option<u64>) {
    let id = focused.unwrap_or(0);
    TITLE_HWND.store(id, Ordering::Relaxed);
    let mut pid = 0u32;
    let tid = if id != 0 {
        unsafe { GetWindowThreadProcessId(id_to_hwnd(id), &mut pid) }
    } else {
        0
    };
    if tid == TITLE_HOOK_TID.load(Ordering::Relaxed) {
        return;
    }
    let old = TITLE_HOOK.swap(0, Ordering::AcqRel);
    if old != 0 {
        unsafe { UnhookWinEvent(old as usize as HWINEVENTHOOK) };
    }
    TITLE_HOOK_TID.store(0, Ordering::Relaxed);
    if tid != 0 {
        let h = unsafe {
            SetWinEventHook(
                EVENT_OBJECT_NAMECHANGE,
                EVENT_OBJECT_NAMECHANGE,
                std::ptr::null_mut(),
                Some(title_event_cb),
                pid,
                tid,
                WINEVENT_OUTOFCONTEXT,
            )
        };
        if !h.is_null() {
            TITLE_HOOK.store(h as usize as u64, Ordering::Release);
            TITLE_HOOK_TID.store(tid, Ordering::Relaxed);
        }
    }
}

fn notify_snap_drag(hwnd_id: u64) {
    ACTIVE_DRAG_HWND.store(hwnd_id, Ordering::Release);
    if let Some((mtx, cv)) = SNAP_WAKE.get() {
        if let Ok(mut g) = mtx.lock() {
            *g = hwnd_id;
            cv.notify_one();
        }
    }
}

fn post_coalesced_reapply(tid: u32) {
    if !REAPPLY_PENDING.swap(true, Ordering::AcqRel) {
        unsafe { PostThreadMessageW(tid, WM_OBUNTU_REAPPLY, 0, 0) };
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn install_runtime_keymap(user_cfg: &WmUserConfig) {
    let keys_state = load_keys_state();
    let (resolved, _) =
        resolve_live_bindings(&keys_state, &user_cfg.custom_unbinds, &user_cfg.custom_binds);
    let boxed = Box::new(RuntimeKeymap::compile(resolved));
    let raw = Box::into_raw(boxed);
    // Deliberately leak previous tiny (~8KB) table on rare ReloadConfig so the lock-free
    // WH_KEYBOARD_LL hook can never observe a dangling pointer while reading it.
    KEYMAP_PTR.store(raw, Ordering::Release);
}
/// Lock-free 256-bit bitmask of currently swallowed VKs (handles fast key rollover while holding Super).
static SWALLOWED_VKS: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

#[inline]
fn swallowed_set(vk: u32) {
    if vk < 256 {
        SWALLOWED_VKS[(vk >> 6) as usize].fetch_or(1u64 << (vk & 63), Ordering::Relaxed);
    }
}

#[inline]
fn swallowed_clear(vk: u32) -> bool {
    if vk < 256 {
        let bit = 1u64 << (vk & 63);
        (SWALLOWED_VKS[(vk >> 6) as usize].fetch_and(!bit, Ordering::Relaxed) & bit) != 0
    } else {
        false
    }
}

#[inline]
fn swallowed_is_set(vk: u32) -> bool {
    if vk < 256 {
        (SWALLOWED_VKS[(vk >> 6) as usize].load(Ordering::Relaxed) & (1u64 << (vk & 63))) != 0
    } else {
        false
    }
}

#[inline]
fn swallowed_clear_all() {
    for slot in &SWALLOWED_VKS {
        slot.store(0, Ordering::Relaxed);
    }
}

#[inline]
fn key_down_async(vk: u16) -> bool {
    unsafe { (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0 }
}

/// Injects an unassigned `0xE8` key-down + key-up pair before releasing `VK_LWIN`/`VK_RWIN`
/// when a `Super+*` combo fired so Windows 11 reliably suppresses the Start Menu tap.
unsafe fn suppress_start_menu_tap() {
    let inputs = [
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VK_MENU_MASK_DUMMY,
                    wScan: 0,
                    dwFlags: 0,
                    time: 0,
                    dwExtraInfo: OBUNTU_INJECTED_EXTRA,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VK_MENU_MASK_DUMMY,
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: OBUNTU_INJECTED_EXTRA,
                },
            },
        },
    ];
    SendInput(
        inputs.len() as u32,
        inputs.as_ptr(),
        std::mem::size_of::<INPUT>() as i32,
    );
}

unsafe extern "system" fn low_level_keyboard_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code == HC_ACTION as i32 && lparam != 0 {
        let info = &*(lparam as *const KBDLLHOOKSTRUCT);
        // Never recurse on our own injected Start-menu suppression dummy event
        if info.dwExtraInfo == OBUNTU_INJECTED_EXTRA {
            return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
        }

        let msg = wparam as u32;
        let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
        let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
        let vk = info.vkCode;

        if vk == VK_LWIN || vk == VK_RWIN {
            if is_down {
                let was_up = !LWIN_DOWN.load(Ordering::Relaxed) && !RWIN_DOWN.load(Ordering::Relaxed);
                if was_up {
                    SUPER_COMBO_FIRED.store(false, Ordering::Relaxed);
                    // Install WH_MOUSE_LL on-demand ONLY while Win is held (0 kernel overhead at idle!)
                    let htid = HOOK_THREAD_ID.load(Ordering::Relaxed);
                    if htid != 0 {
                        PostThreadMessageW(htid, WM_OBUNTU_MOUSE_HOOK_ENABLE, 0, 0);
                    }
                }
                LWIN_DOWN_TIME.store(info.time, Ordering::Relaxed);
                if vk == VK_LWIN {
                    LWIN_DOWN.store(true, Ordering::Relaxed);
                } else {
                    RWIN_DOWN.store(true, Ordering::Relaxed);
                }
            } else if is_up {
                if vk == VK_LWIN {
                    LWIN_DOWN.store(false, Ordering::Relaxed);
                } else {
                    RWIN_DOWN.store(false, Ordering::Relaxed);
                }
                if !LWIN_DOWN.load(Ordering::Relaxed) && !RWIN_DOWN.load(Ordering::Relaxed) {
                    if SUPER_COMBO_FIRED.swap(false, Ordering::Relaxed) {
                        suppress_start_menu_tap();
                    }
                    if MOUSE_DRAG_MODE.load(Ordering::Relaxed) == 0 {
                        let htid = HOOK_THREAD_ID.load(Ordering::Relaxed);
                        if htid != 0 {
                            PostThreadMessageW(htid, WM_OBUNTU_MOUSE_HOOK_DISABLE, 0, 0);
                        }
                    }
                }
            }
            return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
        }

        if is_up && swallowed_clear(vk) {
            return 1;
        }

        let mut super_held = LWIN_DOWN.load(Ordering::Relaxed) || RWIN_DOWN.load(Ordering::Relaxed);
        if is_down && super_held {
            // Auto-heal stuck Win modifier if key-up happened on Lock Screen / UAC Secure Desktop
            if !key_down_async(VK_LWIN as u16)
                && !key_down_async(VK_RWIN as u16)
                && info.time.wrapping_sub(LWIN_DOWN_TIME.load(Ordering::Relaxed)) > 200
            {
                LWIN_DOWN.store(false, Ordering::Relaxed);
                RWIN_DOWN.store(false, Ordering::Relaxed);
                SUPER_COMBO_FIRED.store(false, Ordering::Relaxed);
                swallowed_clear_all();
                super_held = false;
            }
        }
        if is_down {
            // Pause interception while ShortcutsPanel.qml is recording a new key combo
            let cap_until = KEY_CAPTURE_UNTIL_MS.load(Ordering::Relaxed);
            if cap_until != 0 {
                if now_unix_ms() < cap_until {
                    return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
                } else {
                    KEY_CAPTURE_UNTIL_MS.store(0, Ordering::Relaxed);
                }
            }

            let shift = key_down_async(VK_SHIFT);
            let ctrl = key_down_async(VK_CONTROL);
            let alt = key_down_async(VK_MENU);
            let modmask = mods_to_mask(super_held, ctrl, alt, shift);

            // Bare Win+L triggers Windows Lock Screen on another desktop — clear tracked Win state
            if is_protected_windows_combo(modmask, vk) {
                if super_held && vk == b'L' as u32 {
                    LWIN_DOWN.store(false, Ordering::Relaxed);
                    RWIN_DOWN.store(false, Ordering::Relaxed);
                    SUPER_COMBO_FIRED.store(false, Ordering::Relaxed);
                    swallowed_clear_all();
                }
                return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
            }

            // 1. Dynamic RuntimeKeymap (reflects live user remaps from Win+K / obuntu-keys.conf / user.conf)
            let km_ptr = KEYMAP_PTR.load(Ordering::Acquire);
            if !km_ptr.is_null() {
                let km = &*km_ptr;
                if let Some((entry_idx, bind)) = km.lookup(modmask, vk) {
                    // Only intercept non-Win combos if user explicitly added/remapped them (not plain Print/Alt+Tab)
                    let should_handle = super_held || bind.changed;
                    if should_handle {
                        let already_down = swallowed_is_set(vk);
                        if already_down && !bind.repeatable {
                            return 1;
                        }
                        if super_held {
                            SUPER_COMBO_FIRED.store(true, Ordering::Relaxed);
                        }
                        swallowed_set(vk);
                        if bind.builtin_hk == Some(HK_LOCK_SCREEN) {
                            LWIN_DOWN.store(false, Ordering::Relaxed);
                            RWIN_DOWN.store(false, Ordering::Relaxed);
                            SUPER_COMBO_FIRED.store(false, Ordering::Relaxed);
                            swallowed_clear_all();
                        }
                        let tid = HOOK_UI_TID.load(Ordering::Relaxed);
                        if tid != 0 {
                            PostThreadMessageW(
                                tid,
                                WM_OBUNTU_KEYMAP_ACTION,
                                entry_idx as WPARAM,
                                0,
                            );
                        }
                        return 1;
                    }
                }
            } else if super_held {
                // Fallback if RuntimeKeymap is not initialized yet
                if let Some(hk) = match_super_hotkey(vk, shift, ctrl, alt) {
                    let already_down = swallowed_is_set(vk);
                    if already_down && !is_repeatable_hotkey(hk) {
                        return 1;
                    }
                    SUPER_COMBO_FIRED.store(true, Ordering::Relaxed);
                    swallowed_set(vk);
                    let tid = HOOK_UI_TID.load(Ordering::Relaxed);
                    if tid != 0 {
                        PostThreadMessageW(tid, WM_OBUNTU_SUPER_HOTKEY, hk as WPARAM, 0);
                    }
                    return 1;
                }
            }
        }
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

/// Hyprland `Win + Left Drag` (move) and `Win + Right Drag` (resize) via `WH_MOUSE_LL`.
/// Zero overhead during normal mouse usage: returns immediately unless Win is held or dragging.
unsafe extern "system" fn low_level_mouse_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code == HC_ACTION as i32 && lparam != 0 {
        let mode = MOUSE_DRAG_MODE.load(Ordering::Relaxed);
        let super_held = LWIN_DOWN.load(Ordering::Relaxed) || RWIN_DOWN.load(Ordering::Relaxed);
        if mode == 0 && !super_held {
            return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
        }

        let info = &*(lparam as *const MSLLHOOKSTRUCT);
        let msg = wparam as u32;

        if mode == 0 && super_held && msg == WM_MOUSEWHEEL {
            // Hyprland `Win + Scroll Down/Up` glides cleanly between Virtual Desktops!
            let delta = ((info.mouseData >> 16) as u16) as i16;
            if delta != 0 {
                SUPER_COMBO_FIRED.store(true, Ordering::Relaxed);
                let hk = if delta < 0 { HK_WS_NEXT } else { HK_WS_PREV };
                let tid = HOOK_UI_TID.load(Ordering::Relaxed);
                if tid != 0 {
                    PostThreadMessageW(tid, WM_OBUNTU_SUPER_HOTKEY, hk as WPARAM, 0);
                }
                return 1;
            }
        } else if mode == 0 && super_held && (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN) {
            let pt = info.pt;
            let raw_hwnd = WindowFromPoint(pt);
            let root = if !raw_hwnd.is_null() {
                GetAncestor(raw_hwnd, GA_ROOT)
            } else {
                std::ptr::null_mut()
            };
            if !root.is_null() && is_manageable_window_ext(root, false, true) {
                let mut rc: RECT = std::mem::zeroed();
                if GetWindowRect(root, &mut rc) != 0 {
                    SUPER_COMBO_FIRED.store(true, Ordering::Relaxed);
                    MOUSE_DRAG_HWND.store(hwnd_to_id(root), Ordering::Relaxed);
                    MOUSE_DRAG_START_X.store(pt.x, Ordering::Relaxed);
                    MOUSE_DRAG_START_Y.store(pt.y, Ordering::Relaxed);
                    MOUSE_DRAG_WIN_X.store(rc.left, Ordering::Relaxed);
                    MOUSE_DRAG_WIN_Y.store(rc.top, Ordering::Relaxed);
                    MOUSE_DRAG_WIN_W.store((rc.right - rc.left).max(160), Ordering::Relaxed);
                    MOUSE_DRAG_WIN_H.store((rc.bottom - rc.top).max(100), Ordering::Relaxed);
                    MOUSE_DRAG_MODE.store(
                        if msg == WM_LBUTTONDOWN { 1 } else { 2 },
                        Ordering::Relaxed,
                    );
                    let tid = HOOK_UI_TID.load(Ordering::Relaxed);
                    if tid != 0 {
                        PostThreadMessageW(
                            tid,
                            WM_OBUNTU_SUPER_DRAG_START,
                            hwnd_to_id(root) as WPARAM,
                            0,
                        );
                    }
                    return 1;
                }
            }
        } else if mode != 0 {
            if msg == WM_MOUSEMOVE {
                let id = MOUSE_DRAG_HWND.load(Ordering::Relaxed);
                let dx = info.pt.x - MOUSE_DRAG_START_X.load(Ordering::Relaxed);
                let dy = info.pt.y - MOUSE_DRAG_START_Y.load(Ordering::Relaxed);
                let wx = MOUSE_DRAG_WIN_X.load(Ordering::Relaxed);
                let wy = MOUSE_DRAG_WIN_Y.load(Ordering::Relaxed);
                let ww = MOUSE_DRAG_WIN_W.load(Ordering::Relaxed);
                let wh = MOUSE_DRAG_WIN_H.load(Ordering::Relaxed);
                let hwnd = id_to_hwnd(id);
                if IsWindow(hwnd) != 0 {
                    if mode == 1 {
                        SetWindowPos(
                            hwnd,
                            std::ptr::null_mut(),
                            wx + dx,
                            wy + dy,
                            0,
                            0,
                            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                        );
                    } else {
                        SetWindowPos(
                            hwnd,
                            std::ptr::null_mut(),
                            0,
                            0,
                            (ww + dx).max(240),
                            (wh + dy).max(160),
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                        );
                    }
                }
                return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
            } else if (mode == 1 && msg == WM_LBUTTONUP) || (mode == 2 && msg == WM_RBUTTONUP) {
                MOUSE_DRAG_MODE.store(0, Ordering::Relaxed);
                MOUSE_DRAG_HWND.store(0, Ordering::Relaxed);
                if !LWIN_DOWN.load(Ordering::Relaxed) && !RWIN_DOWN.load(Ordering::Relaxed) {
                    let htid = HOOK_THREAD_ID.load(Ordering::Relaxed);
                    if htid != 0 {
                        PostThreadMessageW(htid, WM_OBUNTU_MOUSE_HOOK_DISABLE, 0, 0);
                    }
                }
                return 1;
            }
        }
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

/// Immutable per-HWND metadata cached once so `GetState` IPC never calls `OpenProcess`
/// or `GetClassNameW` repeatedly on every poll.
#[derive(Clone)]
struct WindowStaticMeta {
    pid: u32,
    process_name: String,
    class_name: String,
}

struct WmRuntime {
    manager: WorkspaceManager,
    theme: Theme,
    user_cfg: WmUserConfig,
    borderless_ids: HashSet<u64>,
    minimized_ids: Vec<u64>,
    meta_cache: HashMap<u64, WindowStaticMeta>,
    cached_monitors: Vec<(isize, Rect)>,
    ui_thread_id: u32,
    pending_cmds: VecDeque<WmCommand>,
}

impl WmRuntime {
    fn get_or_cache_meta(&mut self, id: u64) -> WindowStaticMeta {
        if let Some(m) = self.meta_cache.get(&id) {
            return m.clone();
        }
        let h = id_to_hwnd(id);
        let m = WindowStaticMeta {
            pid: get_window_pid(h),
            process_name: get_window_process_name(h),
            class_name: get_window_class(h),
        };
        self.meta_cache.insert(id, m.clone());
        m
    }

    fn refresh_monitors(&mut self) {
        self.cached_monitors = enumerate_monitor_work_areas(&self.user_cfg);
    }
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

fn get_window_pid(hwnd: HWND) -> u32 {
    let mut pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    pid
}

fn get_window_rect_tuple(hwnd: HWND) -> (i32, i32, i32, i32) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetWindowRect(hwnd, &mut rc) } != 0 {
        (
            rc.left,
            rc.top,
            (rc.right - rc.left).max(0),
            (rc.bottom - rc.top).max(0),
        )
    } else {
        (0, 0, 0, 0)
    }
}

fn is_manageable_window_ext(hwnd: HWND, allow_cloaked: bool, allow_borderless: bool) -> bool {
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
        if !allow_borderless && (style & WS_CAPTION) == 0 {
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
            | "Windows.UI.Input.InputSite.WindowClass"
            | "Xaml_WindowedPopupClass"
            | "NotifyIconOverflowWindow"
            | "TaskListThumbnailWnd"
            | "PopupHost"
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

fn is_manageable_window(hwnd: HWND, allow_cloaked: bool) -> bool {
    is_manageable_window_ext(hwnd, allow_cloaked, false)
}

/// Enumerates all active Win32 display monitors and returns `(hmonitor_key, obuntu_work_area)` pairs.
fn enumerate_monitor_work_areas(cfg: &WmUserConfig) -> Vec<(isize, Rect)> {
    struct MonCollect<'a> {
        cfg: &'a WmUserConfig,
        out: Vec<(isize, Rect)>,
    }

    unsafe extern "system" fn cb(
        hmon: HMONITOR,
        _hdc: HDC,
        _rc: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let ctx = &mut *(data as *mut MonCollect);
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(hmon, &mut mi) != 0 {
            let full = mi.rcMonitor;
            let work = mi.rcWork;
            let top = work.top.max(full.top + ctx.cfg.top_bar_height.max(0));
            let bottom = work
                .bottom
                .min((full.bottom - ctx.cfg.bottom_dock_height - 6).max(top + 240));
            ctx.out.push((
                hmon as isize,
                Rect::new(
                    work.left,
                    top,
                    (work.right - work.left).max(320),
                    (bottom - top).max(240),
                ),
            ));
        }
        1
    }

    let mut collect = MonCollect {
        cfg,
        out: Vec::new(),
    };
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(cb),
            &mut collect as *mut _ as LPARAM,
        );
    }
    if collect.out.is_empty() {
        collect.out.push((0, get_work_area_for_cfg(cfg)));
    }
    collect.out
}

/// Returns the Obuntu workarea for the monitor containing `hwnd` (multi-monitor aware!).
fn get_work_area_for_hwnd(hwnd: HWND, cfg: &WmUserConfig) -> Rect {
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if !hmon.is_null() {
        let mut mi: MONITORINFO = unsafe { std::mem::zeroed() };
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
            let full = mi.rcMonitor;
            let work = mi.rcWork;
            let top = work.top.max(full.top + cfg.top_bar_height.max(0));
            let bottom = work
                .bottom
                .min((full.bottom - cfg.bottom_dock_height - 6).max(top + 240));
            return Rect::new(
                work.left,
                top,
                (work.right - work.left).max(320),
                (bottom - top).max(240),
            );
        }
    }
    get_work_area_for_cfg(cfg)
}

/// Returns the Obuntu workarea for the monitor containing screen point `(x, y)`.
fn get_work_area_for_point(x: i32, y: i32, cfg: &WmUserConfig) -> Rect {
    let hmon = unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST) };
    if !hmon.is_null() {
        let mut mi: MONITORINFO = unsafe { std::mem::zeroed() };
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
            let full = mi.rcMonitor;
            let work = mi.rcWork;
            let top = work.top.max(full.top + cfg.top_bar_height.max(0));
            let bottom = work
                .bottom
                .min((full.bottom - cfg.bottom_dock_height - 6).max(top + 240));
            return Rect::new(
                work.left,
                top,
                (work.right - work.left).max(320),
                (bottom - top).max(240),
            );
        }
    }
    get_work_area_for_cfg(cfg)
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
    let top = rc.top.max(cfg.top_bar_height.max(0));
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

fn set_window_cloaked(hwnd: HWND, cloak: bool) {
    let val: BOOL = if cloak { 1 } else { 0 };
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK as u32,
            &val as *const BOOL as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
        // Non-blocking hide/show so elevated or busy external windows NEVER stall the WM thread
        if cloak {
            ShowWindowAsync(hwnd, SW_HIDE);
        } else {
            ShowWindowAsync(hwnd, SW_SHOW);
        }
    }
}

fn style_window_dwm(hwnd: HWND, theme: &Theme, focused: bool, rounding: i32) {
    let border = hex_to_colorref(if focused {
        &theme.colors.accent
    } else {
        &theme.colors.border
    });
    let caption_bg = hex_to_colorref(&theme.colors.bg);
    let caption_fg = hex_to_colorref(&theme.colors.fg);
    let dark_mode: BOOL = if theme.is_light() { 0 } else { 1 };
    let corner: u32 = if rounding <= 0 {
        DWMWCP_DONOTROUND as u32
    } else if rounding <= 4 {
        DWMWCP_ROUNDSMALL as u32
    } else {
        DWMWCP_ROUND as u32
    };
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

fn set_window_topmost(hwnd: HWND, topmost: bool) {
    unsafe {
        SetWindowPos(
            hwnd,
            if topmost { HWND_TOPMOST } else { HWND_NOTOPMOST },
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
        );
    }
}

fn bring_window_to_top(hwnd: HWND) {
    unsafe {
        SetWindowPos(
            hwnd,
            HWND_TOP,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_ASYNCWINDOWPOS,
        );
        SetForegroundWindow(hwnd);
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
                SWP_NOMOVE
                    | SWP_NOSIZE
                    | SWP_NOZORDER
                    | SWP_NOACTIVATE
                    | SWP_FRAMECHANGED
                    | SWP_ASYNCWINDOWPOS,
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
    pinned_ids: HashSet<u64>,
    placements: Vec<(u64, Rect)>,
    focused: Option<u64>,
    theme: Theme,
    rounding: i32,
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
            rt.borderless_ids.remove(&id);
            rt.meta_cache.remove(&id);
        }
    }
    rt.minimized_ids.retain(|&id| {
        let alive = unsafe { IsWindow(id_to_hwnd(id)) != 0 };
        if !alive {
            rt.meta_cache.remove(&id);
        }
        alive
    });

    // Multi-monitor tiling using cached monitor workareas (refreshed on WM_DISPLAYCHANGE / ReloadConfig)
    if rt.cached_monitors.is_empty() {
        rt.refresh_monitors();
    }
    let monitors = &rt.cached_monitors;
    let mut placements = Vec::new();
    if rt.manager.show_desktop {
        // Nothing tiled when showing desktop
    } else if let Some(fs_id) = rt.manager.fullscreen {
        if rt.manager.find_window_workspace(fs_id) == Some(rt.manager.active_workspace) {
            let wa = get_work_area_for_hwnd(id_to_hwnd(fs_id), &rt.user_cfg);
            placements.push((fs_id, wa));
        }
    } else if rt.manager.layout != LayoutMode::Floating {
        let tiled = rt.manager.active_tiled_windows();
        let mut by_mon: BTreeMap<isize, Vec<u64>> = BTreeMap::new();
        for id in tiled {
            let hmon = unsafe { MonitorFromWindow(id_to_hwnd(id), MONITOR_DEFAULTTONEAREST) } as isize;
            by_mon.entry(hmon).or_default().push(id);
        }
        let mut cfg = rt.manager.config;
        if rt.manager.gaps_disabled {
            cfg.gaps_in = 0;
            cfg.gaps_out = 0;
        }
        for (hmon_key, ids) in by_mon {
            let wa = monitors
                .iter()
                .find(|(k, _)| *k == hmon_key)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| get_work_area_for_cfg(&rt.user_cfg));
            let mut solved = if rt.manager.aspect_center && ids.len() == 1 {
                vec![(ids[0], solve_aspect_center_rect(wa, cfg.gaps_out))]
            } else {
                match rt.manager.layout {
                    LayoutMode::Dwindle => obuntu_win_core::layout::solve_dwindle_with_flip(
                        &ids,
                        wa,
                        cfg,
                        rt.manager.dwindle_flipped,
                    ),
                    LayoutMode::Master => obuntu_win_core::layout::solve_master(&ids, wa, cfg),
                    LayoutMode::Floating => Vec::new(),
                }
            };
            placements.append(&mut solved);
        }
    }

    LayoutPlan {
        hidden_ids: rt.manager.hidden_workspace_windows(),
        minimized_ids: rt.minimized_ids.clone(),
        active_ids: rt.manager.active_workspace_windows(),
        pinned_ids: rt.manager.pinned.clone(),
        placements,
        focused: rt.manager.focused,
        theme: rt.theme.clone(),
        rounding: rt.user_cfg.rounding,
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

/// Per-window diff cache so `execute_layout_plan` skips redundant DWM ALPC roundtrips,
/// `ShowWindowAsync`, and `DeferWindowPos` calls when nothing changed for a window.
#[derive(Default)]
struct LayoutApplyCache {
    cloaked: HashMap<u64, bool>,
    rects: HashMap<u64, Rect>,
    styled: HashMap<u64, (bool, String, i32)>,
    topmost: HashSet<u64>,
}

static SHOW_DESKTOP_TOGGLED_MS: AtomicU64 = AtomicU64::new(0);
static APPLY_CACHE: OnceLock<Mutex<LayoutApplyCache>> = OnceLock::new();

fn invalidate_apply_cache() {
    if let Some(m) = APPLY_CACHE.get() {
        if let Ok(mut c) = m.lock() {
            c.cloaked.clear();
            c.rects.clear();
            c.styled.clear();
            c.topmost.clear();
        }
    }
}

fn execute_layout_plan(plan: LayoutPlan) {
    IS_APPLYING.store(true, Ordering::SeqCst);
    let cache_mtx = APPLY_CACHE.get_or_init(|| Mutex::new(LayoutApplyCache::default()));
    let mut cache = cache_mtx.lock().unwrap_or_else(|e| e.into_inner());

    // Prune closed HWNDs from diff cache
    cache.cloaked.retain(|&id, _| unsafe { IsWindow(id_to_hwnd(id)) != 0 });
    cache.rects.retain(|&id, _| unsafe { IsWindow(id_to_hwnd(id)) != 0 });
    cache.styled.retain(|&id, _| unsafe { IsWindow(id_to_hwnd(id)) != 0 });
    cache.topmost.retain(|&id| unsafe { IsWindow(id_to_hwnd(id)) != 0 });

    let mut uncloaked_now: HashSet<u64> = HashSet::new();

    for &hidden_id in &plan.hidden_ids {
        if cache.cloaked.get(&hidden_id) != Some(&true) {
            set_window_cloaked(id_to_hwnd(hidden_id), true);
            cache.cloaked.insert(hidden_id, true);
        }
    }
    // Keep minimized windows strictly cloaked + hidden (Obuntu `special:minimized`, zero Win95 bottom-left stub!)
    for &min_id in &plan.minimized_ids {
        if cache.cloaked.get(&min_id) != Some(&true) {
            set_window_cloaked(id_to_hwnd(min_id), true);
            cache.cloaked.insert(min_id, true);
        }
    }
    for &active_id in &plan.active_ids {
        if cache.cloaked.get(&active_id) != Some(&false) {
            set_window_cloaked(id_to_hwnd(active_id), false);
            cache.cloaked.insert(active_id, false);
            uncloaked_now.insert(active_id);
        }
    }

    // Only move/resize windows whose target rect actually changed (or that just appeared)
    let dirty_placements: Vec<(u64, Rect)> = plan
        .placements
        .iter()
        .copied()
        .filter(|&(id, raw_rect)| {
            uncloaked_now.contains(&id)
                || cache.rects.get(&id) != Some(&raw_rect)
                || unsafe { IsIconic(id_to_hwnd(id)) != 0 }
        })
        .collect();

    if !dirty_placements.is_empty() {
        unsafe {
            let mut hdwp = BeginDeferWindowPos(dirty_placements.len() as i32);
            for &(id, raw_rect) in &dirty_placements {
                let hwnd = id_to_hwnd(id);
                if IsIconic(hwnd) != 0 {
                    ShowWindowAsync(hwnd, SW_RESTORE);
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
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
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
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                    );
                }
                cache.rects.insert(id, raw_rect);
            }
            if !hdwp.is_null() {
                EndDeferWindowPos(hdwp);
            }
        }
    }

    // Only call DwmSetWindowAttribute when focus, theme, or rounding actually changed!
    for &id in &plan.active_ids {
        let is_focused = plan.focused == Some(id);
        let needs_style = match cache.styled.get(&id) {
            Some((prev_f, prev_t, prev_r)) => {
                *prev_f != is_focused || *prev_t != plan.theme.id || *prev_r != plan.rounding
            }
            None => true,
        };
        let hwnd = id_to_hwnd(id);
        if needs_style || uncloaked_now.contains(&id) {
            style_window_dwm(hwnd, &plan.theme, is_focused, plan.rounding);
            cache
                .styled
                .insert(id, (is_focused, plan.theme.id.clone(), plan.rounding));
        }
        if plan.pinned_ids.contains(&id) && !cache.topmost.contains(&id) {
            set_window_topmost(hwnd, true);
            cache.topmost.insert(id);
        }
    }

    drop(cache);
    IS_APPLYING.store(false, Ordering::SeqCst);
}

fn apply_layout() {
    let plan = {
        let Some(lock) = STATE.get() else { return };
        let Ok(mut rt) = lock.lock() else { return };
        build_layout_plan_locked(&mut rt)
    };
    let focused = plan.focused;
    execute_layout_plan(plan);
    track_focused_title(focused);
    signal_state_changed();
}

fn uncloak_all() {
    invalidate_apply_cache();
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

fn snapshot_locked(rt: &mut WmRuntime) -> WmStateSnapshot {
    let focused_hwnd = rt.manager.focused.unwrap_or(0);
    let focused_title = if focused_hwnd != 0 {
        get_window_title(id_to_hwnd(focused_hwnd))
    } else {
        "Desktop".into()
    };
    let mut workspaces = Vec::with_capacity(WORKSPACE_COUNT as usize);
    let mut windows = Vec::new();
    let mut managed_count = 0usize;
    let active_ws = rt.manager.active_workspace;
    let ws_lists: Vec<(u8, Vec<u64>)> = (1..=WORKSPACE_COUNT)
        .map(|ws| (ws, rt.manager.workspaces.get(&ws).cloned().unwrap_or_default()))
        .collect();
    for (ws, ids) in ws_lists {
        managed_count += ids.len();
        workspaces.push(WorkspaceInfo {
            id: ws,
            active: ws == active_ws,
            window_count: ids.len(),
        });
        for id in ids {
            let h = id_to_hwnd(id);
            let meta = rt.get_or_cache_meta(id);
            let (x, y, width, height) = get_window_rect_tuple(h);
            windows.push(WindowInfo {
                hwnd: id,
                title: get_window_title(h),
                process_name: meta.process_name,
                class_name: meta.class_name,
                workspace: ws,
                focused: id == focused_hwnd,
                minimized: false,
                floating: rt.manager.floating.contains(&id),
                fullscreen: rt.manager.fullscreen == Some(id),
                pinned: rt.manager.pinned.contains(&id),
                x,
                y,
                width,
                height,
                pid: meta.pid,
            });
        }
    }
    let min_ids = rt.minimized_ids.clone();
    for id in min_ids {
        let h = id_to_hwnd(id);
        if unsafe { IsWindow(h) != 0 } {
            let meta = rt.get_or_cache_meta(id);
            let (x, y, width, height) = get_window_rect_tuple(h);
            windows.push(WindowInfo {
                hwnd: id,
                title: get_window_title(h),
                process_name: meta.process_name,
                class_name: meta.class_name,
                workspace: active_ws,
                focused: false,
                minimized: true,
                floating: rt.manager.floating.contains(&id),
                fullscreen: false,
                pinned: false,
                x,
                y,
                width,
                height,
                pid: meta.pid,
            });
        }
    }
    WmStateSnapshot {
        active_workspace: active_ws,
        layout: rt.manager.layout,
        focused_title,
        focused_hwnd,
        managed_count,
        theme_id: rt.theme.id.clone(),
        workspaces,
        windows,
        push: STATE_EVENT.load(Ordering::Acquire) != 0,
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

fn try_qs_ipc(target: &str, func: &str, args: &[&str]) -> bool {
    let pipe_w = to_wide(r"\\.\pipe\obuntu-qs-ipc");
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

fn spawn_obuntu_linux_cmd(cmd: &str, args: &[&str]) {
    let exe = sibling_exe("obuntu-win.exe");
    if exe.is_file() {
        let mut c = Command::new(exe);
        c.args(["linux", "cmd", cmd])
            .args(args)
            .creation_flags(CREATE_NO_WINDOW);
        let _ = c.spawn();
    }
}

fn launch_palette() {
    if try_qs_ipc("launcher", "open", &["root"]) {
        return;
    }
    let exe = sibling_exe("obuntu-win-shell.exe");
    if exe.is_file() {
        let _ = Command::new(exe).arg("--palette").spawn();
    }
}

fn launch_browser_mode(private: bool) {
    let cur_dir = default_state_root().join("current");
    if let Some(b) = obuntu_win_core::browsers::resolve_preferred_browser(&cur_dir) {
        let mut cmd = Command::new(&b.exe_path);
        if private {
            let low = b.exe_path.to_ascii_lowercase();
            if low.contains("firefox") || low.contains("zen") {
                cmd.arg("--private-window");
            } else {
                cmd.arg("--incognito");
            }
        }
        let _ = cmd.spawn();
    } else {
        launch_palette();
    }
}

fn launch_monitor() {
    if Command::new("btop4win.exe").spawn().is_ok() {
        return;
    }
    if try_qs_ipc("panel", "toggle", &["perf"]) {
        return;
    }
    launch_shell_overlay("--perf");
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
            rt.manager.floating.insert(id);
        }
        if rt.user_cfg.should_pin(&title, &cls) {
            rt.manager.floating.insert(id);
            rt.manager.pinned.insert(id);
            set_window_topmost(hwnd, true);
        }
        if rt.user_cfg.should_center(&title, &cls) && rt.manager.floating.contains(&id) {
            let wa = get_work_area_for_hwnd(hwnd, &rt.user_cfg);
            let (_, _, cur_w, cur_h) = get_window_rect_tuple(hwnd);
            let w = if cur_w > 120 { cur_w } else { (wa.width * 70 / 100).max(640) };
            let h = if cur_h > 100 { cur_h } else { (wa.height * 72 / 100).max(420) };
            let x = wa.x + (wa.width - w) / 2;
            let y = wa.y + (wa.height - h) / 2;
            unsafe {
                SetWindowPos(
                    hwnd,
                    std::ptr::null_mut(),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                );
            }
        }
        if !rt.user_cfg.titlebars_enabled && !rt.manager.floating.contains(&id) {
            rt.borderless_ids.insert(id);
            set_window_borderless(hwnd, true);
        }
        if let Some(ws) = rt.user_cfg.workspace_rule_for(&title, &cls) {
            rt.manager.move_window_to_workspace(id, ws);
        }
    }
}

/// Syncs global `~/.config/obuntu/titlebars.json` (`enabled`) across all managed tiled windows.
fn sync_global_titlebars() {
    let ops: Vec<(u64, bool)> = {
        let Some(lock) = STATE.get() else { return };
        let Ok(mut rt) = lock.lock() else { return };
        let hide_bars = !rt.user_cfg.titlebars_enabled;
        let all: Vec<u64> = rt
            .manager
            .workspaces
            .values()
            .flat_map(|v| v.iter().copied())
            .collect();
        let mut out = Vec::new();
        if hide_bars {
            for id in all {
                if !rt.manager.floating.contains(&id) && rt.borderless_ids.insert(id) {
                    out.push((id, true));
                }
            }
        } else {
            for id in rt.borderless_ids.drain() {
                out.push((id, false));
            }
        }
        out
    };
    for (id, strip) in ops {
        let hwnd = id_to_hwnd(id);
        if unsafe { IsWindow(hwnd) != 0 } {
            set_window_borderless(hwnd, strip);
        }
    }
}

/// Off-thread Aero Snap preview worker: completely parked on a `Condvar` (0 wakeups/sec, 0% CPU)
/// when not dragging, and drives `SnapOverlay.qml` (`snapPreview show/hide`) during active drags.
fn spawn_snap_preview_worker() {
    let _ = ACTIVE_SNAP_ZONE.set(Mutex::new(None));
    let _ = SNAP_WAKE.set((Mutex::new(0u64), Condvar::new()));
    std::thread::spawn(|| {
        let mut last_shown: Option<(String, Rect)> = None;
        loop {
            let drag_id = ACTIVE_DRAG_HWND.load(Ordering::Acquire);
            if drag_id == 0 {
                if last_shown.take().is_some() {
                    let _ = try_qs_ipc("snapPreview", "hide", &[]);
                }
                if let Some((mtx, cv)) = SNAP_WAKE.get() {
                    if let Ok(mut g) = mtx.lock() {
                        while *g == 0 {
                            g = match cv.wait(g) {
                                Ok(guard) => guard,
                                Err(e) => e.into_inner(),
                            };
                        }
                    }
                }
                continue;
            }
            // Never show Aero Snap zones while resizing a window (either detected at MOVESIZESTART
            // via WM_NCHITTEST or live-detected via anchored-edge geometry growth for custom/Electron/GPUI apps).
            if ACTIVE_DRAG_IS_RESIZE.load(Ordering::Acquire) {
                if last_shown.take().is_some() {
                    if let Some(m) = ACTIVE_SNAP_ZONE.get() {
                        if let Ok(mut g) = m.lock() {
                            *g = None;
                        }
                    }
                    let _ = try_qs_ipc("snapPreview", "hide", &[]);
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            let start_rect = Rect::new(
                ACTIVE_DRAG_START_X.load(Ordering::Acquire),
                ACTIVE_DRAG_START_Y.load(Ordering::Acquire),
                ACTIVE_DRAG_START_W.load(Ordering::Acquire),
                ACTIVE_DRAG_START_H.load(Ordering::Acquire),
            );
            let mut cur_win_rc = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let drag_hwnd = id_to_hwnd(drag_id);
            let is_confirmed_move = if start_rect.width > 0
                && start_rect.height > 0
                && unsafe { GetWindowRect(drag_hwnd, &mut cur_win_rc) } != 0
            {
                let cur_rect = Rect::new(
                    cur_win_rc.left,
                    cur_win_rc.top,
                    cur_win_rc.right - cur_win_rc.left,
                    cur_win_rc.bottom - cur_win_rc.top,
                );
                if is_window_resize_drag(start_rect, cur_rect) {
                    ACTIVE_DRAG_IS_RESIZE.store(true, Ordering::Release);
                    if last_shown.take().is_some() {
                        if let Some(m) = ACTIVE_SNAP_ZONE.get() {
                            if let Ok(mut g) = m.lock() {
                                *g = None;
                            }
                        }
                        let _ = try_qs_ipc("snapPreview", "hide", &[]);
                    }
                    false
                } else {
                    is_window_move_drag(start_rect, cur_rect)
                }
            } else {
                false
            };
            let mut pt = POINT { x: 0, y: 0 };
            if is_confirmed_move && unsafe { GetCursorPos(&mut pt) } != 0 {
                let (cfg, gaps_off) = STATE
                    .get()
                    .and_then(|l| l.lock().ok())
                    .map(|rt| (rt.user_cfg.clone(), rt.manager.gaps_disabled))
                    .unwrap_or_else(|| (WmUserConfig::default(), false));
                let wa = get_work_area_for_point(pt.x, pt.y, &cfg);
                let g_out = if gaps_off { 0 } else { cfg.outer_gap_px };
                let g_in = if gaps_off { 0 } else { cfg.gap_px };
                let detected = detect_edge_snap_zone(pt.x, pt.y, wa).and_then(|(zone, label)| {
                    solve_snap_zone(zone, wa, g_out, g_in).map(|r| (zone.to_string(), label, r))
                });
                match detected {
                    Some((zone, label, r)) => {
                        let changed = last_shown
                            .as_ref()
                            .map_or(true, |(lz, lr)| lz != &zone || lr != &r);
                        if changed {
                            let sx = r.x.to_string();
                            let sy = r.y.to_string();
                            let sw = r.width.to_string();
                            let sh = r.height.to_string();
                            let _ =
                                try_qs_ipc("snapPreview", "show", &[&sx, &sy, &sw, &sh, label]);
                            if let Some(m) = ACTIVE_SNAP_ZONE.get() {
                                if let Ok(mut g) = m.lock() {
                                    *g = Some((zone.clone(), r));
                                }
                            }
                            last_shown = Some((zone, r));
                        }
                    }
                    None => {
                        if last_shown.take().is_some() {
                            if let Some(m) = ACTIVE_SNAP_ZONE.get() {
                                if let Ok(mut g) = m.lock() {
                                    *g = None;
                                }
                            }
                            let _ = try_qs_ipc("snapPreview", "hide", &[]);
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    });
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
    // Pre-lock fast-reject: skip child controls, tooltips, popups, and no-activate overlays
    // BEFORE touching STATE.lock() — eliminates ~90% of WinEvent mutex contention!
    if matches!(
        event,
        EVENT_OBJECT_CREATE | EVENT_OBJECT_SHOW | EVENT_SYSTEM_FOREGROUND
    ) {
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CHILD) != 0 {
            return;
        }
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0 {
            return;
        }
    }
    let Some(lock) = STATE.get() else { return };
    let Ok(mut rt) = lock.lock() else { return };
    let id = hwnd_to_id(hwnd);

    let mut changed = false;
    match event {
        EVENT_OBJECT_CREATE | EVENT_OBJECT_SHOW | EVENT_SYSTEM_MINIMIZEEND => {
            if rt.manager.show_desktop {
                // Ignore stale show events from windows we just hid via Super+D; only exit
                // show_desktop when a genuinely new manageable window launches after the toggle settles.
                if rt.manager.find_window_workspace(id).is_some()
                    || now_unix_ms().saturating_sub(SHOW_DESKTOP_TOGGLED_MS.load(Ordering::Relaxed)) < 400
                {
                    return;
                }
            }
            let allow_bl = rt.borderless_ids.contains(&id);
            if is_manageable_window_ext(hwnd, false, allow_bl) {
                if rt.manager.show_desktop {
                    rt.manager.show_desktop = false;
                    invalidate_apply_cache();
                }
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
                let before = rt.minimized_ids.len();
                rt.minimized_ids.retain(|&x| x != id);
                // Closed while minimized: the Dock must drop its icon too
                changed = rt.minimized_ids.len() != before;
                rt.borderless_ids.remove(&id);
                rt.meta_cache.remove(&id);
            }
            if rt.manager.find_window_workspace(id).is_some() {
                if event == EVENT_OBJECT_DESTROY
                    || (rt.manager.find_window_workspace(id) == Some(rt.manager.active_workspace)
                        && !rt.manager.show_desktop)
                {
                    rt.manager.remove_window(id);
                    changed = true;
                }
            }
        }
        EVENT_SYSTEM_FOREGROUND => {
            if rt.manager.show_desktop {
                // Never let in-flight focus transfers between hidden windows fight Super+D!
                if rt.manager.find_window_workspace(id).is_some()
                    || now_unix_ms().saturating_sub(SHOW_DESKTOP_TOGGLED_MS.load(Ordering::Relaxed)) < 400
                {
                    return;
                }
            }
            let allow_bl = rt.borderless_ids.contains(&id);
            if rt.manager.find_window_workspace(id).is_some() {
                rt.manager.focused = Some(id);
                changed = true;
            } else if is_manageable_window_ext(hwnd, false, allow_bl) {
                if rt.manager.show_desktop {
                    rt.manager.show_desktop = false;
                    invalidate_apply_cache();
                }
                rt.manager.add_window(id);
                changed = true;
            }
        }
        EVENT_SYSTEM_MOVESIZESTART => {
            if rt.manager.find_window_workspace(id).is_some() {
                if let Some(m) = ACTIVE_SNAP_ZONE.get() {
                    if let Ok(mut g) = m.lock() {
                        *g = None;
                    }
                }
                let mut start_rc = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                if GetWindowRect(hwnd, &mut start_rc) != 0 {
                    ACTIVE_DRAG_START_X.store(start_rc.left, Ordering::Release);
                    ACTIVE_DRAG_START_Y.store(start_rc.top, Ordering::Release);
                    ACTIVE_DRAG_START_W
                        .store((start_rc.right - start_rc.left).max(0), Ordering::Release);
                    ACTIVE_DRAG_START_H
                        .store((start_rc.bottom - start_rc.top).max(0), Ordering::Release);
                } else {
                    ACTIVE_DRAG_START_W.store(0, Ordering::Release);
                    ACTIVE_DRAG_START_H.store(0, Ordering::Release);
                }
                // Check WM_NCHITTEST at cursor start position: border/corner resizes never snap!
                let mut is_resize = false;
                let mut pt = POINT { x: 0, y: 0 };
                if GetCursorPos(&mut pt) != 0 {
                    let lparam = ((pt.x as i16 as u16 as usize)
                        | ((pt.y as i16 as u16 as usize) << 16))
                        as LPARAM;
                    let mut hit: usize = 0;
                    if SendMessageTimeoutW(
                        hwnd,
                        WM_NCHITTEST,
                        0,
                        lparam,
                        SMTO_ABORTIFHUNG,
                        15,
                        &mut hit,
                    ) != 0
                        && is_nchittest_resize_border(hit as isize)
                    {
                        is_resize = true;
                    }
                }
                ACTIVE_DRAG_IS_RESIZE.store(is_resize, Ordering::Release);
                if !is_resize {
                    notify_snap_drag(id);
                }
            }
        }
        EVENT_SYSTEM_MOVESIZEEND => {
            notify_snap_drag(0);
            let mut was_resize = ACTIVE_DRAG_IS_RESIZE.swap(false, Ordering::AcqRel);
            if !was_resize {
                let sw = ACTIVE_DRAG_START_W.load(Ordering::Acquire);
                let sh = ACTIVE_DRAG_START_H.load(Ordering::Acquire);
                let mut end_rc = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                if sw > 0 && sh > 0 && GetWindowRect(hwnd, &mut end_rc) != 0 {
                    let start_rect = Rect::new(
                        ACTIVE_DRAG_START_X.load(Ordering::Acquire),
                        ACTIVE_DRAG_START_Y.load(Ordering::Acquire),
                        sw,
                        sh,
                    );
                    let end_rect = Rect::new(
                        end_rc.left,
                        end_rc.top,
                        end_rc.right - end_rc.left,
                        end_rc.bottom - end_rc.top,
                    );
                    was_resize = is_window_resize_drag(start_rect, end_rect);
                }
            }
            // Force rect re-sync if user moved/resized a tiled window that snapped back
            if let Some(m) = APPLY_CACHE.get() {
                if let Ok(mut c) = m.lock() {
                    c.rects.remove(&id);
                }
            }
            let pending_snap = ACTIVE_SNAP_ZONE
                .get()
                .and_then(|m| m.lock().ok())
                .and_then(|mut g| g.take());
            if let Some((_, snap_rect)) = pending_snap.filter(|_| !was_resize) {
                if rt.manager.find_window_workspace(id).is_some() {
                    rt.manager.floating.insert(id);
                    let adj = adjust_for_dwm_frame(hwnd, snap_rect);
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        adj.x,
                        adj.y,
                        adj.width,
                        adj.height,
                        SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
                    );
                    changed = true;
                }
            } else if rt.manager.find_window_workspace(id).is_some() {
                if rt.manager.floating.contains(&id) {
                    // User dragged or resized an already-floating window: preserve their exact geometry!
                    changed = false;
                } else {
                    // Distinguish drag-to-resize (auto-float at dragged size) vs drag-to-swap tiles!
                    let wa = get_work_area_for_hwnd(hwnd, &rt.user_cfg);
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
                            if dw > 24 || dh > 24 {
                                // User intentionally resized the window: promote to floating at their exact size
                                rt.manager.floating.insert(id);
                                changed = true;
                            } else if dx > 40 || dy > 40 {
                                // Pure move: if center dropped inside another tile, swap tiles (Hyprland drag-to-swap)!
                                let cx = (rc.left + rc.right) / 2;
                                let cy = (rc.top + rc.bottom) / 2;
                                let swap_target = placements.iter().find_map(|&(other_id, r)| {
                                    if other_id != id
                                        && cx >= r.x
                                        && cx < r.x + r.width
                                        && cy >= r.y
                                        && cy < r.y + r.height
                                    {
                                        Some(other_id)
                                    } else {
                                        None
                                    }
                                });
                                if let Some(target_id) = swap_target {
                                    rt.manager.swap_windows(id, target_id);
                                } else {
                                    rt.manager.floating.insert(id);
                                }
                                changed = true;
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
        post_coalesced_reapply(tid);
    }
}

fn dispatch_external_hotkey(hotkey_id: i32) -> bool {
    let is_external = matches!(
        hotkey_id,
        HK_TERM
            | HK_FILES
            | HK_PALETTE
            | HK_LAUNCHER_APPS
            | HK_PERF
            | HK_MONITOR
            | HK_CLIPBOARD
            | HK_CLIPBOARD_REDACT
            | HK_CLIPBOARD_WIPE
            | HK_SWITCHER
            | HK_EXPOSE
            | HK_EXPOSE_APP
            | HK_DESKTOP_MENU
            | HK_CAPTURE
            | HK_PRINT_REGION
            | HK_PRINT_FULL
            | HK_PRINT_WINDOW
            | HK_NOTES
            | HK_CHEATSHEET
            | HK_POWER
            | HK_LOCK_SCREEN
            | HK_BROWSER
            | HK_BROWSER_PRIVATE
            | HK_AI_ASK
            | HK_AI_PILOT
            | HK_AI_COPILOT
            | HK_AI_PILOT_PANEL
            | HK_AI_SELECTION
            | HK_AI_SCRATCHPAD
            | HK_AI_HUB
            | HK_AI_PANEL
            | HK_PANEL_AUDIO
            | HK_PANEL_BLUETOOTH
            | HK_PANEL_CAPTURE
            | HK_PANEL_EMOJI
            | HK_PANEL_HARDWARE
            | HK_PANEL_NETWORK
            | HK_PANEL_TOGGLES
            | HK_PANEL_DISPLAY
            | HK_PANEL_POWER
            | HK_PANEL_THEMES
            | HK_DIAGNOSTICS
            | HK_SETUP_HUB
            | HK_SECURITY_CENTER
            | HK_WALLPAPER_NEXT
            | HK_THEME_CYCLE
            | HK_NIGHTLIGHT_TOGGLE
            | HK_BAR_TOGGLE
            | HK_RESTART_BAR
            | HK_NOTIFY_DISMISS
            | HK_NOTIFY_DISMISS_ALL
            | HK_NOTIFY_RESTORE
            | HK_NOTIFY_CENTER
            | HK_NOTIFY_DND
            | HK_UPDATES
            | HK_AI_STOP
    ) || (HK_DOCK_SLOT_BASE + 1..=HK_DOCK_SLOT_BASE + 9).contains(&hotkey_id);
    if !is_external {
        return false;
    }
    // Execute IPC/process launches off the WM UI thread so hotkeys & tiling never stall
    std::thread::spawn(move || match hotkey_id {
        HK_TERM => launch_terminal(),
        HK_FILES => launch_files(),
        HK_PALETTE => launch_palette(),
        HK_LAUNCHER_APPS => {
            if !try_qs_ipc("launcher", "open", &["apps"]) {
                launch_palette();
            }
        }
        HK_PERF => {
            if !try_qs_ipc("panel", "toggle", &["perf"]) {
                launch_shell_overlay("--perf");
            }
        }
        HK_MONITOR => launch_monitor(),
        HK_CLIPBOARD => {
            if !try_qs_ipc("clipboard", "toggle", &[]) {
                launch_shell_overlay("--clipboard");
            }
        }
        HK_CLIPBOARD_REDACT => spawn_obuntu_linux_cmd("obuntu-clipboard", &["redact"]),
        HK_CLIPBOARD_WIPE => spawn_obuntu_linux_cmd("obuntu-clipboard", &["wipe"]),
        HK_SWITCHER => launch_shell_overlay("--switcher"),
        HK_EXPOSE => {
            if !try_qs_ipc("expose", "toggle", &[]) {
                launch_shell_overlay("--switcher");
            }
        }
        HK_EXPOSE_APP => {
            if !try_qs_ipc("expose", "app", &[]) {
                launch_shell_overlay("--switcher");
            }
        }
        HK_DESKTOP_MENU => {
            let _ = try_qs_ipc("shell", "desktopMenu", &[]);
        }
        HK_CAPTURE | HK_PRINT_REGION => launch_capture_snip(),
        HK_PRINT_FULL => launch_capture_full(),
        HK_PRINT_WINDOW => launch_capture_window(),
        HK_NOTES => launch_shell_overlay("--notes"),
        HK_CHEATSHEET => {
            if !try_qs_ipc("shortcuts", "toggle", &[]) {
                launch_shell_overlay("--cheatsheet");
            }
        }
        HK_POWER => {
            if !try_qs_ipc("panel", "toggle", &["session"]) {
                launch_shell_overlay("--power");
            }
        }
        HK_LOCK_SCREEN => unsafe {
            LockWorkStation();
        },
        HK_BROWSER => launch_browser_mode(false),
        HK_BROWSER_PRIVATE => launch_browser_mode(true),
        HK_AI_ASK => spawn_obuntu_linux_cmd("obuntu-ai", &["overlay"]),
        HK_AI_PILOT => spawn_obuntu_linux_cmd("obuntu-ai", &["overlay", "@ "]),
        HK_AI_COPILOT => spawn_obuntu_linux_cmd("obuntu-ai", &["overlay", "@@ "]),
        HK_AI_PILOT_PANEL => spawn_obuntu_linux_cmd("obuntu-computer", &["pilot", "panel"]),
        HK_AI_SELECTION => spawn_obuntu_linux_cmd("obuntu-ai", &["selection"]),
        HK_AI_SCRATCHPAD => spawn_obuntu_linux_cmd("obuntu-ai", &["scratchpad"]),
        HK_AI_HUB | HK_AI_PANEL => {
            if !try_qs_ipc("aihub", "toggle", &["providers"]) {
                launch_shell_overlay("--ai");
            }
        }
        HK_PANEL_AUDIO => {
            let _ = try_qs_ipc("panel", "toggle", &["audio"]);
        }
        HK_PANEL_BLUETOOTH => {
            let _ = try_qs_ipc("panel", "toggle", &["bluetooth"]);
        }
        HK_PANEL_CAPTURE => spawn_obuntu_linux_cmd("obuntu-menu", &["capture"]),
        HK_PANEL_EMOJI => spawn_obuntu_linux_cmd("obuntu-menu", &["emoji"]),
        HK_PANEL_HARDWARE => spawn_obuntu_linux_cmd("obuntu-menu", &["hardware"]),
        HK_PANEL_TOGGLES => spawn_obuntu_linux_cmd("obuntu-menu", &["toggles"]),
        HK_PANEL_NETWORK => {
            let _ = try_qs_ipc("panel", "toggle", &["network"]);
        }
        HK_PANEL_DISPLAY => {
            let _ = try_qs_ipc("panel", "toggle", &["display"]);
        }
        HK_PANEL_POWER => {
            let _ = try_qs_ipc("panel", "toggle", &["power"]);
        }
        HK_PANEL_THEMES => {
            let _ = try_qs_ipc("appearance", "open", &["theme"]);
        }
        HK_DIAGNOSTICS => spawn_obuntu_linux_cmd("obuntu-diag", &["--interactive"]),
        HK_SETUP_HUB => {
            if !try_qs_ipc("appearance", "open", &["theme"]) {
                launch_shell_overlay("--setup");
            }
        }
        HK_SECURITY_CENTER => spawn_obuntu_linux_cmd("obuntu-security", &["center", "open", "overview"]),
        HK_WALLPAPER_NEXT => spawn_obuntu_linux_cmd("obuntu-wallpaper", &["next"]),
        HK_THEME_CYCLE => spawn_obuntu_linux_cmd("obuntu-theme-set", &["--cycle"]),
        HK_NIGHTLIGHT_TOGGLE => spawn_obuntu_linux_cmd("obuntu-toggle", &["nightlight"]),
        HK_BAR_TOGGLE => spawn_obuntu_linux_cmd("obuntu-bar", &["toggle"]),
        HK_RESTART_BAR => spawn_obuntu_linux_cmd("obuntu-restart", &["bar"]),
        HK_NOTIFY_DISMISS => spawn_obuntu_linux_cmd("obuntu-notify-ctl", &["dismiss"]),
        HK_NOTIFY_DISMISS_ALL => spawn_obuntu_linux_cmd("obuntu-notify-ctl", &["dismiss-all"]),
        HK_NOTIFY_RESTORE => spawn_obuntu_linux_cmd("obuntu-notify-ctl", &["restore"]),
        HK_NOTIFY_CENTER => {
            let _ = try_qs_ipc("notifications", "toggle", &[]);
        }
        HK_NOTIFY_DND => spawn_obuntu_linux_cmd("obuntu-notify-ctl", &["dnd", "toggle"]),
        HK_UPDATES => launch_shell_overlay("--updates"),
        HK_AI_STOP => {
            let exe = sibling_exe("obuntu-win.exe");
            if exe.is_file() {
                let _ = Command::new(exe)
                    .args(["ai", "stop"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }
        id if (HK_DOCK_SLOT_BASE + 1..=HK_DOCK_SLOT_BASE + 9).contains(&id) => {
            let slot = (id - HK_DOCK_SLOT_BASE).to_string();
            let _ = try_qs_ipc("shell", "dockSlot", &[&slot]);
        }
        _ => {}
    });
    true
}

fn handle_hotkey(hotkey_id: i32) {
    if dispatch_external_hotkey(hotkey_id) {
        return;
    }
    match hotkey_id {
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
    let mut topmost_after: Option<(u64, bool)> = None;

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
                        let wa = get_work_area_for_cfg(&rt.user_cfg);
                        let fw = (wa.width * 70 / 100).max(640);
                        let fh = (wa.height * 72 / 100).max(420);
                        let fx = wa.x + (wa.width - fw) / 2;
                        let fy = wa.y + (wa.height - fh) / 2;
                        float_rect_after = Some((id, Rect::new(fx, fy, fw, fh)));
                    } else {
                        topmost_after = Some((id, false));
                    }
                    need_apply = true;
                }
            }
            HK_PIN => {
                if let Some(id) = focused_id {
                    let now_pinned = rt.manager.toggle_pin(id);
                    topmost_after = Some((id, now_pinned));
                    need_apply = true;
                }
            }
            HK_FLOAT_PIN => {
                if let Some(id) = focused_id {
                    let now_pinned = rt.manager.toggle_float_pin(id);
                    topmost_after = Some((id, now_pinned));
                    if now_pinned {
                        let wa = get_work_area_for_cfg(&rt.user_cfg);
                        let fw = (wa.width * 62 / 100).max(520);
                        let fh = (wa.height * 64 / 100).max(360);
                        let fx = wa.x + (wa.width - fw) / 2;
                        let fy = wa.y + (wa.height - fh) / 2;
                        float_rect_after = Some((id, Rect::new(fx, fy, fw, fh)));
                    }
                    need_apply = true;
                }
            }
            HK_SNAP_LEFT | HK_SNAP_RIGHT | HK_SNAP_MAX | HK_SNAP_CENTER => {
                if let Some(id) = focused_id {
                    let zone = match hotkey_id {
                        HK_SNAP_LEFT => "left",
                        HK_SNAP_RIGHT => "right",
                        HK_SNAP_MAX => "maximize",
                        _ => "center",
                    };
                    let wa = get_work_area_for_cfg(&rt.user_cfg);
                    let g_out = if rt.manager.gaps_disabled { 0 } else { rt.manager.config.gaps_out };
                    let g_in = if rt.manager.gaps_disabled { 0 } else { rt.manager.config.gaps_in };
                    if let Some(target_rect) = solve_snap_zone(zone, wa, g_out, g_in) {
                        rt.manager.floating.insert(id);
                        float_rect_after = Some((id, target_rect));
                        need_apply = true;
                    }
                }
            }
            HK_GAPS_TOGGLE => {
                rt.manager.toggle_gaps();
                need_apply = true;
            }
            HK_ASPECT_CENTER => {
                rt.manager.toggle_aspect_center();
                need_apply = true;
            }
            HK_TOGGLE_SPLIT => {
                rt.manager.toggle_split();
                need_apply = true;
            }
            HK_LAYOUT_FLOAT => {
                rt.manager.layout = if rt.manager.layout == LayoutMode::Floating {
                    LayoutMode::Dwindle
                } else {
                    LayoutMode::Floating
                };
                need_apply = true;
            }
            HK_HEIGHT_SHRINK | HK_HEIGHT_GROW => {
                if let Some(id) = focused_id {
                    let dy = if hotkey_id == HK_HEIGHT_GROW { 40 } else { -40 };
                    if rt.manager.floating.contains(&id) {
                        let (x, y, w, h) = get_window_rect_tuple(id_to_hwnd(id));
                        float_rect_after = Some((id, Rect::new(x, y, w.max(240), (h + dy).max(160))));
                    }
                }
            }
            HK_MOVE_MON_L | HK_MOVE_MON_R | HK_MOVE_MON_U | HK_MOVE_MON_D => {
                if let Some(id) = focused_id {
                    let dir = match hotkey_id {
                        HK_MOVE_MON_L => Direction::Left,
                        HK_MOVE_MON_R => Direction::Right,
                        HK_MOVE_MON_U => Direction::Up,
                        _ => Direction::Down,
                    };
                    if let Some(dst_rect) = compute_monitor_move_rect(id, dir, &rt.user_cfg) {
                        float_rect_after = Some((id, dst_rect));
                        need_apply = true;
                    }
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
                SHOW_DESKTOP_TOGGLED_MS.store(now_unix_ms(), Ordering::Relaxed);
                invalidate_apply_cache();
                if !rt.manager.show_desktop {
                    focus_after = rt.manager.focused.or_else(|| {
                        rt.manager
                            .workspaces
                            .get(&rt.manager.active_workspace)
                            .and_then(|v| v.last().copied())
                    });
                }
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
                rt.refresh_monitors();
                install_runtime_keymap(&rt.user_cfg);
                invalidate_apply_cache();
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
                    let wa = get_work_area_for_cfg(&rt.user_cfg);
                    let placements = rt.manager.solve_active(wa);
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
                    let wa = get_work_area_for_cfg(&rt.user_cfg);
                    let placements = rt.manager.solve_active(wa);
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
            HK_WS_PREV_USED => {
                if rt.manager.switch_previous_workspace() {
                    focus_after = rt.manager.focused;
                    need_apply = true;
                }
            }
            HK_WS_NEXT | HK_WS_PREV => {
                let cur = rt.manager.active_workspace;
                let next = if hotkey_id == HK_WS_NEXT {
                    if cur >= WORKSPACE_COUNT { 1 } else { cur + 1 }
                } else if cur <= 1 {
                    WORKSPACE_COUNT
                } else {
                    cur - 1
                };
                if rt.manager.switch_workspace(next) {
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
            id if (HK_MOVE_WS_SILENT_BASE + 1..=HK_MOVE_WS_SILENT_BASE + WORKSPACE_COUNT as i32)
                .contains(&id) =>
            {
                let ws = (id - HK_MOVE_WS_SILENT_BASE) as u8;
                if let Some(cur) = focused_id {
                    if rt.manager.move_window_to_workspace_silent(cur, ws) {
                        focus_after = rt.manager.focused;
                        need_apply = true;
                    }
                }
            }
            _ => {}
        }
    }

    if let Some((id, r)) = float_rect_after {
        unsafe {
            let adj = adjust_for_dwm_frame(id_to_hwnd(id), r);
            SetWindowPos(
                id_to_hwnd(id),
                std::ptr::null_mut(),
                adj.x,
                adj.y,
                adj.width,
                adj.height,
                SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
            );
        }
    }
    if let Some((id, topmost)) = topmost_after {
        set_window_topmost(id_to_hwnd(id), topmost);
    }
    if need_apply {
        if hotkey_id == HK_RELOAD {
            sync_global_titlebars();
        }
        apply_layout();
    }
    if let Some(f) = focus_after {
        unsafe { SetForegroundWindow(id_to_hwnd(f)) };
    }
}

/// Computes target rect to relocate `id` onto the neighbor monitor in `dir`.
fn compute_monitor_move_rect(id: u64, dir: Direction, cfg: &WmUserConfig) -> Option<Rect> {
    let hwnd = id_to_hwnd(id);
    let monitors = enumerate_monitor_work_areas(cfg);
    if monitors.len() < 2 {
        return None;
    }
    let cur_hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) } as isize;
    let cur_idx = monitors.iter().position(|(k, _)| *k == cur_hmon).unwrap_or(0);
    let rects: Vec<Rect> = monitors.iter().map(|(_, r)| *r).collect();
    let dst_idx = find_neighbor_monitor(&rects, cur_idx, dir)?;
    let dst = rects[dst_idx];
    let (_, _, cur_w, cur_h) = get_window_rect_tuple(hwnd);
    let w = cur_w.clamp(320, dst.width);
    let h = cur_h.clamp(240, dst.height);
    Some(Rect::new(
        dst.x + (dst.width - w) / 2,
        dst.y + (dst.height - h) / 2,
        w,
        h,
    ))
}

/// Dispatches an entry from the live `RuntimeKeymap` (built-in fast hotkey OR arbitrary
/// user-remapped/added Hyprland dispatcher from `obuntu-keys.conf` / `user.conf`).
fn handle_keymap_action(entry_idx: usize) {
    let bind: Option<ResolvedBind> = unsafe {
        let ptr = KEYMAP_PTR.load(Ordering::Acquire);
        if ptr.is_null() {
            None
        } else {
            (&*ptr).entries.get(entry_idx).cloned()
        }
    };
    let Some(b) = bind else { return };
    if let Some(hk) = b.builtin_hk {
        handle_hotkey(hk);
        return;
    }
    let disp = b.dispatcher.trim().to_ascii_lowercase();
    let arg = b.arg.trim().to_string();
    match disp.as_str() {
        "exec" => {
            std::thread::spawn(move || {
                let parts: Vec<&str> = arg.split_whitespace().collect();
                if let Some((first, rest)) = parts.split_first() {
                    if first.starts_with("obuntu-")
                        || matches!(*first, "hyprctl" | "hyprlock" | "qs" | "quickshell")
                    {
                        spawn_obuntu_linux_cmd(first, rest);
                    } else {
                        let _ = Command::new(first).args(rest).spawn();
                    }
                }
            });
        }
        "workspace" => {
            if let Ok(ws) = arg.parse::<u8>() {
                enqueue_ipc_from_ui(WmCommand::FocusWorkspace { workspace: ws });
            } else if matches!(arg.as_str(), "e+1" | "r+1" | "+1") {
                enqueue_ipc_from_ui(WmCommand::SwitchWorkspaceRelative { delta: 1 });
            } else if matches!(arg.as_str(), "e-1" | "r-1" | "-1") {
                enqueue_ipc_from_ui(WmCommand::SwitchWorkspaceRelative { delta: -1 });
            } else if arg == "previous" {
                enqueue_ipc_from_ui(WmCommand::FocusPreviousWorkspace);
            }
        }
        "movetoworkspace" | "movetoworkspacesilent" => {
            let silent = disp == "movetoworkspacesilent";
            if arg.eq_ignore_ascii_case("special:scratchpad") {
                enqueue_ipc_from_ui(WmCommand::SendToScratchpad { hwnd: None });
            } else if let Ok(ws) = arg.parse::<u8>() {
                enqueue_ipc_from_ui(WmCommand::MoveWindowToWorkspace {
                    hwnd: None,
                    workspace: ws,
                    silent,
                });
            }
        }
        "togglefloating" => enqueue_ipc_from_ui(WmCommand::ToggleFloating),
        "fullscreen" | "fullscreenstate" => enqueue_ipc_from_ui(WmCommand::ToggleFullscreen),
        "killactive" => enqueue_ipc_from_ui(WmCommand::CloseActive),
        "pin" => enqueue_ipc_from_ui(WmCommand::TogglePin { hwnd: None }),
        "togglesplit" => enqueue_ipc_from_ui(WmCommand::ToggleSplit),
        "togglespecialworkspace" => enqueue_ipc_from_ui(WmCommand::ToggleScratchpad),
        "movefocus" => enqueue_ipc_from_ui(WmCommand::MoveFocus { direction: arg }),
        "swapwindow" => enqueue_ipc_from_ui(WmCommand::SwapWindow { direction: arg }),
        "movewindow" => {
            if let Some(dir) = arg.strip_prefix("mon:") {
                enqueue_ipc_from_ui(WmCommand::MoveWindowToMonitor {
                    hwnd: None,
                    direction: dir.to_string(),
                });
            }
        }
        "cyclenext" => enqueue_ipc_from_ui(WmCommand::CycleNext {
            reverse: arg.contains("prev"),
        }),
        "bringactivetotop" => enqueue_ipc_from_ui(WmCommand::BringToTop { hwnd: None }),
        "resizeactive" => {
            let nums: Vec<i32> = arg
                .split_whitespace()
                .filter_map(|s| s.parse::<i32>().ok())
                .collect();
            enqueue_ipc_from_ui(WmCommand::ResizeActive {
                dx: nums.first().copied().unwrap_or(0),
                dy: nums.get(1).copied().unwrap_or(0),
            });
        }
        _ => {}
    }
}

fn enqueue_ipc_from_ui(cmd: WmCommand) {
    if let Some(lock) = STATE.get() {
        if let Ok(mut rt) = lock.lock() {
            let tid = rt.ui_thread_id;
            rt.pending_cmds.push_back(cmd);
            drop(rt);
            unsafe { PostThreadMessageW(tid, WM_OBUNTU_IPC_WAKE, 0, 0) };
        }
    }
}

fn serve_pipe_request(pipe: HANDLE) {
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
    unsafe {
        DisconnectNamedPipe(pipe);
    }
}

/// Creates a hardened local-only named pipe (`PIPE_REJECT_REMOTE_CLIENTS` + Owner/Admin/SYSTEM
/// SDDL DACL) so no remote SMB client or other local user can send commands to the WM.
unsafe fn create_hardened_local_pipe(pipe_w: &[u16], max_instances: u32, out_buf: u32, in_buf: u32) -> HANDLE {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Pipes::PIPE_REJECT_REMOTE_CLIENTS;

    let sddl = to_wide("D:(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok_sd = ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.as_ptr(),
        SDDL_REVISION_1,
        &mut sd,
        std::ptr::null_mut(),
    );
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: if ok_sd != 0 { sd } else { std::ptr::null_mut() },
        bInheritHandle: 0,
    };
    let sa_ptr = if ok_sd != 0 { &mut sa as *mut SECURITY_ATTRIBUTES } else { std::ptr::null_mut() };
    let h = CreateNamedPipeW(
        pipe_w.as_ptr(),
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        max_instances,
        out_buf,
        in_buf,
        0,
        sa_ptr,
    );
    if !sd.is_null() {
        LocalFree(sd);
    }
    h
}

/// Spawns a 2-worker reusable named-pipe pool: each worker creates ONE persistent pipe handle
/// and reuses it across clients (`DisconnectNamedPipe` -> `ConnectNamedPipe`) with ZERO
/// per-request `CreateThread` or `CreateNamedPipeW` overhead (<1 ms `get_state` roundtrips!).
fn spawn_ipc_server() {
    for _ in 0..2 {
        std::thread::spawn(|| {
            let pipe_w = to_wide(WM_PIPE_NAME);
            loop {
                let pipe: HANDLE = unsafe { create_hardened_local_pipe(&pipe_w, 8, 16384, 8192) };
                if pipe.is_null() || pipe == INVALID_HANDLE_VALUE {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                loop {
                    let ok_conn = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
                    let connected =
                        ok_conn != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                    if connected {
                        serve_pipe_request(pipe);
                    } else {
                        break;
                    }
                }
                unsafe { CloseHandle(pipe) };
            }
        });
    }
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
            state: Some(snapshot_locked(&mut rt)),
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
            WmCommand::FocusPreviousWorkspace => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if rt.manager.switch_previous_workspace() {
                            focus_after = rt.manager.focused;
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::SwitchWorkspaceRelative { delta } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let cur = rt.manager.active_workspace as i32;
                        let target = ((cur - 1 + delta as i32).rem_euclid(WORKSPACE_COUNT as i32) + 1) as u8;
                        if rt.manager.switch_workspace(target) {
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
                            rt.manager.show_desktop = false;
                            rt.manager.add_window(hwnd);
                            rt.manager.focused = Some(hwnd);
                            focus_after = Some(hwnd);
                            invalidate_apply_cache();
                            need_apply = true;
                        } else if let Some(ws) = rt.manager.find_window_workspace(hwnd) {
                            if rt.manager.show_desktop {
                                rt.manager.show_desktop = false;
                                invalidate_apply_cache();
                            }
                            rt.manager.switch_workspace(ws);
                            rt.manager.focused = Some(hwnd);
                            focus_after = Some(hwnd);
                            need_apply = true;
                        } else if unsafe { IsWindow(id_to_hwnd(hwnd)) != 0 } {
                            set_window_cloaked(id_to_hwnd(hwnd), false);
                            rt.manager.add_window(hwnd);
                            rt.manager.focused = Some(hwnd);
                            focus_after = Some(hwnd);
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::BringToTop { hwnd } => {
                let target = hwnd.or_else(|| {
                    STATE
                        .get()
                        .and_then(|l| l.lock().ok())
                        .and_then(|rt| rt.manager.focused)
                });
                if let Some(id) = target {
                    bring_window_to_top(id_to_hwnd(id));
                }
            }
            WmCommand::MoveWindowToWorkspace {
                hwnd,
                workspace,
                silent,
            } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let target = hwnd.or_else(|| {
                            let fg = unsafe { GetForegroundWindow() };
                            if !fg.is_null()
                                && rt.manager.find_window_workspace(hwnd_to_id(fg)).is_some()
                            {
                                Some(hwnd_to_id(fg))
                            } else {
                                rt.manager.focused
                            }
                        });
                        if let Some(id) = target {
                            let moved = if silent {
                                rt.manager.move_window_to_workspace_silent(id, workspace)
                            } else {
                                rt.manager.move_window_to_workspace(id, workspace)
                            };
                            if moved {
                                focus_after = rt.manager.focused;
                                need_apply = true;
                            }
                        }
                    }
                }
            }
            WmCommand::MinimizeWindow { hwnd } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let target = hwnd.or_else(|| {
                            let fg = unsafe { GetForegroundWindow() };
                            if !fg.is_null() && rt.manager.find_window_workspace(hwnd_to_id(fg)).is_some() {
                                Some(hwnd_to_id(fg))
                            } else {
                                rt.manager.focused
                            }
                        });
                        if let Some(id) = target {
                            rt.manager.remove_window(id);
                            if !rt.minimized_ids.contains(&id) {
                                rt.minimized_ids.push(id);
                            }
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::RestoreLastMinimized => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if let Some(id) = rt.minimized_ids.pop() {
                            if unsafe { IsWindow(id_to_hwnd(id)) != 0 } {
                                rt.manager.add_window(id);
                                rt.manager.focused = Some(id);
                                focus_after = Some(id);
                                need_apply = true;
                            }
                        }
                    }
                }
            }
            WmCommand::RestoreAllMinimized => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let all_min: Vec<u64> = rt.minimized_ids.drain(..).collect();
                        for id in all_min {
                            if unsafe { IsWindow(id_to_hwnd(id)) != 0 } {
                                rt.manager.add_window(id);
                                rt.manager.focused = Some(id);
                                focus_after = Some(id);
                                need_apply = true;
                            }
                        }
                    }
                }
            }
            WmCommand::ToggleFullscreen => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let fg = unsafe { GetForegroundWindow() };
                        let target = if !fg.is_null() && rt.manager.find_window_workspace(hwnd_to_id(fg)).is_some() {
                            Some(hwnd_to_id(fg))
                        } else {
                            rt.manager.focused
                        };
                        if let Some(id) = target {
                            rt.manager.toggle_fullscreen(id);
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::CloseActive => {
                let target = STATE.get().and_then(|l| l.lock().ok()).and_then(|rt| {
                    let fg = unsafe { GetForegroundWindow() };
                    if !fg.is_null() && rt.manager.find_window_workspace(hwnd_to_id(fg)).is_some() {
                        Some(hwnd_to_id(fg))
                    } else {
                        rt.manager.focused
                    }
                });
                if let Some(id) = target {
                    let h = id_to_hwnd(id);
                    let cls = get_window_class(h);
                    if !cls.starts_with("ObuntuTopBar") && !cls.starts_with("ObuntuDock") {
                        unsafe { PostMessageW(h, WM_CLOSE, 0, 0) };
                    }
                }
            }
            WmCommand::CloseWindow { hwnd } => {
                let h = id_to_hwnd(hwnd);
                if unsafe { IsWindow(h) != 0 } {
                    let cls = get_window_class(h);
                    if !cls.starts_with("ObuntuTopBar") && !cls.starts_with("ObuntuDock") {
                        unsafe { PostMessageW(h, WM_CLOSE, 0, 0) };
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
            WmCommand::SetLayout { mode } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.layout = mode;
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
                        let adj = adjust_for_dwm_frame(id_to_hwnd(id), r);
                        SetWindowPos(
                            id_to_hwnd(id),
                            std::ptr::null_mut(),
                            adj.x,
                            adj.y,
                            adj.width,
                            adj.height,
                            SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
                        );
                    }
                }
            }
            WmCommand::TogglePin { hwnd } => {
                let mut tm: Option<(u64, bool)> = None;
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let target = hwnd.or(rt.manager.focused);
                        if let Some(id) = target {
                            tm = Some((id, rt.manager.toggle_pin(id)));
                            need_apply = true;
                        }
                    }
                }
                if let Some((id, on)) = tm {
                    set_window_topmost(id_to_hwnd(id), on);
                }
            }
            WmCommand::FloatPin { hwnd } => {
                let mut tm: Option<(u64, bool)> = None;
                let mut float_rect: Option<(u64, Rect)> = None;
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let target = hwnd.or(rt.manager.focused);
                        if let Some(id) = target {
                            let pinned = rt.manager.toggle_float_pin(id);
                            tm = Some((id, pinned));
                            if pinned {
                                let wa = get_work_area_for_cfg(&rt.user_cfg);
                                let fw = (wa.width * 62 / 100).max(520);
                                let fh = (wa.height * 64 / 100).max(360);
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
                        let adj = adjust_for_dwm_frame(id_to_hwnd(id), r);
                        SetWindowPos(
                            id_to_hwnd(id),
                            std::ptr::null_mut(),
                            adj.x,
                            adj.y,
                            adj.width,
                            adj.height,
                            SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
                        );
                    }
                }
                if let Some((id, on)) = tm {
                    set_window_topmost(id_to_hwnd(id), on);
                }
            }
            WmCommand::SnapWindow { hwnd, zone } => {
                let mut snap_rect: Option<(u64, Rect)> = None;
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let target = hwnd.or(rt.manager.focused);
                        if let Some(id) = target {
                            let wa = get_work_area_for_cfg(&rt.user_cfg);
                            let g_out = if rt.manager.gaps_disabled { 0 } else { rt.manager.config.gaps_out };
                            let g_in = if rt.manager.gaps_disabled { 0 } else { rt.manager.config.gaps_in };
                            if let Some(r) = solve_snap_zone(&zone, wa, g_out, g_in) {
                                rt.manager.floating.insert(id);
                                snap_rect = Some((id, r));
                                need_apply = true;
                            }
                        }
                    }
                }
                if let Some((id, r)) = snap_rect {
                    unsafe {
                        let adj = adjust_for_dwm_frame(id_to_hwnd(id), r);
                        SetWindowPos(
                            id_to_hwnd(id),
                            std::ptr::null_mut(),
                            adj.x,
                            adj.y,
                            adj.width,
                            adj.height,
                            SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
                        );
                    }
                }
            }
            WmCommand::MoveFocus { direction } => {
                let dir = match direction.trim().to_ascii_lowercase().as_str() {
                    "l" | "left" => Some(Direction::Left),
                    "r" | "right" => Some(Direction::Right),
                    "u" | "up" => Some(Direction::Up),
                    "d" | "down" => Some(Direction::Down),
                    _ => None,
                };
                if let (Some(d), Some(lock)) = (dir, STATE.get()) {
                    if let Ok(mut rt) = lock.lock() {
                        if let Some(cur) = rt.manager.focused {
                            let wa = get_work_area_for_cfg(&rt.user_cfg);
                            let placements = rt.manager.solve_active(wa);
                            if let Some(next_id) = find_neighbor(&placements, cur, d) {
                                rt.manager.focused = Some(next_id);
                                focus_after = Some(next_id);
                                need_apply = true;
                            }
                        }
                    }
                }
            }
            WmCommand::SwapWindow { direction } => {
                let dir = match direction.trim().to_ascii_lowercase().as_str() {
                    "l" | "left" => Some(Direction::Left),
                    "r" | "right" => Some(Direction::Right),
                    "u" | "up" => Some(Direction::Up),
                    "d" | "down" => Some(Direction::Down),
                    _ => None,
                };
                if let (Some(d), Some(lock)) = (dir, STATE.get()) {
                    if let Ok(mut rt) = lock.lock() {
                        if let Some(cur) = rt.manager.focused {
                            let wa = get_work_area_for_hwnd(id_to_hwnd(cur), &rt.user_cfg);
                            let placements = rt.manager.solve_active(wa);
                            if let Some(next_id) = find_neighbor(&placements, cur, d) {
                                rt.manager.swap_windows(cur, next_id);
                                need_apply = true;
                            }
                        }
                    }
                }
            }
            WmCommand::MoveWindowToMonitor { hwnd, direction } => {
                let dir = match direction.trim().to_ascii_lowercase().as_str() {
                    "l" | "left" => Some(Direction::Left),
                    "r" | "right" => Some(Direction::Right),
                    "u" | "up" => Some(Direction::Up),
                    "d" | "down" => Some(Direction::Down),
                    _ => None,
                };
                let mut moved_rect: Option<(u64, Rect)> = None;
                if let (Some(d), Some(lock)) = (dir, STATE.get()) {
                    if let Ok(rt) = lock.lock() {
                        if let Some(id) = hwnd.or(rt.manager.focused) {
                            if let Some(r) = compute_monitor_move_rect(id, d, &rt.user_cfg) {
                                moved_rect = Some((id, r));
                                need_apply = true;
                            }
                        }
                    }
                }
                if let Some((id, r)) = moved_rect {
                    unsafe {
                        SetWindowPos(
                            id_to_hwnd(id),
                            std::ptr::null_mut(),
                            r.x,
                            r.y,
                            r.width,
                            r.height,
                            SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
                        );
                    }
                }
            }
            WmCommand::SetKeyCapture {
                enabled,
                timeout_secs,
            } => {
                if enabled {
                    let dur_ms = (timeout_secs.clamp(1, 30) as u64) * 1000;
                    KEY_CAPTURE_UNTIL_MS.store(now_unix_ms() + dur_ms, Ordering::SeqCst);
                } else {
                    KEY_CAPTURE_UNTIL_MS.store(0, Ordering::SeqCst);
                }
            }
            WmCommand::CycleNext { reverse } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if let Some(next_id) = rt.manager.cycle_focus(reverse) {
                            focus_after = Some(next_id);
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::ResizeActive { dx, dy } => {
                let mut resize_float: Option<(u64, Rect)> = None;
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if let Some(id) = rt.manager.focused {
                            if rt.manager.floating.contains(&id) {
                                let (x, y, w, h) = get_window_rect_tuple(id_to_hwnd(id));
                                resize_float = Some((
                                    id,
                                    Rect::new(x, y, (w + dx).max(240), (h + dy).max(160)),
                                ));
                            } else if dx != 0 {
                                let step = if dx > 0 { 5 } else { -5 };
                                rt.manager.resize_master(step);
                                need_apply = true;
                            }
                        }
                    }
                }
                if let Some((id, r)) = resize_float {
                    unsafe {
                        SetWindowPos(
                            id_to_hwnd(id),
                            std::ptr::null_mut(),
                            r.x,
                            r.y,
                            r.width,
                            r.height,
                            SWP_NOZORDER | SWP_ASYNCWINDOWPOS,
                        );
                    }
                }
            }
            WmCommand::ToggleSplit => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.toggle_split();
                        need_apply = true;
                    }
                }
            }
            WmCommand::ToggleGaps => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.toggle_gaps();
                        need_apply = true;
                    }
                }
            }
            WmCommand::ToggleAspectCenter => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.toggle_aspect_center();
                        need_apply = true;
                    }
                }
            }
            WmCommand::ToggleScratchpad => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.toggle_scratchpad();
                        focus_after = rt.manager.focused;
                        need_apply = true;
                    }
                }
            }
            WmCommand::SendToScratchpad { hwnd } => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        if let Some(id) = hwnd.or(rt.manager.focused) {
                            rt.manager.send_to_scratchpad(id);
                            need_apply = true;
                        }
                    }
                }
            }
            WmCommand::ReloadConfig => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        let cur_dir = default_state_root().join("current");
                        rt.theme = load_active_theme(Some(&cur_dir));
                        rt.user_cfg = WmUserConfig::load_or_create(&cur_dir);
                        rt.manager.config = rt.user_cfg.to_layout_config();
                        rt.refresh_monitors();
                        install_runtime_keymap(&rt.user_cfg);
                        need_apply = true;
                    }
                }
                invalidate_apply_cache();
                sync_global_titlebars();
                unsafe {
                    let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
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
                invalidate_apply_cache();
            }
            WmCommand::ToggleShowDesktop => {
                if let Some(lock) = STATE.get() {
                    if let Ok(mut rt) = lock.lock() {
                        rt.manager.show_desktop = !rt.manager.show_desktop;
                        SHOW_DESKTOP_TOGGLED_MS.store(now_unix_ms(), Ordering::Relaxed);
                        if !rt.manager.show_desktop {
                            focus_after = rt.manager.focused.or_else(|| {
                                rt.manager
                                    .workspaces
                                    .get(&rt.manager.active_workspace)
                                    .and_then(|v| v.last().copied())
                            });
                        }
                        need_apply = true;
                    }
                }
                invalidate_apply_cache();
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
    } else {
        signal_state_changed();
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
            let vk = if ws == 10 {
                b'0' as u32
            } else {
                b'0' as u32 + ws as u32
            };
            RegisterHotKey(hwnd, HK_WS_BASE + ws as i32, alt, vk);
            RegisterHotKey(hwnd, HK_MOVE_WS_BASE + ws as i32, alt_shift, vk);
        }
    }
}

/// Re-tiles only when a monitor or work area really moved: WM_SETTINGCHANGE is broadcast for many
/// unrelated settings.
fn handle_monitors_changed(display_changed: bool) {
    let Some(lock) = STATE.get() else { return };
    let moved = {
        let Ok(mut rt) = lock.lock() else { return };
        let before = rt.cached_monitors.clone();
        rt.refresh_monitors();
        rt.cached_monitors != before
    };
    if display_changed || moved {
        invalidate_apply_cache();
        apply_layout();
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_HOTKEY {
        handle_hotkey(wparam as i32);
        return 0;
    }
    if msg == WM_TIMER && wparam == TIMER_TITLE_NOTIFY {
        KillTimer(hwnd, TIMER_TITLE_NOTIFY);
        TITLE_PENDING.store(false, Ordering::Release);
        signal_state_changed();
        return 0;
    }
    if msg == WM_DISPLAYCHANGE || msg == WM_SETTINGCHANGE {
        // Broadcasts can be delivered while this thread waits inside a cross-process call with
        // STATE locked, so never lock here: hand over to the message loop.
        if msg == WM_DISPLAYCHANGE {
            DISPLAY_CHANGED.store(true, Ordering::Release);
        }
        if !MONITORS_PENDING.swap(true, Ordering::AcqRel) {
            PostThreadMessageW(GetCurrentThreadId(), WM_OBUNTU_MONITORS, 0, 0);
        }
        return 0;
    }
    if msg == WM_CLOSE {
        return 0; // hotkeys live on this window; the WM exits only through WmCommand::Exit
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub fn run() -> Result<(), String> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        // Elevate WM priority so hotkeys, focus switches, and tiling preempt 100%-CPU background builds!
        let _ = SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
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
    install_runtime_keymap(&user_cfg);
    let mut manager = WorkspaceManager::default();
    manager.config = user_cfg.to_layout_config();
    manager.layout = user_cfg.parsed_layout_mode();

    let cached_monitors = enumerate_monitor_work_areas(&user_cfg);
    STATE
        .set(Mutex::new(WmRuntime {
            manager,
            theme,
            user_cfg,
            borderless_ids: HashSet::new(),
            minimized_ids: Vec::new(),
            meta_cache: HashMap::new(),
            cached_monitors,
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

    // A never-shown top-level window, not HWND_MESSAGE: message-only windows do not receive the
    // WM_DISPLAYCHANGE / WM_SETTINGCHANGE broadcasts that keep `cached_monitors` correct.
    let msg_hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class_name.as_ptr(),
            class_name.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if msg_hwnd.is_null() {
        return Err("CreateWindowExW for WM message window failed".into());
    }

    MSG_HWND.store(hwnd_to_id(msg_hwnd), Ordering::Release);
    let state_ev_w = to_wide(obuntu_win_core::ipc::WM_STATE_EVENT_NAME);
    let state_ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, state_ev_w.as_ptr()) };
    if !state_ev.is_null() {
        STATE_EVENT.store(state_ev as usize as u64, Ordering::Release);
    }

    register_hotkeys(msg_hwnd);
    HOOK_UI_TID.store(ui_thread_id, Ordering::SeqCst);
    // Run WH_KEYBOARD_LL on a TIME_CRITICAL dedicated thread (<5us latency even at 100% CPU!)
    // and attach WH_MOUSE_LL strictly ON-DEMAND while Win is held (0 kernel mouse hook overhead at idle!).
    std::thread::spawn(|| unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        HOOK_THREAD_ID.store(GetCurrentThreadId(), Ordering::SeqCst);
        let hmod = GetModuleHandleW(std::ptr::null());
        let kb_hook: HHOOK =
            SetWindowsHookExW(WH_KEYBOARD_LL, Some(low_level_keyboard_proc), hmod, 0);
        let mut mouse_hook: HHOOK = std::ptr::null_mut();
        if !kb_hook.is_null() {
            let mut hmsg: MSG = std::mem::zeroed();
            while GetMessageW(&mut hmsg, std::ptr::null_mut(), 0, 0) > 0 {
                if hmsg.message == WM_OBUNTU_MOUSE_HOOK_ENABLE {
                    if mouse_hook.is_null() {
                        mouse_hook =
                            SetWindowsHookExW(WH_MOUSE_LL, Some(low_level_mouse_proc), hmod, 0);
                    }
                    continue;
                }
                if hmsg.message == WM_OBUNTU_MOUSE_HOOK_DISABLE {
                    if !mouse_hook.is_null() {
                        UnhookWindowsHookEx(mouse_hook);
                        mouse_hook = std::ptr::null_mut();
                    }
                    continue;
                }
                if hmsg.message == WM_QUIT {
                    break;
                }
                TranslateMessage(&hmsg);
                DispatchMessageW(&hmsg);
            }
            UnhookWindowsHookEx(kb_hook);
            if !mouse_hook.is_null() {
                UnhookWindowsHookEx(mouse_hook);
            }
        }
    });
    spawn_ipc_server();
    spawn_snap_preview_worker();

    // Enumerate currently open top-level windows & apply initial tiling.
    // ONLY rescue windows actually DWM-cloaked (`DWMWA_CLOAKED != 0`) from a prior Obuntu WM
    // workspace switch. Never blindly `SW_SHOW` uncloaked hidden (`Cloak == 0`) windows:
    // Electron/Chromium background-startup and tray apps (e.g. ChatGPT / OpenAI.Codex, Discord,
    // Slack) intentionally keep a hidden `Chrome_WidgetWin_1` window whose D3D/Chromium
    // compositor children are also hidden — forcing `SW_SHOW` on them opens a blank window!
    unsafe extern "system" fn rescue_hidden_cb(hwnd: HWND, _: LPARAM) -> BOOL {
        if !is_cloaked(hwnd) {
            return 1;
        }
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        if (style & WS_CAPTION) == 0 || (style & WS_CHILD) != 0 {
            return 1;
        }
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (ex & WS_EX_TOOLWINDOW) != 0 {
            return 1;
        }
        let mut cls_buf = [0u16; 128];
        let cl = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        let cls = String::from_utf16_lossy(&cls_buf[..cl.max(0) as usize]);
        if matches!(
            cls.as_str(),
            "MozillaWindowClass" | "Chrome_WidgetWin_1" | "Zed::Window" | "CASCADIA_HOSTING_WINDOW_CLASS"
        ) {
            let mut tbuf = [0u16; 128];
            if GetWindowTextW(hwnd, tbuf.as_mut_ptr(), tbuf.len() as i32) > 0 {
                set_window_cloaked(hwnd, false);
            }
        }
        1
    }
    unsafe {
        EnumWindows(Some(rescue_hidden_cb), 0);
        EnumWindows(Some(enum_windows_cb), 0);
    }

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
    // Trim initial startup working set so obuntu-win-wm idles near ~1 MB
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }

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
            REAPPLY_PENDING.store(false, Ordering::Release);
            apply_layout();
            continue;
        }
        if msg.message == WM_OBUNTU_MONITORS {
            MONITORS_PENDING.store(false, Ordering::Release);
            handle_monitors_changed(DISPLAY_CHANGED.swap(false, Ordering::AcqRel));
            continue;
        }
        if msg.message == WM_OBUNTU_IPC_WAKE {
            drain_pending_ipc_cmds();
            continue;
        }
        if msg.message == WM_OBUNTU_SUPER_HOTKEY {
            handle_hotkey(msg.wParam as i32);
            continue;
        }
        if msg.message == WM_OBUNTU_KEYMAP_ACTION {
            handle_keymap_action(msg.wParam as usize);
            continue;
        }
        if msg.message == WM_OBUNTU_SUPER_DRAG_START {
            let drag_id = msg.wParam as u64;
            if let Some(lock) = STATE.get() {
                if let Ok(mut rt) = lock.lock() {
                    if rt.manager.find_window_workspace(drag_id).is_some()
                        && !rt.manager.floating.contains(&drag_id)
                    {
                        rt.manager.floating.insert(drag_id);
                        drop(rt);
                        apply_layout();
                    }
                }
            }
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
        let htid = HOOK_THREAD_ID.load(Ordering::SeqCst);
        if htid != 0 {
            PostThreadMessageW(htid, WM_QUIT, 0, 0);
        }
        if !hook1.is_null() {
            UnhookWinEvent(hook1);
        }
        if !hook2.is_null() {
            UnhookWinEvent(hook2);
        }
        for id in [
            HK_TERM, HK_FILES, HK_PALETTE, HK_CLOSE_W, HK_CLOSE_Q, HK_FLOAT, HK_FLOAT_V,
            HK_FULLSCREEN, HK_LAYOUT, HK_DESKTOP, HK_RELOAD, HK_EXIT, HK_SCRATCH_TOGGLE,
            HK_SCRATCH_SEND, HK_MASTER_SHRINK, HK_MASTER_GROW, HK_PERF, HK_CLIPBOARD,
            HK_SWITCHER, HK_NOTES, HK_CHEATSHEET, HK_POWER, HK_BROWSER, HK_AI_PANEL, HK_AI_STOP,
            HK_BORDERLESS, HK_FOCUS_L, HK_FOCUS_R, HK_FOCUS_U, HK_FOCUS_D, HK_FOCUS_AL,
            HK_FOCUS_AR, HK_FOCUS_AU, HK_FOCUS_AD, HK_SWAP_L, HK_SWAP_R, HK_SWAP_U, HK_SWAP_D,
            HK_CAPTURE, HK_PRINT_REGION, HK_PRINT_FULL, HK_PRINT_WINDOW, HK_MINIMIZE,
            HK_RESTORE_MIN, HK_UPDATES,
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
