//! Native Win32/GDI+ Desktop Wallpaper Surface (`obuntu-win-shell.exe --wallpaper`).
//! Obuntu's `hyprpaper` twin for Explorer-Free Windows:
//! - Covers the full virtual desktop strictly at `HWND_BOTTOM` (`WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW`)
//! - Zero desktop icons, zero click stealing, <4 MB RAM, 0% CPU idle
//! - Renders the active theme's official Obuntu `wallpaper.jpg` (cover-fit cropped via `gdiplus.dll`)
//! - Holds no decoded bitmap at rest: DWM keeps the painted surface, a rare repaint decodes again
//! - Hot-reloads automatically (directory change notification, no polling) whenever `obuntu-win theme set <id>` updates `current/shell.json`

use obuntu_win_core::theme::{default_state_root, hex_to_colorref, load_active_theme, Theme};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, HWND, INVALID_HANDLE_VALUE, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateSolidBrush, DeleteDC,
    DeleteObject, EndPaint, FillRect, GetDC, InvalidateRect, ReleaseDC, SelectObject, HBITMAP,
    HDC, PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindCloseChangeNotification, FindFirstChangeNotificationW,
    FindNextChangeNotification, WriteFile, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{CreateMutexW, INFINITE};
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, HWINEVENTHOOK};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EVENT_SYSTEM_FOREGROUND, WINEVENT_OUTOFCONTEXT,
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetSystemMetrics, GetWindow,
    MsgWaitForMultipleObjectsEx, PeekMessageW, MWMO_INPUTAVAILABLE, PM_REMOVE, QS_ALLINPUT, WM_QUIT,
    KillTimer, LoadCursorW, PostQuitMessage, RegisterClassW, SetCursor, SetTimer, SetWindowPos,
    ShowWindow, TranslateMessage, GW_HWNDNEXT, HWND_BOTTOM, IDC_ARROW, MSG, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SW_SHOWNOACTIVATE, WINDOWPOS, WM_CLOSE, WM_DESTROY, WM_DISPLAYCHANGE,
    WM_ERASEBKGND,
    WM_MOUSEACTIVATE, WM_PAINT, WM_RBUTTONUP, WM_SETCURSOR, WM_TIMER, WM_WINDOWPOSCHANGING,
    WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP, WS_VISIBLE,
};

const TIMER_WALLPAPER_CHECK: usize = 81;
const TIMER_WALLPAPER_DEBOUNCE: usize = 82;
const TIMER_WALLPAPER_DROP: usize = 83;
const TIMER_WALLPAPER_ZORDER: usize = 84;
static WP_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
/// Safety net only: theme changes arrive through directory notifications.
const WALLPAPER_CHECK_MS: u32 = 60_000;
const MA_NOACTIVATE: isize = 3;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[repr(C)]
struct GdiplusStartupInput {
    gdiplus_version: u32,
    debug_event_callback: usize,
    suppress_background_thread: i32,
    suppress_external_codecs: i32,
}

struct WallpaperState {
    vw: i32,
    vh: i32,
    theme_id: String,
    theme: Theme,
    cached_bmp: isize,
}

static WP: OnceLock<Mutex<WallpaperState>> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn find_wallpaper_path(theme_id: &str) -> Option<PathBuf> {
    let state_wp = default_state_root().join("wallpapers");
    let prog_wp = PathBuf::from(r"C:\ProgramData\Obuntu\wallpapers");
    let cur_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let installed_wp = cur_dir.as_ref().map(|d| d.join(r"..\wallpapers"));
    let repo_wp = cur_dir
        .as_ref()
        .map(|d| d.join(r"..\..\windows\themes\wallpapers"));

    let names = [
        format!("{theme_id}.jpg"),
        format!("{theme_id}.png"),
        "obuntu-obsidian.jpg".to_string(),
    ];
    for dir in [Some(state_wp), installed_wp, Some(prog_wp), repo_wp]
        .into_iter()
        .flatten()
    {
        for n in &names {
            let p = dir.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

unsafe fn render_wallpaper_bitmap(path: &Path, vw: i32, vh: i32) -> HBITMAP {
    let gdiplus = LoadLibraryW(to_wide("gdiplus.dll").as_ptr());
    if gdiplus.is_null() {
        return std::ptr::null_mut();
    }
    type StartupFn = unsafe extern "system" fn(*mut usize, *const GdiplusStartupInput, *mut core::ffi::c_void) -> i32;
    type ShutdownFn = unsafe extern "system" fn(usize);
    type LoadImgFn = unsafe extern "system" fn(*const u16, *mut *mut core::ffi::c_void) -> i32;
    type DisposeImgFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
    type GetDimFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut u32) -> i32;
    type CreateFromHdcFn = unsafe extern "system" fn(HDC, *mut *mut core::ffi::c_void) -> i32;
    type DeleteGfxFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
    type SetInterpFn = unsafe extern "system" fn(*mut core::ffi::c_void, i32) -> i32;
    type DrawImgRectFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut core::ffi::c_void, i32, i32, i32, i32) -> i32;

    let Some(startup) = GetProcAddress(gdiplus, b"GdiplusStartup\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(shutdown) = GetProcAddress(gdiplus, b"GdiplusShutdown\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(load_img) = GetProcAddress(gdiplus, b"GdipLoadImageFromFile\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(dispose_img) = GetProcAddress(gdiplus, b"GdipDisposeImage\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(get_w) = GetProcAddress(gdiplus, b"GdipGetImageWidth\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(get_h) = GetProcAddress(gdiplus, b"GdipGetImageHeight\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(from_hdc) = GetProcAddress(gdiplus, b"GdipCreateFromHDC\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(del_gfx) = GetProcAddress(gdiplus, b"GdipDeleteGraphics\0".as_ptr()) else { return std::ptr::null_mut(); };
    let Some(draw_img) = GetProcAddress(gdiplus, b"GdipDrawImageRectI\0".as_ptr()) else { return std::ptr::null_mut(); };
    let set_interp = GetProcAddress(gdiplus, b"GdipSetInterpolationMode\0".as_ptr());

    let startup: StartupFn = std::mem::transmute(startup);
    let shutdown: ShutdownFn = std::mem::transmute(shutdown);
    let load_img: LoadImgFn = std::mem::transmute(load_img);
    let dispose_img: DisposeImgFn = std::mem::transmute(dispose_img);
    let get_w: GetDimFn = std::mem::transmute(get_w);
    let get_h: GetDimFn = std::mem::transmute(get_h);
    let from_hdc: CreateFromHdcFn = std::mem::transmute(from_hdc);
    let del_gfx: DeleteGfxFn = std::mem::transmute(del_gfx);
    let draw_img: DrawImgRectFn = std::mem::transmute(draw_img);

    let input = GdiplusStartupInput {
        gdiplus_version: 1,
        debug_event_callback: 0,
        suppress_background_thread: 0,
        suppress_external_codecs: 0,
    };
    let mut token = 0usize;
    if startup(&mut token, &input, std::ptr::null_mut()) != 0 {
        return std::ptr::null_mut();
    }

    let mut img: *mut core::ffi::c_void = std::ptr::null_mut();
    let pw = to_wide(&path.display().to_string());
    let mut out_bmp: HBITMAP = std::ptr::null_mut();
    if load_img(pw.as_ptr(), &mut img) == 0 && !img.is_null() {
        let mut iw = 0u32;
        let mut ih = 0u32;
        get_w(img, &mut iw);
        get_h(img, &mut ih);
        if iw > 0 && ih > 0 {
            // Cover-fit calculation (like hyprpaper / CSS object-fit: cover)
            let scale = (vw as f64 / iw as f64).max(vh as f64 / ih as f64);
            let dw = (iw as f64 * scale).round() as i32;
            let dh = (ih as f64 * scale).round() as i32;
            let dx = (vw - dw) / 2;
            let dy = (vh - dh) / 2;

            let hdc_screen = GetDC(std::ptr::null_mut());
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            out_bmp = CreateCompatibleBitmap(hdc_screen, vw, vh);
            let old = SelectObject(hdc_mem, out_bmp as _);

            let mut gfx: *mut core::ffi::c_void = std::ptr::null_mut();
            if from_hdc(hdc_mem, &mut gfx) == 0 && !gfx.is_null() {
                if let Some(si) = set_interp {
                    let si: SetInterpFn = std::mem::transmute(si);
                    si(gfx, 7); // InterpolationModeHighQualityBicubic
                }
                draw_img(gfx, img, dx, dy, dw, dh);
                del_gfx(gfx);
            }
            SelectObject(hdc_mem, old);
            DeleteDC(hdc_mem);
            ReleaseDC(std::ptr::null_mut(), hdc_screen);
        }
        dispose_img(img);
    }
    shutdown(token);
    FreeLibrary(gdiplus);
    out_bmp
}

fn reload_cached_wallpaper(st: &mut WallpaperState) {
    if st.cached_bmp != 0 {
        unsafe { DeleteObject(st.cached_bmp as _) };
        st.cached_bmp = 0;
    }
    if let Some(p) = find_wallpaper_path(&st.theme_id) {
        let bmp = unsafe { render_wallpaper_bitmap(&p, st.vw, st.vh) };
        st.cached_bmp = bmp as isize;
    }
}

/// Something else can be sent to the bottom of the stack (Alt+Esc) and end up behind the wallpaper.
/// That always changes the foreground window, so re-check shortly after each such change.
unsafe extern "system" fn foreground_cb(
    _hook: HWINEVENTHOOK,
    _event: u32,
    _hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _thread: u32,
    _time: u32,
) {
    let hwnd = WP_HWND.load(std::sync::atomic::Ordering::Relaxed) as HWND;
    if !hwnd.is_null() {
        SetTimer(hwnd, TIMER_WALLPAPER_ZORDER, 200, None);
    }
}

unsafe fn keep_at_bottom(hwnd: HWND) {
    if !GetWindow(hwnd, GW_HWNDNEXT).is_null() {
        SetWindowPos(
            hwnd,
            HWND_BOTTOM,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

unsafe extern "system" fn wp_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLOSE => 0, // Close-protected like Top Bar & Dock
        WM_MOUSEACTIVATE => MA_NOACTIVATE,
        WM_WINDOWPOSCHANGING => {
            if lparam != 0 {
                let wp = &mut *(lparam as *mut WINDOWPOS);
                wp.hwndInsertAfter = HWND_BOTTOM;
                wp.flags |= SWP_NOACTIVATE;
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_TIMER => {
            if wparam == TIMER_WALLPAPER_DROP {
                KillTimer(hwnd, TIMER_WALLPAPER_DROP);
                if let Some(lock) = WP.get() {
                    if let Ok(mut st) = lock.lock() {
                        if st.cached_bmp != 0 {
                            DeleteObject(st.cached_bmp as _);
                            st.cached_bmp = 0;
                        }
                    }
                }
                return 0;
            }
            if wparam == TIMER_WALLPAPER_ZORDER {
                KillTimer(hwnd, TIMER_WALLPAPER_ZORDER);
                keep_at_bottom(hwnd);
                return 0;
            }
            if wparam == TIMER_WALLPAPER_DEBOUNCE {
                KillTimer(hwnd, TIMER_WALLPAPER_DEBOUNCE);
            }
            if wparam == TIMER_WALLPAPER_CHECK || wparam == TIMER_WALLPAPER_DEBOUNCE {
                let cur_dir = default_state_root().join("current");
                let cur = load_active_theme(Some(&cur_dir));
                let mut changed = false;
                if let Some(lock) = WP.get() {
                    if let Ok(mut st) = lock.lock() {
                        if st.theme_id != cur.id {
                            st.theme_id = cur.id.clone();
                            st.theme = cur;
                            reload_cached_wallpaper(&mut st);
                            changed = true;
                        }
                    }
                }
                if changed {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                keep_at_bottom(hwnd);
            }
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if let Some(lock) = WP.get() {
                if let Ok(mut st) = lock.lock() {
                    if st.cached_bmp == 0 {
                        reload_cached_wallpaper(&mut st);
                    }
                    if st.cached_bmp != 0 {
                        let mem = CreateCompatibleDC(hdc);
                        let old = SelectObject(mem, st.cached_bmp as _);
                        BitBlt(hdc, 0, 0, st.vw, st.vh, mem, 0, 0, SRCCOPY);
                        SelectObject(mem, old);
                        DeleteDC(mem);
                    } else {
                        let rc = RECT { left: 0, top: 0, right: st.vw, bottom: st.vh };
                        let br = CreateSolidBrush(hex_to_colorref(&st.theme.colors.bg));
                        FillRect(hdc, &rc, br);
                        DeleteObject(br as _);
                    }
                }
            }
            EndPaint(hwnd, &ps);
            // Free the full-screen bitmap once repaints have settled
            SetTimer(hwnd, TIMER_WALLPAPER_DROP, 10_000, None);
            0
        }
        WM_SETCURSOR => {
            // Always show a crisp normal arrow cursor on the empty desktop (never inherit a stuck loading/app-starting cursor!)
            SetCursor(LoadCursorW(std::ptr::null_mut(), IDC_ARROW));
            1
        }
        WM_RBUTTONUP => {
            // 0ms direct named-pipe call to open Obuntu's real DesktopMenu.qml right at the cursor (zero subprocess!)
            let pipe_w = to_wide(r"\\.\pipe\obuntu-qs-ipc");
            let h = CreateFileW(
                pipe_w.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            let mut sent = false;
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let msg_bytes = b"{\"target\":\"shell\",\"fn\":\"desktopMenu\",\"args\":[\"cursor\"]}\n";
                let mut written = 0u32;
                sent = WriteFile(
                    h,
                    msg_bytes.as_ptr(),
                    msg_bytes.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                ) != 0;
                CloseHandle(h);
            }
            if !sent {
                let bin = default_state_root().join("bin");
                let qs = bin.join("qs.exe");
                if qs.is_file() {
                    let _ = Command::new(qs)
                        .args(["ipc", "call", "shell", "desktopMenu", "cursor"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn();
                }
            }
            0
        }
        WM_DISPLAYCHANGE => {
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
            if let Some(lock) = WP.get() {
                if let Ok(mut st) = lock.lock() {
                    if st.vw != vw || st.vh != vh {
                        st.vw = vw;
                        st.vh = vh;
                        reload_cached_wallpaper(&mut st);
                    }
                }
            }
            SetWindowPos(hwnd, HWND_BOTTOM, vx, vy, vw, vh, SWP_NOACTIVATE);
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_WALLPAPER_CHECK);
            if let Some(lock) = WP.get() {
                if let Ok(mut st) = lock.lock() {
                    if st.cached_bmp != 0 {
                        DeleteObject(st.cached_bmp as _);
                        st.cached_bmp = 0;
                    }
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_wallpaper() -> Result<(), String> {
    let mname = to_wide("Local\\ObuntuWinWallpaperSingleton");
    let _guard = unsafe { CreateMutexW(std::ptr::null(), 1, mname.as_ptr()) };
    if unsafe { windows_sys::Win32::Foundation::GetLastError() }
        == windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS
    {
        return Ok(());
    }

    let cur_dir = default_state_root().join("current");
    let theme = load_active_theme(Some(&cur_dir));
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

        let mut st = WallpaperState {
            vw,
            vh,
            theme_id: theme.id.clone(),
            theme,
            cached_bmp: 0,
        };
        reload_cached_wallpaper(&mut st);
        let _ = WP.set(Mutex::new(st));

        let class_name = to_wide("ObuntuWallpaperClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wp_wnd_proc),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            lpszClassName: class_name.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            to_wide("Obuntu Wallpaper").as_ptr(),
            WS_POPUP | WS_VISIBLE,
            vx,
            vy,
            vw,
            vh,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW for ObuntuWallpaperClass failed".into());
        }
        SetWindowPos(
            hwnd,
            HWND_BOTTOM,
            vx,
            vy,
            vw,
            vh,
            SWP_NOACTIVATE,
        );
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        SetTimer(hwnd, TIMER_WALLPAPER_CHECK, WALLPAPER_CHECK_MS, None);
        // Trim initial wallpaper decode scratch pages so idle WS stays lean
        let _ = windows_sys::Win32::System::Threading::SetProcessWorkingSetSize(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            usize::MAX,
            usize::MAX,
        );

        let mut msg: MSG = std::mem::zeroed();
        WP_HWND.store(hwnd as isize, std::sync::atomic::Ordering::Relaxed);
        SetWinEventHook(
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_FOREGROUND,
            std::ptr::null_mut(),
            Some(foreground_cb),
            0,
            0,
            WINEVENT_OUTOFCONTEXT,
        );

        let mut watches: Vec<HANDLE> = Vec::new();
        for dir in [cur_dir, obuntu_win_core::obuntu_config::obuntu_current_dir()] {
            let h = FindFirstChangeNotificationW(
                to_wide(&dir.display().to_string()).as_ptr(),
                0,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
            );
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                watches.push(h);
            }
        }
        'run: loop {
            let r = MsgWaitForMultipleObjectsEx(
                watches.len() as u32,
                watches.as_ptr(),
                INFINITE,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            );
            if r == WAIT_FAILED {
                // Never spin on a bad handle: the periodic check still covers theme changes
                watches.clear();
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            let idx = r.wrapping_sub(WAIT_OBJECT_0) as usize;
            if idx < watches.len() {
                SetTimer(hwnd, TIMER_WALLPAPER_DEBOUNCE, 150, None);
                if FindNextChangeNotification(watches[idx]) == 0 {
                    // Directory went away: the periodic check still covers it
                    FindCloseChangeNotification(watches.remove(idx));
                }
            }
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    break 'run;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    Ok(())
}
