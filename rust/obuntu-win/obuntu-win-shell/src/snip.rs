//! Native Win32/GDI Fullscreen Region Snipping Overlay (`obuntu-win-shell.exe --snip`).
//! Matches Obuntu Linux's `Print` (`obuntu-capture region`):
//! - Freezes the full virtual screen immediately before showing the overlay
//! - Click & drag to select a region (100% brightness inside selection, dimmed outside, obsidian accent border + WxH pill)
//! - Single click (<6px drag) captures the full screen
//! - Copies cropped `CF_DIB` directly to Windows clipboard (instant Ctrl+V) AND saves `%USERPROFILE%\Pictures\Screenshots\obuntu-<ts>.bmp`
//! - Esc or Right-Click cancels cleanly with zero side effects.

use obuntu_win_core::theme::{default_state_root, hex_to_colorref, load_active_theme, Theme};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateDIBSection, CreateFontW,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect, GetDC,
    GetDIBits, InvalidateRect, ReleaseDC, SelectObject, SetBkMode, SetTextColor, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, DT_CENTER, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER,
    HBITMAP, HFONT, PAINTSTRUCT, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetSystemMetrics, LoadCursorW, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, ShowWindow, TranslateMessage, IDC_CROSS, MSG, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOW, WM_DESTROY, WM_ERASEBKGND,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_PAINT, WM_RBUTTONDOWN, WNDCLASSW,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};

struct SnipState {
    vw: i32,
    vh: i32,
    full_bmp: isize,
    dim_bmp: isize,
    dragging: bool,
    start_x: i32,
    start_y: i32,
    cur_x: i32,
    cur_y: i32,
    theme: Theme,
    save_file: bool,
}

static SNIP: OnceLock<Mutex<SnipState>> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn make_font(height: i32, bold: bool) -> HFONT {
    let face = to_wide("Segoe UI");
    unsafe {
        CreateFontW(
            -height,
            0,
            0,
            0,
            if bold { 650 } else { 400 },
            0,
            0,
            0,
            0,
            0,
            0,
            5,
            0,
            face.as_ptr(),
        )
    }
}

fn default_screenshot_path() -> Option<PathBuf> {
    let home = std::env::var("USERPROFILE").ok()?;
    let dir = PathBuf::from(home).join("Pictures").join("Screenshots");
    let _ = std::fs::create_dir_all(&dir);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some(dir.join(format!("obuntu-{ts}.bmp")))
}

unsafe fn copy_and_save_crop(full_bmp: HBITMAP, x: i32, y: i32, w: i32, h: i32, save_file: bool) {
    const CF_DIB: u32 = 8;
    if w <= 0 || h <= 0 {
        return;
    }
    let hdc_screen = GetDC(std::ptr::null_mut());
    if hdc_screen.is_null() {
        return;
    }
    let hdc_src = CreateCompatibleDC(hdc_screen);
    let old_src = SelectObject(hdc_src, full_bmp as _);

    let hdc_dst = CreateCompatibleDC(hdc_screen);
    let crop_bmp = CreateCompatibleBitmap(hdc_screen, w, h);
    let old_dst = SelectObject(hdc_dst, crop_bmp as _);
    BitBlt(hdc_dst, 0, 0, w, h, hdc_src, x, y, SRCCOPY);
    SelectObject(hdc_dst, old_dst);
    SelectObject(hdc_src, old_src);

    let stride = ((w as usize * 3 + 3) & !3) as usize;
    let pixel_bytes = stride * h as usize;
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 24;
    bi.bmiHeader.biCompression = BI_RGB;
    bi.bmiHeader.biSizeImage = pixel_bytes as u32;

    let mut pixels = vec![0u8; pixel_bytes];
    let rows = GetDIBits(
        hdc_dst,
        crop_bmp,
        0,
        h as u32,
        pixels.as_mut_ptr() as *mut _,
        &mut bi,
        DIB_RGB_COLORS,
    );

    DeleteObject(crop_bmp as _);
    DeleteDC(hdc_dst);
    DeleteDC(hdc_src);
    ReleaseDC(std::ptr::null_mut(), hdc_screen);

    if rows == 0 {
        return;
    }

    let hdr_size = std::mem::size_of::<BITMAPINFOHEADER>();
    let dib_size = hdr_size + pixel_bytes;
    if OpenClipboard(std::ptr::null_mut()) != 0 {
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, dib_size);
        if !hmem.is_null() {
            let dst = GlobalLock(hmem) as *mut u8;
            if !dst.is_null() {
                std::ptr::copy_nonoverlapping(
                    &bi.bmiHeader as *const BITMAPINFOHEADER as *const u8,
                    dst,
                    hdr_size,
                );
                std::ptr::copy_nonoverlapping(pixels.as_ptr(), dst.add(hdr_size), pixel_bytes);
                GlobalUnlock(hmem);
                SetClipboardData(CF_DIB, hmem);
            }
        }
        CloseClipboard();
    }

    if save_file {
        if let Some(out_path) = default_screenshot_path() {
            let file_size = (14 + dib_size) as u32;
            let pixel_offset = (14 + hdr_size) as u32;
            let mut file_buf = Vec::with_capacity(file_size as usize);
            file_buf.extend_from_slice(b"BM");
            file_buf.extend_from_slice(&file_size.to_le_bytes());
            file_buf.extend_from_slice(&0u32.to_le_bytes());
            file_buf.extend_from_slice(&pixel_offset.to_le_bytes());
            let hdr_bytes = std::slice::from_raw_parts(
                &bi.bmiHeader as *const BITMAPINFOHEADER as *const u8,
                hdr_size,
            );
            file_buf.extend_from_slice(hdr_bytes);
            file_buf.extend_from_slice(&pixels);
            let _ = std::fs::write(out_path, &file_buf);
        }
    }
}

unsafe fn create_dimmed_copy(full_bmp: HBITMAP, w: i32, h: i32) -> HBITMAP {
    let hdc_screen = GetDC(std::ptr::null_mut());
    let hdc = CreateCompatibleDC(hdc_screen);
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    let mut bits_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let dim_bmp = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &mut bits_ptr, std::ptr::null_mut(), 0);
    if !dim_bmp.is_null() && !bits_ptr.is_null() {
        let mut src_bi = bi;
        let len = (w as usize) * (h as usize) * 4;
        let slice = std::slice::from_raw_parts_mut(bits_ptr as *mut u8, len);
        GetDIBits(
            hdc,
            full_bmp,
            0,
            h as u32,
            slice.as_mut_ptr() as *mut _,
            &mut src_bi,
            DIB_RGB_COLORS,
        );
        // Darken every pixel to ~45% brightness (obsidian dim veil)
        for px in slice.chunks_exact_mut(4) {
            px[0] = ((px[0] as u16 * 45) / 100) as u8;
            px[1] = ((px[1] as u16 * 45) / 100) as u8;
            px[2] = ((px[2] as u16 * 45) / 100) as u8;
        }
    }
    DeleteDC(hdc);
    ReleaseDC(std::ptr::null_mut(), hdc_screen);
    dim_bmp
}

unsafe extern "system" fn snip_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_KEYDOWN => {
            if wparam as u32 == 0x1B {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_RBUTTONDOWN => {
            DestroyWindow(hwnd);
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            if let Some(lock) = SNIP.get() {
                if let Ok(mut st) = lock.lock() {
                    st.dragging = true;
                    st.start_x = x;
                    st.start_y = y;
                    st.cur_x = x;
                    st.cur_y = y;
                }
            }
            SetCapture(hwnd);
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_MOUSEMOVE => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut repaint = false;
            if let Some(lock) = SNIP.get() {
                if let Ok(mut st) = lock.lock() {
                    if st.dragging {
                        st.cur_x = x;
                        st.cur_y = y;
                        repaint = true;
                    }
                }
            }
            if repaint {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_LBUTTONUP => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let crop = if let Some(lock) = SNIP.get() {
                if let Ok(mut st) = lock.lock() {
                    st.dragging = false;
                    let x0 = st.start_x.min(x).clamp(0, st.vw);
                    let y0 = st.start_y.min(y).clamp(0, st.vh);
                    let x1 = st.start_x.max(x).clamp(0, st.vw);
                    let y1 = st.start_y.max(y).clamp(0, st.vh);
                    let cw = x1 - x0;
                    let ch = y1 - y0;
                    if cw >= 6 && ch >= 6 {
                        Some((st.full_bmp as HBITMAP, x0, y0, cw, ch, st.save_file))
                    } else {
                        // Tiny click -> capture full screen cleanly
                        Some((st.full_bmp as HBITMAP, 0, 0, st.vw, st.vh, st.save_file))
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((bmp, cx, cy, cw, ch, save)) = crop {
                copy_and_save_crop(bmp, cx, cy, cw, ch, save);
            }
            DestroyWindow(hwnd);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let real_hdc = BeginPaint(hwnd, &mut ps);
            if let Some(lock) = SNIP.get() {
                if let Ok(st) = lock.lock() {
                    let hdc = CreateCompatibleDC(real_hdc);
                    let buf_bmp = CreateCompatibleBitmap(real_hdc, st.vw, st.vh);
                    let old_buf = SelectObject(hdc, buf_bmp as _);

                    // 1. Paint dimmed frozen desktop background
                    let hdc_dim = CreateCompatibleDC(real_hdc);
                    let old_dim = SelectObject(hdc_dim, st.dim_bmp as _);
                    BitBlt(hdc, 0, 0, st.vw, st.vh, hdc_dim, 0, 0, SRCCOPY);
                    SelectObject(hdc_dim, old_dim);
                    DeleteDC(hdc_dim);

                    let accent_br = CreateSolidBrush(hex_to_colorref(&st.theme.colors.accent));
                    let pill_bg = CreateSolidBrush(hex_to_colorref(&st.theme.colors.bg));
                    let f_pill = make_font(13, true);
                    SetBkMode(hdc, TRANSPARENT as i32);

                    // 2. If dragging, reveal bright 100% original pixels inside selection + 2px accent border + WxH badge
                    if st.dragging {
                        let x0 = st.start_x.min(st.cur_x).clamp(0, st.vw);
                        let y0 = st.start_y.min(st.cur_y).clamp(0, st.vh);
                        let x1 = st.start_x.max(st.cur_x).clamp(0, st.vw);
                        let y1 = st.start_y.max(st.cur_y).clamp(0, st.vh);
                        let cw = x1 - x0;
                        let ch = y1 - y0;
                        if cw > 1 && ch > 1 {
                            let hdc_full = CreateCompatibleDC(real_hdc);
                            let old_full = SelectObject(hdc_full, st.full_bmp as _);
                            BitBlt(hdc, x0, y0, cw, ch, hdc_full, x0, y0, SRCCOPY);
                            SelectObject(hdc_full, old_full);
                            DeleteDC(hdc_full);

                            let r1 = RECT { left: x0, top: y0, right: x1, bottom: y1 };
                            let r2 = RECT { left: x0 - 1, top: y0 - 1, right: x1 + 1, bottom: y1 + 1 };
                            FrameRect(hdc, &r1, accent_br);
                            FrameRect(hdc, &r2, accent_br);

                            // Live W x H pill
                            let by = if y0 > 30 { y0 - 26 } else { y1 + 6 };
                            let badge = RECT { left: x0, top: by, right: (x0 + 116).min(st.vw - 8), bottom: by + 22 };
                            FillRect(hdc, &badge, pill_bg);
                            FrameRect(hdc, &badge, accent_br);
                            SelectObject(hdc, f_pill as _);
                            SetTextColor(hdc, hex_to_colorref(&st.theme.colors.accent2));
                            let txt = to_wide(&format!("{cw} × {ch}"));
                            let mut brc = badge;
                            DrawTextW(hdc, txt.as_ptr(), -1, &mut brc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                        }
                    } else {
                        // Top hint pill before drag begins
                        let pw = 460;
                        let px = (st.vw - pw) / 2;
                        let pill = RECT { left: px, top: 34, right: px + pw, bottom: 62 };
                        FillRect(hdc, &pill, pill_bg);
                        FrameRect(hdc, &pill, accent_br);
                        SelectObject(hdc, f_pill as _);
                        SetTextColor(hdc, hex_to_colorref(&st.theme.colors.fg));
                        let hint = to_wide("Obuntu Capture  •  Drag Region  •  Click = Full Screen  •  Esc = Cancel");
                        let mut hrc = pill;
                        DrawTextW(hdc, hint.as_ptr(), -1, &mut hrc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    }

                    DeleteObject(f_pill as _);
                    DeleteObject(accent_br as _);
                    DeleteObject(pill_bg as _);

                    BitBlt(real_hdc, 0, 0, st.vw, st.vh, hdc, 0, 0, SRCCOPY);
                    SelectObject(hdc, old_buf);
                    DeleteObject(buf_bmp as _);
                    DeleteDC(hdc);
                }
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_DESTROY => {
            if let Some(lock) = SNIP.get() {
                if let Ok(st) = lock.lock() {
                    if st.full_bmp != 0 {
                        DeleteObject(st.full_bmp as _);
                    }
                    if st.dim_bmp != 0 {
                        DeleteObject(st.dim_bmp as _);
                    }
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_snip_overlay(save_file: bool) -> Result<(), String> {
    let cur_dir = default_state_root().join("current");
    let theme = load_active_theme(Some(&cur_dir));
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);

        // Freeze full virtual screen BEFORE creating overlay window
        let hdc_screen = GetDC(std::ptr::null_mut());
        if hdc_screen.is_null() {
            return Err("GetDC(NULL) failed".into());
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        let full_bmp = CreateCompatibleBitmap(hdc_screen, vw, vh);
        let old = SelectObject(hdc_mem, full_bmp as _);
        BitBlt(hdc_mem, 0, 0, vw, vh, hdc_screen, vx, vy, SRCCOPY);
        SelectObject(hdc_mem, old);
        DeleteDC(hdc_mem);
        ReleaseDC(std::ptr::null_mut(), hdc_screen);

        let dim_bmp = create_dimmed_copy(full_bmp, vw, vh);

        let _ = SNIP.set(Mutex::new(SnipState {
            vw,
            vh,
            full_bmp: full_bmp as isize,
            dim_bmp: dim_bmp as isize,
            dragging: false,
            start_x: 0,
            start_y: 0,
            cur_x: 0,
            cur_y: 0,
            theme,
            save_file,
        }));

        let class_name = to_wide("ObuntuSnipOverlayClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(snip_wnd_proc),
            lpszClassName: class_name.as_ptr(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_CROSS),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            to_wide("Obuntu Capture").as_ptr(),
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
            return Err("CreateWindowExW for ObuntuSnipOverlayClass failed".into());
        }
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
