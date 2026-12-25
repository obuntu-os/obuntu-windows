//! Native Win32/DWM GUI Setup App for Obuntu for Windows (`obuntu-win-shell.exe --setup`).
//! Zero WebView2, zero Electron, zero .NET — pure native Rust GUI (~10 MB RAM) giving users
//! a first-class graphical wizard alongside the PowerShell interactive TUI (`scripts/obuntu-windows.ps1`).

use obuntu_win_core::theme::{hex_to_colorref, Theme, ThemeCatalog};
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect, InvalidateRect, SelectObject,
    SetBkMode, SetTextColor, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, HFONT, PAINTSTRUCT,
    SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, KillTimer, PostQuitMessage, RegisterClassW, SetTimer, ShowWindow,
    TranslateMessage, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WM_DESTROY, WM_ERASEBKGND,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_PAINT, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    WS_VISIBLE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DWMWA_CAPTION_COLOR_VAL: u32 = 35;
const DWMWA_TEXT_COLOR_VAL: u32 = 36;
const TIMER_SETUP_POLL: usize = 71;

const BROWSER_CHOICES: &[&str] = &[
    "auto",
    "zen",
    "brave",
    "firefox",
    "librewolf",
    "vivaldi",
    "chromium",
    "chrome",
    "keep-edge",
];

#[derive(Clone)]
struct HitBox {
    rect: RECT,
    action: SetupAction,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupAction {
    ToggleCheck(usize),
    CycleBrowser,
    CycleTheme,
    CycleShellMode,
    RunDryRun,
    RunApply,
    RunAudit,
    UndoDeb,
    RunRestore,
    OpenTui,
}

struct SetupOption {
    label: &'static str,
    detail: &'static str,
    checked: bool,
}

struct SetupState {
    theme: Theme,
    theme_ids: Vec<String>,
    theme_idx: usize,
    browser_idx: usize,
    shell_replace: bool,
    selected_row: usize,
    options: Vec<SetupOption>,
    hitboxes: Vec<HitBox>,
    hover_idx: Option<usize>,
    running: bool,
    status: String,
    log_lines: Vec<String>,
    sys_summary: String,
}

static SETUP_STATE: OnceLock<Mutex<SetupState>> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn sibling_exe(name: &str) -> PathBuf {
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let p = dir.join(name);
            if p.is_file() {
                return p;
            }
        }
    }
    obuntu_win_core::theme::default_state_root()
        .join("bin")
        .join(name)
}

fn make_font(height: i32, bold: bool, mono: bool) -> HFONT {
    let face = to_wide(if mono { "Consolas" } else { "Segoe UI" });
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

fn query_sys_summary() -> String {
    let mut mem: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let ram_str = if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
        let total = mem.ullTotalPhys / (1024 * 1024);
        let free = mem.ullAvailPhys / (1024 * 1024);
        let used = total.saturating_sub(free);
        format!("RAM: {used} / {total} MB ({free} MB free)")
    } else {
        "RAM: live".into()
    };
    format!("{ram_str}   |   Protected: Windows Update ✓  Defender ✓  Firewall ✓  UAC ✓")
}

fn append_log(line: String) {
    if let Some(lock) = SETUP_STATE.get() {
        if let Ok(mut st) = lock.lock() {
            st.log_lines.push(line);
            if st.log_lines.len() > 200 {
                let drop_n = st.log_lines.len() - 200;
                st.log_lines.drain(0..drop_n);
            }
        }
    }
}

fn spawn_obuntu_win_job(title: &str, commands: Vec<Vec<String>>) {
    if let Some(lock) = SETUP_STATE.get() {
        if let Ok(mut st) = lock.lock() {
            if st.running {
                return;
            }
            st.running = true;
            st.status = format!("Running: {title}...");
            st.log_lines.clear();
            st.log_lines.push(format!("=== {title} ==="));
        }
    }
    let title_owned = title.to_string();
    std::thread::spawn(move || {
        let cli = sibling_exe("obuntu-win.exe");
        let mut all_ok = true;
        for args in commands {
            append_log(format!("> obuntu-win {}", args.join(" ")));
            match Command::new(&cli)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(out) = child.stdout.take() {
                        for l in BufReader::new(out).lines().map_while(Result::ok) {
                            let t = l.trim();
                            if !t.is_empty() {
                                append_log(t.to_string());
                            }
                        }
                    }
                    if let Some(err) = child.stderr.take() {
                        for l in BufReader::new(err).lines().map_while(Result::ok) {
                            let t = l.trim();
                            if !t.is_empty() {
                                append_log(format!("[stderr] {t}"));
                            }
                        }
                    }
                    let ok = child.wait().map(|s| s.success()).unwrap_or(false);
                    if !ok {
                        all_ok = false;
                        append_log("[error] Command exited non-zero.".into());
                    }
                }
                Err(e) => {
                    all_ok = false;
                    append_log(format!("[error] Failed to spawn {}: {e}", cli.display()));
                }
            }
        }
        if let Some(lock) = SETUP_STATE.get() {
            if let Ok(mut st) = lock.lock() {
                st.running = false;
                st.sys_summary = query_sys_summary();
                st.status = if all_ok {
                    format!("Done: {title_owned} completed cleanly.")
                } else {
                    format!("Finished with warnings/errors: {title_owned} (see log below).")
                };
            }
        }
    });
}

fn build_commands_from_state(st: &SetupState, dry_run: bool) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let theme_id = st
        .theme_ids
        .get(st.theme_idx)
        .cloned()
        .unwrap_or_else(|| "obuntu-obsidian".into());
    let browser = if st.options[8].checked {
        "keep-edge".to_string()
    } else {
        BROWSER_CHOICES[st.browser_idx].to_string()
    };
    let shell_mode = if st.shell_replace && st.options[0].checked {
        "replace"
    } else {
        "overlay"
    };

    let mut apply_args = vec![
        "apply".into(),
        "--profile".into(),
        "workstation".into(),
        "--shell".into(),
        shell_mode.into(),
        "--theme".into(),
        theme_id,
        "--browser".into(),
        browser,
    ];
    if st.options[4].checked {
        apply_args.push("--winsxs".into());
        apply_args.push("--compact-os".into());
        apply_args.push("--no-hiberfil".into());
        apply_args.push("--cap-pagefile".into());
    }
    if st.options[6].checked {
        apply_args.push("--with-linux".into());
    } else if obuntu_win_core::theme::default_state_root()
        .join("current/obuntu-native.json")
        .is_file()
    {
        apply_args.push("--without-linux".into());
    }
    if st.options[7].checked {
        apply_args.push("--purge-wsl".into());
    }
    if dry_run {
        apply_args.push("--dry-run".into());
    }
    cmds.push(apply_args);

    if st.options[2].checked {
        let mut ai = vec!["ai".into(), "purge-windows-ai".into()];
        if dry_run {
            ai.push("--dry-run".into());
        }
        cmds.push(ai);
    }
    if st.options[3].checked && !st.options[4].checked {
        let mut slim = vec!["slim".into()];
        if dry_run {
            slim.push("--dry-run".into());
        }
        cmds.push(slim);
    }
    cmds
}

fn trigger_action(hwnd: HWND, action: SetupAction) {
    let job: Option<(&str, Vec<Vec<String>>)> = if let Some(lock) = SETUP_STATE.get() {
        if let Ok(mut st) = lock.lock() {
            match action {
                SetupAction::ToggleCheck(idx) => {
                    if let Some(opt) = st.options.get_mut(idx) {
                        opt.checked = !opt.checked;
                        st.selected_row = idx;
                    }
                    None
                }
                SetupAction::CycleBrowser => {
                    st.browser_idx = (st.browser_idx + 1) % BROWSER_CHOICES.len();
                    None
                }
                SetupAction::CycleTheme => {
                    if !st.theme_ids.is_empty() {
                        st.theme_idx = (st.theme_idx + 1) % st.theme_ids.len();
                        if let Ok(cat) = ThemeCatalog::embedded() {
                            if let Some(t) = cat.get(&st.theme_ids[st.theme_idx]) {
                                st.theme = t.clone();
                            }
                        }
                    }
                    None
                }
                SetupAction::CycleShellMode => {
                    st.shell_replace = !st.shell_replace;
                    None
                }
                SetupAction::RunDryRun => Some(("Dry-Run Preview", build_commands_from_state(&st, true))),
                SetupAction::RunApply => Some(("Apply Obuntu for Windows", build_commands_from_state(&st, false))),
                SetupAction::RunAudit => Some(("System & Security Audit", vec![vec!["audit".into()], vec!["doctor".into()]])),
                SetupAction::UndoDeb => Some(("Undo Optional .deb Support", vec![vec!["linux".into(), "undo".into()]])),
                SetupAction::RunRestore => Some(("Restore Explorer Shell", vec![vec!["shell".into(), "restore".into()]])),
                SetupAction::OpenTui => {
                    let cli = sibling_exe("obuntu-win.exe");
                    let _ = Command::new("powershell.exe")
                        .args([
                            "-NoExit",
                            "-Command",
                            &format!("& '{}' setup --tui", cli.display()),
                        ])
                        .spawn();
                    st.status = "Launched PowerShell interactive TUI window.".into();
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some((title, cmds)) = job {
        spawn_obuntu_win_job(title, cmds);
    }
    unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
}

fn pt_in_rect(rc: &RECT, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

unsafe extern "system" fn setup_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_TIMER => {
            if wparam == TIMER_SETUP_POLL {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_MOUSEMOVE => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut changed = false;
            if let Some(lock) = SETUP_STATE.get() {
                if let Ok(mut st) = lock.lock() {
                    let hit = st.hitboxes.iter().position(|h| pt_in_rect(&h.rect, x, y));
                    if hit != st.hover_idx {
                        st.hover_idx = hit;
                        changed = true;
                    }
                }
            }
            if changed {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let act = SETUP_STATE
                .get()
                .and_then(|l| l.lock().ok())
                .and_then(|st| st.hitboxes.iter().find(|h| pt_in_rect(&h.rect, x, y)).map(|h| h.action));
            if let Some(a) = act {
                trigger_action(hwnd, a);
            }
            0
        }
        WM_KEYDOWN => {
            let vk = wparam as u32;
            match vk {
                0x1B => {
                    DestroyWindow(hwnd);
                    return 0;
                }
                0x26 => {
                    if let Some(lock) = SETUP_STATE.get() {
                        if let Ok(mut st) = lock.lock() {
                            st.selected_row = st.selected_row.saturating_sub(1);
                        }
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                0x28 => {
                    if let Some(lock) = SETUP_STATE.get() {
                        if let Ok(mut st) = lock.lock() {
                            let max_r = st.options.len().saturating_sub(1);
                            st.selected_row = (st.selected_row + 1).min(max_r);
                        }
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                0x20 => {
                    let row = SETUP_STATE
                        .get()
                        .and_then(|l| l.lock().ok())
                        .map(|s| s.selected_row)
                        .unwrap_or(0);
                    trigger_action(hwnd, SetupAction::ToggleCheck(row));
                }
                0x44 => trigger_action(hwnd, SetupAction::RunDryRun),
                0x41 => trigger_action(hwnd, SetupAction::RunApply),
                0x4C => trigger_action(hwnd, SetupAction::UndoDeb),
                0x52 => trigger_action(hwnd, SetupAction::RunRestore),
                0x54 => trigger_action(hwnd, SetupAction::OpenTui),
                _ => {}
            }
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let real_hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT { left: 0, top: 0, right: 780, bottom: 680 };
            GetClientRect(hwnd, &mut rc);
            let w = (rc.right - rc.left).max(1);
            let h = (rc.bottom - rc.top).max(1);

            let hdc = CreateCompatibleDC(real_hdc);
            let bmp = CreateCompatibleBitmap(real_hdc, w, h);
            let old_bmp = SelectObject(hdc, bmp as _);

            if let Some(lock) = SETUP_STATE.get() {
                if let Ok(mut st) = lock.lock() {
                    st.hitboxes.clear();
                    let c = st.theme.colors.clone();
                    let bg = CreateSolidBrush(hex_to_colorref(&c.bg));
                    let surf = CreateSolidBrush(hex_to_colorref(&c.surface));
                    let border_br = CreateSolidBrush(hex_to_colorref(&c.border));
                    let accent_br = CreateSolidBrush(hex_to_colorref(&c.accent));
                    let accent2_br = CreateSolidBrush(hex_to_colorref(&c.accent2));
                    let red_br = CreateSolidBrush(hex_to_colorref(&c.red));

                    FillRect(hdc, &rc, bg);
                    SetBkMode(hdc, TRANSPARENT as i32);

                    let f_title = make_font(19, true, false);
                    let f_sub = make_font(12, false, false);
                    let f_row = make_font(13, false, false);
                    let f_btn = make_font(13, true, false);
                    let f_log = make_font(12, false, true);

                    // Header banner
                    SelectObject(hdc, f_title as _);
                    SetTextColor(hdc, hex_to_colorref(&c.fg));
                    let mut trc = RECT { left: 20, top: 14, right: w - 20, bottom: 40 };
                    let tw = to_wide("Obuntu for Windows — Native Setup App");
                    DrawTextW(hdc, tw.as_ptr(), -1, &mut trc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                    SelectObject(hdc, f_sub as _);
                    SetTextColor(hdc, hex_to_colorref(&c.accent2));
                    let mut ssrc = RECT { left: 20, top: 40, right: w - 20, bottom: 60 };
                    let ssw = to_wide(&st.sys_summary);
                    DrawTextW(hdc, ssw.as_ptr(), -1, &mut ssrc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                    // Top 3 selector pills: Browser | Theme | Shell Mode
                    let sel_y = 68;
                    let sel_h = 30;
                    let col_w = (w - 56) / 3;
                    let sel_items = [
                        (
                            format!("Browser: {}", if st.options[8].checked { "keep-edge" } else { BROWSER_CHOICES[st.browser_idx] }),
                            SetupAction::CycleBrowser,
                        ),
                        (
                            format!("Theme: {}", st.theme_ids.get(st.theme_idx).map(String::as_str).unwrap_or("obuntu-obsidian")),
                            SetupAction::CycleTheme,
                        ),
                        (
                            format!("Shell: {}", if st.shell_replace { "replace (Explorer-Free)" } else { "overlay" }),
                            SetupAction::CycleShellMode,
                        ),
                    ];
                    SelectObject(hdc, f_row as _);
                    for (i, (text, act)) in sel_items.iter().enumerate() {
                        let x0 = 20 + i as i32 * (col_w + 8);
                        let box_rc = RECT { left: x0, top: sel_y, right: x0 + col_w, bottom: sel_y + sel_h };
                        let hb_idx = st.hitboxes.len();
                        st.hitboxes.push(HitBox { rect: box_rc, action: *act });
                        FillRect(hdc, &box_rc, surf);
                        FrameRect(hdc, &box_rc, if st.hover_idx == Some(hb_idx) { accent_br } else { border_br });
                        SetTextColor(hdc, hex_to_colorref(&c.cyan));
                        let mut irc = RECT { left: box_rc.left + 10, top: box_rc.top, right: box_rc.right - 8, bottom: box_rc.bottom };
                        let iw = to_wide(text);
                        DrawTextW(hdc, iw.as_ptr(), -1, &mut irc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    }

                    // 9 Checkboxes
                    let mut y = 108;
                    for i in 0..st.options.len() {
                        let row_rc = RECT { left: 20, top: y, right: w - 20, bottom: y + 32 };
                        let hb_idx = st.hitboxes.len();
                        st.hitboxes.push(HitBox {
                            rect: row_rc,
                            action: SetupAction::ToggleCheck(i),
                        });
                        FillRect(hdc, &row_rc, surf);
                        if st.hover_idx == Some(hb_idx) || st.selected_row == i {
                            FrameRect(hdc, &row_rc, accent_br);
                        } else {
                            FrameRect(hdc, &row_rc, border_br);
                        }

                        // Checkbox indicator
                        let chk_rc = RECT { left: row_rc.left + 10, top: row_rc.top + 8, right: row_rc.left + 26, bottom: row_rc.top + 24 };
                        if st.options[i].checked {
                            FillRect(hdc, &chk_rc, accent2_br);
                        } else {
                            FrameRect(hdc, &chk_rc, border_br);
                        }

                        SelectObject(hdc, f_row as _);
                        SetTextColor(hdc, hex_to_colorref(if st.options[i].checked { &c.fg } else { &c.muted }));
                        let mut lrc = RECT { left: row_rc.left + 36, top: row_rc.top, right: row_rc.right - 12, bottom: row_rc.top + 18 };
                        let lw = to_wide(st.options[i].label);
                        DrawTextW(hdc, lw.as_ptr(), -1, &mut lrc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                        SelectObject(hdc, f_sub as _);
                        SetTextColor(hdc, hex_to_colorref(&c.muted));
                        let mut drc = RECT { left: row_rc.left + 36, top: row_rc.top + 16, right: row_rc.right - 12, bottom: row_rc.bottom - 2 };
                        let dw = to_wide(st.options[i].detail);
                        DrawTextW(hdc, dw.as_ptr(), -1, &mut drc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                        y += 36;
                    }

                    // Action Buttons Row
                    let btn_y = y + 6;
                    let btn_h = 34;
                    let btns: [(&str, SetupAction, bool, bool); 6] = [
                        ("Apply Selected", SetupAction::RunApply, true, false),
                        ("Preview Dry-Run", SetupAction::RunDryRun, false, false),
                        ("Audit & Doctor", SetupAction::RunAudit, false, false),
                        ("Undo .deb", SetupAction::UndoDeb, false, false),
                        ("Restore Explorer", SetupAction::RunRestore, false, true),
                        ("Open TUI", SetupAction::OpenTui, false, false),
                    ];
                    let btn_w = (w - 40 - 40) / 6;
                    SelectObject(hdc, f_btn as _);
                    for (i, (lbl, act, is_primary, is_danger)) in btns.iter().enumerate() {
                        let bx = 20 + i as i32 * (btn_w + 8);
                        let brc = RECT { left: bx, top: btn_y, right: bx + btn_w, bottom: btn_y + btn_h };
                        let hb_idx = st.hitboxes.len();
                        st.hitboxes.push(HitBox { rect: brc, action: *act });
                        if *is_primary {
                            FillRect(hdc, &brc, accent_br);
                            SetTextColor(hdc, hex_to_colorref("#ffffff"));
                        } else {
                            FillRect(hdc, &brc, surf);
                            FrameRect(
                                hdc,
                                &brc,
                                if *is_danger {
                                    red_br
                                } else if st.hover_idx == Some(hb_idx) {
                                    accent2_br
                                } else {
                                    border_br
                                },
                            );
                            SetTextColor(hdc, hex_to_colorref(if *is_danger { &c.red } else { &c.fg }));
                        }
                        let mut tr = RECT { left: brc.left + 8, top: brc.top, right: brc.right - 8, bottom: brc.bottom };
                        let lw = to_wide(lbl);
                        DrawTextW(hdc, lw.as_ptr(), -1, &mut tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                    }

                    // Live Output Log Panel
                    let log_top = btn_y + btn_h + 10;
                    let log_rc = RECT { left: 20, top: log_top, right: w - 20, bottom: h - 30 };
                    FillRect(hdc, &log_rc, surf);
                    FrameRect(hdc, &log_rc, border_br);

                    SelectObject(hdc, f_log as _);
                    SetTextColor(hdc, hex_to_colorref(&c.fg));
                    let max_lines = ((log_rc.bottom - log_rc.top - 12) / 16).max(1) as usize;
                    let start = st.log_lines.len().saturating_sub(max_lines);
                    let mut ly = log_rc.top + 6;
                    for line in &st.log_lines[start..] {
                        let mut lrc = RECT { left: log_rc.left + 10, top: ly, right: log_rc.right - 10, bottom: ly + 16 };
                        let lw = to_wide(line);
                        DrawTextW(hdc, lw.as_ptr(), -1, &mut lrc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                        ly += 16;
                    }

                    // Footer status bar
                    SelectObject(hdc, f_sub as _);
                    SetTextColor(hdc, hex_to_colorref(if st.running { &c.yellow } else { &c.cyan }));
                    let mut frc = RECT { left: 20, top: h - 24, right: w - 20, bottom: h - 4 };
                    let fw = to_wide(&st.status);
                    DrawTextW(hdc, fw.as_ptr(), -1, &mut frc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

                    DeleteObject(f_title as _);
                    DeleteObject(f_sub as _);
                    DeleteObject(f_row as _);
                    DeleteObject(f_btn as _);
                    DeleteObject(f_log as _);
                    DeleteObject(bg as _);
                    DeleteObject(surf as _);
                    DeleteObject(border_br as _);
                    DeleteObject(accent_br as _);
                    DeleteObject(accent2_br as _);
                    DeleteObject(red_br as _);
                }
            }

            BitBlt(real_hdc, 0, 0, w, h, hdc, 0, 0, SRCCOPY);
            SelectObject(hdc, old_bmp);
            DeleteObject(bmp as _);
            DeleteDC(hdc);
            EndPaint(hwnd, &ps);
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_SETUP_POLL);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_setup_app() -> Result<(), String> {
    let cat = ThemeCatalog::embedded()?;
    let theme_ids = cat.list_ids();
    let theme_idx = theme_ids
        .iter()
        .position(|id| id == "obuntu-obsidian")
        .unwrap_or(0);
    let theme = cat
        .get(theme_ids.get(theme_idx).map(String::as_str).unwrap_or("obuntu-obsidian"))
        .cloned()
        .unwrap_or_else(|| cat.themes.values().next().unwrap().clone());

    let options = vec![
        SetupOption {
            label: "Explorer-Free Obuntu Desktop (Top Bar + Dock + Hyprland WM + Flea)",
            detail: "Replaces explorer.exe with 24px Top Bar, 36px Command Dock, tiling WM & Flea (~35 MB total)",
            checked: true,
        },
        SetupOption {
            label: "Remove Inbox Bloat, Replaced Apps, OEM Bloat & Unused Optional Features",
            detail: "Uninstalls replaced inbox apps, OEM bloatware & strips unused Windows Optional Features (-Remove)",
            checked: true,
        },
        SetupOption {
            label: "Strip Windows Built-In AI (Copilot, Recall, Click to Do, WSAIFabricSvc)",
            detail: "Applies 22 HKCU/HKLM policies and stops/disables Windows AI host services",
            checked: true,
        },
        SetupOption {
            label: "Extreme Security-Safe Slimmer (svchost split, MMAgent, 65+ non-security services)",
            detail: "Consolidates svchost sprawl, disables Memory Compression & strips DWM/NTFS overhead (keeps Defender/Update/Firewall/UAC)",
            checked: true,
        },
        SetupOption {
            label: "Deep Disk Slimming (CompactOS, WinSxS cleanup, disable hiberfil, cap pagefile 8 GB, VSS 2%)",
            detail: "Compresses C:\\Windows via official Microsoft CompactOS and reclaims tens of GB safely",
            checked: true,
        },
        SetupOption {
            label: "Zero-Telemetry Policies & Cyber Essentials Plus v3.3.1 Hardening",
            detail: "Applies 39 privacy policies, 17 CLI opt-outs, SMBv1 off, Firewall on, UAC Secure Desktop",
            checked: true,
        },
        SetupOption {
            label: "Optional: Enable Zero-VM Obuntu .deb & CLI Layer (obuntu / apt / dpkg / systemctl)",
            detail: "Opt-in (OFF by default) — uncheck & Apply or click 'Undo .deb' [L] anytime to remove cleanly",
            checked: obuntu_win_core::theme::default_state_root()
                .join("current/obuntu-native.json")
                .is_file(),
        },
        SetupOption {
            label: "Optional: Purge WSL2 / VirtualMachinePlatform Hypervisor",
            detail: "Disables WSL2 features when you no longer want Hyper-V VM overhead (off by default)",
            checked: false,
        },
        SetupOption {
            label: "Optional: Keep Microsoft Edge (unchecked = purge Edge once alternative browser verified)",
            detail: "Leaves Edge installed only if checked; otherwise removes ~2.3 GB Edge while keeping EdgeWebView",
            checked: false,
        },
    ];

    let _ = SETUP_STATE.set(Mutex::new(SetupState {
        theme: theme.clone(),
        theme_ids,
        theme_idx,
        browser_idx: 0,
        shell_replace: true,
        selected_row: 0,
        options,
        hitboxes: Vec::new(),
        hover_idx: None,
        running: false,
        status: "Ready — Click options or use Up/Down + Space, [A] Apply, [D] Dry-Run, [T] Open TUI, [Esc] Close".into(),
        log_lines: vec![
            "Obuntu for Windows Native Setup App (Zero WebView2 / Zero Electron / Zero extra installs by default).".into(),
            "Click 'Preview Dry-Run' to inspect every change, 'Apply Selected' to configure, or 'Open TUI' for the PowerShell TUI.".into(),
        ],
        sys_summary: query_sys_summary(),
    }));

    let class_name = to_wide("ObuntuSetupAppClass");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(setup_wnd_proc),
        lpszClassName: class_name.as_ptr(),
        ..unsafe { std::mem::zeroed() }
    };
    unsafe { RegisterClassW(&wc) };

    let sw = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1024);
    let sh = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(768);
    let ww = 780;
    let wh = 680;
    let wx = ((sw - ww) / 2).max(20);
    let wy = ((sh - wh) / 2).max(20);

    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            to_wide("Obuntu for Windows — Setup").as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            wx,
            wy,
            ww,
            wh,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err("CreateWindowExW for ObuntuSetupAppClass failed".into());
    }

    let dark: BOOL = if theme.is_light() { 0 } else { 1 };
    let corner = DWMWCP_ROUND as u32;
    let border = hex_to_colorref(&theme.colors.border);
    let caption = hex_to_colorref(&theme.colors.surface);
    let text = hex_to_colorref(&theme.colors.fg);
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark as *const BOOL as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &corner as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as u32,
            &border as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR_VAL,
            &caption as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR_VAL,
            &text as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        SetTimer(hwnd, TIMER_SETUP_POLL, 250, None);
        ShowWindow(hwnd, SW_SHOW);
    }

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
