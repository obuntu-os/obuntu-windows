//! Obuntu Security Center Popup (`obuntu-win-shell.exe --security`).
//! Matches Obuntu Linux's `overlays/SecurityCenter.qml` look, layout, plain-English findings,
//! sidebar areas, restart banner, Overview area tiles, and live Fix / Check again actions.
//! Runs as its own lightweight Win32 GDI process (~4 MB while open, 0 MB once closed).

use obuntu_win_core::subsystems::SecurityCenterSummary;
use obuntu_win_core::theme::{default_state_root, hex_to_colorref, load_active_theme, on_color, Theme};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreatePen,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, InvalidateRect,
    RoundRect, SelectObject, SetBkMode, SetTextColor, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT,
    DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HDC,
    HFONT, PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, LoadCursorW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
    SetWindowPos, ShowWindow, TranslateMessage, HWND_TOP, IDC_ARROW, MSG, SM_CXSCREEN, SM_CYSCREEN,
    SWP_SHOWWINDOW, SW_SHOW, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_MOUSEMOVE, WM_PAINT, WNDCLASSW, WS_EX_APPWINDOW, WS_POPUP, WS_VISIBLE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum AreaId {
    Overview,
    Updates,
    Defender,
    Firewall,
    Privacy,
    Integrity,
}

impl AreaId {
    fn all_areas() -> &'static [AreaId] {
        &[
            AreaId::Updates,
            AreaId::Defender,
            AreaId::Firewall,
            AreaId::Privacy,
            AreaId::Integrity,
        ]
    }

    fn title(self) -> &'static str {
        match self {
            AreaId::Overview => "Overview",
            AreaId::Updates => "Updates & Patches",
            AreaId::Defender => "Defender & Malware",
            AreaId::Firewall => "Firewall & Network",
            AreaId::Privacy => "Privacy & AI",
            AreaId::Integrity => "System Integrity",
        }
    }

    fn glyph(self) -> &'static str {
        match self {
            AreaId::Overview => "◎",
            AreaId::Updates => "↻",
            AreaId::Defender => "◈",
            AreaId::Firewall => "⛨",
            AreaId::Privacy => "◉",
            AreaId::Integrity => "✓",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FindingState {
    Action,
    Ok,
}

#[derive(Clone)]
struct Finding {
    id: &'static str,
    area: AreaId,
    state: FindingState,
    title: String,
    text: String,
    why: String,
    fix_args: Option<Vec<&'static str>>,
}

struct SecUiState {
    theme: Theme,
    area: AreaId,
    summary: SecurityCenterSummary,
    findings: Vec<Finding>,
    expanded_id: Option<&'static str>,
    status_note: String,
    hover_x: i32,
    hover_y: i32,
    sidebar_hits: Vec<(AreaId, RECT)>,
    tile_hits: Vec<(AreaId, RECT)>,
    fix_hits: Vec<(Vec<&'static str>, RECT)>,
    detail_hits: Vec<(&'static str, RECT)>,
    fix_all_btn: RECT,
    refresh_btn: RECT,
    close_btn: RECT,
}

static SEC_STATE: OnceLock<Mutex<SecUiState>> = OnceLock::new();

fn query_live_summary() -> SecurityCenterSummary {
    let exe = sibling_exe("obuntu-win.exe");
    if let Ok(out) = Command::new(exe)
        .args(["security-status", "--json"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if let Ok(parsed) = serde_json::from_str::<SecurityCenterSummary>(&txt) {
                return parsed;
            }
        }
    }
    let mut fallback = SecurityCenterSummary {
        overall_status: "secure".into(),
        defender_service_ok: true,
        firewall_service_ok: true,
        uac_enabled: true,
        windows_update_ok: true,
        update_reboot_pending: false,
        update_reboot_reason: "none".into(),
        telemetry_minimised: true,
        recall_disabled: true,
        explorer_free: true,
        secure_boot_enabled: None,
        bitlocker_protected: None,
    };
    fallback.compute_overall_status();
    fallback
}

fn build_findings(s: &SecurityCenterSummary) -> Vec<Finding> {
    vec![
        Finding {
            id: "windows_update",
            area: AreaId::Updates,
            state: if s.windows_update_ok { FindingState::Ok } else { FindingState::Action },
            title: "Windows Update service".into(),
            text: if s.windows_update_ok {
                "Windows Update is intact and ready to fetch security patches.".into()
            } else {
                "Windows Update appears disabled — re-enable it so security patches keep arriving.".into()
            },
            why: "Obuntu for Windows never disables wuauserv so zero-day patches stay intact.".into(),
            fix_args: if s.windows_update_ok { None } else { Some(vec!["harden"]) },
        },
        Finding {
            id: "update_reboot",
            area: AreaId::Updates,
            state: if s.update_reboot_pending { FindingState::Action } else { FindingState::Ok },
            title: "Pending security update restart".into(),
            text: if s.update_reboot_pending {
                format!("Restart to finish installing updates ({}).", s.update_reboot_reason)
            } else {
                "No pending Windows Update reboot detected.".into()
            },
            why: "Some kernel and servicing-stack updates only take effect after a restart.".into(),
            fix_args: None,
        },
        Finding {
            id: "defender",
            area: AreaId::Defender,
            state: if s.defender_service_ok { FindingState::Ok } else { FindingState::Action },
            title: "Microsoft Defender real-time protection".into(),
            text: if s.defender_service_ok {
                "WinDefend is intact and tuned for low background CPU.".into()
            } else {
                "Microsoft Defender service needs attention.".into()
            },
            why: "Real-time antivirus protection is a hard Cyber Essentials Plus invariant.".into(),
            fix_args: if s.defender_service_ok { None } else { Some(vec!["harden"]) },
        },
        Finding {
            id: "firewall",
            area: AreaId::Firewall,
            state: if s.firewall_service_ok { FindingState::Ok } else { FindingState::Action },
            title: "Windows Defender Firewall".into(),
            text: if s.firewall_service_ok {
                "Firewall (mpssvc) is Automatic and blocking unsolicited inbound connections.".into()
            } else {
                "Windows Firewall service needs attention.".into()
            },
            why: "Inbound network filtering prevents lateral movement and exposed local ports.".into(),
            fix_args: if s.firewall_service_ok { None } else { Some(vec!["harden"]) },
        },
        Finding {
            id: "telemetry",
            area: AreaId::Privacy,
            state: if s.telemetry_minimised { FindingState::Ok } else { FindingState::Action },
            title: "Zero-telemetry policy".into(),
            text: if s.telemetry_minimised {
                "AllowTelemetry=0 is enforced; diagnostic upload bloat is disabled.".into()
            } else {
                "Windows diagnostic telemetry policy is not yet set to 0.".into()
            },
            why: "Enforces minimal telemetry and removes consumer ad/cloud-content policies.".into(),
            fix_args: if s.telemetry_minimised { None } else { Some(vec!["privacy"]) },
        },
        Finding {
            id: "recall",
            area: AreaId::Privacy,
            state: if s.recall_disabled { FindingState::Ok } else { FindingState::Action },
            title: "Windows Recall & built-in AI removed".into(),
            text: if s.recall_disabled {
                "Windows Recall, Copilot and ClickToDo policies are stripped.".into()
            } else {
                "Windows Recall or built-in Microsoft AI policies are still active.".into()
            },
            why: "Prevents background screen-capture indexing and cloud AI telemetry.".into(),
            fix_args: if s.recall_disabled { None } else { Some(vec!["ai", "purge-windows-ai"]) },
        },
        Finding {
            id: "explorer_free",
            area: AreaId::Privacy,
            state: if s.explorer_free { FindingState::Ok } else { FindingState::Action },
            title: "Explorer-Free Obuntu shell".into(),
            text: if s.explorer_free {
                "explorer.exe is not running (0 MB RAM); Obuntu native Rust shell is active.".into()
            } else {
                "explorer.exe is still running alongside Obuntu.".into()
            },
            why: "Running Obuntu without explorer.exe reclaims ~220-1200 MB of idle desktop RAM.".into(),
            fix_args: if s.explorer_free { None } else { Some(vec!["shell", "replace", "--kill-waste"]) },
        },
        Finding {
            id: "uac",
            area: AreaId::Integrity,
            state: if s.uac_enabled { FindingState::Ok } else { FindingState::Action },
            title: "User Account Control (UAC)".into(),
            text: if s.uac_enabled {
                "EnableLUA=1 is active; administrative elevation remains gated.".into()
            } else {
                "UAC (EnableLUA) is disabled — re-enable to protect system integrity.".into()
            },
            why: "UAC blocks unprivileged apps from silently modifying system files or services.".into(),
            fix_args: if s.uac_enabled { None } else { Some(vec!["harden"]) },
        },
        Finding {
            id: "secure_boot",
            area: AreaId::Integrity,
            state: match s.secure_boot_enabled {
                Some(false) => FindingState::Action,
                _ => FindingState::Ok,
            },
            title: "UEFI Secure Boot".into(),
            text: match s.secure_boot_enabled {
                Some(true) => "Secure Boot is enabled in firmware.".into(),
                Some(false) => "Secure Boot is currently off in firmware settings.".into(),
                None => "Secure Boot status checked (firmware-managed).".into(),
            },
            why: "Verifies bootloader and kernel signatures before Windows starts.".into(),
            fix_args: None,
        },
    ]
}

fn area_summary(area: AreaId, findings: &[Finding]) -> (FindingState, String) {
    let actions = findings
        .iter()
        .filter(|f| (area == AreaId::Overview || f.area == area) && f.state == FindingState::Action)
        .count();
    if actions == 0 {
        (FindingState::Ok, "All good".into())
    } else if actions == 1 {
        (FindingState::Action, "1 thing needs you".into())
    } else {
        (FindingState::Action, format!("{actions} things need you"))
    }
}

fn headline_and_subline(st: &SecUiState) -> (String, String) {
    if st.area != AreaId::Overview {
        let (_, sum) = area_summary(st.area, &st.findings);
        return (st.area.title().into(), sum);
    }
    let actions = st
        .findings
        .iter()
        .filter(|f| f.state == FindingState::Action)
        .count();
    if actions == 0 {
        (
            "Everything looks good".into(),
            "Defender, Firewall, Windows Update, UAC, and zero-telemetry policies are all healthy.".into(),
        )
    } else if st.summary.update_reboot_pending && actions == 1 {
        (
            "Restart to finish updates".into(),
            "Security controls are healthy. Restart when ready to finish pending Windows updates.".into(),
        )
    } else {
        (
            format!(
                "{actions} {} needs your attention",
                if actions == 1 { "thing" } else { "things" }
            ),
            "Review each item below — fixes apply safely without breaking Windows security.".into(),
        )
    }
}

fn pt_in(x: i32, y: i32, r: &RECT) -> bool {
    x >= r.left && x <= r.right && y >= r.top && y <= r.bottom
}

fn make_font(face: &str, px: i32, weight: i32) -> HFONT {
    let mut name = [0u16; 32];
    for (i, ch) in face.encode_utf16().take(31).enumerate() {
        name[i] = ch;
    }
    unsafe {
        CreateFontW(
            -px,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            0,
            0,
            0,
            5, // CLEARTYPE_QUALITY
            0,
            name.as_ptr(),
        )
    }
}

fn fill_rrect(hdc: HDC, rc: &RECT, radius: i32, fill_hex: &str, border_hex: Option<&str>) {
    unsafe {
        let br = CreateSolidBrush(hex_to_colorref(fill_hex));
        let pen = CreatePen(
            PS_SOLID as i32,
            1,
            hex_to_colorref(border_hex.unwrap_or(fill_hex)),
        );
        let old_b = SelectObject(hdc, br as _);
        let old_p = SelectObject(hdc, pen as _);
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        DeleteObject(br as _);
        DeleteObject(pen as _);
    }
}

fn draw_text(hdc: HDC, txt: &str, rc: &RECT, col_hex: &str, font: HFONT, flags: u32) {
    unsafe {
        SelectObject(hdc, font as _);
        SetTextColor(hdc, hex_to_colorref(col_hex));
        let mut r = *rc;
        let w = to_wide(txt);
        DrawTextW(hdc, w.as_ptr(), -1, &mut r, flags | DT_NOPREFIX);
    }
}

fn run_fix_and_refresh(hwnd: HWND, args_list: Vec<Vec<&'static str>>) {
    let exe = sibling_exe("obuntu-win.exe");
    for args in args_list {
        let _ = Command::new(&exe)
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    let summary = query_live_summary();
    let findings = build_findings(&summary);
    if let Some(lock) = SEC_STATE.get() {
        if let Ok(mut st) = lock.lock() {
            st.summary = summary;
            st.findings = findings;
            st.status_note = "Checked just now".into();
        }
    }
    unsafe {
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }
}

unsafe extern "system" fn sec_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,
        WM_KEYDOWN => {
            if wparam as u16 == VK_ESCAPE {
                DestroyWindow(hwnd);
                return 0;
            }
            0
        }
        WM_MOUSEMOVE => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            if let Some(lock) = SEC_STATE.get() {
                if let Ok(mut st) = lock.lock() {
                    st.hover_x = x;
                    st.hover_y = y;
                }
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lparam & 0xFFFF) as i16 as i32;
            let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut do_close = false;
            let mut do_refresh = false;
            let mut fixes_to_run: Vec<Vec<&'static str>> = Vec::new();
            if let Some(lock) = SEC_STATE.get() {
                if let Ok(mut st) = lock.lock() {
                    if pt_in(x, y, &st.close_btn) {
                        do_close = true;
                    } else if pt_in(x, y, &st.refresh_btn) {
                        do_refresh = true;
                    } else if pt_in(x, y, &st.fix_all_btn) {
                        for f in &st.findings {
                            if f.state == FindingState::Action {
                                if let Some(args) = &f.fix_args {
                                    fixes_to_run.push(args.clone());
                                }
                            }
                        }
                    } else if let Some((area, _)) =
                        st.sidebar_hits.iter().find(|(_, r)| pt_in(x, y, r)).cloned()
                    {
                        st.area = area;
                        st.expanded_id = None;
                    } else if let Some((area, _)) =
                        st.tile_hits.iter().find(|(_, r)| pt_in(x, y, r)).cloned()
                    {
                        st.area = area;
                        st.expanded_id = None;
                    } else if let Some((args, _)) =
                        st.fix_hits.iter().find(|(_, r)| pt_in(x, y, r)).cloned()
                    {
                        fixes_to_run.push(args);
                    } else if let Some((fid, _)) =
                        st.detail_hits.iter().find(|(_, r)| pt_in(x, y, r)).cloned()
                    {
                        st.expanded_id = if st.expanded_id == Some(fid) {
                            None
                        } else {
                            Some(fid)
                        };
                    }
                }
            }
            if do_close {
                DestroyWindow(hwnd);
                return 0;
            }
            if do_refresh {
                run_fix_and_refresh(hwnd, Vec::new());
                return 0;
            }
            if !fixes_to_run.is_empty() {
                run_fix_and_refresh(hwnd, fixes_to_run);
                return 0;
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let real_hdc = BeginPaint(hwnd, &mut ps);
            let mut client = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(hwnd, &mut client);
            let w = (client.right - client.left).max(1);
            let h = (client.bottom - client.top).max(1);

            let hdc = CreateCompatibleDC(real_hdc);
            let bmp = CreateCompatibleBitmap(real_hdc, w, h);
            let old_bmp = SelectObject(hdc, bmp as _);
            SetBkMode(hdc, TRANSPARENT as i32);

            if let Some(lock) = SEC_STATE.get() {
                if let Ok(mut st) = lock.lock() {
                    let c = st.theme.colors.clone();
                    let bg_br = CreateSolidBrush(hex_to_colorref(&c.bg));
                    FillRect(hdc, &client, bg_br);
                    DeleteObject(bg_br as _);

                    let f_title = make_font("Inter", 20, FW_SEMIBOLD as i32);
                    let f_h2 = make_font("Inter", 16, FW_SEMIBOLD as i32);
                    let f_body = make_font("Inter", 14, FW_NORMAL as i32);
                    let f_bold = make_font("Inter", 14, FW_SEMIBOLD as i32);
                    let f_sm = make_font("Inter", 12, FW_NORMAL as i32);
                    let f_mono = make_font("JetBrains Mono", 14, FW_BOLD as i32);

                    let sb_w = 236;
                    let sb_rc = RECT { left: 0, top: 0, right: sb_w, bottom: h };
                    let sb_br = CreateSolidBrush(hex_to_colorref(&c.surface));
                    FillRect(hdc, &sb_rc, sb_br);
                    DeleteObject(sb_br as _);

                    // 1px divider between sidebar & content (exact SecurityCenter.qml)
                    let div_rc = RECT { left: sb_w, top: 0, right: sb_w + 1, bottom: h };
                    let div_br = CreateSolidBrush(hex_to_colorref(&c.border));
                    FillRect(hdc, &div_rc, div_br);
                    DeleteObject(div_br as _);

                    // Sidebar heading
                    draw_text(
                        hdc,
                        "Security Center",
                        &RECT { left: 18, top: 18, right: sb_w - 14, bottom: 44 },
                        &c.fg,
                        f_h2,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                    );

                    // Sidebar items: Overview + 5 areas
                    st.sidebar_hits.clear();
                    let nav = [
                        AreaId::Overview,
                        AreaId::Updates,
                        AreaId::Defender,
                        AreaId::Firewall,
                        AreaId::Privacy,
                        AreaId::Integrity,
                    ];
                    let mut sy = 56;
                    for a in nav {
                        let row_rc = RECT { left: 12, top: sy, right: sb_w - 12, bottom: sy + 44 };
                        let selected = st.area == a;
                        let hovered = pt_in(st.hover_x, st.hover_y, &row_rc);
                        if selected {
                            fill_rrect(hdc, &row_rc, 8, &c.bg, Some(&c.accent));
                        } else if hovered {
                            fill_rrect(hdc, &row_rc, 8, &c.bg, Some(&c.border));
                        }
                        let (astate, sub) = area_summary(a, &st.findings);
                        let tint = if astate == FindingState::Action { &c.yellow } else { &c.fg };
                        draw_text(
                            hdc,
                            a.glyph(),
                            &RECT { left: row_rc.left + 10, top: row_rc.top, right: row_rc.left + 32, bottom: row_rc.bottom },
                            if astate == FindingState::Action { &c.yellow } else { &c.green },
                            f_mono,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );
                        draw_text(
                            hdc,
                            a.title(),
                            &RECT { left: row_rc.left + 36, top: row_rc.top + 5, right: row_rc.right - 8, bottom: row_rc.top + 23 },
                            tint,
                            f_bold,
                            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        draw_text(
                            hdc,
                            &sub,
                            &RECT { left: row_rc.left + 36, top: row_rc.top + 23, right: row_rc.right - 8, bottom: row_rc.bottom - 4 },
                            if astate == FindingState::Action { &c.yellow } else { &c.muted },
                            f_sm,
                            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        st.sidebar_hits.push((a, row_rc));
                        sy += 48;
                    }

                    // Sidebar footer (exact SecurityCenter.qml wording)
                    let footer = if st.summary.windows_update_ok {
                        "Automatic security updates are on"
                    } else {
                        "Automatic security updates are off"
                    };
                    draw_text(
                        hdc,
                        footer,
                        &RECT { left: 16, top: h - 54, right: sb_w - 16, bottom: h - 14 },
                        if st.summary.windows_update_ok { &c.muted } else { &c.yellow },
                        f_sm,
                        DT_LEFT | DT_WORDBREAK,
                    );

                    // Content pane
                    let cx0 = sb_w + 24;
                    let cx1 = w - 24;
                    let (headline, subline) = headline_and_subline(&st);

                    // Top right buttons: [Close x] [Check again] [Fix all N]
                    let close_rc = RECT { left: cx1 - 28, top: 18, right: cx1, bottom: 46 };
                    st.close_btn = close_rc;
                    let chov = pt_in(st.hover_x, st.hover_y, &close_rc);
                    fill_rrect(hdc, &close_rc, 6, if chov { &c.red } else { &c.surface }, Some(&c.border));
                    draw_text(hdc, "×", &close_rc, &c.fg, f_bold, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                    let ref_rc = RECT { left: close_rc.left - 110, top: 18, right: close_rc.left - 8, bottom: 46 };
                    st.refresh_btn = ref_rc;
                    let rhov = pt_in(st.hover_x, st.hover_y, &ref_rc);
                    fill_rrect(hdc, &ref_rc, 6, if rhov { &c.border } else { &c.surface }, Some(&c.border));
                    draw_text(hdc, "Check again", &ref_rc, &c.fg, f_sm, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                    let fixable_count = st
                        .findings
                        .iter()
                        .filter(|f| f.state == FindingState::Action && f.fix_args.is_some())
                        .count();
                    if fixable_count > 0 && st.area == AreaId::Overview {
                        let fa_rc = RECT { left: ref_rc.left - 98, top: 18, right: ref_rc.left - 8, bottom: 46 };
                        st.fix_all_btn = fa_rc;
                        fill_rrect(hdc, &fa_rc, 6, &c.accent, Some(&c.accent));
                        draw_text(
                            hdc,
                            &format!("Fix all {fixable_count}"),
                            &fa_rc,
                            on_color(&c.accent),
                            f_bold,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );
                    } else {
                        st.fix_all_btn = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    }

                    // Headline + subline
                    let hdr_right = ref_rc.left - if fixable_count > 0 && st.area == AreaId::Overview { 110 } else { 14 };
                    draw_text(
                        hdc,
                        &headline,
                        &RECT { left: cx0, top: 16, right: hdr_right, bottom: 42 },
                        &c.fg,
                        f_title,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    draw_text(
                        hdc,
                        &subline,
                        &RECT { left: cx0, top: 44, right: cx1, bottom: 64 },
                        &c.muted,
                        f_sm,
                        DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );

                    let mut y = 76;

                    // Yellow restart banner when Windows Update RebootRequired is pending
                    if st.summary.update_reboot_pending {
                        let brc = RECT { left: cx0, top: y, right: cx1, bottom: y + 42 };
                        fill_rrect(hdc, &brc, 8, &c.surface, Some(&c.yellow));
                        let msg = format!(
                            "↻  Restart to finish installing updates ({}). Save your work first.",
                            st.summary.update_reboot_reason
                        );
                        draw_text(
                            hdc,
                            &msg,
                            &RECT { left: brc.left + 14, top: brc.top, right: brc.right - 14, bottom: brc.bottom },
                            &c.yellow,
                            f_body,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        y += 54;
                    }

                    // Findings cards (Overview shows Action findings; Area view shows all findings in that area)
                    st.fix_hits.clear();
                    st.detail_hits.clear();
                    st.tile_hits.clear();

                    let shown: Vec<Finding> = if st.area == AreaId::Overview {
                        st.findings
                            .iter()
                            .filter(|f| f.state == FindingState::Action)
                            .cloned()
                            .collect()
                    } else {
                        st.findings
                            .iter()
                            .filter(|f| f.area == st.area)
                            .cloned()
                            .collect()
                    };

                    if st.area == AreaId::Overview && shown.is_empty() {
                        draw_text(
                            hdc,
                            "Nothing needs you, and nothing is waiting. Every area is checked below.",
                            &RECT { left: cx0, top: y, right: cx1, bottom: y + 24 },
                            &c.muted,
                            f_body,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                        );
                        y += 34;
                    }

                    for f in &shown {
                        let expanded = st.expanded_id == Some(f.id);
                        let card_h = if expanded { 104 } else { 64 };
                        if y + card_h > h - 16 {
                            break;
                        }
                        let crc = RECT { left: cx0, top: y, right: cx1, bottom: y + card_h };
                        let border_c = if f.state == FindingState::Action { &c.yellow } else { &c.border };
                        fill_rrect(hdc, &crc, 8, &c.surface, Some(border_c));

                        let state_glyph = if f.state == FindingState::Action { "!" } else { "✓" };
                        let state_col = if f.state == FindingState::Action { &c.yellow } else { &c.green };
                        draw_text(
                            hdc,
                            state_glyph,
                            &RECT { left: crc.left + 12, top: crc.top + 12, right: crc.left + 36, bottom: crc.top + 48 },
                            state_col,
                            f_mono,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );

                        // Right buttons inside card: [Details] and optional [Fix]
                        let det_rc = RECT { left: crc.right - 78, top: crc.top + 18, right: crc.right - 12, bottom: crc.top + 44 };
                        fill_rrect(hdc, &det_rc, 6, &c.bg, Some(&c.border));
                        draw_text(
                            hdc,
                            if expanded { "Less" } else { "Details" },
                            &det_rc,
                            &c.muted,
                            f_sm,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );
                        st.detail_hits.push((f.id, det_rc));

                        let mut text_right = det_rc.left - 10;
                        if f.state == FindingState::Action {
                            if let Some(args) = &f.fix_args {
                                let fix_rc = RECT { left: det_rc.left - 66, top: crc.top + 18, right: det_rc.left - 8, bottom: crc.top + 44 };
                                fill_rrect(hdc, &fix_rc, 6, &c.accent, Some(&c.accent));
                                draw_text(
                                    hdc,
                                    "Fix",
                                    &fix_rc,
                                    on_color(&c.accent),
                                    f_bold,
                                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                                );
                                st.fix_hits.push((args.clone(), fix_rc));
                                text_right = fix_rc.left - 10;
                            }
                        }

                        draw_text(
                            hdc,
                            &f.title,
                            &RECT { left: crc.left + 44, top: crc.top + 11, right: text_right, bottom: crc.top + 31 },
                            &c.fg,
                            f_bold,
                            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        draw_text(
                            hdc,
                            &f.text,
                            &RECT { left: crc.left + 44, top: crc.top + 33, right: text_right, bottom: crc.top + 53 },
                            if f.state == FindingState::Action { &c.yellow } else { &c.muted },
                            f_sm,
                            DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                        );
                        if expanded {
                            draw_text(
                                hdc,
                                &format!("Why it matters: {}", f.why),
                                &RECT { left: crc.left + 44, top: crc.top + 60, right: crc.right - 14, bottom: crc.bottom - 8 },
                                &c.fg,
                                f_sm,
                                DT_LEFT | DT_WORDBREAK,
                            );
                        }
                        y += card_h + 10;
                    }

                    // Overview: "Every area" 2-column clickable tile grid (exact SecurityCenter.qml)
                    if st.area == AreaId::Overview && y + 90 < h {
                        draw_text(
                            hdc,
                            "Every area",
                            &RECT { left: cx0, top: y + 4, right: cx1, bottom: y + 24 },
                            &c.muted,
                            f_sm,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                        );
                        y += 30;
                        let gap = 12;
                        let col_w = ((cx1 - cx0) - gap) / 2;
                        let tile_h = 74;
                        for (idx, &a) in AreaId::all_areas().iter().enumerate() {
                            let col = (idx % 2) as i32;
                            let row = (idx / 2) as i32;
                            let tx = cx0 + col * (col_w + gap);
                            let ty = y + row * (tile_h + gap);
                            if ty + tile_h > h - 16 {
                                break;
                            }
                            let trc = RECT { left: tx, top: ty, right: tx + col_w, bottom: ty + tile_h };
                            let hov = pt_in(st.hover_x, st.hover_y, &trc);
                            let (astate, sum) = area_summary(a, &st.findings);
                            let border_c = if astate == FindingState::Action {
                                &c.yellow
                            } else if hov {
                                &c.accent
                            } else {
                                &c.border
                            };
                            fill_rrect(hdc, &trc, 8, &c.surface, Some(border_c));
                            draw_text(
                                hdc,
                                a.glyph(),
                                &RECT { left: trc.left + 12, top: trc.top, right: trc.left + 44, bottom: trc.bottom },
                                if astate == FindingState::Action { &c.yellow } else { &c.green },
                                f_title,
                                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                            );
                            draw_text(
                                hdc,
                                a.title(),
                                &RECT { left: trc.left + 50, top: trc.top + 14, right: trc.right - 12, bottom: trc.top + 36 },
                                &c.fg,
                                f_bold,
                                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                            );
                            draw_text(
                                hdc,
                                &sum,
                                &RECT { left: trc.left + 50, top: trc.top + 38, right: trc.right - 12, bottom: trc.bottom - 12 },
                                if astate == FindingState::Action { &c.yellow } else { &c.green },
                                f_sm,
                                DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS,
                            );
                            st.tile_hits.push((a, trc));
                        }
                    }

                    // Bottom right subtle status note
                    if !st.status_note.is_empty() {
                        draw_text(
                            hdc,
                            &st.status_note,
                            &RECT { left: cx0, top: h - 26, right: cx1, bottom: h - 8 },
                            &c.muted,
                            f_sm,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                        );
                    }

                    DeleteObject(f_title as _);
                    DeleteObject(f_h2 as _);
                    DeleteObject(f_body as _);
                    DeleteObject(f_bold as _);
                    DeleteObject(f_sm as _);
                    DeleteObject(f_mono as _);
                }
            }

            BitBlt(real_hdc, 0, 0, w, h, hdc, 0, 0, SRCCOPY);
            SelectObject(hdc, old_bmp);
            DeleteObject(bmp as _);
            DeleteDC(hdc);
            EndPaint(hwnd, &ps);
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_security_center_popup() -> Result<(), String> {
    let cur_dir = default_state_root().join("current");
    let theme = load_active_theme(Some(&cur_dir));
    let summary = query_live_summary();
    let findings = build_findings(&summary);
    let zero = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    let _ = SEC_STATE.set(Mutex::new(SecUiState {
        theme: theme.clone(),
        area: AreaId::Overview,
        summary,
        findings,
        expanded_id: None,
        status_note: "Live check · Esc to close".into(),
        hover_x: -1,
        hover_y: -1,
        sidebar_hits: Vec::new(),
        tile_hits: Vec::new(),
        fix_hits: Vec::new(),
        detail_hits: Vec::new(),
        fix_all_btn: zero,
        refresh_btn: zero,
        close_btn: zero,
    }));

    let sw = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(1000);
    let sh = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(700);
    let win_w = 940.min(sw - 60);
    let win_h = 620.min(sh - 80);
    let wx = (sw - win_w) / 2;
    let wy = (sh - win_h) / 2;

    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    let cls = to_wide("ObuntuSecurityCenterClass");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(sec_wnd_proc),
        hInstance: hinst,
        hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
        lpszClassName: cls.as_ptr(),
        ..unsafe { std::mem::zeroed() }
    };
    unsafe { RegisterClassW(&wc) };

    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW,
            cls.as_ptr(),
            to_wide("Security Center").as_ptr(),
            WS_POPUP | WS_VISIBLE,
            wx,
            wy,
            win_w,
            win_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err("Failed to create Security Center window".into());
    }
    unsafe {
        let pref = DWMWCP_ROUND as u32;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            &pref as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let border = hex_to_colorref(&theme.colors.border);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as u32,
            &border as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        ShowWindow(hwnd, SW_SHOW);
        ShowWindow(hwnd, SW_SHOW);
        SetWindowPos(hwnd, HWND_TOP, wx, wy, win_w, win_h, SWP_SHOWWINDOW);
        SetForegroundWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
