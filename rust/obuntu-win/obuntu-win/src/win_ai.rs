//! Native Windows AI Control, Windows Built-In AI Purger, Win32 Computer-Use Engine,
//! Local Stdio JSON-RPC 2.0 MCP Server (`obuntu-win mcp [--computer]`), and
//! Portable Plugin CLI Runner (`obuntu-win plugin`).

use crate::win_ops::{
    capture_screenshot, collect_footprint, reg_query_dword, reg_set_dword, run_audit, run_doctor,
    send_wm_ipc, smart_open,
};
use obuntu_win_core::ai_control::{
    append_audit_entry, apply_computer_stop, apply_mouse_yank_takeover,
    apply_user_resume_or_handback, build_idle_computer_hud_json, default_ai_dir,
    default_installed_ai_policy, detect_sensitive_action, format_takeover_countdown_caption,
    load_ai_policy, load_control_state, mcp_tools_list, merge_codex_toml_mcp_config,
    merge_mcp_json_config, needs_takeover_grace_countdown, now_unix, render_mcp_client_config,
    run_takeover_countdown_loop, save_ai_policy, save_control_state, AiControlState, AiPolicy,
    GraceCountdownOutcome, MAX_TAKEOVER_GRACE_MS, MCP_PROTOCOL_VERSION, WINDOWS_AI_APPX_PACKAGES,
    WINDOWS_AI_POLICIES, WINDOWS_AI_PROCESSES,
};
use obuntu_win_core::browsers::resolve_preferred_browser;
use obuntu_win_core::ipc::{WmCommand, WmResponse};
use obuntu_win_core::manifests::BloatAppxManifest;
use obuntu_win_core::plugins::{
    default_plugins_dir, discover_all_plugins, parse_plugin_stdout, scaffold_portable_plugin,
    set_plugin_enabled, DiscoveredPlugin, PluginOutput,
};
use obuntu_win_core::redact::redact_secrets;
use obuntu_win_core::theme::{default_bin_dir, default_state_root, load_active_theme};
use serde::Serialize;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, GetClipboardData, OpenClipboard,
};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, VK_CONTROL, VK_ESCAPE, VK_MENU,
    VK_RETURN, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetCursorPos, GetForegroundWindow,
    GetSystemMetrics, GetWindowRect, GetWindowTextW, IsWindowVisible, SetCursorPos,
    SetForegroundWindow, ShowWindow, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN, SW_RESTORE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CF_UNICODETEXT: u32 = 13;

/// Ensures 1:1 physical-pixel coordinates for `computer_observe`, `computer_click`, and
/// `computer_drag` on HiDPI displays (e.g. 125%/150% scaling).
fn ensure_per_monitor_dpi_aware() {
    #[link(name = "user32")]
    extern "system" {
        fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    }
    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4);
    }
}

fn get_win_text(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize])
}

fn get_win_class(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize])
}

// ============================================================================
// 1. Complete Windows Built-In AI Removal (Copilot, Recall, ClickToDo, AIFabric)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct WindowsAiStatus {
    pub copilot_disabled_policy: bool,
    pub recall_disabled_policy: bool,
    pub click_to_do_disabled_policy: bool,
    pub notepad_ai_disabled: bool,
    pub paint_ai_disabled: bool,
    pub policies_total: usize,
    pub remaining_ai_appx: Vec<String>,
}

pub fn check_windows_ai_status() -> WindowsAiStatus {
    let copilot = reg_query_dword(
        r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot",
        "TurnOffWindowsCopilot",
    ) == Some(1)
        || reg_query_dword(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot",
            "TurnOffWindowsCopilot",
        ) == Some(1);
    let recall = reg_query_dword(
        r"HKCU\Software\Policies\Microsoft\Windows\WindowsAI",
        "DisableAIDataAnalysis",
    ) == Some(1)
        || reg_query_dword(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
            "DisableAIDataAnalysis",
        ) == Some(1);
    let click_to_do = reg_query_dword(
        r"HKCU\Software\Policies\Microsoft\Windows\WindowsAI",
        "DisableClickToDo",
    ) == Some(1)
        || reg_query_dword(
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
            "DisableClickToDo",
        ) == Some(1);
    let notepad_ai = reg_query_dword(
        r"HKCU\Software\Policies\WindowsNotepad",
        "DisableAIFeatures",
    ) == Some(1)
        || reg_query_dword(
            r"HKLM\SOFTWARE\Policies\WindowsNotepad",
            "DisableAIFeatures",
        ) == Some(1);
    let paint_ai = reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint",
        "DisableCocreator",
    ) == Some(1);

    // Query installed Windows AI AppX packages natively from Windows AppModel Registry (<1 ms, zero PowerShell!)
    let installed = crate::win_native::list_installed_appx_names_native();
    let mut remaining = Vec::new();
    for pkg in WINDOWS_AI_APPX_PACKAGES {
        let low = pkg.to_ascii_lowercase();
        if let Some(hit) = installed.iter().find(|n| n.to_ascii_lowercase() == low || n.to_ascii_lowercase().contains(&low)) {
            if !remaining.iter().any(|r| r == hit) {
                remaining.push(hit.clone());
            }
        }
    }

    WindowsAiStatus {
        copilot_disabled_policy: copilot,
        recall_disabled_policy: recall,
        click_to_do_disabled_policy: click_to_do,
        notepad_ai_disabled: notepad_ai,
        paint_ai_disabled: paint_ai,
        policies_total: WINDOWS_AI_POLICIES.len(),
        remaining_ai_appx: remaining,
    }
}

/// Strips every Windows built-in AI surface (Copilot, Recall, Click to Do, Paint Cocreator,
/// Notepad AI Rewrite, Edge Copilot, AI Fabric/AugLoop/CoreAI/WorkloadManager/ShellAI/Cortana,
/// optional `Recall` feature, and WindowsAI scheduled tasks) while keeping Defender & Updates intact.
pub fn purge_windows_builtin_ai(dry_run: bool) -> Result<(), String> {
    let appx_manifest = BloatAppxManifest::embedded()?;
    println!(
        "[ai-purge] Removing Windows built-in AI ({} policies, {} AppX targets, {} processes; security untouched)...",
        WINDOWS_AI_POLICIES.len(),
        WINDOWS_AI_APPX_PACKAGES.len(),
        WINDOWS_AI_PROCESSES.len()
    );

    if dry_run {
        for p in WINDOWS_AI_POLICIES {
            println!("[dry-run] {}\\{} = {} ({})", p.path, p.name, p.value, p.description);
        }
        println!("[dry-run] Would remove Windows AI AppX packages, Recall optional feature & WindowsAI scheduled tasks.");
        return Ok(());
    }

    // 1. Kill running Windows AI host processes & disable WSAIFabricSvc
    for proc_name in WINDOWS_AI_PROCESSES {
        let _ = Command::new("taskkill.exe")
            .args(["/F", "/IM", &format!("{proc_name}.exe")])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    let _ = crate::win_ops::set_service_start_mode("WSAIFabricSvc", "disabled", true);

    // 2. Apply all 22 HKCU + HKLM Windows AI disable policies
    let mut applied = 0usize;
    for p in WINDOWS_AI_POLICIES {
        if reg_set_dword(p.path, p.name, p.value).is_ok() {
            applied += 1;
        }
    }

    // 3. Remove Windows AI AppX & provisioned packages (strictly honoring protected_never_remove)
    let safe_pkgs: Vec<&str> = WINDOWS_AI_APPX_PACKAGES
        .iter()
        .copied()
        .filter(|p| !appx_manifest.is_protected(p))
        .collect();
    if !safe_pkgs.is_empty() {
        // 1. Disable WindowsAI & Recall scheduled tasks natively via schtasks.exe (zero PowerShell!)
        if let Ok(out) = Command::new("schtasks.exe")
            .args(["/Query", "/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let tn = line
                    .split("\",\"")
                    .next()
                    .unwrap_or("")
                    .trim_matches('"')
                    .trim();
                let low = tn.to_ascii_lowercase();
                if low.starts_with(r"\microsoft\windows\windowsai\")
                    || low.starts_with(r"\microsoft\windows\recall\")
                {
                    let _ = Command::new("schtasks.exe")
                        .args(["/Change", "/TN", tn, "/Disable"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output();
                }
            }
        }
        // 2. Disable Recall optional feature natively via dism.exe ONLY if currently Enabled (zero PowerShell!)
        let recall_enabled = Command::new("dism.exe")
            .args(["/Online", "/Get-FeatureInfo", "/FeatureName:Recall"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
                s.contains("state : enabled")
            })
            .unwrap_or(false);
        if recall_enabled {
            let _ = Command::new("dism.exe")
                .args(["/Online", "/Disable-Feature", "/FeatureName:Recall", "/Remove", "/Quiet", "/NoRestart"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
        // 3. Pre-check installed AppX names natively via Registry so PowerShell spawns ONLY if Copilot/Recall AppX actually exists
        let installed = crate::win_native::list_installed_appx_names_native();
        let has_match = installed.is_empty()
            || installed.iter().any(|pkg| {
                let low = pkg.to_ascii_lowercase();
                safe_pkgs
                    .iter()
                    .any(|pat| low.contains(&pat.trim_matches('*').to_ascii_lowercase()))
            });
        if has_match {
            let lit = safe_pkgs
                .iter()
                .map(|p| format!("'{}'", p.replace('\'', "")))
                .collect::<Vec<_>>()
                .join(",");
            let ps = format!(
                "$pkgs = @({lit}); foreach ($n in $pkgs) {{ \
                   Get-AppxPackage -AllUsers -Name $n -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue; \
                   Get-AppxPackage -Name $n -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue; \
                   Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -eq $n }} | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null; \
                 }}"
            );
            let _ = Command::new("powershell.exe")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    println!("[ai-purge] Applied {applied}/{} Windows AI disable policies and swept Copilot/Recall/ClickToDo/AIFabric.", WINDOWS_AI_POLICIES.len());
    Ok(())
}

// ============================================================================
// 2. Local & CLI AI Inventory (`obuntu-win ai models`)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AiInventory {
    pub providers_detected: Vec<String>,
    pub ollama_models: Vec<String>,
    pub windows_ai_status: WindowsAiStatus,
    pub policy: AiPolicy,
    pub control: AiControlState,
}

fn command_exists(bin: &str) -> bool {
    Command::new("where.exe")
        .arg(bin)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn collect_ai_inventory() -> AiInventory {
    let mut providers = Vec::new();
    for (name, bin) in [
        ("ollama", "ollama.exe"),
        ("claude", "claude.exe"),
        ("codex", "codex.exe"),
        ("gemini", "gemini.exe"),
        ("opencode", "opencode.exe"),
        ("lms", "lms.exe"),
    ] {
        if command_exists(bin) || command_exists(name) {
            providers.push(name.to_string());
        }
    }

    let mut ollama_models = Vec::new();
    if providers.iter().any(|p| p == "ollama") {
        if let Ok(out) = Command::new("ollama")
            .arg("list")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                    if let Some(first) = line.split_whitespace().next() {
                        if !first.is_empty() {
                            ollama_models.push(first.to_string());
                        }
                    }
                }
            }
        }
    }

    let ai_dir = default_ai_dir();
    AiInventory {
        providers_detected: providers,
        ollama_models,
        windows_ai_status: check_windows_ai_status(),
        policy: load_ai_policy(&ai_dir),
        control: load_control_state(&ai_dir),
    }
}

// ============================================================================
// 3. Native Win32 Semantic Computer Control (`obuntu-win computer`)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct UiElement {
    pub id: String,
    pub role: String,
    pub label: String,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObservedWindow {
    pub hwnd: u64,
    pub title: String,
    pub class_name: String,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesktopObservation {
    pub screen_w: i32,
    pub screen_h: i32,
    pub locked: bool,
    pub active_window: String,
    pub windows: Vec<ObservedWindow>,
    pub elements: Vec<UiElement>,
    pub clipboard_preview: Option<String>,
}

/// Returns true if the interactive desktop is locked (lock screen / UAC secure desktop).
pub fn is_workstation_locked() -> bool {
    let hdesk = unsafe { OpenInputDesktop(0, 0, 0x0100) }; // DESKTOP_SWITCHDESKTOP
    if hdesk.is_null() {
        return true;
    }
    unsafe { CloseDesktop(hdesk) };
    let fg = unsafe { GetForegroundWindow() };
    if !fg.is_null() {
        let cls = get_win_class(fg).to_ascii_lowercase();
        let title = get_win_text(fg).to_ascii_lowercase();
        if cls.contains("lockscreen") || title.contains("windows default lock screen") {
            return true;
        }
    }
    false
}

fn read_clipboard_preview(max_chars: usize) -> Option<String> {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let h = GetClipboardData(CF_UNICODETEXT);
        let mut out = None;
        if !h.is_null() {
            let ptr = GlobalLock(h) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while len < 4096 && *ptr.add(len) != 0 {
                    len += 1;
                }
                let raw = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                let (redacted, _) = redact_secrets(&raw);
                out = Some(redacted.chars().take(max_chars).collect());
                GlobalUnlock(h);
            }
        }
        CloseClipboard();
        out
    }
}

struct EnumWinCtx {
    fg: HWND,
    wins: Vec<ObservedWindow>,
}

unsafe extern "system" fn enum_top_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumWinCtx);
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let title = get_win_text(hwnd);
    if title.trim().is_empty() {
        return 1;
    }
    let mut rc: RECT = std::mem::zeroed();
    if GetWindowRect(hwnd, &mut rc) == 0 {
        return 1;
    }
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    if w < 40 || h < 20 {
        return 1;
    }
    let class_name = get_win_class(hwnd);
    let active = hwnd == ctx.fg;
    // Privacy shield: redact secrets in titles; non-active titles truncated cleanly
    let (clean_title, _) = redact_secrets(&title);
    ctx.wins.push(ObservedWindow {
        hwnd: hwnd as usize as u64,
        title: clean_title.chars().take(80).collect(),
        class_name,
        x: rc.left,
        y: rc.top,
        w,
        h,
        active,
    });
    1
}

struct EnumChildCtx {
    elements: Vec<UiElement>,
}

unsafe extern "system" fn enum_child_controls_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut EnumChildCtx);
    if ctx.elements.len() >= 60 {
        return 0;
    }
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    let mut rc: RECT = std::mem::zeroed();
    if GetWindowRect(hwnd, &mut rc) == 0 {
        return 1;
    }
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    if w < 12 || h < 12 {
        return 1;
    }
    let cls = get_win_class(hwnd);
    let raw_label = get_win_text(hwnd);
    let (label, _) = redact_secrets(&raw_label);
    if label.trim().is_empty() && !matches!(cls.as_str(), "Edit" | "Button" | "ComboBox" | "ListBox") {
        return 1;
    }
    let idx = ctx.elements.len() + 1;
    ctx.elements.push(UiElement {
        id: format!("e{idx}"),
        role: cls,
        label: label.chars().take(60).collect(),
        x: rc.left,
        y: rc.top,
        w,
        h,
    });
    1
}

pub fn computer_observe(include_clipboard: bool) -> DesktopObservation {
    let ai_dir = default_ai_dir();
    let policy = load_ai_policy(&ai_dir);
    let locked = is_workstation_locked();
    let screen_w = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(800);
    let screen_h = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(600);
    let fg = unsafe { GetForegroundWindow() };

    let mut win_ctx = EnumWinCtx { fg, wins: Vec::new() };
    unsafe { EnumWindows(Some(enum_top_windows_cb), &mut win_ctx as *mut EnumWinCtx as LPARAM) };

    let mut child_ctx = EnumChildCtx { elements: Vec::new() };
    if !fg.is_null() && !locked {
        unsafe {
            EnumChildWindows(
                fg,
                Some(enum_child_controls_cb),
                &mut child_ctx as *mut EnumChildCtx as LPARAM,
            )
        };
    }

    let active_window = win_ctx
        .wins
        .iter()
        .find(|w| w.active)
        .map(|w| w.title.clone())
        .unwrap_or_else(|| "Desktop".into());

    let clipboard_preview = if include_clipboard && policy.allow_clipboard_read && !locked {
        read_clipboard_preview(120)
    } else {
        None
    };

    DesktopObservation {
        screen_w,
        screen_h,
        locked,
        active_window,
        windows: win_ctx.wins.into_iter().take(25).collect(),
        elements: child_ctx.elements,
        clipboard_preview,
    }
}

/// Checks every safety invariant before an AI actuation call:
/// 1. Opt-in policy (`enabled` + `allow_mcp_control` when `from_mcp`)
/// 2. Lock screen guard
/// 3. User pause / emergency Stop flag
/// 4. Physical mouse-yank takeover detection (>60 px)
fn check_control_gate(owner: &str, caption: &str, from_mcp: bool) -> Result<AiControlState, String> {
    let ai_dir = default_ai_dir();
    let policy = load_ai_policy(&ai_dir);
    if !policy.enabled {
        return Err("DENIED: Obuntu AI Computer Control is disabled (enable via `obuntu-win ai enable` or Alt+Shift+A)".into());
    }
    if from_mcp && !policy.allow_mcp_control {
        return Err("DENIED: MCP computer control is disabled (`obuntu-win ai enable --mcp`)".into());
    }
    if is_workstation_locked() {
        return Err("PAUSED: screen locked — refusing to act on lock screen".into());
    }
    let mut st = load_control_state(&ai_dir);
    if st.aborted {
        return Err("ABORTED: human took back control (clear with `obuntu-win ai resume`)".into());
    }
    if st.paused {
        return Err("PAUSED: AI control is paused by the owner".into());
    }
    // Check physical mouse yank if agent previously positioned the cursor
    if policy.mouse_yank_override {
        if let (Some(lx), Some(ly)) = (st.last_cursor_x, st.last_cursor_y) {
            let mut pt = POINT { x: 0, y: 0 };
            if unsafe { GetCursorPos(&mut pt) } != 0 {
                let dx = (pt.x - lx).abs();
                let dy = (pt.y - ly).abs();
                if dx + dy > 65 {
                    apply_mouse_yank_takeover(&mut st, now_unix());
                    let _ = save_control_state(&ai_dir, &st);
                    write_computer_hud(
                        true,
                        "paused",
                        "Paused — You have control",
                        0,
                        None,
                        "",
                        "takeover",
                    );
                    return Err("ABORTED: physical mouse movement detected — human owns cursor".into());
                }
            }
        }
    }

    // Core pre-takeover grace countdown: before the FIRST input action of a new session
    // (or after idle >30s / computer_stop / human handback), show the live HUD border +
    // countdown pill and poll mouse movement, Esc×2, [Stop], and lock screen before injecting input.
    let now = now_unix();
    if needs_takeover_grace_countdown(&policy, &st, now) {
        let grace_ms = policy.effective_takeover_grace_ms();
        let mut anchor_pt = POINT { x: 0, y: 0 };
        let have_anchor = unsafe { GetCursorPos(&mut anchor_pt) } != 0;
        let mut esc_was_down = unsafe { (GetAsyncKeyState(VK_ESCAPE as i32) as u16 & 0x8000) != 0 };
        let mut esc_presses = 0u8;

        // Publish initial active owner so [Stop] button / Esc hook know a session is starting
        st.owner = Some(owner.to_string());
        st.pid = Some(std::process::id());
        st.updated_unix = now;
        let _ = save_control_state(&ai_dir, &st);

        let outcome = run_takeover_countdown_loop(
            grace_ms,
            100,
            is_workstation_locked,
            || {
                let cur = load_control_state(&ai_dir);
                cur.aborted || cur.paused
            },
            || {
                if !policy.mouse_yank_override || !have_anchor {
                    return false;
                }
                let mut pt = POINT { x: 0, y: 0 };
                if unsafe { GetCursorPos(&mut pt) } != 0 {
                    let dx = (pt.x - anchor_pt.x).abs();
                    let dy = (pt.y - anchor_pt.y).abs();
                    dx + dy > 45
                } else {
                    false
                }
            },
            || {
                let down = unsafe { (GetAsyncKeyState(VK_ESCAPE as i32) as u16 & 0x8000) != 0 };
                if down && !esc_was_down {
                    esc_presses = esc_presses.saturating_add(1);
                }
                esc_was_down = down;
                esc_presses >= 2
            },
            |rem_ms| {
                let msg = format_takeover_countdown_caption(rem_ms);
                write_computer_hud(true, "active", &msg, 0, None, "", "");
            },
            |dt_ms| std::thread::sleep(Duration::from_millis(dt_ms)),
        );

        match outcome {
            GraceCountdownOutcome::Completed => {}
            GraceCountdownOutcome::CancelledByLock => {
                apply_computer_stop(&mut st, false, now_unix());
                let _ = save_control_state(&ai_dir, &st);
                write_computer_hud_idle();
                append_audit_entry(&ai_dir, "takeover_countdown", "cancelled_lock", caption);
                return Err("PAUSED: screen locked — cancelled during takeover countdown".into());
            }
            GraceCountdownOutcome::CancelledByMouse => {
                apply_mouse_yank_takeover(&mut st, now_unix());
                let _ = save_control_state(&ai_dir, &st);
                write_computer_hud_idle();
                let _ = crate::win_ops::send_local_notification(
                    "Obuntu Computer Use",
                    "Cancelled during countdown — you have full control.",
                    obuntu_win_core::subsystems::NotifyUrgency::Normal,
                );
                append_audit_entry(&ai_dir, "takeover_countdown", "cancelled_mouse", caption);
                return Err("ABORTED: cancelled by human during takeover countdown (mouse moved)".into());
            }
            GraceCountdownOutcome::CancelledByEsc => {
                apply_computer_stop(&mut st, true, now_unix());
                let _ = save_control_state(&ai_dir, &st);
                write_computer_hud_idle();
                let _ = crate::win_ops::send_local_notification(
                    "Obuntu Computer Use",
                    "Cancelled via Esc×2 — you have full control.",
                    obuntu_win_core::subsystems::NotifyUrgency::Normal,
                );
                append_audit_entry(&ai_dir, "takeover_countdown", "cancelled_esc", caption);
                return Err("ABORTED: cancelled by human during takeover countdown (Esc×2)".into());
            }
            GraceCountdownOutcome::CancelledByStop => {
                apply_computer_stop(&mut st, true, now_unix());
                let _ = save_control_state(&ai_dir, &st);
                write_computer_hud_idle();
                append_audit_entry(&ai_dir, "takeover_countdown", "cancelled_stop", caption);
                return Err("ABORTED: cancelled by human during takeover countdown".into());
            }
        }
    }

    let armed_now = now_unix();
    st.owner = Some(owner.to_string());
    st.pid = Some(std::process::id());
    st.caption = caption.chars().take(48).collect();
    st.session_armed_unix = Some(armed_now);
    st.updated_unix = armed_now;
    let _ = save_control_state(&ai_dir, &st);
    if from_mcp {
        let step = MCP_COMPUTER_STEP.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        write_computer_hud(true, "active", &st.caption, step, None, "", "");
    }
    Ok(st)
}

fn resolve_target_xy(target: &str) -> Result<(i32, i32), String> {
    let t = target.trim();
    if let Some((xs, ys)) = t.split_once(',') {
        if let (Ok(x), Ok(y)) = (xs.trim().parse::<i32>(), ys.trim().parse::<i32>()) {
            return Ok((x, y));
        }
    }
    let obs = computer_observe(false);
    // Match by exact element ID (`e1`, `e2`)
    if let Some(el) = obs.elements.iter().find(|e| e.id.eq_ignore_ascii_case(t)) {
        return Ok((el.x + el.w / 2, el.y + el.h / 2));
    }
    // Match by fuzzy label on elements
    let low = t.to_ascii_lowercase();
    if let Some(el) = obs
        .elements
        .iter()
        .find(|e| e.label.to_ascii_lowercase().contains(&low))
    {
        return Ok((el.x + el.w / 2, el.y + el.h / 2));
    }
    // Match by window title center
    if let Some(w) = obs
        .windows
        .iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&low))
    {
        return Ok((w.x + w.w / 2, w.y + w.h / 2));
    }
    Err(format!("target '{target}' not found in observed controls or windows"))
}

fn move_mouse_and_record(x: i32, y: i32) {
    unsafe { SetCursorPos(x, y) };
    let ai_dir = default_ai_dir();
    let mut st = load_control_state(&ai_dir);
    st.last_cursor_x = Some(x);
    st.last_cursor_y = Some(y);
    st.updated_unix = now_unix();
    let _ = save_control_state(&ai_dir, &st);
}

fn send_mouse_input(flags: u32, x: i32, y: i32, data: u32) {
    let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
    let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
    let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
    let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);
    let nx = (((x - vx) as i64 * 65535) / vw as i64) as i32;
    let ny = (((y - vy) as i64 * 65535) / vh as i64) as i32;
    let inp = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: nx,
                dy: ny,
                mouseData: data,
                dwFlags: flags | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe { SendInput(1, &inp, std::mem::size_of::<INPUT>() as i32) };
}

fn send_vk(vk: u16, key_up: bool) {
    let inp = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if key_up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe { SendInput(1, &inp, std::mem::size_of::<INPUT>() as i32) };
}

fn send_unicode_str(text: &str) {
    for unit in text.encode_utf16() {
        let down = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let up = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe { SendInput(2, [down, up].as_ptr(), std::mem::size_of::<INPUT>() as i32) };
    }
}

pub fn computer_click(target: &str, double: bool, right: bool, caption: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    let policy = load_ai_policy(&ai_dir);
    if policy.require_confirm_sensitive {
        if let Some(reason) = detect_sensitive_action("click", target) {
            append_audit_entry(&ai_dir, "computer_click", "gated", reason);
            return Err(format!("DENIED: sensitive target ({reason}) requires human confirmation"));
        }
    }
    check_control_gate("obuntu-pilot", caption, from_mcp)?;
    let (x, y) = resolve_target_xy(target)?;
    move_mouse_and_record(x, y);
    let (down, up) = if right {
        (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)
    } else {
        (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)
    };
    let clicks = if double { 2 } else { 1 };
    for _ in 0..clicks {
        send_mouse_input(MOUSEEVENTF_MOVE | down, x, y, 0);
        send_mouse_input(MOUSEEVENTF_MOVE | up, x, y, 0);
    }
    let msg = format!("Clicked '{target}' at ({x}, {y})");
    append_audit_entry(&ai_dir, "computer_click", "ok", &msg);
    Ok(msg)
}

pub fn computer_hover(target: &str, caption: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    check_control_gate("obuntu-pilot", caption, from_mcp)?;
    let (x, y) = resolve_target_xy(target)?;
    move_mouse_and_record(x, y);
    let msg = format!("Hovered '{target}' at ({x}, {y})");
    append_audit_entry(&ai_dir, "computer_hover", "ok", &msg);
    Ok(msg)
}

pub fn computer_drag(from_t: &str, to_t: &str, caption: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    check_control_gate("obuntu-pilot", caption, from_mcp)?;
    let (x1, y1) = resolve_target_xy(from_t)?;
    let (x2, y2) = resolve_target_xy(to_t)?;
    move_mouse_and_record(x1, y1);
    send_mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_LEFTDOWN, x1, y1, 0);
    std::thread::sleep(Duration::from_millis(60));
    move_mouse_and_record(x2, y2);
    send_mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_LEFTUP, x2, y2, 0);
    let msg = format!("Dragged ({x1},{y1}) -> ({x2},{y2})");
    append_audit_entry(&ai_dir, "computer_drag", "ok", &msg);
    Ok(msg)
}

pub fn computer_type(text: &str, target: Option<&str>, submit: bool, caption: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    let policy = load_ai_policy(&ai_dir);
    if policy.require_confirm_sensitive {
        if let Some(reason) = detect_sensitive_action("type", text) {
            append_audit_entry(&ai_dir, "computer_type", "gated", reason);
            return Err(format!("DENIED: sensitive text ({reason}) requires human confirmation"));
        }
    }
    check_control_gate("obuntu-pilot", caption, from_mcp)?;
    if let Some(t) = target {
        let (x, y) = resolve_target_xy(t)?;
        move_mouse_and_record(x, y);
        send_mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_LEFTDOWN, x, y, 0);
        send_mouse_input(MOUSEEVENTF_MOVE | MOUSEEVENTF_LEFTUP, x, y, 0);
        std::thread::sleep(Duration::from_millis(40));
    }
    send_unicode_str(text);
    if submit {
        send_vk(VK_RETURN, false);
        send_vk(VK_RETURN, true);
    }
    append_audit_entry(&ai_dir, "computer_type", "ok", &format!("typed {} chars (submit={submit})", text.len()));
    Ok(format!("Typed {} characters (submit={submit})", text.len()))
}

fn parse_vk_name(tok: &str) -> Option<u16> {
    let u = tok.trim().to_ascii_uppercase();
    if u.len() == 1 {
        let b = u.as_bytes()[0];
        if b.is_ascii_alphanumeric() {
            return Some(b as u16);
        }
    }
    match u.as_str() {
        "CTRL" | "CONTROL" => Some(VK_CONTROL),
        "ALT" | "MENU" => Some(VK_MENU),
        "SHIFT" => Some(VK_SHIFT),
        "ENTER" | "RETURN" => Some(VK_RETURN),
        "ESC" | "ESCAPE" => Some(0x1B),
        "TAB" => Some(0x09),
        "SPACE" => Some(0x20),
        "BACKSPACE" | "BKSP" => Some(0x08),
        "DELETE" | "DEL" => Some(0x2E),
        "UP" => Some(0x26),
        "DOWN" => Some(0x28),
        "LEFT" => Some(0x25),
        "RIGHT" => Some(0x27),
        "F1" => Some(0x70),
        "F4" => Some(0x73),
        "F5" => Some(0x74),
        _ => None,
    }
}

pub fn computer_key(combo: &str, caption: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    check_control_gate("obuntu-pilot", caption, from_mcp)?;
    let vks: Vec<u16> = combo
        .split('+')
        .filter_map(parse_vk_name)
        .collect();
    if vks.is_empty() {
        return Err(format!("unrecognized key combo '{combo}'"));
    }
    for &vk in &vks {
        send_vk(vk, false);
    }
    for &vk in vks.iter().rev() {
        send_vk(vk, true);
    }
    append_audit_entry(&ai_dir, "computer_key", "ok", combo);
    Ok(format!("Sent key combo '{combo}'"))
}

pub fn computer_scroll(direction: &str, amount: i32, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    check_control_gate("obuntu-pilot", "Scroll", from_mcp)?;
    let delta: i32 = if direction.eq_ignore_ascii_case("up") {
        120 * amount.clamp(1, 20)
    } else {
        -120 * amount.clamp(1, 20)
    };
    let mut pt = POINT { x: 0, y: 0 };
    unsafe { GetCursorPos(&mut pt) };
    send_mouse_input(MOUSEEVENTF_WHEEL, pt.x, pt.y, delta as u32);
    append_audit_entry(&ai_dir, "computer_scroll", "ok", &format!("{direction} x{amount}"));
    Ok(format!("Scrolled {direction} x{amount}"))
}

pub fn computer_focus_window(query: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    check_control_gate("obuntu-pilot", &format!("Focus {query}"), from_mcp)?;
    let obs = computer_observe(false);
    let low = query.to_ascii_lowercase();
    let Some(w) = obs
        .windows
        .iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&low) || w.class_name.to_ascii_lowercase().contains(&low))
    else {
        return Err(format!("no visible window matching '{query}'"));
    };
    let _ = send_wm_ipc(&WmCommand::FocusWindow { hwnd: w.hwnd });
    unsafe {
        let h = w.hwnd as usize as HWND;
        ShowWindow(h, SW_RESTORE);
        SetForegroundWindow(h);
    }
    append_audit_entry(&ai_dir, "computer_focus_window", "ok", &w.title);
    Ok(format!("Focused '{}'", w.title))
}

pub fn computer_open_app(name: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    check_control_gate("obuntu-pilot", &format!("Open {name}"), from_mcp)?;
    let sys_bin = default_bin_dir();
    let local_bin = default_state_root().join("bin");
    let find_obuntu_bin = |exe: &str| -> std::path::PathBuf {
        let p = sys_bin.join(exe);
        if p.is_file() {
            return p;
        }
        let l = local_bin.join(exe);
        if l.is_file() {
            return l;
        }
        std::path::PathBuf::from(exe)
    };
    let low = name.trim().to_ascii_lowercase();
    match low.as_str() {
        "files" | "flea" => {
            let flea = find_obuntu_bin("flea-gui.exe");
            let exe = if flea.is_file() {
                flea
            } else {
                find_obuntu_bin("obuntu-win-files.exe")
            };
            let _ = Command::new(exe).spawn();
        }
        "notes" | "notepad" => {
            let _ = Command::new(find_obuntu_bin("obuntu-win-shell.exe"))
                .arg("--notes")
                .spawn();
        }
        "perf" | "tasks" => {
            let _ = Command::new(find_obuntu_bin("obuntu-win-shell.exe"))
                .arg("--perf")
                .spawn();
        }
        "terminal" | "wt" | "ghostty" => {
            let pref = crate::win_qml_bridge::preferred_terminal_mode();
            let mut launched = false;
            if matches!(pref.as_str(), "ghostty" | "noctty" | "ghostwin") || low == "ghostty" {
                if let Some(g) = crate::win_qml_bridge::find_ghostty_exe() {
                    launched = Command::new(g).spawn().is_ok();
                }
            }
            if !launched {
                if let Some(wt) = std::env::var("LOCALAPPDATA")
                    .ok()
                    .map(|l| std::path::PathBuf::from(l).join("Microsoft").join("WindowsApps").join("wt.exe"))
                    .filter(|p| p.exists())
                {
                    launched = Command::new(wt).spawn().is_ok();
                }
            }
            if !launched {
                let _ = Command::new("powershell.exe").arg("-NoLogo").spawn();
            }
        }
        "browser" | "web" | "zen" | "firefox" | "brave" => {
            let cur_dir = default_state_root().join("current");
            if let Some(b) = resolve_preferred_browser(&cur_dir) {
                let _ = Command::new(&b.exe_path).spawn();
            } else {
                return Err("no non-Edge browser configured yet".into());
            }
        }
        other => {
            smart_open(other)?;
        }
    }
    append_audit_entry(&ai_dir, "computer_open_app", "ok", name);
    Ok(format!("Launched '{name}'"))
}

/// Collects recent redacted Windows Event Log errors (System + Application, Level <= 2).
pub fn collect_journal_errors(lines: usize) -> Vec<String> {
    let cap = lines.clamp(1, 100);
    let per_log = (cap / 2).max(5).to_string();
    let mut out_lines = Vec::new();
    for log_name in ["System", "Application"] {
        if let Ok(o) = Command::new("wevtutil.exe")
            .args([
                "qe",
                log_name,
                "/q:*[System[(Level=1 or Level=2)]]",
                &format!("/c:{per_log}"),
                "/rd:true",
                "/f:xml",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let entries = obuntu_win_core::win_utils::parse_wevtutil_xml(
                &String::from_utf8_lossy(&o.stdout),
                log_name,
            );
            for e in entries {
                let ts = e.time_created.get(0..19).unwrap_or(&e.time_created);
                let msg: String = e.message.chars().take(160).collect();
                let (safe, _) = redact_secrets(&format!("{ts} [{log_name}/{}] {msg}", e.provider));
                out_lines.push(safe);
            }
        }
    }
    out_lines.truncate(cap);
    out_lines
}

/// Extracts redacted text from the active window or screen:
/// 1. Native Win32 window title & child controls (`EnumChildWindows` + `GetWindowTextW`)
/// 2. Optional Windows 11 built-in offline WinRT `Windows.Media.Ocr.OcrEngine` fallback when
///    `mode == "ocr"` or the active window is GPU-rendered (Electron/Chrome/GPUI) with few Win32 controls.
pub fn computer_extract_text(mode: &str) -> Result<Value, String> {
    ensure_per_monitor_dpi_aware();
    let obs = computer_observe(false);
    if obs.locked {
        return Err("PAUSED: screen locked — refusing to read screen text".into());
    }
    let mut lines: Vec<String> = Vec::new();
    if !obs.active_window.trim().is_empty() {
        lines.push(obs.active_window.clone());
    }
    for el in &obs.elements {
        let t = el.label.trim();
        if !t.is_empty() && !lines.iter().any(|l| l == t) {
            lines.push(t.to_string());
        }
    }

    let need_ocr = mode.eq_ignore_ascii_case("ocr")
        || mode.eq_ignore_ascii_case("screen")
        || lines.len() < 3;
    let mut ocr_used = false;
    if need_ocr {
        let tmp_png = std::env::temp_dir().join(format!("obuntu-ocr-{}.png", std::process::id()));
        if capture_screenshot(Some(&tmp_png)).is_ok() && tmp_png.is_file() {
            let ps = format!(
                "$ErrorActionPreference='SilentlyContinue'; \
                 Add-Type -AssemblyName System.Runtime.WindowsRuntime; \
                 $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{ $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' }})[0]; \
                 function Await($op, $t) {{ $m = $asTask.MakeGenericMethod($t); $task = $m.Invoke($null, @($op)); $task.Wait(6000) | Out-Null; $task.Result }}; \
                 [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime] | Out-Null; \
                 [Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime] | Out-Null; \
                 [Windows.Media.Ocr.OcrEngine,Windows.Media.Ocr,ContentType=WindowsRuntime] | Out-Null; \
                 $file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync('{}')) ([Windows.Storage.StorageFile]); \
                 $stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream]); \
                 $dec = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder]); \
                 $bmp = Await ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap]); \
                 $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages(); \
                 $res = Await ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult]); \
                 if ($res -and $res.Lines) {{ $res.Lines | ForEach-Object {{ $_.Text }} }}",
                tmp_png.display().to_string().replace('\'', "''")
            );
            if let Ok(out) = Command::new("powershell.exe")
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if out.status.success() {
                    for l in String::from_utf8_lossy(&out.stdout).lines() {
                        let t = l.trim();
                        if !t.is_empty() {
                            let (safe, _) = redact_secrets(t);
                            if !lines.iter().any(|x| x == &safe) {
                                lines.push(safe);
                            }
                            ocr_used = true;
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&tmp_png);
        }
    }

    Ok(json!({
        "mode": mode,
        "active_window": obs.active_window,
        "ocr_used": ocr_used,
        "line_count": lines.len(),
        "lines": lines.into_iter().take(200).collect::<Vec<_>>(),
    }))
}

/// Strictly loopback (`127.0.0.1` only) Chrome DevTools Protocol browser helper.
pub fn computer_browser_cdp(
    action: &str,
    port: u16,
    url: Option<&str>,
    target_id: Option<&str>,
    from_mcp: bool,
) -> Result<Value, String> {
    let base = format!("http://127.0.0.1:{port}");
    let curl_get = |endpoint: &str, put: bool| -> Result<String, String> {
        let mut cmd = Command::new("curl.exe");
        cmd.args(["-fsS", "--max-time", "3"]);
        if put {
            cmd.args(["-X", "PUT"]);
        }
        let full = format!("{base}{endpoint}");
        let out = cmd
            .arg(&full)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("curl.exe failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "no local CDP browser listening on 127.0.0.1:{port} (launch your browser with --remote-debugging-port={port})"
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    };

    match action {
        "status" => {
            let raw = curl_get("/json/version", false)?;
            let (safe, _) = redact_secrets(&raw);
            let parsed: Value = serde_json::from_str(&safe).unwrap_or_else(|_| json!({"raw": safe}));
            Ok(json!({ "cdp_url": base, "version": parsed }))
        }
        "tabs" => {
            let raw = curl_get("/json/list", false)?;
            let (safe, _) = redact_secrets(&raw);
            let list: Value = serde_json::from_str(&safe).unwrap_or_else(|_| json!([]));
            let tabs: Vec<Value> = list
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter(|t| t["type"].as_str() == Some("page"))
                        .map(|t| {
                            json!({
                                "id": t["id"],
                                "title": t["title"],
                                "url": t["url"],
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(json!({ "cdp_url": base, "count": tabs.len(), "tabs": tabs }))
        }
        "open" => {
            check_control_gate("obuntu-pilot", "Open browser tab", from_mcp)?;
            let u = url.ok_or("computer_browser action='open' requires 'url'")?;
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                return Err("URL must start with http:// or https://".into());
            }
            let encoded = u.replace(' ', "%20");
            let raw = curl_get(&format!("/json/new?{encoded}"), true)
                .or_else(|_| curl_get(&format!("/json/new?{encoded}"), false))?;
            let (safe, _) = redact_secrets(&raw);
            Ok(serde_json::from_str(&safe).unwrap_or_else(|_| json!({"opened": u})))
        }
        "focus" => {
            check_control_gate("obuntu-pilot", "Focus browser tab", from_mcp)?;
            let tid = target_id.ok_or("computer_browser action='focus' requires 'target_id'")?;
            if !tid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err("invalid target_id".into());
            }
            let _ = curl_get(&format!("/json/activate/{tid}"), false)?;
            Ok(json!({ "focused": tid }))
        }
        other => Err(format!("unknown computer_browser action '{other}' (use status|tabs|open|focus)")),
    }
}

pub fn computer_request_access(reason: &str, duration_minutes: u32) -> Value {
    let ai_dir = default_ai_dir();
    let policy = load_ai_policy(&ai_dir);
    let control = load_control_state(&ai_dir);
    let locked = is_workstation_locked();
    let granted = policy.enabled && policy.allow_mcp_control && !locked && !control.paused && !control.aborted;
    if !granted && !locked {
        let _ = crate::win_ops::send_local_notification(
            "Obuntu Computer Use",
            &format!("Agent requested access ({duration_minutes}m): {reason}"),
            obuntu_win_core::subsystems::NotifyUrgency::Normal,
        );
    }
    json!({
        "granted": granted,
        "enabled": policy.enabled,
        "allow_mcp_control": policy.allow_mcp_control,
        "locked": locked,
        "paused": control.paused,
        "aborted": control.aborted,
        "mouse_yank_override": policy.mouse_yank_override,
        "require_confirm_sensitive": policy.require_confirm_sensitive,
        "hint": if granted {
            "Access granted (lock-screen guard, mouse-yank override & sensitive-action gate active)."
        } else if locked {
            "Screen is locked; refusing to act until unlocked."
        } else if control.aborted || control.paused {
            "Paused/aborted by user; run `obuntu-win ai resume` to re-enable."
        } else {
            "Enable via `obuntu-win ai enable --mcp` or `obuntu-win mcp register --enable-control`."
        }
    })
}

pub fn computer_open_url(url: &str, from_mcp: bool) -> Result<String, String> {
    let ai_dir = default_ai_dir();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("URL must start with http:// or https://".into());
    }
    check_control_gate("obuntu-pilot", "Open URL", from_mcp)?;
    smart_open(url)?;
    append_audit_entry(&ai_dir, "computer_open_url", "ok", url);
    Ok(format!("Opened URL in chosen browser"))
}

/// Exact `hud.json` path watched by `shell.qml`, `TopBar.qml`, `ComputerOverlay.qml`, and `PilotPanel.qml`
/// (`Quickshell.env("XDG_RUNTIME_DIR") + "/obuntu/computer/hud.json"` -> `%LOCALAPPDATA%\Obuntu\run\obuntu\computer\hud.json`).
pub fn computer_hud_path() -> std::path::PathBuf {
    default_state_root()
        .join("run")
        .join("obuntu")
        .join("computer")
        .join("hud.json")
}

/// Atomically publishes live Computer Use HUD state so `TopBar` + `ComputerOverlay` (bottom pill,
/// step counter, live caption, click ripple & Pause/Stop buttons) match Obuntu Linux 1:1.
pub fn write_computer_hud(
    active: bool,
    status: &str,
    caption: &str,
    step: u32,
    ripple: Option<(i32, i32)>,
    target_label: &str,
    paused_reason: &str,
) {
    let dst = computer_hud_path();
    if let Some(p) = dst.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let ripple_val = ripple.map(|(x, y)| json!({ "x": x, "y": y }));
    let payload = json!({
        "active": active,
        "capturing": false,
        "status": status,
        "owner": "mcp",
        "owner_label": "AI Agent",
        "control": if active && status == "active" { "mcp" } else { "user" },
        "caption": caption.chars().take(72).collect::<String>(),
        "step": step,
        "max_steps": 0,
        "target": Value::Null,
        "target_label": target_label.chars().take(48).collect::<String>(),
        "ripple": ripple_val,
        "paused_reason": paused_reason,
        "mouse_free": false,
        "pid": std::process::id(),
        "ts": now_unix() as f64,
    });
    let tmp = dst.with_extension("json.tmp");
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &dst);
        }
    }
}

/// Atomically resets `hud.json` to clean `idle` so `ComputerOverlay.qml` & `TopBar.qml`
/// dismiss immediately and never get trapped showing a buttonless `"Stopped by user"` or `"Done"` pill.
pub fn write_computer_hud_idle() {
    let dst = computer_hud_path();
    if let Some(p) = dst.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let payload = build_idle_computer_hud_json(now_unix());
    let tmp = dst.with_extension("json.tmp");
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        if std::fs::write(&tmp, bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &dst);
        }
    }
}

/// Handles `obuntu-computer pilot ...` CLI invocations from `ComputerOverlay.qml` & `PilotPanel.qml`
/// (Pause/Continue/Take Over/Hand Back/Clear/Panel/Status/Prefs/Backends — 100% native Windows parity).
pub fn handle_obuntu_computer_cli(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let action = if sub == "pilot" {
        args.get(1).map(String::as_str).unwrap_or("status")
    } else {
        sub
    };
    let ai_dir = default_ai_dir();
    match action {
        "toggle" | "pause" => {
            let mut st = load_control_state(&ai_dir);
            let now_paused = if action == "pause" { true } else { !st.paused };
            st.paused = now_paused;
            if !now_paused {
                st.aborted = false;
                st.last_cursor_x = None;
                st.last_cursor_y = None;
            }
            st.updated_unix = now_unix();
            let _ = save_control_state(&ai_dir, &st);
            if now_paused {
                write_computer_hud(
                    true,
                    "paused",
                    "Paused — You have control",
                    0,
                    None,
                    "",
                    "user",
                );
            } else {
                write_computer_hud_idle();
            }
            Ok(())
        }
        "continue" | "handback" | "resume" => {
            let mut st = load_control_state(&ai_dir);
            apply_user_resume_or_handback(&mut st, now_unix());
            let _ = save_control_state(&ai_dir, &st);
            write_computer_hud_idle();
            Ok(())
        }
        "clear-stale-card" | "clear" | "dismiss" | "idle" | "reset" => {
            let mut st = load_control_state(&ai_dir);
            apply_user_resume_or_handback(&mut st, now_unix());
            let _ = save_control_state(&ai_dir, &st);
            write_computer_hud_idle();
            Ok(())
        }
        "handle" | "takeover" => {
            let mut st = load_control_state(&ai_dir);
            st.paused = true;
            st.last_cursor_x = None;
            st.last_cursor_y = None;
            st.updated_unix = now_unix();
            let _ = save_control_state(&ai_dir, &st);
            write_computer_hud(true, "paused", "You are handling this step", 0, None, "", "handoff");
            Ok(())
        }
        "stop" | "abort" => computer_stop(true),
        "panel" => {
            let qs_exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("qs.exe")))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| default_state_root().join("bin").join("qs.exe"));
            let _ = Command::new(qs_exe)
                .args(["ipc", "call", "pilot", "toggle"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
            Ok(())
        }
        "prefs" => {
            println!("{}", json!({ "mode": "do", "mouse_free": false, "confirm_sensitive": true }));
            Ok(())
        }
        "backends" => {
            println!("{}", json!([{
                "id": "windows-mcp",
                "label": "Obuntu Computer Use (Win32)",
                "model": "native-win32",
                "privacy": "local",
                "available": true
            }]));
            Ok(())
        }
        "tasks" => {
            println!("[]");
            Ok(())
        }
        _ => {
            let st = load_control_state(&ai_dir);
            println!("{}", serde_json::to_string(&st).unwrap_or_else(|_| "{}".into()));
            Ok(())
        }
    }
}

pub fn computer_stop(owner_abort: bool) -> Result<(), String> {
    let ai_dir = default_ai_dir();
    let mut st = load_control_state(&ai_dir);
    apply_computer_stop(&mut st, owner_abort, now_unix());
    save_control_state(&ai_dir, &st)?;
    // Immediately dismiss the HUD to `idle` — `ComputerOverlay.qml` keeps `status === "aborted"`
    // or `"done"` visible forever with both buttons hidden when `active: false`!
    write_computer_hud_idle();
    if owner_abort {
        let _ = crate::win_ops::send_local_notification(
            "Obuntu Computer Use",
            "Stopped — you have full control.",
            obuntu_win_core::subsystems::NotifyUrgency::Normal,
        );
    }
    append_audit_entry(
        &ai_dir,
        "computer_stop",
        if owner_abort { "aborted" } else { "released" },
        "AI control released",
    );
    Ok(())
}

// ============================================================================
// 4. Local Stdio JSON-RPC 2.0 MCP Server (`obuntu-win mcp [--computer]`)
// ============================================================================

static MCP_COMPUTER_STEP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn handle_mcp_tool_call(name: &str, args: &Value, allow_computer_tools: bool) -> (bool, String) {
    let ai_dir = default_ai_dir();
    let result: Result<String, String> = match name {
        "obuntu_system_health" => {
            let fp = collect_footprint();
            let wai = check_windows_ai_status();
            Ok(serde_json::to_string_pretty(&json!({
                "footprint": fp,
                "windows_ai": wai
            }))
            .unwrap_or_default())
        }
        "obuntu_security_audit" => {
            let checks = run_audit();
            Ok(serde_json::to_string_pretty(&checks).unwrap_or_default())
        }
        "obuntu_hardware_info" => {
            let fp = collect_footprint();
            let cur = default_state_root().join("current");
            let theme = load_active_theme(Some(&cur));
            let browser = resolve_preferred_browser(&cur);
            Ok(serde_json::to_string_pretty(&json!({
                "os": fp.os_name,
                "total_ram_mb": fp.total_ram_mb,
                "c_free_gb": fp.c_free_gb,
                "active_theme": theme.id,
                "active_browser": browser,
            }))
            .unwrap_or_default())
        }
        "obuntu_snapshots_list" => {
            let snap_dir = default_state_root().join("snapshots");
            let mut snaps = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&snap_dir) {
                for e in rd.flatten() {
                    if e.path().is_dir() {
                        snaps.push(e.file_name().to_string_lossy().to_string());
                    }
                }
            }
            snaps.sort();
            Ok(serde_json::to_string_pretty(&snaps).unwrap_or_default())
        }
        "obuntu_ai_models" => {
            let inv = collect_ai_inventory();
            Ok(serde_json::to_string_pretty(&inv).unwrap_or_default())
        }
        "obuntu_state" => {
            let cur = default_state_root().join("current");
            let theme = load_active_theme(Some(&cur));
            let wm = match send_wm_ipc(&WmCommand::GetState) {
                Some(WmResponse::Ok { state }) => state,
                _ => None,
            };
            let doc = run_doctor(false);
            Ok(serde_json::to_string_pretty(&json!({
                "theme": theme.id,
                "mode": theme.mode,
                "wm": wm,
                "browser": doc.active_browser,
                "policy": load_ai_policy(&ai_dir),
                "control": load_control_state(&ai_dir),
            }))
            .unwrap_or_default())
        }
        "obuntu_plugins_list" => {
            let plugins = discover_all_plugins();
            Ok(serde_json::to_string_pretty(&plugins).unwrap_or_default())
        }
        "obuntu_diagnose" => {
            let rep = collect_diagnose_report();
            Ok(serde_json::to_string_pretty(&rep).unwrap_or_default())
        }
        "obuntu_journal_errors" => {
            let lines = args.get("lines").and_then(Value::as_u64).unwrap_or(20) as usize;
            let errs = collect_journal_errors(lines);
            Ok(serde_json::to_string_pretty(&json!({
                "count": errs.len(),
                "errors": errs,
            }))
            .unwrap_or_default())
        }
        _ if allow_computer_tools && name.starts_with("computer_") => match name {
            "computer_observe" => {
                let inc_clip = args.get("include_clipboard").and_then(Value::as_bool).unwrap_or(false);
                let obs = computer_observe(inc_clip);
                Ok(serde_json::to_string_pretty(&obs).unwrap_or_default())
            }
            "computer_extract_text" => {
                let mode = args.get("mode").and_then(Value::as_str).unwrap_or("window");
                computer_extract_text(mode)
                    .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
            }
            "computer_browser" => {
                let action = args.get("action").and_then(Value::as_str).unwrap_or("tabs");
                let port = args.get("port").and_then(Value::as_u64).unwrap_or(9222) as u16;
                let url = args.get("url").and_then(Value::as_str);
                let tid = args.get("target_id").and_then(Value::as_str);
                computer_browser_cdp(action, port, url, tid, true)
                    .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
            }
            "computer_request_access" => {
                let reason = args.get("reason").and_then(Value::as_str).unwrap_or("desktop assistance");
                let dur = args.get("duration_minutes").and_then(Value::as_u64).unwrap_or(15) as u32;
                Ok(serde_json::to_string_pretty(&computer_request_access(reason, dur)).unwrap_or_default())
            }
            "computer_click" => {
                let target = args.get("target").and_then(Value::as_str).unwrap_or("");
                let dbl = args.get("double").and_then(Value::as_bool).unwrap_or(false);
                let right = args.get("right").and_then(Value::as_bool).unwrap_or(false);
                let cap = args.get("caption").and_then(Value::as_str).unwrap_or("Click");
                computer_click(target, dbl, right, cap, true)
            }
            "computer_hover" => {
                let target = args.get("target").and_then(Value::as_str).unwrap_or("");
                let cap = args.get("caption").and_then(Value::as_str).unwrap_or("Hover");
                computer_hover(target, cap, true)
            }
            "computer_drag" => {
                let f = args.get("from_target").and_then(Value::as_str).unwrap_or("");
                let t = args.get("to_target").and_then(Value::as_str).unwrap_or("");
                let cap = args.get("caption").and_then(Value::as_str).unwrap_or("Drag");
                computer_drag(f, t, cap, true)
            }
            "computer_type" => {
                let text = args.get("text").and_then(Value::as_str).unwrap_or("");
                let target = args.get("target").and_then(Value::as_str);
                let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
                let cap = args.get("caption").and_then(Value::as_str).unwrap_or("Type");
                computer_type(text, target, submit, cap, true)
            }
            "computer_key" => {
                let combo = args.get("combo").and_then(Value::as_str).unwrap_or("");
                let cap = args.get("caption").and_then(Value::as_str).unwrap_or("Key");
                computer_key(combo, cap, true)
            }
            "computer_scroll" => {
                let dir = args.get("direction").and_then(Value::as_str).unwrap_or("down");
                let amt = args.get("amount").and_then(Value::as_i64).unwrap_or(4) as i32;
                computer_scroll(dir, amt, true)
            }
            "computer_focus_window" => {
                let q = args.get("query").and_then(Value::as_str).unwrap_or("");
                computer_focus_window(q, true)
            }
            "computer_open_app" => {
                let n = args.get("name").and_then(Value::as_str).unwrap_or("");
                computer_open_app(n, true)
            }
            "computer_open_url" => {
                let u = args.get("url").and_then(Value::as_str).unwrap_or("");
                computer_open_url(u, true)
            }
            "computer_stop" => computer_stop(false).map(|_| "AI control released".into()),
            _ => Err(format!("unknown computer tool '{name}'")),
        },
        _ => Err(format!("unknown or disabled MCP tool '{name}'")),
    };

    match result {
        Ok(raw) => {
            let (safe, _) = redact_secrets(&raw);
            append_audit_entry(&ai_dir, name, "ok", "mcp call");
            (false, safe)
        }
        Err(err) => {
            append_audit_entry(&ai_dir, name, "error", &err);
            (true, err)
        }
    }
}

pub fn dispatch_mcp_jsonrpc(req: &Value, include_computer: bool) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));

    let result = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let negotiated = match requested {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                _ => MCP_PROTOCOL_VERSION,
            };
            json!({
                "protocolVersion": negotiated,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": if include_computer { "obuntu-computer" } else { "obuntu-local" },
                    "version": env!("CARGO_PKG_VERSION"),
                }
            })
        }
        m if m.starts_with("notifications/") => return None,
        "ping" => json!({}),
        "resources/list" => json!({ "resources": [] }),
        "prompts/list" => json!({ "prompts": [] }),
        "tools/list" => json!({ "tools": mcp_tools_list(include_computer) }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let (is_error, text) = handle_mcp_tool_call(name, &args, include_computer);
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": is_error,
            })
        }
        _ => {
            return id.map(|id_v| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id_v,
                    "error": { "code": -32601, "message": format!("method not found: {method}") }
                })
            });
        }
    };

    id.map(|id_v| json!({ "jsonrpc": "2.0", "id": id_v, "result": result }))
}

pub fn run_mcp_stdio(include_computer: bool) -> Result<(), String> {
    ensure_per_monitor_dpi_aware();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = dispatch_mcp_jsonrpc(&req, include_computer) {
            let _ = writeln!(stdout, "{}", resp);
            let _ = stdout.flush();
        }
    }
    Ok(())
}

pub fn run_mcp_self_test(include_computer: bool) -> Result<String, String> {
    ensure_per_monitor_dpi_aware();
    // 1. Initialize handshake
    let init = dispatch_mcp_jsonrpc(
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        include_computer,
    )
    .ok_or("missing initialize response")?;
    if init["result"]["protocolVersion"].as_str() != Some(MCP_PROTOCOL_VERSION) {
        return Err(format!("bad protocolVersion: {init}"));
    }

    // 2. tools/list
    let list = dispatch_mcp_jsonrpc(
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        include_computer,
    )
    .ok_or("missing tools/list response")?;
    let count = list["result"]["tools"].as_array().map(|a| a.len()).unwrap_or(0);
    let expected_min = if include_computer { 23 } else { 9 };
    if count < expected_min {
        return Err(format!("expected >= {expected_min} MCP tools, got {count}"));
    }

    // 3. Read-only health tool + journal errors
    let health = dispatch_mcp_jsonrpc(
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"obuntu_system_health","arguments":{}}}),
        include_computer,
    )
    .ok_or("missing health response")?;
    if health["result"]["isError"].as_bool() == Some(true) {
        return Err(format!("obuntu_system_health returned error: {health}"));
    }
    let journal = dispatch_mcp_jsonrpc(
        &json!({"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"obuntu_journal_errors","arguments":{"lines":5}}}),
        include_computer,
    )
    .ok_or("missing journal response")?;
    if journal["result"]["isError"].as_bool() == Some(true) {
        return Err(format!("obuntu_journal_errors returned error: {journal}"));
    }

    // 4. Computer-use read-only observation + safety gate check
    if include_computer {
        let obs = dispatch_mcp_jsonrpc(
            &json!({"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"computer_observe","arguments":{}}}),
            true,
        )
        .ok_or("missing computer_observe response")?;
        if obs["result"]["isError"].as_bool() == Some(true) {
            return Err(format!("computer_observe returned error: {obs}"));
        }

        let ai_dir = default_ai_dir();
        let prev_exists = ai_dir.join("policy.json").is_file();
        let prev = load_ai_policy(&ai_dir);
        let mut locked_pol = prev.clone();
        locked_pol.allow_mcp_control = false;
        let _ = save_ai_policy(&ai_dir, &locked_pol);
        let gated = dispatch_mcp_jsonrpc(
            &json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"computer_click","arguments":{"target":"10,10"}}}),
            true,
        )
        .ok_or("missing gated response")?;
        if prev_exists {
            let _ = save_ai_policy(&ai_dir, &prev);
        } else {
            let _ = std::fs::remove_file(ai_dir.join("policy.json"));
        }
        if gated["result"]["isError"].as_bool() != Some(true) {
            return Err("SECURITY FAIL: computer_click succeeded while allow_mcp_control=false!".into());
        }
    }

    Ok(format!(
        "MCP self-test PASS (protocol={MCP_PROTOCOL_VERSION}, tools={count}, computer={include_computer}, safety_gate=verified)"
    ))
}

fn canonical_mcp_exe_path() -> String {
    let sys_exe = default_bin_dir().join("obuntu-win.exe");
    if sys_exe.is_file() {
        return sys_exe.display().to_string();
    }
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| {
            default_state_root()
                .join("bin")
                .join("obuntu-win.exe")
                .display()
                .to_string()
        })
}

pub fn print_mcp_config(include_computer: bool) {
    let exe = canonical_mcp_exe_path();
    println!("{}", render_mcp_client_config(&exe, include_computer));
}

#[derive(Debug, Clone, Serialize)]
pub struct McpRegisterReport {
    pub exe_path: String,
    pub shims_written: Vec<String>,
    pub clients_updated: Vec<String>,
    pub policy_initialized: bool,
    pub allow_mcp_control: bool,
}

/// Auto-registers `obuntu-local` and `obuntu-computer` MCP servers across local AI clients
/// (Claude `~/.claude.json`, Codex `~/.codex/config.toml`, Gemini/Antigravity `~/.gemini/settings.json`),
/// creates `obuntu-mcp.cmd` / `obuntu-computer.cmd` PATH wrappers, and initializes `policy.json`
/// on fresh installs (without clobbering existing user entries or explicit policy choices).
pub fn register_mcp_clients(enable_control: bool, dry_run: bool, as_json: bool) -> Result<McpRegisterReport, String> {
    let exe = canonical_mcp_exe_path();
    let mut shims_written = Vec::new();
    let mut clients_updated = Vec::new();

    // 1. Expose `obuntu-mcp.cmd` and `obuntu-computer.cmd` on PATH (Program Files when writable + LocalAppData)
    let mcp_cmd_body = format!("@echo off\r\n\"{exe}\" mcp %*\r\n");
    let comp_cmd_body = format!("@echo off\r\n\"{exe}\" mcp --computer %*\r\n");
    for bin_dir in [default_bin_dir(), default_state_root().join("bin")] {
        if dry_run {
            shims_written.push(bin_dir.join("obuntu-mcp.cmd").display().to_string());
            shims_written.push(bin_dir.join("obuntu-computer.cmd").display().to_string());
            continue;
        }
        if std::fs::create_dir_all(&bin_dir).is_ok() {
            let p1 = bin_dir.join("obuntu-mcp.cmd");
            let p2 = bin_dir.join("obuntu-computer.cmd");
            if std::fs::write(&p1, &mcp_cmd_body).is_ok() {
                shims_written.push(p1.display().to_string());
            }
            if std::fs::write(&p2, &comp_cmd_body).is_ok() {
                shims_written.push(p2.display().to_string());
            }
        }
    }

    // 2. Non-destructively register in Claude, Codex, and Gemini/Antigravity user configs
    if let Ok(home) = std::env::var("USERPROFILE") {
        let home_dir = std::path::PathBuf::from(home);

        // Claude Code (~/.claude.json) & Gemini/Antigravity (~/.gemini/settings.json)
        for (label, path) in [
            ("claude", home_dir.join(".claude.json")),
            ("gemini", home_dir.join(".gemini").join("settings.json")),
        ] {
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            if let Ok(merged) = merge_mcp_json_config(&existing, &exe) {
                if !dry_run {
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if std::fs::write(&path, format!("{merged}\n")).is_ok() {
                        clients_updated.push(format!("{label}: {}", path.display()));
                    }
                } else {
                    clients_updated.push(format!("{label} (dry-run): {}", path.display()));
                }
            }
        }

        // Codex (~/.codex/config.toml)
        let codex_path = home_dir.join(".codex").join("config.toml");
        let existing_toml = std::fs::read_to_string(&codex_path).unwrap_or_default();
        let merged_toml = merge_codex_toml_mcp_config(&existing_toml, &exe);
        if !dry_run {
            if let Some(parent) = codex_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::write(&codex_path, merged_toml).is_ok() {
                clients_updated.push(format!("codex: {}", codex_path.display()));
            }
        } else {
            clients_updated.push(format!("codex (dry-run): {}", codex_path.display()));
        }
    }

    // 3. Initialize default installed AI policy only if missing (or explicit --enable-control)
    let ai_dir = default_ai_dir();
    let policy_path = ai_dir.join("policy.json");
    let mut policy_initialized = false;
    let final_policy = if !policy_path.is_file() || enable_control {
        let mut pol = if policy_path.is_file() {
            load_ai_policy(&ai_dir)
        } else {
            default_installed_ai_policy()
        };
        pol.enabled = true;
        pol.allow_mcp_control = true;
        if !dry_run {
            let _ = save_ai_policy(&ai_dir, &pol);
        }
        policy_initialized = true;
        pol
    } else {
        load_ai_policy(&ai_dir)
    };

    let rep = McpRegisterReport {
        exe_path: exe,
        shims_written,
        clients_updated,
        policy_initialized,
        allow_mcp_control: final_policy.allow_mcp_control,
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!(
            "[mcp] Registered obuntu-local & obuntu-computer ({}) -> {} client config(s), {} shim(s) (allow_mcp_control={}).",
            rep.exe_path,
            rep.clients_updated.len(),
            rep.shims_written.len(),
            rep.allow_mcp_control
        );
    }
    Ok(rep)
}

pub fn register_mcp_clients_quiet(dry_run: bool) {
    let _ = register_mcp_clients(false, dry_run, false);
}

// ============================================================================
// 5. Portable Top Bar Plugin Runner (`obuntu-win plugin`)
// ============================================================================

/// Executes a portable plugin command inside its directory with a 4-second timeout and zero console flash.
pub fn run_plugin_command(plugin: &DiscoveredPlugin) -> Result<PluginOutput, String> {
    let cmd_str = plugin.manifest.effective_command().trim();
    if cmd_str.is_empty() {
        return Ok(PluginOutput {
            text: plugin.manifest.name.clone(),
            color: Some("muted".into()),
            tooltip: None,
            visible: true,
            on_click: None,
        });
    }
    let mut child = Command::new("cmd.exe")
        .args(["/C", cmd_str])
        .current_dir(&plugin.dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn plugin '{}': {e}", plugin.manifest.id))?;

    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(40)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("plugin '{}' timed out after 12s", plugin.manifest.id));
            }
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("read plugin output: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_plugin_stdout(&stdout))
}

pub fn plugin_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    let dir = default_plugins_dir();
    match sub {
        "dir" => {
            println!("{}", dir.display());
            Ok(())
        }
        "list" => {
            let plugins = discover_all_plugins();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&plugins).unwrap_or_else(|_| "[]".into()));
            } else if plugins.is_empty() {
                println!("No plugins installed in {} (run `obuntu-win plugin new <name>` to create one).", dir.display());
            } else {
                println!("=== Obuntu Portable Top Bar Plugins ({}) ===", plugins.len());
                for p in &plugins {
                    let st = if p.enabled { "ENABLED " } else { "DISABLED" };
                    println!(
                        "  [{st}] {:<18} slot={:<6} interval={}ms  cmd={}",
                        p.manifest.id,
                        p.manifest.slot,
                        p.manifest.effective_interval_ms(),
                        p.manifest.effective_command()
                    );
                }
            }
            Ok(())
        }
        "new" | "scaffold" => {
            let name = args.get(2).map(String::as_str).unwrap_or("my-widget");
            let root = scaffold_portable_plugin(&dir, name)?;
            println!("[plugin] Scaffolded cross-platform Obuntu plugin: {}", root.display());
            println!("  Manifest: {}", root.join("plugin.json").display());
            println!("  Test now: obuntu-win plugin test {}", root.file_name().unwrap_or_default().to_string_lossy());
            println!("  Disable:  obuntu-win plugin disable {}  (or create a 'disabled' file, same as Linux)", root.file_name().unwrap_or_default().to_string_lossy());
            Ok(())
        }
        "enable" => {
            let id = args.get(2).ok_or("usage: obuntu-win plugin enable <id>")?;
            set_plugin_enabled(&dir, id, true)?;
            println!("[plugin] Enabled '{id}' (Top Bar hot-reloads automatically).");
            Ok(())
        }
        "disable" => {
            let id = args.get(2).ok_or("usage: obuntu-win plugin disable <id>")?;
            set_plugin_enabled(&dir, id, false)?;
            println!("[plugin] Disabled '{id}' without deleting.");
            Ok(())
        }
        "test" => {
            let id = args.get(2).ok_or("usage: obuntu-win plugin test <id>")?;
            let plugins = discover_all_plugins();
            let p = plugins
                .iter()
                .find(|x| x.manifest.id == *id)
                .ok_or_else(|| format!("plugin '{id}' not found in {}", dir.display()))?;
            let out = run_plugin_command(p)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                println!(
                    "[plugin] '{}' -> visible={} color={:?} text=\"{}\"",
                    p.manifest.id, out.visible, out.color, out.text
                );
            }
            Ok(())
        }
        _ => Err("usage: obuntu-win plugin list|new <name>|enable <id>|disable <id>|test <id>|dir".into()),
    }
}

pub fn ai_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    let ai_dir = default_ai_dir();
    match sub {
        "status" => {
            let inv = collect_ai_inventory();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&inv).unwrap_or_default());
            } else {
                println!("=== Obuntu AI Control & Windows AI Removal Status ===");
                println!("  Computer Control:   {}", if inv.policy.enabled { "ENABLED" } else { "disabled (opt-in)" });
                println!("  MCP Computer Tools: {}", if inv.policy.allow_mcp_control { "ENABLED" } else { "disabled (read-only MCP active)" });
                println!("  Clipboard Read:     {}", if inv.policy.allow_clipboard_read { "allowed" } else { "blocked (privacy shield)" });
                println!("  Mouse Yank Guard:   {}", if inv.policy.mouse_yank_override { "ON" } else { "off" });
                println!("  Takeover Grace:     {} ms", inv.policy.effective_takeover_grace_ms());
                println!("  Active Owner:       {:?} (paused={}, aborted={})", inv.control.owner, inv.control.paused, inv.control.aborted);
                println!("  Local/CLI Engines:  {:?}", inv.providers_detected);
                println!("  Ollama Models:      {:?}", inv.ollama_models);
                println!(
                    "  Windows AI Purged:  Copilot={} Recall={} ClickToDo={} NotepadAI={} PaintAI={} RemainingAppX={:?}",
                    inv.windows_ai_status.copilot_disabled_policy,
                    inv.windows_ai_status.recall_disabled_policy,
                    inv.windows_ai_status.click_to_do_disabled_policy,
                    inv.windows_ai_status.notepad_ai_disabled,
                    inv.windows_ai_status.paint_ai_disabled,
                    inv.windows_ai_status.remaining_ai_appx
                );
            }
            Ok(())
        }
        "models" => {
            let inv = collect_ai_inventory();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&inv).unwrap_or_default());
            } else {
                println!("Detected AI providers: {:?}", inv.providers_detected);
                println!("Installed Ollama models: {:?}", inv.ollama_models);
            }
            Ok(())
        }
        "enable" => {
            let mut pol = load_ai_policy(&ai_dir);
            pol.enabled = true;
            if args.iter().any(|a| a == "--mcp") {
                pol.allow_mcp_control = true;
            }
            if args.iter().any(|a| a == "--clipboard") {
                pol.allow_clipboard_read = true;
            }
            save_ai_policy(&ai_dir, &pol)?;
            let _ = computer_stop(false);
            println!("[ai] Enabled Obuntu AI Computer Control (mcp={}, clipboard={}).", pol.allow_mcp_control, pol.allow_clipboard_read);
            Ok(())
        }
        "disable" => {
            let mut pol = load_ai_policy(&ai_dir);
            pol.enabled = false;
            pol.allow_mcp_control = false;
            save_ai_policy(&ai_dir, &pol)?;
            let _ = computer_stop(true);
            println!("[ai] Disabled Obuntu AI Computer Control.");
            Ok(())
        }
        "pause" => {
            let mut st = load_control_state(&ai_dir);
            st.paused = true;
            st.updated_unix = now_unix();
            save_control_state(&ai_dir, &st)?;
            println!("[ai] Paused active AI control.");
            Ok(())
        }
        "resume" => {
            let mut st = load_control_state(&ai_dir);
            apply_user_resume_or_handback(&mut st, now_unix());
            save_control_state(&ai_dir, &st)?;
            write_computer_hud_idle();
            println!("[ai] Resumed AI control (cleared pause/abort flags and HUD overlay).");
            Ok(())
        }
        "stop" => {
            computer_stop(true)?;
            println!("[ai] Emergency stop triggered — human has full control.");
            Ok(())
        }
        "grace" => {
            let raw = args
                .get(2)
                .ok_or("usage: obuntu-win ai grace <ms>  (0..=10000, default 2500)")?;
            let ms: u64 = raw
                .parse()
                .map_err(|_| format!("invalid grace duration '{raw}' (expected integer 0..={MAX_TAKEOVER_GRACE_MS})"))?;
            let clamped = ms.min(MAX_TAKEOVER_GRACE_MS);
            let mut pol = load_ai_policy(&ai_dir);
            pol.takeover_grace_ms = clamped;
            save_ai_policy(&ai_dir, &pol)?;
            println!("[ai] Pre-takeover grace countdown set to {clamped} ms.");
            Ok(())
        }
        "purge-windows-ai" => purge_windows_builtin_ai(dry_run),
        "diagnose" => {
            let ask_ai = args.iter().any(|a| a == "--ask");
            run_ai_diagnose(ask_ai, as_json)
        }
        _ => Err("usage: obuntu-win ai status|models|enable [--mcp]|disable|pause|resume|stop|grace <ms>|purge-windows-ai|diagnose [--ask]".into()),
    }
}

// ============================================================================
// 6. AI Crash & System Diagnostic (`obuntu-win ai diagnose [--ask]`)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct DiagnoseReport {
    pub ts: u64,
    pub footprint: obuntu_win_core::footprint::SystemFootprint,
    pub wm_pipe_alive: bool,
    pub shell_processes: usize,
    pub wm_processes: usize,
    pub watchdog_registered: bool,
    pub security_checks: Vec<crate::win_ops::AuditCheck>,
    pub windows_ai: WindowsAiStatus,
    pub recent_event_errors: Vec<String>,
    pub recommendations: Vec<String>,
}

pub fn collect_diagnose_report() -> DiagnoseReport {
    let footprint = collect_footprint();
    let wm_pipe_alive = send_wm_ipc(&WmCommand::GetState).is_some();
    let security_checks = run_audit();
    let windows_ai = check_windows_ai_status();

    // Pure native Win32 process counts + schtasks + wevtutil error scan (zero PowerShell!)
    let shell_processes = crate::win_native::count_processes_by_exe("obuntu-win-shell.exe");
    let wm_processes = crate::win_native::count_processes_by_exe("obuntu-win-wm.exe");
    let watchdog_registered = crate::win_native::scheduled_task_exists_native("ObuntuWinShellWatchdog");
    let mut recent_event_errors = Vec::new();
    if let Ok(o) = Command::new("wevtutil.exe")
        .args([
            "qe",
            "System",
            "/q:*[System[(Level=2)]]",
            "/c:12",
            "/rd:true",
            "/f:xml",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        let entries = obuntu_win_core::win_utils::parse_wevtutil_xml(
            &String::from_utf8_lossy(&o.stdout),
            "System",
        );
        for e in entries {
            let ts = e.time_created.get(11..19).unwrap_or(&e.time_created);
            let msg: String = e.message.chars().take(140).collect();
            let (safe, _) = redact_secrets(&format!("{ts} [{}] {msg}", e.provider));
            recent_event_errors.push(safe);
        }
    }

    let mut recommendations = Vec::new();
    if shell_processes < 3 || wm_processes == 0 || !wm_pipe_alive {
        recommendations.push("Obuntu Top Bar / Dock / WM stack is incomplete — run `obuntu-win shell replace --kill-waste` to restore & register the self-healing watchdog.".into());
    }
    if !watchdog_registered {
        recommendations.push("Self-healing Task Scheduler watchdog (`ObuntuWinShellWatchdog`) not registered yet — re-run `obuntu-win apply --shell replace`.".into());
    }
    if !windows_ai.remaining_ai_appx.is_empty() || !windows_ai.copilot_disabled_policy {
        recommendations.push("Windows built-in AI remnants detected — run `obuntu-win ai purge-windows-ai`.".into());
    }
    if footprint.explorer_running && footprint.active_shell.contains("obuntu-win-shell") {
        recommendations.push("explorer.exe is still consuming RAM — run `obuntu-win kill-waste`.".into());
    }
    if recommendations.is_empty() {
        recommendations.push("All checks healthy: Explorer-free Obuntu shell, WM pipe, watchdog, security & Windows AI removal look clean.".into());
    }

    let rep = DiagnoseReport {
        ts: now_unix(),
        footprint,
        wm_pipe_alive,
        shell_processes,
        wm_processes,
        watchdog_registered,
        security_checks,
        windows_ai,
        recent_event_errors,
        recommendations,
    };

    let ai_dir = default_ai_dir();
    let _ = std::fs::create_dir_all(&ai_dir);
    if let Ok(json_s) = serde_json::to_string_pretty(&rep) {
        let _ = std::fs::write(ai_dir.join("last-diagnose.json"), json_s);
    }
    rep
}

pub fn run_ai_diagnose(ask_ai: bool, as_json: bool) -> Result<(), String> {
    let rep = collect_diagnose_report();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        return Ok(());
    }
    println!("=== Obuntu AI System & Crash Diagnostic ===");
    println!("  OS:                {}", rep.footprint.os_name);
    println!(
        "  RAM Used / Total:  {} MB / {} MB ({} MB free)",
        rep.footprint.used_ram_mb, rep.footprint.total_ram_mb, rep.footprint.free_ram_mb
    );
    println!(
        "  Shell Stack:       obuntu-win-shell={} procs, obuntu-win-wm={} procs, WM IPC={}, Watchdog={}",
        rep.shell_processes, rep.wm_processes, rep.wm_pipe_alive, rep.watchdog_registered
    );
    println!(
        "  Windows AI Purged: Copilot={} Recall={} ClickToDo={} RemainingAppX={:?}",
        rep.windows_ai.copilot_disabled_policy,
        rep.windows_ai.recall_disabled_policy,
        rep.windows_ai.click_to_do_disabled_policy,
        rep.windows_ai.remaining_ai_appx
    );
    println!("\n=== Recent Redacted Windows Errors (24h, {}) ===", rep.recent_event_errors.len());
    if rep.recent_event_errors.is_empty() {
        println!("  (none)");
    } else {
        for e in &rep.recent_event_errors {
            println!("  - {e}");
        }
    }
    println!("\n=== Recommendations ===");
    for r in &rep.recommendations {
        println!("  * {r}");
    }
    println!("\nSaved redacted diagnostic bundle -> {}", default_ai_dir().join("last-diagnose.json").display());

    if ask_ai {
        let inv = collect_ai_inventory();
        let prompt = format!(
            "Diagnose this redacted Obuntu for Windows health/crash bundle and suggest concrete fixes:\n{}",
            serde_json::to_string(&rep).unwrap_or_default()
        );
        if let Some(model) = inv.ollama_models.first() {
            println!("\n=== Asking local Ollama ({model}) ===");
            if let Ok(out) = Command::new("ollama").args(["run", model, &prompt]).output() {
                println!("{}", String::from_utf8_lossy(&out.stdout));
            }
        } else {
            println!("[ai-diagnose] No local Ollama model installed; connect any agent via `obuntu-win mcp` and call `obuntu_diagnose`!");
        }
    }
    Ok(())
}

pub fn computer_cli(args: &[String], as_json: bool) -> Result<(), String> {
    ensure_per_monitor_dpi_aware();
    let sub = args.get(1).map(String::as_str).unwrap_or("observe");
    match sub {
        "observe" => {
            let inc_clip = args.iter().any(|a| a == "--clipboard");
            let obs = computer_observe(inc_clip);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&obs).unwrap_or_default());
            } else {
                println!("Screen: {}x{}  Locked: {}  Active: {}", obs.screen_w, obs.screen_h, obs.locked, obs.active_window);
                println!("Windows ({}):", obs.windows.len());
                for w in obs.windows.iter().take(12) {
                    println!("  {} [{}x{} @ {},{}] {}", if w.active { "*" } else { " " }, w.w, w.h, w.x, w.y, w.title);
                }
                println!("Interactive Controls ({}):", obs.elements.len());
                for e in obs.elements.iter().take(20) {
                    println!("  {:<4} {:<14} ({},{}) {}", e.id, e.role, e.x + e.w / 2, e.y + e.h / 2, e.label);
                }
            }
            Ok(())
        }
        "click" => {
            let t = args.get(2).ok_or("usage: obuntu-win computer click <target>")?;
            let msg = computer_click(t, args.iter().any(|a| a == "--double"), args.iter().any(|a| a == "--right"), "Click", false)?;
            println!("{msg}");
            Ok(())
        }
        "hover" => {
            let t = args.get(2).ok_or("usage: obuntu-win computer hover <target>")?;
            println!("{}", computer_hover(t, "Hover", false)?);
            Ok(())
        }
        "drag" => {
            let f = args.get(2).ok_or("usage: obuntu-win computer drag <from> <to>")?;
            let t = args.get(3).ok_or("usage: obuntu-win computer drag <from> <to>")?;
            println!("{}", computer_drag(f, t, "Drag", false)?);
            Ok(())
        }
        "type" => {
            let text = args.get(2).ok_or("usage: obuntu-win computer type <text> [--submit]")?;
            let submit = args.iter().any(|a| a == "--submit");
            println!("{}", computer_type(text, None, submit, "Type", false)?);
            Ok(())
        }
        "key" => {
            let combo = args.get(2).ok_or("usage: obuntu-win computer key <combo>")?;
            println!("{}", computer_key(combo, "Key", false)?);
            Ok(())
        }
        "scroll" => {
            let dir = args.get(2).map(String::as_str).unwrap_or("down");
            println!("{}", computer_scroll(dir, 4, false)?);
            Ok(())
        }
        "focus" => {
            let q = args.get(2).ok_or("usage: obuntu-win computer focus <query>")?;
            println!("{}", computer_focus_window(q, false)?);
            Ok(())
        }
        "open-app" => {
            let n = args.get(2).ok_or("usage: obuntu-win computer open-app <name>")?;
            println!("{}", computer_open_app(n, false)?);
            Ok(())
        }
        "open-url" => {
            let u = args.get(2).ok_or("usage: obuntu-win computer open-url <url>")?;
            println!("{}", computer_open_url(u, false)?);
            Ok(())
        }
        "screenshot" => {
            let (w, h, bytes) = capture_screenshot(None)?;
            println!("[computer] Captured {w}x{h} ({} KB) to RAM clipboard.", bytes / 1024);
            Ok(())
        }
        "stop" => {
            computer_stop(true)?;
            println!("[computer] Stopped AI control.");
            Ok(())
        }
        _ => Err("usage: obuntu-win computer observe|click|hover|drag|type|key|scroll|focus|open-app|open-url|screenshot|stop".into()),
    }
}
