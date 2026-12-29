//! Obuntu AI Control, Local MCP Protocol Types, Safety Gates, Audit Log,
//! and Complete Windows Built-In AI Removal Catalog.
//!
//! Mirrors Obuntu Linux's `obuntu-mcp` + `obuntu-computer` security-first design:
//! - Strictly opt-in (`policy.json`: `enabled`, `allow_mcp_control`, `allow_clipboard_read`)
//! - Single-owner control lock (`control.json`) with live Top Bar HUD indicator
//! - Instant human override (physical mouse yank, Esc, Alt+Shift+Escape, Top Bar `[Stop]` pill)
//! - Lock-screen safety guard (never types into a lock screen)
//! - Automatic PII/secret redaction on all MCP outputs & audit logs
//! - Complete removal of Windows built-in AI (Copilot, Recall, Click to Do, Paint Cocreator,
//!   Notepad AI Rewrite, Edge Copilot, AI Fabric/AugLoop/CoreAI/WorkloadManager/Cortana)
//!   while keeping Defender, Windows Update, Firewall, BitLocker & UAC 100% intact.

use crate::redact::redact_secrets;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Reliably writes a small JSON state file on Windows even when Quickshell (`QFile`) or
/// Windows Defender briefly holds a read handle without `FILE_SHARE_DELETE`:
/// 1. Writes to a unique per-PID/sequence temp file (never collides across concurrent callers).
/// 2. Retries atomic `rename` with short backoff to ride out brief reader handles.
/// 3. Falls back to direct in-place overwrite (which succeeds under `FILE_SHARE_WRITE`)
///    and cleans up the temp file so `hud.json` / `control.json` are never left stale.
pub fn write_file_atomic_windows_safe(dst: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp = dst.with_file_name(format!("{file_name}.{}.{}.tmp", std::process::id(), seq));

    if std::fs::write(&tmp, bytes).is_ok() {
        for attempt in 0..8u32 {
            match std::fs::rename(&tmp, dst) {
                Ok(()) => return Ok(()),
                Err(_) if attempt < 7 => {
                    std::thread::sleep(Duration::from_millis(12));
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(&tmp);
    }

    let mut last_err = String::new();
    for attempt in 0..6u32 {
        match std::fs::write(dst, bytes) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                if attempt < 5 {
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
        }
    }
    Err(format!("write {}: {last_err}", dst.display()))
}

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const DEFAULT_TAKEOVER_GRACE_MS: u64 = 2500;
pub const MAX_TAKEOVER_GRACE_MS: u64 = 10_000;
pub const SESSION_IDLE_REARM_SECS: u64 = 30;

fn default_takeover_grace_ms() -> u64 {
    DEFAULT_TAKEOVER_GRACE_MS
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiPolicy {
    pub enabled: bool,
    pub allow_mcp_control: bool,
    pub allow_clipboard_read: bool,
    pub mouse_yank_override: bool,
    pub require_confirm_sensitive: bool,
    #[serde(default = "default_takeover_grace_ms")]
    pub takeover_grace_ms: u64,
    pub default_provider: String,
}

impl AiPolicy {
    /// Clamps `takeover_grace_ms` to the safe `0..=10_000` ms range (`0` only if explicitly set).
    pub fn effective_takeover_grace_ms(&self) -> u64 {
        self.takeover_grace_ms.min(MAX_TAKEOVER_GRACE_MS)
    }
}

impl Default for AiPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_mcp_control: false,
            allow_clipboard_read: false,
            mouse_yank_override: true,
            require_confirm_sensitive: true,
            takeover_grace_ms: DEFAULT_TAKEOVER_GRACE_MS,
            default_provider: "auto".into(),
        }
    }
}

/// Out-of-the-box AI Computer Control policy initialized once on Windows install /
/// `obuntu-win mcp register` (only when `policy.json` does not exist yet so user overrides
/// are never clobbered). Keeps clipboard privacy shield, mouse-yank override, lock-screen
/// guard, pre-takeover grace countdown (2.5s), and sensitive-action confirmation 100% ON.
pub fn default_installed_ai_policy() -> AiPolicy {
    AiPolicy {
        enabled: true,
        allow_mcp_control: true,
        allow_clipboard_read: false,
        mouse_yank_override: true,
        require_confirm_sensitive: true,
        takeover_grace_ms: DEFAULT_TAKEOVER_GRACE_MS,
        default_provider: "auto".into(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AiControlState {
    pub owner: Option<String>,
    pub pid: Option<u32>,
    pub paused: bool,
    pub aborted: bool,
    pub caption: String,
    pub last_cursor_x: Option<i32>,
    pub last_cursor_y: Option<i32>,
    #[serde(default)]
    pub session_armed_unix: Option<u64>,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowsAiRegPolicy {
    pub path: &'static str,
    pub name: &'static str,
    pub value: u32,
    pub description: &'static str,
}

/// Complete registry policy sweep disabling every built-in Windows AI feature
/// (Copilot, Recall, Click to Do, Paint Cocreator/GenerativeFill, Notepad AI,
/// Edge Copilot/Sidebar, Cortana, Bing/Semantic search, Input AI harvesting).
/// Zero security or Windows Update keys are touched.
pub const WINDOWS_AI_POLICIES: &[WindowsAiRegPolicy] = &[
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        value: 1,
        description: "Disable Windows Copilot machine-wide",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot",
        name: "TurnOffWindowsCopilot",
        value: 1,
        description: "Disable Windows Copilot for current user",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        name: "ShowCopilotButton",
        value: 0,
        description: "Hide Copilot taskbar trigger",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableAIDataAnalysis",
        value: 1,
        description: "Disable Windows Recall AI snapshots machine-wide",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableAIDataAnalysis",
        value: 1,
        description: "Disable Windows Recall AI snapshots per-user",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "AllowRecallEnablement",
        value: 0,
        description: "Block Windows Recall feature enablement",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableClickToDo",
        value: 1,
        description: "Disable Windows Click to Do screen AI overlay",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Policies\Microsoft\Windows\WindowsAI",
        name: "DisableClickToDo",
        value: 1,
        description: "Disable Windows Click to Do per-user",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint",
        name: "DisableCocreator",
        value: 1,
        description: "Disable Paint AI Cocreator",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint",
        name: "DisableGenerativeFill",
        value: 1,
        description: "Disable Paint AI Generative Fill",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint",
        name: "DisableImageCreator",
        value: 1,
        description: "Disable Paint AI Image Creator",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\WindowsNotepad",
        name: "DisableAIFeatures",
        value: 1,
        description: "Disable Notepad AI Rewrite",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Policies\WindowsNotepad",
        name: "DisableAIFeatures",
        value: 1,
        description: "Disable Notepad AI Rewrite per-user",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        name: "HubsSidebarEnabled",
        value: 0,
        description: "Disable Edge Copilot sidebar",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        name: "CopilotCDPPageContext",
        value: 0,
        description: "Stop Edge Copilot reading browser pages",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        name: "CopilotPageContext",
        value: 0,
        description: "Disable Edge Copilot page context",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        name: "DiscoverPageContextEnabled",
        value: 0,
        description: "Disable Edge Discover/AI page context",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "AllowCortana",
        value: 0,
        description: "Disable Cortana machine-wide",
    },
    WindowsAiRegPolicy {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search",
        name: "DisableWebSearch",
        value: 1,
        description: "Disable Bing/AI web search in Windows Search",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Policies\Microsoft\InputPersonalization",
        name: "RestrictImplicitInkCollection",
        value: 1,
        description: "Stop implicit ink AI training collection",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Policies\Microsoft\InputPersonalization",
        name: "RestrictImplicitTextCollection",
        value: 1,
        description: "Stop implicit typing AI training collection",
    },
    WindowsAiRegPolicy {
        path: r"HKCU\Software\Microsoft\InputPersonalization\TrainedDataStore",
        name: "HarvestContacts",
        value: 0,
        description: "Stop harvesting contacts for Microsoft AI",
    },
];

/// Every Windows built-in AI AppX / CBS package to remove when purging Microsoft's built-in AI.
pub const WINDOWS_AI_APPX_PACKAGES: &[&str] = &[
    "Microsoft.Copilot",
    "Microsoft.Windows.Ai.Copilot.Provider",
    "Microsoft.Windows.AugLoop.CBS",
    "Microsoft.AIFabric.CBS.1.6",
    "Microsoft.AIFabric.CBS",
    "MicrosoftWindows.Client.CoreAI",
    "MicrosoftWindows.Client.AIX",
    "Microsoft.Windows.WorkloadManager",
    "Microsoft.Windows.ShellAI",
    "Microsoft.549981C3F5F10", // Cortana
    "Microsoft.BingChat",
];

pub const WINDOWS_AI_PROCESSES: &[&str] = &[
    "Copilot",
    "Cortana",
    "ClickToDo",
    "WorkloadsSessionHost",
    "AIHost",
];

pub fn default_ai_dir() -> PathBuf {
    crate::theme::default_state_root().join("ai")
}

pub fn load_ai_policy(ai_dir: &Path) -> AiPolicy {
    let p = ai_dir.join("policy.json");
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_ai_policy(ai_dir: &Path, policy: &AiPolicy) -> Result<(), String> {
    let json = serde_json::to_string_pretty(policy).map_err(|e| e.to_string())?;
    write_file_atomic_windows_safe(&ai_dir.join("policy.json"), json.as_bytes())
}

pub fn load_control_state(ai_dir: &Path) -> AiControlState {
    let p = ai_dir.join("control.json");
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_control_state(ai_dir: &Path, state: &AiControlState) -> Result<(), String> {
    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    write_file_atomic_windows_safe(&ai_dir.join("control.json"), json.as_bytes())
}

/// Applies physical mouse-yank takeover cleanly: pauses & aborts the active AI session and
/// clears stale cursor coordinates & armed session marker so the next session runs a fresh countdown.
pub fn apply_mouse_yank_takeover(state: &mut AiControlState, now: u64) {
    state.aborted = true;
    state.paused = true;
    state.last_cursor_x = None;
    state.last_cursor_y = None;
    state.session_armed_unix = None;
    state.caption = "Human mouse takeover detected".into();
    state.updated_unix = now;
}

/// Applies user Resume / Handback cleanly: clears `paused`, `aborted`, stale cursor coordinates,
/// and disarms the session so the next takeover gives the user a fresh notice countdown.
pub fn apply_user_resume_or_handback(state: &mut AiControlState, now: u64) {
    state.paused = false;
    state.aborted = false;
    state.last_cursor_x = None;
    state.last_cursor_y = None;
    state.session_armed_unix = None;
    state.caption.clear();
    state.updated_unix = now;
}

/// Applies `computer_stop(owner_abort)` cleanly: releases ownership and disarms the session
/// so the next Computer Use session always runs the pre-takeover grace countdown again.
pub fn apply_computer_stop(state: &mut AiControlState, owner_abort: bool, now: u64) {
    state.owner = None;
    state.pid = None;
    state.paused = false;
    state.aborted = owner_abort;
    state.caption.clear();
    state.last_cursor_x = None;
    state.last_cursor_y = None;
    state.session_armed_unix = None;
    state.updated_unix = now;
}

/// Returns `true` when the core Computer Use gate MUST run the pre-takeover grace countdown
/// before injecting any input (fresh session, after `computer_stop`, after human handback, or
/// after sitting idle for > `SESSION_IDLE_REARM_SECS`).
pub fn needs_takeover_grace_countdown(policy: &AiPolicy, state: &AiControlState, now: u64) -> bool {
    if policy.effective_takeover_grace_ms() == 0 {
        return false;
    }
    let Some(armed_ts) = state.session_armed_unix else {
        return true;
    };
    if state.owner.is_none() {
        return true;
    }
    now.saturating_sub(armed_ts) > SESSION_IDLE_REARM_SECS
}

/// Formats the live HUD pill countdown caption shown during the pre-takeover grace window.
pub fn format_takeover_countdown_caption(remaining_ms: u64) -> String {
    let secs = ((remaining_ms.saturating_add(999)) / 1000).max(1);
    format!("AI starting in {secs}s — Move mouse or Esc×2 to cancel")
}

/// Outcome of the core pre-takeover grace countdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraceCountdownOutcome {
    Completed,
    CancelledByMouse,
    CancelledByEsc,
    CancelledByStop,
    CancelledByLock,
}

/// Pure, deterministic core pre-takeover grace countdown loop (100% unit-testable).
/// Polls cancel signals every `step_ms` (e.g. 100ms), invokes `on_tick(remaining_ms)` when the
/// displayed countdown changes or every ~250ms, and aborts IMMEDIATELY before any input if the
/// human moves the mouse, presses `Esc×2`, clicks `[Stop]`, or locks the screen.
pub fn run_takeover_countdown_loop<FLock, FStop, FMouse, FEsc, FTick, FSleep>(
    grace_ms: u64,
    step_ms: u64,
    mut is_locked: FLock,
    mut is_stopped: FStop,
    mut is_mouse_yanked: FMouse,
    mut is_double_esc: FEsc,
    mut on_tick: FTick,
    mut sleep_step: FSleep,
) -> GraceCountdownOutcome
where
    FLock: FnMut() -> bool,
    FStop: FnMut() -> bool,
    FMouse: FnMut() -> bool,
    FEsc: FnMut() -> bool,
    FTick: FnMut(u64),
    FSleep: FnMut(u64),
{
    if grace_ms == 0 {
        return GraceCountdownOutcome::Completed;
    }
    let step = step_ms.clamp(25, 250);
    let mut elapsed = 0u64;
    let mut last_displayed_secs: Option<u64> = None;

    while elapsed < grace_ms {
        // Always check cancel signals BEFORE emitting a new HUD tick so a mouse yank or
        // Esc×2 that arrived during sleep never publishes a stale "2s" HUD frame right before
        // cancelling (prevents racing with Quickshell's hud.json reader).
        if is_locked() {
            return GraceCountdownOutcome::CancelledByLock;
        }
        if is_stopped() {
            return GraceCountdownOutcome::CancelledByStop;
        }
        if is_mouse_yanked() {
            return GraceCountdownOutcome::CancelledByMouse;
        }
        if is_double_esc() {
            return GraceCountdownOutcome::CancelledByEsc;
        }
        let remaining = grace_ms.saturating_sub(elapsed);
        let displayed_secs = ((remaining.saturating_add(999)) / 1000).max(1);
        if last_displayed_secs != Some(displayed_secs) {
            on_tick(remaining);
            last_displayed_secs = Some(displayed_secs);
        }
        let dt = step.min(remaining);
        sleep_step(dt);
        elapsed = elapsed.saturating_add(dt);
    }

    // Final cancel check right before handing off to input injection
    if is_locked() {
        return GraceCountdownOutcome::CancelledByLock;
    }
    if is_stopped() {
        return GraceCountdownOutcome::CancelledByStop;
    }
    if is_mouse_yanked() {
        return GraceCountdownOutcome::CancelledByMouse;
    }
    if is_double_esc() {
        return GraceCountdownOutcome::CancelledByEsc;
    }
    GraceCountdownOutcome::Completed
}

/// Builds a clean idle `hud.json` payload so `ComputerOverlay.qml` (`isVisible: status !== "idle" ...`)
/// and `TopBar.qml` immediately dismiss all borders, pills, and captions without getting stuck.
pub fn build_idle_computer_hud_json(now: u64) -> Value {
    json!({
        "active": false,
        "capturing": false,
        "status": "idle",
        "owner": "mcp",
        "owner_label": "AI Agent",
        "control": "user",
        "caption": "",
        "step": 0,
        "max_steps": 0,
        "target": Value::Null,
        "target_label": "",
        "ripple": Value::Null,
        "paused_reason": "",
        "mouse_free": false,
        "pid": 0,
        "ts": now as f64,
    })
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Checks whether a computer-control action or typed string touches a sensitive surface
/// (passwords, destructive commands, payments, system boot/registry deletion).
pub fn detect_sensitive_action(action: &str, payload: &str) -> Option<&'static str> {
    let low = format!("{action} {payload}").to_ascii_lowercase();
    for (needle, reason) in [
        ("rm -rf", "destructive recursive delete"),
        ("remove-item -recurse", "destructive PowerShell recursive delete"),
        ("del /f", "forced file deletion"),
        ("format c:", "disk formatting"),
        ("bcdedit", "boot configuration modification"),
        ("reg delete", "registry key deletion"),
        ("net user", "account modification"),
        ("password", "password/credential entry"),
        ("passphrase", "passphrase entry"),
        ("credit card", "payment credential"),
        ("checkout", "payment/checkout submission"),
    ] {
        if low.contains(needle) {
            return Some(reason);
        }
    }
    None
}

/// Appends a PII/secret-redacted audit entry to `<ai_dir>/audit.jsonl`.
pub fn append_audit_entry(ai_dir: &Path, tool: &str, status: &str, detail: &str) {
    let _ = std::fs::create_dir_all(ai_dir);
    let (redacted_detail, _) = redact_secrets(detail);
    let entry = json!({
        "ts": now_unix(),
        "tool": tool,
        "status": status,
        "detail": redacted_detail,
    });
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ai_dir.join("audit.jsonl"))
    {
        let _ = writeln!(f, "{}", entry);
    }
}

/// Canonical Obuntu MCP tool schemas (mirrors `overlay/usr/local/bin/obuntu-mcp`!).
pub fn mcp_tools_list(include_computer: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "obuntu_system_health",
            "description": "Read-only Windows system health: RAM, CPU/process count, Explorer-free status, disk free GB, and Windows AI purge state.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_security_audit",
            "description": "Read-only Cyber Essentials Plus, Windows Update, Defender, Firewall, UAC, and telemetry posture (PII-redacted).",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_hardware_info",
            "description": "Read-only hardware profile: OS build, RAM, logical CPUs, drives, and active Obuntu theme/browser.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_snapshots_list",
            "description": "Read-only list of reversible Obuntu for Windows rollback snapshots.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_ai_models",
            "description": "Read-only inventory of local & CLI AI providers/models (Ollama, Claude, Codex, Gemini, OpenCode) plus Windows built-in AI removal status.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_state",
            "description": "Read-only Obuntu desktop state (active theme, workspace, layout, chosen browser, AI control policy & lock state).",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_plugins_list",
            "description": "Read-only list of portable Obuntu Top Bar & Palette plugins installed on this machine.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_diagnose",
            "description": "Read-only AI crash & system diagnostic: checks Obuntu Top Bar/Dock/WM/watchdog health, recent redacted Windows Event Log errors, top RAM processes, security integrity, and Windows AI purge status.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "obuntu_journal_errors",
            "description": "Read-only recent redacted Windows Event Log errors (System + Application, Level=Error/Critical) — Windows parity for Linux `obuntu_journal_errors`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "lines": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}
                },
                "additionalProperties": false
            }
        }),
    ];

    if include_computer {
        tools.extend([
            json!({
                "name": "computer_observe",
                "description": "Observe the live Windows desktop semantically: returns screen size, active window, open windows, and numbered interactive Win32 controls (e1, e2, ...) with bounding boxes (PII-redacted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_clipboard": {"type": "boolean", "default": false}
                    },
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_extract_text",
                "description": "Extract visible redacted text from the active window or screen using Win32 controls, Quickshell UI tree, and built-in offline Windows WinRT OCR fallback for GPU/Electron apps.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string", "enum": ["window", "screen", "ocr"], "default": "window"}
                    },
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_browser",
                "description": "Inspect or control a local browser via strictly loopback Chrome DevTools Protocol (127.0.0.1 only): list tabs, check status, open a URL, or focus a tab.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["status", "tabs", "open", "focus"], "default": "tabs"},
                        "port": {"type": "integer", "minimum": 1024, "maximum": 65535, "default": 9222},
                        "url": {"type": "string"},
                        "target_id": {"type": "string"}
                    },
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_request_access",
                "description": "Check or request Obuntu AI computer-control readiness (reports policy, lock-screen status, pause/abort state, and safety gates).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "reason": {"type": "string"},
                        "duration_minutes": {"type": "integer", "minimum": 1, "maximum": 120, "default": 15}
                    },
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_click",
                "description": "Click a UI element by ID ('e4'), visible label, or 'x,y'. Respects policy gate, lock-screen guard, mouse-yank override & Top Bar Stop HUD.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "double": {"type": "boolean", "default": false},
                        "right": {"type": "boolean", "default": false},
                        "caption": {"type": "string"}
                    },
                    "required": ["target"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_hover",
                "description": "Move the cursor onto a UI element or 'x,y' without clicking.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string"},
                        "caption": {"type": "string"}
                    },
                    "required": ["target"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_drag",
                "description": "Drag from one target/coordinate to another.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from_target": {"type": "string"},
                        "to_target": {"type": "string"},
                        "caption": {"type": "string"}
                    },
                    "required": ["from_target", "to_target"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_type",
                "description": "Type Unicode-safe text (optionally focusing target first and pressing Enter). Gates passwords and destructive commands.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {"type": "string"},
                        "target": {"type": "string"},
                        "submit": {"type": "boolean", "default": false},
                        "caption": {"type": "string"}
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_key",
                "description": "Send a keyboard chord such as 'Ctrl+L', 'Ctrl+S', 'Alt+Tab', 'Enter', 'Escape'.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "combo": {"type": "string"},
                        "caption": {"type": "string"}
                    },
                    "required": ["combo"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_scroll",
                "description": "Scroll vertically (up or down) by `amount` wheel steps.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "direction": {"type": "string", "enum": ["up", "down"]},
                        "amount": {"type": "integer", "minimum": 1, "maximum": 20, "default": 4}
                    },
                    "required": ["direction"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_focus_window",
                "description": "Focus a running window matching `query` via Obuntu WM or Win32.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_open_app",
                "description": "Launch a lightweight Obuntu or installed Windows app (e.g. 'files', 'notes', 'terminal', 'browser').",
                "inputSchema": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": ["name"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_open_url",
                "description": "Open an http/https URL in the user's chosen non-Edge Obuntu browser.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "computer_stop",
                "description": "Release AI control and clear the Top Bar HUD indicator cleanly.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
            }),
        ]);
    }
    tools
}

/// Generates ready-to-paste MCP client JSON configuration for Claude Code, Gemini, T3 Code, Cursor, etc.
pub fn render_mcp_client_config(exe_path: &str, include_computer: bool) -> String {
    let cfg = if include_computer {
        json!({
            "mcpServers": {
                "obuntu-local": {
                    "command": exe_path,
                    "args": ["mcp"]
                },
                "obuntu-computer": {
                    "command": exe_path,
                    "args": ["mcp", "--computer"]
                }
            }
        })
    } else {
        json!({
            "mcpServers": {
                "obuntu-local": {
                    "command": exe_path,
                    "args": ["mcp"]
                }
            }
        })
    };
    serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".into())
}

/// Non-destructively merges `obuntu-local` and `obuntu-computer` into a JSON MCP client config
/// (Claude `~/.claude.json` or Gemini/Antigravity `~/.gemini/settings.json`), preserving every
/// existing user setting and third-party MCP server untouched.
pub fn merge_mcp_json_config(existing: &str, exe_path: &str) -> Result<String, String> {
    let mut root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing).map_err(|e| format!("invalid existing JSON config: {e}"))?
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "MCP config root must be a JSON object".to_string())?;
    if !obj.get("mcpServers").map(|v| v.is_object()).unwrap_or(false) {
        obj.insert("mcpServers".into(), json!({}));
    }
    let servers = obj
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "mcpServers is not an object".to_string())?;
    servers.insert(
        "obuntu-local".into(),
        json!({ "command": exe_path, "args": ["mcp"] }),
    );
    servers.insert(
        "obuntu-computer".into(),
        json!({ "command": exe_path, "args": ["mcp", "--computer"] }),
    );
    serde_json::to_string_pretty(&root).map_err(|e| e.to_string())
}

/// Non-destructively merges `[mcp_servers.obuntu-local]` and `[mcp_servers.obuntu-computer]`
/// into Codex's `~/.codex/config.toml`, preserving all existing user tables, keys, and comments.
pub fn merge_codex_toml_mcp_config(existing: &str, exe_path: &str) -> String {
    let mut kept_lines: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let hdr = trimmed.trim_start_matches('[').trim_end_matches(']').trim();
            skipping = hdr == "mcp_servers.obuntu-local" || hdr == "mcp_servers.obuntu-computer";
            if skipping {
                continue;
            }
        }
        if !skipping {
            kept_lines.push(line);
        }
    }
    while kept_lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        kept_lines.pop();
    }
    let escaped = exe_path.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out = kept_lines.join("\n");
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(&format!(
        "[mcp_servers.obuntu-local]\ncommand = \"{escaped}\"\nargs = [\"mcp\"]\n\n\
         [mcp_servers.obuntu-computer]\ncommand = \"{escaped}\"\nargs = [\"mcp\", \"--computer\"]\n"
    ));
    out
}
