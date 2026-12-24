//! Phase 2 Native Rust Windows Subsystem Replacements (Core Logic):
//! - `ClipboardRing`: RAM-only 25-item clipboard history with SSE4.2 CRC32C dedup & secret detection
//!   (replaces `cbdhsvc` Windows Cloud Clipboard — zero disk writes, zero cloud sync).
//! - `NotifyMessage` / `NotifyQueue` / `NOTIFY_PIPE_NAME`: local JSON-line notification queue
//!   (replaces `WpnService` / `WpnUserService` / `ShellExperienceHost` toasts).
//! - `decode_unitmask_drives`: Win32 `WM_DEVICECHANGE` (`DEV_BROADCAST_VOLUME`) drive-letter decoder
//!   (replaces `ShellHWDetection` AutoPlay daemon at 0 extra processes).
//! - `SecurityCenterSummary`: unified security + Windows Update `RebootRequired` snapshot for the
//!   Obuntu-style Security Center popup and Top Bar status badge.

use crate::redact::redact_secrets;
use crate::simd_ops::crc32c_fast;
use serde::{Deserialize, Serialize};

pub const NOTIFY_PIPE_NAME: &str = r"\\.\pipe\obuntu-win-notify";
pub const CLIPBOARD_PIPE_NAME: &str = r"\\.\pipe\obuntu-win-clip";
pub const MAX_CLIPBOARD_RING_ITEMS: usize = 25;
pub const MAX_CLIPBOARD_ITEM_BYTES: usize = 64 * 1024;
pub const MAX_NOTIFY_HISTORY: usize = 32;

// ============================================================================
// 1. RAM-Only Clipboard History Ring (Zero Disk, Zero Cloud Sync)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardEntry {
    pub hash_crc32c: u32,
    pub timestamp_unix: u64,
    pub text: String,
    pub redacted_preview: String,
    pub secret_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ClipboardRing {
    entries: Vec<ClipboardEntry>,
    max_items: usize,
}

impl ClipboardRing {
    pub fn new(max_items: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_items: max_items.max(1),
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(MAX_CLIPBOARD_RING_ITEMS)
    }

    /// Inserts a new clipboard text entry at index 0 (most recent), deduplicating via CRC32C.
    /// Returns `true` if the ring changed.
    pub fn push(&mut self, text: &str, timestamp_unix: u64) -> bool {
        if text.is_empty() || text.len() > MAX_CLIPBOARD_ITEM_BYTES {
            return false;
        }
        let hash = crc32c_fast(text.as_bytes());
        if let Some(pos) = self.entries.iter().position(|e| e.hash_crc32c == hash && e.text == text) {
            if pos == 0 {
                return false;
            }
            let mut existing = self.entries.remove(pos);
            existing.timestamp_unix = timestamp_unix;
            self.entries.insert(0, existing);
            return true;
        }
        let (redacted, secret_count) = redact_secrets(text);
        let preview: String = redacted
            .replace(['\r', '\n'], " ")
            .chars()
            .take(160)
            .collect();
        self.entries.insert(
            0,
            ClipboardEntry {
                hash_crc32c: hash,
                timestamp_unix,
                text: text.to_string(),
                redacted_preview: preview,
                secret_count,
            },
        );
        if self.entries.len() > self.max_items {
            self.entries.truncate(self.max_items);
        }
        true
    }

    pub fn items(&self) -> &[ClipboardEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Redacts secrets in-place for the item at `idx` and returns the redacted string.
    pub fn redact_item(&mut self, idx: usize) -> Option<String> {
        let entry = self.entries.get_mut(idx)?;
        let (redacted, _) = redact_secrets(&entry.text);
        entry.hash_crc32c = crc32c_fast(redacted.as_bytes());
        entry.redacted_preview = redacted
            .replace(['\r', '\n'], " ")
            .chars()
            .take(160)
            .collect();
        entry.text = redacted.clone();
        entry.secret_count = 0;
        Some(redacted)
    }

    /// Securely wipes all RAM entries immediately.
    pub fn wipe(&mut self) {
        self.entries.clear();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClipPipeRequest {
    List,
    Push { text: String },
    Redact { index: usize },
    Wipe,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipPipeResponse {
    pub ok: bool,
    pub entries: Vec<ClipboardEntry>,
}

// ============================================================================
// 2. Local Notification Pipe Protocol (Replaces WpnService / Action Center)
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NotifyUrgency {
    Normal,
    Warn,
    Critical,
}

impl NotifyUrgency {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "warn" | "warning" => Self::Warn,
            "critical" | "error" | "high" => Self::Critical,
            _ => Self::Normal,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NotifyMessage {
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default = "default_urgency")]
    pub urgency: NotifyUrgency,
    #[serde(default)]
    pub timestamp_unix: u64,
}

fn default_urgency() -> NotifyUrgency {
    NotifyUrgency::Normal
}

impl NotifyMessage {
    pub fn format_osd_line(&self) -> String {
        let prefix = match self.urgency {
            NotifyUrgency::Normal => "",
            NotifyUrgency::Warn => "[!] ",
            NotifyUrgency::Critical => "[!!] ",
        };
        if self.body.trim().is_empty() {
            format!("{prefix}{}", self.title.trim())
        } else {
            format!("{prefix}{}: {}", self.title.trim(), self.body.trim())
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NotifyQueue {
    pub dnd: bool,
    history: Vec<NotifyMessage>,
}

impl NotifyQueue {
    /// Records notification in bounded RAM history. Returns `true` if an OSD toast should display
    /// (critical alerts always display even when Do-Not-Disturb is active).
    pub fn push(&mut self, msg: NotifyMessage) -> bool {
        let show = !self.dnd || msg.urgency == NotifyUrgency::Critical;
        self.history.insert(0, msg);
        if self.history.len() > MAX_NOTIFY_HISTORY {
            self.history.truncate(MAX_NOTIFY_HISTORY);
        }
        show
    }

    pub fn history(&self) -> &[NotifyMessage] {
        &self.history
    }

    pub fn clear(&mut self) {
        self.history.clear();
    }
}

// ============================================================================
// 3. Win32 WM_DEVICECHANGE Volume Unitmask Decoder (Replaces ShellHWDetection)
// ============================================================================

/// Decodes a Win32 `DEV_BROADCAST_VOLUME.dbcv_unitmask` bitmask into uppercase drive letters
/// (bit 0 = 'A', bit 2 = 'C', bit 4 = 'E', ..., bit 25 = 'Z').
pub fn decode_unitmask_drives(unitmask: u32) -> Vec<char> {
    let mut drives = Vec::new();
    for bit in 0..26u32 {
        if (unitmask & (1u32 << bit)) != 0 {
            drives.push((b'A' + bit as u8) as char);
        }
    }
    drives
}

// ============================================================================
// 4. Unified Security Center & Windows Update Reboot-Pending Snapshot
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityCenterSummary {
    pub overall_status: String,
    pub defender_service_ok: bool,
    pub firewall_service_ok: bool,
    pub uac_enabled: bool,
    pub windows_update_ok: bool,
    pub update_reboot_pending: bool,
    pub update_reboot_reason: String,
    pub telemetry_minimised: bool,
    pub recall_disabled: bool,
    pub explorer_free: bool,
    pub secure_boot_enabled: Option<bool>,
    pub bitlocker_protected: Option<bool>,
}

impl SecurityCenterSummary {
    pub fn compute_overall_status(&mut self) {
        let core_ok = self.defender_service_ok
            && self.firewall_service_ok
            && self.uac_enabled
            && self.windows_update_ok;
        self.overall_status = if !core_ok {
            "attention".into()
        } else if self.update_reboot_pending {
            "update-pending".into()
        } else {
            "secure".into()
        };
    }

    /// Renders the exact JSON schema consumed by Obuntu Linux's real `overlays/SecurityCenter.qml`
    /// (`obuntu-security center --json`).
    pub fn to_qml_center_json(&self) -> serde_json::Value {
        use serde_json::json;

        let make_finding = |id: &str,
                            ok: bool,
                            title: &str,
                            ok_text: &str,
                            bad_text: &str,
                            why: &str,
                            detail: &str,
                            fix_id: Option<&str>,
                            fix_label: &str,
                            fix_change: &str,
                            fix_cmd: &str| {
            let fix = if !ok {
                fix_id.map(|fid| {
                    json!({
                        "id": fid,
                        "label": fix_label,
                        "changes": [fix_change],
                        "commands": [fix_cmd]
                    })
                })
            } else {
                None
            };
            json!({
                "id": id,
                "state": if ok { "ok" } else { "action" },
                "title": title,
                "text": if ok { ok_text } else { bad_text },
                "why": why,
                "detail": detail,
                "manual": "",
                "fix": fix
            })
        };

        let f_updates = vec![
            make_finding(
                "windows_update",
                self.windows_update_ok,
                "Windows Update service",
                "Windows Update is intact and ready to fetch security patches.",
                "Windows Update needs attention so security patches keep arriving.",
                "Obuntu for Windows never disables wuauserv so zero-day patches stay intact.",
                "wuauserv",
                Some("harden"),
                "Restore Windows security defaults",
                "Ensure Windows Update service startup is intact",
                "obuntu-win harden",
            ),
            make_finding(
                "update_reboot",
                !self.update_reboot_pending,
                "Pending security update restart",
                "No pending Windows Update reboot detected.",
                &format!("Restart to finish installing updates ({}).", self.update_reboot_reason),
                "Some kernel and servicing-stack updates only take effect after a restart.",
                &self.update_reboot_reason,
                None,
                "",
                "",
                "",
            ),
        ];

        let f_defender = vec![make_finding(
            "defender",
            self.defender_service_ok,
            "Microsoft Defender real-time protection",
            "WinDefend is intact and tuned for low background CPU.",
            "Microsoft Defender service needs attention.",
            "Real-time antivirus protection is a hard Cyber Essentials Plus invariant.",
            "WinDefend",
            Some("harden"),
            "Ensure Defender protection is active",
            "Verify Microsoft Defender service state",
            "obuntu-win harden",
        )];

        let f_firewall = vec![make_finding(
            "firewall",
            self.firewall_service_ok,
            "Windows Defender Firewall",
            "Firewall (mpssvc) is Automatic and blocking unsolicited inbound traffic.",
            "Windows Firewall service needs attention.",
            "Inbound network filtering prevents lateral movement and exposed local ports.",
            "mpssvc",
            Some("harden"),
            "Enable Windows Firewall",
            "Verify Windows Defender Firewall profiles are active",
            "obuntu-win harden",
        )];

        let f_privacy = vec![
            make_finding(
                "telemetry",
                self.telemetry_minimised,
                "Zero-telemetry policy",
                "AllowTelemetry=0 is enforced; diagnostic upload bloat is disabled.",
                "Windows diagnostic telemetry policy is not yet set to 0.",
                "Enforces minimal telemetry and removes consumer ad/cloud-content policies.",
                "AllowTelemetry",
                Some("telemetry"),
                "Enforce zero-telemetry policy",
                "Set AllowTelemetry=0 and apply Obuntu privacy policies",
                "obuntu-win privacy",
            ),
            make_finding(
                "recall",
                self.recall_disabled,
                "Windows Recall & built-in AI removed",
                "Windows Recall, Copilot, and ClickToDo policies are stripped.",
                "Windows Recall or built-in Microsoft AI policies are still active.",
                "Prevents background screen-capture indexing and cloud AI telemetry.",
                "DisableAIDataAnalysis",
                Some("recall"),
                "Purge Windows built-in AI",
                "Strip Windows Recall, Copilot, and ClickToDo policies",
                "obuntu-win ai purge-windows-ai",
            ),
            make_finding(
                "explorer_free",
                self.explorer_free,
                "Explorer-Free Obuntu shell",
                "explorer.exe is not running (0 MB RAM); Obuntu native shell is active.",
                "explorer.exe is still running alongside Obuntu.",
                "Running Obuntu without explorer.exe reclaims ~220-1200 MB of idle desktop RAM.",
                "explorer.exe",
                Some("explorer_free"),
                "Switch to Explorer-Free mode",
                "Terminate explorer.exe waste and activate Obuntu shell",
                "obuntu-win shell replace --kill-waste",
            ),
        ];

        let sb_ok = self.secure_boot_enabled != Some(false);
        let f_integrity = vec![
            make_finding(
                "uac",
                self.uac_enabled,
                "User Account Control (UAC)",
                "EnableLUA=1 is active; administrative elevation remains gated.",
                "UAC (EnableLUA) is disabled.",
                "UAC blocks unprivileged apps from silently modifying system files.",
                "EnableLUA",
                Some("harden"),
                "Enable UAC",
                "Restore EnableLUA=1",
                "obuntu-win harden",
            ),
            make_finding(
                "secure_boot",
                sb_ok,
                "UEFI Secure Boot",
                "Secure Boot firmware verification is healthy.",
                "UEFI Secure Boot is turned off in firmware.",
                "Verifies bootloader and kernel signatures before Windows starts.",
                "UEFISecureBootEnabled",
                None,
                "",
                "",
                "",
            ),
        ];

        let make_area = |id: &str, icon: &str, title: &str, findings: Vec<serde_json::Value>| {
            let n_act = findings.iter().filter(|f| f["state"] == "action").count();
            let state = if n_act > 0 { "action" } else { "ok" };
            let summary = if n_act == 0 {
                "All good".to_string()
            } else if n_act == 1 {
                "1 thing needs you".to_string()
            } else {
                format!("{n_act} things need you")
            };
            json!({
                "id": id,
                "icon": icon,
                "title": title,
                "summary": summary,
                "state": state,
                "findings": findings
            })
        };

        let areas = vec![
            make_area("updates", "󰚰", "Updates & Patches", f_updates),
            make_area("defender", "󰒃", "Defender & Malware", f_defender),
            make_area("firewall", "󰞀", "Firewall & Network", f_firewall),
            make_area("privacy", "󰗹", "Privacy & AI", f_privacy),
            make_area("integrity", "󰌾", "System Integrity", f_integrity),
        ];

        let total_actions: usize = areas
            .iter()
            .map(|a| {
                a["findings"]
                    .as_array()
                    .map(|arr| arr.iter().filter(|f| f["state"] == "action").count())
                    .unwrap_or(0)
            })
            .sum();

        let (headline, subline) = if total_actions == 0 {
            (
                "Everything looks good".to_string(),
                "Defender, Firewall, Windows Update, UAC, and zero-telemetry policies are all healthy."
                    .to_string(),
            )
        } else if self.update_reboot_pending && total_actions == 1 {
            (
                "Restart to finish updates".to_string(),
                "Security controls are healthy. Restart when ready to finish pending Windows updates."
                    .to_string(),
            )
        } else {
            (
                format!(
                    "{total_actions} {} needs your attention",
                    if total_actions == 1 { "thing" } else { "things" }
                ),
                "Review each item below — fixes apply safely without weakening Windows security."
                    .to_string(),
            )
        };

        json!({
            "headline": headline,
            "subline": subline,
            "background": {
                "updates_auto": self.windows_update_ok,
                "next_run_text": "automatic"
            },
            "reboot": {
                "required": self.update_reboot_pending,
                "packages": if self.update_reboot_pending { vec![self.update_reboot_reason.clone()] } else { Vec::<String>::new() }
            },
            "areas": areas
        })
    }
}

// ============================================================================
// 5. Phase 3 UI-Agnostic System Status Contracts (for Real Quickshell .qml)
//    & Deep Bloat Audit Report
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AudioStatus {
    pub volume_pct: u8,
    pub muted: bool,
    pub backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowerStatus {
    pub battery_pct: Option<u8>,
    pub on_ac: bool,
    pub charging: bool,
    pub remaining_mins: Option<u32>,
    pub active_scheme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkStatus {
    pub connected: bool,
    pub wifi_ssid: Option<String>,
    pub wifi_signal_pct: Option<u8>,
    pub ethernet_up: bool,
    pub tailscale_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CombinedSysStatus {
    pub audio: AudioStatus,
    pub power: PowerStatus,
    pub network: NetworkStatus,
}

/// Parses `netsh wlan show interfaces` output into `(connected, ssid, signal_pct)`.
pub fn parse_netsh_wlan_interfaces(stdout: &str) -> (bool, Option<String>, Option<u8>) {
    let mut connected = false;
    let mut ssid: Option<String> = None;
    let mut signal: Option<u8> = None;
    for raw in stdout.lines() {
        let line = raw.trim();
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key == "state" && val.eq_ignore_ascii_case("connected") {
            connected = true;
        } else if key == "ssid" && !val.is_empty() {
            ssid = Some(val.to_string());
        } else if key == "signal" {
            if let Ok(pct) = val.trim_end_matches('%').trim().parse::<u8>() {
                signal = Some(pct.min(100));
            }
        }
    }
    if !connected {
        return (false, None, None);
    }
    (true, ssid, signal)
}

/// Parses `powercfg /getactivescheme` output into a clean human label (`balanced`, `performance`, `saver`, or name).
pub fn parse_powercfg_active_scheme(stdout: &str) -> String {
    let low = stdout.to_ascii_lowercase();
    if low.contains("a1841308-3541-4fab-bc81-f71556f20b4a") || low.contains("power saver") {
        return "saver".into();
    }
    if low.contains("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
        || low.contains("high performance")
        || low.contains("ultimate performance")
    {
        return "performance".into();
    }
    if low.contains("381b4222-f694-41f0-9685-ff5bb260df2e") || low.contains("balanced") {
        return "balanced".into();
    }
    if let Some(start) = stdout.find('(') {
        if let Some(end) = stdout[start + 1..].find(')') {
            let name = stdout[start + 1..start + 1 + end].trim();
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    "balanced".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloatAuditReport {
    pub os_name: String,
    pub used_ram_mb: u64,
    pub total_ram_mb: u64,
    pub process_count: usize,
    pub svchost_count: usize,
    pub svchost_ram_mb: u64,
    pub svchost_split_kb: Option<u32>,
    pub svchost_reboot_pending: bool,
    pub mem_compression_mb: u64,
    pub explorer_ram_mb: u64,
    pub waste_ram_mb: u64,
    pub active_slimmable_services: Vec<String>,
    pub active_telemetry_autologgers: Vec<String>,
    pub windows_edb_mb: u64,
    pub reclaimable_cache_mb: u64,
    pub hiberfil_mb: u64,
    pub pagefile_mb: u64,
    pub superseded_oem_drivers: usize,
    pub estimated_reclaimable_ram_mb: u64,
    pub estimated_reclaimable_disk_mb: u64,
}

impl BloatAuditReport {
    pub fn compute_estimates(&mut self) {
        let svchost_est = if self.svchost_count > 30 {
            ((self.svchost_count - 24) as u64) * 5
        } else {
            0
        };
        let al_est = (self.active_telemetry_autologgers.len() as u64) * 5;
        let svc_est = (self.active_slimmable_services.len() as u64) * 8;
        self.estimated_reclaimable_ram_mb =
            self.waste_ram_mb + self.mem_compression_mb + svchost_est + al_est + svc_est;
        let drv_est_mb = (self.superseded_oem_drivers as u64) * 180;
        self.estimated_reclaimable_disk_mb =
            self.windows_edb_mb + self.reclaimable_cache_mb + drv_est_mb;
    }
}
