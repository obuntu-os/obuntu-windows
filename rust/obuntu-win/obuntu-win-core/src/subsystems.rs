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
}
