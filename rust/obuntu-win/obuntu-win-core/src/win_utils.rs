//! Phase 4 Native Rust Windows Utility & Subsystem Replacements (Cross-Platform Core):
//! - Startup/Autorun bloat classifier + official `StartupApproved` binary toggle encoder/decoder
//!   (replaces WinUI Task Manager Startup tab & Settings > Startup Apps)
//! - Fast Event Log XML parser (`wevtutil` -> structured JSON, replaces `eventvwr.msc` / MMC)
//! - Smooth Kelvin color-temperature gamma ramp generator (2700K-6500K, replaces Windows Night Light
//!   & `DisplayEnhancementService` UI)
//! - TCP state decoder for Win32 `GetExtendedTcpTable` (replaces `resmon.exe` Network/Ports tab)
//! - 3-stage SSE4.2 `CRC32C` duplicate file finder (replaces `cleanmgr.exe` / Storage Sense bloat)

use crate::simd_ops::crc32c_fast;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

// ============================================================================
// 1. Native Startup / Autorun Manager (Replaces Taskmgr Startup & Settings)
// ============================================================================

/// Startup entries that must NEVER be disabled by automated bloat pruning.
pub const PROTECTED_STARTUP_PATTERNS: &[&str] = &[
    "securityhealth",
    "windowsdefender",
    "obuntu",
    "flea",
    "quickshell",
    "hypr",
    "rtkauduservice",
    "realtek",
    "igfxtray",
    "nvbackend",
];

/// Known consumer/telemetry/OEM autorun patterns safe to disable via `StartupApproved`.
pub const BLOAT_STARTUP_PATTERNS: &[&str] = &[
    "onedrive",
    "microsoftedgeautolaunch",
    "msedge",
    "teams",
    "skype",
    "cortana",
    "bingwallpaper",
    "gamebar",
    "spotify",
    "discordupdate",
    "adobe",
    "ccxprocess",
    "acrotray",
    "ituneshelper",
    "hp",
    "dell",
    "lenovo",
    "armourycrate",
    "epicgameslauncher",
    "steam",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartupEntry {
    pub scope: String,
    pub name: String,
    pub command: String,
    pub enabled: bool,
    pub protected: bool,
    pub bloat_candidate: bool,
}

pub fn is_protected_startup(name: &str, command: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let c = command.to_ascii_lowercase();
    PROTECTED_STARTUP_PATTERNS
        .iter()
        .any(|p| n.contains(p) || c.contains(p))
}

pub fn is_bloat_startup(name: &str, command: &str) -> bool {
    if is_protected_startup(name, command) {
        return false;
    }
    let n = name.to_ascii_lowercase();
    let c = command.to_ascii_lowercase();
    BLOAT_STARTUP_PATTERNS
        .iter()
        .any(|p| n.contains(p) || c.contains(p))
}

/// Decodes Windows' official 12-byte `StartupApproved\Run` binary value.
/// Byte 0: `0x02` or `0x06` = Enabled; odd values (`0x03`, `0x07`, `0x01`) = Disabled.
pub fn decode_startup_approved(bytes: &[u8]) -> bool {
    match bytes.first().copied() {
        Some(b) => (b & 1) == 0,
        None => true,
    }
}

/// Encodes a clean 12-byte Windows `StartupApproved\Run` binary toggle value.
pub fn encode_startup_approved(enabled: bool) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0] = if enabled { 0x02 } else { 0x03 };
    buf
}

// ============================================================================
// 2. Fast Event Log XML Parser (Replaces `eventvwr.msc` / MMC.exe)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventLogEntry {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub level: String,
    pub time_created: String,
    pub message: String,
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let pat = format!("{attr}='");
    if let Some(i) = tag.find(&pat) {
        let rest = &tag[i + pat.len()..];
        return rest.split('\'').next();
    }
    let pat2 = format!("{attr}=\"");
    if let Some(i) = tag.find(&pat2) {
        let rest = &tag[i + pat2.len()..];
        return rest.split('"').next();
    }
    None
}

fn extract_xml_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let start = block.find(&open)?;
    let after_open = &block[start + open.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let close = format!("</{tag}>");
    let end = body.find(&close)?;
    Some(body[..end].trim())
}

/// Parses `wevtutil qe <Channel> /f:xml` output into compact structured `EventLogEntry` records.
pub fn parse_wevtutil_xml(xml: &str, default_channel: &str) -> Vec<EventLogEntry> {
    let mut out = Vec::new();
    for chunk in xml.split("<Event ").skip(1) {
        let end = chunk.find("</Event>").unwrap_or(chunk.len());
        let block = &chunk[..end];
        let provider = block
            .find("<Provider ")
            .and_then(|i| {
                let sub = &block[i..];
                let gt = sub.find('>')?;
                extract_xml_attr(&sub[..gt], "Name")
            })
            .unwrap_or("unknown")
            .to_string();
        let event_id = extract_xml_text(block, "EventID")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let level_num = extract_xml_text(block, "Level")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(4);
        let level = match level_num {
            1 => "critical",
            2 => "error",
            3 => "warning",
            4 => "info",
            _ => "verbose",
        }
        .to_string();
        let time_created = block
            .find("<TimeCreated ")
            .and_then(|i| {
                let sub = &block[i..];
                let gt = sub.find('>')?;
                extract_xml_attr(&sub[..gt], "SystemTime")
            })
            .unwrap_or("")
            .to_string();
        let channel = extract_xml_text(block, "Channel")
            .unwrap_or(default_channel)
            .to_string();

        // Collect `<Data>` items as concise message summary
        let mut data_parts = Vec::new();
        let mut cursor = block;
        while let Some(pos) = cursor.find("<Data") {
            let rest = &cursor[pos + 5..];
            let Some(gt) = rest.find('>') else { break };
            let after_gt = &rest[gt + 1..];
            let Some(close) = after_gt.find("</Data>") else {
                cursor = after_gt;
                continue;
            };
            let val = after_gt[..close].trim();
            if !val.is_empty() && data_parts.len() < 4 {
                data_parts.push(val);
            }
            cursor = &after_gt[close + 7..];
        }
        let message = if data_parts.is_empty() {
            format!("{provider} (Event {event_id})")
        } else {
            data_parts.join(" | ").chars().take(200).collect()
        };

        out.push(EventLogEntry {
            channel,
            provider,
            event_id,
            level,
            time_created,
            message,
        });
    }
    out
}

// ============================================================================
// 3. Smooth Kelvin Color-Temperature Gamma Ramp (Replaces Windows Night Light)
// ============================================================================

/// Computes RGB multipliers `(r, g, b)` in `[0.0, 1.0]` for a color temperature `kelvin`
/// (clamped to `2000..=6500` K; `6500` K = neutral daylight `[1.0, 1.0, 1.0]`).
pub fn kelvin_to_rgb_scale(kelvin: u32) -> (f64, f64, f64) {
    let k = kelvin.clamp(2000, 6500) as f64;
    if k >= 6500.0 {
        return (1.0, 1.0, 1.0);
    }
    // Tanner Helland approximation normalized so 6500K == (1.0, 1.0, 1.0)
    let t = k / 100.0;
    let r = 1.0;
    let g_raw = (99.470_802_586_1 * t.ln() - 161.119_568_166_1).clamp(0.0, 255.0) / 255.0;
    let b_raw = if t <= 19.0 {
        0.0
    } else {
        (138.517_731_223_1 * (t - 10.0).ln() - 305.044_792_730_7).clamp(0.0, 255.0) / 255.0
    };
    let g_ref = (99.470_802_586_1 * (65.0f64).ln() - 161.119_568_166_1).clamp(1.0, 255.0) / 255.0;
    let b_ref = (138.517_731_223_1 * (55.0f64).ln() - 305.044_792_730_7).clamp(1.0, 255.0) / 255.0;
    (r, (g_raw / g_ref).clamp(0.2, 1.0), (b_raw / b_ref).clamp(0.1, 1.0))
}

/// Builds a Win32 `SetDeviceGammaRamp` `[u16; 768]` table (`[R0..255, G0..255, B0..255]`)
/// for the requested color temperature (`kelvin`, e.g. `3400` for Night Light, `6500` for neutral).
pub fn build_kelvin_gamma_ramp(kelvin: u32) -> [u16; 768] {
    let (rs, gs, bs) = kelvin_to_rgb_scale(kelvin);
    let mut ramp = [0u16; 768];
    for i in 0..256usize {
        let base = (i as f64) * 257.0; // maps 0..=255 -> 0..=65535
        ramp[i] = (base * rs).round().clamp(0.0, 65535.0) as u16;
        ramp[256 + i] = (base * gs).round().clamp(0.0, 65535.0) as u16;
        ramp[512 + i] = (base * bs).round().clamp(0.0, 65535.0) as u16;
    }
    ramp
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisplayInfo {
    pub name: String,
    pub primary: bool,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub x: i32,
    pub y: i32,
}

// ============================================================================
// 4. Native TCP Connection / Port Inspector (Replaces `resmon.exe` Network Tab)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TcpConnInfo {
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process: String,
}

pub fn tcp_state_label(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

pub fn format_ipv4_nbo(addr_nbo: u32) -> String {
    let b = addr_nbo.to_ne_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

// ============================================================================
// 5. 3-Stage SSE4.2 Hardware CRC32C Duplicate File Finder (Replaces Storage Sense)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub size_bytes: u64,
    pub crc32c: u32,
    pub wasted_bytes: u64,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageDriveSummary {
    pub drive: String,
    pub total_gb: f64,
    pub free_gb: f64,
    pub used_gb: f64,
}

fn crc32c_file_head(path: &Path, max_bytes: usize) -> Option<u32> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; max_bytes];
    let n = f.read(&mut buf).ok()?;
    Some(crc32c_fast(&buf[..n]))
}

fn crc32c_file_full(path: &Path) -> Option<u32> {
    // Stream in 64 KB chunks; combine rolling CRC32C cleanly using buffer fold
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 65536];
    let mut combined: u32 = 0;
    let mut chunk_idx: u32 = 0;
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        let h = crc32c_fast(&buf[..n]);
        combined = crc32c_fast(&[combined.to_le_bytes(), h.to_le_bytes(), chunk_idx.to_le_bytes()].concat());
        chunk_idx = chunk_idx.wrapping_add(1);
    }
    Some(combined)
}

/// Finds exact duplicate files under `root` (>= `min_bytes`) using 3-stage elimination:
/// 1) exact byte size -> 2) 4 KB head SSE4.2 CRC32C -> 3) full-file SSE4.2 CRC32C.
pub fn find_duplicate_files(root: &Path, min_bytes: u64, max_groups: usize) -> Vec<DuplicateGroup> {
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut scanned = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > 12 || scanned > 200_000 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(name.as_str(), ".git" | "node_modules" | "$recycle.bin" | "winsxs") {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push((p, depth + 1));
            } else if ft.is_file() {
                scanned += 1;
                if let Ok(meta) = entry.metadata() {
                    let sz = meta.len();
                    if sz >= min_bytes {
                        by_size.entry(sz).or_default().push(p);
                    }
                }
            }
        }
    }

    let mut groups = Vec::new();
    for (sz, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        // Stage 2: 4 KB head hash
        let mut by_head: BTreeMap<u32, Vec<PathBuf>> = BTreeMap::new();
        for p in paths {
            if let Some(h) = crc32c_file_head(&p, 4096) {
                by_head.entry(h).or_default().push(p);
            }
        }
        // Stage 3: full-file SSE4.2 CRC32C hash
        for (_head_h, cand) in by_head {
            if cand.len() < 2 {
                continue;
            }
            let mut by_full: BTreeMap<u32, Vec<PathBuf>> = BTreeMap::new();
            for p in cand {
                if let Some(fh) = crc32c_file_full(&p) {
                    by_full.entry(fh).or_default().push(p);
                }
            }
            for (fh, dupes) in by_full {
                if dupes.len() >= 2 {
                    let wasted = sz.saturating_mul((dupes.len() - 1) as u64);
                    groups.push(DuplicateGroup {
                        size_bytes: sz,
                        crc32c: fh,
                        wasted_bytes: wasted,
                        files: dupes.into_iter().map(|p| p.display().to_string()).collect(),
                    });
                }
            }
        }
    }

    groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));
    groups.truncate(max_groups);
    groups
}
