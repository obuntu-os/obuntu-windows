//! Phase 5 Native Rust Windows System Utility & MMC Snap-In Replacements (Cross-Platform Core):
//! - Hardware & System Profiler (`obuntu-win hw`, replaces `msinfo32.exe` / `dxdiag.exe` / Settings > About)
//! - PnP / USB / Bluetooth Device Parser (`obuntu-win devices`, replaces `devmgmt.msc` + `HotPlug.dll` safe eject)
//! - Deduplicated Windows `PATH` & Env Var logic (`obuntu-win env`, replaces `sysdm.cpl`)
//! - Guarded Scheduled Task CSV Parser (`obuntu-win tasks`, replaces `taskschd.msc` with Update/Defender guards)
//! - Windows Defender Firewall Profile & Rule Parser (`obuntu-win firewall`, replaces `wf.msc`, read-only/harden-only)
//! - Installed Apps Classifier (`obuntu-win apps`, replaces Settings > Installed Apps)

use serde::{Deserialize, Serialize};

// ============================================================================
// 1. Hardware & System Summary (`obuntu-win hw`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareSummary {
    pub os_name: String,
    pub cpu_model: String,
    pub logical_cores: u32,
    pub simd_tier: String,
    pub total_ram_mb: u64,
    pub used_ram_mb: u64,
    pub free_ram_mb: u64,
    pub uptime_secs: u64,
    pub bios_vendor: String,
    pub bios_version: String,
    pub board_product: String,
    pub gpu_adapters: Vec<String>,
    pub secure_boot_enabled: Option<bool>,
}

// ============================================================================
// 2. PnP / USB / Bluetooth Device Parser (`obuntu-win devices`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PnpDeviceInfo {
    pub instance_id: String,
    pub description: String,
    pub class_name: String,
    pub manufacturer: String,
    pub status: String,
    pub problem_code: Option<String>,
}

/// Parses `pnputil.exe /enum-devices` output into structured `PnpDeviceInfo` records.
pub fn parse_pnputil_devices(stdout: &str) -> Vec<PnpDeviceInfo> {
    let mut out = Vec::new();
    let mut id = String::new();
    let mut desc = String::new();
    let mut cls = String::new();
    let mut mfg = String::new();
    let mut status = String::new();
    let mut prob: Option<String> = None;

    let flush = |out: &mut Vec<PnpDeviceInfo>,
                 id: &mut String,
                 desc: &mut String,
                 cls: &mut String,
                 mfg: &mut String,
                 status: &mut String,
                 prob: &mut Option<String>| {
        if !id.is_empty() {
            out.push(PnpDeviceInfo {
                instance_id: std::mem::take(id),
                description: std::mem::take(desc),
                class_name: std::mem::take(cls),
                manufacturer: std::mem::take(mfg),
                status: std::mem::take(status),
                problem_code: prob.take(),
            });
        } else {
            desc.clear();
            cls.clear();
            mfg.clear();
            status.clear();
            *prob = None;
        }
    };

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            flush(&mut out, &mut id, &mut desc, &mut cls, &mut mfg, &mut status, &mut prob);
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "instance id" => {
                if !id.is_empty() {
                    flush(&mut out, &mut id, &mut desc, &mut cls, &mut mfg, &mut status, &mut prob);
                }
                id = val.to_string();
            }
            "device description" => desc = val.to_string(),
            "class name" => cls = val.to_string(),
            "manufacturer name" => mfg = val.to_string(),
            "status" => status = val.to_string(),
            "problem code" => {
                if !val.is_empty() && !val.starts_with("0x00000000") && val != "0" {
                    prob = Some(val.to_string());
                }
            }
            _ => {}
        }
    }
    flush(&mut out, &mut id, &mut desc, &mut cls, &mut mfg, &mut status, &mut prob);
    out
}

// ============================================================================
// 3. Deduplicated Windows PATH Helper (`obuntu-win env`)
// ============================================================================

fn normalize_path_seg(s: &str) -> String {
    s.trim()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

/// Appends `add_dir` to a semicolon-delimited Windows `PATH` string if not already present
/// (case-insensitive, trailing-slash insensitive).
pub fn merge_path_dedup(existing: &str, add_dir: &str) -> String {
    let target = add_dir.trim();
    if target.is_empty() {
        return existing.to_string();
    }
    let norm_target = normalize_path_seg(target);
    let mut parts: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for seg in existing.split(';') {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_path_seg(trimmed);
        if !seen.contains(&norm) {
            seen.push(norm);
            parts.push(trimmed.to_string());
        }
    }
    if !seen.contains(&norm_target) {
        parts.push(target.to_string());
    }
    parts.join(";")
}

/// Removes `remove_dir` from a semicolon-delimited Windows `PATH` string (case-insensitive).
pub fn remove_path_entry(existing: &str, remove_dir: &str) -> String {
    let norm_rem = normalize_path_seg(remove_dir);
    existing
        .split(';')
        .map(str::trim)
        .filter(|seg| !seg.is_empty() && normalize_path_seg(seg) != norm_rem)
        .collect::<Vec<_>>()
        .join(";")
}

// ============================================================================
// 4. Guarded Scheduled Task Parser (`obuntu-win tasks`)
// ============================================================================

/// Security, update, SSD TRIM, AppX servicing, and Obuntu watchdog tasks that MUST NEVER be disabled.
pub const PROTECTED_TASK_PREFIXES: &[&str] = &[
    r"\microsoft\windows\windowsupdate\",
    r"\microsoft\windows\updateorchestrator\",
    r"\microsoft\windows\windows defender\",
    r"\microsoft\windows\defrag\",
    r"\microsoft\windows\staterepository\",
    r"\microsoft\windows\clip\",
    r"\microsoft\windows\installservice\",
    r"\microsoft\windows\helloface\",
    r"\microsoft\windows\bitlocker\",
    r"\obuntu",
];

pub fn is_protected_scheduled_task(task_path: &str) -> bool {
    let low = task_path.trim().to_ascii_lowercase();
    PROTECTED_TASK_PREFIXES.iter().any(|p| low.starts_with(p))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledTaskEntry {
    pub task_name: String,
    pub next_run: String,
    pub status: String,
    pub protected: bool,
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                cols.push(std::mem::take(&mut cur));
            }
            other => cur.push(other),
        }
    }
    cols.push(cur);
    cols
}

/// Parses `schtasks.exe /Query /FO CSV /NH` output into structured `ScheduledTaskEntry` rows.
pub fn parse_schtasks_csv(csv: &str) -> Vec<ScheduledTaskEntry> {
    let mut out = Vec::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols = split_csv_line(trimmed);
        if cols.len() < 3 {
            continue;
        }
        let name = cols[0].trim();
        if name.eq_ignore_ascii_case("TaskName") || !name.starts_with('\\') {
            continue;
        }
        out.push(ScheduledTaskEntry {
            task_name: name.to_string(),
            next_run: cols[1].trim().to_string(),
            status: cols[2].trim().to_string(),
            protected: is_protected_scheduled_task(name),
        });
    }
    out
}

// ============================================================================
// 5. Windows Defender Firewall Profile & Rule Parsers (`obuntu-win firewall`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallProfileStatus {
    pub profile: String,
    pub enabled: bool,
    pub inbound_policy: String,
    pub outbound_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRuleSummary {
    pub name: String,
    pub enabled: bool,
    pub direction: String,
    pub action: String,
    pub protocol: String,
    pub local_port: String,
}

/// Parses `netsh advfirewall show allprofiles` output into per-profile status.
pub fn parse_netsh_firewall_profiles(stdout: &str) -> Vec<FirewallProfileStatus> {
    let mut out = Vec::new();
    let mut cur_name = String::new();
    let mut enabled = false;
    let mut inbound = String::new();
    let mut outbound = String::new();

    let flush = |out: &mut Vec<FirewallProfileStatus>,
                 name: &mut String,
                 en: &mut bool,
                 inb: &mut String,
                 outb: &mut String| {
        if !name.is_empty() {
            out.push(FirewallProfileStatus {
                profile: std::mem::take(name),
                enabled: *en,
                inbound_policy: std::mem::take(inb),
                outbound_policy: std::mem::take(outb),
            });
            *en = false;
        }
    };

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.ends_with("Profile Settings:") {
            flush(&mut out, &mut cur_name, &mut enabled, &mut inbound, &mut outbound);
            cur_name = line
                .trim_end_matches("Profile Settings:")
                .trim()
                .to_string();
            continue;
        }
        let low = line.to_ascii_lowercase();
        if low.starts_with("state") {
            enabled = low.contains("on");
        } else if low.starts_with("firewall policy") {
            let val = line
                .split_whitespace()
                .last()
                .unwrap_or("")
                .to_string();
            let mut sp = val.split(',');
            inbound = sp.next().unwrap_or("").to_string();
            outbound = sp.next().unwrap_or("").to_string();
        }
    }
    flush(&mut out, &mut cur_name, &mut enabled, &mut inbound, &mut outbound);
    out
}

/// Parses `netsh advfirewall firewall show rule name=all` output into compact rule summaries.
pub fn parse_netsh_firewall_rules(stdout: &str) -> Vec<FirewallRuleSummary> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut enabled = false;
    let mut direction = String::new();
    let mut action = String::new();
    let mut protocol = String::new();
    let mut local_port = String::new();

    let flush = |out: &mut Vec<FirewallRuleSummary>,
                 n: &mut String,
                 en: &mut bool,
                 dir: &mut String,
                 act: &mut String,
                 proto: &mut String,
                 port: &mut String| {
        if !n.is_empty() {
            out.push(FirewallRuleSummary {
                name: std::mem::take(n),
                enabled: *en,
                direction: std::mem::take(dir),
                action: std::mem::take(act),
                protocol: std::mem::take(proto),
                local_port: std::mem::take(port),
            });
            *en = false;
        }
    };

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            flush(&mut out, &mut name, &mut enabled, &mut direction, &mut action, &mut protocol, &mut local_port);
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "rule name" => {
                if !name.is_empty() {
                    flush(&mut out, &mut name, &mut enabled, &mut direction, &mut action, &mut protocol, &mut local_port);
                }
                name = val.to_string();
            }
            "enabled" => enabled = val.eq_ignore_ascii_case("yes"),
            "direction" => direction = val.to_string(),
            "action" => action = val.to_string(),
            "protocol" => protocol = val.to_string(),
            "localport" => local_port = val.to_string(),
            _ => {}
        }
    }
    flush(&mut out, &mut name, &mut enabled, &mut direction, &mut action, &mut protocol, &mut local_port);
    out
}

// ============================================================================
// 6. Installed Apps Inventory Classifier (`obuntu-win apps`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledAppEntry {
    pub scope: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub size_mb: u64,
    pub protected: bool,
    pub bloat_candidate: bool,
}

const PROTECTED_APP_PATTERNS: &[&str] = &[
    "microsoft edge webview2",
    "microsoft visual c++",
    "windows app runtime",
    "windows security",
    "defender",
    "obuntu",
    "flea",
    "quickshell",
    "tailscale",
    "nvidia graphics",
    "intel graphics",
    "realtek",
    "amd software",
];

const BLOAT_APP_PATTERNS: &[&str] = &[
    "mcafee",
    "wildtangent",
    "hp jumpstarts",
    "hp documentation",
    "hp system event",
    "hp audio switch",
    "dell digital delivery",
    "dell supportassist",
    "lenovo vantage",
    "armoury crate",
    "microsoft onedrive",
    "microsoft edge update",
    "bing",
    "skype",
    "candy crush",
];

pub fn classify_installed_app(name: &str, publisher: &str) -> (bool, bool) {
    let n = name.to_ascii_lowercase();
    let p = publisher.to_ascii_lowercase();
    let prot = PROTECTED_APP_PATTERNS
        .iter()
        .any(|pat| n.contains(pat) || p.contains(pat));
    if prot {
        return (true, false);
    }
    let bloat = BLOAT_APP_PATTERNS.iter().any(|pat| n.contains(pat));
    (false, bloat)
}
