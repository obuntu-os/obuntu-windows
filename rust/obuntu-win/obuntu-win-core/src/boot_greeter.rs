//! Pure-Rust (cross-platform tested) helpers for:
//! - Windows Boot Performance diagnostics (`Event ID 100/101/102/103/106/109` XML parsing)
//! - Safe `HKLM\...\RunOnce` bloat classification (protects Windows Update / security entries)
//! - Native Task Scheduler 1.2 UTF-16LE XML generation (zero PowerShell for watchdog & live-patch tasks)
//! - Safe Obuntu Lock Screen / LogonUI policy manifest (NEVER weakens Windows Hello / PIN / BitLocker / UAC)

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootTimingSample {
    pub start_time: String,
    pub boot_time_ms: u64,
    pub main_path_ms: u64,
    pub post_boot_ms: u64,
    pub explorer_init_ms: u64,
    pub winlogon_start_ms: u64,
    pub smss_init_ms: u64,
    pub os_loader_ms: u64,
    pub kernel_init_ms: u64,
    pub driver_init_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SlowBootItem {
    pub event_id: u32,
    pub kind: String,
    pub name: String,
    pub total_ms: u64,
    pub degradation_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootAuditReport {
    pub firmware_post_ms: Option<u32>,
    pub hiberboot_enabled: Option<u32>,
    pub svchost_split_kb: Option<u32>,
    pub startup_delay_ms: Option<u32>,
    pub first_logon_animation: Option<u32>,
    pub wait_to_kill_service_ms: Option<String>,
    pub recent_boots: Vec<BootTimingSample>,
    pub slow_items: Vec<SlowBootItem>,
    pub stale_runonce_bloat: Vec<String>,
    pub non_delayed_candidates: Vec<String>,
    pub active_telemetry_autologgers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootOptimizeReport {
    pub dry_run: bool,
    pub delayed_services_tuned: Vec<String>,
    pub autologgers_disabled: usize,
    pub live_etw_sessions_stopped: usize,
    pub stale_runonce_removed: Vec<String>,
    pub bloat_tasks_disabled: usize,
    pub svchost_split_kb_set: u32,
    pub shell_handoff_fast_tuned: bool,
    pub live_patch_task_delayed_logon: bool,
    pub quiet_boot_applied: bool,
    pub fast_startup_enabled: bool,
    pub power_plan_balanced: bool,
}

fn extract_event_data_field(block: &str, name: &str) -> Option<String> {
    let needle = format!("Name='{name}'>");
    let needle_dq = format!("Name=\"{name}\">");
    let start = block
        .find(&needle)
        .map(|i| i + needle.len())
        .or_else(|| block.find(&needle_dq).map(|i| i + needle_dq.len()))?;
    let rest = &block[start..];
    let end = rest.find("</Data>")?;
    Some(rest[..end].trim().to_string())
}

fn extract_u64_field(block: &str, name: &str) -> u64 {
    extract_event_data_field(block, name)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Parses `wevtutil qe Microsoft-Windows-Diagnostics-Performance/Operational /q:"*[System[(EventID=100)]]" /f:xml`
pub fn parse_boot_event100_xml(xml: &str) -> Vec<BootTimingSample> {
    let mut out = Vec::new();
    for part in xml.split("</Event>") {
        if !part.contains("<Event") {
            continue;
        }
        let start_time = extract_event_data_field(part, "BootStartTime").unwrap_or_default();
        let boot_time_ms = extract_u64_field(part, "BootTime");
        let main_path_ms = extract_u64_field(part, "MainPathBootTime");
        let post_boot_ms = extract_u64_field(part, "BootPostBootTime");
        if boot_time_ms == 0 && main_path_ms == 0 {
            continue;
        }
        out.push(BootTimingSample {
            start_time,
            boot_time_ms,
            main_path_ms,
            post_boot_ms,
            explorer_init_ms: extract_u64_field(part, "BootExplorerInitTime"),
            winlogon_start_ms: extract_u64_field(part, "WinLogonStartTimeMS"),
            smss_init_ms: extract_u64_field(part, "BootSmssInitTime"),
            os_loader_ms: extract_u64_field(part, "OSLoaderDuration"),
            kernel_init_ms: extract_u64_field(part, "BootKernelInitTime"),
            driver_init_ms: extract_u64_field(part, "BootDriverInitTime"),
        });
    }
    out
}

/// Parses slow boot degradation events (Event ID 101=App, 102=Driver, 103=Service, 106=Background, 109=Device).
pub fn parse_slow_boot_events_xml(xml: &str) -> Vec<SlowBootItem> {
    let mut out = Vec::new();
    for part in xml.split("</Event>") {
        if !part.contains("<Event") {
            continue;
        }
        let eid = part
            .find("<EventID")
            .and_then(|s| part[s..].find('>').map(|gt| s + gt + 1))
            .and_then(|start| {
                part[start..]
                    .find("</EventID>")
                    .map(|end| part[start..start + end].trim().parse::<u32>().ok())
            })
            .flatten()
            .unwrap_or(0);
        if !matches!(eid, 101 | 102 | 103 | 106 | 109) {
            continue;
        }
        let kind = match eid {
            101 => "startup_app",
            102 => "driver",
            103 => "service",
            106 => "background_task",
            109 => "device",
            _ => "other",
        };
        let name = extract_event_data_field(part, "Name")
            .or_else(|| extract_event_data_field(part, "FriendlyName"))
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        out.push(SlowBootItem {
            event_id: eid,
            kind: kind.into(),
            name,
            total_ms: extract_u64_field(part, "TotalTime"),
            degradation_ms: extract_u64_field(part, "DegradationTime"),
        });
    }
    out
}

/// Returns true ONLY for verified stale OEM/Edge cleanup `RunOnce` entries that stall Windows logon.
/// Strictly protects Windows Update, Defender, Servicing, and user scripts.
pub fn is_safe_stale_runonce_bloat(value_name: &str, command: &str) -> bool {
    let n = value_name.to_ascii_lowercase();
    let c = command.to_ascii_lowercase();
    // Hard protect anything Windows servicing / security / Obuntu related
    for guard in [
        "defender",
        "security",
        "bitlocker",
        "obuntu",
        "windowsupdate",
        "servicing",
        "trustedinstaller",
        "wusa",
    ] {
        if n.contains(guard) || c.contains(guard) {
            return false;
        }
    }
    let matches_bloat_name = n == "cxproper"
        || n.starts_with("uiu_iror_")
        || n.starts_with("msedge_cleanup_")
        || n.starts_with("onedrivesetup")
        || n.starts_with("hp_")
        || n.starts_with("hpaudio");
    let matches_bloat_cmd = c.contains("cxproper.exe")
        || c.contains("uiu_iror_")
        || (c.contains("msedgewebview") && c.contains("--delete-old-versions"))
        || c.contains("onedrivesetup.exe");
    matches_bloat_name || matches_bloat_cmd
}

/// Escapes special XML characters for Windows Task Scheduler 1.2 XML payloads.
pub fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Builds a native Windows Task Scheduler 1.2 XML definition for `ObuntuWinShellWatchdog`
/// (replaces `Register-ScheduledTask` PowerShell completely!).
pub fn build_watchdog_task_xml(
    user_id: &str,
    exe_path: &str,
    args: &str,
    highest_run_level: bool,
) -> String {
    let run_level = if highest_run_level {
        "HighestAvailable"
    } else {
        "LeastPrivilege"
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Obuntu for Windows</Author>
    <Description>Self-healing Explorer-free Obuntu desktop supervisor watchdog (zero PowerShell)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>{run_level}</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>"#,
        user = xml_escape(user_id),
        cmd = xml_escape(exe_path),
        arguments = xml_escape(args),
    )
}

/// Builds a native Windows Task Scheduler 1.2 XML definition for `ObuntuWinLivePatchTask`
/// with a 3-minute logon delay (`PT3M`) so logon stays <1s while updates refresh every 4 hours!
pub fn build_live_patch_task_xml(user_id: &str, exe_path: &str, args: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Obuntu for Windows</Author>
    <Description>Zero-idle-RAM background security/app update check (delayed logon + every 4h, zero PowerShell)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>PT3M</Delay>
      <Repetition>
        <Interval>PT4H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>"#,
        user = xml_escape(user_id),
        cmd = xml_escape(exe_path),
        arguments = xml_escape(args),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockScreenPolicySpec {
    pub path: &'static str,
    pub name: &'static str,
    pub value: u32,
    pub description: &'static str,
}

/// Safe Obuntu Lock Screen & LogonUI branding policies.
/// Strictly NEVER sets `NoLockScreen=1` or weakens Windows Hello / PIN / BitLocker / Winlogon auth!
pub const OBUNTU_LOCKSCREEN_DWORD_POLICIES: &[LockScreenPolicySpec] = &[
    LockScreenPolicySpec {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        name: "NoLockScreenSlideshow",
        value: 1,
        description: "Keep static Obuntu theme wallpaper on Lock Screen (no slideshow drift)",
    },
    LockScreenPolicySpec {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization",
        name: "NoLockScreenCamera",
        value: 1,
        description: "Disable camera access from Lock Screen (clean UI + CE+ privacy)",
    },
    LockScreenPolicySpec {
        path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\Background",
        name: "OEMBackground",
        value: 1,
        description: "Enable custom Obuntu background rendering in Windows LogonUI",
    },
    LockScreenPolicySpec {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System",
        name: "DisableLogonBackgroundImage",
        value: 0,
        description: "Show Obuntu Obsidian wallpaper behind LogonUI authentication card",
    },
    LockScreenPolicySpec {
        path: r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System",
        name: "DisableAcrylicBackgroundOnLogon",
        value: 1,
        description: "Disable heavy Acrylic blur shader on LogonUI for lightweight crisp Obuntu wallpaper",
    },
    LockScreenPolicySpec {
        path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        name: "EnableFirstLogonAnimation",
        value: 0,
        description: "Skip Windows first-logon animation for <1s handoff to Obuntu shell",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Lock Screen",
        name: "DisableLockScreenAppNotifications",
        value: 1,
        description: "Hide Lock Screen weather/news/fun-fact clutter badges",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Lock Screen",
        name: "LockScreenWidgetsEnabled",
        value: 0,
        description: "Disable Windows 11 Lock Screen weather/finance/sports widgets",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Lock Screen",
        name: "LockScreenWidgetsSystemCurationEnabled",
        value: 0,
        description: "Disable automatic Microsoft Lock Screen widget curation",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Lock Screen",
        name: "AutoSelectWidgetsOnLockScreen",
        value: 0,
        description: "Prevent Windows from re-enabling default Lock Screen widgets",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "RotatingLockScreenEnabled",
        value: 0,
        description: "Disable Windows Spotlight rotating lock screen ads",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "RotatingLockScreenOverlayEnabled",
        value: 0,
        description: "Disable Spotlight lock screen tips and fun-fact overlays",
    },
    LockScreenPolicySpec {
        path: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-338387Enabled",
        value: 0,
        description: "Disable lock screen tips & tricks suggestions",
    },
    LockScreenPolicySpec {
        path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
        name: "StartupDelayInMSec",
        value: 0,
        description: "Eliminate artificial post-logon startup delay for instant Obuntu desktop",
    },
    LockScreenPolicySpec {
        path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
        name: "WaitForIdleState",
        value: 0,
        description: "Do not stall post-logon shell handoff waiting for Explorer idle state",
    },
];

/// Converts an `#RRGGBB` Obuntu theme hex color into Windows `Control Panel\Colors\Background` (`"R G B"`).
pub fn hex_to_rgb_space_string(hex: &str) -> String {
    let h = hex.trim().trim_start_matches('#');
    if h.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&h[0..2], 16),
            u8::from_str_radix(&h[2..4], 16),
            u8::from_str_radix(&h[4..6], 16),
        ) {
            return format!("{r} {g} {b}");
        }
    }
    "10 11 14".into()
}
