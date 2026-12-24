//! Cross-platform Rebootless & Minimal-Reboot Patching Core Logic for Obuntu for Windows.
//!
//! Compiles and unit-tests on both Linux and Windows so every classification invariant
//! (Hotpatch SKU eligibility, PFRO noise filtering, CE+ 14-day SLA math, running-app
//! update strategy selection, winget table parsing, and Top Bar badge rendering) is
//! strictly verified before touching a real Windows machine.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Exit code emitted by `obuntu-win-wm.exe` on `WmCommand::HotReload` so `run_supervisor()`
/// immediately respawns the newly swapped binary without counting a crash or launching `explorer.exe`.
pub const EXIT_CODE_HOT_RELOAD: i32 = 43;

/// Named Win32 event signaled during atomic `obuntu-win-shell.exe` supervisor handoff.
pub const HOT_SWAP_EVENT_NAME: &str = r"Local\ObuntuWinHotSwapReload";

/// Cyber Essentials Plus v3.3.1 maximum patching window for Critical / High vulnerabilities (days).
pub const CEPLUS_MAX_PATCH_DAYS: u32 = 14;

/// State cache filename under `%LOCALAPPDATA%\Obuntu\current\`.
pub const UPDATE_STATE_FILENAME: &str = "update-state.json";

/// Saved workspace snapshot for zero-drop `obuntu-win-wm.exe` hot-reload.
pub const WM_HOTRELOAD_FILENAME: &str = "wm-hotreload.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WmHotReloadSnapshot {
    pub saved_unix: u64,
    pub active_workspace: u8,
    pub workspaces: BTreeMap<u8, Vec<u64>>,
    pub floating: Vec<u64>,
    pub minimized: Vec<u64>,
    pub focused: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RebootClassification {
    Clean,
    NoiseOnly,
    KernelBaselinePending,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunningAppStrategy {
    /// App is not currently running — standard silent winget upgrade with zero interruption.
    StandardSilent,
    /// MSIX / Microsoft Store app — natively supports `DeferRegistrationWhenPackagesAreInUse`
    /// so Windows unpacks the new version side-by-side while the app stays open, activating on next launch.
    MsixDeferInUse,
    /// Obuntu / Flea native Rust binaries — NTFS `MoveFileExW` atomic rename-in-place while running
    /// + zero-drop WM/Shell hot-reload (exit code 43 / supervisor handoff).
    NtfsHotSwap,
    /// Modern side-by-side / self-staging Win32 apps (browsers, VS Code, Cursor, Git, CLIs) that
    /// stage updates cleanly without forcibly terminating the active user window.
    SideBySideLive,
    /// Locked Win32/MSI app that is currently open — pre-stage installer via `winget download`
    /// for instant apply-on-exit, OR gracefully cycle via Windows Restart Manager if `--restart-apps` is set.
    StageForExitOrRestart,
}

impl RunningAppStrategy {
    pub fn as_label(&self) -> &'static str {
        match self {
            Self::StandardSilent => "silent-live",
            Self::MsixDeferInUse => "msix-defer-in-use",
            Self::NtfsHotSwap => "ntfs-atomic-hotswap",
            Self::SideBySideLive => "side-by-side-live",
            Self::StageForExitOrRestart => "staged-running-app",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingAppUpdate {
    pub id: String,
    pub name: String,
    pub current_version: String,
    pub available_version: String,
    pub source: String,
    pub is_running: bool,
    #[serde(default)]
    pub running_pids: Vec<u32>,
    pub strategy: RunningAppStrategy,
    #[serde(default)]
    pub staged_installer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingKb {
    pub kb: String,
    pub title: String,
    pub severity: String,
    /// WUA `InstallationBehavior.RebootBehavior`: 0 = irbNeverReboots, 1 = irbAlwaysRequiresReboot, 2 = irbCanRequestReboot.
    pub reboot_behavior: u32,
    pub downloaded: bool,
    pub published_days_ago: Option<u32>,
    pub ceplus_days_remaining: Option<i32>,
}

impl PendingKb {
    pub fn is_never_reboot(&self) -> bool {
        self.reboot_behavior == 0
    }

    pub fn is_ceplus_high_or_critical(&self) -> bool {
        let s = self.severity.to_ascii_lowercase();
        s.contains("critical") || s.contains("important") || s.contains("high")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotpatchEligibility {
    pub eligible: bool,
    pub active: bool,
    pub edition: String,
    pub vbs_running: Option<bool>,
    pub hvci_enabled: Option<bool>,
    pub reason: String,
}

impl HotpatchEligibility {
    /// Honest evaluation of Microsoft native Hotpatch eligibility (Windows 11 24H2/25H2/26H2).
    /// Enterprise/Education/M365 BP + VBS + Intune Autopatch (`AllowRebootlessUpdates`) are mandatory;
    /// Home and unmanaged Pro legitimately fall back to Checkpoint Cumulative Updates (~1 baseline/mo).
    pub fn evaluate(
        edition: &str,
        vbs_running: Option<bool>,
        hvci_enabled: Option<bool>,
        policy_allow_rebootless: bool,
    ) -> Self {
        let low = edition.to_ascii_lowercase();
        let sku_ok = low.contains("enterprise") || low.contains("education");
        let vbs_ok = vbs_running == Some(true);
        if sku_ok && vbs_ok && policy_allow_rebootless {
            Self {
                eligible: true,
                active: true,
                edition: edition.to_string(),
                vbs_running,
                hvci_enabled,
                reason: "Native Microsoft Hotpatch active (VBS + Enterprise/Autopatch; quarterly baselines)".into(),
            }
        } else if sku_ok && !vbs_ok {
            Self {
                eligible: false,
                active: false,
                edition: edition.to_string(),
                vbs_running,
                hvci_enabled,
                reason: "Enterprise SKU detected, but VBS is not running (required for Hotpatch)".into(),
            }
        } else if sku_ok {
            Self {
                eligible: true,
                active: false,
                edition: edition.to_string(),
                vbs_running,
                hvci_enabled,
                reason: "Enterprise + VBS ready; awaiting Intune/Autopatch AllowRebootlessUpdates policy".into(),
            }
        } else {
            Self {
                eligible: false,
                active: false,
                edition: edition.to_string(),
                vbs_running,
                hvci_enabled,
                reason: "Enterprise/Autopatch SKU required; Checkpoint LCU active (~1 kernel baseline/mo)".into(),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveLayerStatus {
    pub status: String,
    pub summary: String,
    pub available: usize,
    pub applied_live: usize,
    #[serde(default)]
    pub staged_running: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveLayersSummary {
    pub defender: LiveLayerStatus,
    pub apps_winget: LiveLayerStatus,
    pub msix_store: LiveLayerStatus,
    pub obuntu_binaries: LiveLayerStatus,
    pub wua_non_reboot: LiveLayerStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelBaselineState {
    pub reboot_required: bool,
    pub classification: RebootClassification,
    pub reasons: Vec<String>,
    pub pfro_noise_filtered: usize,
    #[serde(default)]
    pub pfro_system_entries: Vec<String>,
    #[serde(default)]
    pub staged_kbs: Vec<PendingKb>,
    pub active_hours: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CePlusPatchSla {
    pub compliant: bool,
    pub max_days: u32,
    pub worst_remaining_days: Option<i32>,
    #[serde(default)]
    pub overdue_kbs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStateSnapshot {
    pub checked_unix: u64,
    pub os_edition: String,
    pub hotpatch: HotpatchEligibility,
    pub live_layers: LiveLayersSummary,
    #[serde(default)]
    pub pending_apps: Vec<PendingAppUpdate>,
    #[serde(default)]
    pub staged_running_apps: Vec<PendingAppUpdate>,
    pub kernel_baseline: KernelBaselineState,
    pub ceplus_sla: CePlusPatchSla,
    #[serde(default)]
    pub zero_patch_detected: bool,
}

impl UpdateStateSnapshot {
    pub fn total_live_available(&self) -> usize {
        self.live_layers.defender.available
            + self.live_layers.apps_winget.available
            + self.live_layers.msix_store.available
            + self.live_layers.obuntu_binaries.available
            + self.live_layers.wua_non_reboot.available
    }

    pub fn total_applied_live(&self) -> usize {
        self.live_layers.defender.applied_live
            + self.live_layers.apps_winget.applied_live
            + self.live_layers.msix_store.applied_live
            + self.live_layers.obuntu_binaries.applied_live
            + self.live_layers.wua_non_reboot.applied_live
    }

    /// Silent-until-needed Top Bar indicator text & Obuntu theme color token:
    /// - `None` when completely clean / live-patched (zero visual clutter)
    /// - `Some(("⟳ KB50xxx", "red"|"yellow"))` when a real kernel baseline reboot is pending
    /// - `Some(("↑ N live", "cyan"))` when zero-reboot live updates or staged running apps are ready
    pub fn topbar_badge(&self) -> Option<(String, &'static str)> {
        if self.kernel_baseline.reboot_required {
            let kb_label = self
                .kernel_baseline
                .staged_kbs
                .first()
                .map(|k| k.kb.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("baseline");
            let urgent = !self.ceplus_sla.compliant
                || self
                    .ceplus_sla
                    .worst_remaining_days
                    .map(|d| d <= 3)
                    .unwrap_or(false);
            let text = match self.ceplus_sla.worst_remaining_days {
                Some(d) if d <= 0 => format!("⟳ {kb_label} (CE+!)"),
                Some(d) if d <= 3 => format!("⟳ {kb_label} ({d}d)"),
                _ => format!("⟳ {kb_label}"),
            };
            return Some((text, if urgent { "red" } else { "yellow" }));
        }
        let avail = self.total_live_available();
        let staged = self.staged_running_apps.len();
        if avail > 0 {
            return Some((format!("↑ {avail} live"), "cyan"));
        }
        if staged > 0 {
            return Some((format!("↻ {staged} app"), "cyan"));
        }
        None
    }

    /// Emits the canonical 1-line Obuntu Portable Plugin & Quickshell `.qml` chip JSON
    /// (`{"text", "color", "tooltip", "on_click", "reboot_required", "live_available", "staged_running"}`)
    /// so real Quickshell `TopBar.qml` `Process {}` and portable bar plugins consume the exact same state.
    pub fn to_bar_chip_json(&self) -> serde_json::Value {
        let (text, color) = match self.topbar_badge() {
            Some((t, c)) => (t, c),
            None => (String::new(), "muted"),
        };
        let tooltip = if self.kernel_baseline.reboot_required {
            format!(
                "Kernel baseline staged ({}) · CE+ SLA: {} · Click for Live-Patch Center",
                self.kernel_baseline.reasons.join(", "),
                if self.ceplus_sla.compliant { "OK" } else { "OVERDUE" }
            )
        } else if !self.staged_running_apps.is_empty() {
            format!(
                "{} running app update(s) pre-staged — will apply automatically on close",
                self.staged_running_apps.len()
            )
        } else if self.total_live_available() > 0 {
            format!(
                "{} zero-reboot live update(s) ready · Click to patch without rebooting",
                self.total_live_available()
            )
        } else {
            format!("All live layers up to date · {}", self.hotpatch.reason)
        };
        serde_json::json!({
            "text": text,
            "color": color,
            "tooltip": tooltip,
            "on_click": "obuntu-win-shell.exe --updates",
            "reboot_required": self.kernel_baseline.reboot_required,
            "live_available": self.total_live_available(),
            "staged_running": self.staged_running_apps.len(),
            "ceplus_compliant": self.ceplus_sla.compliant,
            "hotpatch_active": self.hotpatch.active,
        })
    }
}

/// Strictly validates whether a Windows PnP device class is safe for live soft-reload
/// (`pnputil /restart-device`) without risking boot/storage/kernel instability.
pub fn is_safe_live_reload_driver_class(class_name: &str) -> bool {
    matches!(
        class_name.trim().to_ascii_lowercase().as_str(),
        "display" | "net" | "bluetooth" | "media" | "audioendpoint" | "hidclass" | "camera" | "usb"
    )
}

/// Returns mandatory no-restart `winget upgrade` switch overrides for installers whose
/// upstream winget manifests omit `--norestart` / `/norestart` (such as Visual Studio Installer,
/// VS Code/Cursor InnoSetup, and VC++ Redistributables), guaranteeing `obuntu-win update --live-only`
/// NEVER triggers an unintended Windows reboot.
pub fn winget_norestart_args(pkg_id: &str) -> &'static [&'static str] {
    let low = pkg_id.to_ascii_lowercase();
    if low.starts_with("microsoft.visualstudiocode") || low.starts_with("anysphere.cursor") {
        &["--override", "/VERYSILENT /NORESTART /CLOSEAPPLICATIONS=no"]
    } else if low.starts_with("microsoft.visualstudio.") {
        &["--override", "update --quiet --wait --norestart"]
    } else if low.starts_with("microsoft.vcredist.") {
        &["--custom", "/norestart"]
    } else {
        &[]
    }
}

/// Returns true for `winget upgrade` exit codes that signify a successful install:
/// - `0`: clean success
/// - `3010` (`ERROR_SUCCESS_REBOOT_REQUIRED`): succeeded with `--norestart` (deferred commit)
/// - `-1978335189` (`0x8A15002B` / `APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE`): already current
pub fn is_winget_upgrade_success_code(code: Option<i32>) -> bool {
    matches!(code, Some(0) | Some(3010) | Some(-1_978_335_189))
}

/// Sanitizes a `winget` package ID into a safe subdirectory name under `cache\winget-stage\`.
pub fn sanitize_stage_dir_name(pkg_id: &str) -> String {
    pkg_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect()
}

/// Evaluates Cyber Essentials Plus v3.3.1 14-day SLA across pending security KBs.
pub fn evaluate_ceplus_sla(kbs: &[PendingKb]) -> CePlusPatchSla {
    let mut worst_remaining: Option<i32> = None;
    let mut overdue = Vec::new();
    for kb in kbs {
        if !kb.is_ceplus_high_or_critical() {
            continue;
        }
        let rem = kb.ceplus_days_remaining.or_else(|| {
            kb.published_days_ago
                .map(|age| CEPLUS_MAX_PATCH_DAYS as i32 - age as i32)
        });
        if let Some(r) = rem {
            worst_remaining = Some(match worst_remaining {
                Some(cur) => cur.min(r),
                None => r,
            });
            if r < 0 {
                overdue.push(kb.kb.clone());
            }
        }
    }
    CePlusPatchSla {
        compliant: overdue.is_empty(),
        max_days: CEPLUS_MAX_PATCH_DAYS,
        worst_remaining_days: worst_remaining,
        overdue_kbs: overdue,
    }
}

/// Separates genuine OS/kernel `PendingFileRenameOperations` paths (`\Windows\System32\`,
/// `\Windows\SysWOW64\`, `\Windows\WinSxS\`, `.sys` drivers) from benign user-mode temp
/// cleanups (Defender staging, browser temp dirs, `%TEMP%`) that otherwise cause false-positive
/// "Reboot Pending" alarms on freshly booted Windows 11 machines.
pub fn classify_pfro_entries(entries: &[String]) -> (Vec<String>, usize) {
    let mut system_entries = Vec::new();
    let mut noise_count = 0usize;
    for raw in entries {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let low = t.to_ascii_lowercase().replace('/', "\\");
        let is_system = low.contains("\\windows\\system32\\")
            || low.contains("\\windows\\syswow64\\")
            || low.contains("\\windows\\winsxs\\")
            || low.contains("\\systemroot\\system32\\")
            || low.contains("\\windows\\servicing\\")
            || low.ends_with(".sys");
        if is_system {
            system_entries.push(t.to_string());
        } else {
            noise_count += 1;
        }
    }
    (system_entries, noise_count)
}

/// Determines the safest zero-reboot update strategy for an application, including when it is
/// actively running on the user's desktop.
pub fn classify_running_app_strategy(
    pkg_id: &str,
    pkg_name: &str,
    source: &str,
    is_running: bool,
) -> RunningAppStrategy {
    let id_low = pkg_id.to_ascii_lowercase();
    let name_low = pkg_name.to_ascii_lowercase();
    let src_low = source.to_ascii_lowercase();

    if id_low.starts_with("obuntu.")
        || name_low.contains("obuntu")
        || id_low == "obuntu-os.flea"
        || name_low == "flea"
    {
        return RunningAppStrategy::NtfsHotSwap;
    }

    if src_low == "msstore" || src_low.contains("msix") || src_low.contains("appx") {
        return if is_running {
            RunningAppStrategy::MsixDeferInUse
        } else {
            RunningAppStrategy::StandardSilent
        };
    }

    if !is_running {
        return RunningAppStrategy::StandardSilent;
    }

    // Modern side-by-side / self-staging Win32 apps that stage updates cleanly without
    // killing the user's open session (browsers with background staging, VS Code/Cursor InnoSetup
    // with /CLOSEAPPLICATIONS=no, Windows Terminal MSIX, Git, dev CLIs).
    const SIDE_BY_SIDE_SAFE: &[&str] = &[
        "mozilla.firefox",
        "zen-team.zen-browser",
        "librewolf.librewolf",
        "brave.brave",
        "google.chrome",
        "vivaldi.vivaldi",
        "microsoft.visualstudiocode",
        "anysphere.cursor",
        "microsoft.windowsterminal",
        "git.git",
        "openjs.nodejs",
        "python.python",
        "rustlang.rustup",
        "burntsushi.ripgrep",
        "sharkdp.fd",
        "sharkdp.bat",
        "junegunn.fzf",
        "starship.starship",
        "neovim.neovim",
        "tailscale.tailscale",
    ];
    if SIDE_BY_SIDE_SAFE
        .iter()
        .any(|prefix| id_low.starts_with(prefix))
    {
        return RunningAppStrategy::SideBySideLive;
    }

    RunningAppStrategy::StageForExitOrRestart
}

/// Maps a `winget` package ID / display name against a snapshot of running `(pid, exe_name)` pairs.
pub fn match_running_processes_for_app(
    pkg_id: &str,
    pkg_name: &str,
    running_procs: &[(u32, String)],
) -> Vec<u32> {
    let id_low = pkg_id.to_ascii_lowercase();
    let name_low = pkg_name.to_ascii_lowercase();

    // Known exact executable mappings for popular desktop apps where winget ID != process name.
    let known: &[(&str, &[&str])] = &[
        ("microsoft.visualstudiocode", &["code.exe"]),
        ("anysphere.cursor", &["cursor.exe"]),
        ("zen-team.zen-browser", &["zen.exe"]),
        ("mozilla.firefox", &["firefox.exe"]),
        ("librewolf.librewolf", &["librewolf.exe"]),
        ("brave.brave", &["brave.exe"]),
        ("google.chrome", &["chrome.exe"]),
        ("vivaldi.vivaldi", &["vivaldi.exe"]),
        ("discord.discord", &["discord.exe"]),
        ("slacktechnologies.slack", &["slack.exe"]),
        ("spotify.spotify", &["spotify.exe"]),
        ("obsidian.obsidian", &["obsidian.exe"]),
        ("videolan.vlc", &["vlc.exe"]),
        ("7zip.7zip", &["7zfm.exe", "7zg.exe"]),
        ("notepad++.notepad++", &["notepad++.exe"]),
        ("microsoft.windowsterminal", &["windowsterminal.exe"]),
        ("9n0dx20hk701", &["windowsterminal.exe"]),
        ("wez.wezterm", &["wezterm-gui.exe"]),
        ("alacritty.alacritty", &["alacritty.exe"]),
        ("git.git", &["git.exe", "git-bash.exe"]),
        ("docker.dockerdesktop", &["docker desktop.exe"]),
        ("tailscale.tailscale", &["tailscale-ipn.exe"]),
    ];

    let mut target_exes: Vec<String> = Vec::new();
    for (prefix, exes) in known {
        if id_low.starts_with(prefix) {
            target_exes.extend(exes.iter().map(|s| s.to_string()));
        }
    }

    // Derive fallback stem from the final segment of winget ID (e.g. `Vendor.AppName` -> `appname.exe`)
    if target_exes.is_empty() {
        if let Some(last) = id_low.rsplit('.').next() {
            let clean: String = last
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if clean.len() >= 3 {
                target_exes.push(format!("{clean}.exe"));
            }
        }
        let first_word: String = name_low
            .split_whitespace()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if first_word.len() >= 4 {
            let cand = format!("{first_word}.exe");
            if !target_exes.contains(&cand) {
                target_exes.push(cand);
            }
        }
        let compact_name: String = name_low
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if compact_name.len() >= 4 {
            let cand = format!("{compact_name}.exe");
            if !target_exes.contains(&cand) {
                target_exes.push(cand);
            }
        }
    }

    let mut pids = Vec::new();
    for (pid, exe) in running_procs {
        let exe_low = exe.to_ascii_lowercase();
        if target_exes.iter().any(|t| *t == exe_low) {
            pids.push(*pid);
        }
    }
    pids
}

/// Parses standard `winget upgrade` tabular CLI output into structured `PendingAppUpdate` entries,
/// tolerating progress spinner lines, Unicode dashes, and multi-word app names.
pub fn parse_winget_upgrade_table(
    stdout: &str,
    running_procs: &[(u32, String)],
) -> Vec<PendingAppUpdate> {
    let lines: Vec<&str> = stdout.lines().collect();
    let sep_idx = match lines.iter().position(|l| {
        let t = l.trim();
        t.len() >= 20 && t.chars().all(|c| c == '-' || c == '─')
    }) {
        Some(i) if i >= 1 => i,
        _ => return Vec::new(),
    };

    let header = lines[sep_idx - 1];
    // Locate column byte starts from header row
    let col_id = header.find("Id").or_else(|| header.find("ID"));
    let col_ver = header.find("Version");
    let col_avail = header.find("Available");
    let col_src = header.find("Source");
    let (Some(id_start), Some(ver_start), Some(avail_start)) = (col_id, col_ver, col_avail) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for &line in &lines[sep_idx + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.contains("upgrades available")
            || trimmed.contains("upgrade available")
            || trimmed.starts_with("The following packages")
            || trimmed.starts_with("No installed package")
        {
            break;
        }
        // Safe char-based slicing for lines that may contain Unicode ellipsis `…`
        let chars: Vec<char> = line.chars().collect();
        if chars.len() <= avail_start {
            continue;
        }
        let slice = |a: usize, b: usize| -> String {
            let end = b.min(chars.len());
            if a >= end {
                return String::new();
            }
            chars[a..end].iter().collect::<String>().trim().to_string()
        };

        let name = slice(0, id_start);
        let id = slice(id_start, ver_start);
        let cur = slice(ver_start, avail_start);
        let (avail, src) = if let Some(src_start) = col_src {
            (slice(avail_start, src_start), slice(src_start, chars.len()))
        } else {
            (slice(avail_start, chars.len()), "winget".to_string())
        };

        if id.is_empty() || avail.is_empty() || id.contains(' ') {
            continue;
        }
        let source = if src.is_empty() { "winget".into() } else { src };
        let running_pids = match_running_processes_for_app(&id, &name, running_procs);
        let is_running = !running_pids.is_empty();
        let strategy = classify_running_app_strategy(&id, &name, &source, is_running);

        out.push(PendingAppUpdate {
            id,
            name: if name.is_empty() { "App".into() } else { name },
            current_version: cur,
            available_version: avail,
            source,
            is_running,
            running_pids,
            strategy,
            staged_installer: None,
        });
    }
    out
}

pub fn update_state_path(state_root: &Path) -> PathBuf {
    state_root.join("current").join(UPDATE_STATE_FILENAME)
}

pub fn load_cached_update_state(state_root: &Path) -> Option<UpdateStateSnapshot> {
    let raw = std::fs::read_to_string(update_state_path(state_root)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_cached_update_state(
    state_root: &Path,
    snap: &UpdateStateSnapshot,
) -> Result<PathBuf, String> {
    let dir = state_root.join("current");
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir current: {e}"))?;
    let path = dir.join(UPDATE_STATE_FILENAME);
    let tmp = dir.join(format!("{UPDATE_STATE_FILENAME}.tmp"));
    let json = serde_json::to_string_pretty(snap).map_err(|e| format!("serialize update state: {e}"))?;
    std::fs::write(&tmp, json).map_err(|e| format!("write tmp update state: {e}"))?;
    if std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::copy(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(path)
}
