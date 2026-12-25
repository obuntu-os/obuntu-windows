//! Obuntu Smart Keep-Awake Manager — 1:1 parity with Obuntu Linux `obuntu-awake`.
//!
//! Uses the exact same `~/.config/obuntu/keep-awake-apps.conf` and `keep-awake-mode`
//! files as Obuntu Linux so dotfiles sync seamlessly across OSes.
//!
//! Security & battery invariants:
//! - Defaults to `ac` mode (bag-safe: only inhibits sleep on mains/AC power, or desktops
//!   with no battery; switchable to `always` for battery use).
//! - Blocks system sleep (`ES_SYSTEM_REQUIRED`) while keeping the screen lock & display
//!   timeout intact for Cyber Essentials Plus compliance (unless user explicitly opts
//!   into `keep-awake-no-lock` / `lock off`).
//! - Matches process image names, window titles, and Linux reverse-DNS app IDs
//!   (e.g. `com.t3tools.T3Code` automatically matches `T3 Code (Nightly).exe` and `T3 Code`).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Named Win32 auto-reset event signaled whenever `obuntu-awake` mutates config or force state.
pub const AWAKE_SYNC_EVENT_NAME: &str = "Local\\ObuntuKeepAwakeSync";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AwakeMode {
    Ac,
    Always,
}

impl AwakeMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AwakeMode::Ac => "ac",
            AwakeMode::Always => "always",
        }
    }

    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("always") {
            AwakeMode::Always
        } else {
            AwakeMode::Ac
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AwakeStatus {
    pub active: bool,
    pub reason: Option<String>,
    pub label: String,
    pub mode: String,
    pub on_ac: bool,
    pub force: bool,
    pub keep_display: bool,
    pub rules: Vec<String>,
    pub apps_file: String,
}

#[derive(Debug, Clone)]
pub struct AwakePaths {
    pub config_dir: PathBuf,
    pub apps_file: PathBuf,
    pub mode_file: PathBuf,
    pub no_lock_file: PathBuf,
    pub state_dir: PathBuf,
    pub active_file: PathBuf,
    pub force_file: PathBuf,
}

impl AwakePaths {
    pub fn default_paths() -> Self {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let config_dir = home.join(".config").join("obuntu");
        let state_dir = crate::theme::default_state_root().join("state");
        Self::from_roots(config_dir, state_dir)
    }

    pub fn from_roots(config_dir: PathBuf, state_dir: PathBuf) -> Self {
        let apps_file = config_dir.join("keep-awake-apps.conf");
        let mode_file = config_dir.join("keep-awake-mode");
        let no_lock_file = config_dir.join("keep-awake-no-lock");
        let active_file = state_dir.join("awake.active");
        let force_file = state_dir.join("awake.force");
        Self {
            config_dir,
            apps_file,
            mode_file,
            no_lock_file,
            state_dir,
            active_file,
            force_file,
        }
    }

    pub fn ensure_defaults(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.config_dir)
            .map_err(|e| format!("create {}: {e}", self.config_dir.display()))?;
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("create {}: {e}", self.state_dir.display()))?;
        if !self.apps_file.is_file() {
            let header = "\
# Obuntu Keep-Awake Apps (one app name, process name, window title, or Linux app ID per line, case-insensitive)
# Whenever any app listed here is open (on AC power by default), Obuntu blocks Windows system sleep
# while STILL letting the screen turn off & lock (Cyber Essentials Plus compliant).
# Add apps anytime via: obuntu-awake add \"T3 Code\"  (or obuntu-win awake add \"T3 Chat\")
";
            std::fs::write(&self.apps_file, header)
                .map_err(|e| format!("write {}: {e}", self.apps_file.display()))?;
        }
        if !self.mode_file.is_file() {
            std::fs::write(&self.mode_file, "ac\n")
                .map_err(|e| format!("write {}: {e}", self.mode_file.display()))?;
        }
        Ok(())
    }

    pub fn read_rules(&self) -> Vec<String> {
        let _ = self.ensure_defaults();
        parse_rules_file(&self.apps_file)
    }

    pub fn read_mode(&self) -> AwakeMode {
        std::fs::read_to_string(&self.mode_file)
            .map(|s| AwakeMode::parse(&s))
            .unwrap_or(AwakeMode::Ac)
    }

    pub fn set_mode(&self, mode: AwakeMode) -> Result<(), String> {
        self.ensure_defaults()?;
        std::fs::write(&self.mode_file, format!("{}\n", mode.as_str()))
            .map_err(|e| format!("write {}: {e}", self.mode_file.display()))
    }

    pub fn is_force_on(&self) -> bool {
        self.force_file.is_file()
    }

    pub fn set_force(&self, on: bool) -> Result<(), String> {
        self.ensure_defaults()?;
        if on {
            std::fs::write(&self.force_file, "1\n")
                .map_err(|e| format!("write {}: {e}", self.force_file.display()))?;
        } else if self.force_file.is_file() {
            let _ = std::fs::remove_file(&self.force_file);
        }
        Ok(())
    }

    pub fn is_keep_display(&self) -> bool {
        self.no_lock_file.is_file()
    }

    pub fn set_keep_display(&self, on: bool) -> Result<(), String> {
        self.ensure_defaults()?;
        if on {
            std::fs::write(&self.no_lock_file, "1\n")
                .map_err(|e| format!("write {}: {e}", self.no_lock_file.display()))?;
        } else if self.no_lock_file.is_file() {
            let _ = std::fs::remove_file(&self.no_lock_file);
        }
        Ok(())
    }

    pub fn add_rule(&self, raw: &str) -> Result<bool, String> {
        let app = raw.trim();
        if app.is_empty() {
            return Err("App name or process name required".into());
        }
        self.ensure_defaults()?;
        let existing = parse_rules_file(&self.apps_file);
        if existing.iter().any(|r| r.eq_ignore_ascii_case(app)) {
            return Ok(false);
        }
        let mut content = std::fs::read_to_string(&self.apps_file).unwrap_or_default();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(app);
        content.push('\n');
        std::fs::write(&self.apps_file, content)
            .map_err(|e| format!("write {}: {e}", self.apps_file.display()))?;
        Ok(true)
    }

    pub fn remove_rule(&self, raw: &str) -> Result<bool, String> {
        let app = raw.trim();
        if app.is_empty() {
            return Err("App name required".into());
        }
        self.ensure_defaults()?;
        let content = std::fs::read_to_string(&self.apps_file).unwrap_or_default();
        let mut removed = false;
        let mut out = String::with_capacity(content.len());
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.eq_ignore_ascii_case(app)
            {
                removed = true;
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        std::fs::write(&self.apps_file, out)
            .map_err(|e| format!("write {}: {e}", self.apps_file.display()))?;
        Ok(removed)
    }

    /// Writes `%LOCALAPPDATA%\Obuntu\state\awake.active` (read live by Quickshell `TopBar.qml`)
    /// only when the content actually changes, avoiding idle disk churn.
    pub fn write_active_label(&self, label: Option<&str>) {
        match label {
            Some(l) if !l.trim().is_empty() => {
                let desired = format!("{}\n", l.trim());
                let cur = std::fs::read_to_string(&self.active_file).unwrap_or_default();
                if cur != desired {
                    if let Some(p) = self.active_file.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    let _ = std::fs::write(&self.active_file, desired);
                }
            }
            _ => {
                if self.active_file.is_file() {
                    let _ = std::fs::remove_file(&self.active_file);
                }
            }
        }
    }
}

pub fn parse_rules_file(path: &Path) -> Vec<String> {
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !out.iter().any(|r: &String| r.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
    }
    out
}

/// Compact alphanumeric lowercase key so `"com.t3tools.T3Code"`, `"T3 Code (Nightly).exe"`,
/// `"t3-code"`, and `"T3 Chat"` / `"t3chat"` match cleanly without punctuation fragility.
fn compact_alnum(s: &str) -> String {
    let stripped = s
        .trim()
        .strip_suffix(".exe")
        .or_else(|| s.trim().strip_suffix(".EXE"))
        .unwrap_or(s.trim());
    stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Extracts searchable tokens from a rule. For Linux reverse-DNS IDs like `com.t3tools.T3Code`,
/// returns both the full ID and its trailing app component (`t3code`) so synced Linux dotfiles
/// work immediately on Windows.
fn rule_needles(rule: &str) -> Vec<String> {
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut needles = Vec::new();
    let full = compact_alnum(trimmed);
    if !full.is_empty() {
        needles.push(full);
    }
    // Reverse-DNS Linux desktop/Flatpak ID (e.g. `com.t3tools.T3Code` -> `t3code`)
    if trimmed.contains('.') && !trimmed.to_ascii_lowercase().ends_with(".exe") {
        if let Some(last) = trimmed.rsplit('.').next() {
            let tail = compact_alnum(last);
            if tail.len() >= 3 && !needles.contains(&tail) {
                needles.push(tail);
            }
        }
    }
    needles
}

/// Matches configured Keep-Awake rules against live process names and visible window titles/classes.
/// Returns the first matching rule string (for display in `TopBar.qml`'s Keep-Awake tooltip).
pub fn match_rules(
    rules: &[String],
    process_names: &[String],
    window_titles: &[String],
) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let proc_keys: Vec<String> = process_names
        .iter()
        .map(|p| compact_alnum(p))
        .filter(|k| !k.is_empty())
        .collect();
    let title_keys: Vec<String> = window_titles
        .iter()
        .map(|w| compact_alnum(w))
        .filter(|k| !k.is_empty())
        .collect();

    for rule in rules {
        let needles = rule_needles(rule);
        if needles.is_empty() {
            continue;
        }
        let hit_proc = proc_keys
            .iter()
            .any(|pk| needles.iter().any(|n| pk.contains(n)));
        if hit_proc {
            return Some(rule.clone());
        }
        let hit_win = title_keys
            .iter()
            .any(|tk| needles.iter().any(|n| tk.contains(n)));
        if hit_win {
            return Some(rule.clone());
        }
    }
    None
}

/// Formats the exact TopBar label expected by `TopBar.qml`:
/// - `""` when inactive
/// - `"manual"` or `"<app>"` when keeping system awake (screen still locks)
/// - `"<reason> · lock off"` when `keep_display` is also enabled.
pub fn format_topbar_label(reason: Option<&str>, keep_display: bool) -> String {
    match reason {
        Some(r) if !r.trim().is_empty() => {
            if keep_display {
                format!("{} · lock off", r.trim())
            } else {
                r.trim().to_string()
            }
        }
        _ => String::new(),
    }
}

/// Pure policy evaluation: determines whether keep-awake should be active right now.
pub fn evaluate_policy(
    mode: AwakeMode,
    on_ac: bool,
    force: bool,
    keep_display: bool,
    rules: &[String],
    process_names: &[String],
    window_titles: &[String],
    apps_file: &Path,
) -> AwakeStatus {
    let reason = if force {
        Some("manual".to_string())
    } else if mode == AwakeMode::Ac && !on_ac {
        None
    } else {
        match_rules(rules, process_names, window_titles)
    };
    let active = reason.is_some();
    let label = format_topbar_label(reason.as_deref(), keep_display);
    AwakeStatus {
        active,
        reason,
        label,
        mode: mode.as_str().to_string(),
        on_ac,
        force,
        keep_display,
        rules: rules.to_vec(),
        apps_file: apps_file.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_t3chat_t3code_and_linux_reverse_dns_ids() {
        let rules = vec![
            "com.t3tools.T3Code".to_string(),
            "t3chat".to_string(),
            "ollama".to_string(),
        ];
        // Desktop Electron binary on Windows
        let procs = vec!["T3 Code (Nightly).exe".to_string(), "zen.exe".to_string()];
        assert_eq!(
            match_rules(&rules, &procs, &[]),
            Some("com.t3tools.T3Code".to_string())
        );

        // Browser tab titled "T3 Chat - Zen Browser"
        let procs_web = vec!["zen.exe".to_string()];
        let titles = vec!["T3 Chat — Zen Browser".to_string()];
        assert_eq!(
            match_rules(&rules, &procs_web, &titles),
            Some("t3chat".to_string())
        );

        // Unrelated apps do not trigger keep-awake
        assert_eq!(
            match_rules(&rules, &["notepad.exe".into()], &["Untitled - Notepad".into()]),
            None
        );
    }

    #[test]
    fn enforces_ac_mode_and_manual_force_and_lock_off_label() {
        let rules = vec!["T3 Code".to_string()];
        let procs = vec!["T3 Code (Nightly).exe".to_string()];
        let dummy = PathBuf::from("keep-awake-apps.conf");

        // On battery in AC mode -> stays idle (bag-safe)
        let st_bat = evaluate_policy(AwakeMode::Ac, false, false, false, &rules, &procs, &[], &dummy);
        assert!(!st_bat.active);
        assert_eq!(st_bat.label, "");

        // On AC in AC mode -> active!
        let st_ac = evaluate_policy(AwakeMode::Ac, true, false, false, &rules, &procs, &[], &dummy);
        assert!(st_ac.active);
        assert_eq!(st_ac.label, "T3 Code");

        // On battery in Always mode with lock-off -> active with TopBar.qml's exact suffix
        let st_always = evaluate_policy(AwakeMode::Always, false, false, true, &rules, &procs, &[], &dummy);
        assert!(st_always.active);
        assert_eq!(st_always.label, "T3 Code · lock off");

        // Manual force overrides battery even in AC mode
        let st_force = evaluate_policy(AwakeMode::Ac, false, true, false, &[], &[], &[], &dummy);
        assert!(st_force.active);
        assert_eq!(st_force.label, "manual");
    }

    #[test]
    fn roundtrips_rules_file_add_remove_and_active_label() {
        let tmp = std::env::temp_dir().join(format!("obuntu-awake-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let paths = AwakePaths::from_roots(tmp.join("cfg"), tmp.join("state"));
        paths.ensure_defaults().unwrap();
        assert!(paths.read_rules().is_empty());
        assert_eq!(paths.read_mode(), AwakeMode::Ac);

        assert!(paths.add_rule("T3 Code").unwrap());
        assert!(!paths.add_rule("t3 code").unwrap()); // case-insensitive dedupe
        assert!(paths.add_rule("T3 Chat").unwrap());
        assert_eq!(paths.read_rules(), vec!["T3 Code", "T3 Chat"]);

        paths.write_active_label(Some("T3 Code"));
        assert_eq!(
            std::fs::read_to_string(&paths.active_file).unwrap().trim(),
            "T3 Code"
        );
        paths.write_active_label(None);
        assert!(!paths.active_file.exists());

        assert!(paths.remove_rule("t3 code").unwrap());
        assert_eq!(paths.read_rules(), vec!["T3 Chat"]);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
