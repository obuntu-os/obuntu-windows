//! Canonical Obuntu-for-Windows Hyprland Shortcut Engine & Live Key Remapping Store.
//!
//! Copies Obuntu Linux's full `bindings.conf` + `obuntu-hotkeys` (`Super+K` / `Win+K`)
//! architecture in pure cross-platform Rust, adapted for normal Windows users:
//! - Uses familiar **Win** keycap labels (`Win + Space`, `Win + V`, `Win + D`, `Win + Shift + S`, `Win + I`)
//!   while accepting both `WIN` and `SUPER` / `$mod` in `~/.config/hypr/*.conf`.
//! - Replaces Linux-specific labels with clear Windows-friendly Obuntu descriptions.
//! - Persists user remappings, disabled defaults, and custom shortcuts to
//!   `~/.config/obuntu/keys.json` and generates `~/.config/hypr/obuntu-keys.conf`.
//! - Compiles a fast runtime lookup table consumed live by `obuntu-win-wm`'s `WH_KEYBOARD_LL` hook.
//! - Hard OS/security invariant: NEVER intercepts bare `Win+L` (Lock PC) or `Ctrl+Alt+Del`.

use crate::obuntu_config::{hypr_config_dir, obuntu_config_dir};
use crate::wm_config::{HyprBind, HyprUnbind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

// Standard Win32 Virtual-Key codes (platform-independent constants for cross-platform tests)
pub const VK_BACK: u32 = 0x08;
pub const VK_TAB: u32 = 0x09;
pub const VK_RETURN: u32 = 0x0D;
pub const VK_SHIFT: u32 = 0x10;
pub const VK_CONTROL: u32 = 0x11;
pub const VK_MENU: u32 = 0x12;
pub const VK_PAUSE: u32 = 0x13;
pub const VK_ESCAPE: u32 = 0x1B;
pub const VK_SPACE: u32 = 0x20;
pub const VK_PRIOR: u32 = 0x21; // Page Up
pub const VK_NEXT: u32 = 0x22; // Page Down
pub const VK_END: u32 = 0x23;
pub const VK_HOME: u32 = 0x24;
pub const VK_LEFT: u32 = 0x25;
pub const VK_UP: u32 = 0x26;
pub const VK_RIGHT: u32 = 0x27;
pub const VK_DOWN: u32 = 0x28;
pub const VK_SNAPSHOT: u32 = 0x2C; // PrintScreen
pub const VK_INSERT: u32 = 0x2D;
pub const VK_DELETE: u32 = 0x2E;
pub const VK_LWIN: u32 = 0x5B;
pub const VK_RWIN: u32 = 0x5C;
pub const VK_APPS: u32 = 0x5D; // Menu key
pub const VK_F1: u32 = 0x70;
pub const VK_F10: u32 = 0x79;
pub const VK_F12: u32 = 0x7B;
pub const VK_OEM_1: u32 = 0xBA; // ;
pub const VK_OEM_PLUS: u32 = 0xBB; // = / +
pub const VK_OEM_COMMA: u32 = 0xBC; // ,
pub const VK_OEM_MINUS: u32 = 0xBD; // -
pub const VK_OEM_PERIOD: u32 = 0xBE; // .
pub const VK_OEM_2: u32 = 0xBF; // / / ?
pub const VK_OEM_3: u32 = 0xC0; // ` / ~
pub const VK_OEM_4: u32 = 0xDB; // [
pub const VK_OEM_5: u32 = 0xDC; // \
pub const VK_OEM_6: u32 = 0xDD; // ]
pub const VK_OEM_7: u32 = 0xDE; // '

// Hyprland-compatible modifier bitmask (matches `hyprctl binds -j` bit-for-bit!)
pub const MOD_BIT_SHIFT: u8 = 1;
pub const MOD_BIT_CTRL: u8 = 4;
pub const MOD_BIT_ALT: u8 = 8;
pub const MOD_BIT_SUPER: u8 = 64;

// Unified Hotkey Action IDs shared between RegisterHotKey (Alt+*) and WH_KEYBOARD_LL (Win+*)
pub const HK_TERM: i32 = 1;
pub const HK_FILES: i32 = 2;
pub const HK_PALETTE: i32 = 3;
pub const HK_CLOSE_W: i32 = 4;
pub const HK_CLOSE_Q: i32 = 5;
pub const HK_FLOAT: i32 = 6;
pub const HK_FLOAT_V: i32 = 53;
pub const HK_FULLSCREEN: i32 = 7;
pub const HK_LAYOUT: i32 = 8;
pub const HK_DESKTOP: i32 = 9;
pub const HK_RELOAD: i32 = 10;
pub const HK_EXIT: i32 = 11;
pub const HK_SCRATCH_TOGGLE: i32 = 12;
pub const HK_SCRATCH_SEND: i32 = 13;
pub const HK_MASTER_SHRINK: i32 = 14;
pub const HK_MASTER_GROW: i32 = 15;
pub const HK_PERF: i32 = 16;
pub const HK_CLIPBOARD: i32 = 17;
pub const HK_SWITCHER: i32 = 18;
pub const HK_CAPTURE: i32 = 19;
pub const HK_PRINT_REGION: i32 = 47;
pub const HK_PRINT_FULL: i32 = 48;
pub const HK_PRINT_WINDOW: i32 = 49;
pub const HK_MINIMIZE: i32 = 50;
pub const HK_RESTORE_MIN: i32 = 51;
pub const HK_UPDATES: i32 = 52;
pub const HK_NOTES: i32 = 40;
pub const HK_CHEATSHEET: i32 = 41;
pub const HK_POWER: i32 = 42;
pub const HK_BROWSER: i32 = 43;
pub const HK_AI_PANEL: i32 = 44;
pub const HK_AI_STOP: i32 = 45;
pub const HK_BORDERLESS: i32 = 46;

pub const HK_FOCUS_L: i32 = 20;
pub const HK_FOCUS_R: i32 = 21;
pub const HK_FOCUS_U: i32 = 22;
pub const HK_FOCUS_D: i32 = 23;
pub const HK_FOCUS_AL: i32 = 24;
pub const HK_FOCUS_AR: i32 = 25;
pub const HK_FOCUS_AU: i32 = 26;
pub const HK_FOCUS_AD: i32 = 27;

pub const HK_SWAP_L: i32 = 30;
pub const HK_SWAP_R: i32 = 31;
pub const HK_SWAP_U: i32 = 32;
pub const HK_SWAP_D: i32 = 33;

// Extended canonical Obuntu Win+* actions (60..139)
pub const HK_LAUNCHER_APPS: i32 = 60;
pub const HK_AI_ASK: i32 = 61;
pub const HK_AI_HUB: i32 = 62;
pub const HK_LOCK_SCREEN: i32 = 63;
pub const HK_SETUP_HUB: i32 = 64;
pub const HK_SECURITY_CENTER: i32 = 65;
pub const HK_PANEL_AUDIO: i32 = 66;
pub const HK_PANEL_BLUETOOTH: i32 = 67;
pub const HK_PANEL_NETWORK: i32 = 68;
pub const HK_PANEL_DISPLAY: i32 = 69;
pub const HK_PANEL_POWER: i32 = 70;
pub const HK_PANEL_THEMES: i32 = 71;
pub const HK_WALLPAPER_NEXT: i32 = 72;
pub const HK_THEME_CYCLE: i32 = 73;
pub const HK_NIGHTLIGHT_TOGGLE: i32 = 74;
pub const HK_BAR_TOGGLE: i32 = 75;
pub const HK_RESTART_BAR: i32 = 76;
pub const HK_NOTIFY_CENTER: i32 = 77;
pub const HK_NOTIFY_DND: i32 = 78;
pub const HK_CLIPBOARD_REDACT: i32 = 79;
pub const HK_CLIPBOARD_WIPE: i32 = 80;
pub const HK_EXPOSE: i32 = 81;
pub const HK_WS_NEXT: i32 = 82;
pub const HK_WS_PREV: i32 = 83;
pub const HK_BROWSER_PRIVATE: i32 = 84;
pub const HK_MONITOR: i32 = 85;
pub const HK_DESKTOP_MENU: i32 = 86;
pub const HK_SNAP_LEFT: i32 = 87;
pub const HK_SNAP_RIGHT: i32 = 88;
pub const HK_SNAP_MAX: i32 = 89;
pub const HK_SNAP_CENTER: i32 = 90;
pub const HK_WS_PREV_USED: i32 = 91;
pub const HK_PIN: i32 = 92;
pub const HK_FLOAT_PIN: i32 = 93;
pub const HK_GAPS_TOGGLE: i32 = 94;
pub const HK_EXPOSE_APP: i32 = 95;
pub const HK_NOTIFY_DISMISS: i32 = 96;
pub const HK_NOTIFY_DISMISS_ALL: i32 = 97;
pub const HK_NOTIFY_RESTORE: i32 = 98;
pub const HK_AI_PILOT: i32 = 99;
pub const HK_AI_COPILOT: i32 = 110;
pub const HK_AI_PILOT_PANEL: i32 = 111;
pub const HK_AI_SELECTION: i32 = 112;
pub const HK_AI_SCRATCHPAD: i32 = 113;
pub const HK_PANEL_CAPTURE: i32 = 114;
pub const HK_PANEL_EMOJI: i32 = 115;
pub const HK_PANEL_TOGGLES: i32 = 116;
pub const HK_PANEL_HARDWARE: i32 = 117;
pub const HK_DIAGNOSTICS: i32 = 118;
pub const HK_TOGGLE_SPLIT: i32 = 119;
pub const HK_LAYOUT_FLOAT: i32 = 120;
pub const HK_HEIGHT_SHRINK: i32 = 121;
pub const HK_HEIGHT_GROW: i32 = 122;
pub const HK_MOVE_MON_L: i32 = 123;
pub const HK_MOVE_MON_R: i32 = 124;
pub const HK_MOVE_MON_U: i32 = 125;
pub const HK_MOVE_MON_D: i32 = 126;
pub const HK_ASPECT_CENTER: i32 = 127;

pub const HK_WS_BASE: i32 = 100; // 101..110 (Desktops 1-10)
pub const HK_MOVE_WS_BASE: i32 = 200; // 201..210 (Move to Desktop 1-10)
pub const HK_DOCK_SLOT_BASE: i32 = 300; // 301..309 (Pinned Dock Apps 1-9)
pub const HK_MOVE_WS_SILENT_BASE: i32 = 400; // 401..410 (Move Silently to Desktop 1-10)

/// Returns true if the hotkey should allow OS key auto-repeat (`binde` semantics in Hyprland).
pub fn is_repeatable_hotkey(hk: i32) -> bool {
    matches!(
        hk,
        HK_MASTER_SHRINK | HK_MASTER_GROW | HK_HEIGHT_SHRINK | HK_HEIGHT_GROW
    )
}

/// Returns true if `(modmask, vk)` is a protected Windows system boundary that must NEVER be hijacked.
pub fn is_protected_windows_combo(modmask: u8, vk: u32) -> bool {
    // Ctrl+Alt+Del (Windows SAS)
    if vk == VK_DELETE && (modmask & MOD_BIT_CTRL) != 0 && (modmask & MOD_BIT_ALT) != 0 {
        return true;
    }
    // Bare Win+L (Windows Lock Screen)
    if vk == b'L' as u32 && modmask == MOD_BIT_SUPER {
        return true;
    }
    // Bare modifier keys
    matches!(vk, VK_LWIN | VK_RWIN | VK_SHIFT | VK_CONTROL | VK_MENU | 0xA0..=0xA5)
}

/// Converts modifier flags into a Hyprland modifier bitmask.
pub const fn mods_to_mask(super_key: bool, ctrl: bool, alt: bool, shift: bool) -> u8 {
    (if super_key { MOD_BIT_SUPER } else { 0 })
        | (if ctrl { MOD_BIT_CTRL } else { 0 })
        | (if alt { MOD_BIT_ALT } else { 0 })
        | (if shift { MOD_BIT_SHIFT } else { 0 })
}

/// Parses a Hyprland modifier string (`"SUPER SHIFT"`, `"$mod CTRL"`, `"WIN+ALT"`, etc.) to a bitmask.
pub fn parse_mods(raw: &str) -> u8 {
    let up = raw
        .replace("$mod", "SUPER")
        .replace("$MOD", "SUPER")
        .to_ascii_uppercase();
    let mut mask = 0u8;
    for tok in up.split(|c: char| c.is_whitespace() || c == '+' || c == '_') {
        match tok {
            "SUPER" | "WIN" | "LOGO" | "MOD4" | "META" => mask |= MOD_BIT_SUPER,
            "CTRL" | "CONTROL" | "CTL" => mask |= MOD_BIT_CTRL,
            "ALT" | "MOD1" => mask |= MOD_BIT_ALT,
            "SHIFT" => mask |= MOD_BIT_SHIFT,
            _ => {}
        }
    }
    mask
}

/// Canonical Hyprland modifier string (for `obuntu-keys.conf`).
pub fn mods_to_hypr_str(mask: u8) -> String {
    let mut parts = Vec::new();
    if (mask & MOD_BIT_SUPER) != 0 {
        parts.push("SUPER");
    }
    if (mask & MOD_BIT_CTRL) != 0 {
        parts.push("CTRL");
    }
    if (mask & MOD_BIT_ALT) != 0 {
        parts.push("ALT");
    }
    if (mask & MOD_BIT_SHIFT) != 0 {
        parts.push("SHIFT");
    }
    parts.join(" ")
}

/// Converts a Hyprland key name (`"Return"`, `"Space"`, `"A"`, `"1"`, `"Left"`, `"minus"`, `"grave"`, etc.)
/// into its Win32 Virtual-Key code.
pub fn key_name_to_vk(raw: &str) -> Option<u32> {
    let k = raw.trim();
    if k.len() == 1 {
        let ch = k.chars().next().unwrap();
        if ch.is_ascii_alphabetic() {
            return Some(ch.to_ascii_uppercase() as u32);
        }
        if ch.is_ascii_digit() {
            return Some(ch as u32);
        }
    }
    match k.to_ascii_lowercase().as_str() {
        "return" | "enter" => Some(VK_RETURN),
        "space" => Some(VK_SPACE),
        "escape" | "esc" => Some(VK_ESCAPE),
        "tab" => Some(VK_TAB),
        "backspace" | "back" => Some(VK_BACK),
        "delete" | "del" => Some(VK_DELETE),
        "insert" | "ins" => Some(VK_INSERT),
        "home" => Some(VK_HOME),
        "end" => Some(VK_END),
        "prior" | "page_up" | "pageup" => Some(VK_PRIOR),
        "next" | "page_down" | "pagedown" => Some(VK_NEXT),
        "left" => Some(VK_LEFT),
        "right" => Some(VK_RIGHT),
        "up" => Some(VK_UP),
        "down" => Some(VK_DOWN),
        "print" | "printscreen" | "snapshot" => Some(VK_SNAPSHOT),
        "pause" => Some(VK_PAUSE),
        "menu" => Some(VK_APPS),
        "minus" | "-" => Some(VK_OEM_MINUS),
        "equal" | "plus" | "=" => Some(VK_OEM_PLUS),
        "comma" | "," => Some(VK_OEM_COMMA),
        "period" | "." => Some(VK_OEM_PERIOD),
        "slash" | "/" => Some(VK_OEM_2),
        "grave" | "tilde" | "`" => Some(VK_OEM_3),
        "bracketleft" | "[" => Some(VK_OEM_4),
        "backslash" | "\\" => Some(VK_OEM_5),
        "bracketright" | "]" => Some(VK_OEM_6),
        "semicolon" | ";" => Some(VK_OEM_1),
        "apostrophe" | "'" => Some(VK_OEM_7),
        s if s.starts_with('f') && s.len() <= 3 => {
            if let Ok(n) = s[1..].parse::<u32>() {
                if (1..=24).contains(&n) {
                    return Some(VK_F1 + n - 1);
                }
            }
            None
        }
        _ => None,
    }
}

/// Human-friendly Windows keycap label for a key name.
pub fn windows_key_label(key: &str) -> String {
    match key.trim().to_ascii_lowercase().as_str() {
        "return" | "enter" => "Enter".into(),
        "space" => "Space".into(),
        "escape" | "esc" => "Esc".into(),
        "tab" => "Tab".into(),
        "backspace" | "back" => "Backspace".into(),
        "delete" | "del" => "Delete".into(),
        "insert" | "ins" => "Insert".into(),
        "grave" => "`".into(),
        "comma" => ",".into(),
        "period" => ".".into(),
        "minus" => "-".into(),
        "equal" => "=".into(),
        "slash" => "/".into(),
        "backslash" => "\\".into(),
        "print" => "PrtSc".into(),
        "left" => "←".into(),
        "right" => "→".into(),
        "up" => "↑".into(),
        "down" => "↓".into(),
        "prior" => "PgUp".into(),
        "next" => "PgDn".into(),
        "mouse:272" => "Left Drag".into(),
        "mouse:273" => "Right Drag".into(),
        "mouse_down" => "Scroll Down".into(),
        "mouse_up" => "Scroll Up".into(),
        other if other.len() == 1 => other.to_ascii_uppercase(),
        _ => key.trim().to_string(),
    }
}

/// Windows-friendly keycaps list (`["Win", "Ctrl", "←"]`).
pub fn windows_keycaps(mask: u8, key: &str) -> Vec<String> {
    let mut caps = Vec::new();
    if (mask & MOD_BIT_SUPER) != 0 {
        caps.push("Win".to_string());
    }
    if (mask & MOD_BIT_CTRL) != 0 {
        caps.push("Ctrl".to_string());
    }
    if (mask & MOD_BIT_ALT) != 0 {
        caps.push("Alt".to_string());
    }
    if (mask & MOD_BIT_SHIFT) != 0 {
        caps.push("Shift".to_string());
    }
    caps.push(windows_key_label(key));
    caps
}

/// Windows-friendly display combo (`"Win + Ctrl + ←"`).
pub fn windows_combo_text(mask: u8, key: &str) -> String {
    windows_keycaps(mask, key).join(" + ")
}

/// Parses `"SUPER CTRL, Left"` or `"Win+Ctrl+Left"` into `(modmask, canonical_key)`.
pub fn parse_combo(raw: &str) -> Result<(u8, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty key combo".into());
    }
    if let Some((m, k)) = trimmed.split_once(',') {
        let key = k.trim();
        if key.is_empty() {
            return Err("missing key after comma".into());
        }
        return Ok((parse_mods(m), key.to_string()));
    }
    let toks: Vec<&str> = trimmed
        .split(|c: char| c.is_whitespace() || c == '+')
        .filter(|s| !s.is_empty())
        .collect();
    if toks.is_empty() {
        return Err("empty key combo".into());
    }
    let key = toks[toks.len() - 1].to_string();
    let mods = parse_mods(&toks[..toks.len() - 1].join(" "));
    Ok((mods, key))
}

/// Canonical bind identifier matching Obuntu Linux `keys.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BindIdent {
    #[serde(default)]
    pub flags: String,
    pub mods: String,
    pub key: String,
    pub dispatcher: String,
    #[serde(default)]
    pub arg: String,
}

impl BindIdent {
    pub fn stable_id(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            parse_mods(&self.mods),
            self.key.trim().to_ascii_lowercase(),
            self.dispatcher.trim().to_ascii_lowercase(),
            self.arg.trim()
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyOverride {
    pub orig: BindIdent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddedBind {
    pub mods: String,
    pub key: String,
    pub dispatcher: String,
    #[serde(default)]
    pub arg: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeysState {
    #[serde(default = "default_keys_version")]
    pub version: u32,
    #[serde(default)]
    pub overrides: Vec<KeyOverride>,
    #[serde(default)]
    pub added: Vec<AddedBind>,
}

fn default_keys_version() -> u32 {
    1
}

impl Default for KeysState {
    fn default() -> Self {
        Self {
            version: 1,
            overrides: Vec::new(),
            added: Vec::new(),
        }
    }
}

/// A resolved live shortcut ready for both `ShortcutsPanel.qml`, `hyprctl -j binds`,
/// and `obuntu-win-wm`'s zero-lag `WH_KEYBOARD_LL` runtime dispatch table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedBind {
    pub id: String,
    pub orig_id: String,
    pub modmask: u8,
    pub mods: String,
    pub key: String,
    pub vk: Option<u32>,
    pub dispatcher: String,
    pub arg: String,
    pub desc: String,
    pub category: String,
    pub editable: bool,
    #[serde(default)]
    pub why_not: String,
    pub changed: bool,
    pub repeatable: bool,
    pub mouse: bool,
    pub source: String,
    pub source_kind: String,
    pub conflict: bool,
    #[serde(skip)]
    pub builtin_hk: Option<i32>,
}

impl ResolvedBind {
    pub fn to_panel_row_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "combo": windows_combo_text(self.modmask, &self.key),
            "keys": windows_keycaps(self.modmask, &self.key),
            "key": self.key,
            "mods": self.mods,
            "modmask": self.modmask,
            "dispatcher": self.dispatcher,
            "arg": self.arg,
            "desc": self.desc,
            "category": self.category,
            "what": format!("{} {}", self.dispatcher, self.arg).trim().to_string(),
            "editable": self.editable,
            "why_not": self.why_not,
            "changed": self.changed,
            "conflict": self.conflict,
            "release": false,
            "repeat": self.repeatable,
            "mouse": self.mouse,
            "source": self.source,
            "source_kind": self.source_kind,
        })
    }

    pub fn to_hyprctl_bind_json(&self) -> serde_json::Value {
        serde_json::json!({
            "locked": false,
            "mouse": self.mouse,
            "release": false,
            "repeat": self.repeatable,
            "longPress": false,
            "non_consuming": false,
            "has_description": !self.desc.is_empty(),
            "modmask": self.modmask,
            "submap": "",
            "key": self.key,
            "keycode": 0,
            "catch_all": false,
            "description": self.desc,
            "dispatcher": self.dispatcher,
            "arg": self.arg,
        })
    }
}

fn def_bind(
    mods: &str,
    key: &str,
    dispatcher: &str,
    arg: &str,
    category: &str,
    desc: &str,
    builtin_hk: Option<i32>,
) -> ResolvedBind {
    let modmask = parse_mods(mods);
    let mods_norm = mods_to_hypr_str(modmask);
    let vk = key_name_to_vk(key);
    let mouse = key.starts_with("mouse:") || key.starts_with("mouse_");
    let repeatable = builtin_hk.map(is_repeatable_hotkey).unwrap_or(false);
    let ident = BindIdent {
        flags: if repeatable { "e".into() } else { String::new() },
        mods: mods_norm.clone(),
        key: key.into(),
        dispatcher: dispatcher.into(),
        arg: arg.into(),
    };
    let id = ident.stable_id();
    let protected = vk.map(|v| is_protected_windows_combo(modmask, v)).unwrap_or(false);
    ResolvedBind {
        id: id.clone(),
        orig_id: id,
        modmask,
        mods: mods_norm,
        key: key.into(),
        vk,
        dispatcher: dispatcher.into(),
        arg: arg.into(),
        desc: desc.into(),
        category: category.into(),
        editable: !protected && !mouse,
        why_not: if protected {
            "Windows system security shortcut (cannot be overridden)".into()
        } else if mouse {
            "Mouse drag gesture".into()
        } else {
            String::new()
        },
        changed: false,
        repeatable,
        mouse,
        source: "Obuntu Windows defaults".into(),
        source_kind: "default".into(),
        conflict: false,
        builtin_hk,
    }
}

/// Complete canonical Obuntu-for-Windows default keybinding catalog.
/// Mirrors Obuntu Linux's `bindings.conf` with Windows-friendly descriptions and
/// familiar Windows shortcuts (`Win+I` Settings, `Win+V` Clipboard, `Win+L` Lock PC,
/// `Win+D` Show Desktop, `Win+M` Minimize, `Win+Shift+S` Snipping Tool).
pub fn default_windows_catalog() -> Vec<ResolvedBind> {
    let mut list = vec![
        // --- Core & Unified Menu ---
        def_bind("SUPER", "Space", "exec", "obuntu-menu", "Core", "Open Obuntu Command Menu & Search (Start / Spotlight)", Some(HK_PALETTE)),
        def_bind("SUPER ALT", "Space", "exec", "obuntu-menu apps", "Core", "Open Application Launcher", Some(HK_LAUNCHER_APPS)),
        def_bind("SUPER CTRL ALT", "Space", "exec", "obuntu-quick-actions", "Quick Actions", "Open Quick Actions palette", Some(HK_PALETTE)),
        def_bind("SUPER", "Return", "exec", "obuntu-launch terminal", "Core", "Open Windows Terminal", Some(HK_TERM)),
        def_bind("SUPER", "I", "exec", "obuntu-setup", "Core", "Open Obuntu Settings & Setup Hub (Windows Win+I)", Some(HK_SETUP_HUB)),
        def_bind("SUPER", "Escape", "exec", "obuntu-menu system", "Core", "Power, Sleep, Restart & Sign Out menu", Some(HK_POWER)),
        def_bind("SUPER", "L", "exec", "hyprlock", "Security", "Lock PC (Windows Lock Screen — always preserved)", None),
        def_bind("SUPER CTRL", "L", "exec", "hyprlock", "Security", "Lock PC immediately", Some(HK_LOCK_SCREEN)),
        def_bind("SUPER", "K", "exec", "obuntu-hotkeys", "Core", "Keyboard shortcuts: view, search & remap keys", Some(HK_CHEATSHEET)),
        def_bind("SUPER", "F1", "exec", "obuntu-hotkeys", "Core", "Keyboard shortcuts help (alt)", Some(HK_CHEATSHEET)),
        def_bind("SUPER", "slash", "exec", "obuntu-hotkeys", "Core", "Keyboard shortcuts help (Win+/)", Some(HK_CHEATSHEET)),
        def_bind("SUPER SHIFT", "R", "exec", "hyprctl reload", "Core", "Reload Hyprland config & theme live", Some(HK_RELOAD)),

        // --- Window Management ---
        def_bind("SUPER", "W", "killactive", "", "Windows", "Close active window (alongside Alt+F4)", Some(HK_CLOSE_W)),
        def_bind("SUPER", "Q", "killactive", "", "Windows", "Close active window (alt)", Some(HK_CLOSE_Q)),
        def_bind("SUPER", "T", "togglefloating", "", "Windows", "Toggle floating / tiled mode for active window", Some(HK_FLOAT)),
        def_bind("SUPER", "J", "togglesplit", "", "Windows", "Toggle tile split direction (side-by-side / stacked)", Some(HK_TOGGLE_SPLIT)),
        def_bind("SUPER", "O", "pin", "", "Windows", "Pin window always-on-top across all virtual desktops", Some(HK_PIN)),
        def_bind("SUPER SHIFT", "O", "exec", "obuntu-window float-pin", "Windows", "Pop out window (float + pin always-on-top)", Some(HK_FLOAT_PIN)),
        def_bind("SUPER SHIFT", "L", "exec", "obuntu-toggle layout", "Windows", "Cycle window layout (Tiling / Master / Floating)", Some(HK_LAYOUT)),
        def_bind("SUPER SHIFT", "Space", "exec", "obuntu-toggle layout floating", "Windows", "Switch to Floating Desktop mode (free Windows-style)", Some(HK_LAYOUT_FLOAT)),
        def_bind("SUPER", "F", "fullscreen", "0", "Windows", "Toggle fullscreen", Some(HK_FULLSCREEN)),
        def_bind("SUPER ALT", "F", "exec", "obuntu-window maximize", "Windows", "Maximize window inside desktop work area", Some(HK_SNAP_MAX)),
        def_bind("SUPER", "S", "togglespecialworkspace", "scratchpad", "Windows", "Toggle Scratchpad floating drawer", Some(HK_SCRATCH_TOGGLE)),
        def_bind("SUPER ALT", "S", "movetoworkspace", "special:scratchpad", "Windows", "Send active window to Scratchpad", Some(HK_SCRATCH_SEND)),
        def_bind("SUPER", "M", "exec", "obuntu-window minimise", "Windows", "Minimize active window to Dock", Some(HK_MINIMIZE)),
        def_bind("SUPER SHIFT", "M", "exec", "obuntu-window restore", "Windows", "Restore last minimized window", Some(HK_RESTORE_MIN)),
        def_bind("SUPER CTRL", "Left", "exec", "obuntu-window snap left", "Windows", "Snap window to left half of screen", Some(HK_SNAP_LEFT)),
        def_bind("SUPER CTRL", "Right", "exec", "obuntu-window snap right", "Windows", "Snap window to right half of screen", Some(HK_SNAP_RIGHT)),
        def_bind("SUPER CTRL", "Up", "exec", "obuntu-window snap maximize", "Windows", "Snap window to full work area (Maximize)", Some(HK_SNAP_MAX)),
        def_bind("SUPER CTRL", "Down", "exec", "obuntu-window snap center", "Windows", "Center floating window on screen", Some(HK_SNAP_CENTER)),
        def_bind("SUPER", "D", "exec", "obuntu-window desktop", "Windows", "Show Desktop (press again to restore windows)", Some(HK_DESKTOP)),
        def_bind("SUPER", "E", "exec", "obuntu-expose toggle", "Windows", "Exposé window overview (Mission Control)", Some(HK_EXPOSE)),
        def_bind("SUPER ALT", "E", "exec", "obuntu-expose app", "Windows", "Exposé windows of the active app", Some(HK_EXPOSE_APP)),
        def_bind("SUPER", "grave", "exec", "obuntu-win-shell --switcher", "Windows", "Quick window switcher", Some(HK_SWITCHER)),
        def_bind("SUPER SHIFT", "BackSpace", "exec", "obuntu-toggle gaps", "Windows", "Toggle window gaps (Focus Mode)", Some(HK_GAPS_TOGGLE)),
        def_bind("SUPER ALT", "BackSpace", "exec", "obuntu-window aspect", "Windows", "Center lone window at 4:3 reading width (toggle)", Some(HK_ASPECT_CENTER)),

        // --- Navigation & Resizing ---
        def_bind("SUPER", "Left", "movefocus", "l", "Navigation", "Focus window on the left", Some(HK_FOCUS_AL)),
        def_bind("SUPER", "Right", "movefocus", "r", "Navigation", "Focus window on the right", Some(HK_FOCUS_AR)),
        def_bind("SUPER", "Up", "movefocus", "u", "Navigation", "Focus window above", Some(HK_FOCUS_AU)),
        def_bind("SUPER", "Down", "movefocus", "d", "Navigation", "Focus window below", Some(HK_FOCUS_AD)),
        def_bind("SUPER SHIFT", "Left", "swapwindow", "l", "Navigation", "Swap window with left neighbor", Some(HK_SWAP_L)),
        def_bind("SUPER SHIFT", "Right", "swapwindow", "r", "Navigation", "Swap window with right neighbor", Some(HK_SWAP_R)),
        def_bind("SUPER SHIFT", "Up", "swapwindow", "u", "Navigation", "Swap window with neighbor above", Some(HK_SWAP_U)),
        def_bind("SUPER SHIFT", "Down", "swapwindow", "d", "Navigation", "Swap window with neighbor below", Some(HK_SWAP_D)),
        def_bind("SUPER CTRL SHIFT", "Left", "movewindow", "mon:l", "Navigation", "Move window to left monitor", Some(HK_MOVE_MON_L)),
        def_bind("SUPER CTRL SHIFT", "Right", "movewindow", "mon:r", "Navigation", "Move window to right monitor", Some(HK_MOVE_MON_R)),
        def_bind("SUPER CTRL SHIFT", "Up", "movewindow", "mon:u", "Navigation", "Move window to monitor above", Some(HK_MOVE_MON_U)),
        def_bind("SUPER CTRL SHIFT", "Down", "movewindow", "mon:d", "Navigation", "Move window to monitor below", Some(HK_MOVE_MON_D)),
        def_bind("SUPER", "minus", "resizeactive", "-40 0", "Navigation", "Shrink window width (hold to repeat)", Some(HK_MASTER_SHRINK)),
        def_bind("SUPER", "equal", "resizeactive", "40 0", "Navigation", "Expand window width (hold to repeat)", Some(HK_MASTER_GROW)),
        def_bind("SUPER SHIFT", "minus", "resizeactive", "0 -40", "Navigation", "Shrink window height (hold to repeat)", Some(HK_HEIGHT_SHRINK)),
        def_bind("SUPER SHIFT", "equal", "resizeactive", "0 40", "Navigation", "Expand window height (hold to repeat)", Some(HK_HEIGHT_GROW)),
        def_bind("SUPER", "F10", "exec", "qs ipc call shell desktopMenu", "Navigation", "Open Desktop context menu from keyboard", Some(HK_DESKTOP_MENU)),
        def_bind("SUPER", "mouse:272", "movewindow", "", "Navigation", "Move window from anywhere inside it (hold Win + Left Drag)", None),
        def_bind("SUPER", "mouse:273", "resizewindow", "", "Navigation", "Resize window from anywhere inside it (hold Win + Right Drag)", None),

        // --- Virtual Desktops (Workspaces 1-10) ---
        def_bind("SUPER", "Tab", "workspace", "e+1", "Virtual Desktops", "Next Virtual Desktop", Some(HK_WS_NEXT)),
        def_bind("SUPER SHIFT", "Tab", "workspace", "e-1", "Virtual Desktops", "Previous Virtual Desktop", Some(HK_WS_PREV)),
        def_bind("SUPER CTRL", "Tab", "workspace", "previous", "Virtual Desktops", "Switch back to last used Virtual Desktop", Some(HK_WS_PREV_USED)),
        def_bind("SUPER", "mouse_down", "workspace", "e+1", "Virtual Desktops", "Scroll wheel down while holding Win -> Next Desktop", None),
        def_bind("SUPER", "mouse_up", "workspace", "e-1", "Virtual Desktops", "Scroll wheel up while holding Win -> Previous Desktop", None),

        // --- Apps ---
        def_bind("SUPER SHIFT", "F", "exec", "obuntu-launch files", "Apps", "Open Flea File Manager (Files)", Some(HK_FILES)),
        def_bind("SUPER SHIFT", "B", "exec", "obuntu-launch browser", "Apps", "Open preferred Web Browser", Some(HK_BROWSER)),
        def_bind("SUPER SHIFT ALT", "B", "exec", "obuntu-launch browser-private", "Apps", "Open Private / Incognito Browser", Some(HK_BROWSER_PRIVATE)),
        def_bind("SUPER SHIFT", "T", "exec", "obuntu-launch monitor", "Apps", "Open System & Task Monitor", Some(HK_MONITOR)),
        def_bind("SUPER SHIFT", "N", "exec", "obuntu-notes", "Apps", "Open Quick Notes", Some(HK_NOTES)),

        // --- AI & Computer Pilot ---
        def_bind("SUPER", "A", "exec", "obuntu-ai overlay", "AI", "Instant AI Ask, Command (!) & Computer Pilot (@) bar", Some(HK_AI_ASK)),
        def_bind("SUPER ALT", "A", "exec", "obuntu-ai overlay \"@ \"", "AI", "Computer Pilot — let AI operate the desktop with live HUD", Some(HK_AI_PILOT)),
        def_bind("SUPER SHIFT ALT", "A", "exec", "obuntu-ai overlay \"@@ \"", "AI", "Visual Co-Pilot — highlight steps on screen without moving mouse", Some(HK_AI_COPILOT)),
        def_bind("SUPER ALT", "P", "exec", "obuntu-computer pilot panel", "AI", "Pilot Panel — give tasks, watch steps, take over anytime", Some(HK_AI_PILOT_PANEL)),
        def_bind("SUPER SHIFT", "A", "exec", "obuntu-ai selection", "AI", "Explain, refactor or redact selected text", Some(HK_AI_SELECTION)),
        def_bind("SUPER", "X", "exec", "obuntu-ai scratchpad", "AI", "Toggle AI Agent Scratchpad", Some(HK_AI_SCRATCHPAD)),
        def_bind("SUPER CTRL", "X", "exec", "obuntu-ai panel", "AI", "Open Obuntu AI Hub (Providers, Usage & Diagnostics)", Some(HK_AI_HUB)),
        def_bind("SUPER SHIFT", "Escape", "exec", "obuntu-computer-esc --stop", "AI", "Emergency stop active AI Computer Pilot", Some(HK_AI_STOP)),

        // --- System Panels ---
        def_bind("SUPER CTRL", "A", "exec", "obuntu-setup audio", "Panels", "Sound & Audio output/input settings", Some(HK_PANEL_AUDIO)),
        def_bind("SUPER CTRL", "B", "exec", "obuntu-setup bluetooth", "Panels", "Bluetooth devices", Some(HK_PANEL_BLUETOOTH)),
        def_bind("SUPER CTRL", "N", "exec", "obuntu-setup network", "Panels", "Wi-Fi, Ethernet & VPN settings", Some(HK_PANEL_NETWORK)),
        def_bind("SUPER CTRL", "D", "exec", "obuntu-setup display", "Panels", "Display, Monitors & Scaling settings", Some(HK_PANEL_DISPLAY)),
        def_bind("SUPER CTRL", "P", "exec", "obuntu-setup power", "Panels", "Power & Battery profiles", Some(HK_PANEL_POWER)),
        def_bind("SUPER CTRL", "T", "exec", "obuntu-menu themes", "Panels", "Theme & Wallpaper switcher (27 Obuntu themes)", Some(HK_PANEL_THEMES)),
        def_bind("SUPER CTRL", "V", "exec", "obuntu-clipboard pick", "Panels", "Clipboard history picker", Some(HK_CLIPBOARD)),
        def_bind("SUPER CTRL SHIFT", "V", "exec", "obuntu-clipboard redact", "Security", "Redact passwords, keys & PII in clipboard", Some(HK_CLIPBOARD_REDACT)),
        def_bind("SUPER CTRL", "C", "exec", "obuntu-menu capture", "Capture", "Screenshot & Capture menu", Some(HK_PANEL_CAPTURE)),
        def_bind("SUPER CTRL", "E", "exec", "obuntu-menu emoji", "Panels", "Emoji & Symbol picker", Some(HK_PANEL_EMOJI)),
        def_bind("SUPER CTRL", "H", "exec", "obuntu-menu hardware", "Panels", "Hardware & Devices menu", Some(HK_PANEL_HARDWARE)),
        def_bind("SUPER CTRL", "O", "exec", "obuntu-menu toggles", "Panels", "Desktop behaviour toggles", Some(HK_PANEL_TOGGLES)),
        def_bind("SUPER CTRL", "S", "exec", "obuntu-security", "Security", "Security Center & Cyber Essentials Plus audit", Some(HK_SECURITY_CENTER)),
        def_bind("SUPER CTRL", "U", "exec", "obuntu-update --interactive", "Updates", "Check & install Windows/App updates (rebootless)", Some(HK_UPDATES)),

        // --- Quick Actions ---
        def_bind("SUPER CTRL ALT", "D", "exec", "obuntu-diag --interactive", "Quick Actions", "Run Obuntu System & Security Diagnostics", Some(HK_DIAGNOSTICS)),
        def_bind("SUPER CTRL ALT", "S", "exec", "obuntu-setup", "Quick Actions", "Open Obuntu Settings & Setup Hub", Some(HK_SETUP_HUB)),
        def_bind("SUPER CTRL ALT", "K", "exec", "obuntu-security", "Quick Actions", "Open Security & Hardening Center", Some(HK_SECURITY_CENTER)),
        def_bind("SUPER CTRL ALT", "T", "exec", "obuntu-theme-set --cycle", "Quick Actions", "Cycle to next Obuntu theme", Some(HK_THEME_CYCLE)),
        def_bind("SUPER CTRL ALT", "N", "exec", "obuntu-toggle nightlight", "Quick Actions", "Toggle Night Light blue-light filter", Some(HK_NIGHTLIGHT_TOGGLE)),
        def_bind("SUPER CTRL ALT", "P", "exec", "obuntu-toggle presentation", "Quick Actions", "Toggle Presentation / Do Not Disturb mode", Some(HK_NOTIFY_DND)),
        def_bind("SUPER CTRL ALT", "W", "exec", "obuntu-clipboard wipe", "Quick Actions", "Wipe clipboard immediately (CE+ privacy)", Some(HK_CLIPBOARD_WIPE)),
        def_bind("SUPER CTRL ALT", "U", "exec", "obuntu-update --now", "Quick Actions", "Install all available updates now", Some(HK_UPDATES)),
        def_bind("SUPER CTRL", "W", "exec", "obuntu-wallpaper next", "Quick Actions", "Switch to next wallpaper", Some(HK_WALLPAPER_NEXT)),
        def_bind("SUPER CTRL SHIFT", "B", "exec", "obuntu-bar toggle", "Desktop", "Show / hide the Obuntu Top Bar", Some(HK_BAR_TOGGLE)),
        def_bind("SUPER CTRL ALT", "B", "exec", "obuntu-restart bar", "Quick Actions", "Restart Top Bar & Dock", Some(HK_RESTART_BAR)),

        // --- Capture & Snipping ---
        def_bind("SUPER SHIFT", "S", "exec", "obuntu-capture region", "Capture", "Snipping Tool: screenshot region (save + copy)", Some(HK_PRINT_REGION)),
        def_bind("", "Print", "exec", "obuntu-capture region", "Capture", "Snipping Tool: screenshot region (save + copy)", Some(HK_PRINT_REGION)),
        def_bind("SHIFT", "Print", "exec", "obuntu-capture monitor", "Capture", "Screenshot full screen (save + copy)", Some(HK_PRINT_FULL)),
        def_bind("CTRL", "Print", "exec", "obuntu-capture window", "Capture", "Screenshot active window (save + copy)", Some(HK_PRINT_WINDOW)),

        // --- Notifications ---
        def_bind("SUPER", "comma", "exec", "obuntu-notify-ctl dismiss", "Notifications", "Dismiss newest notification", Some(HK_NOTIFY_DISMISS)),
        def_bind("SUPER SHIFT", "comma", "exec", "obuntu-notify-ctl dismiss-all", "Notifications", "Dismiss all notifications", Some(HK_NOTIFY_DISMISS_ALL)),
        def_bind("SUPER CTRL", "comma", "exec", "obuntu-notify-ctl restore", "Notifications", "Restore last dismissed notification", Some(HK_NOTIFY_RESTORE)),
        def_bind("SUPER ALT", "comma", "exec", "obuntu-notify-ctl center", "Notifications", "Open Notification Center", Some(HK_NOTIFY_CENTER)),
        def_bind("SUPER CTRL SHIFT", "comma", "exec", "obuntu-notify-ctl dnd toggle", "Notifications", "Toggle Do Not Disturb", Some(HK_NOTIFY_DND)),
    ];

    // Virtual Desktops 1..=10 (keys 1..9, 0) + Dock Slots 1..=9
    for ws in 1..=10u8 {
        let key = if ws == 10 { "0".to_string() } else { ws.to_string() };
        list.push(def_bind(
            "SUPER",
            &key,
            "workspace",
            &ws.to_string(),
            "Virtual Desktops",
            &format!("Switch to Virtual Desktop {ws}"),
            Some(HK_WS_BASE + ws as i32),
        ));
        list.push(def_bind(
            "SUPER SHIFT",
            &key,
            "movetoworkspace",
            &ws.to_string(),
            "Virtual Desktops",
            &format!("Move active window to Virtual Desktop {ws}"),
            Some(HK_MOVE_WS_BASE + ws as i32),
        ));
        list.push(def_bind(
            "SUPER SHIFT ALT",
            &key,
            "movetoworkspacesilent",
            &ws.to_string(),
            "Virtual Desktops",
            &format!("Send active window silently to Virtual Desktop {ws}"),
            Some(HK_MOVE_WS_SILENT_BASE + ws as i32),
        ));
        if ws <= 9 {
            list.push(def_bind(
                "SUPER ALT",
                &key,
                "exec",
                &format!("qs ipc call shell dockSlot {ws}"),
                "Navigation",
                &format!("Open or focus pinned Dock app {ws}"),
                Some(HK_DOCK_SLOT_BASE + ws as i32),
            ));
        }
    }

    list
}

/// Pure O(1), lock-free matcher for default canonical Obuntu `Win+*` shortcuts.
/// Used as fast fallback and verified by unit tests.
///
/// Safety invariants:
/// - NEVER intercepts bare `Win+L` (Windows Lock Screen) — returns `None`.
/// - NEVER intercepts `Ctrl+Alt+Del` — returns `None`.
/// - NEVER intercepts modifier keys themselves.
pub fn match_super_hotkey(vk: u32, shift: bool, ctrl: bool, alt: bool) -> Option<i32> {
    let mask = mods_to_mask(true, ctrl, alt, shift);
    if is_protected_windows_combo(mask, vk) {
        return None;
    }

    // Virtual Desktops 1..10 (keys '1'..'9', '0') & Dock slots 1..9
    if (b'0' as u32..=b'9' as u32).contains(&vk) {
        let n = if vk == b'0' as u32 {
            10
        } else {
            (vk - b'0' as u32) as i32
        };
        if !shift && !ctrl && !alt {
            return Some(HK_WS_BASE + n);
        }
        if shift && !ctrl && !alt {
            return Some(HK_MOVE_WS_BASE + n);
        }
        if shift && alt && !ctrl {
            return Some(HK_MOVE_WS_SILENT_BASE + n);
        }
        if alt && !shift && !ctrl && n <= 9 {
            return Some(HK_DOCK_SLOT_BASE + n);
        }
        return None;
    }

    match (ctrl, alt, shift, vk) {
        // --- Core & Unified Menu ---
        (false, false, false, VK_RETURN) => Some(HK_TERM),
        (false, false, false, VK_SPACE) => Some(HK_PALETTE),
        (false, true, false, VK_SPACE) => Some(HK_LAUNCHER_APPS),
        (true, true, false, VK_SPACE) => Some(HK_PALETTE),
        (false, false, false, VK_ESCAPE) => Some(HK_POWER),
        (false, false, true, VK_ESCAPE) => Some(HK_AI_STOP),
        (true, false, false, x) if x == b'L' as u32 => Some(HK_LOCK_SCREEN),
        (false, false, false, x) if x == b'I' as u32 => Some(HK_SETUP_HUB),
        (false, false, false, x) if x == b'K' as u32 => Some(HK_CHEATSHEET),
        (false, false, false, VK_F1) | (false, false, false, VK_OEM_2) => Some(HK_CHEATSHEET),
        (false, false, false, VK_F10) => Some(HK_DESKTOP_MENU),
        (false, false, true, x) if x == b'R' as u32 => Some(HK_RELOAD),

        // --- Window Management ---
        (false, false, false, x) if x == b'W' as u32 => Some(HK_CLOSE_W),
        (false, false, false, x) if x == b'Q' as u32 => Some(HK_CLOSE_Q),
        (false, false, false, x) if x == b'T' as u32 => Some(HK_FLOAT),
        (false, false, false, x) if x == b'J' as u32 => Some(HK_TOGGLE_SPLIT),
        // Bare Win+V and Win+. always pass through to native Windows Clipboard History & Emoji Picker!
        (false, false, false, x) if x == b'F' as u32 => Some(HK_FULLSCREEN),
        (false, true, false, x) if x == b'F' as u32 => Some(HK_SNAP_MAX),
        (false, false, false, x) if x == b'M' as u32 => Some(HK_MINIMIZE),
        (false, false, true, x) if x == b'M' as u32 => Some(HK_RESTORE_MIN),
        (false, false, false, x) if x == b'D' as u32 => Some(HK_DESKTOP),
        (false, false, false, x) if x == b'S' as u32 => Some(HK_SCRATCH_TOGGLE),
        (false, true, false, x) if x == b'S' as u32 => Some(HK_SCRATCH_SEND),
        (false, false, true, x) if x == b'L' as u32 => Some(HK_LAYOUT),
        (false, false, true, VK_SPACE) => Some(HK_LAYOUT_FLOAT),
        (false, false, false, VK_OEM_MINUS) => Some(HK_MASTER_SHRINK),
        (false, false, false, VK_OEM_PLUS) => Some(HK_MASTER_GROW),
        (false, false, true, VK_OEM_MINUS) => Some(HK_HEIGHT_SHRINK),
        (false, false, true, VK_OEM_PLUS) => Some(HK_HEIGHT_GROW),
        (false, false, false, VK_OEM_3) => Some(HK_SWITCHER),
        (false, false, false, x) if x == b'E' as u32 => Some(HK_EXPOSE),
        (false, true, false, x) if x == b'E' as u32 => Some(HK_EXPOSE_APP),
        (false, false, false, x) if x == b'O' as u32 => Some(HK_PIN),
        (false, false, true, x) if x == b'O' as u32 => Some(HK_FLOAT_PIN),
        (false, false, true, VK_BACK) => Some(HK_GAPS_TOGGLE),
        (false, true, false, VK_BACK) => Some(HK_ASPECT_CENTER),
        (false, false, false, VK_TAB) => Some(HK_WS_NEXT),
        (false, false, true, VK_TAB) => Some(HK_WS_PREV),
        (true, false, false, VK_TAB) => Some(HK_WS_PREV_USED),

        // --- Keyboard Aero Snap (Win+Ctrl+Arrows) ---
        (true, false, false, VK_LEFT) => Some(HK_SNAP_LEFT),
        (true, false, false, VK_RIGHT) => Some(HK_SNAP_RIGHT),
        (true, false, false, VK_UP) => Some(HK_SNAP_MAX),
        (true, false, false, VK_DOWN) => Some(HK_SNAP_CENTER),

        // --- Focus Navigation (Win+Arrows) ---
        (false, false, false, VK_LEFT) => Some(HK_FOCUS_AL),
        (false, false, false, VK_RIGHT) => Some(HK_FOCUS_AR),
        (false, false, false, VK_UP) => Some(HK_FOCUS_AU),
        (false, false, false, VK_DOWN) => Some(HK_FOCUS_AD),

        // --- Swap Windows (Win+Shift+Arrows) ---
        (false, false, true, VK_LEFT) => Some(HK_SWAP_L),
        (false, false, true, VK_RIGHT) => Some(HK_SWAP_R),
        (false, false, true, VK_UP) => Some(HK_SWAP_U),
        (false, false, true, VK_DOWN) => Some(HK_SWAP_D),

        // --- Move Window Across Monitors (Win+Ctrl+Shift+Arrows) ---
        (true, false, true, VK_LEFT) => Some(HK_MOVE_MON_L),
        (true, false, true, VK_RIGHT) => Some(HK_MOVE_MON_R),
        (true, false, true, VK_UP) => Some(HK_MOVE_MON_U),
        (true, false, true, VK_DOWN) => Some(HK_MOVE_MON_D),

        // --- Applications (Win+Shift+*) ---
        (false, false, true, x) if x == b'F' as u32 => Some(HK_FILES),
        (false, false, true, x) if x == b'B' as u32 => Some(HK_BROWSER),
        (false, true, true, x) if x == b'B' as u32 => Some(HK_BROWSER_PRIVATE),
        (false, false, true, x) if x == b'T' as u32 => Some(HK_MONITOR),
        (false, false, true, x) if x == b'N' as u32 => Some(HK_NOTES),
        (false, false, true, x) if x == b'S' as u32 => Some(HK_PRINT_REGION),

        // --- AI & Clipboard ---
        (false, false, false, x) if x == b'A' as u32 => Some(HK_AI_ASK),
        (false, true, false, x) if x == b'A' as u32 => Some(HK_AI_PILOT),
        (false, true, true, x) if x == b'A' as u32 => Some(HK_AI_COPILOT),
        (false, true, false, x) if x == b'P' as u32 => Some(HK_AI_PILOT_PANEL),
        (false, false, true, x) if x == b'A' as u32 => Some(HK_AI_SELECTION),
        (false, false, false, x) if x == b'X' as u32 => Some(HK_AI_SCRATCHPAD),
        (true, false, false, x) if x == b'X' as u32 => Some(HK_AI_HUB),
        (true, false, false, x) if x == b'V' as u32 => Some(HK_CLIPBOARD),
        (true, false, true, x) if x == b'V' as u32 => Some(HK_CLIPBOARD_REDACT),
        (true, true, false, x) if x == b'W' as u32 => Some(HK_CLIPBOARD_WIPE),

        // --- System Panels (Win+Ctrl+*) ---
        (true, false, false, x) if x == b'A' as u32 => Some(HK_PANEL_AUDIO),
        (true, false, false, x) if x == b'B' as u32 => Some(HK_PANEL_BLUETOOTH),
        (true, false, false, x) if x == b'C' as u32 => Some(HK_PANEL_CAPTURE),
        (true, false, false, x) if x == b'E' as u32 => Some(HK_PANEL_EMOJI),
        (true, false, false, x) if x == b'H' as u32 => Some(HK_PANEL_HARDWARE),
        (true, false, false, x) if x == b'N' as u32 => Some(HK_PANEL_NETWORK),
        (true, false, false, x) if x == b'O' as u32 => Some(HK_PANEL_TOGGLES),
        (true, false, false, x) if x == b'D' as u32 => Some(HK_PANEL_DISPLAY),
        (true, false, false, x) if x == b'P' as u32 => Some(HK_PANEL_POWER),
        (true, false, false, x) if x == b'T' as u32 => Some(HK_PANEL_THEMES),
        (true, false, false, x) if x == b'S' as u32 => Some(HK_SECURITY_CENTER),
        (true, false, false, x) if x == b'U' as u32 => Some(HK_UPDATES),
        (true, false, false, x) if x == b'W' as u32 => Some(HK_WALLPAPER_NEXT),
        (true, false, true, x) if x == b'B' as u32 => Some(HK_BAR_TOGGLE),

        // --- Quick Actions (Win+Ctrl+Alt+*) ---
        (true, true, false, x) if x == b'D' as u32 => Some(HK_DIAGNOSTICS),
        (true, true, false, x) if x == b'S' as u32 => Some(HK_SETUP_HUB),
        (true, true, false, x) if x == b'K' as u32 => Some(HK_SECURITY_CENTER),
        (true, true, false, x) if x == b'T' as u32 => Some(HK_THEME_CYCLE),
        (true, true, false, x) if x == b'N' as u32 => Some(HK_NIGHTLIGHT_TOGGLE),
        (true, true, false, x) if x == b'P' as u32 => Some(HK_NOTIFY_DND),
        (true, true, false, x) if x == b'B' as u32 => Some(HK_RESTART_BAR),
        (true, true, false, x) if x == b'U' as u32 => Some(HK_UPDATES),

        // --- Notifications (Win+*+Comma) ---
        (false, false, false, VK_OEM_COMMA) => Some(HK_NOTIFY_DISMISS),
        (false, false, true, VK_OEM_COMMA) => Some(HK_NOTIFY_DISMISS_ALL),
        (true, false, false, VK_OEM_COMMA) => Some(HK_NOTIFY_RESTORE),
        (false, true, false, VK_OEM_COMMA) => Some(HK_NOTIFY_CENTER),
        (true, false, true, VK_OEM_COMMA) => Some(HK_NOTIFY_DND),

        _ => None,
    }
}

/// Fast, immutable runtime keymap compiled for lock-free lookup inside `WH_KEYBOARD_LL`.
#[derive(Debug, Clone)]
pub struct RuntimeKeymap {
    pub entries: Vec<ResolvedBind>,
    /// `(modmask, vk) -> index into `entries``
    pub by_combo: HashMap<(u8, u32), usize>,
}

impl RuntimeKeymap {
    pub fn compile(resolved: Vec<ResolvedBind>) -> Self {
        let mut by_combo = HashMap::with_capacity(resolved.len());
        for (idx, b) in resolved.iter().enumerate() {
            if b.mouse {
                continue;
            }
            if let Some(vk) = b.vk {
                if !is_protected_windows_combo(b.modmask, vk) {
                    by_combo.insert((b.modmask, vk), idx);
                }
            }
        }
        Self {
            entries: resolved,
            by_combo,
        }
    }

    #[inline]
    pub fn lookup(&self, modmask: u8, vk: u32) -> Option<(usize, &ResolvedBind)> {
        if is_protected_windows_combo(modmask, vk) {
            return None;
        }
        let &idx = self.by_combo.get(&(modmask, vk))?;
        Some((idx, &self.entries[idx]))
    }
}

/// Outcome of a `set` / `add` remapping operation.
#[derive(Debug, Clone)]
pub enum RemapOutcome {
    Ok {
        combo: String,
    },
    Conflict {
        combo: String,
        conflicts: Vec<serde_json::Value>,
    },
    Error(String),
}

/// Conflict resolution strategy matching Obuntu Linux `obuntu-hotkeys` CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictMode {
    Ask,
    Replace,
    Swap,
    Keep,
}

/// Loads `~/.config/obuntu/keys.json` (or empty default if absent).
pub fn load_keys_state_from(path: &Path) -> KeysState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<KeysState>(&s).ok())
        .unwrap_or_default()
}

pub fn load_keys_state() -> KeysState {
    load_keys_state_from(&obuntu_config_dir().join("keys.json"))
}

/// Saves `keys.json` and regenerates `~/.config/hypr/obuntu-keys.conf`.
pub fn save_keys_state_to(
    state: &KeysState,
    keys_json_path: &Path,
    keys_conf_path: &Path,
) -> Result<(), String> {
    if let Some(parent) = keys_json_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir keys.json: {e}"))?;
    }
    if let Some(parent) = keys_conf_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir obuntu-keys.conf: {e}"))?;
    }
    let json = serde_json::to_string_pretty(state).map_err(|e| format!("encode keys.json: {e}"))?;
    std::fs::write(keys_json_path, json).map_err(|e| format!("write keys.json: {e}"))?;

    // Generate Hyprland-compatible `obuntu-keys.conf`
    let mut conf = String::from(
        "# Generated by obuntu-hotkeys (Win+K Keyboard Shortcuts) — do not edit by hand.\n\
         # Personal hand edits belong in ~/.config/hypr/user.conf.\n\n",
    );
    for ov in &state.overrides {
        let orig_mods = mods_to_hypr_str(parse_mods(&ov.orig.mods));
        conf.push_str(&format!("unbind = {orig_mods}, {}\n", ov.orig.key));
        if !ov.disabled {
            if let Some(to) = &ov.to {
                if let Ok((new_mask, new_key)) = parse_combo(to) {
                    let new_mods = mods_to_hypr_str(new_mask);
                    let kind = if ov.orig.flags.contains('e') { "binde" } else { "bind" };
                    conf.push_str(&format!(
                        "{kind} = {new_mods}, {new_key}, {}, {}\n",
                        ov.orig.dispatcher, ov.orig.arg
                    ));
                }
            }
        }
    }
    for add in &state.added {
        let m = mods_to_hypr_str(parse_mods(&add.mods));
        let cat = if add.category.is_empty() {
            "Your shortcuts"
        } else {
            add.category.as_str()
        };
        let desc = if add.desc.is_empty() {
            add.arg.as_str()
        } else {
            add.desc.as_str()
        };
        conf.push_str(&format!(
            "bind = {m}, {}, {}, {} # @desc: {cat} | {desc}\n",
            add.key, add.dispatcher, add.arg
        ));
    }
    std::fs::write(keys_conf_path, conf).map_err(|e| format!("write obuntu-keys.conf: {e}"))?;
    Ok(())
}

pub fn save_keys_state(state: &KeysState) -> Result<(), String> {
    save_keys_state_to(
        state,
        &obuntu_config_dir().join("keys.json"),
        &hypr_config_dir().join("obuntu-keys.conf"),
    )
}

/// Resolves the live effective keybinding list by layering:
/// 1. `default_windows_catalog()`
/// 2. `~/.config/obuntu/keys.json` overrides, disables, and user-added shortcuts
/// 3. Optional `~/.config/hypr/user.conf` custom `unbind` / `bind` lines
pub fn resolve_live_bindings(
    state: &KeysState,
    user_unbinds: &[HyprUnbind],
    user_binds: &[HyprBind],
) -> (Vec<ResolvedBind>, Vec<serde_json::Value>) {
    let defaults = default_windows_catalog();
    let mut rows: Vec<ResolvedBind> = Vec::with_capacity(defaults.len() + state.added.len());
    let mut disabled_out: Vec<serde_json::Value> = Vec::new();

    for mut b in defaults {
        if let Some(ov) = state
            .overrides
            .iter()
            .find(|o| o.orig.stable_id() == b.orig_id)
        {
            if ov.disabled {
                disabled_out.push(serde_json::json!({
                    "ident": b.orig_id,
                    "desc": b.desc,
                    "combo": windows_combo_text(b.modmask, &b.key),
                    "keys": windows_keycaps(b.modmask, &b.key),
                    "category": b.category,
                }));
                continue;
            }
            if let Some(to) = &ov.to {
                if let Ok((new_mask, new_key)) = parse_combo(to) {
                    let new_vk = key_name_to_vk(&new_key);
                    if !new_vk
                        .map(|v| is_protected_windows_combo(new_mask, v))
                        .unwrap_or(false)
                    {
                        b.modmask = new_mask;
                        b.mods = mods_to_hypr_str(new_mask);
                        b.key = new_key;
                        b.vk = new_vk;
                        b.changed = true;
                        b.source = "Changed by you".into();
                        b.source_kind = "override".into();
                    }
                }
            }
        }
        rows.push(b);
    }

    // Apply user-added shortcuts from `keys.json`
    for add in &state.added {
        let modmask = parse_mods(&add.mods);
        let mods_norm = mods_to_hypr_str(modmask);
        let vk = key_name_to_vk(&add.key);
        if vk
            .map(|v| is_protected_windows_combo(modmask, v))
            .unwrap_or(false)
        {
            continue;
        }
        let ident = BindIdent {
            flags: String::new(),
            mods: mods_norm.clone(),
            key: add.key.clone(),
            dispatcher: add.dispatcher.clone(),
            arg: add.arg.clone(),
        };
        let id = format!("added:{}", ident.stable_id());
        rows.push(ResolvedBind {
            id: id.clone(),
            orig_id: id,
            modmask,
            mods: mods_norm,
            key: add.key.clone(),
            vk,
            dispatcher: add.dispatcher.clone(),
            arg: add.arg.clone(),
            desc: if add.desc.is_empty() {
                format!("{} {}", add.dispatcher, add.arg).trim().to_string()
            } else {
                add.desc.clone()
            },
            category: if add.category.is_empty() {
                "Your shortcuts".into()
            } else {
                add.category.clone()
            },
            editable: true,
            why_not: String::new(),
            changed: true,
            repeatable: false,
            mouse: false,
            source: "Your shortcuts".into(),
            source_kind: "added".into(),
            conflict: false,
            builtin_hk: None,
        });
    }

    // Apply `user.conf` unbinds (for non-protected binds)
    for ub in user_unbinds {
        let umask = parse_mods(&ub.mods);
        let ukey = ub.key.trim().to_ascii_lowercase();
        rows.retain(|r| !(r.editable && r.modmask == umask && r.key.to_ascii_lowercase() == ukey));
    }

    // Apply `user.conf` custom binds (skip duplicates already present in rows)
    for cb in user_binds {
        let modmask = parse_mods(&cb.mods);
        let vk = key_name_to_vk(&cb.key);
        if vk
            .map(|v| is_protected_windows_combo(modmask, v))
            .unwrap_or(false)
        {
            continue;
        }
        let exists = rows.iter().any(|r| {
            r.modmask == modmask
                && r.key.eq_ignore_ascii_case(&cb.key)
                && r.dispatcher.eq_ignore_ascii_case(&cb.dispatcher)
                && r.arg.trim() == cb.arg.trim()
        });
        if exists {
            continue;
        }
        let mods_norm = mods_to_hypr_str(modmask);
        let ident = BindIdent {
            flags: if cb.repeatable { "e".into() } else { String::new() },
            mods: mods_norm.clone(),
            key: cb.key.clone(),
            dispatcher: cb.dispatcher.clone(),
            arg: cb.arg.clone(),
        };
        let id = format!("user:{}", ident.stable_id());
        rows.push(ResolvedBind {
            id: id.clone(),
            orig_id: id,
            modmask,
            mods: mods_norm,
            key: cb.key.clone(),
            vk,
            dispatcher: cb.dispatcher.clone(),
            arg: cb.arg.clone(),
            desc: if cb.desc.is_empty() {
                format!("{} {}", cb.dispatcher, cb.arg).trim().to_string()
            } else {
                cb.desc.clone()
            },
            category: if cb.category.is_empty() {
                "user.conf".into()
            } else {
                cb.category.clone()
            },
            editable: false,
            why_not: "Defined in ~/.config/hypr/user.conf".into(),
            changed: true,
            repeatable: cb.repeatable,
            mouse: cb.key.starts_with("mouse:"),
            source: "user.conf".into(),
            source_kind: "user".into(),
            conflict: false,
            builtin_hk: None,
        });
    }

    // Detect duplicate key combo conflicts
    let mut combo_counts: HashMap<(u8, String), usize> = HashMap::new();
    for r in &rows {
        if !r.mouse {
            *combo_counts
                .entry((r.modmask, r.key.to_ascii_lowercase()))
                .or_insert(0) += 1;
        }
    }
    for r in &mut rows {
        if !r.mouse
            && combo_counts
                .get(&(r.modmask, r.key.to_ascii_lowercase()))
                .copied()
                .unwrap_or(0)
                > 1
        {
            r.conflict = true;
        }
    }

    // Group rows cleanly by category order matching Obuntu Linux
    let cat_rank = |c: &str| -> usize {
        match c {
            "Core" => 0,
            "Windows" => 1,
            "Virtual Desktops" => 2,
            "Navigation" => 3,
            "Apps" => 4,
            "AI" => 5,
            "Panels" => 6,
            "Quick Actions" => 7,
            "Capture" => 8,
            "Notifications" => 9,
            "Security" => 10,
            "Updates" => 11,
            "Desktop" => 12,
            "Your shortcuts" => 13,
            _ => 20,
        }
    };
    rows.sort_by_key(|r| cat_rank(&r.category));

    (rows, disabled_out)
}

/// Builds the exact JSON payload expected by `ShortcutsPanel.qml` (`obuntu-hotkeys list --json`).
pub fn build_list_json(
    state: &KeysState,
    user_unbinds: &[HyprUnbind],
    user_binds: &[HyprBind],
) -> serde_json::Value {
    let (rows, _) = resolve_live_bindings(state, user_unbinds, user_binds);
    let mut cats = Vec::new();
    let mut conflicts = Vec::new();
    let mut seen_conflict_combos: BTreeMap<(u8, String), Vec<String>> = BTreeMap::new();
    for r in &rows {
        if !cats.contains(&r.category) {
            cats.push(r.category.clone());
        }
        if r.conflict {
            seen_conflict_combos
                .entry((r.modmask, r.key.to_ascii_lowercase()))
                .or_default()
                .push(r.desc.clone());
        }
    }
    for ((mask, key), descs) in seen_conflict_combos {
        conflicts.push(serde_json::json!({
            "combo": windows_combo_text(mask, &key),
            "actions": descs,
        }));
    }
    serde_json::json!({
        "rows": rows.iter().map(ResolvedBind::to_panel_row_json).collect::<Vec<_>>(),
        "conflicts": conflicts,
        "categories": cats,
        "live": true,
        "keys_conf_sourced": true,
    })
}

/// Builds the `obuntu-hotkeys actions --json` pickable list for "Add shortcut..." in `ShortcutsPanel.qml`.
pub fn build_actions_json() -> serde_json::Value {
    let items: &[(&str, &str, &str, &str)] = &[
        ("Open Windows Terminal", "Apps", "exec", "obuntu-launch terminal"),
        ("Open Flea File Manager", "Apps", "exec", "obuntu-launch files"),
        ("Open Preferred Browser", "Apps", "exec", "obuntu-launch browser"),
        ("Open Private Browser", "Apps", "exec", "obuntu-launch browser-private"),
        ("Open System & Task Monitor", "Apps", "exec", "obuntu-launch monitor"),
        ("Open Quick Notes", "Apps", "exec", "obuntu-notes"),
        ("Open Obuntu Command Menu", "Core", "exec", "obuntu-menu"),
        ("Open App Launcher", "Core", "exec", "obuntu-menu apps"),
        ("Open Settings & Setup Hub", "Core", "exec", "obuntu-setup"),
        ("Open Power & Session Menu", "Core", "exec", "obuntu-menu system"),
        ("Ask AI Bar", "AI", "exec", "obuntu-ai overlay"),
        ("Open Computer Pilot Panel", "AI", "exec", "obuntu-computer pilot panel"),
        ("Open Obuntu AI Hub", "AI", "exec", "obuntu-ai panel"),
        ("Emergency Stop AI Pilot", "AI", "exec", "obuntu-computer-esc --stop"),
        ("Snipping Tool (Screenshot Region)", "Capture", "exec", "obuntu-capture region"),
        ("Screenshot Full Screen", "Capture", "exec", "obuntu-capture monitor"),
        ("Screenshot Active Window", "Capture", "exec", "obuntu-capture window"),
        ("Clipboard History Picker", "Windows", "exec", "obuntu-clipboard pick"),
        ("Redact Secrets in Clipboard", "Security", "exec", "obuntu-clipboard redact"),
        ("Wipe Clipboard Immediately", "Security", "exec", "obuntu-clipboard wipe"),
        ("Toggle Floating / Tiled Window", "Windows", "togglefloating", ""),
        ("Toggle Fullscreen", "Windows", "fullscreen", "0"),
        ("Pin Window Always-on-Top", "Windows", "pin", ""),
        ("Pop Out Window (Float + Pin)", "Windows", "exec", "obuntu-window float-pin"),
        ("Snap Window Left Half", "Windows", "exec", "obuntu-window snap left"),
        ("Snap Window Right Half", "Windows", "exec", "obuntu-window snap right"),
        ("Snap Window Maximize", "Windows", "exec", "obuntu-window snap maximize"),
        ("Center Floating Window", "Windows", "exec", "obuntu-window snap center"),
        ("Minimize Active Window", "Windows", "exec", "obuntu-window minimise"),
        ("Restore Last Minimized Window", "Windows", "exec", "obuntu-window restore"),
        ("Show Desktop", "Windows", "exec", "obuntu-window desktop"),
        ("Exposé Window Overview", "Windows", "exec", "obuntu-expose toggle"),
        ("Cycle Window Layout (Tiling / Master / Float)", "Windows", "exec", "obuntu-toggle layout"),
        ("Toggle Window Gaps (Focus Mode)", "Windows", "exec", "obuntu-toggle gaps"),
        ("Toggle Scratchpad Drawer", "Windows", "togglespecialworkspace", "scratchpad"),
        ("Open Sound Settings", "Panels", "exec", "obuntu-setup audio"),
        ("Open Wi-Fi & Network Settings", "Panels", "exec", "obuntu-setup network"),
        ("Open Bluetooth Settings", "Panels", "exec", "obuntu-setup bluetooth"),
        ("Open Display & Monitors Settings", "Panels", "exec", "obuntu-setup display"),
        ("Open Power & Battery Settings", "Panels", "exec", "obuntu-setup power"),
        ("Open Theme & Wallpaper Switcher", "Panels", "exec", "obuntu-menu themes"),
        ("Cycle Next Theme", "Quick Actions", "exec", "obuntu-theme-set --cycle"),
        ("Next Wallpaper", "Quick Actions", "exec", "obuntu-wallpaper next"),
        ("Toggle Night Light", "Quick Actions", "exec", "obuntu-toggle nightlight"),
        ("Toggle Do Not Disturb", "Notifications", "exec", "obuntu-notify-ctl dnd toggle"),
        ("Open Security Center", "Security", "exec", "obuntu-security"),
        ("Check & Install Updates", "Updates", "exec", "obuntu-update --interactive"),
    ];
    serde_json::Value::Array(
        items
            .iter()
            .map(|(label, group, dispatcher, arg)| {
                serde_json::json!({
                    "label": label,
                    "group": group,
                    "category": group,
                    "dispatcher": dispatcher,
                    "arg": arg,
                })
            })
            .collect(),
    )
}

/// Remaps an existing shortcut (`id`) to `to_combo` in `state`.
pub fn apply_set_shortcut(
    state: &mut KeysState,
    id: &str,
    to_combo: &str,
    mode: ConflictMode,
) -> RemapOutcome {
    let (new_mask, new_key) = match parse_combo(to_combo) {
        Ok(v) => v,
        Err(e) => return RemapOutcome::Error(e),
    };
    let Some(new_vk) = key_name_to_vk(&new_key) else {
        return RemapOutcome::Error(format!("unrecognized key '{new_key}'"));
    };
    if is_protected_windows_combo(new_mask, new_vk) {
        return RemapOutcome::Error(
            "Win+L (Lock PC) and Ctrl+Alt+Del are protected Windows security shortcuts.".into(),
        );
    }

    let (rows, _) = resolve_live_bindings(state, &[], &[]);
    let Some(target) = rows.iter().find(|r| r.id == id).cloned() else {
        return RemapOutcome::Error(format!("shortcut '{id}' not found"));
    };
    if !target.editable {
        return RemapOutcome::Error(if target.why_not.is_empty() {
            "This shortcut cannot be changed.".into()
        } else {
            target.why_not
        });
    }

    let combo_display = windows_combo_text(new_mask, &new_key);
    let clashing: Vec<&ResolvedBind> = rows
        .iter()
        .filter(|r| {
            r.id != target.id
                && !r.mouse
                && r.modmask == new_mask
                && r.key.eq_ignore_ascii_case(&new_key)
        })
        .collect();

    if !clashing.is_empty() && mode == ConflictMode::Ask {
        return RemapOutcome::Conflict {
            combo: combo_display,
            conflicts: clashing.iter().map(|c| c.to_panel_row_json()).collect(),
        };
    }

    if !clashing.is_empty() {
        for c in &clashing {
            if !c.editable && mode != ConflictMode::Keep {
                return RemapOutcome::Error(format!(
                    "'{}' is locked and cannot be replaced.",
                    c.desc
                ));
            }
            match mode {
                ConflictMode::Replace => {
                    let _ = apply_disable_shortcut(state, &c.id);
                }
                ConflictMode::Swap => {
                    let old_combo = format!("{}, {}", target.mods, target.key);
                    upsert_override(state, c, Some(old_combo), false);
                }
                ConflictMode::Keep | ConflictMode::Ask => {}
            }
        }
    }

    let normalized_to = format!("{}, {}", mods_to_hypr_str(new_mask), new_key);
    if target.source_kind == "added" {
        if let Some(a) = state.added.iter_mut().find(|a| {
            let aid = format!(
                "added:{}",
                BindIdent {
                    flags: String::new(),
                    mods: mods_to_hypr_str(parse_mods(&a.mods)),
                    key: a.key.clone(),
                    dispatcher: a.dispatcher.clone(),
                    arg: a.arg.clone(),
                }
                .stable_id()
            );
            aid == target.id
        }) {
            a.mods = mods_to_hypr_str(new_mask);
            a.key = new_key;
        }
    } else {
        upsert_override(state, &target, Some(normalized_to), false);
    }

    RemapOutcome::Ok {
        combo: combo_display,
    }
}

/// Adds a new custom shortcut to `state`.
pub fn apply_add_shortcut(
    state: &mut KeysState,
    to_combo: &str,
    dispatcher: &str,
    arg: &str,
    desc: &str,
    category: &str,
    mode: ConflictMode,
) -> RemapOutcome {
    let (new_mask, new_key) = match parse_combo(to_combo) {
        Ok(v) => v,
        Err(e) => return RemapOutcome::Error(e),
    };
    let Some(new_vk) = key_name_to_vk(&new_key) else {
        return RemapOutcome::Error(format!("unrecognized key '{new_key}'"));
    };
    if is_protected_windows_combo(new_mask, new_vk) {
        return RemapOutcome::Error(
            "Win+L (Lock PC) and Ctrl+Alt+Del are protected Windows security shortcuts.".into(),
        );
    }

    let (rows, _) = resolve_live_bindings(state, &[], &[]);
    let combo_display = windows_combo_text(new_mask, &new_key);
    let clashing: Vec<&ResolvedBind> = rows
        .iter()
        .filter(|r| !r.mouse && r.modmask == new_mask && r.key.eq_ignore_ascii_case(&new_key))
        .collect();

    if !clashing.is_empty() && mode == ConflictMode::Ask {
        return RemapOutcome::Conflict {
            combo: combo_display,
            conflicts: clashing.iter().map(|c| c.to_panel_row_json()).collect(),
        };
    }
    if !clashing.is_empty() && mode == ConflictMode::Replace {
        for c in &clashing {
            if !c.editable {
                return RemapOutcome::Error(format!("'{}' cannot be replaced.", c.desc));
            }
            let _ = apply_disable_shortcut(state, &c.id);
        }
    }

    state.added.push(AddedBind {
        mods: mods_to_hypr_str(new_mask),
        key: new_key,
        dispatcher: dispatcher.to_string(),
        arg: arg.to_string(),
        desc: desc.to_string(),
        category: if category.is_empty() {
            "Your shortcuts".into()
        } else {
            category.to_string()
        },
    });
    RemapOutcome::Ok {
        combo: combo_display,
    }
}

pub fn apply_disable_shortcut(state: &mut KeysState, id: &str) -> Result<(), String> {
    let (rows, _) = resolve_live_bindings(state, &[], &[]);
    let target = rows
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| format!("shortcut '{id}' not found"))?;
    if !target.editable {
        return Err("This shortcut cannot be disabled.".into());
    }
    if target.source_kind == "added" {
        state.added.retain(|a| {
            let aid = format!(
                "added:{}",
                BindIdent {
                    flags: String::new(),
                    mods: mods_to_hypr_str(parse_mods(&a.mods)),
                    key: a.key.clone(),
                    dispatcher: a.dispatcher.clone(),
                    arg: a.arg.clone(),
                }
                .stable_id()
            );
            aid != target.id
        });
        return Ok(());
    }
    upsert_override(state, target, None, true);
    Ok(())
}

pub fn apply_enable_shortcut(state: &mut KeysState, ident: &str) -> Result<(), String> {
    let before = state.overrides.len();
    state
        .overrides
        .retain(|o| !(o.disabled && o.orig.stable_id() == ident));
    if state.overrides.len() == before {
        return Err(format!("disabled shortcut '{ident}' not found"));
    }
    Ok(())
}

pub fn apply_reset_shortcut(state: &mut KeysState, id: &str) -> Result<(), String> {
    if id == "--all" || id == "all" {
        state.overrides.clear();
        state.added.clear();
        return Ok(());
    }
    let before = state.overrides.len() + state.added.len();
    state.overrides.retain(|o| o.orig.stable_id() != id);
    state.added.retain(|a| {
        let aid = format!(
            "added:{}",
            BindIdent {
                flags: String::new(),
                mods: mods_to_hypr_str(parse_mods(&a.mods)),
                key: a.key.clone(),
                dispatcher: a.dispatcher.clone(),
                arg: a.arg.clone(),
            }
            .stable_id()
        );
        aid != id
    });
    if state.overrides.len() + state.added.len() == before {
        return Err(format!("no override found for '{id}'"));
    }
    Ok(())
}

fn upsert_override(state: &mut KeysState, target: &ResolvedBind, to: Option<String>, disabled: bool) {
    // Look up original default ident
    let orig_ident = default_windows_catalog()
        .into_iter()
        .find(|d| d.orig_id == target.orig_id)
        .map(|d| BindIdent {
            flags: if d.repeatable { "e".into() } else { String::new() },
            mods: d.mods,
            key: d.key,
            dispatcher: d.dispatcher,
            arg: d.arg,
        })
        .unwrap_or_else(|| BindIdent {
            flags: if target.repeatable { "e".into() } else { String::new() },
            mods: target.mods.clone(),
            key: target.key.clone(),
            dispatcher: target.dispatcher.clone(),
            arg: target.arg.clone(),
        });

    state
        .overrides
        .retain(|o| o.orig.stable_id() != orig_ident.stable_id());
    state.overrides.push(KeyOverride {
        orig: orig_ident,
        to,
        disabled,
    });
}

/// Formats a clean plain-text shortcuts reference for `obuntu-hotkeys --plain`.
pub fn format_plain_shortcuts(
    state: &KeysState,
    user_unbinds: &[HyprUnbind],
    user_binds: &[HyprBind],
) -> String {
    let (rows, _) = resolve_live_bindings(state, user_unbinds, user_binds);
    let mut out = String::new();
    let mut last_cat = String::new();
    for r in rows {
        if r.category != last_cat {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&format!("=== {} ===\n", r.category));
            last_cat = r.category.clone();
        }
        let combo = windows_combo_text(r.modmask, &r.key);
        out.push_str(&format!("  {:<26} {}\n", combo, r.desc));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_blocks_win_l_or_ctrl_alt_del() {
        assert_eq!(match_super_hotkey(b'L' as u32, false, false, false), None);
        assert_eq!(match_super_hotkey(VK_DELETE, false, true, true), None);
        assert_eq!(match_super_hotkey(VK_LWIN, false, false, false), None);
        assert_eq!(match_super_hotkey(VK_RWIN, false, false, false), None);
        assert!(is_protected_windows_combo(MOD_BIT_SUPER, b'L' as u32));
        assert!(is_protected_windows_combo(
            MOD_BIT_CTRL | MOD_BIT_ALT,
            VK_DELETE
        ));
    }

    #[test]
    fn matches_canonical_windows_friendly_super_bindings() {
        assert_eq!(match_super_hotkey(VK_RETURN, false, false, false), Some(HK_TERM));
        assert_eq!(match_super_hotkey(VK_SPACE, false, false, false), Some(HK_PALETTE));
        assert_eq!(match_super_hotkey(b'I' as u32, false, false, false), Some(HK_SETUP_HUB));
        assert_eq!(match_super_hotkey(b'K' as u32, false, false, false), Some(HK_CHEATSHEET));
        // Native Windows Win+V (Clipboard History) & Win+. (Emoji Picker) pass through untouched
        assert_eq!(match_super_hotkey(b'V' as u32, false, false, false), None);
        assert_eq!(match_super_hotkey(VK_OEM_PERIOD, false, false, false), None);
        assert_eq!(match_super_hotkey(b'J' as u32, false, false, false), Some(HK_TOGGLE_SPLIT));
        assert_eq!(match_super_hotkey(b'L' as u32, true, false, false), Some(HK_LAYOUT));
        assert_eq!(match_super_hotkey(b'W' as u32, false, false, false), Some(HK_CLOSE_W));
        assert_eq!(match_super_hotkey(b'Q' as u32, false, false, false), Some(HK_CLOSE_Q));
        assert_eq!(match_super_hotkey(b'T' as u32, false, false, false), Some(HK_FLOAT));
        assert_eq!(match_super_hotkey(b'F' as u32, false, false, false), Some(HK_FULLSCREEN));
        assert_eq!(match_super_hotkey(b'M' as u32, false, false, false), Some(HK_MINIMIZE));
        assert_eq!(match_super_hotkey(b'M' as u32, true, false, false), Some(HK_RESTORE_MIN));
        assert_eq!(match_super_hotkey(b'F' as u32, true, false, false), Some(HK_FILES));
        assert_eq!(match_super_hotkey(b'B' as u32, true, false, false), Some(HK_BROWSER));
        assert_eq!(match_super_hotkey(b'T' as u32, true, false, false), Some(HK_MONITOR));
        assert_eq!(match_super_hotkey(b'A' as u32, false, false, false), Some(HK_AI_ASK));
        assert_eq!(match_super_hotkey(b'X' as u32, false, true, false), Some(HK_AI_HUB));
        assert_eq!(match_super_hotkey(b'V' as u32, false, true, false), Some(HK_CLIPBOARD));
        assert_eq!(match_super_hotkey(b'S' as u32, false, true, true), Some(HK_SETUP_HUB));
        assert_eq!(match_super_hotkey(VK_RIGHT, false, false, false), Some(HK_FOCUS_AR));
        assert_eq!(match_super_hotkey(VK_LEFT, true, false, false), Some(HK_SWAP_L));
        assert_eq!(match_super_hotkey(VK_RIGHT, true, true, false), Some(HK_MOVE_MON_R));
        for ws in 1..=9 {
            let vk = b'0' as u32 + ws as u32;
            assert_eq!(match_super_hotkey(vk, false, false, false), Some(HK_WS_BASE + ws));
            assert_eq!(match_super_hotkey(vk, true, false, false), Some(HK_MOVE_WS_BASE + ws));
            assert_eq!(match_super_hotkey(vk, false, false, true), Some(HK_DOCK_SLOT_BASE + ws));
        }
        // Workspace 10 (Win+0)
        assert_eq!(match_super_hotkey(b'0' as u32, false, false, false), Some(HK_WS_BASE + 10));
        assert_eq!(match_super_hotkey(b'0' as u32, true, false, false), Some(HK_MOVE_WS_BASE + 10));
        assert_eq!(
            match_super_hotkey(b'0' as u32, true, false, true),
            Some(HK_MOVE_WS_SILENT_BASE + 10)
        );
    }

    #[test]
    fn remapping_conflict_detection_disable_reset_and_runtime_keymap_work() {
        let mut st = KeysState::default();
        let (rows, _) = resolve_live_bindings(&st, &[], &[]);
        let term = rows
            .iter()
            .find(|r| r.arg == "obuntu-launch terminal")
            .expect("terminal default bind");

        // Trying to move terminal onto Win+Space must detect a conflict
        match apply_set_shortcut(&mut st, &term.id, "SUPER, Space", ConflictMode::Ask) {
            RemapOutcome::Conflict { conflicts, .. } => assert!(!conflicts.is_empty()),
            other => panic!("expected Conflict, got {other:?}"),
        }

        // Moving terminal to Win+Alt+Return succeeds and updates RuntimeKeymap
        match apply_set_shortcut(&mut st, &term.id, "SUPER ALT, Return", ConflictMode::Ask) {
            RemapOutcome::Ok { combo } => assert_eq!(combo, "Win + Alt + Enter"),
            other => panic!("expected Ok, got {other:?}"),
        }

        let (rows2, _) = resolve_live_bindings(&st, &[], &[]);
        let km = RuntimeKeymap::compile(rows2);
        // Old Win+Return is unbound; new Win+Alt+Return invokes terminal!
        assert!(km.lookup(MOD_BIT_SUPER, VK_RETURN).is_none());
        let (_, found) = km
            .lookup(MOD_BIT_SUPER | MOD_BIT_ALT, VK_RETURN)
            .expect("remapped terminal");
        assert_eq!(found.arg, "obuntu-launch terminal");

        // Reset brings Win+Return back
        apply_reset_shortcut(&mut st, &term.orig_id).expect("reset");
        let (rows3, _) = resolve_live_bindings(&st, &[], &[]);
        let km3 = RuntimeKeymap::compile(rows3);
        assert!(km3.lookup(MOD_BIT_SUPER, VK_RETURN).is_some());

        // Cannot remap onto protected Win+L
        match apply_set_shortcut(&mut st, &term.id, "SUPER, L", ConflictMode::Replace) {
            RemapOutcome::Error(_) => {}
            other => panic!("must refuse Win+L remap, got {other:?}"),
        }
    }
}
