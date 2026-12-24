//! Canonical Obuntu Hyprland `Super+*` Shortcut Matcher (Cross-Platform Pure Rust).
//!
//! Used by `obuntu-win-wm`'s zero-lag `WH_KEYBOARD_LL` hook so every canonical Obuntu
//! Hyprland shortcut works natively on Windows with `Super` (`VK_LWIN`/`VK_RWIN`),
//! while NEVER intercepting Windows Lock Screen (`Win+L`) or `Ctrl+Alt+Del`.

// Standard Win32 Virtual-Key codes (platform-independent constants for cross-platform tests)
pub const VK_BACK: u32 = 0x08;
pub const VK_TAB: u32 = 0x09;
pub const VK_RETURN: u32 = 0x0D;
pub const VK_SHIFT: u32 = 0x10;
pub const VK_CONTROL: u32 = 0x11;
pub const VK_MENU: u32 = 0x12;
pub const VK_ESCAPE: u32 = 0x1B;
pub const VK_SPACE: u32 = 0x20;
pub const VK_LEFT: u32 = 0x25;
pub const VK_UP: u32 = 0x26;
pub const VK_RIGHT: u32 = 0x27;
pub const VK_DOWN: u32 = 0x28;
pub const VK_SNAPSHOT: u32 = 0x2C; // PrintScreen
pub const VK_DELETE: u32 = 0x2E;
pub const VK_LWIN: u32 = 0x5B;
pub const VK_RWIN: u32 = 0x5C;
pub const VK_F1: u32 = 0x70;
pub const VK_F10: u32 = 0x79;
pub const VK_OEM_PLUS: u32 = 0xBB; // = / +
pub const VK_OEM_COMMA: u32 = 0xBC; // ,
pub const VK_OEM_MINUS: u32 = 0xBD; // -
pub const VK_OEM_2: u32 = 0xBF; // / / ?
pub const VK_OEM_3: u32 = 0xC0; // ` / ~

// Unified Hotkey Action IDs shared between RegisterHotKey (Alt+*) and WH_KEYBOARD_LL (Super+*)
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

// Extended canonical Obuntu Super+* actions (60..99)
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

pub const HK_WS_BASE: i32 = 100; // 101..109
pub const HK_MOVE_WS_BASE: i32 = 200; // 201..209
pub const HK_DOCK_SLOT_BASE: i32 = 300; // 301..309

/// Pure O(1), lock-free matcher for canonical Obuntu `Super+*` Hyprland shortcuts.
///
/// Safety invariants (enforced by unit tests):
/// - NEVER intercepts bare `Win+L` (Windows Lock Screen) — returns `None`.
/// - NEVER intercepts `Ctrl+Alt+Del` — returns `None`.
/// - NEVER intercepts modifier keys themselves (`VK_LWIN`, `VK_RWIN`, Shift, Ctrl, Alt).
pub fn match_super_hotkey(vk: u32, shift: bool, ctrl: bool, alt: bool) -> Option<i32> {
    // Hard security/OS boundary: NEVER touch Ctrl+Alt+Del or bare Win+L (Lock Screen)
    if vk == VK_DELETE && ctrl && alt {
        return None;
    }
    if vk == b'L' as u32 && !shift && !ctrl && !alt {
        return None;
    }
    if matches!(vk, VK_LWIN | VK_RWIN | VK_SHIFT | VK_CONTROL | VK_MENU | 0xA0..=0xA5) {
        return None;
    }

    // Workspaces & Dock slots: 1..9
    if (b'1' as u32..=b'9' as u32).contains(&vk) {
        let n = (vk - b'0' as u32) as i32;
        if !shift && !ctrl && !alt {
            return Some(HK_WS_BASE + n);
        }
        if shift && !ctrl && !alt {
            return Some(HK_MOVE_WS_BASE + n);
        }
        if alt && !shift && !ctrl {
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
        (false, false, false, VK_F1) | (false, false, false, VK_OEM_2) => Some(HK_CHEATSHEET),
        (false, false, false, VK_F10) => Some(HK_DESKTOP_MENU),

        // --- Window Management ---
        (false, false, false, x) if x == b'W' as u32 => Some(HK_CLOSE_W),
        (false, false, false, x) if x == b'Q' as u32 => Some(HK_CLOSE_Q),
        (false, false, false, x) if x == b'T' as u32 => Some(HK_FLOAT),
        (false, false, false, x) if x == b'V' as u32 => Some(HK_FLOAT_V),
        (false, false, false, x) if x == b'F' as u32 => Some(HK_FULLSCREEN),
        (false, true, false, x) if x == b'F' as u32 => Some(HK_FULLSCREEN),
        (false, false, false, x) if x == b'M' as u32 => Some(HK_MINIMIZE),
        (false, false, true, x) if x == b'M' as u32 => Some(HK_RESTORE_MIN),
        (false, false, false, x) if x == b'D' as u32 => Some(HK_DESKTOP),
        (false, false, false, x) if x == b'S' as u32 => Some(HK_SCRATCH_TOGGLE),
        (false, true, false, x) if x == b'S' as u32 => Some(HK_SCRATCH_SEND),
        (false, false, true, VK_SPACE) => Some(HK_LAYOUT),
        (false, false, false, VK_OEM_MINUS) => Some(HK_MASTER_SHRINK),
        (false, false, false, VK_OEM_PLUS) => Some(HK_MASTER_GROW),
        (false, false, false, VK_OEM_3) => Some(HK_SWITCHER),
        (false, false, false, x) if x == b'E' as u32 => Some(HK_EXPOSE),
        (false, false, false, VK_TAB) => Some(HK_WS_NEXT),
        (false, false, true, VK_TAB) => Some(HK_WS_PREV),
        (false, false, true, x) if x == b'R' as u32 => Some(HK_RELOAD),

        // --- Focus Navigation (Arrows + Vim H/J/K; bare Win+L preserved for Lock Screen) ---
        (false, false, false, VK_LEFT) => Some(HK_FOCUS_AL),
        (false, false, false, VK_RIGHT) => Some(HK_FOCUS_AR),
        (false, false, false, VK_UP) => Some(HK_FOCUS_AU),
        (false, false, false, VK_DOWN) => Some(HK_FOCUS_AD),
        (false, false, false, x) if x == b'H' as u32 => Some(HK_FOCUS_L),
        (false, false, false, x) if x == b'J' as u32 => Some(HK_FOCUS_D),
        (false, false, false, x) if x == b'K' as u32 => Some(HK_FOCUS_U),

        // --- Swap Windows (Super+Shift+H/J/K/L & Super+Shift+Arrows) ---
        (false, false, true, VK_LEFT) => Some(HK_SWAP_L),
        (false, false, true, VK_RIGHT) => Some(HK_SWAP_R),
        (false, false, true, VK_UP) => Some(HK_SWAP_U),
        (false, false, true, VK_DOWN) => Some(HK_SWAP_D),
        (false, false, true, x) if x == b'H' as u32 => Some(HK_SWAP_L),
        (false, false, true, x) if x == b'L' as u32 => Some(HK_SWAP_R),
        (false, false, true, x) if x == b'K' as u32 => Some(HK_SWAP_U),
        (false, false, true, x) if x == b'J' as u32 => Some(HK_SWAP_D),

        // --- Applications (Super+Shift+*) ---
        (false, false, true, x) if x == b'F' as u32 => Some(HK_FILES),
        (false, false, true, x) if x == b'B' as u32 => Some(HK_BROWSER),
        (false, true, true, x) if x == b'B' as u32 => Some(HK_BROWSER_PRIVATE),
        (false, false, true, x) if x == b'T' as u32 => Some(HK_MONITOR),
        (false, false, true, x) if x == b'N' as u32 => Some(HK_NOTES),
        (false, false, true, x) if x == b'S' as u32 => Some(HK_PRINT_REGION),

        // --- AI & Clipboard ---
        (false, false, false, x) if x == b'A' as u32 => Some(HK_AI_ASK),
        (true, false, false, x) if x == b'X' as u32 => Some(HK_AI_HUB),
        (true, false, false, x) if x == b'V' as u32 => Some(HK_CLIPBOARD),
        (true, false, true, x) if x == b'V' as u32 => Some(HK_CLIPBOARD_REDACT),
        (true, true, false, x) if x == b'W' as u32 => Some(HK_CLIPBOARD_WIPE),

        // --- System Panels (Super+Ctrl+*) ---
        (true, false, false, x) if x == b'A' as u32 => Some(HK_PANEL_AUDIO),
        (true, false, false, x) if x == b'B' as u32 => Some(HK_PANEL_BLUETOOTH),
        (true, false, false, x) if x == b'N' as u32 => Some(HK_PANEL_NETWORK),
        (true, false, false, x) if x == b'D' as u32 => Some(HK_PANEL_DISPLAY),
        (true, false, false, x) if x == b'P' as u32 => Some(HK_PANEL_POWER),
        (true, false, false, x) if x == b'T' as u32 => Some(HK_PANEL_THEMES),
        (true, false, false, x) if x == b'S' as u32 => Some(HK_SECURITY_CENTER),
        (true, false, false, x) if x == b'U' as u32 => Some(HK_UPDATES),
        (true, false, false, x) if x == b'W' as u32 => Some(HK_WALLPAPER_NEXT),
        (true, false, true, x) if x == b'B' as u32 => Some(HK_BAR_TOGGLE),

        // --- Quick Actions (Super+Ctrl+Alt+*) ---
        (true, true, false, x) if x == b'S' as u32 => Some(HK_SETUP_HUB),
        (true, true, false, x) if x == b'K' as u32 => Some(HK_SECURITY_CENTER),
        (true, true, false, x) if x == b'T' as u32 => Some(HK_THEME_CYCLE),
        (true, true, false, x) if x == b'N' as u32 => Some(HK_NIGHTLIGHT_TOGGLE),
        (true, true, false, x) if x == b'P' as u32 => Some(HK_NOTIFY_DND),
        (true, true, false, x) if x == b'B' as u32 => Some(HK_RESTART_BAR),
        (true, true, false, x) if x == b'U' as u32 => Some(HK_UPDATES),

        // --- Notifications (Super+*+Comma) ---
        (false, true, false, VK_OEM_COMMA) => Some(HK_NOTIFY_CENTER),
        (true, false, true, VK_OEM_COMMA) => Some(HK_NOTIFY_DND),

        _ => None,
    }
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
    }

    #[test]
    fn matches_canonical_super_bindings() {
        assert_eq!(match_super_hotkey(VK_RETURN, false, false, false), Some(HK_TERM));
        assert_eq!(match_super_hotkey(VK_SPACE, false, false, false), Some(HK_PALETTE));
        assert_eq!(match_super_hotkey(b'W' as u32, false, false, false), Some(HK_CLOSE_W));
        assert_eq!(match_super_hotkey(b'Q' as u32, false, false, false), Some(HK_CLOSE_Q));
        assert_eq!(match_super_hotkey(b'T' as u32, false, false, false), Some(HK_FLOAT));
        assert_eq!(match_super_hotkey(b'V' as u32, false, false, false), Some(HK_FLOAT_V));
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
        assert_eq!(match_super_hotkey(b'H' as u32, false, false, false), Some(HK_FOCUS_L));
        assert_eq!(match_super_hotkey(b'J' as u32, false, false, false), Some(HK_FOCUS_D));
        assert_eq!(match_super_hotkey(b'K' as u32, false, false, false), Some(HK_FOCUS_U));
        assert_eq!(match_super_hotkey(VK_RIGHT, false, false, false), Some(HK_FOCUS_AR));
        assert_eq!(match_super_hotkey(b'H' as u32, true, false, false), Some(HK_SWAP_L));
        assert_eq!(match_super_hotkey(b'L' as u32, true, false, false), Some(HK_SWAP_R));
        for ws in 1..=9 {
            let vk = b'0' as u32 + ws as u32;
            assert_eq!(match_super_hotkey(vk, false, false, false), Some(HK_WS_BASE + ws));
            assert_eq!(match_super_hotkey(vk, true, false, false), Some(HK_MOVE_WS_BASE + ws));
            assert_eq!(match_super_hotkey(vk, false, false, true), Some(HK_DOCK_SLOT_BASE + ws));
        }
    }
}
