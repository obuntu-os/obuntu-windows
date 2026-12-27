//! Named-pipe JSON IPC protocol between `obuntu-win-wm`, `obuntu-win-shell`, and `obuntu-win`.

use crate::layout::LayoutMode;
use serde::{Deserialize, Serialize};

pub const WM_PIPE_NAME: &str = r"\\.\pipe\obuntu-win-wm";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceInfo {
    pub id: u8,
    pub active: bool,
    pub window_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub title: String,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub class_name: String,
    pub workspace: u8,
    pub focused: bool,
    #[serde(default)]
    pub minimized: bool,
    #[serde(default)]
    pub floating: bool,
    #[serde(default)]
    pub fullscreen: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub x: i32,
    #[serde(default)]
    pub y: i32,
    #[serde(default)]
    pub width: i32,
    #[serde(default)]
    pub height: i32,
    #[serde(default)]
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WmStateSnapshot {
    pub active_workspace: u8,
    pub layout: LayoutMode,
    pub focused_title: String,
    pub focused_hwnd: u64,
    pub managed_count: usize,
    pub theme_id: String,
    pub workspaces: Vec<WorkspaceInfo>,
    #[serde(default)]
    pub windows: Vec<WindowInfo>,
    /// `true` when this WM signals [`WM_STATE_EVENT_NAME`] on every change, so clients can wait on
    /// the event instead of polling `get_state`.
    #[serde(default)]
    pub push: bool,
}

/// Auto-reset event the WM signals whenever `get_state` would return something new. It carries no
/// data: a waiter only learns that it should ask again over the (ACL-protected) pipe.
pub const WM_STATE_EVENT_NAME: &str = "Local\\ObuntuWmStateChanged";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WmCommand {
    GetState,
    FocusWorkspace { workspace: u8 },
    FocusPreviousWorkspace,
    SwitchWorkspaceRelative { delta: i8 },
    FocusWindow { hwnd: u64 },
    BringToTop { hwnd: Option<u64> },
    MoveWindowToWorkspace {
        hwnd: Option<u64>,
        workspace: u8,
        #[serde(default)]
        silent: bool,
    },
    MinimizeWindow { hwnd: Option<u64> },
    RestoreLastMinimized,
    RestoreAllMinimized,
    ToggleFullscreen,
    CloseActive,
    CloseWindow { hwnd: u64 },
    CycleLayout,
    SetLayout { mode: LayoutMode },
    ToggleFloating,
    TogglePin { hwnd: Option<u64> },
    FloatPin { hwnd: Option<u64> },
    SnapWindow { hwnd: Option<u64>, zone: String },
    MoveFocus { direction: String },
    SwapWindow { direction: String },
    MoveWindowToMonitor { hwnd: Option<u64>, direction: String },
    CycleNext {
        #[serde(default)]
        reverse: bool,
    },
    ResizeActive { dx: i32, dy: i32 },
    ToggleSplit,
    ToggleGaps,
    ToggleAspectCenter,
    ToggleScratchpad,
    SendToScratchpad { hwnd: Option<u64> },
    /// Temporarily pauses global hotkey interception while `ShortcutsPanel.qml` records new keys.
    SetKeyCapture { enabled: bool, timeout_secs: u32 },
    ReloadConfig,
    ReloadTheme { theme_id: String },
    ToggleShowDesktop,
    /// Zero-drop binary hot-swap reload: persists workspaces to `wm-hotreload.json` and exits with code 43.
    HotReload,
    Exit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WmResponse {
    Ok {
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<WmStateSnapshot>,
    },
    Error {
        message: String,
    },
}

pub fn encode_line<T: Serialize>(msg: &T) -> Result<String, String> {
    let mut s = serde_json::to_string(msg).map_err(|e| format!("ipc encode: {e}"))?;
    s.push('\n');
    Ok(s)
}

pub fn decode_line<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, String> {
    serde_json::from_str(line.trim()).map_err(|e| format!("ipc decode: {e}"))
}
