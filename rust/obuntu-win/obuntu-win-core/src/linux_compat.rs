//! Native Zero-VM Obuntu / `.deb` Compatibility Core for Obuntu for Windows.
//!
//! Runs completely WITHOUT WSL2 / Hyper-V / `vmmemWSL` VM overhead:
//! - Pure-Rust GNU `ar` archive parser for real `.deb` packages
//!   (`!<arch>\n` -> `debian-binary`, `control.tar.*`, `data.tar.*`)
//! - Debian `control` metadata parser & `/var/lib/dpkg/status` database manager
//! - ELF (`\x7fELF`) vs script (`#!`) binary classifier
//! - 40+ Obuntu package -> native Win32/POSIX zero-VM bridge (`apt install`)
//! - 37 identical Obuntu command shims (`obuntu`, `bash`, `sh`, `apt`, `dpkg`, `sudo`,
//!   `systemctl`, `journalctl`, `ls`, `grep`, `free`, `df`, `uname`, `obuntu-*`, `flea`)

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// Strictly validates a `.deb` `ar` archive member filename (`control.tar.*`, `data.tar.*`)
/// against path traversal, drive prefixes, colons, or separators before writing to disk.
pub fn validate_safe_deb_member(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains("..")
    {
        return Err(format!("unsafe .deb archive member name rejected: '{name}'"));
    }
    Ok(())
}

/// Strictly validates a `tar` entry path inside a `.deb` archive before extraction to `rootfs`.
/// Blocks `..` traversal, absolute/UNC paths, Windows drive letters, NTFS Alternate Data Streams,
/// NUL bytes, and reserved DOS device names.
pub fn validate_safe_archive_entry(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0') || trimmed.contains(':') {
        return Err(format!("unsafe archive entry rejected (nul/colon): '{trimmed}'"));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!("unsafe absolute archive entry rejected: '{trimmed}'"));
    }
    let norm = trimmed.replace('\\', "/");
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("path traversal entry rejected: '{trimmed}'"));
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return Err(format!("reserved Windows device name rejected: '{trimmed}'"));
        }
    }
    Ok(())
}

/// Canonical Obuntu unified command menu (`obuntu-menu.json`) embedded verbatim from `obuntu-os/obuntu`.
pub const EMBEDDED_OBUNTU_MENU_JSON: &str =
    include_str!("../../../../upstream/menu/obuntu-menu.json");

/// Renders the Obuntu unified command menu (`obuntu-menu.json`) enriched with native Windows Tools
/// (Control Panel, Windows Defender Firewall, Windows Settings, Device Manager, Task Manager, Services, etc.)
/// so users keep full access to Windows administration inside the unmodified Obuntu QML `MenuOverlay.qml`.
pub fn render_windows_obuntu_menu_json() -> String {
    let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(EMBEDDED_OBUNTU_MENU_JSON) else {
        return EMBEDDED_OBUNTU_MENU_JSON.to_string();
    };
    if let Some(aliases) = doc.get_mut("aliases").and_then(|v| v.as_object_mut()) {
        aliases.insert("windows".into(), serde_json::json!("windows.tools"));
        aliases.insert("control".into(), serde_json::json!("windows.tools"));
        aliases.insert("firewall".into(), serde_json::json!("windows.tools"));
    }
    if let Some(menus) = doc.get_mut("menus").and_then(|v| v.as_object_mut()) {
        menus.insert(
            "windows.tools".into(),
            serde_json::json!({
                "title": "Windows Tools",
                "parent": "system.menu",
                "items": [
                    { "id": "win_control",  "icon": "󰒓", "label": "Control Panel",              "action": "obuntu-win-tool control" },
                    { "id": "win_fw_adv",   "icon": "󰒃", "label": "Windows Defender Firewall",  "action": "obuntu-win-tool firewall" },
                    { "id": "win_fw_cpl",   "icon": "󰒃", "label": "Firewall Settings (Control Panel)", "action": "obuntu-win-tool firewall-cpl" },
                    { "id": "win_settings", "icon": "󰒓", "label": "Windows Settings",           "action": "obuntu-win-tool settings" },
                    { "id": "win_security", "icon": "󰒃", "label": "Windows Security",           "action": "obuntu-win-tool security" },
                    { "id": "win_taskmgr",  "icon": "󰍛", "label": "Task Manager",               "action": "obuntu-win-tool taskmgr" },
                    { "id": "win_devmgmt",  "icon": "󰍹", "label": "Device Manager",             "action": "obuntu-win-tool devmgmt" },
                    { "id": "win_services", "icon": "󰒋", "label": "Services",                   "action": "obuntu-win-tool services" },
                    { "id": "win_ncpa",     "icon": "󰖩", "label": "Network Connections",        "action": "obuntu-win-tool ncpa" },
                    { "id": "win_diskmgmt", "icon": "󰋊", "label": "Disk Management",            "action": "obuntu-win-tool diskmgmt" },
                    { "id": "win_appwiz",   "icon": "󰏓", "label": "Programs and Features",      "action": "obuntu-win-tool appwiz" },
                    { "id": "win_mmsys",    "icon": "󰕾", "label": "Sound Control Panel",        "action": "obuntu-win-tool mmsys" },
                    { "id": "win_sysdm",    "icon": "󰍹", "label": "System Properties",          "action": "obuntu-win-tool sysdm" },
                    { "id": "win_eventvwr", "icon": "󰈙", "label": "Event Viewer",               "action": "obuntu-win-tool eventvwr" },
                    { "id": "win_regedit",  "icon": "󰌋", "label": "Registry Editor",            "action": "obuntu-win-tool regedit" },
                    { "id": "win_update",   "icon": "󰚰", "label": "Windows Update",             "action": "obuntu-win-tool update" }
                ]
            }),
        );
        if let Some(items) = menus
            .get_mut("system.menu")
            .and_then(|m| m.get_mut("items"))
            .and_then(|v| v.as_array_mut())
        {
            if !items.iter().any(|it| it.get("id").and_then(|v| v.as_str()) == Some("windows_tools")) {
                items.insert(
                    0,
                    serde_json::json!({
                        "id": "windows_tools",
                        "icon": "󰖳",
                        "label": "Windows tools (Control Panel, Firewall, Settings)",
                        "submenu": "windows.tools"
                    }),
                );
            }
        }
    }
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| EMBEDDED_OBUNTU_MENU_JSON.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArEntry {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebControl {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub maintainer: String,
    pub depends: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledDeb {
    pub control: DebControl,
    pub installed_files: Vec<String>,
    pub shims: Vec<String>,
    pub elf_binaries: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UbuntuPkgBridge {
    pub ubuntu_name: &'static str,
    pub winget_id: &'static str,
    pub exe_name: &'static str,
    pub description: &'static str,
}

/// Curated Ubuntu -> Native zero-VM Win32/POSIX bridge so `apt install <pkg>` works
/// natively at full NTFS speed with 0 MB WSL2 RAM overhead.
pub const UBUNTU_PACKAGE_BRIDGE: &[UbuntuPkgBridge] = &[
    UbuntuPkgBridge { ubuntu_name: "git", winget_id: "Git.Git", exe_name: "git.exe", description: "Git + native POSIX bash/sh/awk/sed/grep/tar userland" },
    UbuntuPkgBridge { ubuntu_name: "ripgrep", winget_id: "BurntSushi.ripgrep.MSVC", exe_name: "rg.exe", description: "Fast recursive search (rg)" },
    UbuntuPkgBridge { ubuntu_name: "fd-find", winget_id: "sharkdp.fd", exe_name: "fd.exe", description: "Fast file finder (fd)" },
    UbuntuPkgBridge { ubuntu_name: "jq", winget_id: "jqlang.jq", exe_name: "jq.exe", description: "Command-line JSON processor" },
    UbuntuPkgBridge { ubuntu_name: "fzf", winget_id: "junegunn.fzf", exe_name: "fzf.exe", description: "Command-line fuzzy finder" },
    UbuntuPkgBridge { ubuntu_name: "bat", winget_id: "sharkdp.bat", exe_name: "bat.exe", description: "cat clone with syntax highlighting" },
    UbuntuPkgBridge { ubuntu_name: "eza", winget_id: "eza-community.eza", exe_name: "eza.exe", description: "Modern ls replacement" },
    UbuntuPkgBridge { ubuntu_name: "zoxide", winget_id: "ajeetdsouza.zoxide", exe_name: "zoxide.exe", description: "Smarter cd command" },
    UbuntuPkgBridge { ubuntu_name: "neovim", winget_id: "Neovim.Neovim", exe_name: "nvim.exe", description: "Hyperextensible Vim-based editor" },
    UbuntuPkgBridge { ubuntu_name: "vim", winget_id: "vim.vim", exe_name: "vim.exe", description: "Vi IMproved editor" },
    UbuntuPkgBridge { ubuntu_name: "nano", winget_id: "GNU.Nano", exe_name: "nano.exe", description: "GNU nano terminal editor" },
    UbuntuPkgBridge { ubuntu_name: "busybox", winget_id: "frippery.busybox", exe_name: "busybox.exe", description: "Single-binary POSIX UNIX coreutils (sh/ash/awk/sed/grep/find/xargs)" },
    UbuntuPkgBridge { ubuntu_name: "python3", winget_id: "Python.Python.3.13", exe_name: "python.exe", description: "Python 3 runtime" },
    UbuntuPkgBridge { ubuntu_name: "nodejs", winget_id: "OpenJS.NodeJS.LTS", exe_name: "node.exe", description: "Node.js LTS runtime" },
    UbuntuPkgBridge { ubuntu_name: "golang", winget_id: "GoLang.Go", exe_name: "go.exe", description: "Go compiler toolchain" },
    UbuntuPkgBridge { ubuntu_name: "rustc", winget_id: "Rustlang.Rustup", exe_name: "rustc.exe", description: "Rust compiler toolchain" },
    UbuntuPkgBridge { ubuntu_name: "cmake", winget_id: "Kitware.CMake", exe_name: "cmake.exe", description: "Cross-platform build system" },
    UbuntuPkgBridge { ubuntu_name: "make", winget_id: "GnuWin32.Make", exe_name: "make.exe", description: "GNU Make" },
    UbuntuPkgBridge { ubuntu_name: "curl", winget_id: "cURL.cURL", exe_name: "curl.exe", description: "Command-line HTTP transfer tool" },
    UbuntuPkgBridge { ubuntu_name: "wget", winget_id: "JernejSimoncic.Wget", exe_name: "wget.exe", description: "GNU Wget downloader" },
    UbuntuPkgBridge { ubuntu_name: "sqlite3", winget_id: "SQLite.SQLite", exe_name: "sqlite3.exe", description: "SQLite CLI" },
    UbuntuPkgBridge { ubuntu_name: "ffmpeg", winget_id: "Gyan.FFmpeg", exe_name: "ffmpeg.exe", description: "Audio/video Swiss Army knife" },
    UbuntuPkgBridge { ubuntu_name: "p7zip-full", winget_id: "7zip.7zip", exe_name: "7z.exe", description: "7-Zip archiver" },
    UbuntuPkgBridge { ubuntu_name: "gh", winget_id: "GitHub.cli", exe_name: "gh.exe", description: "GitHub CLI" },
    UbuntuPkgBridge { ubuntu_name: "btop", winget_id: "aristocratos.btop4win", exe_name: "btop4win.exe", description: "Resource monitor (btop)" },
    UbuntuPkgBridge { ubuntu_name: "htop", winget_id: "aristocratos.btop4win", exe_name: "btop4win.exe", description: "Interactive process viewer (native btop4win)" },
    UbuntuPkgBridge { ubuntu_name: "yazi", winget_id: "sxyazi.yazi", exe_name: "yazi.exe", description: "Blazing-fast terminal file manager" },
    UbuntuPkgBridge { ubuntu_name: "tailscale", winget_id: "tailscale.tailscale", exe_name: "tailscale.exe", description: "Tailscale mesh VPN" },
    UbuntuPkgBridge { ubuntu_name: "ollama", winget_id: "Ollama.Ollama", exe_name: "ollama.exe", description: "Local LLM runtime" },
    UbuntuPkgBridge { ubuntu_name: "zen-browser", winget_id: "Zen-Team.Zen-Browser", exe_name: "zen.exe", description: "Zen Browser" },
    UbuntuPkgBridge { ubuntu_name: "firefox", winget_id: "Mozilla.Firefox", exe_name: "firefox.exe", description: "Mozilla Firefox" },
    UbuntuPkgBridge { ubuntu_name: "brave-browser", winget_id: "Brave.Brave", exe_name: "brave.exe", description: "Brave Browser" },
    UbuntuPkgBridge { ubuntu_name: "chromium", winget_id: "eloston.ungoogled-chromium", exe_name: "chrome.exe", description: "Ungoogled Chromium" },
    UbuntuPkgBridge { ubuntu_name: "msys2", winget_id: "MSYS2.MSYS2", exe_name: "bash.exe", description: "Zero-VM native POSIX/GNU userland & pacman" },
    UbuntuPkgBridge { ubuntu_name: "qemu", winget_id: "SoftwareFreedomConservancy.QEMU", exe_name: "qemu-system-x86_64.exe", description: "On-demand lightweight Linux micro-VM (zero WSL2 bloat)" },
];

pub fn lookup_ubuntu_pkg(name: &str) -> Option<&'static UbuntuPkgBridge> {
    let n = name.trim().to_ascii_lowercase();
    UBUNTU_PACKAGE_BRIDGE.iter().find(|p| p.ubuntu_name == n)
}

pub fn search_ubuntu_pkgs(query: &str) -> Vec<&'static UbuntuPkgBridge> {
    let q = query.trim().to_ascii_lowercase();
    UBUNTU_PACKAGE_BRIDGE
        .iter()
        .filter(|p| {
            q.is_empty()
                || p.ubuntu_name.contains(&q)
                || p.description.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

/// Parses a standard GNU `ar` archive (used by every Debian/Ubuntu `.deb` package).
pub fn parse_ar_archive(bytes: &[u8]) -> Result<Vec<ArEntry>, String> {
    if bytes.len() < 8 || &bytes[0..8] != AR_MAGIC {
        return Err("not a valid .deb / GNU ar archive (missing !<arch>\\n header)".into());
    }
    let mut pos = 8usize;
    let mut entries = Vec::new();
    while pos + 60 <= bytes.len() {
        let hdr = &bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return Err(format!("corrupt ar member header at byte {pos}"));
        }
        let raw_name = std::str::from_utf8(&hdr[0..16])
            .map_err(|_| "invalid UTF-8 ar member name")?
            .trim()
            .trim_end_matches('/');
        let size_str = std::str::from_utf8(&hdr[48..58])
            .map_err(|_| "invalid UTF-8 ar member size")?
            .trim();
        let size: usize = size_str
            .parse()
            .map_err(|_| format!("invalid ar member size '{size_str}'"))?;
        let data_start = pos + 60;
        let data_end = data_start
            .checked_add(size)
            .ok_or("ar member size overflow")?;
        if data_end > bytes.len() {
            return Err(format!("truncated ar member '{raw_name}'"));
        }
        entries.push(ArEntry {
            name: raw_name.to_string(),
            data: bytes[data_start..data_end].to_vec(),
        });
        pos = data_end + (size % 2); // ar aligns members on 2-byte boundaries
    }
    Ok(entries)
}

/// Builds a valid GNU `ar` archive in memory (used for `.deb` verification & self-tests).
pub fn build_ar_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(AR_MAGIC);
    for (name, data) in members {
        let mut hdr = [b' '; 60];
        let nb = name.as_bytes();
        let nlen = nb.len().min(16);
        hdr[..nlen].copy_from_slice(&nb[..nlen]);
        hdr[16..28].copy_from_slice(b"0           ");
        hdr[28..34].copy_from_slice(b"0     ");
        hdr[34..40].copy_from_slice(b"0     ");
        hdr[40..48].copy_from_slice(b"100644  ");
        let sz = format!("{:<10}", data.len());
        hdr[48..58].copy_from_slice(&sz.as_bytes()[..10]);
        hdr[58..60].copy_from_slice(b"`\n");
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// Parses Debian `DEBIAN/control` key-value fields.
pub fn parse_deb_control(raw: &str) -> DebControl {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut last_key = String::new();
    for line in raw.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if !last_key.is_empty() {
                if let Some(v) = map.get_mut(&last_key) {
                    v.push('\n');
                    v.push_str(line.trim());
                }
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            map.insert(key.clone(), v.trim().to_string());
            last_key = key;
        }
    }
    DebControl {
        package: map.remove("package").unwrap_or_else(|| "unknown".into()),
        version: map.remove("version").unwrap_or_else(|| "0.0.0".into()),
        architecture: map.remove("architecture").unwrap_or_else(|| "all".into()),
        maintainer: map.remove("maintainer").unwrap_or_default(),
        depends: map.remove("depends").unwrap_or_default(),
        description: map.remove("description").unwrap_or_default(),
    }
}

/// Returns true if `bytes` begins with the Linux ELF magic (`\x7fELF`).
pub fn is_elf_binary(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF"
}

/// Detects the interpreter from a `#!` shebang line (e.g. `python3`, `node`, `sh`, `bash`).
pub fn detect_shebang_interpreter(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 3 || &bytes[0..2] != b"#!" {
        return None;
    }
    let first = std::str::from_utf8(&bytes[2..bytes.len().min(128)])
        .ok()?
        .lines()
        .next()?
        .trim();
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    let cmd = if parts[0].ends_with("/env") && parts.len() >= 2 {
        parts[1]
    } else {
        parts[0].rsplit('/').next().unwrap_or(parts[0])
    };
    Some(cmd.to_string())
}

pub fn default_rootfs_dir() -> PathBuf {
    crate::theme::default_state_root().join("rootfs")
}

pub fn default_linux_bin_dir() -> PathBuf {
    crate::theme::default_state_root().join("linux-bin")
}

pub fn load_dpkg_db(rootfs: &Path) -> BTreeMap<String, InstalledDeb> {
    let p = rootfs.join("var/lib/dpkg/obuntu-status.json");
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_dpkg_db(rootfs: &Path, db: &BTreeMap<String, InstalledDeb>) -> Result<(), String> {
    let dpkg_dir = rootfs.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg_dir).map_err(|e| format!("mkdir dpkg: {e}"))?;
    let json = serde_json::to_string_pretty(db).map_err(|e| e.to_string())?;
    std::fs::write(dpkg_dir.join("obuntu-status.json"), json).map_err(|e| e.to_string())?;

    // Also emit standard Debian `/var/lib/dpkg/status` stanza format for full tool compatibility!
    let mut status_txt = String::new();
    for pkg in db.values() {
        let c = &pkg.control;
        status_txt.push_str(&format!(
            "Package: {}\nStatus: install ok installed\nArchitecture: {}\nVersion: {}\nMaintainer: {}\nDepends: {}\nDescription: {}\n\n",
            c.package, c.architecture, c.version, c.maintainer, c.depends, c.description
        ));
    }
    std::fs::write(dpkg_dir.join("status"), status_txt).map_err(|e| e.to_string())
}

/// All standard Obuntu command shims placed in `%LOCALAPPDATA%\Obuntu\linux-bin\`
/// so Obuntu works natively on Windows with zero VM / WSL2 overhead!
pub const NATIVE_LINUX_SHIMS: &[(&str, &str)] = &[
    ("obuntu", "obuntu"),
    ("bash", "bash"),
    ("sh", "sh"),
    ("apt", "apt"),
    ("apt-get", "apt"),
    ("dpkg", "dpkg"),
    ("sudo", "sudo"),
    ("systemctl", "systemctl"),
    ("journalctl", "journalctl"),
    ("uname", "uname"),
    ("free", "free"),
    ("df", "df"),
    ("uptime", "uptime"),
    ("which", "which"),
    ("ls", "ls"),
    ("ll", "ll"),
    ("la", "la"),
    ("cat", "cat"),
    ("head", "head"),
    ("tail", "tail"),
    ("grep", "grep"),
    ("find", "find"),
    ("touch", "touch"),
    ("pwd", "pwd"),
    ("ps", "ps"),
    ("kill", "kill"),
    ("obuntu-doctor", "obuntu-doctor"),
    ("obuntu-diagnose", "obuntu-diagnose"),
    ("obuntu-open", "obuntu-open"),
    ("obuntu-theme", "obuntu-theme"),
    ("obuntu-mcp", "obuntu-mcp"),
    ("obuntu-computer", "obuntu-computer"),
    ("obuntu-plugin", "obuntu-plugin"),
    ("obuntu-scaffold", "obuntu-scaffold"),
    ("obuntu-capture", "obuntu-capture"),
    ("flea", "flea"),
    ("obuntu-notes", "obuntu-notes"),
    ("obuntu-security", "obuntu-security"),
    ("quickshell", "quickshell"),
    ("qs", "qs"),
    ("hyprctl", "hyprctl"),
    ("wl-copy", "wl-copy"),
    ("wl-paste", "wl-paste"),
    ("xdg-open", "xdg-open"),
    ("obuntu-launch", "obuntu-launch"),
    ("wpctl", "wpctl"),
    ("brightnessctl", "brightnessctl"),
    ("nmcli", "nmcli"),
    ("notify-send", "notify-send"),
    ("obuntu-osd", "obuntu-osd"),
    ("obuntu-secureboot", "obuntu-secureboot"),
    ("obuntu-malware", "obuntu-malware"),
    ("obuntu-netinfo", "obuntu-netinfo"),
    ("obuntu-network", "obuntu-network"),
    ("obuntu-vpn", "obuntu-vpn"),
    ("obuntu-tailscale", "obuntu-tailscale"),
    ("obuntu-notify-ctl", "obuntu-notify-ctl"),
    ("obuntu-display", "obuntu-display"),
    ("obuntu-window", "obuntu-window"),
    ("obuntu-dock", "obuntu-dock"),
    ("obuntu-theme-set", "obuntu-theme-set"),
    ("obuntu-mem", "obuntu-mem"),
    ("pkill", "pkill"),
    ("obuntu-menu", "obuntu-menu"),
    ("obuntu-cooling", "obuntu-cooling"),
    ("obuntu-wallpaper", "obuntu-wallpaper"),
    ("obuntu-bar", "obuntu-bar"),
    ("obuntu-titlebars", "obuntu-titlebars"),
    ("obuntu-font", "obuntu-font"),
    ("obuntu-expose", "obuntu-expose"),
    ("obuntu-app", "obuntu-app"),
    ("cliphist", "cliphist"),
    ("pactl", "pactl"),
    ("powerprofilesctl", "powerprofilesctl"),
    ("obuntu-ai", "obuntu-ai"),
    ("obuntu-ai-usage", "obuntu-ai-usage"),
    ("obuntu-ai-setup", "obuntu-ai-setup"),
    ("obuntu-ai-accounts", "obuntu-ai-accounts"),
    ("obuntu-ai-signin", "obuntu-ai-signin"),
    ("obuntu-ai-studio", "obuntu-ai-studio"),
    ("obuntu-agent-layer", "obuntu-agent-layer"),
    ("obuntu-setup", "obuntu-setup"),
    ("obuntu-quick-actions", "obuntu-quick-actions"),
    ("obuntu-awake", "obuntu-awake"),
    ("obuntu-toggle", "obuntu-toggle"),
    ("obuntu-clipboard", "obuntu-clipboard"),
    ("obuntu-hotkeys", "obuntu-hotkeys"),
    ("obuntu-icons", "obuntu-icons"),
    ("obuntu-heavy", "obuntu-heavy"),
    ("obuntu-computer-esc", "obuntu-computer-esc"),
    ("obuntu-default-apps", "obuntu-default-apps"),
    ("obuntu-lockwatch", "obuntu-lockwatch"),
    ("obuntu-restart", "obuntu-restart"),
    ("obuntu-power", "obuntu-power"),
    ("obuntu-update", "obuntu-update"),
    ("obuntu-diag", "obuntu-diag"),
    ("obuntu-zoom", "obuntu-zoom"),
    ("obuntu-dictate", "obuntu-dictate"),
    ("obuntu-voice", "obuntu-voice"),
    ("obuntu-voice-models", "obuntu-voice-models"),
    ("obuntu-voice-profiles", "obuntu-voice-profiles"),
    ("obuntu-phone", "obuntu-phone"),
    ("obuntu-share-picker", "obuntu-share-picker"),
    ("obuntu-mic-level", "obuntu-mic-level"),
    ("obuntu-spacedock", "obuntu-spacedock"),
    ("obuntu-winapp", "obuntu-winapp"),
    ("obuntu-desktop", "obuntu-desktop"),
    ("obuntu-appgrid", "obuntu-appgrid"),
    ("obuntu-enterprise", "obuntu-enterprise"),
    ("obuntu-form", "obuntu-form"),
    ("obuntu-project", "obuntu-project"),
    ("obuntu-remote", "obuntu-remote"),
    ("obuntu-trivy", "obuntu-trivy"),
    ("obuntu-pkg", "obuntu-pkg"),
    ("obuntu-install-item", "obuntu-install-item"),
    ("obuntu-apps-setup", "obuntu-apps-setup"),
    ("obuntu-deb-install", "obuntu-deb-install"),
    ("obuntu-webapp", "obuntu-webapp"),
    ("obuntu-win-tool", "obuntu-win-tool"),
    ("hyprlock", "hyprlock"),
];
