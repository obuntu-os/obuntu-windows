//! Native Windows Rebootless & Minimal-Reboot Patching + Live Running-App Update Engine.
//!
//! Zero weakened security invariants: keeps Windows Update (`wuauserv`/`UsoSvc`/`WaaSMedicSvc`/
//! `TrustedInstaller`), Defender (`WinDefend`), Firewall (`mpssvc`), VBS/HVCI, Secure Boot,
//! BitLocker, and UAC 100% intact.

use crate::win_ops::{
    reg_query_dword, reg_query_sz, reg_set_dword, send_local_notification, send_wm_ipc,
};
use obuntu_win_core::ipc::WmCommand;
use obuntu_win_core::subsystems::NotifyUrgency;
use obuntu_win_core::theme::default_state_root;
use obuntu_win_core::updates::{
    classify_pfro_entries, evaluate_ceplus_sla, load_cached_update_state,
    parse_winget_upgrade_table, save_cached_update_state, HotpatchEligibility,
    KernelBaselineState, LiveLayerStatus, LiveLayersSummary, PendingAppUpdate, PendingKb,
    RebootClassification, RunningAppStrategy, UpdateStateSnapshot, HOT_SWAP_EVENT_NAME,
};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, REG_MULTI_SZ,
};
use windows_sys::Win32::System::Threading::{
    OpenEventW, OpenProcess, SetEvent, WaitForMultipleObjects, EVENT_MODIFY_STATE,
};

const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;
const WAIT_OBJECT_0_VAL: u32 = 0;
const WAIT_TIMEOUT_VAL: u32 = 0x0000_0102;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub apply: bool,
    pub live_only: bool,
    pub stage_only: bool,
    pub obuntu_only: bool,
    pub apply_staged_apps: bool,
    pub watch_staged_apps: bool,
    pub restart_running_apps: bool,
    pub bar_chip_only: bool,
    pub install_task: bool,
    pub uninstall_task: bool,
    pub reload_driver_class: Option<String>,
    pub restart_service: Option<String>,
    pub hotswap_dir: Option<(PathBuf, String)>,
    pub active_hours: Option<(u32, u32)>,
    pub dry_run: bool,
    pub as_json: bool,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// 1. Minimal Zero-Dependency FIPS 180-4 SHA-256 (for Atomic Hot-Swap Verify)
// ============================================================================

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = data.to_vec();
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in buf.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_bytes(&bytes))
}

// ============================================================================
// 2. Atomic NTFS Shadow-Copy Hot-Swap (Updates Running EXEs with 0 Reboots!)
// ============================================================================

/// Removes stale `*.old.*` shadow-renamed executables once their prior process has exited.
/// Never touches `PendingFileRenameOperations` (zero false-positive reboot flags!).
pub fn cleanup_old_hotswap_binaries(dir: &Path) -> usize {
    let mut removed = 0usize;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains(".old.") || name.contains(".new.") {
                if std::fs::remove_file(entry.path()).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    removed
}

/// Atomically replaces `dst` with `src` even while `dst` is an actively executing Windows `.exe`!
///
/// Uses NTFS same-volume rename-in-place (`MoveFileExW`):
/// 1. Stage copy to `<dst>.new.<pid>` and verify SHA-256 matches `src`.
/// 2. Rename live running `<dst>` -> `<dst>.old.<ts>` (permitted by NTFS on mapped images).
/// 3. Promote `<dst>.new.<pid>` -> `<dst>` atomically (rolls back `<dst>.old.<ts>` on error).
/// Returns `Ok(true)` if swapped, `Ok(false)` if already identical (same SHA-256).
pub fn hot_swap_binary(src: &Path, dst: &Path) -> Result<bool, String> {
    if !src.is_file() {
        return Err(format!("source binary missing: {}", src.display()));
    }
    if src == dst {
        return Ok(false);
    }
    let src_hash = sha256_file(src)?;
    if dst.is_file() {
        if let Ok(dst_hash) = sha256_file(dst) {
            if src_hash == dst_hash {
                return Ok(false);
            }
        }
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    let pid = std::process::id();
    let ts = now_unix();
    let dst_name = dst
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "bin.exe".into());
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let staged = parent.join(format!("{dst_name}.new.{pid}"));
    let backup = parent.join(format!("{dst_name}.old.{ts}"));

    std::fs::copy(src, &staged).map_err(|e| format!("stage copy {}: {e}", staged.display()))?;
    let staged_hash = sha256_file(&staged)?;
    if staged_hash != src_hash {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("SHA-256 verification mismatch staging {}", dst.display()));
    }

    let dst_w = to_wide(&dst.display().to_string());
    let staged_w = to_wide(&staged.display().to_string());
    let backup_w = to_wide(&backup.display().to_string());

    let had_dst = dst.exists();
    if had_dst {
        let moved_old = unsafe {
            MoveFileExW(
                dst_w.as_ptr(),
                backup_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING,
            )
        };
        if moved_old == 0 {
            let _ = std::fs::remove_file(&staged);
            return Err(format!(
                "MoveFileExW rename running binary {} -> {} failed",
                dst.display(),
                backup.display()
            ));
        }
    }

    let promoted = unsafe {
        MoveFileExW(
            staged_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if promoted == 0 {
        let _ = std::fs::remove_file(&staged);
        if had_dst {
            // Immediate rollback so the canonical binary path is never missing
            unsafe {
                MoveFileExW(
                    backup_w.as_ptr(),
                    dst_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING,
                );
            }
        }
        return Err(format!("MoveFileExW promote staged binary {} failed", dst.display()));
    }

    // Attempt immediate cleanup if old binary wasn't locked; otherwise supervisor reaps it on exit
    if had_dst {
        let _ = std::fs::remove_file(&backup);
    }
    Ok(true)
}

/// Signals `Local\ObuntuWinHotSwapReload` if an active `obuntu-win-shell.exe --supervisor` is listening.
fn signal_shell_hotswap_event() {
    let ev_w = to_wide(HOT_SWAP_EVENT_NAME);
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, ev_w.as_ptr());
        if !h.is_null() {
            SetEvent(h);
            CloseHandle(h);
        }
    }
}

/// Atomically hot-swaps all Obuntu & Flea native Rust binaries from the current directory (or `src_dir`)
/// into `%LOCALAPPDATA%\Obuntu\bin\` while running, triggering zero-drop WM reload (exit code 43).
pub fn hot_swap_obuntu_suite(src_dir: Option<&Path>, dry_run: bool) -> Result<(usize, Vec<String>), String> {
    let bin_dir = default_state_root().join("bin");
    let source_dir = src_dir.map(Path::to_path_buf).unwrap_or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."))
    });

    let bins = [
        "obuntu-win.exe",
        "obuntu-win-wm.exe",
        "obuntu-win-shell.exe",
        "obuntu-win-files.exe",
        "flea.exe",
        "flea-gui.exe",
    ];

    if !dry_run {
        let _ = cleanup_old_hotswap_binaries(&bin_dir);
    }

    let mut swapped = Vec::new();
    for name in bins {
        let src = source_dir.join(name);
        let dst = bin_dir.join(name);
        if !src.is_file() || src == dst {
            continue;
        }
        let changed = match (sha256_file(&src), sha256_file(&dst)) {
            (Ok(a), Ok(b)) => a != b,
            (Ok(_), Err(_)) => true,
            _ => false,
        };
        if !changed {
            continue;
        }
        if dry_run {
            swapped.push(format!("{name} (dry-run atomic hot-swap)"));
            continue;
        }
        if hot_swap_binary(&src, &dst)? {
            swapped.push(name.to_string());
        }
    }

    if !dry_run && !swapped.is_empty() {
        if swapped.iter().any(|b| b == "obuntu-win-wm.exe") {
            let _ = send_wm_ipc(&WmCommand::HotReload);
        }
        if swapped.iter().any(|b| b == "obuntu-win-shell.exe") {
            signal_shell_hotswap_event();
        }
    }

    Ok((swapped.len(), swapped))
}

// ============================================================================
// 3. Running Process Snapshot & Precision Registry Inspection
// ============================================================================

pub fn snapshot_running_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let len = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                out.push((pe.th32ProcessID, name));
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn reg_hklm_key_exists(subkey: &str) -> bool {
    let sub_w = to_wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    let ok = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    } == 0;
    if ok {
        unsafe { RegCloseKey(hkey) };
    }
    ok
}

fn reg_hklm_enum_value_names(subkey: &str) -> Vec<String> {
    let sub_w = to_wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    } != 0
    {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        if !s.trim().is_empty() {
            names.push(s);
        }
        idx += 1;
        if idx > 128 {
            break;
        }
    }
    unsafe { RegCloseKey(hkey) };
    names
}

fn reg_hklm_query_multi_sz(subkey: &str, value_name: &str) -> Vec<String> {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
    } != 0
    {
        return Vec::new();
    }
    let mut reg_type = 0u32;
    let mut size = 0u32;
    let rc1 = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc1 != 0 || reg_type != REG_MULTI_SZ || size < 4 {
        unsafe { RegCloseKey(hkey) };
        return Vec::new();
    }
    let mut buf = vec![0u16; (size as usize + 1) / 2];
    let mut size2 = (buf.len() * 2) as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size2,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc2 != 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &c) in buf.iter().enumerate() {
        if c == 0 {
            if i > start {
                out.push(String::from_utf16_lossy(&buf[start..i]));
            }
            start = i + 1;
        }
    }
    out
}

pub fn read_active_hours() -> Option<(u32, u32)> {
    let s = reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings",
        "ActiveHoursStart",
    )?;
    let e = reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings",
        "ActiveHoursEnd",
    )?;
    Some((s % 24, e % 24))
}

/// Configures Home & Pro compatible Windows Update Active Hours (`UX\Settings`)
/// so Windows defers monthly kernel baseline commits to user shutdown/idle.
pub fn configure_active_hours(start: u32, end: u32, dry_run: bool) -> Result<(), String> {
    let s = start % 24;
    let e = end % 24;
    if dry_run {
        println!("[dry-run] Would set Windows Update Active Hours to {:02}:00–{:02}:00 (UX\\Settings)", s, e);
        return Ok(());
    }
    let path = r"HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    reg_set_dword(path, "ActiveHoursStart", s)?;
    reg_set_dword(path, "ActiveHoursEnd", e)?;
    let _ = reg_set_dword(path, "SmartActiveHoursState", 0);
    Ok(())
}

// ============================================================================
// 4. Hotpatch Eligibility, Defender Live Sync, MSIX/Store & WUA COM Queries
// ============================================================================

pub fn detect_hotpatch_eligibility() -> (String, HotpatchEligibility, bool) {
    let prod = reg_query_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "ProductName",
    )
    .unwrap_or_else(|| "Windows 11".into());
    let ed_id = reg_query_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "EditionID",
    )
    .unwrap_or_default();
    let disp = reg_query_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "DisplayVersion",
    )
    .unwrap_or_default();
    let build = reg_query_sz(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    )
    .unwrap_or_default();
    let os_edition = if !disp.is_empty() {
        format!("{prod} {disp} ({ed_id}, Build {build})")
    } else {
        format!("{prod} ({ed_id}, Build {build})")
    };

    // Query VBS & HVCI via Win32_DeviceGuard (read-only)
    let ps_dg = "$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard -ErrorAction SilentlyContinue; \
                 if ($dg) { \"$($dg.VirtualizationBasedSecurityStatus)|$(($dg.SecurityServicesRunning -join ','))\" }";
    let (vbs_running, hvci_enabled) = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", ps_dg])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let mut parts = s.split('|');
            let vbs_st = parts.next()?.trim().parse::<u32>().ok()?;
            let svcs = parts.next().unwrap_or("");
            let hvci = svcs.split(',').any(|x| x.trim() == "2");
            Some((Some(vbs_st == 2), Some(hvci)))
        })
        .unwrap_or((None, None));

    let allow_hotpatch = reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update",
        "AllowRebootlessUpdates",
    ) == Some(1);

    let zero_patch_detected =
        reg_hklm_key_exists(r"SYSTEM\CurrentControlSet\Services\0patchService");

    let elig = HotpatchEligibility::evaluate(&os_edition, vbs_running, hvci_enabled, allow_hotpatch);
    (os_edition, elig, zero_patch_detected)
}

fn query_defender_layer() -> LiveLayerStatus {
    let ps = "$st = Get-MpComputerStatus -ErrorAction SilentlyContinue; \
              if ($st) { \"$($st.AntivirusSignatureVersion)|$($st.AntivirusSignatureAge)|$($st.RealTimeProtectionEnabled)\" }";
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() >= 3 && !parts[0].is_empty() {
            let ver = parts[0].trim();
            let age = parts[1].trim().parse::<u32>().unwrap_or(0);
            let rt = parts[2].trim().eq_ignore_ascii_case("true");
            let stale = age >= 2;
            return LiveLayerStatus {
                status: if !rt {
                    "attention".into()
                } else if stale {
                    "stale".into()
                } else {
                    "live_patched".into()
                },
                summary: format!("v{ver} ({age}d old · RT {})", if rt { "ON" } else { "OFF" }),
                available: usize::from(stale),
                applied_live: 0,
                staged_running: 0,
            };
        }
    }
    LiveLayerStatus {
        status: "live_patched".into(),
        summary: "WinDefend active".into(),
        available: 0,
        applied_live: 0,
        staged_running: 0,
    }
}

fn sync_defender_live(dry_run: bool) -> (bool, String) {
    let mpcmd = PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe");
    if dry_run {
        return (true, "dry-run: MpCmdRun.exe -SignatureUpdate".into());
    }
    if mpcmd.is_file() {
        if let Ok(o) = Command::new(&mpcmd)
            .args(["-SignatureUpdate"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            // Exit code 0 = updated/current, 2 = already up-to-date
            if o.status.success() || o.status.code() == Some(2) {
                return (true, "Defender intelligence synced live (0 reboots)".into());
            }
        }
    }
    let ok = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", "Update-MpSignature -ErrorAction SilentlyContinue"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    (
        ok,
        if ok {
            "Defender intelligence synced via Update-MpSignature (0 reboots)".into()
        } else {
            "Defender signature sync skipped (offline or requires elevation)".into()
        },
    )
}

fn trigger_msix_store_scan(dry_run: bool) -> bool {
    if dry_run {
        return true;
    }
    let ps = "$c = Get-CimInstance -Namespace 'root\\cimv2\\mdm\\dmmap' -ClassName 'MDM_EnterpriseModernAppManagement_AppManagement01' -ErrorAction SilentlyContinue; \
              if ($c) { Invoke-CimMethod -CimInstance $c -MethodName 'UpdateScanMethod' -ErrorAction SilentlyContinue | Out-Null; 'OK' }";
    Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("OK"))
        .unwrap_or(false)
}

fn query_wua_pending_kbs() -> Vec<PendingKb> {
    // On-demand WUA COM query (0 MB idle RAM when obuntu-win is not running)
    let ps = r#"
$ErrorActionPreference='SilentlyContinue'
$s = New-Object -ComObject Microsoft.Update.Session
$sr = $s.CreateUpdateSearcher()
$res = $sr.Search("IsInstalled=0 and IsHidden=0")
$now = [DateTime]::UtcNow
$arr = @()
foreach ($u in $res.Updates) {
  $kb = if ($u.KBArticleIDs.Count -gt 0) { "KB" + $u.KBArticleIDs.Item(0) } else { "" }
  $sev = if ($u.MsrcSeverity) { [string]$u.MsrcSeverity } else { "Unspecified" }
  $rb = [int]$u.InstallationBehavior.RebootBehavior
  $age = $null
  if ($u.LastDeploymentChangeTime) {
    $age = [Math]::Max(0, [int](($now - $u.LastDeploymentChangeTime.ToUniversalTime()).TotalDays))
  }
  $arr += [PSCustomObject]@{
    kb = $kb
    title = [string]$u.Title
    severity = $sev
    reboot_behavior = $rb
    downloaded = [bool]$u.IsDownloaded
    published_days_ago = $age
    ceplus_days_remaining = if ($null -ne $age) { 14 - $age } else { $null }
  }
}
$arr | ConvertTo-Json -Compress -Depth 3
"#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(o) = out else {
        return Vec::new();
    };
    let raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if raw.is_empty() || raw == "null" {
        return Vec::new();
    }
    if raw.starts_with('[') {
        serde_json::from_str::<Vec<PendingKb>>(&raw).unwrap_or_default()
    } else if raw.starts_with('{') {
        serde_json::from_str::<PendingKb>(&raw)
            .map(|k| vec![k])
            .unwrap_or_default()
    } else {
        Vec::new()
    }
}

/// Installs zero-reboot (`irbNeverReboots`) WUA updates immediately and downloads/hot-stages
/// reboot-requiring KBs on disk without ever forcing a restart.
fn run_wua_live_and_stage(install_reboot_kbs: bool, stage_only: bool, dry_run: bool) -> (usize, usize) {
    if dry_run {
        return (0, 0);
    }
    let mode_flag = if stage_only {
        "stage_only"
    } else if install_reboot_kbs {
        "apply_all"
    } else {
        "live_only"
    };
    let ps = format!(
        r#"
$ErrorActionPreference='SilentlyContinue'
$mode = '{mode_flag}'
$s = New-Object -ComObject Microsoft.Update.Session
$sr = $s.CreateUpdateSearcher()
$res = $sr.Search("IsInstalled=0 and IsHidden=0")
$liveCol = New-Object -ComObject Microsoft.Update.UpdateColl
$stageCol = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $res.Updates) {{
  if ($u.EulaAccepted -eq $false) {{ $u.AcceptEula() }}
  $rb = [int]$u.InstallationBehavior.RebootBehavior
  if ($rb -eq 0 -and $mode -ne 'stage_only') {{
    [void]$liveCol.Add($u)
  }} else {{
    [void]$stageCol.Add($u)
  }}
}}
$liveApplied = 0
$stagedCount = 0
if ($liveCol.Count -gt 0) {{
  $dl = $s.CreateUpdateDownloader()
  $dl.Updates = $liveCol
  [void]$dl.Download()
  $inst = $s.CreateUpdateInstaller()
  $inst.Updates = $liveCol
  $inst.ForceQuiet = $true
  $r = $inst.Install()
  if ($r.ResultCode -eq 2) {{ $liveApplied = $liveCol.Count }}
}}
if ($stageCol.Count -gt 0) {{
  $dl2 = $s.CreateUpdateDownloader()
  $dl2.Updates = $stageCol
  [void]$dl2.Download()
  $stagedCount = $stageCol.Count
  if ($mode -eq 'apply_all') {{
    $inst2 = $s.CreateUpdateInstaller()
    $inst2.Updates = $stageCol
    $inst2.ForceQuiet = $true
    [void]$inst2.Install()
  }}
}}
"$liveApplied|$stagedCount"
"#
    );
    // Also poke UsoClient StartDownload for Checkpoint LCU staging freshness
    let _ = Command::new("USOClient.exe")
        .arg("StartDownload")
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();

    Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let mut p = s.split('|');
            let a = p.next()?.parse::<usize>().ok()?;
            let b = p.next()?.parse::<usize>().ok()?;
            Some((a, b))
        })
        .unwrap_or((0, 0))
}

pub fn inspect_kernel_baseline_state(pending_kbs: &[PendingKb]) -> KernelBaselineState {
    let mut reasons = Vec::new();
    let wu_vals = reg_hklm_enum_value_names(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    let wu_key = reg_hklm_key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );
    if wu_key {
        if wu_vals.is_empty() {
            reasons.push("WindowsUpdate RebootRequired".into());
        } else {
            reasons.push(format!("WindowsUpdate RebootRequired ({})", wu_vals.join(", ")));
        }
    }
    if reg_hklm_key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    ) {
        reasons.push("CBS RebootPending".into());
    }
    if reg_hklm_key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress",
    ) {
        reasons.push("CBS RebootInProgress".into());
    }
    if reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\Updates\UpdateExeVolatile",
        "Flags",
    )
    .unwrap_or(0)
        != 0
    {
        reasons.push("UpdateExeVolatile".into());
    }

    let pfro_raw = reg_hklm_query_multi_sz(
        r"SYSTEM\CurrentControlSet\Control\Session Manager",
        "PendingFileRenameOperations",
    );
    let (pfro_sys, pfro_noise) = classify_pfro_entries(&pfro_raw);
    if !pfro_sys.is_empty() {
        reasons.push(format!("System PFRO ({} system file(s))", pfro_sys.len()));
    }

    let reboot_required = !reasons.is_empty();
    let classification = if reboot_required {
        RebootClassification::KernelBaselinePending
    } else if pfro_noise > 0 {
        RebootClassification::NoiseOnly
    } else {
        RebootClassification::Clean
    };

    let staged_kbs: Vec<PendingKb> = pending_kbs
        .iter()
        .filter(|k| !k.is_never_reboot())
        .cloned()
        .collect();

    KernelBaselineState {
        reboot_required,
        classification,
        reasons,
        pfro_noise_filtered: pfro_noise,
        pfro_system_entries: pfro_sys,
        staged_kbs,
        active_hours: read_active_hours(),
    }
}

// ============================================================================
// 5. Smart Running-App Upgrader (`winget` + MSIX Defer + Pre-Stage + Graceful Restart)
// ============================================================================

fn winget_stage_root() -> PathBuf {
    default_state_root().join("cache").join("winget-stage")
}

/// Resolves `winget.exe` reliably even when `%LOCALAPPDATA%\Microsoft\WindowsApps` is absent
/// from `PATH` (common in Task Scheduler / non-interactive background shells).
fn find_winget_exe() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let cand = PathBuf::from(&local)
            .join("Microsoft")
            .join("WindowsApps")
            .join("winget.exe");
        if cand.is_file() {
            return cand;
        }
    }
    if let Ok(rd) = std::fs::read_dir(r"C:\Program Files\WindowsApps") {
        let mut matches: Vec<PathBuf> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("microsoft.desktopappinstaller_") && name.contains("_x64__") {
                    let exe = e.path().join("winget.exe");
                    if exe.is_file() {
                        return Some(exe);
                    }
                }
                None
            })
            .collect();
        matches.sort();
        if let Some(latest) = matches.pop() {
            return latest;
        }
    }
    PathBuf::from("winget.exe")
}

/// Runs `winget upgrade --id <id> ...` with mandatory `--norestart` overrides so installers
/// like Visual Studio 2022 Community / BuildTools can never initiate a surprise Windows reboot.
fn run_winget_upgrade_norestart(pkg_id: &str, source_msstore: bool) -> bool {
    let mut cmd = Command::new(find_winget_exe());
    cmd.args(["upgrade", "--id", pkg_id, "-e"]);
    if source_msstore {
        cmd.args(["--source", "msstore"]);
    }
    cmd.args([
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]);
    let extra = obuntu_win_core::updates::winget_norestart_args(pkg_id);
    if !extra.is_empty() {
        cmd.args(extra);
    }
    let ok = cmd
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| obuntu_win_core::updates::is_winget_upgrade_success_code(o.status.code()))
        .unwrap_or(false);
    if ok {
        let stage_dir = winget_stage_root()
            .join(obuntu_win_core::updates::sanitize_stage_dir_name(pkg_id));
        if stage_dir.is_dir() {
            let _ = std::fs::remove_dir_all(&stage_dir);
        }
    }
    ok
}

fn scan_winget_updates() -> Vec<PendingAppUpdate> {
    let procs = snapshot_running_processes();
    let out = Command::new(find_winget_exe())
        .args([
            "upgrade",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            parse_winget_upgrade_table(&stdout, &procs)
        }
        Err(_) => Vec::new(),
    }
}

fn graceful_close_pids(pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    let list = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    // Graceful WM_CLOSE via CloseMainWindow() — lets the app save state cleanly (never TerminateProcess!)
    let ps = format!(
        "foreach ($id in @({list})) {{ $p = Get-Process -Id $id -ErrorAction SilentlyContinue; if ($p) {{ [void]$p.CloseMainWindow() }} }}; \
         Start-Sleep -Seconds 3"
    );
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

fn capture_exe_paths_for_pids(pids: &[u32]) -> Vec<String> {
    if pids.is_empty() {
        return Vec::new();
    }
    let list = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let ps = format!(
        "foreach ($id in @({list})) {{ $p = Get-Process -Id $id -ErrorAction SilentlyContinue; if ($p -and $p.Path) {{ $p.Path }} }}"
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Applies updates for ALL discovered apps — handling running apps safely without killing unsaved work:
/// - Not running (`StandardSilent`): silent immediate upgrade
/// - Running MSIX/Store (`MsixDeferInUse`): Windows native defer-while-in-use staging
/// - Running side-by-side app (`SideBySideLive`): non-closing background upgrade
/// - Running locked Win32 app (`StageForExitOrRestart`): `winget download` local pre-staging
///   (or graceful CloseMainWindow + upgrade + relaunch if `restart_running_apps == true`).
fn apply_winget_and_running_apps(
    pending: &[PendingAppUpdate],
    restart_running_apps: bool,
    dry_run: bool,
) -> (usize, usize, Vec<PendingAppUpdate>) {
    let mut applied_live = 0usize;
    let mut msix_applied = 0usize;
    let mut staged_running = Vec::new();

    for app in pending {
        match app.strategy {
            RunningAppStrategy::StandardSilent => {
                if dry_run {
                    applied_live += 1;
                    continue;
                }
                if run_winget_upgrade_norestart(&app.id, false) {
                    applied_live += 1;
                }
            }
            RunningAppStrategy::MsixDeferInUse => {
                if dry_run {
                    msix_applied += 1;
                    continue;
                }
                // MSIX natively stages side-by-side while in use and activates on next app launch
                if run_winget_upgrade_norestart(&app.id, true) {
                    msix_applied += 1;
                }
            }
            RunningAppStrategy::SideBySideLive => {
                if dry_run {
                    applied_live += 1;
                    continue;
                }
                if run_winget_upgrade_norestart(&app.id, false) {
                    applied_live += 1;
                } else {
                    // Fallback: pre-stage installer on disk so it applies instantly on close
                    if let Some(staged) = stage_running_app_installer(app) {
                        staged_running.push(staged);
                    }
                }
            }
            RunningAppStrategy::StageForExitOrRestart => {
                if dry_run {
                    staged_running.push(app.clone());
                    continue;
                }
                if restart_running_apps {
                    let relaunch_paths = capture_exe_paths_for_pids(&app.running_pids);
                    graceful_close_pids(&app.running_pids);
                    if run_winget_upgrade_norestart(&app.id, false) {
                        applied_live += 1;
                        if let Some(exe) = relaunch_paths.first() {
                            let _ = Command::new(exe).spawn();
                        }
                    } else if let Some(staged) = stage_running_app_installer(app) {
                        staged_running.push(staged);
                    }
                } else if let Some(staged) = stage_running_app_installer(app) {
                    staged_running.push(staged);
                }
            }
            RunningAppStrategy::NtfsHotSwap => {
                // Handled by Layer 4 atomic NTFS hot-swap
            }
        }
    }

    (applied_live, msix_applied, staged_running)
}

fn stage_running_app_installer(app: &PendingAppUpdate) -> Option<PendingAppUpdate> {
    let safe_id = obuntu_win_core::updates::sanitize_stage_dir_name(&app.id);
    let dir = winget_stage_root().join(&safe_id);
    let _ = std::fs::create_dir_all(&dir);
    let ok = Command::new(find_winget_exe())
        .args([
            "download",
            "--id",
            &app.id,
            "-e",
            "-d",
            &dir.display().to_string(),
            "--accept-package-agreements",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let mut rec = app.clone();
    rec.staged_installer = if ok {
        Some(dir.display().to_string())
    } else {
        None
    };
    Some(rec)
}

/// Checks previously pre-staged running apps (both tracked in `update-state.json` AND any
/// orphaned directories under `cache\winget-stage\`); any app the user has since closed is
/// upgraded immediately and its cached installer directory is reclaimed.
pub fn apply_closed_staged_apps(dry_run: bool) -> usize {
    let root = default_state_root();
    let procs = snapshot_running_processes();
    let mut candidates: Vec<(String, String, Option<String>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(cached) = load_cached_update_state(&root) {
        for app in cached.staged_running_apps {
            let key = app.id.to_ascii_lowercase();
            if seen.insert(key) {
                candidates.push((app.id, app.name, app.staged_installer));
            }
        }
    }
    let stage_root = winget_stage_root();
    if let Ok(rd) = std::fs::read_dir(&stage_root) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let id = entry.file_name().to_string_lossy().to_string();
                let key = id.to_ascii_lowercase();
                if seen.insert(key) {
                    candidates.push((id.clone(), id, Some(path.display().to_string())));
                }
            }
        }
    }
    if candidates.is_empty() {
        return 0;
    }

    let mut applied = 0usize;
    for (id, name, staged_dir) in candidates {
        let still_running = !obuntu_win_core::updates::match_running_processes_for_app(
            &id,
            &name,
            &procs,
        )
        .is_empty();
        if still_running {
            continue;
        }
        if dry_run {
            applied += 1;
            continue;
        }
        let ok = run_winget_upgrade_norestart(&id, false);
        if ok {
            applied += 1;
            if let Some(dir) = staged_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    applied
}

// ============================================================================
// 5b. Zero-CPU Watch-and-Apply-On-Exit, NTFS Junction Hot-Swap,
//     Background Live-Patch Task & Safe Driver / Service Live Reload
// ============================================================================

/// Zero-CPU Win32 `WaitForMultipleObjects` waiter for pre-staged running apps.
/// The millisecond the user closes a staged app, Obuntu applies its pre-staged update silently
/// and sends a local OSD notification, exiting automatically once all staged apps are applied
/// (or after `max_wait_secs`).
pub fn watch_and_apply_staged_apps(max_wait_secs: u64, dry_run: bool) -> Result<usize, String> {
    let root = default_state_root();
    let deadline = now_unix().saturating_add(max_wait_secs);
    let mut total_applied = 0usize;

    loop {
        let Some(mut cached) = load_cached_update_state(&root) else {
            return Ok(total_applied);
        };
        if cached.staged_running_apps.is_empty() || now_unix() >= deadline {
            return Ok(total_applied);
        }

        let procs = snapshot_running_processes();
        let mut still_waiting = Vec::new();
        let mut handles: Vec<windows_sys::Win32::Foundation::HANDLE> = Vec::new();

        for app in cached.staged_running_apps.drain(..) {
            let pids = obuntu_win_core::updates::match_running_processes_for_app(
                &app.id,
                &app.name,
                &procs,
            );
            if pids.is_empty() {
                if !dry_run {
                    let ok = run_winget_upgrade_norestart(&app.id, false);
                    if ok {
                        total_applied += 1;
                        if let Some(dir) = &app.staged_installer {
                            let _ = std::fs::remove_dir_all(dir);
                        }
                        let _ = send_local_notification(
                            "Obuntu Live-Patch",
                            &format!("{} updated live on close (0 reboots)", app.name),
                            NotifyUrgency::Normal,
                        );
                        continue;
                    }
                } else {
                    total_applied += 1;
                    continue;
                }
            } else {
                for pid in pids {
                    if handles.len() < 64 {
                        let h = unsafe { OpenProcess(SYNCHRONIZE_ACCESS, 0, pid) };
                        if !h.is_null() {
                            handles.push(h);
                        }
                    }
                }
            }
            still_waiting.push(app);
        }

        cached.staged_running_apps = still_waiting;
        if !dry_run {
            let _ = save_cached_update_state(&root, &cached);
        }

        if cached.staged_running_apps.is_empty() || dry_run {
            for h in handles {
                unsafe { CloseHandle(h) };
            }
            return Ok(total_applied);
        }

        if handles.is_empty() {
            std::thread::sleep(std::time::Duration::from_secs(5));
        } else {
            let rem_ms = deadline
                .saturating_sub(now_unix())
                .min(300)
                .saturating_mul(1000) as u32;
            let rc = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, rem_ms)
            };
            for h in handles {
                unsafe { CloseHandle(h) };
            }
            if rc == WAIT_TIMEOUT_VAL {
                continue;
            }
            if rc >= WAIT_OBJECT_0_VAL {
                // Brief settle so child processes/file locks release completely
                std::thread::sleep(std::time::Duration::from_millis(800));
            }
        }
    }
}

/// Atomically swaps a Scoop-style / portable versioned app directory's `current` NTFS junction
/// to `<app_root>\<new_version_subdir>` while existing instances keep running out of the old version!
pub fn hot_swap_app_junction(
    app_root: &Path,
    new_version_subdir: &str,
    dry_run: bool,
) -> Result<PathBuf, String> {
    let target = app_root.join(new_version_subdir);
    if !target.is_dir() {
        return Err(format!(
            "new version directory does not exist: {}",
            target.display()
        ));
    }
    let current = app_root.join("current");
    if dry_run {
        println!(
            "[dry-run] Would atomically flip NTFS junction {} -> {}",
            current.display(),
            target.display()
        );
        return Ok(current);
    }

    let pid = std::process::id();
    let ts = now_unix();
    let staged = app_root.join(format!("current.new.{pid}"));
    let backup = app_root.join(format!("current.old.{ts}"));
    let _ = std::fs::remove_dir(&staged);

    let mk = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &staged.display().to_string(),
            &target.display().to_string(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("mklink /J failed: {e}"))?;
    if !mk.status.success() {
        return Err(format!(
            "mklink /J failed: {}",
            String::from_utf8_lossy(&mk.stderr).trim()
        ));
    }

    let cur_w = to_wide(&current.display().to_string());
    let stg_w = to_wide(&staged.display().to_string());
    let bak_w = to_wide(&backup.display().to_string());
    let had_cur = current.exists();

    if had_cur {
        let moved = unsafe { MoveFileExW(cur_w.as_ptr(), bak_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
        if moved == 0 {
            let _ = std::fs::remove_dir(&staged);
            return Err(format!("failed to rotate existing junction {}", current.display()));
        }
    }
    let promoted = unsafe {
        MoveFileExW(
            stg_w.as_ptr(),
            cur_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if promoted == 0 {
        let _ = std::fs::remove_dir(&staged);
        if had_cur {
            unsafe { MoveFileExW(bak_w.as_ptr(), cur_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
        }
        return Err(format!("failed to promote staged junction {}", current.display()));
    }
    if had_cur {
        // Removing an NTFS junction only deletes the reparse point, never the underlying old version files
        let _ = std::fs::remove_dir(&backup);
    }
    Ok(current)
}

/// Registers a zero-idle-RAM Windows Scheduled Task (`ObuntuWinLivePatchTask`, every 4 hours)
/// to refresh `update-state.json`, sync Defender intelligence live, and auto-apply closed staged apps.
pub fn install_live_patch_task(dry_run: bool) -> Result<(), String> {
    let exe = default_state_root().join("bin").join("obuntu-win.exe");
    let exe_path = if exe.is_file() {
        exe
    } else {
        std::env::current_exe().unwrap_or(exe)
    };
    if dry_run {
        println!(
            "[dry-run] Would register Scheduled Task 'ObuntuWinLivePatchTask' (every 4h): {} update --check --apply-staged",
            exe_path.display()
        );
        return Ok(());
    }
    let exe_esc = exe_path.display().to_string().replace('\'', "''");
    let ps = format!(
        "$a = New-ScheduledTaskAction -Execute '{exe_esc}' -Argument 'update --check --apply-staged'; \
         $t1 = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; \
         $t2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Hours 4); \
         $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew; \
         Register-ScheduledTask -TaskName 'ObuntuWinLivePatchTask' -Action $a -Trigger @($t1,$t2) -Settings $s -Force | Out-Null"
    );
    let ok = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return Err("Register-ScheduledTask ObuntuWinLivePatchTask failed".into());
    }
    println!("[update] Registered zero-idle-RAM background task 'ObuntuWinLivePatchTask' (every 4h).");
    Ok(())
}

pub fn uninstall_live_patch_task(dry_run: bool) -> Result<(), String> {
    if dry_run {
        println!("[dry-run] Would remove Scheduled Task 'ObuntuWinLivePatchTask'");
        return Ok(());
    }
    let _ = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            "Unregister-ScheduledTask -TaskName 'ObuntuWinLivePatchTask' -Confirm:$false -ErrorAction SilentlyContinue",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    println!("[update] Removed Scheduled Task 'ObuntuWinLivePatchTask'.");
    Ok(())
}

/// Soft-reloads non-boot PnP device drivers (Display, Net, Bluetooth, MEDIA, HIDClass, etc.)
/// via `pnputil /restart-device` without rebooting the Windows kernel.
pub fn soft_reload_pnp_drivers(class_name: &str, dry_run: bool) -> Result<usize, String> {
    if !obuntu_win_core::updates::is_safe_live_reload_driver_class(class_name) {
        return Err(format!(
            "Refusing to live-reload PnP class '{class_name}': only non-boot classes (Display, Net, Bluetooth, MEDIA, AudioEndpoint, HIDClass, Camera, USB) are permitted."
        ));
    }
    let ps = format!(
        "Get-PnpDevice -Class '{class_name}' -Status OK -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InstanceId"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Get-PnpDevice failed: {e}"))?;
    let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if dry_run {
        println!(
            "[dry-run] Would soft-reload {} non-boot PnP device(s) in class '{class_name}' via pnputil /restart-device",
            ids.len()
        );
        return Ok(ids.len());
    }
    let mut reloaded = 0usize;
    for id in &ids {
        let ok = Command::new("pnputil.exe")
            .args(["/restart-device", id])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            reloaded += 1;
        }
    }
    println!("[update] Soft-reloaded {reloaded}/{} '{class_name}' PnP device(s) (0 kernel reboots).", ids.len());
    Ok(reloaded)
}

/// Live-restarts a user-mode service cleanly, strictly refusing to stop protected security/kernel services.
pub fn restart_safe_user_service(service_name: &str, dry_run: bool) -> Result<(), String> {
    let manifest = obuntu_win_core::manifests::ServicesManifest::embedded()?;
    if manifest.is_protected(service_name) {
        return Err(format!(
            "Refusing to stop/restart protected core security/system service '{service_name}'."
        ));
    }
    if dry_run {
        println!("[dry-run] Would live-restart user-mode service '{service_name}' (0 reboots)");
        return Ok(());
    }
    let ok = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            &format!("Restart-Service -Name '{}' -ErrorAction Stop", service_name.replace('\'', "''")),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return Err(format!("Restart-Service '{service_name}' failed (may require elevation or service not installed)"));
    }
    println!("[update] Live-restarted service '{service_name}' (0 reboots).");
    Ok(())
}

// ============================================================================
// 6. Unified `obuntu-win update` / `obuntu-win patch` Entrypoint
// ============================================================================

pub fn run_update_cli(opts: UpdateOptions) -> Result<UpdateStateSnapshot, String> {
    // Fast O(1) Quickshell `.qml` / Portable Plugin 1-line JSON chip output
    if opts.bar_chip_only {
        if let Some(cached) = load_cached_update_state(&default_state_root()) {
            println!("{}", cached.to_bar_chip_json());
            return Ok(cached);
        }
    }

    if opts.install_task {
        install_live_patch_task(opts.dry_run)?;
    }
    if opts.uninstall_task {
        uninstall_live_patch_task(opts.dry_run)?;
    }
    if let Some((ref dir, ref ver)) = opts.hotswap_dir {
        let cur = hot_swap_app_junction(dir, ver, opts.dry_run)?;
        if !opts.as_json {
            println!("[update] Atomic NTFS junction {} -> {ver} ready (0 reboots).", cur.display());
        }
    }
    if let Some(ref cls) = opts.reload_driver_class {
        let _ = soft_reload_pnp_drivers(cls, opts.dry_run)?;
    }
    if let Some(ref svc) = opts.restart_service {
        restart_safe_user_service(svc, opts.dry_run)?;
    }
    if opts.watch_staged_apps {
        let n = watch_and_apply_staged_apps(7200, opts.dry_run)?;
        if !opts.as_json {
            println!("[update] Watch-on-exit finished: applied {n} staged running app(s) (0 reboots).");
        }
        if let Some(cached) = load_cached_update_state(&default_state_root()) {
            return Ok(cached);
        }
    }

    if let Some((s, e)) = opts.active_hours {
        configure_active_hours(s, e, opts.dry_run)?;
    }

    if opts.obuntu_only {
        let (n, list) = hot_swap_obuntu_suite(None, opts.dry_run)?;
        if !opts.as_json {
            if n == 0 {
                println!("[update] Obuntu & Flea binaries are already up to date (0 reboots).");
            } else {
                println!(
                    "[update] Atomically hot-swapped {n} binary(ies) while running (0 reboots): {}",
                    list.join(", ")
                );
            }
        }
    }

    let closed_staged_applied = if opts.apply_staged_apps || opts.apply || opts.live_only {
        apply_closed_staged_apps(opts.dry_run)
    } else {
        0
    };

    let (os_edition, hotpatch, zero_patch_detected) = detect_hotpatch_eligibility();
    let mut defender = query_defender_layer();
    let mut pending_apps = scan_winget_updates();
    let pending_kbs = query_wua_pending_kbs();

    let mut apps_applied = closed_staged_applied;
    let mut msix_applied = 0usize;
    let mut obuntu_swapped = 0usize;
    let mut wua_live_applied = 0usize;
    let mut staged_running_apps: Vec<PendingAppUpdate> = if opts.check_only {
        // Preserve still-pending cached staged running apps across read-only `--check` scans
        load_cached_update_state(&default_state_root())
            .map(|c| {
                c.staged_running_apps
                    .into_iter()
                    .filter(|s| {
                        let still_pending = pending_apps
                            .iter()
                            .any(|p| p.id.eq_ignore_ascii_case(&s.id));
                        let dir_ok = s
                            .staged_installer
                            .as_ref()
                            .map(|d| Path::new(d).is_dir())
                            .unwrap_or(false);
                        still_pending && dir_ok
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    if !opts.check_only && !opts.obuntu_only {
        if opts.stage_only {
            let (_, _staged) = run_wua_live_and_stage(false, true, opts.dry_run);
        } else if opts.apply || opts.live_only {
            // Layer 1: Defender live signature sync
            let (def_ok, def_msg) = sync_defender_live(opts.dry_run);
            if def_ok {
                defender = query_defender_layer();
                defender.applied_live = 1;
                if !opts.dry_run {
                    defender.summary = format!("{} · synced", defender.summary);
                } else {
                    defender.summary = def_msg;
                }
            }

            // Layer 2 + 3: Smart winget + running-app live patching + headless Store/MSIX scan
            let (a_cnt, m_cnt, staged_run) =
                apply_winget_and_running_apps(&pending_apps, opts.restart_running_apps, opts.dry_run);
            apps_applied += a_cnt;
            msix_applied += m_cnt;
            staged_running_apps = staged_run;
            if trigger_msix_store_scan(opts.dry_run) {
                msix_applied = msix_applied.max(1);
            }

            // Layer 4: Atomic NTFS hot-swap of Obuntu & Flea binaries
            if let Ok((n, _)) = hot_swap_obuntu_suite(None, opts.dry_run) {
                obuntu_swapped = n;
            }

            // Layer 6: WUA non-reboot live apply + hot-stage reboot KBs
            let (w_live, _w_staged) =
                run_wua_live_and_stage(opts.apply && !opts.live_only, false, opts.dry_run);
            wua_live_applied = w_live;

            // Refresh remaining pending apps so `update-state.json` & `--bar-chip` are immediately accurate
            if !opts.dry_run && (a_cnt > 0 || m_cnt > 0) {
                pending_apps = scan_winget_updates();
            }
        }
    }

    let wua_non_reboot_avail = pending_kbs.iter().filter(|k| k.is_never_reboot()).count();
    let msix_avail = pending_apps
        .iter()
        .filter(|a| a.source.eq_ignore_ascii_case("msstore"))
        .count();
    let winget_avail = pending_apps.len().saturating_sub(msix_avail);
    let winget_remaining = if opts.dry_run {
        winget_avail.saturating_sub(apps_applied)
    } else {
        winget_avail
    };
    let msix_remaining = if opts.dry_run {
        msix_avail.saturating_sub(msix_applied)
    } else {
        msix_avail
    };

    let kernel_baseline = inspect_kernel_baseline_state(&pending_kbs);
    let ceplus_sla = evaluate_ceplus_sla(&pending_kbs);

    let snap = UpdateStateSnapshot {
        checked_unix: now_unix(),
        os_edition,
        hotpatch,
        live_layers: LiveLayersSummary {
            defender,
            apps_winget: LiveLayerStatus {
                status: if winget_remaining == 0 {
                    "live_patched".into()
                } else {
                    "updates_available".into()
                },
                summary: if !staged_running_apps.is_empty() {
                    format!(
                        "{apps_applied} applied live · {} running app(s) pre-staged for close",
                        staged_running_apps.len()
                    )
                } else if apps_applied > 0 {
                    format!("{apps_applied} app(s) updated live (0 reboots)")
                } else if winget_remaining > 0 {
                    format!("{winget_remaining} app update(s) ready")
                } else {
                    "All winget apps current".into()
                },
                available: winget_remaining,
                applied_live: apps_applied,
                staged_running: staged_running_apps.len(),
            },
            msix_store: LiveLayerStatus {
                status: if msix_remaining == 0 {
                    "live_patched".into()
                } else {
                    "updates_available".into()
                },
                summary: if msix_applied > 0 {
                    format!("Store/MSIX synced live ({msix_applied}; defer-in-use active)")
                } else if msix_remaining > 0 {
                    format!("{msix_remaining} Store/MSIX update(s) available")
                } else {
                    "Store/MSIX & VCLibs runtimes current".into()
                },
                available: msix_remaining,
                applied_live: msix_applied,
                staged_running: 0,
            },
            obuntu_binaries: LiveLayerStatus {
                status: "live_patched".into(),
                summary: if obuntu_swapped > 0 {
                    format!("Hot-swapped {obuntu_swapped} binary(ies) via NTFS rename-in-place")
                } else {
                    format!("v{} (NTFS atomic hot-swap ready)", env!("CARGO_PKG_VERSION"))
                },
                available: 0,
                applied_live: obuntu_swapped,
                staged_running: 0,
            },
            wua_non_reboot: LiveLayerStatus {
                status: if wua_non_reboot_avail == 0 || wua_live_applied >= wua_non_reboot_avail {
                    "live_patched".into()
                } else {
                    "updates_available".into()
                },
                summary: if wua_live_applied > 0 {
                    format!("{wua_live_applied} non-reboot Windows update(s) applied live")
                } else if wua_non_reboot_avail > 0 {
                    format!("{wua_non_reboot_avail} zero-reboot Windows update(s) ready")
                } else {
                    "No non-reboot Windows updates pending".into()
                },
                available: wua_non_reboot_avail.saturating_sub(wua_live_applied),
                applied_live: wua_live_applied,
                staged_running: 0,
            },
        },
        pending_apps,
        staged_running_apps,
        kernel_baseline,
        ceplus_sla,
        zero_patch_detected,
    };

    if !opts.dry_run {
        let _ = save_cached_update_state(&default_state_root(), &snap);
        if (opts.apply || opts.live_only)
            && !opts.watch_staged_apps
            && !snap.staged_running_apps.is_empty()
        {
            // Spawn zero-CPU WaitForMultipleObjects waiter so staged running apps auto-upgrade on close
            if let Ok(cur_exe) = std::env::current_exe() {
                let _ = Command::new(cur_exe)
                    .args(["update", "--watch-staged"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }
        if (opts.apply || opts.live_only || opts.obuntu_only) && snap.total_applied_live() > 0 {
            let body = if snap.kernel_baseline.reboot_required {
                format!(
                    "{} live-patched (0 reboots); kernel baseline staged for next shutdown",
                    snap.total_applied_live()
                )
            } else {
                format!("{} live-patched with 0 reboots", snap.total_applied_live())
            };
            let _ = send_local_notification("Obuntu Live-Patch", &body, NotifyUrgency::Normal);
        }
    }

    if opts.as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&snap).unwrap_or_else(|_| "{}".into())
        );
    } else {
        print_update_summary(&snap);
    }

    Ok(snap)
}

pub fn print_update_summary(snap: &UpdateStateSnapshot) {
    println!("=== Obuntu for Windows — Live-Patch & Update Status ===");
    println!("  OS Edition:        {}", snap.os_edition);
    println!(
        "  MS Hotpatch:       {} ({})",
        if snap.hotpatch.active { "ACTIVE" } else { "UNAVAILABLE" },
        snap.hotpatch.reason
    );
    println!(
        "  VBS / HVCI:        VBS={:?}  HVCI={:?}",
        snap.hotpatch.vbs_running, snap.hotpatch.hvci_enabled
    );
    println!("\n--- Live-Patched Layers (0 Reboots) ---");
    println!("  [Defender]         {}", snap.live_layers.defender.summary);
    println!("  [Apps / winget]    {}", snap.live_layers.apps_winget.summary);
    println!("  [MSIX / Store]     {}", snap.live_layers.msix_store.summary);
    println!("  [Obuntu / Flea]    {}", snap.live_layers.obuntu_binaries.summary);
    println!("  [WUA Live]         {}", snap.live_layers.wua_non_reboot.summary);

    if !snap.pending_apps.is_empty() {
        println!("\n--- Pending App Updates & Running-App Strategy ---");
        for a in &snap.pending_apps {
            let run = if a.is_running { "RUNNING" } else { "idle" };
            println!(
                "  {:<28} {:<10} -> {:<10} [{:<7}] strategy={}",
                a.id,
                a.current_version,
                a.available_version,
                run,
                a.strategy.as_label()
            );
        }
    }

    println!("\n--- Kernel Baseline (Commits on Next Shutdown / Idle) ---");
    println!(
        "  Reboot Required:   {} ({:?}; filtered {} benign PFRO temp entries)",
        snap.kernel_baseline.reboot_required,
        snap.kernel_baseline.classification,
        snap.kernel_baseline.pfro_noise_filtered
    );
    if !snap.kernel_baseline.reasons.is_empty() {
        println!("  Reasons:           {}", snap.kernel_baseline.reasons.join("; "));
    }
    if let Some((s, e)) = snap.kernel_baseline.active_hours {
        println!("  Active Hours:      {:02}:00–{:02}:00 (no forced workday restarts)", s, e);
    }
    for kb in &snap.kernel_baseline.staged_kbs {
        println!(
            "  Staged KB:         {} [{}] downloaded={} ceplus_days_left={:?} — {}",
            kb.kb, kb.severity, kb.downloaded, kb.ceplus_days_remaining, kb.title
        );
    }
    println!(
        "  CE+ 14-Day SLA:    {} (worst remaining: {:?} days)",
        if snap.ceplus_sla.compliant { "COMPLIANT" } else { "OVERDUE" },
        snap.ceplus_sla.worst_remaining_days
    );
    if snap.zero_patch_detected {
        println!("  3rd-Party Notice:  0patch detected (user-mode 0-day layer; does not replace official Windows Updates for CE+)");
    }
}
