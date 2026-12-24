//! Phase 4 Native Win32 Replacements for Heavy Windows Utilities & MMC Snap-Ins:
//! - `startup`: Native Registry Startup/Autorun manager + `StartupApproved\Run` reversible toggles
//!   (replaces WinUI Task Manager Startup tab & Settings > Startup Apps)
//! - `logs`: Fast structured Event Log reader (replaces `eventvwr.msc` / MMC.exe)
//! - `display`: Direct `EnumDisplayDevicesW` / `EnumDisplaySettingsW` monitor list, WMI/DDC brightness
//!   control, and native `SetDeviceGammaRamp` Night Light (2700K-6500K, replaces Settings > Display)
//! - `netstat`: Direct `iphlpapi.dll` `GetExtendedTcpTable` + ToolHelp32 PID->process join
//!   (<2 ms listening/established port inspector, replaces `resmon.exe`)
//! - `storage`: Multi-drive storage overview + `clean` + SSE4.2 `CRC32C` duplicate file finder
//!   (replaces `cleanmgr.exe` & Storage Sense)
//! - `service`: Guarded service inspector/controller enforcing `protected_never_touch`
//!   (replaces `services.msc` / MMC.exe)

use crate::win_ops;
use obuntu_win_core::manifests::ServicesManifest;
use obuntu_win_core::win_utils::{
    build_kelvin_gamma_ramp, decode_startup_approved, encode_startup_approved,
    find_duplicate_files, format_ipv4_nbo, is_bloat_startup, is_protected_startup,
    parse_wevtutil_xml, tcp_state_label, DisplayInfo, StartupEntry, StorageDriveSummary,
    TcpConnInfo,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Graphics::Gdi::{
    CreateDCW, DeleteDC, EnumDisplayDevicesW, EnumDisplaySettingsW, DEVMODEW, DISPLAY_DEVICEW,
    ENUM_CURRENT_SETTINGS,
};
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetLogicalDrives};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WRITE, REG_BINARY,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

// ============================================================================
// 1. Native Startup / Autorun Manager (`obuntu-win startup ...`)
// ============================================================================

fn read_approved_state(hive: HKEY, approved_subkey: &str, name: &str) -> bool {
    let sub_w = to_wide(approved_subkey);
    let name_w = to_wide(name);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } != 0 {
        return true;
    }
    let mut buf = [0u8; 32];
    let mut size = buf.len() as u32;
    let mut rtype = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut rtype,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc == 0 && size > 0 {
        decode_startup_approved(&buf[..size as usize])
    } else {
        true
    }
}

fn write_approved_state(hive: HKEY, approved_subkey: &str, name: &str, enabled: bool) -> Result<(), String> {
    let sub_w = to_wide(approved_subkey);
    let name_w = to_wide(name);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            hive,
            sub_w.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!("RegCreateKeyExW({approved_subkey}) failed ({rc})"));
    }
    let data = encode_startup_approved(enabled);
    let rc2 = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_BINARY,
            data.as_ptr(),
            data.len() as u32,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc2 != 0 {
        return Err(format!("RegSetValueExW({name}) failed ({rc2})"));
    }
    Ok(())
}

fn enum_run_hive(
    scope: &str,
    hive: HKEY,
    run_subkey: &str,
    approved_subkey: &str,
    out: &mut Vec<StartupEntry>,
) {
    let sub_w = to_wide(run_subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } != 0 {
        return;
    }
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut data_buf = [0u8; 2048];
        let mut data_len = data_buf.len() as u32;
        let mut rtype = 0u32;
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut rtype,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let cmd = if data_len >= 2 {
            let u16s: Vec<u16> = data_buf[..data_len as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u16s)
                .trim_end_matches('\0')
                .to_string()
        } else {
            String::new()
        };
        let enabled = read_approved_state(hive, approved_subkey, &name);
        let protected = is_protected_startup(&name, &cmd);
        let bloat_candidate = is_bloat_startup(&name, &cmd);
        out.push(StartupEntry {
            scope: scope.to_string(),
            name,
            command: cmd,
            enabled,
            protected,
            bloat_candidate,
        });
    }
    unsafe { RegCloseKey(hkey) };
}

pub fn collect_startup_entries() -> Vec<StartupEntry> {
    let mut out = Vec::new();
    enum_run_hive(
        "HKCU",
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        &mut out,
    );
    enum_run_hive(
        "HKLM",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        &mut out,
    );
    enum_run_hive(
        "HKLM32",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        &mut out,
    );
    out
}

fn toggle_startup_entry(target_name: &str, enabled: bool, dry_run: bool) -> Result<usize, String> {
    let entries = collect_startup_entries();
    let low = target_name.to_ascii_lowercase();
    let mut changed = 0usize;
    for e in entries {
        if e.name.to_ascii_lowercase() != low {
            continue;
        }
        if !enabled && e.protected {
            return Err(format!("refused to disable protected startup entry '{}'", e.name));
        }
        let (hive, approved) = match e.scope.as_str() {
            "HKCU" => (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            ),
            "HKLM32" => (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            ),
            _ => (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            ),
        };
        if dry_run {
            println!(
                "[dry-run] Would set startup [{}] {} -> {}",
                e.scope,
                e.name,
                if enabled { "ENABLED" } else { "DISABLED" }
            );
            changed += 1;
        } else {
            write_approved_state(hive, approved, &e.name, enabled)?;
            changed += 1;
        }
    }
    if changed == 0 {
        return Err(format!("startup entry '{target_name}' not found"));
    }
    Ok(changed)
}

pub fn startup_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    match sub {
        "disable" | "enable" => {
            let name = args
                .get(2)
                .filter(|a| !a.starts_with('-'))
                .ok_or("usage: obuntu-win startup disable|enable <name>")?;
            let n = toggle_startup_entry(name, sub == "enable", dry_run)?;
            println!("[startup] Updated {n} entry/entries for '{name}' -> {sub}d.");
            Ok(())
        }
        "prune-bloat" => {
            let entries = collect_startup_entries();
            let mut count = 0usize;
            for e in entries {
                if e.bloat_candidate && e.enabled && !e.protected {
                    if toggle_startup_entry(&e.name, false, dry_run).is_ok() {
                        count += 1;
                    }
                }
            }
            println!(
                "[startup] {} {count} bloat startup entries via StartupApproved (reversible).",
                if dry_run { "Would disable" } else { "Disabled" }
            );
            Ok(())
        }
        _ => {
            let entries = collect_startup_entries();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&entries).unwrap_or_default());
            } else {
                println!("=== Obuntu Startup / Autorun Manager ({} entries) ===", entries.len());
                for e in &entries {
                    let st = if e.enabled { "ON " } else { "OFF" };
                    let tag = if e.protected {
                        "[PROTECTED]"
                    } else if e.bloat_candidate {
                        "[BLOAT]    "
                    } else {
                        "           "
                    };
                    println!("  [{st}] {:<6} {tag} {:<28} {}", e.scope, e.name, e.command);
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 2. Fast Structured Event Log Reader (`obuntu-win logs ...`)
// ============================================================================

pub fn logs_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let channel_arg = args
        .get(1)
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("errors");
    let limit = args
        .iter()
        .position(|a| a == "--limit")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(25)
        .clamp(1, 200);

    let (channel, xpath) = match channel_arg.to_ascii_lowercase().as_str() {
        "application" | "app" => ("Application", "*[System[(Level=1 or Level=2 or Level=3)]]"),
        "security" => ("Security", "*"),
        "system" => ("System", "*[System[(Level=1 or Level=2 or Level=3)]]"),
        _ => ("System", "*[System[(Level=1 or Level=2)]]"),
    };

    let out = Command::new("wevtutil.exe")
        .args([
            "qe",
            channel,
            &format!("/q:{xpath}"),
            &format!("/c:{limit}"),
            "/rd:true",
            "/f:xml",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("wevtutil failed: {e}"))?;

    let xml = String::from_utf8_lossy(&out.stdout);
    let entries = parse_wevtutil_xml(&xml, channel);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&entries).unwrap_or_default());
    } else {
        println!(
            "=== Obuntu Windows Logs ({channel}, {} events — replaces eventvwr.msc) ===",
            entries.len()
        );
        for e in &entries {
            let ts = e.time_created.get(..19).unwrap_or(&e.time_created);
            println!(
                "  {:<19} [{:<8}] {:<26} #{:<5} {}",
                ts, e.level, e.provider, e.event_id, e.message
            );
        }
    }
    Ok(())
}

// ============================================================================
// 3. Native Display / Brightness / Night Light (`obuntu-win display ...`)
// ============================================================================

#[link(name = "gdi32")]
extern "system" {
    fn SetDeviceGammaRamp(hdc: *mut core::ffi::c_void, lp_ramp: *const u16) -> i32;
}

pub fn enumerate_displays() -> Vec<DisplayInfo> {
    let mut out = Vec::new();
    let mut dev_idx = 0u32;
    loop {
        let mut dd: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
        dd.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe { EnumDisplayDevicesW(std::ptr::null(), dev_idx, &mut dd, 0) } == 0 {
            break;
        }
        dev_idx += 1;
        // DISPLAY_DEVICE_ACTIVE = 0x1, DISPLAY_DEVICE_PRIMARY_DEVICE = 0x4
        if (dd.StateFlags & 0x1) == 0 {
            continue;
        }
        let end = dd
            .DeviceName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(dd.DeviceName.len());
        let name = String::from_utf16_lossy(&dd.DeviceName[..end]);
        let mut dm: DEVMODEW = unsafe { std::mem::zeroed() };
        dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
        if unsafe { EnumDisplaySettingsW(dd.DeviceName.as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm) } != 0 {
            let (x, y) = unsafe { (dm.Anonymous1.Anonymous2.dmPosition.x, dm.Anonymous1.Anonymous2.dmPosition.y) };
            out.push(DisplayInfo {
                name,
                primary: (dd.StateFlags & 0x4) != 0,
                width: dm.dmPelsWidth,
                height: dm.dmPelsHeight,
                refresh_hz: dm.dmDisplayFrequency,
                x,
                y,
            });
        }
    }
    out
}

pub fn apply_night_light_kelvin(kelvin: u32) -> Result<usize, String> {
    let ramp = build_kelvin_gamma_ramp(kelvin);
    let displays = enumerate_displays();
    let mut applied = 0usize;
    for d in &displays {
        let name_w = to_wide(&d.name);
        let hdc = unsafe { CreateDCW(std::ptr::null(), name_w.as_ptr(), std::ptr::null(), std::ptr::null()) };
        if !hdc.is_null() {
            let ok = unsafe { SetDeviceGammaRamp(hdc as *mut _, ramp.as_ptr()) };
            unsafe { DeleteDC(hdc) };
            if ok != 0 {
                applied += 1;
            }
        }
    }
    Ok(applied)
}

pub fn display_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    match sub {
        "night-light" | "nightlight" | "temp" => {
            let mode = args.get(2).map(String::as_str).unwrap_or("on");
            let kelvin: u32 = match mode.to_ascii_lowercase().as_str() {
                "off" | "reset" | "day" => 6500,
                "on" | "warm" => 3600,
                "deep" => 2800,
                other => other.parse::<u32>().unwrap_or(3600),
            };
            let n = apply_night_light_kelvin(kelvin)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({ "kelvin": kelvin, "displays_updated": n })
                );
            } else {
                println!("[display] Set Night Light color temperature -> {kelvin}K across {n} display(s).");
            }
            Ok(())
        }
        "brightness" => {
            let val = args.get(2).and_then(|v| v.parse::<u8>().ok());
            if let Some(pct) = val {
                let clamped = pct.min(100);
                let ps = format!(
                    "(Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightnessMethods -ErrorAction Stop) | Invoke-CimMethod -MethodName WmiSetBrightness -Arguments @{{Timeout=1; Brightness={clamped}}} | Out-Null"
                );
                let ok = Command::new("powershell.exe")
                    .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if as_json {
                    println!("{}", serde_json::json!({ "brightness_pct": clamped, "ok": ok }));
                } else {
                    println!("[display] Brightness -> {clamped}% (ok={ok}).");
                }
            } else {
                let ps = "(Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightness -ErrorAction SilentlyContinue).CurrentBrightness";
                let cur = Command::new("powershell.exe")
                    .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u8>().ok());
                if as_json {
                    println!("{}", serde_json::json!({ "brightness_pct": cur }));
                } else {
                    println!("[display] Current brightness: {:?}%", cur);
                }
            }
            Ok(())
        }
        _ => {
            let displays = enumerate_displays();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&displays).unwrap_or_default());
            } else {
                println!("=== Obuntu Displays ({}) ===", displays.len());
                for d in &displays {
                    println!(
                        "  {:<14} {}x{} @ {} Hz ({},{}) {}",
                        d.name,
                        d.width,
                        d.height,
                        d.refresh_hz,
                        d.x,
                        d.y,
                        if d.primary { "[PRIMARY]" } else { "" }
                    );
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 4. Direct Win32 TCP Connection & Listening Port Inspector (`obuntu-win netstat`)
//    Replaces `resmon.exe` Network/Ports tab in <2 ms via `iphlpapi.dll`!
// ============================================================================

#[repr(C)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut u8,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

fn pid_name_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return map;
    }
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let end = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
            let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
            map.insert(pe.th32ProcessID, name);
            if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    map
}

pub fn collect_tcp_connections() -> Vec<TcpConnInfo> {
    const AF_INET: u32 = 2;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    let mut size: u32 = 0;
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            1,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buf = vec![0u8; (size as usize) + 1024];
    let mut actual_size = buf.len() as u32;
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr(),
            &mut actual_size,
            1,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
    let row_sz = std::mem::size_of::<MibTcpRowOwnerPid>();
    let names = pid_name_map();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 4 + i * row_sz;
        if off + row_sz > buf.len() {
            break;
        }
        let row = unsafe { &*(buf.as_ptr().add(off) as *const MibTcpRowOwnerPid) };
        let lport = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
        let rport = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
        let proc_name = names
            .get(&row.dw_owning_pid)
            .cloned()
            .unwrap_or_else(|| format!("pid:{}", row.dw_owning_pid));
        out.push(TcpConnInfo {
            local_addr: format_ipv4_nbo(row.dw_local_addr),
            local_port: lport,
            remote_addr: format_ipv4_nbo(row.dw_remote_addr),
            remote_port: rport,
            state: tcp_state_label(row.dw_state).to_string(),
            pid: row.dw_owning_pid,
            process: proc_name,
        });
    }
    out
}

pub fn netstat_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let only_listen = args.iter().any(|a| a == "--listening" || a == "-l");
    let only_estab = args.iter().any(|a| a == "--established" || a == "-e");
    let mut conns = collect_tcp_connections();
    if only_listen {
        conns.retain(|c| c.state == "LISTEN");
    } else if only_estab {
        conns.retain(|c| c.state == "ESTABLISHED");
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&conns).unwrap_or_default());
    } else {
        println!("=== Obuntu TCP Connections & Ports ({} sockets — replaces resmon.exe) ===", conns.len());
        println!(
            "  {:<12} {:<22} {:<22} {:<7} {}",
            "STATE", "LOCAL", "REMOTE", "PID", "PROCESS"
        );
        for c in &conns {
            println!(
                "  {:<12} {:<22} {:<22} {:<7} {}",
                c.state,
                format!("{}:{}", c.local_addr, c.local_port),
                format!("{}:{}", c.remote_addr, c.remote_port),
                c.pid,
                c.process
            );
        }
    }
    Ok(())
}

// ============================================================================
// 5. Native Storage Overview & SSE4.2 Duplicate Hunter (`obuntu-win storage`)
//    Replaces `cleanmgr.exe` & Windows Storage Sense!
// ============================================================================

pub fn list_storage_drives() -> Vec<StorageDriveSummary> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for bit in 0..26u32 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root = format!("{letter}:\\");
        let root_w = to_wide(&root);
        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut total_free = 0u64;
        if unsafe {
            GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &mut free_avail,
                &mut total,
                &mut total_free,
            )
        } != 0
            && total > 0
        {
            let gb = 1024.0 * 1024.0 * 1024.0;
            let t = ((total as f64 / gb) * 100.0).round() / 100.0;
            let f = ((free_avail as f64 / gb) * 100.0).round() / 100.0;
            let u = ((t - f) * 100.0).round() / 100.0;
            out.push(StorageDriveSummary {
                drive: format!("{letter}:"),
                total_gb: t,
                free_gb: f,
                used_gb: u,
            });
        }
    }
    out
}

pub fn storage_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("scan");
    match sub {
        "clean" => {
            let (files, mb) = win_ops::clean_disk_caches(dry_run);
            let edb_mb = win_ops::clean_stale_search_edb(dry_run);
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "cache_files_removed": files,
                        "cache_mb_reclaimed": mb,
                        "windows_edb_mb_reclaimed": edb_mb,
                    })
                );
            } else {
                println!(
                    "[storage] {} {files} cache files (~{mb} MB) + Windows.edb (~{edb_mb} MB).",
                    if dry_run { "Would reclaim" } else { "Reclaimed" }
                );
            }
            Ok(())
        }
        "dupes" => {
            let root = args
                .get(2)
                .filter(|a| !a.starts_with('-'))
                .map(PathBuf::from)
                .or_else(|| std::env::var("USERPROFILE").ok().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from(r"C:\"));
            let min_mb = args
                .iter()
                .position(|a| a == "--min-mb")
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1);
            let groups = find_duplicate_files(&root, min_mb * 1024 * 1024, 30);
            let total_wasted_mb: u64 = groups.iter().map(|g| g.wasted_bytes).sum::<u64>() / (1024 * 1024);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "root": root.display().to_string(),
                        "min_mb": min_mb,
                        "simd_tier": obuntu_win_core::simd_ops::active_simd_tier(),
                        "total_wasted_mb": total_wasted_mb,
                        "groups": groups,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "=== Obuntu Duplicate File Scanner ({}, >= {} MB, SSE4.2 CRC32C) ===",
                    root.display(),
                    min_mb
                );
                println!("  Found {} duplicate group(s) (~{total_wasted_mb} MB reclaimable):", groups.len());
                for g in &groups {
                    println!(
                        "  - {:.1} MB x{} (wasted {:.1} MB, crc={:#010x}):",
                        g.size_bytes as f64 / (1024.0 * 1024.0),
                        g.files.len(),
                        g.wasted_bytes as f64 / (1024.0 * 1024.0),
                        g.crc32c
                    );
                    for f in &g.files {
                        println!("      {f}");
                    }
                }
            }
            Ok(())
        }
        _ => {
            let drives = list_storage_drives();
            let (cache_files, cache_mb) = win_ops::clean_disk_caches(true);
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "drives": drives,
                        "reclaimable_cache_files": cache_files,
                        "reclaimable_cache_mb": cache_mb,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!("=== Obuntu Storage Summary (replaces cleanmgr.exe / Storage Sense) ===");
                for d in &drives {
                    println!(
                        "  {}  {:.2} GB used / {:.2} GB total ({:.2} GB free)",
                        d.drive, d.used_gb, d.total_gb, d.free_gb
                    );
                }
                println!("  Reclaimable caches: {cache_files} files (~{cache_mb} MB) — run `obuntu-win storage clean`");
            }
            Ok(())
        }
    }
}

// ============================================================================
// 6. Guarded Native Service Manager (`obuntu-win service ...`)
//    Replaces `services.msc` / MMC.exe while enforcing `protected_never_touch`!
// ============================================================================

pub fn service_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    let svcs = ServicesManifest::embedded()?;
    match sub {
        "start" | "stop" | "disable" | "demand" => {
            let name = args
                .get(2)
                .filter(|a| !a.starts_with('-'))
                .ok_or("usage: obuntu-win service start|stop|disable|demand <ServiceName>")?;
            if sub != "start" && svcs.is_protected(name) {
                return Err(format!(
                    "[security-guard] REFUSED to {sub} protected Windows service '{name}'"
                ));
            }
            if dry_run {
                println!("[dry-run] Would {sub} service '{name}'");
                return Ok(());
            }
            match sub {
                "start" => {
                    let ok = Command::new("sc.exe")
                        .args(["start", name])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    println!("[service] start {name} (ok={ok})");
                }
                "stop" => {
                    let ok = Command::new("sc.exe")
                        .args(["stop", name])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    println!("[service] stop {name} (ok={ok})");
                }
                "disable" => {
                    let ok = win_ops::set_service_start_mode(name, "disabled", true);
                    println!("[service] disable {name} (ok={ok})");
                }
                "demand" => {
                    let ok = win_ops::set_service_start_mode(name, "demand", false);
                    println!("[service] demand {name} (ok={ok})");
                }
                _ => {}
            }
            Ok(())
        }
        _ => {
            let out = Command::new("sc.exe")
                .args(["query", "type=", "service", "state=", "active"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("sc.exe failed: {e}"))?;
            let active: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.trim().strip_prefix("SERVICE_NAME:"))
                .map(|n| {
                    let name = n.trim();
                    serde_json::json!({
                        "name": name,
                        "protected": svcs.is_protected(name),
                    })
                })
                .collect();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&active).unwrap_or_default());
            } else {
                println!("=== Obuntu Active Services ({} running — replaces services.msc) ===", active.len());
                for item in &active {
                    let n = item["name"].as_str().unwrap_or("");
                    let p = if item["protected"].as_bool().unwrap_or(false) {
                        "[PROTECTED]"
                    } else {
                        "           "
                    };
                    println!("  {p} {n}");
                }
            }
            Ok(())
        }
    }
}
