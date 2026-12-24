//! Phase 5 Native Win32 System Utilities Replacing Heavy Windows MMC Snap-Ins & Settings Pages:
//! - `hw`: Direct Win32 Registry / `GetSystemInfo` / `GetTickCount64` / `EnumDisplayDevicesW` hardware profiler (replaces `msinfo32.exe` / `dxdiag.exe`)
//! - `devices`: PnP/USB/Bluetooth/Problem device inspector + direct `DeviceIoControl` safe USB volume eject (`FSCTL_LOCK_VOLUME` -> `FSCTL_DISMOUNT_VOLUME` -> `IOCTL_STORAGE_EJECT_MEDIA`, replaces `devmgmt.msc` + `HotPlug.dll` tray icon!)
//! - `env`: Direct Registry User/System env & deduplicated `PATH` manager with `WM_SETTINGCHANGE` broadcast (replaces `sysdm.cpl`)
//! - `tasks`: Guarded Scheduled Tasks inspector/toggler (replaces `taskschd.msc`, strictly protecting Update/Defender/TRIM/Obuntu tasks)
//! - `firewall`: Windows Defender Firewall profile & rule viewer (replaces `wf.msc`, read-only/harden-only)
//! - `apps`: Direct Registry Uninstall inventory (<5 ms, replaces Settings > Installed Apps)

use crate::win_ops;
use obuntu_win_core::manifests::ServicesManifest;
use obuntu_win_core::simd_ops::active_simd_tier;
use obuntu_win_core::win_phase5_core::{
    classify_installed_app, is_protected_scheduled_task, merge_path_dedup,
    parse_netsh_firewall_profiles, parse_netsh_firewall_rules, parse_pnputil_devices,
    parse_schtasks_csv, remove_path_entry, HardwareSummary, InstalledAppEntry,
};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Graphics::Gdi::{EnumDisplayDevicesW, DISPLAY_DEVICEW};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, GetTickCount64, SYSTEM_INFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GENERIC_READ_WRITE: u32 = 0x8000_0000 | 0x4000_0000;
const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002D_4804;
const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

// ============================================================================
// 1. Hardware & System Profiler (`obuntu-win hw [--json]`)
// ============================================================================

pub fn collect_hardware_summary() -> HardwareSummary {
    let fp = win_ops::collect_footprint();
    let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut si) };
    let uptime_secs = unsafe { GetTickCount64() } / 1000;

    let cpu_model = win_ops::reg_query_sz(
        r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
    .map(|s| s.trim().to_string())
    .unwrap_or_else(|| "Unknown CPU".into());

    let bios_vendor = win_ops::reg_query_sz(
        r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
        "BIOSVendor",
    )
    .unwrap_or_default();
    let bios_version = win_ops::reg_query_sz(
        r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
        "BIOSVersion",
    )
    .unwrap_or_default();
    let board_product = win_ops::reg_query_sz(
        r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
        "BaseBoardProduct",
    )
    .or_else(|| {
        win_ops::reg_query_sz(
            r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
            "SystemProductName",
        )
    })
    .unwrap_or_default();

    let mut gpu_adapters = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut dd: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
        dd.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
        if unsafe { EnumDisplayDevicesW(std::ptr::null(), idx, &mut dd, 0) } == 0 {
            break;
        }
        idx += 1;
        let end = dd
            .DeviceString
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(dd.DeviceString.len());
        let name = String::from_utf16_lossy(&dd.DeviceString[..end]).trim().to_string();
        if !name.is_empty() && !gpu_adapters.contains(&name) {
            gpu_adapters.push(name);
        }
    }

    let secure_boot_enabled = win_ops::reg_query_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    .map(|v| v == 1);

    HardwareSummary {
        os_name: fp.os_name,
        cpu_model,
        logical_cores: si.dwNumberOfProcessors,
        simd_tier: active_simd_tier().to_string(),
        total_ram_mb: fp.total_ram_mb,
        used_ram_mb: fp.used_ram_mb,
        free_ram_mb: fp.free_ram_mb,
        uptime_secs,
        bios_vendor,
        bios_version,
        board_product,
        gpu_adapters,
        secure_boot_enabled,
    }
}

pub fn hw_cli(as_json: bool) {
    let hw = collect_hardware_summary();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&hw).unwrap_or_default());
        return;
    }
    let hrs = hw.uptime_secs / 3600;
    let mins = (hw.uptime_secs % 3600) / 60;
    println!("=== Obuntu Hardware & System Summary (replaces msinfo32.exe / dxdiag) ===");
    println!("  OS:          {}", hw.os_name);
    println!(
        "  CPU:         {} ({} logical cores, SIMD={})",
        hw.cpu_model, hw.logical_cores, hw.simd_tier
    );
    println!(
        "  RAM:         {} MB used / {} MB total ({} MB free)",
        hw.used_ram_mb, hw.total_ram_mb, hw.free_ram_mb
    );
    println!("  GPU(s):      {}", hw.gpu_adapters.join(", "));
    println!(
        "  Board/BIOS:  {} | {} {}",
        hw.board_product, hw.bios_vendor, hw.bios_version
    );
    println!(
        "  Security:    UEFI Secure Boot={:?} | Uptime={}h {:02}m",
        hw.secure_boot_enabled, hrs, mins
    );
}

// ============================================================================
// 2. Native PnP Device Inspector & Direct Win32 Safe USB Eject (`obuntu-win devices`)
// ============================================================================

pub fn safe_eject_volume(drive_letter: char) -> Result<(), String> {
    let drv = drive_letter.to_ascii_uppercase();
    if drv == 'C' {
        return Err("refusing to eject system drive C:".into());
    }
    let vol_w = to_wide(&format!(r"\\.\{drv}:"));
    let handle = unsafe {
        CreateFileW(
            vol_w.as_ptr(),
            GENERIC_READ_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(format!("could not open volume \\\\.\\{drv}: (check drive letter or close open files)"));
    }

    let mut returned = 0u32;
    let locked = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_LOCK_VOLUME,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    } != 0;
    if !locked {
        unsafe { CloseHandle(handle) };
        return Err(format!("drive {drv}: is busy (close apps/files using {drv}:\\ first)"));
    }

    let dismounted = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_DISMOUNT_VOLUME,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    } != 0;

    // Allow media removal (PREVENT_MEDIA_REMOVAL = 0u8) then eject
    let allow: u8 = 0;
    unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_MEDIA_REMOVAL,
            &allow as *const u8 as *const _,
            1,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_EJECT_MEDIA,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
        CloseHandle(handle);
    }

    if !dismounted {
        return Err(format!("locked {drv}: but dismount failed"));
    }
    Ok(())
}

pub fn devices_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    if sub == "eject" {
        let drv = args
            .get(2)
            .and_then(|s| s.chars().next())
            .ok_or("usage: obuntu-win devices eject <DriveLetter>")?;
        safe_eject_volume(drv)?;
        if as_json {
            println!("{}", serde_json::json!({ "drive": format!("{}:", drv.to_ascii_uppercase()), "ejected": true }));
        } else {
            println!("[devices] Safely locked, dismounted, and ejected {}:\\ (safe to unplug).", drv.to_ascii_uppercase());
        }
        return Ok(());
    }

    let mut cmd_args = vec!["/enum-devices", "/connected"];
    if sub == "problem" {
        cmd_args = vec!["/enum-devices", "/problem"];
    }
    let out = Command::new("pnputil.exe")
        .args(&cmd_args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("pnputil failed: {e}"))?;
    let mut devs = parse_pnputil_devices(&String::from_utf8_lossy(&out.stdout));
    match sub {
        "usb" => devs.retain(|d| {
            d.instance_id.to_ascii_uppercase().starts_with("USB")
                || d.class_name.to_ascii_lowercase().contains("usb")
        }),
        "bluetooth" | "bt" => devs.retain(|d| {
            d.class_name.to_ascii_lowercase().contains("bluetooth")
                || d.instance_id.to_ascii_uppercase().starts_with("BTH")
        }),
        "problem" => devs.retain(|d| d.problem_code.is_some() || !d.status.eq_ignore_ascii_case("Started")),
        _ => {}
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&devs).unwrap_or_default());
    } else {
        println!(
            "=== Obuntu Devices ({sub}, {} connected — replaces devmgmt.msc) ===",
            devs.len()
        );
        for d in devs.iter().take(60) {
            let prob = d
                .problem_code
                .as_deref()
                .map(|p| format!(" [PROBLEM {p}]"))
                .unwrap_or_default();
            println!("  {:<22} {:<36} ({}){prob}", d.class_name, d.description, d.status);
        }
    }
    Ok(())
}

// ============================================================================
// 3. Native Environment Variable & PATH Manager (`obuntu-win env ...`)
// ============================================================================

fn broadcast_env_change() {
    let env_w = to_wide("Environment");
    let mut res: usize = 0;
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            env_w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut res,
        );
    }
}

fn read_all_reg_env(hive: HKEY, subkey: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let sub_w = to_wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } != 0 {
        return map;
    }
    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut data_buf = [0u8; 8192];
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
        let val = if data_len >= 2 {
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
        map.insert(name, val);
    }
    unsafe { RegCloseKey(hkey) };
    map
}

pub fn env_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let system = args.iter().any(|a| a == "--system");
    let (hive, subkey, reg_path) = if system {
        (
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        )
    } else {
        (HKEY_CURRENT_USER, r"Environment", r"HKCU\Environment")
    };

    let pos: Vec<&str> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let sub = pos.first().copied().unwrap_or("list");

    match sub {
        "get" => {
            let key = pos.get(1).ok_or("usage: obuntu-win env get <NAME> [--system]")?;
            let val = win_ops::reg_query_sz(reg_path, key).unwrap_or_default();
            if as_json {
                println!("{}", serde_json::json!({ "name": key, "value": val, "system": system }));
            } else {
                println!("{val}");
            }
            Ok(())
        }
        "set" => {
            let key = pos.get(1).ok_or("usage: obuntu-win env set <NAME> <VALUE> [--system]")?;
            let val = pos.get(2).ok_or("usage: obuntu-win env set <NAME> <VALUE> [--system]")?;
            if dry_run {
                println!("[dry-run] Would set {reg_path}\\{key} = {val}");
            } else {
                win_ops::reg_set_sz(reg_path, key, val)?;
                broadcast_env_change();
                println!("[env] Set {key} (broadcast WM_SETTINGCHANGE).");
            }
            Ok(())
        }
        "unset" | "delete" => {
            let key = pos.get(1).ok_or("usage: obuntu-win env unset <NAME> [--system]")?;
            if dry_run {
                println!("[dry-run] Would delete {reg_path}\\{key}");
            } else {
                win_ops::reg_delete_value(reg_path, key);
                broadcast_env_change();
                println!("[env] Removed {key}.");
            }
            Ok(())
        }
        "path-add" | "path-remove" => {
            let dir = pos.get(1).ok_or("usage: obuntu-win env path-add|path-remove <DIR> [--system]")?;
            let cur = win_ops::reg_query_sz(reg_path, "Path").unwrap_or_default();
            let updated = if sub == "path-add" {
                merge_path_dedup(&cur, dir)
            } else {
                remove_path_entry(&cur, dir)
            };
            if dry_run {
                println!("[dry-run] Would update {reg_path}\\Path -> {updated}");
            } else {
                win_ops::reg_set_sz(reg_path, "Path", &updated)?;
                broadcast_env_change();
                println!("[env] Updated Path ({sub} '{dir}', broadcast WM_SETTINGCHANGE).");
            }
            Ok(())
        }
        _ => {
            let map = read_all_reg_env(hive, subkey);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&map).unwrap_or_default());
            } else {
                println!(
                    "=== Obuntu Environment Variables ({}, {} entries — replaces sysdm.cpl) ===",
                    if system { "System" } else { "User" },
                    map.len()
                );
                for (k, v) in &map {
                    let preview: String = v.chars().take(100).collect();
                    println!("  {k} = {preview}");
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 4. Guarded Scheduled Tasks Manager (`obuntu-win tasks ...`)
// ============================================================================

pub fn tasks_cli(args: &[String], dry_run: bool, as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("list");
    match sub {
        "disable" | "enable" => {
            let task = args
                .get(2)
                .filter(|a| !a.starts_with('-'))
                .ok_or("usage: obuntu-win tasks disable|enable <\\Task\\Path>")?;
            if sub == "disable" && is_protected_scheduled_task(task) {
                return Err(format!(
                    "[security-guard] REFUSED to disable protected scheduled task '{task}'"
                ));
            }
            let flag = if sub == "disable" { "/Disable" } else { "/Enable" };
            if dry_run {
                println!("[dry-run] schtasks /Change /TN \"{task}\" {flag}");
                return Ok(());
            }
            let ok = Command::new("schtasks.exe")
                .args(["/Change", "/TN", task, flag])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            println!("[tasks] {sub} {task} (ok={ok})");
            Ok(())
        }
        "bloat" => {
            let svcs = ServicesManifest::embedded()?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&svcs.scheduled_tasks_disable).unwrap_or_default()
                );
            } else {
                println!(
                    "=== Obuntu Curated Bloat Scheduled Tasks ({} safe targets) ===",
                    svcs.scheduled_tasks_disable.len()
                );
                for t in &svcs.scheduled_tasks_disable {
                    println!("  {t}");
                }
            }
            Ok(())
        }
        _ => {
            let out = Command::new("schtasks.exe")
                .args(["/Query", "/FO", "CSV", "/NH"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("schtasks failed: {e}"))?;
            let tasks = parse_schtasks_csv(&String::from_utf8_lossy(&out.stdout));
            if as_json {
                println!("{}", serde_json::to_string_pretty(&tasks).unwrap_or_default());
            } else {
                println!("=== Obuntu Scheduled Tasks ({} total — replaces taskschd.msc) ===", tasks.len());
                for t in tasks.iter().take(60) {
                    let p = if t.protected { "[PROTECTED]" } else { "           " };
                    println!("  {p} [{:<8}] {}", t.status, t.task_name);
                }
            }
            Ok(())
        }
    }
}

// ============================================================================
// 5. Windows Defender Firewall Viewer (`obuntu-win firewall ...`, Read-Only)
// ============================================================================

pub fn firewall_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    if sub == "rules" {
        let only_in = args.iter().any(|a| a == "--inbound");
        let only_out = args.iter().any(|a| a == "--outbound");
        let allow_only = args.iter().any(|a| a == "--allow-only");
        let out = Command::new("netsh.exe")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("netsh advfirewall failed: {e}"))?;
        let mut rules = parse_netsh_firewall_rules(&String::from_utf8_lossy(&out.stdout));
        rules.retain(|r| r.enabled);
        if only_in {
            rules.retain(|r| r.direction.eq_ignore_ascii_case("in"));
        } else if only_out {
            rules.retain(|r| r.direction.eq_ignore_ascii_case("out"));
        }
        if allow_only {
            rules.retain(|r| r.action.eq_ignore_ascii_case("allow"));
        }
        if as_json {
            println!("{}", serde_json::to_string_pretty(&rules).unwrap_or_default());
        } else {
            println!("=== Obuntu Firewall Active Rules ({} enabled — replaces wf.msc) ===", rules.len());
            for r in rules.iter().take(60) {
                println!(
                    "  [{:<3}] [{:<5}] {:<6} port={:<10} {}",
                    r.direction, r.action, r.protocol, r.local_port, r.name
                );
            }
        }
        return Ok(());
    }

    let out = Command::new("netsh.exe")
        .args(["advfirewall", "show", "allprofiles"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("netsh advfirewall failed: {e}"))?;
    let profiles = parse_netsh_firewall_profiles(&String::from_utf8_lossy(&out.stdout));
    if as_json {
        println!("{}", serde_json::to_string_pretty(&profiles).unwrap_or_default());
    } else {
        println!("=== Obuntu Windows Defender Firewall Profiles (replaces wf.msc) ===");
        for p in &profiles {
            println!(
                "  {:<10} state={} inbound={} outbound={}",
                p.profile,
                if p.enabled { "ON " } else { "OFF" },
                p.inbound_policy,
                p.outbound_policy
            );
        }
    }
    Ok(())
}

// ============================================================================
// 6. Native Registry Installed Apps Inventory (`obuntu-win apps ...`)
// ============================================================================

fn read_reg_sz_open(hkey: HKEY, name: &str) -> String {
    let name_w = to_wide(name);
    let mut buf = [0u16; 512];
    let mut bytes = (buf.len() * 2) as u32;
    let mut rtype = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut rtype,
            buf.as_mut_ptr() as *mut u8,
            &mut bytes,
        )
    };
    if rc == 0 && bytes >= 2 {
        let len = (bytes as usize / 2).min(buf.len());
        String::from_utf16_lossy(&buf[..len])
            .trim_end_matches('\0')
            .trim()
            .to_string()
    } else {
        String::new()
    }
}

fn read_reg_dword_open(hkey: HKEY, name: &str) -> u32 {
    let name_w = to_wide(name);
    let mut val = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut rtype = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null(),
            &mut rtype,
            &mut val as *mut u32 as *mut u8,
            &mut size,
        )
    };
    if rc == 0 { val } else { 0 }
}

fn scan_uninstall_hive(scope: &str, hive: HKEY, subkey: &str, out: &mut Vec<InstalledAppEntry>) {
    let sub_w = to_wide(subkey);
    let mut root_hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            hive,
            sub_w.as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE,
            &mut root_hkey,
        )
    } != 0
    {
        return;
    }
    let mut idx = 0u32;
    loop {
        let mut child_buf = [0u16; 256];
        let mut child_len = child_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                root_hkey,
                idx,
                child_buf.as_mut_ptr(),
                &mut child_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx += 1;
        let mut app_hkey: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(root_hkey, child_buf.as_ptr(), 0, KEY_QUERY_VALUE, &mut app_hkey) }
            == 0
        {
            let name = read_reg_sz_open(app_hkey, "DisplayName");
            let sys_comp = read_reg_dword_open(app_hkey, "SystemComponent");
            if !name.is_empty() && sys_comp == 0 {
                let version = read_reg_sz_open(app_hkey, "DisplayVersion");
                let publisher = read_reg_sz_open(app_hkey, "Publisher");
                let size_kb = read_reg_dword_open(app_hkey, "EstimatedSize") as u64;
                let (protected, bloat_candidate) = classify_installed_app(&name, &publisher);
                out.push(InstalledAppEntry {
                    scope: scope.to_string(),
                    name,
                    version,
                    publisher,
                    size_mb: size_kb / 1024,
                    protected,
                    bloat_candidate,
                });
            }
            unsafe { RegCloseKey(app_hkey) };
        }
    }
    unsafe { RegCloseKey(root_hkey) };
}

pub fn apps_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let only_bloat = args.iter().any(|a| a == "--bloat");
    let mut apps = Vec::new();
    scan_uninstall_hive(
        "HKLM",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_uninstall_hive(
        "HKLM32",
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    scan_uninstall_hive(
        "HKCU",
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
        &mut apps,
    );
    apps.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    apps.dedup_by(|a, b| a.name.eq_ignore_ascii_case(&b.name) && a.version == b.version);
    if only_bloat {
        apps.retain(|a| a.bloat_candidate && !a.protected);
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&apps).unwrap_or_default());
    } else {
        println!(
            "=== Obuntu Installed Win32 Apps ({} found — replaces Settings > Apps) ===",
            apps.len()
        );
        for a in &apps {
            let tag = if a.protected {
                "[PROT] "
            } else if a.bloat_candidate {
                "[BLOAT]"
            } else {
                "       "
            };
            println!(
                "  {tag} {:<40} {:<14} {:>5} MB  {}",
                a.name.chars().take(40).collect::<String>(),
                a.version.chars().take(14).collect::<String>(),
                a.size_mb,
                a.publisher
            );
        }
    }
    Ok(())
}
