//! Native Win32 System Backends for Real Quickshell `.qml` (`obuntu-win sys ...`)
//! and Live Surgical Bloat Analyzer (`obuntu-win bloat-audit`):
//! - Sub-2ms direct Core Audio COM (`IMMDeviceEnumerator` / `IAudioEndpointVolume`) volume & mute
//!   control (0 PowerShell overhead, keeps `Audiosrv` 100% protected!)
//! - Direct `GetSystemPowerStatus` + `powercfg` scheme control
//! - Wi-Fi / Ethernet / Tailscale network status JSON
//! - Live `bloat-audit` scanning remaining reclaimable RAM, `svchost`, AutoLoggers, services,
//!   `Windows.edb`, caches, `hiberfil.sys`, `pagefile.sys`, and superseded OEM DriverStore packages.

use crate::win_ops;
use obuntu_win_core::driver_prune::{parse_pnputil_drivers, plan_superseded_drivers};
use obuntu_win_core::manifests::{Profile, ServicesManifest};
use obuntu_win_core::subsystems::{
    parse_netsh_wlan_interfaces, parse_powercfg_active_scheme, AudioStatus, BloatAuditReport,
    CombinedSysStatus, NetworkStatus, PowerStatus,
};
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// ============================================================================
// 1. Direct Win32 Core Audio COM (`IAudioEndpointVolume`, <2 ms, zero PowerShell)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// CLSID_MMDeviceEnumerator = {BCDE0395-E52F-467C-8E3D-C4579291692E}
const CLSID_MMDEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xBCDE_0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};

// IID_IMMDeviceEnumerator = {A95664D2-9614-4F35-A746-DE8DB63617E6}
const IID_IMMDEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA956_64D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};

// IID_IAudioEndpointVolume = {5CDF2C82-841E-4546-9722-0CF74078229A}
const IID_IAUDIO_ENDPOINT_VOLUME: Guid = Guid {
    data1: 0x5CDF_2C82,
    data2: 0x841E,
    data3: 0x4546,
    data4: [0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A],
};

const CLSCTX_ALL: u32 = 23;
const COINIT_MULTITHREADED: u32 = 0;

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        rclsid: *const Guid,
        p_unk_outer: *mut c_void,
        dw_cls_context: u32,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> i32;
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let vtbl = *(obj as *const *const usize);
        let release: extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(*vtbl.add(2));
        release(obj);
    }
}

unsafe fn with_default_endpoint_volume<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce(*mut c_void) -> Result<R, String>,
{
    let hr_init = CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED);
    let did_init = hr_init >= 0;

    let mut enumerator: *mut c_void = std::ptr::null_mut();
    let hr_enum = CoCreateInstance(
        &CLSID_MMDEVICE_ENUMERATOR,
        std::ptr::null_mut(),
        CLSCTX_ALL,
        &IID_IMMDEVICE_ENUMERATOR,
        &mut enumerator,
    );
    if hr_enum < 0 || enumerator.is_null() {
        if did_init {
            CoUninitialize();
        }
        return Err(format!("CoCreateInstance(MMDeviceEnumerator) failed (0x{:08x})", hr_enum as u32));
    }

    // IMMDeviceEnumerator::GetDefaultAudioEndpoint (vtable slot 4): eRender=0, eConsole=0
    let enum_vtbl = *(enumerator as *const *const usize);
    let get_default: extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
        std::mem::transmute(*enum_vtbl.add(4));
    let mut device: *mut c_void = std::ptr::null_mut();
    let hr_dev = get_default(enumerator, 0, 0, &mut device);
    com_release(enumerator);
    if hr_dev < 0 || device.is_null() {
        if did_init {
            CoUninitialize();
        }
        return Err(format!("GetDefaultAudioEndpoint failed (0x{:08x})", hr_dev as u32));
    }

    // IMMDevice::Activate (vtable slot 3)
    let dev_vtbl = *(device as *const *const usize);
    let activate: extern "system" fn(*mut c_void, *const Guid, u32, *mut c_void, *mut *mut c_void) -> i32 =
        std::mem::transmute(*dev_vtbl.add(3));
    let mut vol: *mut c_void = std::ptr::null_mut();
    let hr_act = activate(
        device,
        &IID_IAUDIO_ENDPOINT_VOLUME,
        CLSCTX_ALL,
        std::ptr::null_mut(),
        &mut vol,
    );
    com_release(device);
    if hr_act < 0 || vol.is_null() {
        if did_init {
            CoUninitialize();
        }
        return Err(format!("IMMDevice::Activate(IAudioEndpointVolume) failed (0x{:08x})", hr_act as u32));
    }

    let result = f(vol);
    com_release(vol);
    if did_init {
        CoUninitialize();
    }
    result
}

pub fn query_audio_status() -> AudioStatus {
    let res = unsafe {
        with_default_endpoint_volume(|vol| {
            let vtbl = *(vol as *const *const usize);
            let get_scalar: extern "system" fn(*mut c_void, *mut f32) -> i32 =
                std::mem::transmute(*vtbl.add(9));
            let get_mute: extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(*vtbl.add(15));
            let mut scalar: f32 = 0.0;
            let mut muted: i32 = 0;
            let hr1 = get_scalar(vol, &mut scalar);
            let hr2 = get_mute(vol, &mut muted);
            if hr1 < 0 || hr2 < 0 {
                return Err("IAudioEndpointVolume query failed".into());
            }
            let pct = (scalar.clamp(0.0, 1.0) * 100.0).round() as u8;
            Ok(AudioStatus {
                volume_pct: pct,
                muted: muted != 0,
                backend: "wasapi-coreaudio".into(),
            })
        })
    };
    res.unwrap_or_else(|_| AudioStatus {
        volume_pct: 0,
        muted: false,
        backend: "unavailable".into(),
    })
}

pub fn set_audio_volume_pct(pct: u8) -> Result<AudioStatus, String> {
    let clamped = pct.min(100);
    let level = clamped as f32 / 100.0;
    unsafe {
        with_default_endpoint_volume(|vol| {
            let vtbl = *(vol as *const *const usize);
            let set_scalar: extern "system" fn(*mut c_void, f32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(7));
            let hr = set_scalar(vol, level, std::ptr::null());
            if hr < 0 {
                return Err(format!("SetMasterVolumeLevelScalar failed (0x{:08x})", hr as u32));
            }
            Ok(())
        })?;
    }
    Ok(query_audio_status())
}

pub fn set_audio_mute(mute: bool) -> Result<AudioStatus, String> {
    unsafe {
        with_default_endpoint_volume(|vol| {
            let vtbl = *(vol as *const *const usize);
            let set_mute_fn: extern "system" fn(*mut c_void, i32, *const Guid) -> i32 =
                std::mem::transmute(*vtbl.add(14));
            let hr = set_mute_fn(vol, if mute { 1 } else { 0 }, std::ptr::null());
            if hr < 0 {
                return Err(format!("SetMute failed (0x{:08x})", hr as u32));
            }
            Ok(())
        })?;
    }
    Ok(query_audio_status())
}

// ============================================================================
// 2. Native Power & Network Status (for Quickshell TopBar.qml / ControlCenter)
// ============================================================================

pub fn query_power_status() -> PowerStatus {
    let mut sps: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetSystemPowerStatus(&mut sps) } != 0;
    let (battery_pct, on_ac, charging, remaining_mins) = if ok {
        let has_bat = (sps.BatteryFlag & 128) == 0 && sps.BatteryLifePercent <= 100;
        let pct = if has_bat { Some(sps.BatteryLifePercent) } else { None };
        let ac = sps.ACLineStatus == 1;
        let chg = (sps.BatteryFlag & 8) != 0;
        let mins = if sps.BatteryLifeTime != u32::MAX && sps.BatteryLifeTime > 0 {
            Some(sps.BatteryLifeTime / 60)
        } else {
            None
        };
        (pct, ac, chg, mins)
    } else {
        (None, true, false, None)
    };

    let active_scheme = Command::new("powercfg.exe")
        .arg("/getactivescheme")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_powercfg_active_scheme(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_else(|| "balanced".into());

    PowerStatus {
        battery_pct,
        on_ac,
        charging,
        remaining_mins,
        active_scheme,
    }
}

pub fn set_power_scheme(profile: &str) -> Result<PowerStatus, String> {
    let guid = match profile.trim().to_ascii_lowercase().as_str() {
        "saver" | "powersaver" | "low" => "a1841308-3541-4fab-bc81-f71556f20b4a",
        "performance" | "high" | "perf" => "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
        "balanced" | "normal" => "381b4222-f694-41f0-9685-ff5bb260df2e",
        other => return Err(format!("unknown power profile '{other}' (use balanced|performance|saver)")),
    };
    let ok = Command::new("powercfg.exe")
        .args(["/setactive", guid])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return Err(format!("powercfg /setactive {guid} failed (plan may not exist on this Modern Standby host)"));
    }
    Ok(query_power_status())
}

pub fn query_network_status() -> NetworkStatus {
    let (wifi_conn, wifi_ssid, wifi_sig) = Command::new("netsh.exe")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_netsh_wlan_interfaces(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or((false, None, None));

    let ethernet_up = Command::new("netsh.exe")
        .args(["interface", "show", "interface"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| {
                    let low = l.to_ascii_lowercase();
                    low.contains("connected") && low.contains("ethernet")
                })
        })
        .unwrap_or(false);

    let tailscale_ip = Command::new("tailscale.exe")
        .args(["ip", "-4"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    NetworkStatus {
        connected: wifi_conn || ethernet_up,
        wifi_ssid,
        wifi_signal_pct: wifi_sig,
        ethernet_up,
        tailscale_ip,
    }
}

pub fn sys_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let domain = args.get(1).map(String::as_str).unwrap_or("status");
    match domain {
        "audio" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("get");
            let status = match sub {
                "set" => {
                    let pct = args
                        .get(3)
                        .and_then(|v| v.parse::<u8>().ok())
                        .ok_or("usage: obuntu-win sys audio set <0..100>")?;
                    set_audio_volume_pct(pct)?
                }
                "up" => {
                    let step = args.get(3).and_then(|v| v.parse::<u8>().ok()).unwrap_or(5);
                    let cur = query_audio_status();
                    set_audio_volume_pct(cur.volume_pct.saturating_add(step).min(100))?
                }
                "down" => {
                    let step = args.get(3).and_then(|v| v.parse::<u8>().ok()).unwrap_or(5);
                    let cur = query_audio_status();
                    set_audio_volume_pct(cur.volume_pct.saturating_sub(step))?
                }
                "mute" => set_audio_mute(true)?,
                "unmute" => set_audio_mute(false)?,
                "toggle" => {
                    let cur = query_audio_status();
                    set_audio_mute(!cur.muted)?
                }
                _ => query_audio_status(),
            };
            if as_json {
                println!("{}", serde_json::to_string(&status).unwrap_or_default());
            } else {
                println!(
                    "[audio] volume={}% muted={} ({})",
                    status.volume_pct, status.muted, status.backend
                );
            }
            Ok(())
        }
        "power" => {
            let sub = args.get(2).map(String::as_str).unwrap_or("status");
            let status = match sub {
                "balanced" | "performance" | "saver" | "high" | "low" => set_power_scheme(sub)?,
                _ => query_power_status(),
            };
            if as_json {
                println!("{}", serde_json::to_string(&status).unwrap_or_default());
            } else {
                println!(
                    "[power] battery={:?}% on_ac={} charging={} scheme={}",
                    status.battery_pct, status.on_ac, status.charging, status.active_scheme
                );
            }
            Ok(())
        }
        "network" => {
            let status = query_network_status();
            if as_json {
                println!("{}", serde_json::to_string(&status).unwrap_or_default());
            } else {
                println!(
                    "[network] connected={} wifi={:?} ({:?}%) eth={} tailscale={:?}",
                    status.connected,
                    status.wifi_ssid,
                    status.wifi_signal_pct,
                    status.ethernet_up,
                    status.tailscale_ip
                );
            }
            Ok(())
        }
        _ => {
            let combined = CombinedSysStatus {
                audio: query_audio_status(),
                power: query_power_status(),
                network: query_network_status(),
            };
            if as_json {
                println!("{}", serde_json::to_string(&combined).unwrap_or_default());
            } else {
                println!(
                    "audio={}% (muted={}) | power={:?}% ({}) | net={} ({:?})",
                    combined.audio.volume_pct,
                    combined.audio.muted,
                    combined.power.battery_pct,
                    combined.power.active_scheme,
                    combined.network.connected,
                    combined.network.wifi_ssid
                );
            }
            Ok(())
        }
    }
}

// ============================================================================
// 3. Surgical Live Bloat Analyzer (`obuntu-win bloat-audit [--json]`)
// ============================================================================

fn file_size_mb(path: &str) -> u64 {
    std::fs::metadata(Path::new(path))
        .map(|m| m.len() / (1024 * 1024))
        .unwrap_or(0)
}

pub fn collect_bloat_audit() -> BloatAuditReport {
    let fp = win_ops::collect_footprint();
    let svchost_split_kb = win_ops::reg_query_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control",
        "SvcHostSplitThresholdInKB",
    );
    let svchost_reboot_pending = svchost_split_kb.unwrap_or(0) >= 33_554_432 && fp.svchost_count > 35;

    let mut active_slimmable_services = Vec::new();
    let mut active_telemetry_autologgers = Vec::new();

    if let Ok(svcs) = ServicesManifest::embedded() {
        // Query running services in one fast `sc.exe query state= active` call
        let running_set: std::collections::HashSet<String> = Command::new("sc.exe")
            .args(["query", "type=", "service", "state=", "active"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| {
                        let t = l.trim();
                        t.strip_prefix("SERVICE_NAME:")
                            .map(|n| n.trim().to_ascii_lowercase())
                    })
                    .collect()
            })
            .unwrap_or_default();

        for rule in svcs.tunable_services(Profile::Workstation, false, true) {
            if running_set.contains(&rule.name.to_ascii_lowercase()) {
                active_slimmable_services.push(rule.name.clone());
            }
        }
        for oem in svcs.safe_oem_services() {
            if running_set.contains(&oem.to_ascii_lowercase()) {
                active_slimmable_services.push(oem.to_string());
            }
        }
        for al in svcs.safe_autologgers() {
            let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\{al}");
            if win_ops::reg_query_dword(&key, "Start") == Some(1) {
                active_telemetry_autologgers.push(al.to_string());
            }
        }
    }

    let windows_edb_mb = file_size_mb(r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb");
    let hiberfil_mb = file_size_mb(r"C:\hiberfil.sys");
    let pagefile_mb = file_size_mb(r"C:\pagefile.sys");
    let (_, reclaimable_cache_mb) = win_ops::clean_disk_caches(true);

    let superseded_oem_drivers = Command::new("pnputil.exe")
        .arg("/enum-drivers")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let parsed = parse_pnputil_drivers(&String::from_utf8_lossy(&o.stdout));
            plan_superseded_drivers(&parsed).superseded.len()
        })
        .unwrap_or(0);

    let mut rep = BloatAuditReport {
        os_name: fp.os_name,
        used_ram_mb: fp.used_ram_mb,
        total_ram_mb: fp.total_ram_mb,
        process_count: fp.process_count,
        svchost_count: fp.svchost_count,
        svchost_ram_mb: fp.svchost_ram_mb,
        svchost_split_kb,
        svchost_reboot_pending,
        mem_compression_mb: fp.mem_compression_mb,
        explorer_ram_mb: fp.explorer_ram_mb,
        waste_ram_mb: fp.waste_ram_mb,
        active_slimmable_services,
        active_telemetry_autologgers,
        windows_edb_mb,
        reclaimable_cache_mb,
        hiberfil_mb,
        pagefile_mb,
        superseded_oem_drivers,
        estimated_reclaimable_ram_mb: 0,
        estimated_reclaimable_disk_mb: 0,
    };
    rep.compute_estimates();
    rep
}

pub fn run_bloat_audit_cli(as_json: bool) {
    let rep = collect_bloat_audit();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        return;
    }
    println!("=== Obuntu Surgical Bloat Audit ({}) ===", rep.os_name);
    println!(
        "  RAM Used / Total:          {} MB / {} MB ({} processes)",
        rep.used_ram_mb, rep.total_ram_mb, rep.process_count
    );
    println!(
        "  svchost.exe Sprawl:        {} instances ({} MB WS, split={:?} KB, reboot_needed={})",
        rep.svchost_count, rep.svchost_ram_mb, rep.svchost_split_kb, rep.svchost_reboot_pending
    );
    println!(
        "  Memory Compression / Waste: MemComp={} MB, Explorer={} MB, Waste={} MB",
        rep.mem_compression_mb, rep.explorer_ram_mb, rep.waste_ram_mb
    );
    println!(
        "  Running Slimmable Services: {} ({})",
        rep.active_slimmable_services.len(),
        if rep.active_slimmable_services.is_empty() {
            "none".into()
        } else {
            rep.active_slimmable_services.join(", ")
        }
    );
    println!(
        "  Active Telemetry AutoLoggers: {} ({})",
        rep.active_telemetry_autologgers.len(),
        if rep.active_telemetry_autologgers.is_empty() {
            "none".into()
        } else {
            rep.active_telemetry_autologgers.join(", ")
        }
    );
    println!(
        "  Disk Bloat:                Windows.edb={} MB, caches={} MB, superseded OEM drivers={}, hiberfil={} MB, pagefile={} MB",
        rep.windows_edb_mb,
        rep.reclaimable_cache_mb,
        rep.superseded_oem_drivers,
        rep.hiberfil_mb,
        rep.pagefile_mb
    );
    println!(
        "  Estimated Reclaimable:     ~{} MB RAM | ~{} MB disk (run `obuntu-win slim --prune-drivers`)",
        rep.estimated_reclaimable_ram_mb, rep.estimated_reclaimable_disk_mb
    );
}
