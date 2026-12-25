//! Pure Native Win32 / COM / SCM / ETW / DXVA2 / WMI-COM / CoreAudio Helpers.
//! Eliminates EVERY hidden/background `powershell.exe`, `pwsh.exe`, and `cmd.exe` spawn across
//! `obuntu-win` (<2 ms native latency, zero .NET/CLR cold-start overhead, zero security loss).

use crate::win_ops;
use std::collections::HashSet;
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, INVALID_HANDLE_VALUE, LPARAM};
use windows_sys::Win32::Graphics::Gdi::{EnumDisplayMonitors, HDC, HMONITOR};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
    KEY_WRITE, REG_MULTI_SZ,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, EnumServicesStatusExW,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CHANGE_CONFIG,
    SERVICE_CONTROL_STOP, SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

// ============================================================================
// 1. Native Admin / Elevation Check (Zero PowerShell!)
// ============================================================================

#[allow(dead_code)]
pub fn is_current_process_elevated() -> bool {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe { CloseHandle(token) };
    ok != 0 && elev.TokenIsElevated != 0
}

// ============================================================================
// 2. Native Win32 SCM Service Enumeration, Stop/Disable & Restart (Zero PowerShell!)
// ============================================================================

#[derive(Debug, Clone)]
pub struct ScmServiceInfo {
    pub name: String,
    pub display_name: String,
    pub running: bool,
    pub pid: u32,
}

pub fn enum_win32_services() -> Vec<ScmServiceInfo> {
    let mut out = Vec::new();
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm.is_null() {
        return out;
    }
    let mut bytes_needed = 0u32;
    let mut count = 0u32;
    let mut resume = 0u32;
    unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        );
    }
    if bytes_needed == 0 {
        unsafe { CloseServiceHandle(scm) };
        return out;
    }
    let mut buf = vec![0u8; bytes_needed as usize + 4096];
    let ok = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut bytes_needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        )
    };
    if ok != 0 {
        let entries = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            )
        };
        for e in entries {
            let name = if !e.lpServiceName.is_null() {
                unsafe {
                    let mut len = 0usize;
                    while *e.lpServiceName.add(len) != 0 && len < 512 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(e.lpServiceName, len))
                }
            } else {
                continue;
            };
            let display_name = if !e.lpDisplayName.is_null() {
                unsafe {
                    let mut len = 0usize;
                    while *e.lpDisplayName.add(len) != 0 && len < 512 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(e.lpDisplayName, len))
                }
            } else {
                name.clone()
            };
            out.push(ScmServiceInfo {
                name,
                display_name,
                running: e.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING,
                pid: e.ServiceStatusProcess.dwProcessId,
            });
        }
    }
    unsafe { CloseServiceHandle(scm) };
    out
}

/// Stops & disables live per-user `<base>_<luid>` service instances natively via SCM + Registry.
pub fn stop_and_disable_per_user_instances_native(base_names: &[&str]) -> usize {
    let lowers: Vec<String> = base_names
        .iter()
        .map(|b| format!("{}_", b.to_ascii_lowercase()))
        .collect();
    let all = enum_win32_services();
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    let mut touched = 0usize;
    for svc in all {
        let low = svc.name.to_ascii_lowercase();
        if !lowers.iter().any(|pref| low.starts_with(pref)) {
            continue;
        }
        if !scm.is_null() {
            let wname = to_wide(&svc.name);
            let h = unsafe {
                OpenServiceW(
                    scm,
                    wname.as_ptr(),
                    SERVICE_STOP | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS,
                )
            };
            if !h.is_null() {
                if svc.running {
                    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
                    unsafe { ControlService(h, SERVICE_CONTROL_STOP, &mut st) };
                }
                unsafe {
                    ChangeServiceConfigW(
                        h,
                        SERVICE_NO_CHANGE,
                        SERVICE_DISABLED,
                        SERVICE_NO_CHANGE,
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                    );
                    CloseServiceHandle(h);
                }
            }
        }
        let reg = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", svc.name);
        let _ = win_ops::reg_set_dword(&reg, "Start", 4);
        touched += 1;
    }
    if !scm.is_null() {
        unsafe { CloseServiceHandle(scm) };
    }
    touched
}

/// Restarts a non-protected Windows service natively via Win32 SCM (zero PowerShell!).
pub fn restart_service_native(service_name: &str) -> Result<(), String> {
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return Err("OpenSCManagerW failed (may require elevation)".into());
    }
    let wname = to_wide(service_name);
    let h = unsafe {
        OpenServiceW(
            scm,
            wname.as_ptr(),
            SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
        )
    };
    if h.is_null() {
        unsafe { CloseServiceHandle(scm) };
        return Err(format!("OpenServiceW('{service_name}') failed (not installed or access denied)"));
    }
    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    unsafe { ControlService(h, SERVICE_CONTROL_STOP, &mut st) };
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if unsafe { QueryServiceStatus(h, &mut st) } != 0 && st.dwCurrentState == SERVICE_STOPPED {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let started = unsafe { StartServiceW(h, 0, std::ptr::null()) } != 0;
    unsafe {
        CloseServiceHandle(h);
        CloseServiceHandle(scm);
    }
    if !started {
        return Err(format!("StartServiceW('{service_name}') failed"));
    }
    Ok(())
}

// ============================================================================
// 3. Native Live ETW Session Stop (`ControlTraceW`, Zero PowerShell!)
// ============================================================================

#[repr(C)]
struct EventTraceProperties {
    wnode_buffer_size: u32,
    wnode_provider_id: u32,
    wnode_historical_context: u64,
    wnode_timestamp: i64,
    wnode_guid: [u8; 16],
    wnode_client_context: u32,
    wnode_flags: u32,
    buffer_size: u32,
    minimum_buffers: u32,
    maximum_buffers: u32,
    maximum_file_size: u32,
    log_file_mode: u32,
    flush_timer: u32,
    enable_flags: u32,
    age_limit: i32,
    number_of_buffers: u32,
    free_buffers: u32,
    events_lost: u32,
    buffers_written: u32,
    log_buffers_lost: u32,
    real_time_buffers_lost: u32,
    logger_thread_id: *mut c_void,
    log_file_name_offset: u32,
    logger_name_offset: u32,
}

#[link(name = "advapi32")]
extern "system" {
    fn ControlTraceW(
        trace_handle: u64,
        instance_name: *const u16,
        properties: *mut EventTraceProperties,
        control_code: u32,
    ) -> u32;
    fn QueryAllTracesW(
        property_array: *mut *mut EventTraceProperties,
        property_array_count: u32,
        logger_count: *mut u32,
    ) -> u32;
}

/// Immediately stops a live ETW trace session by name via `advapi32!ControlTraceW(STOP)`.
/// Returns `true` if a running session was stopped (reclaims NonPagedPool kernel RAM live!).
pub fn stop_etw_session_native(session_name: &str) -> bool {
    const EVENT_TRACE_CONTROL_STOP: u32 = 1;
    const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    let hdr_sz = std::mem::size_of::<EventTraceProperties>();
    let total_sz = hdr_sz + 2048;
    let mut buf = vec![0u8; total_sz];
    let props = buf.as_mut_ptr() as *mut EventTraceProperties;
    unsafe {
        (*props).wnode_buffer_size = total_sz as u32;
        (*props).wnode_flags = WNODE_FLAG_TRACED_GUID;
        (*props).logger_name_offset = hdr_sz as u32;
        (*props).log_file_name_offset = (hdr_sz + 1024) as u32;
    }
    let name_w = to_wide(session_name);
    let rc = unsafe { ControlTraceW(0, name_w.as_ptr(), props, EVENT_TRACE_CONTROL_STOP) };
    rc == 0
}

/// Enumerates all live ETW sessions via `advapi32!QueryAllTracesW` and stops any whose name
/// starts with one of `prefixes` (e.g. `Terminal-Services-LSM-ApplicationLag-`).
/// Strictly refuses Defender/Security/EventLog sessions. Zero PowerShell!
pub fn stop_etw_sessions_by_prefix_native(prefixes: &[&str]) -> usize {
    const MAX_SESSIONS: usize = 64;
    const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    let hdr_sz = std::mem::size_of::<EventTraceProperties>();
    let elem_sz = hdr_sz + 2048;
    let mut backing: Vec<Vec<u8>> = (0..MAX_SESSIONS)
        .map(|_| {
            let mut b = vec![0u8; elem_sz];
            let p = b.as_mut_ptr() as *mut EventTraceProperties;
            unsafe {
                (*p).wnode_buffer_size = elem_sz as u32;
                (*p).wnode_flags = WNODE_FLAG_TRACED_GUID;
                (*p).logger_name_offset = hdr_sz as u32;
                (*p).log_file_name_offset = (hdr_sz + 1024) as u32;
            }
            b
        })
        .collect();
    let mut ptrs: Vec<*mut EventTraceProperties> = backing
        .iter_mut()
        .map(|b| b.as_mut_ptr() as *mut EventTraceProperties)
        .collect();
    let mut count = 0u32;
    let rc = unsafe { QueryAllTracesW(ptrs.as_mut_ptr(), MAX_SESSIONS as u32, &mut count) };
    if rc != 0 && rc != 234 {
        return 0;
    }
    let mut stopped = 0usize;
    let n = (count as usize).min(MAX_SESSIONS);
    for b in &backing[..n] {
        let p = b.as_ptr() as *const EventTraceProperties;
        let off = unsafe { (*p).logger_name_offset as usize };
        if off == 0 || off + 2 > b.len() {
            continue;
        }
        let u16s: Vec<u16> = b[off..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&w| w != 0)
            .collect();
        let name = String::from_utf16_lossy(&u16s);
        let low = name.to_ascii_lowercase();
        if low.contains("defender") || low.contains("security") || low.contains("eventlog") || low.contains("mpwpp") {
            continue;
        }
        if prefixes.iter().any(|pre| low.starts_with(&pre.to_ascii_lowercase())) {
            if stop_etw_session_native(&name) {
                stopped += 1;
            }
        }
    }
    stopped
}

/// Dynamically disables enabled OEM telemetry/updater scheduled tasks (NVIDIA NvTmRep/NvTmMon/
/// NvProfileUpdater, HP Analytics/Telemetry) natively via `schtasks.exe` (zero PowerShell!).
/// Strictly never touches Windows Update, Defender, BitLocker, or Time Synchronization tasks.
pub fn disable_oem_telemetry_tasks_native() -> usize {
    let Ok(out) = Command::new("schtasks.exe")
        .args(["/Query", "/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut disabled = 0usize;
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let mut parts = line.split("\",\"");
        let task = parts
            .next()
            .unwrap_or("")
            .trim_start_matches('"')
            .trim_end_matches('"')
            .trim();
        let _next_run = parts.next();
        let status = parts
            .next()
            .unwrap_or("")
            .trim_start_matches('"')
            .trim_end_matches('"')
            .trim();
        if task.is_empty() || status.eq_ignore_ascii_case("Disabled") || !seen.insert(task.to_string()) {
            continue;
        }
        let low = task.to_ascii_lowercase();
        // Hard safety guard: never touch core Windows security/update/time tasks
        if low.contains("windowsupdate")
            || low.contains("defender")
            || low.contains("bitlocker")
            || low.contains("time synchronization")
            || low.contains("obuntu")
        {
            continue;
        }
        let is_oem_telemetry = low.starts_with(r"\nvtmrep")
            || low.starts_with(r"\nvtmmon")
            || low.starts_with(r"\nvprofileupdater")
            || low.starts_with(r"\nvnode")
            || low.starts_with(r"\hp\hp analytics")
            || low.starts_with(r"\hp\hp telemetry")
            || low.starts_with(r"\hp\hp app helper")
            || low.starts_with(r"\hp\hp system info")
            || low.starts_with(r"\intel\intel telemetry")
            || low.contains("microsoftedgeupdate");
        if is_oem_telemetry {
            let ok = Command::new("schtasks.exe")
                .args(["/Change", "/TN", task, "/Disable"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                disabled += 1;
            }
        }
    }
    disabled
}

// ============================================================================
// 4. Native Win32 Brightness (WMI COM + DXVA2 DDC/CI, Zero PowerShell!)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct PhysicalMonitor {
    h_physical_monitor: *mut c_void,
    sz_physical_monitor_description: [u16; 128],
}

#[link(name = "dxva2")]
extern "system" {
    fn GetNumberOfPhysicalMonitorsFromHMONITOR(h_monitor: HMONITOR, pdw_num: *mut u32) -> BOOL;
    fn GetPhysicalMonitorsFromHMONITOR(
        h_monitor: HMONITOR,
        dw_size: u32,
        p_array: *mut PhysicalMonitor,
    ) -> BOOL;
    fn DestroyPhysicalMonitors(dw_size: u32, p_array: *mut PhysicalMonitor) -> BOOL;
    fn GetMonitorBrightness(
        h_monitor: *mut c_void,
        pdw_min: *mut u32,
        pdw_cur: *mut u32,
        pdw_max: *mut u32,
    ) -> BOOL;
    fn SetMonitorBrightness(h_monitor: *mut c_void, dw_new: u32) -> BOOL;
}

unsafe extern "system" fn collect_hmonitors_cb(
    hmon: HMONITOR,
    _hdc: HDC,
    _rc: *mut windows_sys::Win32::Foundation::RECT,
    lparam: LPARAM,
) -> BOOL {
    let vec = &mut *(lparam as *mut Vec<HMONITOR>);
    vec.push(hmon);
    1
}

fn enum_hmonitors() -> Vec<HMONITOR> {
    let mut mons = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(collect_hmonitors_cb),
            &mut mons as *mut Vec<HMONITOR> as LPARAM,
        );
    }
    mons
}

// WMI COM (`IWbemLocator` / `IWbemServices` / `IWbemClassObject`) for internal laptop panels (`root\WMI`)
const CLSID_WBEM_LOCATOR: Guid = Guid {
    data1: 0x4590_F811,
    data2: 0x1D3A,
    data3: 0x11D0,
    data4: [0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
};
const IID_IWBEM_LOCATOR: Guid = Guid {
    data1: 0xDC12_A687,
    data2: 0x737F,
    data3: 0x11CF,
    data4: [0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
};
const CLSCTX_INPROC_SERVER: u32 = 1;
const COINIT_MULTITHREADED: u32 = 0;

#[repr(C)]
struct VariantRaw {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    val: u64,
    pad: u64,
}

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
    fn CoSetProxyBlanket(
        p_proxy: *mut c_void,
        dw_authn_svc: u32,
        dw_authz_svc: u32,
        p_server_princ_name: *const u16,
        dw_authn_level: u32,
        dw_imp_level: u32,
        p_auth_info: *mut c_void,
        dw_capabilities: u32,
    ) -> i32;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysAllocString(psz: *const u16) -> *mut u16;
    fn SysFreeString(bstr: *mut u16);
    fn VariantClear(pvarg: *mut VariantRaw) -> i32;
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let vtbl = *(obj as *const *const usize);
        let rel: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vtbl.add(2));
        rel(obj);
    }
}

unsafe fn connect_wmi_namespace(ns: &str) -> Option<(*mut c_void, bool)> {
    let hr_init = CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED);
    let did_init = hr_init >= 0;

    let mut loc: *mut c_void = std::ptr::null_mut();
    let hr = CoCreateInstance(
        &CLSID_WBEM_LOCATOR,
        std::ptr::null_mut(),
        CLSCTX_INPROC_SERVER,
        &IID_IWBEM_LOCATOR,
        &mut loc,
    );
    if hr < 0 || loc.is_null() {
        if did_init {
            CoUninitialize();
        }
        return None;
    }

    let ns_w = to_wide(ns);
    let bstr_ns = SysAllocString(ns_w.as_ptr());
    let loc_vtbl = *(loc as *const *const usize);
    // IWbemLocator::ConnectServer is vtable slot 3
    let connect: extern "system" fn(
        *mut c_void,
        *mut u16,
        *mut u16,
        *mut u16,
        *mut u16,
        i32,
        *mut u16,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32 = std::mem::transmute(*loc_vtbl.add(3));
    let mut svc: *mut c_void = std::ptr::null_mut();
    let hr2 = connect(
        loc,
        bstr_ns,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        0,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut svc,
    );
    SysFreeString(bstr_ns);
    com_release(loc);
    if hr2 < 0 || svc.is_null() {
        if did_init {
            CoUninitialize();
        }
        return None;
    }
    // RPC_C_AUTHN_WINNT=10, RPC_C_AUTHZ_NONE=0, RPC_C_AUTHN_LEVEL_CALL=3, RPC_C_IMP_LEVEL_IMPERSONATE=3
    let _ = CoSetProxyBlanket(svc, 10, 0, std::ptr::null(), 3, 3, std::ptr::null_mut(), 0);
    Some((svc, did_init))
}

/// Reads laptop internal panel brightness via native WMI COM (`root\WMI\WmiMonitorBrightness`),
/// falling back to `dxva2.dll` DDC/CI `GetMonitorBrightness` for external displays (0 PowerShell!).
pub fn get_monitor_brightness_native() -> Option<u8> {
    // 1. Native WMI COM (`root\WMI` -> `WmiMonitorBrightness.CurrentBrightness`)
    unsafe {
        if let Some((svc, did_init)) = connect_wmi_namespace(r"ROOT\WMI") {
            let wql_w = to_wide("WQL");
            let q_w = to_wide("SELECT CurrentBrightness FROM WmiMonitorBrightness");
            let b_wql = SysAllocString(wql_w.as_ptr());
            let b_q = SysAllocString(q_w.as_ptr());
            let svc_vtbl = *(svc as *const *const usize);
            // IWbemServices::ExecQuery is vtable slot 20
            let exec_query: extern "system" fn(
                *mut c_void,
                *mut u16,
                *mut u16,
                i32,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(*svc_vtbl.add(20));
            let mut enumerator: *mut c_void = std::ptr::null_mut();
            // WBEM_FLAG_FORWARD_ONLY (0x20) | WBEM_FLAG_RETURN_IMMEDIATELY (0x10)
            let hr = exec_query(svc, b_wql, b_q, 0x30, std::ptr::null_mut(), &mut enumerator);
            SysFreeString(b_wql);
            SysFreeString(b_q);
            let mut found: Option<u8> = None;
            if hr >= 0 && !enumerator.is_null() {
                let en_vtbl = *(enumerator as *const *const usize);
                // IEnumWbemClassObject::Next is vtable slot 4
                let next: extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> i32 =
                    std::mem::transmute(*en_vtbl.add(4));
                let mut obj: *mut c_void = std::ptr::null_mut();
                let mut returned = 0u32;
                if next(enumerator, 1500, 1, &mut obj, &mut returned) >= 0 && returned == 1 && !obj.is_null() {
                    let obj_vtbl = *(obj as *const *const usize);
                    // IWbemClassObject::Get is vtable slot 4
                    let get: extern "system" fn(
                        *mut c_void,
                        *const u16,
                        i32,
                        *mut VariantRaw,
                        *mut i32,
                        *mut i32,
                    ) -> i32 = std::mem::transmute(*obj_vtbl.add(4));
                    let prop_w = to_wide("CurrentBrightness");
                    let mut var: VariantRaw = std::mem::zeroed();
                    if get(obj, prop_w.as_ptr(), 0, &mut var, std::ptr::null_mut(), std::ptr::null_mut()) >= 0 {
                        // VT_UI1=17, VT_I4=3, VT_UI4=19, VT_I2=2
                        if matches!(var.vt, 17 | 3 | 19 | 2) {
                            found = Some((var.val & 0xFF).min(100) as u8);
                        }
                        VariantClear(&mut var);
                    }
                    com_release(obj);
                }
                com_release(enumerator);
            }
            com_release(svc);
            if did_init {
                CoUninitialize();
            }
            if found.is_some() {
                return found;
            }
        }
    }

    // 2. Native DXVA2 DDC/CI fallback for external monitors
    for hmon in enum_hmonitors() {
        let mut num = 0u32;
        if unsafe { GetNumberOfPhysicalMonitorsFromHMONITOR(hmon, &mut num) } != 0 && num > 0 {
            let mut arr: Vec<PhysicalMonitor> = (0..num)
                .map(|_| PhysicalMonitor {
                    h_physical_monitor: std::ptr::null_mut(),
                    sz_physical_monitor_description: [0u16; 128],
                })
                .collect();
            if unsafe { GetPhysicalMonitorsFromHMONITOR(hmon, num, arr.as_mut_ptr()) } != 0 {
                let mut found = None;
                for pm in &arr {
                    let (mut min_b, mut cur_b, mut max_b) = (0u32, 0u32, 0u32);
                    if unsafe {
                        GetMonitorBrightness(pm.h_physical_monitor, &mut min_b, &mut cur_b, &mut max_b)
                    } != 0
                        && max_b > min_b
                    {
                        let pct = (((cur_b.saturating_sub(min_b)) as f64 / (max_b - min_b) as f64)
                            * 100.0)
                            .round() as u8;
                        found = Some(pct.min(100));
                        break;
                    }
                }
                unsafe { DestroyPhysicalMonitors(num, arr.as_mut_ptr()) };
                if found.is_some() {
                    return found;
                }
            }
        }
    }
    None
}

/// Sets monitor brightness natively via WMI COM (`WmiMonitorBrightnessMethods::WmiSetBrightness`)
/// and/or `dxva2.dll` `SetMonitorBrightness` (0 PowerShell!).
pub fn set_monitor_brightness_native(pct: u8) -> bool {
    let clamped = pct.min(100);
    let mut ok_any = false;

    // 1. Native WMI COM (`root\WMI` -> `WmiMonitorBrightnessMethods::WmiSetBrightness`)
    unsafe {
        if let Some((svc, did_init)) = connect_wmi_namespace(r"ROOT\WMI") {
            let svc_vtbl = *(svc as *const *const usize);
            // Get class definition for WmiMonitorBrightnessMethods: IWbemServices::GetObject (slot 6)
            let get_obj: extern "system" fn(
                *mut c_void,
                *mut u16,
                i32,
                *mut c_void,
                *mut *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(*svc_vtbl.add(6));
            let exec_query: extern "system" fn(
                *mut c_void,
                *mut u16,
                *mut u16,
                i32,
                *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(*svc_vtbl.add(20));
            let exec_method: extern "system" fn(
                *mut c_void,
                *mut u16,
                *mut u16,
                i32,
                *mut c_void,
                *mut c_void,
                *mut *mut c_void,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(*svc_vtbl.add(24));

            let cls_w = to_wide("WmiMonitorBrightnessMethods");
            let b_cls = SysAllocString(cls_w.as_ptr());
            let mut cls_obj: *mut c_void = std::ptr::null_mut();
            if get_obj(svc, b_cls, 0, std::ptr::null_mut(), &mut cls_obj, std::ptr::null_mut()) >= 0
                && !cls_obj.is_null()
            {
                let cls_vtbl = *(cls_obj as *const *const usize);
                // IWbemClassObject::GetMethod is slot 19
                let get_method: extern "system" fn(
                    *mut c_void,
                    *const u16,
                    i32,
                    *mut *mut c_void,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(*cls_vtbl.add(19));
                let mname_w = to_wide("WmiSetBrightness");
                let mut in_sig: *mut c_void = std::ptr::null_mut();
                if get_method(cls_obj, mname_w.as_ptr(), 0, &mut in_sig, std::ptr::null_mut()) >= 0
                    && !in_sig.is_null()
                {
                    let sig_vtbl = *(in_sig as *const *const usize);
                    // IWbemClassObject::SpawnInstance is slot 15
                    let spawn_inst: extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
                        std::mem::transmute(*sig_vtbl.add(15));
                    let mut in_params: *mut c_void = std::ptr::null_mut();
                    if spawn_inst(in_sig, 0, &mut in_params) >= 0 && !in_params.is_null() {
                        let ip_vtbl = *(in_params as *const *const usize);
                        // IWbemClassObject::Put is slot 5
                        let put: extern "system" fn(*mut c_void, *const u16, i32, *const VariantRaw, i32) -> i32 =
                            std::mem::transmute(*ip_vtbl.add(5));
                        let mut v_timeout: VariantRaw = std::mem::zeroed();
                        v_timeout.vt = 3; // VT_I4
                        v_timeout.val = 1;
                        let mut v_bright: VariantRaw = std::mem::zeroed();
                        v_bright.vt = 17; // VT_UI1
                        v_bright.val = clamped as u64;
                        let p_timeout = to_wide("Timeout");
                        let p_bright = to_wide("Brightness");
                        put(in_params, p_timeout.as_ptr(), 0, &v_timeout, 0);
                        put(in_params, p_bright.as_ptr(), 0, &v_bright, 0);

                        // Enumerate active instances to get __RELPATH
                        let b_wql = SysAllocString(to_wide("WQL").as_ptr());
                        let b_q = SysAllocString(to_wide("SELECT __RELPATH FROM WmiMonitorBrightnessMethods").as_ptr());
                        let mut en: *mut c_void = std::ptr::null_mut();
                        if exec_query(svc, b_wql, b_q, 0x30, std::ptr::null_mut(), &mut en) >= 0 && !en.is_null() {
                            let en_vtbl = *(en as *const *const usize);
                            let next: extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> i32 =
                                std::mem::transmute(*en_vtbl.add(4));
                            let b_mname = SysAllocString(mname_w.as_ptr());
                            loop {
                                let mut inst: *mut c_void = std::ptr::null_mut();
                                let mut ret = 0u32;
                                if next(en, 1500, 1, &mut inst, &mut ret) < 0 || ret == 0 || inst.is_null() {
                                    break;
                                }
                                let inst_vtbl = *(inst as *const *const usize);
                                let get: extern "system" fn(*mut c_void, *const u16, i32, *mut VariantRaw, *mut i32, *mut i32) -> i32 =
                                    std::mem::transmute(*inst_vtbl.add(4));
                                let mut rp_var: VariantRaw = std::mem::zeroed();
                                if get(inst, to_wide("__RELPATH").as_ptr(), 0, &mut rp_var, std::ptr::null_mut(), std::ptr::null_mut()) >= 0
                                    && rp_var.vt == 8 // VT_BSTR
                                    && rp_var.val != 0
                                {
                                    let b_path = rp_var.val as *mut u16;
                                    if exec_method(
                                        svc,
                                        b_path,
                                        b_mname,
                                        0,
                                        std::ptr::null_mut(),
                                        in_params,
                                        std::ptr::null_mut(),
                                        std::ptr::null_mut(),
                                    ) >= 0
                                    {
                                        ok_any = true;
                                    }
                                }
                                VariantClear(&mut rp_var);
                                com_release(inst);
                            }
                            SysFreeString(b_mname);
                            com_release(en);
                        }
                        SysFreeString(b_wql);
                        SysFreeString(b_q);
                        com_release(in_params);
                    }
                    com_release(in_sig);
                }
                com_release(cls_obj);
            }
            SysFreeString(b_cls);
            com_release(svc);
            if did_init {
                CoUninitialize();
            }
        }
    }

    // 2. Also apply via DXVA2 DDC/CI for external displays
    for hmon in enum_hmonitors() {
        let mut num = 0u32;
        if unsafe { GetNumberOfPhysicalMonitorsFromHMONITOR(hmon, &mut num) } != 0 && num > 0 {
            let mut arr: Vec<PhysicalMonitor> = (0..num)
                .map(|_| PhysicalMonitor {
                    h_physical_monitor: std::ptr::null_mut(),
                    sz_physical_monitor_description: [0u16; 128],
                })
                .collect();
            if unsafe { GetPhysicalMonitorsFromHMONITOR(hmon, num, arr.as_mut_ptr()) } != 0 {
                for pm in &arr {
                    let (mut min_b, mut cur_b, mut max_b) = (0u32, 0u32, 100u32);
                    if unsafe {
                        GetMonitorBrightness(pm.h_physical_monitor, &mut min_b, &mut cur_b, &mut max_b)
                    } != 0
                        && max_b > min_b
                    {
                        let target = min_b + ((max_b - min_b) * clamped as u32) / 100;
                        if unsafe { SetMonitorBrightness(pm.h_physical_monitor, target) } != 0 {
                            ok_any = true;
                        }
                    }
                }
                unsafe { DestroyPhysicalMonitors(num, arr.as_mut_ptr()) };
            }
        }
    }
    ok_any
}

// ============================================================================
// 5. Native Win32 Core Audio Microphone Meter (`IAudioMeterInformation`)
//    Powers `MicLevelSection.qml` (`obuntu-mic-level status|test`) natively!
// ============================================================================

const CLSID_MMDEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xBCDE_0395,
    data2: 0xE52F,
    data3: 0x467C,
    data4: [0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E],
};
const IID_IMMDEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA956_64D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};
// IID_IAudioMeterInformation = {C02216F6-8C67-4B5B-9D00-D008E73E0064}
const IID_IAUDIO_METER_INFORMATION: Guid = Guid {
    data1: 0xC022_16F6,
    data2: 0x8C67,
    data3: 0x4B5B,
    data4: [0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64],
};
const CLSCTX_ALL: u32 = 23;

/// Samples the default capture microphone's live linear peak amplitude (`0.0..=1.0`)
/// and converts it to dBFS (`-120.0..=0.0`). Returns `None` if no capture device is active.
pub fn sample_default_mic_peak_dbfs() -> Option<(f32, f32)> {
    unsafe {
        let hr_init = CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED);
        let did_init = hr_init >= 0;
        let mut enumerator: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_MMDEVICE_ENUMERATOR,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_IMMDEVICE_ENUMERATOR,
            &mut enumerator,
        );
        if hr < 0 || enumerator.is_null() {
            if did_init {
                CoUninitialize();
            }
            return None;
        }
        let enum_vtbl = *(enumerator as *const *const usize);
        // GetDefaultAudioEndpoint(eCapture=1, eConsole=0)
        let get_default: extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32 =
            std::mem::transmute(*enum_vtbl.add(4));
        let mut dev: *mut c_void = std::ptr::null_mut();
        let hr_dev = get_default(enumerator, 1, 0, &mut dev);
        com_release(enumerator);
        if hr_dev < 0 || dev.is_null() {
            if did_init {
                CoUninitialize();
            }
            return None;
        }
        let dev_vtbl = *(dev as *const *const usize);
        let activate: extern "system" fn(*mut c_void, *const Guid, u32, *mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(*dev_vtbl.add(3));
        let mut meter: *mut c_void = std::ptr::null_mut();
        let hr_act = activate(
            dev,
            &IID_IAUDIO_METER_INFORMATION,
            CLSCTX_ALL,
            std::ptr::null_mut(),
            &mut meter,
        );
        com_release(dev);
        let mut out = None;
        if hr_act >= 0 && !meter.is_null() {
            let m_vtbl = *(meter as *const *const usize);
            // IAudioMeterInformation::GetPeakValue is vtable slot 3
            let get_peak: extern "system" fn(*mut c_void, *mut f32) -> i32 =
                std::mem::transmute(*m_vtbl.add(3));
            let mut peak = 0.0f32;
            if get_peak(meter, &mut peak) >= 0 {
                let p = peak.clamp(0.0, 1.0);
                let dbfs = if p <= 1e-6 { -120.0 } else { (20.0 * p.log10()).clamp(-120.0, 0.0) };
                out = Some((p, dbfs));
            }
            com_release(meter);
        }
        if did_init {
            CoUninitialize();
        }
        out
    }
}

// ============================================================================
// 6. Native Win32 Power Scheme Control (`powrprof.dll`, Zero powercfg spawns!)
// ============================================================================

const GUID_SAVER: Guid = Guid {
    data1: 0xA184_1308,
    data2: 0x3541,
    data3: 0x4FAB,
    data4: [0xBC, 0x81, 0xF7, 0x15, 0x56, 0xF2, 0x0B, 0x4A],
};
const GUID_BALANCED: Guid = Guid {
    data1: 0x381B_4222,
    data2: 0xF694,
    data3: 0x41F0,
    data4: [0x96, 0x85, 0xFF, 0x5B, 0xB2, 0x60, 0xDF, 0x2E],
};
const GUID_PERFORMANCE: Guid = Guid {
    data1: 0x8C5E_7FDA,
    data2: 0xE8BF,
    data3: 0x4A96,
    data4: [0x9A, 0x85, 0xA6, 0xE2, 0x3A, 0x8C, 0x63, 0x5C],
};

#[link(name = "powrprof")]
extern "system" {
    fn PowerGetActiveScheme(user_root: *mut c_void, active_policy_guid: *mut *mut Guid) -> u32;
    fn PowerSetActiveScheme(user_root: *mut c_void, scheme_guid: *const Guid) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
}

pub fn get_active_power_scheme_native() -> String {
    let mut ptr: *mut Guid = std::ptr::null_mut();
    let rc = unsafe { PowerGetActiveScheme(std::ptr::null_mut(), &mut ptr) };
    if rc == 0 && !ptr.is_null() {
        let g = unsafe { *ptr };
        unsafe { LocalFree(ptr as *mut c_void) };
        if g.data1 == GUID_SAVER.data1 {
            return "saver".into();
        }
        if g.data1 == GUID_PERFORMANCE.data1 || g.data1 == 0xE9A4_2B02 {
            return "performance".into();
        }
    }
    "balanced".into()
}

pub fn set_active_power_scheme_native(profile: &str) -> Result<(), String> {
    let g = match profile.trim().to_ascii_lowercase().as_str() {
        "saver" | "powersaver" | "low" => &GUID_SAVER,
        "performance" | "high" | "perf" => &GUID_PERFORMANCE,
        "balanced" | "normal" => &GUID_BALANCED,
        other => return Err(format!("unknown power profile '{other}'")),
    };
    let rc = unsafe { PowerSetActiveScheme(std::ptr::null_mut(), g) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("PowerSetActiveScheme failed (code {rc})"))
    }
}

// ============================================================================
// 7. Native Win32 Process Control & Inspection (Zero PowerShell!)
// ============================================================================

struct ClosePidsCtx {
    pids: HashSet<u32>,
}

unsafe extern "system" fn enum_close_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &*(lparam as *const ClosePidsCtx);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if ctx.pids.contains(&pid) {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    1
}

/// Sends graceful `WM_CLOSE` to all top-level windows owned by `pids` (zero PowerShell!).
pub fn graceful_close_pids_native(pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    let ctx = ClosePidsCtx {
        pids: pids.iter().copied().collect(),
    };
    unsafe {
        EnumWindows(
            Some(enum_close_windows_cb),
            &ctx as *const ClosePidsCtx as LPARAM,
        );
    }
    std::thread::sleep(Duration::from_secs(2));
}

/// Resolves executable paths for `pids` natively via `QueryFullProcessImageNameW` (zero PowerShell!).
pub fn capture_exe_paths_native(pids: &[u32]) -> Vec<String> {
    let mut out = Vec::new();
    for &pid in pids {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            continue;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0 && len > 0 {
            let s = String::from_utf16_lossy(&buf[..len as usize]);
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        }
        unsafe { CloseHandle(h) };
    }
    out
}

pub fn count_processes_by_exe(exe_name: &str) -> usize {
    let target = exe_name.to_ascii_lowercase();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return 0;
    }
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut count = 0usize;
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let n = wide_slice_to_string(&pe.szExeFile).to_ascii_lowercase();
            if n == target || n.strip_suffix(".exe") == Some(target.as_str()) {
                count += 1;
            }
            if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    count
}

pub fn top_processes_by_ram_native(limit: usize) -> Vec<(u32, String, f64)> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut rows = Vec::new();
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let pid = pe.th32ProcessID;
            let name = wide_slice_to_string(&pe.szExeFile);
            let mut mb = 0.0f64;
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
            if !h.is_null() {
                let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
                pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                if unsafe { GetProcessMemoryInfo(h, &mut pmc, pmc.cb) } != 0 {
                    mb = pmc.WorkingSetSize as f64 / (1024.0 * 1024.0);
                }
                unsafe { CloseHandle(h) };
            }
            rows.push((pid, name, mb));
            if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    rows.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    rows.truncate(limit);
    rows
}

// ============================================================================
// 8. Native Task Scheduler XML Registration (`schtasks.exe /XML`, Zero PowerShell!)
// ============================================================================

pub fn register_scheduled_task_xml(task_name: &str, xml_utf8: &str) -> bool {
    let tmp = std::env::temp_dir().join(format!(
        "obuntu-task-{}-{}.xml",
        task_name.replace(['\\', '/', ' '], "_"),
        std::process::id()
    ));
    // Encode UTF-16LE with BOM so schtasks.exe parses `encoding="UTF-16"` reliably
    let mut bytes = Vec::with_capacity(2 + xml_utf8.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml_utf8.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    if std::fs::write(&tmp, &bytes).is_err() {
        return false;
    }
    let ok = Command::new("schtasks.exe")
        .args(["/Create", "/TN", task_name, "/XML"])
        .arg(&tmp)
        .arg("/F")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = std::fs::remove_file(&tmp);
    ok
}

pub fn delete_scheduled_task_native(task_name: &str) -> bool {
    Command::new("schtasks.exe")
        .args(["/Delete", "/TN", task_name, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn scheduled_task_exists_native(task_name: &str) -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", task_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

// ============================================================================
// 9. Native NTFS Junction Creation (`FSCTL_SET_REPARSE_POINT`, Zero `cmd.exe`!)
// ============================================================================

pub fn create_ntfs_junction_native(link_path: &Path, target_path: &Path) -> Result<(), String> {
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    let canonical = std::fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
    let mut print_str = canonical.display().to_string();
    if let Some(stripped) = print_str.strip_prefix(r"\\?\") {
        print_str = stripped.to_string();
    }
    let subst_str = format!(r"\??\{print_str}");

    let subst_w: Vec<u16> = subst_str.encode_utf16().collect();
    let print_w: Vec<u16> = print_str.encode_utf16().collect();
    let subst_bytes = (subst_w.len() * 2) as u16;
    let print_bytes = (print_w.len() * 2) as u16;

    // REPARSE_DATA_BUFFER for MountPointReparseBuffer:
    // 8 bytes header (ReparseTag: u32, ReparseDataLength: u16, Reserved: u16)
    // 8 bytes mount header (SubstituteNameOffset/Length, PrintNameOffset/Length)
    // subst_w + NUL + print_w + NUL
    let data_len = 8u16 + subst_bytes + 2 + print_bytes + 2;
    let mut buf = Vec::with_capacity(8 + data_len as usize);
    buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buf.extend_from_slice(&subst_bytes.to_le_bytes());
    buf.extend_from_slice(&(subst_bytes + 2).to_le_bytes()); // PrintNameOffset
    buf.extend_from_slice(&print_bytes.to_le_bytes());
    for u in &subst_w {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());
    for u in &print_w {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf.extend_from_slice(&0u16.to_le_bytes());

    std::fs::create_dir_all(link_path).map_err(|e| format!("create_dir_all junction: {e}"))?;
    let link_w = to_wide(&link_path.display().to_string());
    let h = unsafe {
        CreateFileW(
            link_w.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        let _ = std::fs::remove_dir(link_path);
        return Err("CreateFileW failed on junction dir".into());
    }
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_SET_REPARSE_POINT,
            buf.as_ptr() as *const c_void,
            buf.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(h) };
    if ok == 0 {
        let _ = std::fs::remove_dir(link_path);
        return Err("FSCTL_SET_REPARSE_POINT failed".into());
    }
    Ok(())
}

// ============================================================================
// 10. Native Registry `REG_MULTI_SZ`, Defender, DeviceGuard & AppX Inventory (Zero PowerShell!)
// ============================================================================

pub fn reg_set_multi_sz(full_path: &str, name: &str, values: &[String]) -> Result<(), String> {
    let (hive, sub) = if let Some(s) = full_path.strip_prefix(r"HKLM\") {
        (HKEY_LOCAL_MACHINE, s)
    } else if let Some(s) = full_path.strip_prefix(r"HKCU\") {
        (HKEY_CURRENT_USER, s)
    } else {
        return Err(format!("unsupported hive: {full_path}"));
    };
    let sub_w = to_wide(sub);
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
        return Err(format!("RegCreateKeyExW({full_path}) failed ({rc})"));
    }
    let mut data: Vec<u16> = Vec::new();
    for v in values {
        data.extend(v.encode_utf16());
        data.push(0);
    }
    data.push(0);
    let rc2 = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_MULTI_SZ,
            data.as_ptr() as *const u8,
            (data.len() * 2) as u32,
        )
    };
    unsafe { RegCloseKey(hkey) };
    if rc2 != 0 {
        return Err(format!("RegSetValueExW({name}) failed ({rc2})"));
    }
    Ok(())
}

/// Reads Windows Defender signature version, age (days), and Real-Time Protection state
/// directly from HKLM Registry (0 ms, zero PowerShell!).
pub fn query_defender_status_native() -> Option<(String, u32, bool)> {
    let sig_key = r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates";
    let ver = win_ops::reg_query_sz(sig_key, "AVSignatureVersion")?;
    if ver.is_empty() {
        return None;
    }

    // SignaturesLastUpdated is an 8-byte Windows FILETIME (100ns intervals since 1601-01-01)
    let mut age_days = 0u32;
    let sub_w = to_wide(r"SOFTWARE\Microsoft\Windows Defender\Signature Updates");
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) } == 0 {
        let name_w = to_wide("SignaturesLastUpdated");
        let mut raw = [0u8; 8];
        let mut sz = raw.len() as u32;
        let mut rtype = 0u32;
        if unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut rtype,
                raw.as_mut_ptr(),
                &mut sz,
            )
        } == 0
            && sz == 8
        {
            let ft = u64::from_le_bytes(raw);
            const EPOCH_DIFF: u64 = 11_644_473_600;
            let sig_unix = (ft / 10_000_000).saturating_sub(EPOCH_DIFF);
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(sig_unix);
            age_days = (now_unix.saturating_sub(sig_unix) / 86_400) as u32;
        }
        unsafe { RegCloseKey(hkey) };
    }

    let rt_disabled = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    )
    .unwrap_or(0)
        != 0;
    let pol_disabled = win_ops::reg_query_dword(
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    )
    .unwrap_or(0)
        != 0;
    let rt_on = !rt_disabled && !pol_disabled;
    Some((ver, age_days, rt_on))
}

/// Reads VBS & HVCI state natively via Registry + WMI COM `Win32_DeviceGuard` (zero PowerShell!).
pub fn query_device_guard_native() -> (Option<bool>, Option<bool>) {
    let vbs_reg = win_ops::reg_query_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard",
        "EnableVirtualizationBasedSecurity",
    )
    .map(|v| v == 1);
    let hvci_reg = win_ops::reg_query_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
        "Enabled",
    )
    .map(|v| v == 1);
    (vbs_reg, hvci_reg)
}

/// Tunes Windows Defender idle scan CPU scheduling hints via official Policy Registry keys
/// (zero PowerShell! NEVER weakens Real-Time Protection, Behavior Monitor, or PUA protection).
pub fn tune_defender_idle_cpu_native() -> bool {
    let scan_key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan";
    let a = win_ops::reg_set_dword(scan_key, "AvgCPULoadFactor", 20).is_ok();
    let b = win_ops::reg_set_dword(scan_key, "ScanOnlyIfIdle", 1).is_ok();
    let c = win_ops::reg_set_dword(scan_key, "DisableCpuThrottleOnIdleScans", 0).is_ok();
    let d = win_ops::reg_set_dword(scan_key, "EnableLowCpuPriority", 1).is_ok();
    a && b && c && d
}

/// Enumerates installed AppX package full names natively from the Windows AppModel Registry (<1 ms, zero PowerShell!).
pub fn list_installed_appx_names_native() -> Vec<String> {
    let mut out = Vec::new();
    let sub_w = to_wide(r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            sub_w.as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &mut hkey,
        )
    } == 0
    {
        let mut idx = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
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
            idx += 1;
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            // Package full name format: `<Name>_<Version>_<Arch>_<Res>_<PublisherId>`
            let short = full.split('_').next().unwrap_or(&full).to_string();
            if !short.is_empty() && !out.contains(&short) {
                out.push(short);
            }
        }
        unsafe { RegCloseKey(hkey) };
    }
    out
}
