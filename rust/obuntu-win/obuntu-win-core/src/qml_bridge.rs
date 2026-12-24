//! Phase 6 Pure-Rust Formatters & Parsers for Real Obuntu Quickshell `.qml` Compatibility.
//!
//! Translates native Windows data (Core Audio, `netsh wlan`, `ping.exe`, `EnumDisplayDevicesW`,
//! Secure Boot, Windows Defender) into the EXACT 1:1 stdout/JSON contracts parsed by all 72
//! real Obuntu Linux `.qml` files (`TopBar.qml`, `QuickPanel.qml`, `NetworkSection.qml`,
//! `SecureBootSection.qml`, `MalwareSection.qml`, `NotifyCenter.qml`, `AiHubOverlay.qml`).

use crate::subsystems::{AudioStatus, NetworkStatus};
use crate::win_utils::DisplayInfo;
use serde_json::{json, Value};

/// Formats `AudioStatus` in exact WirePlumber `wpctl get-volume` stdout format
/// parsed by `TopBar.qml:273` (`Volume: 0.75` or `Volume: 0.75 [MUTED]`).
pub fn format_wpctl_volume(st: &AudioStatus) -> String {
    let f = (st.volume_pct.min(100) as f32) / 100.0;
    if st.muted {
        format!("Volume: {f:.2} [MUTED]")
    } else {
        format!("Volume: {f:.2}")
    }
}

/// Parses a `wpctl set-volume` delta/value token (`"5%+"`, `"5%-"`, `"50%"`, `"0.75"`)
/// against `current_pct` and returns the target percentage `0..=100`.
pub fn parse_wpctl_volume_target(token: &str, current_pct: u8) -> Option<u8> {
    let t = token.trim();
    if let Some(prefix) = t.strip_suffix("%+") {
        let delta = prefix.parse::<u8>().ok()?;
        return Some(current_pct.saturating_add(delta).min(100));
    }
    if let Some(prefix) = t.strip_suffix("%-") {
        let delta = prefix.parse::<u8>().ok()?;
        return Some(current_pct.saturating_sub(delta));
    }
    if let Some(prefix) = t.strip_suffix('%') {
        let val = prefix.parse::<u8>().ok()?;
        return Some(val.min(100));
    }
    if let Ok(f) = t.parse::<f32>() {
        let pct = if f <= 1.5 { (f * 100.0).round() } else { f.round() };
        return Some(pct.clamp(0.0, 100.0) as u8);
    }
    None
}

/// Formats laptop brightness in exact `brightnessctl -m -c backlight` CSV format
/// parsed by `QuickPanel.qml:682` (`backlight,backlight,75,75%,100`).
pub fn format_brightnessctl_machine(pct: u8) -> String {
    let c = pct.min(100);
    format!("backlight,backlight,{c},{c}%,100")
}

/// Escapes `:` as `\:` for `nmcli -t` terse output (`QuickPanel.qml:569`).
pub fn escape_nmcli_terse(s: &str) -> String {
    s.replace('\\', "\\\\").replace(':', "\\:")
}

/// Parses `netsh wlan show networks mode=bssid` into `(ssid, signal_pct, security)` tuples
/// for `nmcli -t -f IN-USE,SSID,SIGNAL,SECURITY device wifi list`.
pub fn parse_netsh_wifi_scan(stdout: &str, active_ssid: Option<&str>) -> Vec<String> {
    let mut lines_out = Vec::new();
    let mut cur_ssid = String::new();
    let mut cur_auth = String::new();
    let mut cur_sig: u8 = 0;

    let flush = |out: &mut Vec<String>, ssid: &mut String, auth: &mut String, sig: &mut u8| {
        if !ssid.is_empty() {
            let in_use = active_ssid.map_or("", |a| if a == ssid.as_str() { "*" } else { "" });
            let sec = if auth.to_ascii_lowercase().contains("open") {
                ""
            } else if auth.is_empty() {
                "WPA2"
            } else {
                auth.as_str()
            };
            out.push(format!(
                "{in_use}:{}:{}:{}",
                escape_nmcli_terse(ssid),
                *sig,
                escape_nmcli_terse(sec)
            ));
            ssid.clear();
            auth.clear();
            *sig = 0;
        }
    };

    for raw in stdout.lines() {
        let line = raw.trim();
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key.starts_with("ssid ") && !key.starts_with("bssid") {
            flush(&mut lines_out, &mut cur_ssid, &mut cur_auth, &mut cur_sig);
            cur_ssid = val.to_string();
        } else if key == "authentication" {
            cur_auth = val.to_string();
        } else if key == "signal" {
            if let Ok(p) = val.trim_end_matches('%').trim().parse::<u8>() {
                if p > cur_sig {
                    cur_sig = p.min(100);
                }
            }
        }
    }
    flush(&mut lines_out, &mut cur_ssid, &mut cur_auth, &mut cur_sig);
    lines_out
}

/// Parses Windows `ping.exe -n 1` output into `(ok, rtt_ms)` for `obuntu-netinfo ping`.
pub fn parse_windows_ping_ms(stdout: &str) -> (bool, f64) {
    let low = stdout.to_ascii_lowercase();
    if let Some(pos) = low.find("time=") {
        let rest = &low[pos + 5..];
        let num: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if let Ok(ms) = num.parse::<f64>() {
            return (true, ms);
        }
    }
    if low.contains("time<1ms") {
        return (true, 0.5);
    }
    (false, -1.0)
}

/// Formats `SecureBootSection.qml` exact JSON contract (`obuntu-secureboot status --json`).
pub fn build_secureboot_qml_json(secure_boot_enabled: Option<bool>) -> Value {
    let on = secure_boot_enabled == Some(true);
    json!({
        "state": if on { "on" } else { "off" },
        "step": if on { "done" } else { "check" },
        "action": if on { "none" } else { "enable" },
        "uefi": secure_boot_enabled.is_some(),
        "secure_boot": on,
        "detail": if on {
            "UEFI Secure Boot is active on this Windows host."
        } else {
            "UEFI Secure Boot is off — enable it in UEFI firmware settings."
        }
    })
}

/// Formats `MalwareSection.qml` exact JSON contract (`obuntu-malware status --json`).
pub fn build_malware_qml_json(defender_ok: bool) -> Value {
    json!({
        "mode": if defender_ok { "full" } else { "off" },
        "healthy": defender_ok,
        "engine": "Windows Defender",
        "realtime": defender_ok,
        "quarantine_count": 0
    })
}

/// Formats `QuickPanel.qml:1431` exact JSON contract (`obuntu-display state`).
pub fn build_display_qml_json(displays: &[DisplayInfo]) -> Value {
    let monitors: Vec<Value> = displays
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "width": d.width,
                "height": d.height,
                "refresh": d.refresh_hz,
                "x": d.x,
                "y": d.y,
                "primary": d.primary,
                "scale": 1.0
            })
        })
        .collect();
    json!({
        "monitors": monitors,
        "can_revert": false
    })
}

/// Formats `NetworkSection.qml:130` exact JSON contract (`obuntu-netinfo active`).
pub fn build_netinfo_active_json(net: &NetworkStatus) -> Value {
    let dev = if net.wifi_ssid.is_some() {
        "Wi-Fi"
    } else if net.ethernet_up {
        "Ethernet"
    } else {
        ""
    };
    json!({
        "ok": net.connected,
        "dev": dev,
        "type": if net.wifi_ssid.is_some() { "wifi" } else if net.ethernet_up { "ethernet" } else { "none" },
        "ssid": net.wifi_ssid,
        "signal": net.wifi_signal_pct,
        "gateway": "1.1.1.1",
        "tailscale_ip": net.tailscale_ip
    })
}

/// Formats `QuickPanel.qml:1367` cooling/power JSON contract (`obuntu-cooling status --json`).
pub fn build_cooling_qml_json(active_scheme: &str) -> Value {
    let mode = match active_scheme.to_ascii_lowercase().as_str() {
        "saver" | "quiet" | "power-saver" => "quiet",
        "performance" | "high" => "performance",
        _ => "balanced",
    };
    json!({
        "mode": mode,
        "supported": true,
        "modes": ["quiet", "balanced", "performance"],
        "backend": "windows-powercfg"
    })
}

/// Formats `QuickPanel.qml:234` PulseAudio JSON sinks array (`pactl -f json list sinks`)
/// backed by Win32 Core Audio `IAudioEndpointVolume`.
pub fn build_pactl_sinks_json(audio: &AudioStatus) -> Value {
    let pct = audio.volume_pct.min(100);
    let raw_vol = ((pct as u32) * 65536) / 100;
    json!([
        {
            "index": 0,
            "name": "windows.default.render",
            "description": "Default Windows Audio Output",
            "state": "RUNNING",
            "mute": audio.muted,
            "active_port": "analog-output",
            "ports": [
                {
                    "name": "analog-output",
                    "description": "Default Windows Audio Output",
                    "availability": "available"
                }
            ],
            "volume": {
                "front-left": { "value": raw_vol, "value_percent": format!("{pct}%") },
                "front-right": { "value": raw_vol, "value_percent": format!("{pct}%") }
            }
        }
    ])
}

/// Maps Windows power scheme name to Linux `powerprofilesctl` profile name.
pub fn map_scheme_to_powerprofilesctl(active_scheme: &str) -> &'static str {
    match active_scheme.to_ascii_lowercase().as_str() {
        "saver" | "quiet" | "power-saver" => "power-saver",
        "performance" | "high" => "performance",
        _ => "balanced",
    }
}
