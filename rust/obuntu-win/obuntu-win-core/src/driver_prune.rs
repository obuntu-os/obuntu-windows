//! Safe superseded OEM DriverStore planner (`pnputil /enum-drivers`).
//!
//! Over months of Windows Updates, `C:\Windows\System32\DriverStore\FileRepository`
//! accumulates 1-8 GB of older superseded OEM GPU/Wi-Fi/chipset packages (`oem*.inf`).
//! This module parses `pnputil /enum-drivers`, groups third-party drivers by
//! `(provider, original_name)`, ALWAYS keeps the newest version, and emits ONLY
//! strictly older superseded `oem*.inf` entries. Runtime deletion invokes
//! `pnputil /delete-driver <oem.inf>` WITHOUT `/force`, so Windows PnP itself
//! refuses to remove any package still bound to active hardware.

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InstalledDriver {
    pub published_name: String,
    pub original_name: String,
    pub provider_name: String,
    pub class_name: String,
    pub version_raw: String,
    pub date_raw: String,
    pub version_tuple: (u32, u32, u32, u32),
    pub date_key: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriverPrunePlan {
    pub total_oem_drivers: usize,
    pub keep_count: usize,
    pub superseded: Vec<InstalledDriver>,
}

fn parse_version_tuple(raw: &str) -> (u32, u32, u32, u32) {
    // Handles both "06/14/2025 32.0.15.6636" and plain "32.0.15.6636"
    let ver_part = raw
        .split_whitespace()
        .find(|tok| tok.contains('.'))
        .unwrap_or(raw)
        .trim();
    let mut parts = ver_part
        .split('.')
        .map(|p| p.parse::<u32>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn parse_date_key(raw: &str) -> u32 {
    // Parses MM/DD/YYYY (standard pnputil format) -> YYYYMMDD integer for sorting
    let date_part = raw
        .split_whitespace()
        .find(|tok| tok.contains('/'))
        .unwrap_or("")
        .trim();
    let nums: Vec<u32> = date_part
        .split('/')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    if nums.len() == 3 {
        let (m, d, y) = (nums[0], nums[1], nums[2]);
        return y * 10_000 + m * 100 + d;
    }
    0
}

/// Parses `pnputil.exe /enum-drivers` output into structured `InstalledDriver` records.
pub fn parse_pnputil_drivers(stdout: &str) -> Vec<InstalledDriver> {
    let mut out = Vec::new();
    let mut cur_pub = String::new();
    let mut cur_orig = String::new();
    let mut cur_prov = String::new();
    let mut cur_class = String::new();
    let mut cur_ver = String::new();

    let flush = |out: &mut Vec<InstalledDriver>,
                 p: &mut String,
                 o: &mut String,
                 prov: &mut String,
                 cls: &mut String,
                 ver: &mut String| {
        if !p.is_empty() && !o.is_empty() {
            let date_raw = ver
                .split_whitespace()
                .find(|t| t.contains('/'))
                .unwrap_or("")
                .to_string();
            out.push(InstalledDriver {
                published_name: std::mem::take(p),
                original_name: std::mem::take(o),
                provider_name: std::mem::take(prov),
                class_name: std::mem::take(cls),
                version_tuple: parse_version_tuple(ver),
                date_key: parse_date_key(ver),
                date_raw,
                version_raw: std::mem::take(ver),
            });
        } else {
            p.clear();
            o.clear();
            prov.clear();
            cls.clear();
            ver.clear();
        }
    };

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(
                &mut out,
                &mut cur_pub,
                &mut cur_orig,
                &mut cur_prov,
                &mut cur_class,
                &mut cur_ver,
            );
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "published name" => {
                if !cur_pub.is_empty() {
                    flush(
                        &mut out,
                        &mut cur_pub,
                        &mut cur_orig,
                        &mut cur_prov,
                        &mut cur_class,
                        &mut cur_ver,
                    );
                }
                cur_pub = val.to_string();
            }
            "original name" => cur_orig = val.to_string(),
            "provider name" => cur_prov = val.to_string(),
            "class name" => cur_class = val.to_string(),
            "driver version" => cur_ver = val.to_string(),
            _ => {}
        }
    }
    flush(
        &mut out,
        &mut cur_pub,
        &mut cur_orig,
        &mut cur_prov,
        &mut cur_class,
        &mut cur_ver,
    );
    out
}

/// Identifies ONLY strictly superseded third-party `oem*.inf` driver packages.
/// Never touches inbox Microsoft drivers or the newest package in any `(provider, original_name)` group.
pub fn plan_superseded_drivers(drivers: &[InstalledDriver]) -> DriverPrunePlan {
    let mut groups: BTreeMap<(String, String), Vec<InstalledDriver>> = BTreeMap::new();
    let mut total_oem = 0usize;

    for d in drivers {
        let pub_low = d.published_name.to_ascii_lowercase();
        if !pub_low.starts_with("oem") || !pub_low.ends_with(".inf") {
            continue;
        }
        total_oem += 1;
        // Skip entries missing version info so we never guess
        if d.version_tuple == (0, 0, 0, 0) && d.date_key == 0 {
            continue;
        }
        let key = (
            d.provider_name.to_ascii_lowercase(),
            d.original_name.to_ascii_lowercase(),
        );
        groups.entry(key).or_default().push(d.clone());
    }

    let mut superseded = Vec::new();
    for (_key, mut list) in groups {
        if list.len() <= 1 {
            continue;
        }
        // Sort newest first by (version_tuple, date_key, published_name)
        list.sort_by(|a, b| {
            b.version_tuple
                .cmp(&a.version_tuple)
                .then_with(|| b.date_key.cmp(&a.date_key))
                .then_with(|| b.published_name.cmp(&a.published_name))
        });
        // Keep index 0 (newest); mark strictly older duplicates as superseded
        let newest_ver = list[0].version_tuple;
        let newest_date = list[0].date_key;
        for older in list.into_iter().skip(1) {
            if older.version_tuple < newest_ver
                || (older.version_tuple == newest_ver && older.date_key < newest_date)
            {
                superseded.push(older);
            }
        }
    }

    let keep_count = total_oem.saturating_sub(superseded.len());
    DriverPrunePlan {
        total_oem_drivers: total_oem,
        keep_count,
        superseded,
    }
}
