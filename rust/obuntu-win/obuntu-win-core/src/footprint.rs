//! System RAM / process / explorer / service / disk footprint accounting & diff reporting.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SystemFootprint {
    pub timestamp_utc: String,
    pub os_name: String,
    pub total_ram_mb: u64,
    pub used_ram_mb: u64,
    pub free_ram_mb: u64,
    pub process_count: usize,
    pub running_services: usize,
    #[serde(default)]
    pub svchost_count: usize,
    #[serde(default)]
    pub svchost_ram_mb: u64,
    #[serde(default)]
    pub mem_compression_mb: u64,
    pub explorer_running: bool,
    pub explorer_ram_mb: u64,
    pub waste_ram_mb: u64,
    pub c_free_gb: f64,
    pub active_shell: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FootprintDelta {
    pub ram_freed_mb: i64,
    pub processes_reduced: i64,
    #[serde(default)]
    pub svchost_reduced: i64,
    #[serde(default)]
    pub mem_compression_freed_mb: i64,
    pub explorer_ram_freed_mb: i64,
    pub waste_ram_freed_mb: i64,
    pub disk_freed_gb: f64,
}

impl SystemFootprint {
    pub fn diff_since(&self, before: &Self) -> FootprintDelta {
        FootprintDelta {
            ram_freed_mb: before.used_ram_mb as i64 - self.used_ram_mb as i64,
            processes_reduced: before.process_count as i64 - self.process_count as i64,
            svchost_reduced: before.svchost_count as i64 - self.svchost_count as i64,
            mem_compression_freed_mb: before.mem_compression_mb as i64
                - self.mem_compression_mb as i64,
            explorer_ram_freed_mb: before.explorer_ram_mb as i64 - self.explorer_ram_mb as i64,
            waste_ram_freed_mb: before.waste_ram_mb as i64 - self.waste_ram_mb as i64,
            disk_freed_gb: ((self.c_free_gb - before.c_free_gb) * 100.0).round() / 100.0,
        }
    }
}
