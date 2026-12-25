//! Obuntu for Windows — Shared Core Library
//!
//! Compiles and unit-tests cleanly on both Linux and Windows so every invariant
//! (safety guards, 27-theme parity, Dwindle/Master tiling geometry, IPC protocol,
//! fuzzy launcher scoring, and footprint delta math) is verified cross-platform.

pub mod ai_control;
pub mod awake;
pub mod boot_greeter;
pub mod browsers;
pub mod driver_prune;
pub mod flea_compat;
pub mod footprint;
pub mod hotkeys;
pub mod ipc;
pub mod launcher;
pub mod layout;
pub mod linux_compat;
pub mod manifests;
pub mod ntfs_index;
pub mod obuntu_config;
pub mod plugins;
pub mod qml_bridge;
pub mod redact;
pub mod replacements;
pub mod simd_ops;
pub mod subsystems;
pub mod theme;
pub mod updates;
pub mod win_phase5_core;
pub mod win_utils;
pub mod wm_config;

#[cfg(test)]
mod tests;
