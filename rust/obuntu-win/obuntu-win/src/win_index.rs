//! Native Windows NTFS MFT/USN Journal Instant File Indexer (`obuntu-win index` / `obuntu-win search`).
//!
//! Replaces `WSearch` / `SearchIndexer.exe` / `Windows.edb` (150-400 MB RAM + 1-4 GB disk):
//! - Elevated: enumerates NTFS Master File Table records directly via `DeviceIoControl`
//!   (`FSCTL_QUERY_USN_JOURNAL` + `FSCTL_ENUM_USN_DATA`), reconstructing full paths from
//!   parent File Reference Numbers (FRNs) and ingesting filenames through SSE2 UTF-16LE fast paths.
//! - Non-elevated fallback: performs a fast directory walk over `%USERPROFILE%` (or `--root`).
//! - Persists a compact `OBIDX001` binary index protected by hardware SSE4.2 `CRC32C` in
//!   `%LOCALAPPDATA%\Obuntu\index\ntfs-<drive>.obidx`, searched in <3 ms via AVX2/SSE2 SIMD.

use obuntu_win_core::ntfs_index::{FlatFileIndex, IndexStats};
use obuntu_win_core::theme::default_state_root;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

const GENERIC_READ_FLAG: u32 = 0x8000_0000;
const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
const FSCTL_ENUM_USN_DATA: u32 = 0x0009_00B3;

#[repr(C)]
#[derive(Default)]
struct UsnJournalDataV0 {
    usn_journal_id: u64,
    first_usn: i64,
    next_usn: i64,
    lowest_valid_usn: i64,
    max_usn: i64,
    maximum_size: u64,
    allocation_delta: u64,
}

#[repr(C)]
struct MftEnumDataV0 {
    start_file_reference_number: u64,
    low_usn: i64,
    high_usn: i64,
}

#[repr(C)]
struct UsnRecordV2Header {
    record_length: u32,
    major_version: u16,
    minor_version: u16,
    file_reference_number: u64,
    parent_file_reference_number: u64,
    usn: i64,
    time_stamp: i64,
    reason: u32,
    source_info: u32,
    security_id: u32,
    file_attributes: u32,
    file_name_length: u16,
    file_name_offset: u16,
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

pub fn index_file_path(drive_letter: char) -> PathBuf {
    let ch = drive_letter.to_ascii_lowercase();
    default_state_root()
        .join("index")
        .join(format!("ntfs-{ch}.obidx"))
}

fn query_volume_serial(drive_letter: char) -> u64 {
    let root = to_wide(&format!("{}:\\", drive_letter.to_ascii_uppercase()));
    let mut serial: u32 = 0;
    let mut max_comp: u32 = 0;
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            &mut max_comp,
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    if ok != 0 {
        serial as u64
    } else {
        0
    }
}

struct MftNode {
    parent_frn: u64,
    name_utf16: Vec<u16>,
    is_dir: bool,
}

/// Attempts direct kernel NTFS MFT enumeration via `FSCTL_ENUM_USN_DATA` (requires Admin).
fn try_build_from_ntfs_mft(drive_letter: char) -> Result<FlatFileIndex, String> {
    let drv = drive_letter.to_ascii_uppercase();
    let vol_path = to_wide(&format!(r"\\.\{drv}:"));
    let handle = unsafe {
        CreateFileW(
            vol_path.as_ptr(),
            GENERIC_READ_FLAG,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(format!("cannot open volume \\\\.\\{drv}: (requires Administrator for direct MFT scan)"));
    }

    let mut journal = UsnJournalDataV0::default();
    let mut bytes_ret = 0u32;
    let q_ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            std::ptr::null(),
            0,
            &mut journal as *mut UsnJournalDataV0 as *mut _,
            std::mem::size_of::<UsnJournalDataV0>() as u32,
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    if q_ok == 0 {
        unsafe { CloseHandle(handle) };
        return Err("FSCTL_QUERY_USN_JOURNAL failed (volume may not be NTFS or journal inactive)".into());
    }

    let mut med = MftEnumDataV0 {
        start_file_reference_number: 0,
        low_usn: 0,
        high_usn: journal.next_usn,
    };
    let mut buf = vec![0u8; 256 * 1024];
    let mut nodes: HashMap<u64, MftNode> = HashMap::with_capacity(65_536);

    loop {
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_ENUM_USN_DATA,
                &med as *const MftEnumDataV0 as *const _,
                std::mem::size_of::<MftEnumDataV0>() as u32,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || returned <= 8 {
            break;
        }
        let next_frn = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let mut offset = 8usize;
        let end = returned as usize;
        while offset + std::mem::size_of::<UsnRecordV2Header>() <= end {
            let hdr = unsafe { &*(buf.as_ptr().add(offset) as *const UsnRecordV2Header) };
            let rec_len = hdr.record_length as usize;
            if rec_len == 0 || offset + rec_len > end {
                break;
            }
            if hdr.major_version == 2 && hdr.file_name_length > 0 {
                let name_start = offset + hdr.file_name_offset as usize;
                let name_bytes = hdr.file_name_length as usize;
                if name_start + name_bytes <= offset + rec_len {
                    let u16_count = name_bytes / 2;
                    let mut name_u16 = Vec::with_capacity(u16_count);
                    for i in 0..u16_count {
                        let b0 = buf[name_start + i * 2];
                        let b1 = buf[name_start + i * 2 + 1];
                        name_u16.push(u16::from_le_bytes([b0, b1]));
                    }
                    // Mask out sequence number in upper 16 bits for stable parent linking
                    let frn = hdr.file_reference_number & 0x0000_FFFF_FFFF_FFFF;
                    let parent_frn = hdr.parent_file_reference_number & 0x0000_FFFF_FFFF_FFFF;
                    let is_dir = (hdr.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    nodes.insert(
                        frn,
                        MftNode {
                            parent_frn,
                            name_utf16: name_u16,
                            is_dir,
                        },
                    );
                }
            }
            offset += rec_len;
        }
        med.start_file_reference_number = next_frn;
    }

    unsafe { CloseHandle(handle) };

    // Reconstruct full paths using memoized parent directory cache
    let root_prefix = format!("{drv}:\\");
    let mut dir_path_cache: HashMap<u64, String> = HashMap::with_capacity(nodes.len() / 8 + 16);
    dir_path_cache.insert(5, root_prefix.clone()); // NTFS root directory FRN is always 5

    fn resolve_dir(
        frn: u64,
        nodes: &HashMap<u64, MftNode>,
        cache: &mut HashMap<u64, String>,
        root_prefix: &str,
        depth: usize,
    ) -> Option<String> {
        if let Some(p) = cache.get(&frn) {
            return Some(p.clone());
        }
        if depth > 48 {
            return None;
        }
        let node = nodes.get(&frn)?;
        let parent_path = if node.parent_frn == frn || node.parent_frn == 5 {
            root_prefix.to_string()
        } else {
            resolve_dir(node.parent_frn, nodes, cache, root_prefix, depth + 1)?
        };
        let seg = String::from_utf16_lossy(&node.name_utf16);
        let full = if parent_path.ends_with('\\') {
            format!("{parent_path}{seg}")
        } else {
            format!("{parent_path}\\{seg}")
        };
        cache.insert(frn, full.clone());
        Some(full)
    }

    let mut idx = FlatFileIndex::with_capacity(format!("{drv}:"), nodes.len());
    idx.volume_serial = query_volume_serial(drv);
    idx.usn_journal_id = journal.usn_journal_id;
    idx.next_usn = journal.next_usn;
    idx.built_unix = now_unix();

    for (&frn, node) in &nodes {
        // Skip NTFS internal metadata entries ($MFT, $LogFile, etc.)
        if node.name_utf16.first() == Some(&(b'$' as u16)) {
            continue;
        }
        let parent = if node.parent_frn == 5 || node.parent_frn == frn {
            root_prefix.clone()
        } else if let Some(p) = resolve_dir(
            node.parent_frn,
            &nodes,
            &mut dir_path_cache,
            &root_prefix,
            0,
        ) {
            p
        } else {
            continue;
        };
        let seg = String::from_utf16_lossy(&node.name_utf16);
        let full_path = if parent.ends_with('\\') {
            format!("{parent}{seg}")
        } else {
            format!("{parent}\\{seg}")
        };
        idx.add_utf16_name_entry(&full_path, &node.name_utf16, 0, node.is_dir);
    }

    Ok(idx)
}

fn walk_dir_fallback(root: &Path, idx: &mut FlatFileIndex, max_depth: usize, max_entries: usize) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > max_depth || idx.entries.len() >= max_entries {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if idx.entries.len() >= max_entries {
                break;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let low_name = name.to_ascii_lowercase();
            // Skip massive noisy cache/build dirs during unprivileged walk
            if matches!(low_name.as_str(), ".git" | "node_modules" | "$recycle.bin" | "system volume information") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let is_dir = ft.is_dir();
            let size = if is_dir {
                0
            } else {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            };
            let full = path.display().to_string();
            idx.add_entry(&full, &name, size, is_dir);
            if is_dir && !ft.is_symlink() {
                stack.push((path, depth + 1));
            }
        }
    }
}

/// Builds a fresh flat index: uses direct NTFS MFT/USN scan when elevated (and no custom `--root`),
/// or falls back cleanly to a fast directory walk when running unprivileged.
pub fn build_index(drive_letter: char, custom_root: Option<&Path>) -> Result<(FlatFileIndex, &'static str), String> {
    if let Some(root) = custom_root {
        let mut idx = FlatFileIndex::with_capacity(root.display().to_string(), 16_384);
        idx.built_unix = now_unix();
        walk_dir_fallback(root, &mut idx, 12, 250_000);
        return Ok((idx, "walk-custom"));
    }

    if let Ok(idx) = try_build_from_ntfs_mft(drive_letter) {
        return Ok((idx, "ntfs-mft-usn"));
    }

    let drv = drive_letter.to_ascii_uppercase();
    let mut idx = FlatFileIndex::with_capacity(format!("{drv}:"), 32_768);
    idx.volume_serial = query_volume_serial(drv);
    idx.built_unix = now_unix();

    let mut roots = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        roots.push(PathBuf::from(home));
    }
    roots.push(PathBuf::from(format!("{drv}:\\Program Files")));
    roots.push(PathBuf::from(format!("{drv}:\\Program Files (x86)")));
    for r in roots {
        if r.is_dir() {
            walk_dir_fallback(&r, &mut idx, 8, 250_000);
        }
    }
    Ok((idx, "walk-user-fallback"))
}

pub fn save_index(drive_letter: char, idx: &FlatFileIndex) -> Result<PathBuf, String> {
    let path = index_file_path(drive_letter);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir index dir: {e}"))?;
    }
    let bytes = idx.to_bytes();
    std::fs::write(&path, &bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path)
}

pub fn load_index(drive_letter: char) -> Result<FlatFileIndex, String> {
    let path = index_file_path(drive_letter);
    let raw = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    FlatFileIndex::from_bytes(&raw)
}

pub fn index_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    let drive = args
        .iter()
        .position(|a| a == "--drive")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.chars().next())
        .unwrap_or('C');
    let custom_root = args
        .iter()
        .position(|a| a == "--root")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);

    match sub {
        "build" | "rebuild" => {
            let t0 = Instant::now();
            let (idx, mode) = build_index(drive, custom_root.as_deref())?;
            let saved = save_index(drive, &idx)?;
            let elapsed_ms = t0.elapsed().as_millis();
            let stats: IndexStats = idx.stats();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": mode,
                        "elapsed_ms": elapsed_ms,
                        "path": saved.display().to_string(),
                        "stats": stats,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "[index] Built {} ({mode}) in {elapsed_ms} ms: {} entries (~{} KB RAM, SIMD={}) -> {}",
                    stats.drive,
                    stats.entry_count,
                    stats.estimated_ram_kb,
                    stats.simd_tier,
                    saved.display()
                );
            }
            Ok(())
        }
        "clear" => {
            let p = index_file_path(drive);
            if p.is_file() {
                std::fs::remove_file(&p).map_err(|e| format!("remove {}: {e}", p.display()))?;
                println!("[index] Removed {}", p.display());
            } else {
                println!("[index] No cached index at {}", p.display());
            }
            Ok(())
        }
        _ => match load_index(drive) {
            Ok(idx) => {
                let stats = idx.stats();
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&stats).unwrap_or_default());
                } else {
                    println!(
                        "[index] Drive {} | entries={} | RAM=~{} KB | USN={} | SIMD={}",
                        stats.drive,
                        stats.entry_count,
                        stats.estimated_ram_kb,
                        stats.next_usn,
                        stats.simd_tier
                    );
                }
                Ok(())
            }
            Err(_) => {
                println!("[index] No cached index for {drive}: yet. Run `obuntu-win index build` (or `obuntu-win search <query>`).");
                Ok(())
            }
        },
    }
}

pub fn search_cli(args: &[String], as_json: bool) -> Result<(), String> {
    let drive = args
        .iter()
        .position(|a| a == "--drive")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.chars().next())
        .unwrap_or('C');
    let custom_root = args
        .iter()
        .position(|a| a == "--root")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from);
    let rebuild = args.iter().any(|a| a == "--rebuild");
    let limit = args
        .iter()
        .position(|a| a == "--limit")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(25);

    // Collect positional query terms (skipping flags and flag values)
    let mut query_parts = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--drive" | "--root" | "--limit" => i += 2,
            "--rebuild" | "--json" | "--dry-run" => i += 1,
            other => {
                query_parts.push(other);
                i += 1;
            }
        }
    }
    let query = query_parts.join(" ");
    if query.trim().is_empty() {
        return Err("usage: obuntu-win search <query> [--drive C] [--root <dir>] [--rebuild] [--limit N] [--json]".into());
    }

    let idx = if rebuild || custom_root.is_some() {
        let (built, _) = build_index(drive, custom_root.as_deref())?;
        if custom_root.is_none() {
            let _ = save_index(drive, &built);
        }
        built
    } else {
        match load_index(drive) {
            Ok(cached) => cached,
            Err(_) => {
                let (built, _) = build_index(drive, None)?;
                let _ = save_index(drive, &built);
                built
            }
        }
    };

    let t0 = Instant::now();
    let hits = idx.search(&query, limit);
    let search_us = t0.elapsed().as_micros();

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "query": query,
                "indexed_entries": idx.entries.len(),
                "search_us": search_us,
                "simd_tier": obuntu_win_core::simd_ops::active_simd_tier(),
                "hits": hits,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "[search] '{}' -> {} hit(s) across {} indexed entries in {:.2} ms (SIMD={})",
            query,
            hits.len(),
            idx.entries.len(),
            search_us as f64 / 1000.0,
            obuntu_win_core::simd_ops::active_simd_tier()
        );
        for h in hits {
            let tag = if h.is_dir { "[DIR]" } else { "     " };
            println!("  {tag} {}", h.path);
        }
    }
    Ok(())
}
