//! `obuntu-win` — Native Rust CLI Orchestrator for Obuntu for Windows.

#[cfg(windows)]
mod win_ai;
#[cfg(windows)]
mod win_boot;
#[cfg(windows)]
mod win_greeter;
#[cfg(windows)]
mod win_index;
#[cfg(windows)]
mod win_linux;
#[cfg(windows)]
mod win_native;
#[cfg(windows)]
mod win_ops;
#[cfg(windows)]
mod win_phase4;
#[cfg(windows)]
mod win_phase5;
#[cfg(windows)]
mod win_qml_bridge;
#[cfg(windows)]
mod win_qml_extra;
#[cfg(windows)]
mod win_sys;
#[cfg(windows)]
mod win_update;

#[cfg(not(windows))]
use obuntu_win_core::manifests::{
    BloatAppxManifest, CePlusManifest, PrivacyManifest, ServicesManifest,
};
use obuntu_win_core::manifests::Profile;
use obuntu_win_core::replacements::REPLACED_COMPONENTS;
use obuntu_win_core::theme::ThemeCatalog;

fn print_help() {
    println!(
        "obuntu-win {} — Native Rust Lightweight Windows Orchestrator (Zero ISO Redistribution)

USAGE:
  obuntu-win setup [--gui | --tui]   (launch Native Rust GUI Setup App or interactive PowerShell TUI)
  obuntu-win audit [--json]
  obuntu-win debloat [--profile minimal|workstation|enterprise] [--keep-xbox] [--keep-onedrive] [--dry-run]
  obuntu-win slim [--max] [--compact-os] [--winsxs] [--no-reserved-storage] [--prune-drivers] [--no-hiberfil] [--cap-pagefile [MB]] [--no-capabilities] [--no-autologgers] [--no-defender-tune] [--dry-run] [--json]
  obuntu-win index build|status|clear [--drive C] [--root <dir>] [--json]
  obuntu-win search <query> [--drive C] [--root <dir>] [--rebuild] [--limit N] [--json]
  obuntu-win procs [--top N] [--group-svchost] [--json]
  obuntu-win print on|off|status [--dry-run]
  obuntu-win notify <title> [body] [--urgency normal|warn|critical]
  obuntu-win clip list|redact <idx>|wipe [--json]
  obuntu-win security-status [--write-state] [--json]
  obuntu-win update|patch [--check|--apply|--live-only|--stage-only|--obuntu-only|--apply-staged|--watch-staged|--restart-apps|--bar-chip|--install-task|--uninstall-task] [--hotswap-dir <root> <ver>] [--reload-drivers <class>] [--restart-service <svc>] [--active-hours START-END] [--dry-run] [--json]
  obuntu-win sys status|audio|power|network [args...] [--json]
  obuntu-win bloat-audit [--json]
  obuntu-win boot-audit [--json]
  obuntu-win boot-optimize [--no-fast-startup] [--dry-run] [--json]
  obuntu-win lockscreen status|apply [--theme <id>] [--dry-run] [--json]
  obuntu-win greeter status|apply|install-experimental|uninstall [--dry-run] [--json]
  obuntu-win startup list|disable <name>|enable <name>|prune-bloat [--dry-run] [--json]
  obuntu-win logs [errors|system|application|security] [--limit N] [--json]
  obuntu-win display list|brightness [0..100]|night-light [on|off|deep|<K>] [--json]
  obuntu-win netstat [--listening] [--established] [--json]
  obuntu-win storage scan|clean|dupes [dir] [--min-mb N] [--dry-run] [--json]
  obuntu-win service list|start|stop|disable|demand <name> [--dry-run] [--json]
  obuntu-win hw [--json]
  obuntu-win devices list|usb|bluetooth|problem|eject <drive> [--json]
  obuntu-win env list|get <K>|set <K> <V>|unset <K>|path-add <dir>|path-remove <dir> [--system] [--dry-run] [--json]
  obuntu-win tasks list|bloat|disable <path>|enable <path> [--dry-run] [--json]
  obuntu-win firewall status|rules [--inbound|--outbound] [--allow-only] [--json]
  obuntu-win apps list [--bloat] [--json]
  obuntu-win harden [--dry-run]
  obuntu-win apply [--profile workstation] [--shell replace|overlay] [--theme obuntu-obsidian] [--browser auto|zen|...] [--slim] [--compact-os] [--winsxs] [--no-hiberfil] [--cap-pagefile] [--with-linux | --without-linux] [--purge-wsl] [--keep-xbox] [--keep-onedrive] [--dry-run]
  obuntu-win deb|dpkg -l|-I <file.deb>|-i <file.deb>|-r <pkg>   (optional native zero-WSL Obuntu .deb engine)
  obuntu-win apt update|search [q]|list|install <pkg|file.deb>|remove <pkg>
  obuntu-win linux status|enable|undo|disable|install-shims|remove-shims|purge-wsl|cmd <name> [--keep-packages] [--dry-run] [--json]
  obuntu-win browser list|auto|pick|set <id>|purge-edge [--force] [--no-install] [--dry-run]
  obuntu-win terminal status|set <auto|ghostty|noctty|ghostwin|wt|pwsh>|install ghostty|uninstall ghostty [--json]
  obuntu-win install <app|winget-id|owner/repo|--bootstrap-winget>  (native Windows installer: winget + direct fallback)
  obuntu-win doctor [--fix] [--json]
  obuntu-win open <path-or-url>
  obuntu-win shell status|replace|overlay|restore [--kill-waste] [--dry-run]
  obuntu-win theme list|set <theme-id> [--dry-run]
  obuntu-win snapshot create [label]|restore <latest|path> [--dry-run]
  obuntu-win kill-waste [--dry-run]
  obuntu-win trim-ram [--dry-run]
  obuntu-win capture [--region | --window] [--save <path.bmp> | --save-default]
  obuntu-win clean-disk [--dry-run]
  obuntu-win purge-replaced [--include-capabilities] [--dry-run]
  obuntu-win ai status|models|enable [--mcp]|disable|pause|resume|stop|purge-windows-ai|diagnose [--ask] [--dry-run] [--json]
  obuntu-win computer observe|click|hover|drag|type|key|scroll|focus|open-app|open-url|screenshot|stop [--json]
  obuntu-win mcp [--computer] [--print-config] [--self-test] | register [--enable-control] [--dry-run] [--json]
  obuntu-win plugin list|new <name>|enable <id>|disable <id>|test <id>|dir [--json]
  obuntu-win elevate [args...]   (triggers official Windows UAC consent prompt for admin apply/shell)
  obuntu-win replacements [--json]
  obuntu-win vm-verify [--json]",
        env!("CARGO_PKG_VERSION")
    );
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn main() {
    #[cfg(windows)]
    unsafe {
        let _ = windows_sys::Win32::UI::HiDpi::SetProcessDpiAwarenessContext(
            windows_sys::Win32::UI::HiDpi::DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        );
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Direct argv[0] native NTFS hardlink shim dispatch (zero cmd.exe, zero `%*` injection!)
    #[cfg(windows)]
    if let Some(arg0) = std::env::args().next() {
        let stem = std::path::Path::new(&arg0)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if stem != "obuntu-win" && !stem.is_empty() {
            if let Some(&(_, target)) = obuntu_win_core::linux_compat::NATIVE_LINUX_SHIMS
                .iter()
                .find(|&&(s, _)| s.eq_ignore_ascii_case(&stem))
            {
                if let Err(e) = win_linux::run_native_linux_cmd(target, &args) {
                    eprintln!("{stem}: {e}");
                    std::process::exit(1);
                }
                return;
            }
        }
    }
    if args.is_empty() || has_flag(&args, "-h") || has_flag(&args, "--help") {
        print_help();
        return;
    }
    if has_flag(&args, "-V") || has_flag(&args, "--version") {
        println!("obuntu-win {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let dry_run = has_flag(&args, "--dry-run");
    let as_json = has_flag(&args, "--json");
    let keep_xbox = has_flag(&args, "--keep-xbox");
    let _keep_onedrive = has_flag(&args, "--keep-onedrive");
    let profile = flag_val(&args, "--profile")
        .as_deref()
        .and_then(Profile::parse)
        .unwrap_or(Profile::Workstation);

    match args[0].as_str() {
        "setup" => {
            let want_tui = has_flag(&args, "--tui");
            #[cfg(windows)]
            {
                let cur_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                if want_tui {
                    let candidates = [
                        cur_dir.join("..\\..\\scripts\\obuntu-windows.ps1"),
                        cur_dir.join("scripts\\obuntu-windows.ps1"),
                        std::path::PathBuf::from("scripts\\obuntu-windows.ps1"),
                    ];
                    if let Some(script) = candidates.into_iter().find(|p| p.is_file()) {
                        let _ = std::process::Command::new("powershell.exe")
                            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                            .arg(&script)
                            .status();
                    } else {
                        println!("[setup] PowerShell TUI script not found beside binary; launching native GUI Setup App...");
                        let shell = cur_dir.join("obuntu-win-shell.exe");
                        let _ = std::process::Command::new(shell).arg("--setup").spawn();
                    }
                } else {
                    let bin_dir = obuntu_win_core::theme::default_state_root().join("bin");
                    let shell = if cur_dir.join("obuntu-win-shell.exe").is_file() {
                        cur_dir.join("obuntu-win-shell.exe")
                    } else if bin_dir.join("obuntu-win-shell.exe").is_file() {
                        bin_dir.join("obuntu-win-shell.exe")
                    } else {
                        std::path::PathBuf::from("obuntu-win-shell.exe")
                    };
                    match std::process::Command::new(&shell).arg("--setup").spawn() {
                        Ok(_) => println!("[setup] Launched native Obuntu for Windows GUI Setup App ({}).", shell.display()),
                        Err(e) => {
                            eprintln!("setup error: failed to launch {}: {e}", shell.display());
                            std::process::exit(1);
                        }
                    }
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] setup (tui={want_tui}) launches Native Rust GUI Setup App or PowerShell TUI on Windows");
            }
        }
        "theme" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            if sub == "list" {
                let cat = ThemeCatalog::embedded().expect("embedded themes");
                for id in cat.list_ids() {
                    if let Some(t) = cat.get(&id) {
                        println!("{:<24} {:<6} {}", t.id, t.mode, t.name);
                    }
                }
                return;
            }
            if sub == "install-assets" {
                let id = args.get(2).map(String::as_str).unwrap_or("obuntu-obsidian");
                #[cfg(windows)]
                {
                    win_ops::install_obuntu_wallpapers_and_fonts(id, true, true, dry_run);
                    println!("[theme] Installed Obuntu wallpapers & fonts, hid desktop icons, and replaced stock Windows backgrounds.");
                }
                #[cfg(not(windows))]
                {
                    println!("[linux] theme install-assets ({id}) runs on Windows");
                }
                return;
            }
            if sub == "set" {
                let id = args.get(2).map(String::as_str).unwrap_or("obuntu-obsidian");
                #[cfg(windows)]
                {
                    if let Err(e) = win_ops::apply_theme(id, dry_run) {
                        eprintln!("error: {e}");
                        std::process::exit(1);
                    }
                }
                #[cfg(not(windows))]
                {
                    let cat = ThemeCatalog::embedded().expect("themes");
                    match cat.get(id) {
                        Some(t) => println!("[linux-preview] Theme '{}' ({}) valid (accent {})", t.name, t.id, t.colors.accent),
                        None => {
                            eprintln!("error: unknown theme '{id}'");
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
        "audit" => {
            #[cfg(windows)]
            {
                let fp = win_ops::collect_footprint();
                let checks = win_ops::run_audit();
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "footprint": fp,
                            "checks": checks
                        }))
                        .unwrap()
                    );
                } else {
                    println!("=== Obuntu for Windows — Footprint ===");
                    println!("  OS:             {}", fp.os_name);
                    println!(
                        "  RAM Used/Total: {} MB / {} MB ({} MB free)",
                        fp.used_ram_mb, fp.total_ram_mb, fp.free_ram_mb
                    );
                    println!(
                        "  Processes:      {} (svchost: {} / {} MB, MemComp: {} MB, explorer.exe: {} MB, desktop waste: {} MB)",
                        fp.process_count,
                        fp.svchost_count,
                        fp.svchost_ram_mb,
                        fp.mem_compression_mb,
                        fp.explorer_ram_mb,
                        fp.waste_ram_mb
                    );
                    println!("  C: Free Disk:   {:.2} GB", fp.c_free_gb);
                    println!("  Active Shell:   {}", fp.active_shell);
                    println!("\n=== Security, Privacy & Update Integrity ===");
                    for c in checks {
                        println!("  [{:<4}] {:<26} {}", c.status, c.id, c.detail);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let appx = BloatAppxManifest::embedded().unwrap();
                let svcs = ServicesManifest::embedded().unwrap();
                let priv_m = PrivacyManifest::embedded().unwrap();
                let ce = CePlusManifest::embedded().unwrap();
                println!(
                    "obuntu-win audit (Linux host check): {} protected AppX guards, {} protected service guards, {} privacy policies, {} CE+ rules",
                    appx.protected_never_remove.len(),
                    svcs.protected_never_touch.len(),
                    priv_m.registry_policies.len(),
                    ce.registry_hardening.len()
                );
            }
        }
        "debloat" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::run_debloat(profile, keep_xbox, _keep_onedrive, dry_run) {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let appx = BloatAppxManifest::embedded().unwrap();
                let svcs = ServicesManifest::embedded().unwrap();
                println!(
                    "[linux-dry-run] Profile {}: {} removable AppX, {} tunable services, {} tasks",
                    profile.as_str(),
                    appx.removable_for_profile(profile, keep_xbox).len(),
                    svcs.tunable_services(profile, keep_xbox, true).len(),
                    svcs.scheduled_tasks_disable.len()
                );
            }
        }
        "slim" => {
            let max_mode = has_flag(&args, "--max");
            let compact_os = max_mode || has_flag(&args, "--compact-os");
            let winsxs = max_mode || has_flag(&args, "--winsxs");
            #[allow(unused_variables)]
            let no_reserved_storage = max_mode || has_flag(&args, "--no-reserved-storage");
            let prune_drivers = max_mode || has_flag(&args, "--prune-drivers");
            let no_hiberfil = max_mode || has_flag(&args, "--no-hiberfil");
            let fast = has_flag(&args, "--fast");
            let no_caps = fast || has_flag(&args, "--no-capabilities");
            #[allow(unused_variables)]
            let no_features = fast || has_flag(&args, "--no-features");
            let no_autologgers = has_flag(&args, "--no-autologgers");
            let no_defender_tune = has_flag(&args, "--no-defender-tune");
            let cap_pagefile_mb = if has_flag(&args, "--cap-pagefile") {
                Some(
                    flag_val(&args, "--cap-pagefile")
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(8192),
                )
            } else {
                None
            };
            #[cfg(windows)]
            {
                let opts = win_ops::SlimOptions {
                    remove_capabilities: !no_caps,
                    remove_optional_features: !no_features,
                    prune_autologgers: !no_autologgers,
                    tune_defender_idle: !no_defender_tune,
                    prune_drivers,
                    winsxs_cleanup: winsxs,
                    compact_os,
                    disable_reserved_storage: no_reserved_storage,
                    disable_hiberfil: no_hiberfil,
                    cap_pagefile_mb,
                    ..win_ops::SlimOptions::default()
                };
                match win_ops::run_extreme_slim(opts, dry_run) {
                    Ok(r) => {
                        if as_json {
                            println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
                        } else {
                            println!("\n=== Obuntu Extreme Security-Safe Slimming Complete ===");
                            println!(
                                "  RAM Used:       {} MB -> {} MB (freed {} MB)",
                                r.before.used_ram_mb, r.after.used_ram_mb, r.delta.ram_freed_mb
                            );
                            println!(
                                "  MemCompression: {} MB -> {} MB (freed {} MB)",
                                r.before.mem_compression_mb,
                                r.after.mem_compression_mb,
                                r.delta.mem_compression_freed_mb
                            );
                            println!(
                                "  Processes:      {} -> {} (svchost: {} -> {}, split={} KB on reboot)",
                                r.before.process_count,
                                r.after.process_count,
                                r.before.svchost_count,
                                r.after.svchost_count,
                                r.svchost_split_kb_set
                            );
                            println!(
                                "  Kernel/ETW:     {} telemetry AutoLoggers pruned, Defender idle CPU tuned={}",
                                r.autologgers_targeted, r.defender_idle_tuned
                            );
                            if r.drivers_superseded_removed > 0 || r.search_edb_mb_reclaimed > 0 {
                                println!(
                                    "  Deep Disk:      {} superseded OEM drivers removed, {} MB Windows.edb reclaimed",
                                    r.drivers_superseded_removed, r.search_edb_mb_reclaimed
                                );
                            }
                            println!(
                                "  C: Free Disk:   {:.2} GB -> {:.2} GB (delta {:+.2} GB)",
                                r.before.c_free_gb, r.after.c_free_gb, r.delta.disk_freed_gb
                            );
                            if let Some(pf) = r.pagefile_capped_mb {
                                println!("  Pagefile Cap:   C:\\pagefile.sys capped to max {pf} MB (takes effect on reboot)");
                            }
                            println!("  Rollback:       obuntu-win snapshot restore latest");
                        }
                    }
                    Err(e) => {
                        eprintln!("slim error: {e}");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let svcs = ServicesManifest::embedded().unwrap();
                println!(
                    "[linux-dry-run] slim: {} deep services, {} per-user, {} OEM, {} AutoLoggers, {} caps, {} features (compact_os={compact_os}, winsxs={winsxs}, prune_drivers={prune_drivers}, no_hiberfil={no_hiberfil}, cap_pagefile={cap_pagefile_mb:?}, no_caps={no_caps}, no_autologgers={no_autologgers}, no_defender_tune={no_defender_tune})",
                    svcs.tunable_services(profile, keep_xbox, true).len(),
                    svcs.safe_per_user_services().len(),
                    svcs.safe_oem_services().len(),
                    svcs.safe_autologgers().len(),
                    svcs.safe_capabilities_remove.len(),
                    svcs.safe_optional_features_remove.len()
                );
            }
        }
        "index" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_index::index_cli(&args, as_json) {
                    eprintln!("index error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux] NTFS MFT/USN flat-arena indexer runs on Windows (active SIMD tier: {})",
                    obuntu_win_core::simd_ops::active_simd_tier()
                );
            }
        }
        "search" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_index::search_cli(&args, as_json) {
                    eprintln!("search error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux] SIMD instant file search runs on Windows (active SIMD tier: {})",
                    obuntu_win_core::simd_ops::active_simd_tier()
                );
            }
        }
        "procs" => {
            let top_n = flag_val(&args, "--top")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(20);
            let group_svchost = has_flag(&args, "--group-svchost");
            #[cfg(windows)]
            {
                win_ops::run_procs_report(top_n, group_svchost, as_json);
            }
            #[cfg(not(windows))]
            {
                println!("[linux] procs (top={top_n}, group_svchost={group_svchost}) runs on Windows");
            }
        }
        "print" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("status");
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::run_print_spooler_cmd(sub, dry_run) {
                    eprintln!("print error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] print {sub} (on-demand Print Spooler toggle) runs on Windows");
            }
        }
        "awake" => {
            let sub_args = if args.len() > 1 { &args[1..] } else { &[] };
            #[cfg(windows)]
            {
                if let Err(e) = win_qml_bridge::handle_obuntu_awake(sub_args) {
                    eprintln!("awake error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let paths = obuntu_win_core::awake::AwakePaths::default_paths();
                let _ = paths.ensure_defaults();
                println!(
                    "[linux] awake ({:?}) uses {} (mode={})",
                    sub_args,
                    paths.apps_file.display(),
                    paths.read_mode().as_str()
                );
            }
        }
        "notify" => {
            let urgency_str = flag_val(&args, "--urgency").unwrap_or_else(|| "normal".into());
            let urgency = obuntu_win_core::subsystems::NotifyUrgency::parse(&urgency_str);
            let mut pos = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--urgency" => i += 2,
                    "--json" | "--dry-run" => i += 1,
                    other => {
                        pos.push(other);
                        i += 1;
                    }
                }
            }
            let title = pos.first().copied().unwrap_or("Obuntu");
            let body = if pos.len() > 1 {
                pos[1..].join(" ")
            } else {
                String::new()
            };
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::send_local_notification(title, &body, urgency) {
                    eprintln!("notify error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] notify ({urgency:?}): {title} — {body}");
            }
        }
        "security" | "security-center" => {
            #[cfg(windows)]
            {
                let shell = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("obuntu-win-shell.exe")))
                    .filter(|p| p.is_file())
                    .unwrap_or_else(|| std::path::PathBuf::from("obuntu-win-shell.exe"));
                let _ = std::process::Command::new(shell).arg("--security").spawn();
            }
            #[cfg(not(windows))]
            {
                println!("[linux] security center popup launches obuntu-win-shell.exe --security on Windows");
            }
        }
        "clip" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            let idx = args
                .get(2)
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::run_clip_cli(sub, idx, as_json) {
                    eprintln!("clip error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = idx;
                println!("[linux] clip {sub} (RAM-only clipboard ring CLI for Quickshell .qml) runs on Windows");
            }
        }
        "security-status" => {
            let write_state = has_flag(&args, "--write-state");
            #[cfg(windows)]
            {
                let sec = win_ops::collect_security_summary();
                if write_state {
                    let _ = win_ops::write_security_state_json(&sec);
                }
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&sec).unwrap_or_default());
                } else {
                    println!("=== Obuntu Security Center Status ({}) ===", sec.overall_status);
                    println!("  Defender Service:     {}", if sec.defender_service_ok { "ON" } else { "CHECK" });
                    println!("  Firewall Service:     {}", if sec.firewall_service_ok { "ON" } else { "CHECK" });
                    println!("  UAC (EnableLUA):      {}", if sec.uac_enabled { "ON" } else { "OFF" });
                    println!("  Windows Update:       {}", if sec.windows_update_ok { "INTACT" } else { "CHECK" });
                    println!("  Update Reboot Needed: {} ({})", sec.update_reboot_pending, sec.update_reboot_reason);
                    println!("  Secure Boot:          {:?}", sec.secure_boot_enabled);
                    println!("  Telemetry Minimised:  {}", sec.telemetry_minimised);
                    println!("  Windows Recall Off:   {}", sec.recall_disabled);
                    println!("  Explorer-Free Mode:   {}", sec.explorer_free);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = write_state;
                println!("[linux] security-status queries live Windows Defender/Firewall/UAC/Update status on Windows");
            }
        }
        "update" | "patch" => {
            let check_flag = has_flag(&args, "--check");
            let apply_flag = has_flag(&args, "--apply");
            let live_only = has_flag(&args, "--live-only");
            let stage_only = has_flag(&args, "--stage-only");
            let obuntu_only = has_flag(&args, "--obuntu-only");
            let apply_staged = has_flag(&args, "--apply-staged");
            let watch_staged = has_flag(&args, "--watch-staged");
            let restart_apps = has_flag(&args, "--restart-apps");
            let bar_chip_only = has_flag(&args, "--bar-chip");
            let install_task = has_flag(&args, "--install-task");
            let uninstall_task = has_flag(&args, "--uninstall-task");
            let reload_driver_class = flag_val(&args, "--reload-drivers");
            let restart_service = flag_val(&args, "--restart-service");
            let hotswap_dir = args.iter().position(|a| a == "--hotswap-dir").and_then(|i| {
                let root = args.get(i + 1)?;
                let ver = args.get(i + 2)?;
                Some((std::path::PathBuf::from(root), ver.clone()))
            });
            let active_hours = flag_val(&args, "--active-hours").and_then(|v| {
                let mut p = v.split('-');
                let s = p.next()?.trim().parse::<u32>().ok()?;
                let e = p.next()?.trim().parse::<u32>().ok()?;
                Some((s % 24, e % 24))
            });
            let check_only = check_flag
                || (!apply_flag
                    && !live_only
                    && !stage_only
                    && !obuntu_only
                    && !apply_staged
                    && !watch_staged
                    && !bar_chip_only
                    && !install_task
                    && !uninstall_task
                    && reload_driver_class.is_none()
                    && restart_service.is_none()
                    && hotswap_dir.is_none());
            #[cfg(windows)]
            {
                let opts = win_update::UpdateOptions {
                    check_only,
                    apply: apply_flag,
                    live_only,
                    stage_only,
                    obuntu_only,
                    apply_staged_apps: apply_staged,
                    watch_staged_apps: watch_staged,
                    restart_running_apps: restart_apps,
                    bar_chip_only,
                    install_task,
                    uninstall_task,
                    reload_driver_class,
                    restart_service,
                    hotswap_dir,
                    active_hours,
                    dry_run,
                    as_json,
                };
                if let Err(e) = win_update::run_update_cli(opts) {
                    eprintln!("update error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = active_hours;
                println!(
                    "[linux] obuntu-win update (check={check_only}, apply={apply_flag}, live_only={live_only}, watch_staged={watch_staged}, bar_chip={bar_chip_only}, restart_apps={restart_apps}, dry_run={dry_run}) runs on Windows"
                );
            }
        }
        "sys" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_sys::sys_cli(&args, as_json) {
                    eprintln!("sys error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] sys (native Core Audio WASAPI / Power / Network JSON backend for Quickshell .qml) runs on Windows");
            }
        }
        "boot-audit" => {
            #[cfg(windows)]
            {
                win_boot::boot_audit_cli(as_json);
            }
            #[cfg(not(windows))]
            {
                println!("[linux] boot-audit inspects Diagnostics-Performance Event 100/101/102/103/106/109 on Windows");
            }
        }
        "boot-optimize" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_boot::boot_optimize_cli(&args, dry_run, as_json) {
                    eprintln!("boot-optimize error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let svcs = ServicesManifest::embedded().unwrap();
                println!(
                    "[linux-dry-run] boot-optimize: {} delayed-autostart candidates, {} telemetry AutoLoggers, {} bloat tasks",
                    svcs.safe_boot_delayed_services().len(),
                    svcs.safe_autologgers().len(),
                    svcs.scheduled_tasks_disable.len()
                );
            }
        }
        "lockscreen" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_greeter::lockscreen_cli(&args, dry_run, as_json) {
                    eprintln!("lockscreen error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux-dry-run] lockscreen: {} Winlogon-safe Lock/LogonUI policies (Windows Hello/PIN/BitLocker 100% preserved)",
                    obuntu_win_core::boot_greeter::OBUNTU_LOCKSCREEN_DWORD_POLICIES.len()
                );
            }
        }
        "greeter" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_greeter::greeter_cli(&args, dry_run, as_json) {
                    eprintln!("greeter error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] greeter status|apply|install-experimental|uninstall runs on Windows");
            }
        }
        "bloat-audit" => {
            #[cfg(windows)]
            {
                win_sys::run_bloat_audit_cli(as_json);
            }
            #[cfg(not(windows))]
            {
                let svcs = ServicesManifest::embedded().unwrap();
                let priv_m = PrivacyManifest::embedded().unwrap();
                println!(
                    "[linux] bloat-audit scans {} slimmable services, {} OEM services, {} telemetry AutoLoggers, {} privacy policies & superseded OEM DriverStore on Windows",
                    svcs.tunable_services(profile, keep_xbox, true).len(),
                    svcs.safe_oem_services().len(),
                    svcs.safe_autologgers().len(),
                    priv_m.registry_policies.len()
                );
            }
        }
        "startup" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase4::startup_cli(&args, dry_run, as_json) {
                    eprintln!("startup error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] startup manager (replaces Taskmgr Startup tab) runs on Windows");
            }
        }
        "logs" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase4::logs_cli(&args, as_json) {
                    eprintln!("logs error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] logs (fast Event Log JSON reader replacing eventvwr.msc) runs on Windows");
            }
        }
        "display" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase4::display_cli(&args, as_json) {
                    eprintln!("display error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] display (monitors, brightness & Kelvin Night Light) runs on Windows");
            }
        }
        "netstat" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase4::netstat_cli(&args, as_json) {
                    eprintln!("netstat error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] netstat (direct iphlpapi GetExtendedTcpTable replacing resmon.exe) runs on Windows");
            }
        }
        "storage" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase4::storage_cli(&args, dry_run, as_json) {
                    eprintln!("storage error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] storage (drive overview, cache clean & SSE4.2 dupe finder) runs on Windows");
            }
        }
        "service" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase4::service_cli(&args, dry_run, as_json) {
                    eprintln!("service error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] service (guarded services.msc replacement) runs on Windows");
            }
        }
        "hw" => {
            #[cfg(windows)]
            {
                win_phase5::hw_cli(as_json);
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux] hw (hardware/BIOS/GPU/SecureBoot profiler replacing msinfo32/dxdiag; SIMD={}) runs on Windows",
                    obuntu_win_core::simd_ops::active_simd_tier()
                );
            }
        }
        "devices" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase5::devices_cli(&args, as_json) {
                    eprintln!("devices error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] devices (PnP/USB/Bluetooth list & safe USB eject replacing devmgmt.msc/HotPlug.dll) runs on Windows");
            }
        }
        "env" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase5::env_cli(&args, dry_run, as_json) {
                    eprintln!("env error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] env (User/System env & deduplicated PATH manager replacing sysdm.cpl) runs on Windows");
            }
        }
        "tasks" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase5::tasks_cli(&args, dry_run, as_json) {
                    eprintln!("tasks error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] tasks (guarded Scheduled Task manager replacing taskschd.msc) runs on Windows");
            }
        }
        "firewall" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase5::firewall_cli(&args, as_json) {
                    eprintln!("firewall error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] firewall (read-only Windows Defender Firewall profile/rule viewer replacing wf.msc) runs on Windows");
            }
        }
        "apps" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_phase5::apps_cli(&args, as_json) {
                    eprintln!("apps error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] apps (direct Registry installed apps inventory replacing Settings > Apps) runs on Windows");
            }
        }
        "harden" | "privacy" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::run_privacy_and_hardening(false, dry_run) {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (dry_run, as_json);
                println!("[linux-dry-run] Windows privacy & CE+ hardening requires Windows host");
            }
        }
        "kill-waste" => {
            #[cfg(windows)]
            {
                let (n, mb) = win_ops::kill_ram_waste_processes(dry_run);
                println!("[ram] Terminated {n} desktop waste processes (~{mb} MB reclaimed).");
            }
            #[cfg(not(windows))]
            {
                println!("[linux] kill-waste runs on Windows");
            }
        }
        "trim-ram" => {
            #[cfg(windows)]
            {
                let before = win_ops::collect_footprint();
                let n = win_ops::trim_working_sets(dry_run);
                let after = win_ops::collect_footprint();
                let delta = after.diff_since(&before);
                println!(
                    "[ram] Trimmed working sets on {n} processes (used RAM: {} MB -> {} MB, delta {} MB).",
                    before.used_ram_mb, after.used_ram_mb, delta.ram_freed_mb
                );
            }
            #[cfg(not(windows))]
            {
                println!("[linux] trim-ram runs on Windows");
            }
        }
        "capture" => {
            let save = flag_val(&args, "--save");
            let save_default = has_flag(&args, "--save-default");
            let want_region = has_flag(&args, "--region") || args.get(1).map(String::as_str) == Some("region");
            let want_window = has_flag(&args, "--window") || args.get(1).map(String::as_str) == Some("window");
            #[cfg(windows)]
            {
                if want_region {
                    let cur_dir = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    let bin_dir = obuntu_win_core::theme::default_state_root().join("bin");
                    let shell = if cur_dir.join("obuntu-win-shell.exe").is_file() {
                        cur_dir.join("obuntu-win-shell.exe")
                    } else {
                        bin_dir.join("obuntu-win-shell.exe")
                    };
                    let _ = std::process::Command::new(shell).arg("--snip").spawn();
                    return;
                }
                let auto_path = if save.is_none() && save_default {
                    win_ops::default_screenshot_path()
                } else {
                    save.as_ref().map(std::path::PathBuf::from)
                };
                let res = if want_window {
                    win_ops::capture_active_window(auto_path.as_deref())
                } else {
                    win_ops::capture_screenshot(auto_path.as_deref())
                };
                match res {
                    Ok((w, h, bytes)) => {
                        if let Some(p) = auto_path {
                            println!("[capture] Captured {w}x{h} ({} KB) to clipboard and saved -> {}", bytes / 1024, p.display());
                        } else {
                            println!("[capture] Captured {w}x{h} ({} KB) to RAM clipboard (zero disk files written).", bytes / 1024);
                        }
                    }
                    Err(e) => {
                        eprintln!("capture error: {e}");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (save, save_default, want_region, want_window);
                println!("[linux] capture runs on Windows");
            }
        }
        "clean-disk" => {
            #[cfg(windows)]
            {
                let (files, mb) = win_ops::clean_disk_caches(dry_run);
                println!("[clean-disk] {} {files} cache files (~{mb} MB reclaimed).", if dry_run { "Would remove" } else { "Removed" });
            }
            #[cfg(not(windows))]
            {
                println!("[linux] clean-disk runs on Windows");
            }
        }
        "purge-replaced" => {
            let include_caps = has_flag(&args, "--include-capabilities");
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::run_purge_replaced(include_caps, dry_run) {
                    eprintln!("purge-replaced error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux-dry-run] purge-replaced covers {} replacement groups (include_capabilities={include_caps})",
                    REPLACED_COMPONENTS.len()
                );
            }
        }
        "install" => {
            let pause = args.iter().any(|a| a == "--pause");
            let item = args
                .iter()
                .skip(1)
                .find(|a| *a != "--pause")
                .map(String::as_str)
                .unwrap_or("");
            #[cfg(windows)]
            {
                let res = win_qml_bridge::install_native_app_cli(item);
                let ok = res.is_ok();
                if let Err(e) = res {
                    eprintln!("error: {e}");
                }
                if pause {
                    use std::io::Write;
                    print!("\nPress Enter to close...");
                    let _ = std::io::stdout().flush();
                    let mut buf = String::new();
                    let _ = std::io::stdin().read_line(&mut buf);
                }
                if !ok {
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = pause;
                println!("[linux-dry-run] obuntu-win install '{item}' (native winget + direct HTTPS/GitHub fallback)");
            }
        }
        "terminal" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_qml_bridge::handle_terminal_cli(&args[1..], as_json) {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let sub = args.get(1).map(String::as_str).unwrap_or("status");
                println!("[linux-dry-run] obuntu-win terminal {sub} (optional Ghostty/Noctty/GhostWin + Windows Terminal)");
            }
        }
        "browser" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            #[cfg(windows)]
            {
                let force = has_flag(&args, "--force");
                let no_install = has_flag(&args, "--no-install");
                let res = match sub {
                    "list" => {
                        win_ops::list_browsers();
                        Ok(())
                    }
                    "auto" => win_ops::select_browser("auto", false, true, dry_run).map(|_| ()),
                    "pick" => win_ops::pick_browser_interactive(dry_run),
                    "set" => {
                        let id = args.get(2).map(String::as_str).unwrap_or("zen");
                        win_ops::select_browser(id, !no_install, id != "keep-edge", dry_run).map(|_| ())
                    }
                    "purge-edge" => win_ops::purge_microsoft_edge(force, dry_run),
                    _ => {
                        print_help();
                        Ok(())
                    }
                };
                if let Err(e) = res {
                    eprintln!("browser error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                for b in obuntu_win_core::browsers::BROWSER_CATALOG {
                    println!("{:<12} {:<20} {}", b.id, b.name, b.description);
                }
                let _ = sub;
            }
        }
        "doctor" => {
            let fix = has_flag(&args, "--fix");
            #[cfg(windows)]
            {
                if fix {
                    win_ai::register_mcp_clients_quiet(dry_run);
                }
                let rep = win_ops::run_doctor(fix);
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                } else {
                    println!("=== Obuntu Doctor for Windows ===");
                    println!("  OS:                {}", rep.footprint.os_name);
                    println!(
                        "  RAM Used / Total:  {} MB / {} MB ({} MB free)",
                        rep.footprint.used_ram_mb, rep.footprint.total_ram_mb, rep.footprint.free_ram_mb
                    );
                    println!(
                        "  Explorer / Waste:  explorer={} MB, waste={} MB",
                        rep.footprint.explorer_ram_mb, rep.footprint.waste_ram_mb
                    );
                    println!(
                        "  Chosen Browser:    {} (Edge present: {})",
                        rep.active_browser
                            .as_ref()
                            .map(|b| format!("{} ({})", b.name, b.exe_path))
                            .unwrap_or_else(|| "none selected — run `obuntu-win browser pick`".into()),
                        if rep.edge_still_present { "yes" } else { "no" }
                    );
                    println!(
                        "  Reclaimable Disk:  {} files (~{} MB)",
                        rep.reclaimable_cache_files, rep.reclaimable_cache_mb
                    );
                    println!("  Replaced Groups:   {} native Rust replacements", rep.replaced_groups);
                    println!("\n=== Security & Integrity ===");
                    for c in &rep.security_checks {
                        println!("  [{:<4}] {:<26} {}", c.status, c.id, c.detail);
                    }
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] doctor (fix={fix}) runs on Windows");
            }
        }
        "open" => {
            let Some(target) = args.get(1) else {
                eprintln!("usage: obuntu-win open <path-or-url>");
                std::process::exit(2);
            };
            #[cfg(windows)]
            {
                if let Err(e) = win_ops::smart_open(target) {
                    eprintln!("open error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] open '{target}' runs on Windows");
            }
        }
        "ai" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_ai::ai_cli(&args, dry_run, as_json) {
                    eprintln!("ai error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] ai control CLI runs on Windows");
            }
        }
        "computer" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_ai::computer_cli(&args, as_json) {
                    eprintln!("computer error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] computer control CLI runs on Windows");
            }
        }
        "mcp" => {
            let include_computer = has_flag(&args, "--computer");
            let is_register = args.get(1).map(String::as_str) == Some("register")
                || has_flag(&args, "--register");
            #[cfg(windows)]
            {
                if is_register {
                    let enable_ctrl = has_flag(&args, "--enable-control");
                    if let Err(e) = win_ai::register_mcp_clients(enable_ctrl, dry_run, as_json) {
                        eprintln!("mcp register failed: {e}");
                        std::process::exit(1);
                    }
                } else if has_flag(&args, "--print-config") {
                    win_ai::print_mcp_config(include_computer);
                } else if has_flag(&args, "--self-test") {
                    match win_ai::run_mcp_self_test(include_computer) {
                        Ok(msg) => println!("{msg}"),
                        Err(e) => {
                            eprintln!("mcp self-test failed: {e}");
                            std::process::exit(1);
                        }
                    }
                } else if let Err(e) = win_ai::run_mcp_stdio(include_computer) {
                    eprintln!("mcp error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = is_register;
                let tools = obuntu_win_core::ai_control::mcp_tools_list(include_computer);
                println!("[linux] obuntu-win mcp exposes {} tools (computer={include_computer})", tools.len());
            }
        }
        "plugin" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_ai::plugin_cli(&args, as_json) {
                    eprintln!("plugin error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] plugin CLI manages portable plugins in ~/.config/obuntu/plugins/");
            }
        }
        "deb" | "dpkg" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_linux::dpkg_cli(&args[1..]) {
                    eprintln!("dpkg error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] native Obuntu .deb engine runs on Windows");
            }
        }
        "apt" | "apt-get" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_linux::apt_cli(&args[1..]) {
                    eprintln!("apt error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux] Obuntu zero-WSL apt bridge ({} packages)",
                    obuntu_win_core::linux_compat::UBUNTU_PACKAGE_BRIDGE.len()
                );
            }
        }
        "linux" => {
            #[cfg(windows)]
            {
                if let Err(e) = win_linux::linux_cli(&args, dry_run, as_json) {
                    eprintln!("linux error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!(
                    "[linux] Obuntu native zero-WSL layer ({} command shims)",
                    obuntu_win_core::linux_compat::NATIVE_LINUX_SHIMS.len()
                );
            }
        }
        "elevate" => {
            #[cfg(windows)]
            {
                let pass_args = if args.len() > 1 {
                    args[1..].join(" ")
                } else {
                    "apply --profile workstation --shell replace --theme obuntu-obsidian --browser auto".into()
                };
                if let Err(e) = win_ops::launch_elevated_uac(&pass_args) {
                    eprintln!("elevate error: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] elevate triggers official Windows UAC consent prompt on Windows");
            }
        }
        "replacements" => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(REPLACED_COMPONENTS).unwrap_or_else(|_| "[]".into())
                );
            } else {
                println!("=== Windows Components Natively Replaced by Obuntu Rust ===");
                for c in REPLACED_COMPONENTS {
                    println!("  {:<28} -> {}", c.id, c.obuntu_replacement);
                    println!("      Replaces: {}", c.windows_component);
                }
            }
        }
        "shell" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("status");
            #[cfg(windows)]
            {
                match sub {
                    "restore" => {
                        if let Err(e) = win_ops::restore_shell_only(dry_run) {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    }
                    "replace" | "overlay" => {
                        let bin_dir = win_ops::install_native_binaries(dry_run).unwrap();
                        let kill_now = has_flag(&args, "--kill-waste");
                        if let Err(e) = win_ops::configure_shell_mode(sub, &bin_dir, kill_now, dry_run) {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    }
                    _ => {
                        let fp = win_ops::collect_footprint();
                        println!(
                            "shell={} explorer_running={} explorer_ram_mb={}",
                            fp.active_shell, fp.explorer_running, fp.explorer_ram_mb
                        );
                    }
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] shell {sub} runs on Windows");
            }
        }
        "snapshot" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("create");
            #[cfg(windows)]
            {
                match sub {
                    "create" => {
                        let label = args.get(2).map(String::as_str).unwrap_or("manual");
                        if let Err(e) = win_ops::create_snapshot(label, dry_run) {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    }
                    "restore" => {
                        let target = args.get(2).map(String::as_str).unwrap_or("latest");
                        if let Err(e) = win_ops::restore_snapshot(target, dry_run) {
                            eprintln!("error: {e}");
                            std::process::exit(1);
                        }
                    }
                    _ => print_help(),
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] snapshot {sub} runs on Windows");
            }
        }
        "apply" => {
            let shell_mode = flag_val(&args, "--shell").unwrap_or_else(|| "replace".into());
            let theme_id = flag_val(&args, "--theme").unwrap_or_else(|| "obuntu-obsidian".into());
            let browser_choice = flag_val(&args, "--browser").unwrap_or_else(|| "auto".into());
            #[cfg(windows)]
            {
                let before = win_ops::collect_footprint();
                if let Err(e) = win_ops::create_snapshot("pre-apply", dry_run) {
                    eprintln!("snapshot error: {e}");
                    std::process::exit(1);
                }
                let bin_dir = match win_ops::install_native_binaries(dry_run) {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("install error: {e}");
                        std::process::exit(1);
                    }
                };
                let with_linux = has_flag(&args, "--with-linux");
                let without_linux = has_flag(&args, "--without-linux") || has_flag(&args, "--undo-linux");
                let do_purge_wsl = has_flag(&args, "--purge-wsl");
                let do_compact_os = has_flag(&args, "--compact-os");
                let do_winsxs = has_flag(&args, "--winsxs");
                let do_no_hiberfil = has_flag(&args, "--no-hiberfil");
                let do_cap_pagefile = if has_flag(&args, "--cap-pagefile") { Some(8192) } else { None };
                let _ = win_ops::run_debloat(profile, keep_xbox, _keep_onedrive, dry_run);
                let _ = win_ops::run_purge_replaced(true, dry_run);
                let _ = win_ai::purge_windows_builtin_ai(dry_run);
                let _ = win_ops::run_extreme_slim(
                    win_ops::SlimOptions {
                        create_snapshot: false,
                        winsxs_cleanup: do_winsxs,
                        compact_os: do_compact_os,
                        disable_hiberfil: do_no_hiberfil,
                        cap_pagefile_mb: do_cap_pagefile,
                        ..win_ops::SlimOptions::default()
                    },
                    dry_run,
                );
                let _ = win_ops::select_browser(&browser_choice, browser_choice != "auto", browser_choice != "keep-edge", dry_run);
                if with_linux {
                    let _ = win_linux::enable_obuntu_native(do_purge_wsl, dry_run);
                } else {
                    if without_linux {
                        let _ = win_linux::disable_obuntu_native(false, dry_run);
                    }
                    if do_purge_wsl {
                        let _ = win_linux::purge_wsl(dry_run);
                    }
                }
                let _ = win_ops::run_privacy_and_hardening(false, dry_run);
                let _ = win_boot::run_boot_optimize(dry_run, true);
                let _ = win_ops::apply_theme(&theme_id, dry_run);
                win_ops::install_obuntu_wallpapers_and_fonts(&theme_id, true, true, dry_run);
                let _ = win_greeter::apply_obuntu_lockscreen(Some(&theme_id), dry_run);
                win_ai::register_mcp_clients_quiet(dry_run);
                let kill_now = shell_mode == "replace";
                if let Err(e) = win_ops::configure_shell_mode(&shell_mode, &bin_dir, kill_now, dry_run) {
                    eprintln!("shell error: {e}");
                    std::process::exit(1);
                }
                let after = win_ops::collect_footprint();
                let delta = after.diff_since(&before);
                println!("\n=== Obuntu for Windows Applied ({shell_mode} mode, theme: {theme_id}) ===");
                println!(
                    "  RAM freed now:       {} MB (explorer freed: {} MB, desktop waste freed: {} MB)",
                    delta.ram_freed_mb, delta.explorer_ram_freed_mb, delta.waste_ram_freed_mb
                );
                println!("  Processes reduced:   {}", delta.processes_reduced);
                println!("  Restore shell:       obuntu-win shell restore");
                println!("  Full rollback:       obuntu-win snapshot restore latest");
            }
            #[cfg(not(windows))]
            {
                println!("[linux-dry-run] apply profile={} shell={} theme={} browser={}", profile.as_str(), shell_mode, theme_id, browser_choice);
            }
        }
        "vm-verify" => {
            #[cfg(windows)]
            {
                let (ok, steps) = win_ops::run_vm_verify();
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "passed": ok,
                            "steps": steps
                        }))
                        .unwrap()
                    );
                } else {
                    for s in &steps {
                        let tag = if s.passed { "PASS" } else { "FAIL" };
                        println!("  [{tag}] {:<28} {}", s.name, s.detail);
                    }
                }
                if !ok {
                    std::process::exit(1);
                }
            }
            #[cfg(not(windows))]
            {
                println!("[linux] vm-verify executes inside a Windows VM");
            }
        }
        _ => {
            print_help();
            std::process::exit(2);
        }
    }
}
