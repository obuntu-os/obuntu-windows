use crate::footprint::SystemFootprint;
use crate::ipc::{decode_line, encode_line, WmCommand, WmResponse, WmStateSnapshot, WorkspaceInfo};
use crate::launcher::{builtin_palette_items, eval_calc, fuzzy_score, search_palette};
use crate::layout::{
    find_neighbor, solve_dwindle, solve_master, Direction, LayoutConfig, LayoutMode, Rect,
    WorkspaceManager,
};
use crate::manifests::{
    BloatAppxManifest, CePlusManifest, PackagesManifest, PrivacyManifest, Profile, ServicesManifest,
};
use crate::theme::{hex_to_colorref, hex_to_dwm_abgr, on_color, ThemeCatalog};

#[test]
fn embedded_themes_load_all_29_with_osmund_admiralty_and_white_cliffs() {
    let cat = ThemeCatalog::embedded().expect("embedded themes");
    assert_eq!(cat.count, 29);
    assert_eq!(cat.themes.len(), 29);
    let obs = cat.get("obuntu-obsidian").expect("obuntu-obsidian");
    assert_eq!(obs.colors.bg, "#0b0e14");
    assert_eq!(obs.colors.accent, "#3b6dff");
    assert!(!obs.is_light());
    let adm = cat.get("osmund-admiralty").expect("osmund-admiralty");
    assert_eq!(adm.colors.bg, "#040b1c");
    assert_eq!(adm.colors.accent, "#c8102e");
    assert!(!adm.is_light());
    let dover = cat.get("osmund-dover-chalk").expect("osmund-dover-chalk");
    assert_eq!(dover.colors.bg, "#f7f5f0");
    assert_eq!(dover.colors.accent, "#c8102e");
    assert!(dover.is_light());
    assert_eq!(hex_to_colorref("#3b6dff"), 0x00FF_6D3B);
    assert_eq!(hex_to_dwm_abgr("#3b6dff"), 0xFFFF_6D3B);
    assert_eq!(on_color("#0b0e14"), "#ffffff");
    assert_eq!(on_color("#c8f560"), "#0b0e14");

    let toml = obs.to_flea_colors_toml();
    assert!(toml.contains("background = \"#0b0e14\""));
    assert!(toml.contains("accent = \"#3b6dff\""));
}

#[test]
fn embedded_manifests_enforce_all_safety_guards() {
    let appx = BloatAppxManifest::embedded().expect("bloat-appx");
    assert!(appx.is_protected("Microsoft.SecHealthUI"));
    assert!(appx.is_protected("Microsoft.VCLibs.140.00"));
    assert!(appx.is_protected("Microsoft.WindowsAppRuntime.1.5"));
    assert!(!appx.is_protected("Microsoft.BingNews"));

    let removable = appx.removable_for_profile(Profile::Enterprise, true);
    assert!(removable.iter().any(|p| p == "Microsoft.Copilot"));
    assert!(removable.iter().any(|p| p == "Microsoft.XboxApp"));
    for p in &removable {
        assert!(!appx.is_protected(p), "protected leaked into removable: {p}");
    }

    let svcs = ServicesManifest::embedded().expect("services");
    for critical in [
        "wuauserv",
        "UsoSvc",
        "DoSvc",
        "WinDefend",
        "SecurityHealthService",
        "mpssvc",
        "BFE",
        "BDESVC",
        "Appinfo",
        "WbioSrvc",
    ] {
        assert!(svcs.is_protected(critical), "{critical} must be protected");
    }
    assert!(svcs.is_protected("WbioSrvc_1a2b3c"), "per-user suffix of protected service must still be protected");
    assert!(svcs
        .ram_waste_processes_kill_in_shell_replace
        .iter()
        .any(|p| p == "explorer"));
    let tuned = svcs.tunable_services(Profile::Workstation, false, true);
    assert!(tuned.iter().any(|s| s.name == "DiagTrack"));
    assert!(tuned.iter().any(|s| s.name == "WSearch"));
    assert!(tuned.len() >= 40, "expected >=40 deep non-security services, got {}", tuned.len());
    for s in &tuned {
        assert!(!svcs.is_protected(&s.name));
    }
    assert!(svcs.safe_per_user_services().len() >= 10);
    assert!(svcs.safe_oem_services().len() >= 10);
    for s in svcs.safe_per_user_services() {
        assert!(!svcs.is_protected(s));
    }
    for s in svcs.safe_oem_services() {
        assert!(!svcs.is_protected(s));
    }

    let priv_m = PrivacyManifest::embedded().expect("privacy");
    assert!(priv_m.cli_env_optouts.len() >= 17);
    assert_eq!(priv_m.cli_env_optouts.get("DO_NOT_TRACK").map(String::as_str), Some("1"));

    let ce = CePlusManifest::embedded().expect("ceplus");
    assert!(ce.registry_hardening.iter().any(|r| r.id == "uac-secure-desktop"));
    let pkgs = PackagesManifest::embedded().expect("packages");
    assert!(pkgs.packages.contains_key("ripgrep"));
}

#[test]
fn dwindle_and_master_tiling_geometry_is_non_overlapping() {
    let screen = Rect::new(0, 24, 1920, 1056);
    let cfg = LayoutConfig::default();

    let d3 = solve_dwindle(&[1, 2, 3], screen, cfg);
    assert_eq!(d3.len(), 3);
    // Window 1 on left half, windows 2 and 3 stacked on right half
    assert!(d3[0].1.x < d3[1].1.x);
    assert_eq!(d3[1].1.x, d3[2].1.x);
    assert!(d3[1].1.y < d3[2].1.y);
    assert_eq!(find_neighbor(&d3, 1, Direction::Right), Some(2));
    assert_eq!(find_neighbor(&d3, 2, Direction::Down), Some(3));
    assert_eq!(find_neighbor(&d3, 3, Direction::Left), Some(1));

    let m3 = solve_master(&[10, 20, 30], screen, cfg);
    assert_eq!(m3.len(), 3);
    assert!(m3[0].1.width > m3[1].1.width);
    assert_eq!(m3[1].1.x, m3[2].1.x);
}

#[test]
fn workspace_manager_switches_floats_and_swaps_cleanly() {
    let mut wm = WorkspaceManager::default();
    wm.add_window(100);
    wm.add_window(200);
    assert_eq!(wm.active_workspace, 1);
    assert_eq!(wm.active_tiled_windows(), vec![100, 200]);

    assert!(wm.toggle_floating(200));
    assert_eq!(wm.active_tiled_windows(), vec![100]);

    assert!(wm.move_window_to_workspace(100, 3));
    assert_eq!(wm.active_workspace, 3);
    assert_eq!(wm.active_workspace_windows(), vec![100]);
    assert_eq!(wm.hidden_workspace_windows(), vec![200]);

    wm.layout = wm.layout.next();
    assert_eq!(wm.layout, LayoutMode::Master);
}

#[test]
fn ipc_and_footprint_and_launcher_work() {
    let cmd = WmCommand::FocusWorkspace { workspace: 4 };
    let wire = encode_line(&cmd).unwrap();
    let back: WmCommand = decode_line(&wire).unwrap();
    assert_eq!(back, cmd);

    let resp = WmResponse::Ok {
        state: Some(WmStateSnapshot {
            active_workspace: 4,
            layout: LayoutMode::Dwindle,
            focused_title: "Terminal".into(),
            focused_hwnd: 42,
            managed_count: 2,
            theme_id: "obuntu-obsidian".into(),
            workspaces: vec![WorkspaceInfo {
                id: 4,
                active: true,
                window_count: 2,
            }],
            windows: Vec::new(),
            push: true,
        }),
    };
    let wire2 = encode_line(&resp).unwrap();
    let back2: WmResponse = decode_line(&wire2).unwrap();
    assert_eq!(back2, resp);

    let before = SystemFootprint {
        timestamp_utc: "2026-12-24T00:00:00Z".into(),
        os_name: "Windows 11".into(),
        total_ram_mb: 16384,
        used_ram_mb: 4200,
        free_ram_mb: 12184,
        process_count: 185,
        running_services: 95,
        svchost_count: 88,
        svchost_ram_mb: 720,
        mem_compression_mb: 850,
        explorer_running: true,
        explorer_ram_mb: 180,
        waste_ram_mb: 950,
        c_free_gb: 80.0,
        active_shell: "explorer.exe".into(),
    };
    let after = SystemFootprint {
        used_ram_mb: 2400,
        free_ram_mb: 13984,
        process_count: 112,
        running_services: 72,
        svchost_count: 24,
        svchost_ram_mb: 210,
        mem_compression_mb: 0,
        explorer_running: false,
        explorer_ram_mb: 0,
        waste_ram_mb: 0,
        c_free_gb: 84.5,
        active_shell: "obuntu-win-shell.exe --supervisor".into(),
        ..before.clone()
    };
    let delta = after.diff_since(&before);
    assert_eq!(delta.ram_freed_mb, 1800);
    assert_eq!(delta.processes_reduced, 73);
    assert_eq!(delta.svchost_reduced, 64);
    assert_eq!(delta.mem_compression_freed_mb, 850);
    assert_eq!(delta.explorer_ram_freed_mb, 180);
    assert_eq!(delta.disk_freed_gb, 4.5);

    assert_eq!(eval_calc("= (2 + 3) * 10 / 2"), Some(25.0));
    assert!(fuzzy_score("obs", "Theme: Obuntu Obsidian").is_some());
    let items = builtin_palette_items();
    let res = search_palette("= 6 * 7", &items, 5);
    assert_eq!(res[0].title, "= 42");
    let themes = search_palette("tokyo", &items, 5);
    assert!(themes
        .iter()
        .any(|i| i.title.to_ascii_lowercase().contains("tokyo")));
}

#[test]
fn redactor_masks_tokens_passwords_emails_and_luhn_cards() {
    use crate::redact::redact_secrets;
    let sample = "token=supersecret1234 sk-ant-api03-abcdefghijklmno Bearer eyJhbGciOiJIUzI1NiJ9 test@example.com 4532-0151-1283-0366";
    let (out, n) = redact_secrets(sample);
    assert!(n >= 4, "expected >=4 redactions, got {n}: {out}");
    assert!(!out.contains("supersecret1234"));
    assert!(!out.contains("sk-ant-api03-abcdefghijklmno"));
    assert!(!out.contains("test@example.com"));
    assert!(!out.contains("4532-0151-1283-0366"));
}

#[test]
fn scratchpad_and_master_resize_and_replacement_guards_hold() {
    use crate::replacements::{all_replaced_appx, REPLACED_COMPONENTS};

    let mut wm = WorkspaceManager::default();
    wm.add_window(1);
    wm.add_window(2);
    wm.send_to_scratchpad(2);
    assert!(!wm.active_workspace_windows().contains(&2));
    assert!(wm.hidden_workspace_windows().contains(&2));
    assert!(wm.toggle_scratchpad());
    assert!(wm.active_workspace_windows().contains(&2));
    wm.resize_master(10);
    assert_eq!(wm.config.master_ratio_pct, 65);

    let appx = BloatAppxManifest::embedded().unwrap();
    let svcs = ServicesManifest::embedded().unwrap();
    for pkg in all_replaced_appx() {
        assert!(
            !appx.is_protected(pkg),
            "Replaced AppX '{pkg}' collides with protected_never_remove!"
        );
    }
    for comp in REPLACED_COMPONENTS {
        for svc in comp.disable_services {
            assert!(
                !svcs.is_protected(svc),
                "Replaced service '{svc}' collides with protected_never_touch!"
            );
        }
    }
}

#[test]
fn browser_catalog_and_state_roundtrip_work() {
    use crate::browsers::{find_browser_spec, load_active_browser, save_active_browser, ActiveBrowser, BROWSER_CATALOG};

    assert!(BROWSER_CATALOG.len() >= 7);
    let zen = find_browser_spec("zen").expect("zen browser spec");
    assert_eq!(zen.winget_id, "Zen-Team.Zen-Browser");
    assert!(find_browser_spec("brave").is_some());
    assert!(find_browser_spec("firefox").is_some());
    assert!(find_browser_spec("librewolf").is_some());
    assert!(find_browser_spec("chromium").is_some());

    let tmp = std::env::temp_dir().join(format!("obuntu-browser-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let fake_exe = tmp.join("zen.exe");
    std::fs::write(&fake_exe, b"MZ").unwrap();
    let active = ActiveBrowser {
        id: "zen".into(),
        name: "Zen Browser".into(),
        exe_path: fake_exe.display().to_string(),
    };
    save_active_browser(&tmp, &active).unwrap();
    let loaded = load_active_browser(&tmp).expect("loaded browser");
    assert_eq!(loaded, active);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn portable_plugins_scaffold_discover_clamp_and_toggle_work() {
    use crate::plugins::{
        discover_plugins, parse_plugin_stdout, resolve_plugin_color, scaffold_portable_plugin,
        set_plugin_enabled, MIN_POLL_INTERVAL_MS,
    };

    let tmp = std::env::temp_dir().join(format!("obuntu-plugin-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let dir = scaffold_portable_plugin(&tmp, "Git Branch").expect("scaffold");
    assert!(dir.join("plugin.json").is_file());
    assert!(dir.join("plugin.py").is_file());
    assert!(dir.join("plugin.ps1").is_file());
    assert!(dir.join("plugin.sh").is_file());

    let found = discover_plugins(&tmp);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].manifest.id, "git-branch");
    assert!(found[0].enabled);
    assert!(found[0].manifest.effective_interval_ms() >= MIN_POLL_INTERVAL_MS);

    // Battery/D3cold clamp check
    let mut fast = found[0].manifest.clone();
    fast.interval_ms = 500;
    assert_eq!(fast.effective_interval_ms(), MIN_POLL_INTERVAL_MS);
    fast.interval_ms = 0;
    assert_eq!(fast.effective_interval_ms(), 0);

    // Disable without deleting (`touch disabled`)
    set_plugin_enabled(&tmp, "git-branch", false).unwrap();
    let found2 = discover_plugins(&tmp);
    assert!(!found2[0].enabled);
    set_plugin_enabled(&tmp, "git-branch", true).unwrap();
    assert!(discover_plugins(&tmp)[0].enabled);

    // JSON & plain-text stdout parsing + theme token color binding
    let parsed = parse_plugin_stdout(r#"{"text":"main*","color":"cyan","visible":true}"#);
    assert_eq!(parsed.text, "main*");
    assert!(parsed.visible);
    let cat = ThemeCatalog::embedded().unwrap();
    let obs = cat.get("obuntu-obsidian").unwrap();
    assert_eq!(resolve_plugin_color(parsed.color.as_deref(), &obs.colors), obs.colors.cyan);

    let plain = parse_plugin_stdout("42C");
    assert_eq!(plain.text, "42C");
    assert!(plain.visible);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn ai_control_policy_mcp_schemas_and_windows_ai_purge_guards_hold() {
    use crate::ai_control::{
        append_audit_entry, detect_sensitive_action, load_ai_policy, mcp_tools_list,
        render_mcp_client_config, save_ai_policy, AiPolicy, WINDOWS_AI_APPX_PACKAGES,
        WINDOWS_AI_POLICIES,
    };

    // Policy opt-in defaults
    let def = AiPolicy::default();
    assert!(!def.enabled);
    assert!(!def.allow_mcp_control);
    assert!(!def.allow_clipboard_read);
    assert!(def.mouse_yank_override);

    let tmp = std::env::temp_dir().join(format!("obuntu-ai-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    save_ai_policy(&tmp, &def).unwrap();
    assert_eq!(load_ai_policy(&tmp), def);

    // Sensitive action guard & redacted audit log
    assert!(detect_sensitive_action("type", "rm -rf /important").is_some());
    assert!(detect_sensitive_action("type", "enter password here").is_some());
    assert!(detect_sensitive_action("click", "Settings").is_none());

    append_audit_entry(&tmp, "computer_type", "ok", "token=supersecret999 user@example.com");
    let log = std::fs::read_to_string(tmp.join("audit.jsonl")).unwrap();
    assert!(!log.contains("supersecret999"));
    assert!(!log.contains("user@example.com"));

    // MCP schemas & client config
    let ro = mcp_tools_list(false);
    let cu = mcp_tools_list(true);
    assert_eq!(ro.len(), 9);
    assert!(cu.len() >= 23);
    assert!(ro.iter().any(|t| t["name"] == "obuntu_journal_errors"));
    assert!(cu.iter().any(|t| t["name"] == "computer_extract_text"));
    assert!(cu.iter().any(|t| t["name"] == "computer_browser"));
    assert!(cu.iter().any(|t| t["name"] == "computer_request_access"));

    let exe = r"C:\Program Files\Obuntu\bin\obuntu-win.exe";
    let cfg = render_mcp_client_config(exe, true);
    assert!(cfg.contains("obuntu-local"));
    assert!(cfg.contains("obuntu-computer"));

    // Non-destructive JSON MCP registration (Claude / Gemini) preserves existing entries
    let existing_json = r#"{"security":{"auth":{"selectedType":"oauth-personal"}},"mcpServers":{"custom":{"command":"foo","args":[]}}}"#;
    let merged_json = crate::ai_control::merge_mcp_json_config(existing_json, exe).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&merged_json).unwrap();
    assert_eq!(parsed["security"]["auth"]["selectedType"], "oauth-personal");
    assert_eq!(parsed["mcpServers"]["custom"]["command"], "foo");
    assert_eq!(parsed["mcpServers"]["obuntu-local"]["command"], exe);
    assert_eq!(parsed["mcpServers"]["obuntu-computer"]["args"][1], "--computer");

    // Non-destructive TOML MCP registration (Codex) preserves other tables & is idempotent
    let existing_toml = "model = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other\"\n";
    let merged_toml = crate::ai_control::merge_codex_toml_mcp_config(existing_toml, exe);
    assert!(merged_toml.contains("model = \"gpt-5\""));
    assert!(merged_toml.contains("[mcp_servers.other]"));
    assert!(merged_toml.contains("[mcp_servers.obuntu-local]"));
    assert!(merged_toml.contains("[mcp_servers.obuntu-computer]"));
    assert!(merged_toml.contains(r"C:\\Program Files\\Obuntu\\bin\\obuntu-win.exe"));
    let merged_toml_2 = crate::ai_control::merge_codex_toml_mcp_config(&merged_toml, exe);
    assert_eq!(merged_toml_2.matches("[mcp_servers.obuntu-local]").count(), 1);
    assert_eq!(merged_toml_2.matches("[mcp_servers.obuntu-computer]").count(), 1);

    // Installed default policy enables MCP control while keeping all safety shields active
    let inst_pol = crate::ai_control::default_installed_ai_policy();
    assert!(inst_pol.enabled);
    assert!(inst_pol.allow_mcp_control);
    assert!(!inst_pol.allow_clipboard_read);
    assert!(inst_pol.mouse_yank_override);
    assert!(inst_pol.require_confirm_sensitive);

    // Mouse-yank -> stop -> user handback/resume lifecycle must never leave stuck HUD or stale cursor
    let mut ctrl = crate::ai_control::AiControlState {
        owner: Some("obuntu-pilot".into()),
        pid: Some(4242),
        paused: false,
        aborted: false,
        caption: "Click: Settings".into(),
        last_cursor_x: Some(500),
        last_cursor_y: Some(300),
        session_armed_unix: Some(100),
        updated_unix: 100,
    };
    assert_eq!(inst_pol.takeover_grace_ms, crate::ai_control::DEFAULT_TAKEOVER_GRACE_MS);
    // Active burst within 30s does NOT re-trigger countdown; idle >30s DOES re-arm!
    assert!(!crate::ai_control::needs_takeover_grace_countdown(&inst_pol, &ctrl, 110));
    assert!(crate::ai_control::needs_takeover_grace_countdown(&inst_pol, &ctrl, 135));

    // Legacy policy.json without `takeover_grace_ms` defaults safely to 2500ms
    let legacy_json = r#"{"enabled":true,"allow_mcp_control":true,"allow_clipboard_read":false,"mouse_yank_override":true,"require_confirm_sensitive":true,"default_provider":"auto"}"#;
    let legacy_pol: AiPolicy = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy_pol.takeover_grace_ms, 2500);
    assert_eq!(legacy_pol.effective_takeover_grace_ms(), 2500);

    // Explicit 0 disables countdown; >10000 clamps to 10000
    let mut zero_pol = inst_pol.clone();
    zero_pol.takeover_grace_ms = 0;
    assert!(!crate::ai_control::needs_takeover_grace_countdown(&zero_pol, &ctrl, 999));
    let mut huge_pol = inst_pol.clone();
    huge_pol.takeover_grace_ms = 99_999;
    assert_eq!(huge_pol.effective_takeover_grace_ms(), 10_000);

    // Countdown loop: normal uninterrupted completion emits ticks & completes
    let mut ticks = Vec::new();
    let res_ok = crate::ai_control::run_takeover_countdown_loop(
        2500,
        100,
        || false,
        || false,
        || false,
        || false,
        |rem| ticks.push(crate::ai_control::format_takeover_countdown_caption(rem)),
        |_| {},
    );
    assert_eq!(res_ok, crate::ai_control::GraceCountdownOutcome::Completed);
    assert_eq!(ticks.len(), 3, "expected exactly 3 deduplicated second transitions (3s, 2s, 1s)");
    assert!(ticks[0].contains("3s"));
    assert!(ticks[1].contains("2s"));
    assert!(ticks[2].contains("1s"));

    // Regression test: mouse movement landing right on the 3s -> 2s tick boundary (poll #6 / 500ms)
    // MUST cancel BEFORE emitting a stale "2s" HUD tick!
    let mut boundary_poll = 0u32;
    let mut boundary_ticks: Vec<String> = Vec::new();
    let res_boundary = crate::ai_control::run_takeover_countdown_loop(
        2500,
        100,
        || false,
        || false,
        || {
            boundary_poll += 1;
            boundary_poll >= 6 // 500ms (remaining = 2000ms) = exact 3s -> 2s boundary
        },
        || false,
        |rem| boundary_ticks.push(crate::ai_control::format_takeover_countdown_caption(rem)),
        |_| {},
    );
    assert_eq!(res_boundary, crate::ai_control::GraceCountdownOutcome::CancelledByMouse);
    assert_eq!(boundary_ticks.len(), 1, "must NOT emit a stale 2s tick when cancelled on boundary");
    assert!(boundary_ticks[0].contains("3s"));

    // Reliable atomic writer updates file cleanly and leaves zero .tmp files
    let atomic_dst = tmp.join("hud.json");
    crate::ai_control::write_file_atomic_windows_safe(&atomic_dst, br#"{"status":"active"}"#).unwrap();
    crate::ai_control::write_file_atomic_windows_safe(&atomic_dst, br#"{"status":"idle"}"#).unwrap();
    assert_eq!(std::fs::read_to_string(&atomic_dst).unwrap(), r#"{"status":"idle"}"#);
    let tmp_leftovers: Vec<_> = std::fs::read_dir(&tmp)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp_leftovers.is_empty(), "expected 0 leftover .tmp files");

    // Countdown loop: mouse movement mid-countdown cancels IMMEDIATELY before input
    let mut poll_n = 0u32;
    let res_mouse = crate::ai_control::run_takeover_countdown_loop(
        2500,
        100,
        || false,
        || false,
        || {
            poll_n += 1;
            poll_n >= 4
        },
        || false,
        |_| {},
        |_| {},
    );
    assert_eq!(res_mouse, crate::ai_control::GraceCountdownOutcome::CancelledByMouse);
    assert_eq!(poll_n, 4);

    // Countdown loop: [Stop] / control.json abort cancels IMMEDIATELY
    let res_stop = crate::ai_control::run_takeover_countdown_loop(
        2500,
        100,
        || false,
        || true,
        || false,
        || false,
        |_| {},
        |_| {},
    );
    assert_eq!(res_stop, crate::ai_control::GraceCountdownOutcome::CancelledByStop);

    // Countdown loop: Esc×2 cancels IMMEDIATELY
    let mut esc_n = 0u32;
    let res_esc = crate::ai_control::run_takeover_countdown_loop(
        2500,
        100,
        || false,
        || false,
        || false,
        || {
            esc_n += 1;
            esc_n >= 3
        },
        |_| {},
        |_| {},
    );
    assert_eq!(res_esc, crate::ai_control::GraceCountdownOutcome::CancelledByEsc);

    crate::ai_control::apply_mouse_yank_takeover(&mut ctrl, 101);
    assert!(ctrl.aborted);
    assert!(ctrl.paused);
    assert!(ctrl.last_cursor_x.is_none());
    assert!(ctrl.last_cursor_y.is_none());
    assert!(ctrl.session_armed_unix.is_none());

    crate::ai_control::apply_computer_stop(&mut ctrl, true, 102);
    assert!(ctrl.owner.is_none());
    assert!(ctrl.pid.is_none());
    assert!(!ctrl.paused);
    assert!(ctrl.aborted);
    assert!(ctrl.last_cursor_x.is_none());
    assert!(ctrl.session_armed_unix.is_none());

    crate::ai_control::apply_user_resume_or_handback(&mut ctrl, 103);
    assert!(!ctrl.aborted);
    assert!(!ctrl.paused);
    assert!(ctrl.last_cursor_x.is_none());
    assert!(ctrl.last_cursor_y.is_none());
    assert!(ctrl.session_armed_unix.is_none());
    // After resume/handback, next session MUST run a fresh countdown!
    assert!(crate::ai_control::needs_takeover_grace_countdown(&inst_pol, &ctrl, 104));

    let idle_hud = crate::ai_control::build_idle_computer_hud_json(103);
    assert_eq!(idle_hud["active"], false);
    assert_eq!(idle_hud["status"], "idle");
    assert_eq!(idle_hud["control"], "user");
    assert_eq!(idle_hud["caption"], "");

    // Windows AI purge catalog never collides with security guards
    let appx = BloatAppxManifest::embedded().unwrap();
    assert!(WINDOWS_AI_POLICIES.len() >= 20);
    for pkg in WINDOWS_AI_APPX_PACKAGES {
        assert!(!appx.is_protected(pkg), "Windows AI pkg '{pkg}' collided with protected guard!");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn wm_user_config_rules_and_roundtrip_work() {
    use crate::wm_config::{parse_hyprland_conf_str, WmUserConfig};
    use std::collections::HashSet;
    let tmp = std::env::temp_dir().join(format!("obuntu-wmcfg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let mut cfg = WmUserConfig::default();
    assert!(cfg.should_float("Obuntu Power", "ObuntuPowerClass"));
    assert!(!cfg.should_float("Visual Studio Code", "Chrome_WidgetWin_1"));
    cfg.workspace_rules.insert("zen".into(), 2);
    assert_eq!(cfg.workspace_rule_for("Zen Browser", "MozillaWindowClass"), Some(2));

    // Exact Hyprland 0.53 .conf syntax parsing parity
    let hypr_sample = r#"
general {
    gaps_in = 6
    gaps_out = 12
    border_size = 3
    layout = master
}
decoration {
    rounding = 10
}
master {
    mfact = 0.62
}
windowrule {
    name = float-calc
    match:title = ^(Calculator|Bitwarden)$
    float = yes
    workspace = 4
}
bind = $mod, Return, exec, obuntu-launch terminal
"#;
    let mut visited = HashSet::new();
    parse_hyprland_conf_str(&mut cfg, hypr_sample, &mut visited);
    assert_eq!(cfg.gap_px, 6);
    assert_eq!(cfg.outer_gap_px, 12);
    assert_eq!(cfg.border_size, 3);
    assert_eq!(cfg.rounding, 10);
    assert_eq!(cfg.master_ratio_pct, 62);
    assert_eq!(cfg.default_layout, "master");
    assert!(cfg.should_float("Calculator", ""));
    assert_eq!(cfg.workspace_rule_for("Bitwarden", ""), Some(4));
    assert_eq!(cfg.custom_binds.len(), 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn obuntu_config_and_flea_plugin_protocol_v1_work() {
    use crate::flea_compat::{
        add_flea_plugin, apply_flea_colors_toml, disable_flea_plugin, enable_flea_plugin,
        list_flea_plugins, menu_action_matches, validate_flea_plugin, FleaConfig, FleaMenuWhen,
        FleaViewMode,
    };
    use crate::obuntu_config::{default_dock_pins, BarConfig, DockSettings};
    use crate::plugins::parse_quickshell_qml_fallback;
    use crate::theme::ThemeCatalog;
    use std::path::PathBuf;

    // 1. Exact Obuntu Linux TopBar & Dock config schemas
    let bar = BarConfig::default();
    assert!(bar.visible && !bar.autohide && bar.clock == "24h" && bar.date == "long");
    let dock = DockSettings::default();
    assert_eq!(dock.pixel_height(), 36);
    assert_eq!(default_dock_pins().len(), 6);

    // 2. Exact Flea 0.6.0 flat colors.toml + config.toml
    let base = ThemeCatalog::embedded().unwrap().default_or_first().unwrap().clone();
    let flat_toml = base.to_flea_colors_toml();
    assert!(flat_toml.contains("background = "));
    assert!(flat_toml.contains("dark_background = "));
    let overridden = apply_flea_colors_toml(&base, "background = \"#010203\"\naccent = \"#00ff9c\"\n");
    assert_eq!(overridden.colors.bg, "#010203");
    assert_eq!(overridden.colors.accent, "#00ff9c");

    let fcfg = FleaConfig::parse_toml("default_view = \"dual\"\nshow_hidden = true\nshow_preview = false\n");
    assert_eq!(fcfg.default_view, FleaViewMode::Dual);
    assert!(fcfg.show_hidden);
    assert!(!fcfg.show_preview);

    // 3. Exact Flea Plugin Protocol v1 lifecycle (validate -> add -> enable -> disable -> list)
    let tmp = std::env::temp_dir().join(format!("obuntu-flea-proto-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let src = tmp.join("src-plugin");
    let store = tmp.join("plugins");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("manifest.json"),
        r#"{
          "schemaVersion": 1,
          "id": "example.hello",
          "name": "Hello",
          "version": "0.1.0",
          "kinds": ["menu-action"],
          "entryPoints": {"run": "run.py"},
          "menuActions": [{"id": "ping", "label": "Ping", "when": {"minItems": 1, "folders": false, "extensions": ["txt"]}}]
        }"#,
    )
    .unwrap();
    std::fs::write(src.join("run.py"), "#!/usr/bin/env python3\n").unwrap();
    assert!(validate_flea_plugin(&src).is_ok());
    add_flea_plugin(&store, &src).unwrap();
    let list = list_flea_plugins(&store);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].state, "disabled");
    enable_flea_plugin(&store, "example.hello").unwrap();
    assert_eq!(list_flea_plugins(&store)[0].state, "enabled");
    disable_flea_plugin(&store, "example.hello").unwrap();
    assert_eq!(list_flea_plugins(&store)[0].state, "disabled");

    let when = FleaMenuWhen {
        min_items: Some(1),
        max_items: Some(2),
        folders: Some(false),
        mime: vec![],
        extensions: vec!["txt".into()],
    };
    assert!(menu_action_matches(&when, &[(PathBuf::from("a.txt"), false)]));
    assert!(!menu_action_matches(&when, &[(PathBuf::from("dir"), true)]));

    // 4. Quickshell shell.qml fallback parser
    let qml_dir = tmp.join("my-widget");
    std::fs::create_dir_all(&qml_dir).unwrap();
    let parsed = parse_quickshell_qml_fallback(
        &qml_dir,
        "Process { command: [\"python3\", \"status.py\"] }\nTimer { interval: 2000 }\n",
    )
    .unwrap();
    assert_eq!(parsed.id, "my-widget");
    assert_eq!(parsed.command, "python3 status.py");
    assert_eq!(parsed.effective_interval_ms(), 5_000);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn native_deb_ar_parser_control_elf_and_dpkg_db_work() {
    use crate::linux_compat::{
        build_ar_archive, detect_shebang_interpreter, is_elf_binary, load_dpkg_db,
        lookup_ubuntu_pkg, parse_ar_archive, parse_deb_control, save_dpkg_db, InstalledDeb,
        NATIVE_LINUX_SHIMS,
    };
    use std::collections::BTreeMap;

    let ctrl_raw = "Package: obuntu-hello\nVersion: 1.2.3\nArchitecture: all\nMaintainer: Obuntu\nDepends: python3\nDescription: Native test package\n Multi-line desc\n";
    let deb = build_ar_archive(&[
        ("debian-binary", b"2.0\n"),
        ("control.tar", ctrl_raw.as_bytes()),
        ("data.tar", b"payload"),
    ]);
    let members = parse_ar_archive(&deb).expect("parse ar");
    assert_eq!(members.len(), 3);
    assert_eq!(members[0].name, "debian-binary");
    assert_eq!(members[0].data, b"2.0\n");

    let ctrl = parse_deb_control(ctrl_raw);
    assert_eq!(ctrl.package, "obuntu-hello");
    assert_eq!(ctrl.version, "1.2.3");
    assert!(ctrl.description.contains("Multi-line desc"));

    assert!(is_elf_binary(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!is_elf_binary(b"#!/usr/bin/env python3\nprint(1)\n"));
    assert_eq!(
        detect_shebang_interpreter(b"#!/usr/bin/env python3\nprint(1)\n").as_deref(),
        Some("python3")
    );
    assert_eq!(
        detect_shebang_interpreter(b"#!/bin/sh\necho hi\n").as_deref(),
        Some("sh")
    );

    assert!(lookup_ubuntu_pkg("ripgrep").is_some());
    assert!(lookup_ubuntu_pkg("busybox").is_some());
    assert!(NATIVE_LINUX_SHIMS.len() >= 30);

    let tmp = std::env::temp_dir().join(format!("obuntu-dpkg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let mut db = BTreeMap::new();
    db.insert(
        ctrl.package.clone(),
        InstalledDeb {
            control: ctrl.clone(),
            installed_files: vec!["usr/bin/obuntu-hello".into()],
            shims: vec!["obuntu-hello.cmd".into()],
            elf_binaries: Vec::new(),
        },
    );
    save_dpkg_db(&tmp, &db).unwrap();
    let back = load_dpkg_db(&tmp);
    assert_eq!(back.get("obuntu-hello").unwrap().control.version, "1.2.3");
    assert!(tmp.join("var/lib/dpkg/status").is_file());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn simd_hot_paths_match_scalar_bit_for_bit() {
    use crate::simd_ops::{
        active_simd_tier, ascii_lowercase_into, ascii_lowercase_scalar_into, crc32c_fast,
        crc32c_scalar, darken_bgra32_obsidian_veil, darken_bgra32_scale_scalar,
        darken_bgra32_scale_simd, find_subslice_scalar, find_subslice_simd,
        utf16le_ascii_to_lower_bytes, utf16le_ascii_to_lower_scalar,
    };

    assert!(!active_simd_tier().is_empty());

    // 1. Standard iSCSI Castagnoli CRC32C check vector
    assert_eq!(crc32c_scalar(b"123456789"), 0xE306_9283);
    assert_eq!(crc32c_fast(b"123456789"), 0xE306_9283);
    for len in [0usize, 1, 7, 8, 15, 16, 31, 32, 63, 64, 137, 513] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        assert_eq!(crc32c_fast(&data), crc32c_scalar(&data), "crc32c mismatch at len={len}");
    }

    // 2. Vectorized ASCII lowercasing vs scalar across unaligned lengths
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 95, 128] {
        let src: Vec<u8> = (0..len)
            .map(|i| match i % 5 {
                0 => b'A' + (i % 26) as u8,
                1 => b'a' + (i % 26) as u8,
                2 => b'0' + (i % 10) as u8,
                3 => b'@', // right below 'A'
                _ => b'[', // right above 'Z'
            })
            .collect();
        let mut a = Vec::new();
        let mut b = Vec::new();
        ascii_lowercase_into(&src, &mut a);
        ascii_lowercase_scalar_into(&src, &mut b);
        assert_eq!(a, b, "ascii_lowercase mismatch at len={len}");
    }

    // 3. UTF-16LE -> lowercase ASCII fast path + non-ASCII rejection
    let ascii_u16: Vec<u16> = "C:\\Users\\Obuntu\\Cargo_TOML_File_2026.RS".encode_utf16().collect();
    let mut u_simd = Vec::new();
    let mut u_scal = Vec::new();
    assert!(utf16le_ascii_to_lower_bytes(&ascii_u16, &mut u_simd));
    assert!(utf16le_ascii_to_lower_scalar(&ascii_u16, &mut u_scal));
    assert_eq!(u_simd, u_scal);
    assert_eq!(String::from_utf8(u_simd).unwrap(), "c:\\users\\obuntu\\cargo_toml_file_2026.rs");

    let non_ascii_u16: Vec<u16> = "abcdefghijklmnop_café_extra_chars".encode_utf16().collect();
    let mut keep = b"prefix:".to_vec();
    assert!(!utf16le_ascii_to_lower_bytes(&non_ascii_u16, &mut keep));
    assert_eq!(keep, b"prefix:", "dst must be restored when non-ASCII encountered");

    // 4. Dual-anchor SIMD subslice search
    let hay = b"0123456789abcdef_obuntu_windows_rust_ntfs_index_needle_tail_xyz_0123456789";
    for needle in [
        &b"0123"[..],
        &b"needle"[..],
        &b"xyz_0123456789"[..],
        &b"z"[..],
        &b"not_present_at_all"[..],
        &b""[..],
    ] {
        assert_eq!(
            find_subslice_simd(hay, needle),
            find_subslice_scalar(hay, needle),
            "subslice mismatch for {:?}",
            String::from_utf8_lossy(needle)
        );
    }

    // 5. BGRA32 framebuffer dimming (alpha untouched, bit-exact with scalar)
    let mut pixels_simd: Vec<u8> = (0..404).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
    let mut pixels_scal = pixels_simd.clone();
    darken_bgra32_scale_simd(&mut pixels_simd, 115);
    darken_bgra32_scale_scalar(&mut pixels_scal, 115);
    assert_eq!(pixels_simd, pixels_scal);

    let mut alpha_check = vec![200u8, 100, 50, 255, 255, 255, 255, 128];
    darken_bgra32_obsidian_veil(&mut alpha_check);
    assert_eq!(alpha_check[3], 255);
    assert_eq!(alpha_check[7], 128);
    assert!(alpha_check[0] < 100 && alpha_check[0] > 80);
}

#[test]
fn ntfs_flat_arena_index_search_and_crc32c_persistence_work() {
    use crate::ntfs_index::FlatFileIndex;

    let mut idx = FlatFileIndex::with_capacity("C:", 16);
    idx.volume_serial = 0xDEAD_BEEF;
    idx.usn_journal_id = 42;
    idx.next_usn = 123_456;
    idx.built_unix = 1_766_599_000;

    idx.add_entry(r"C:\Users\Jordan\Projects\obuntu-win\Cargo.toml", "Cargo.toml", 1024, false);
    idx.add_entry(r"C:\Users\Jordan\Projects\obuntu-win\src\main.rs", "main.rs", 4096, false);
    let u16_name: Vec<u16> = "Obuntu_Obsidian_Wallpaper_2026.jpg".encode_utf16().collect();
    idx.add_utf16_name_entry(
        r"C:\ProgramData\Obuntu\wallpapers\Obuntu_Obsidian_Wallpaper_2026.jpg",
        &u16_name,
        250_000,
        false,
    );
    idx.add_entry(r"C:\Users\Jordan\Documents", "Documents", 0, true);

    // Exact + multi-token + path queries
    let hits1 = idx.search("cargo.toml", 10);
    assert_eq!(hits1.len(), 1);
    assert_eq!(hits1[0].name, "Cargo.toml");

    let hits2 = idx.search("obsidian 2026", 10);
    assert_eq!(hits2.len(), 1);
    assert!(hits2[0].path.ends_with("Obuntu_Obsidian_Wallpaper_2026.jpg"));

    let hits3 = idx.search("projects/obuntu-win", 10);
    assert_eq!(hits3.len(), 2);

    // Binary roundtrip + CRC32C tamper detection
    let mut wire = idx.to_bytes();
    let loaded = FlatFileIndex::from_bytes(&wire).expect("valid OBIDX001");
    assert_eq!(loaded.entries.len(), 4);
    assert_eq!(loaded.volume_serial, 0xDEAD_BEEF);
    assert_eq!(loaded.next_usn, 123_456);
    assert_eq!(loaded.search("main.rs", 5).len(), 1);

    // Flip a byte inside payload -> CRC32C must reject
    wire[20] ^= 0xFF;
    assert!(FlatFileIndex::from_bytes(&wire).is_err());
}

#[test]
fn driver_pruner_and_autologger_security_guards_hold() {
    use crate::driver_prune::{parse_pnputil_drivers, plan_superseded_drivers};

    let sample = r#"
Microsoft PnP Utility

Published Name:     oem12.inf
Original Name:      nv_dispig.inf
Provider Name:      NVIDIA
Class Name:         Display adapters
Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}
Driver Version:     01/15/2025 32.0.15.6636

Published Name:     oem44.inf
Original Name:      nv_dispig.inf
Provider Name:      NVIDIA
Class Name:         Display adapters
Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}
Driver Version:     09/20/2025 32.0.15.8120

Published Name:     oem7.inf
Original Name:      netwtw6e.inf
Provider Name:      Intel
Class Name:         Network adapters
Driver Version:     05/10/2025 23.80.0.7

Published Name:     display.inf
Original Name:      display.inf
Provider Name:      Microsoft
Class Name:         Display adapters
Driver Version:     06/21/2006 10.0.26100.1
"#;

    let parsed = parse_pnputil_drivers(sample);
    assert_eq!(parsed.len(), 4);
    let plan = plan_superseded_drivers(&parsed);
    assert_eq!(plan.total_oem_drivers, 3);
    assert_eq!(plan.keep_count, 2);
    assert_eq!(plan.superseded.len(), 1);
    assert_eq!(plan.superseded[0].published_name, "oem12.inf");

    // Verify new service, AppX & AutoLogger security guards
    let svcs = ServicesManifest::embedded().unwrap();
    for must_protect in ["ClipSVC", "InstallService", "WebThreatDefSvc", "WebThreatDefUserSvc"] {
        assert!(svcs.is_protected(must_protect), "{must_protect} must be protected");
    }
    for al in ["EventLog-Security", "DefenderApiLogger", "DefenderAuditLogger", "NtfsLog"] {
        assert!(svcs.is_protected_autologger(al), "AutoLogger {al} must be protected");
    }
    let safe_al = svcs.safe_autologgers();
    assert!(safe_al.len() >= 10);
    for l in &safe_al {
        assert!(!svcs.is_protected_autologger(l));
    }

    let appx = BloatAppxManifest::embedded().unwrap();
    assert!(appx.is_protected("Microsoft.Windows.Apprep.ChxApp"));
    assert!(appx.is_protected("Microsoft.WebpImageExtension"));
}

#[test]
fn phase2_clipboard_ring_notify_usb_and_security_summary_work() {
    use crate::subsystems::{
        decode_unitmask_drives, ClipboardRing, NotifyMessage, NotifyQueue, NotifyUrgency,
        SecurityCenterSummary,
    };

    // 1. RAM-only ClipboardRing deduplication, ordering, secret detection, redaction & wipe
    let mut ring = ClipboardRing::new(3);
    assert!(ring.push("hello world", 100));
    assert!(!ring.push("hello world", 101), "duplicate top entry should be ignored");
    assert!(ring.push("token=supersecret9999 test@example.com", 102));
    assert_eq!(ring.items()[0].secret_count, 2);
    assert!(ring.push("third item", 103));
    assert!(ring.push("fourth item", 104));
    assert_eq!(ring.len(), 3, "ring must stay bounded to max_items");
    assert_eq!(ring.items()[0].text, "fourth item");

    // Re-pushing existing item promotes it to top without duplicating
    assert!(ring.push("third item", 105));
    assert_eq!(ring.len(), 3);
    assert_eq!(ring.items()[0].text, "third item");

    // In-place secret redaction
    let redacted = ring.redact_item(2).expect("secret entry");
    assert!(!redacted.contains("supersecret9999"));
    assert_eq!(ring.items()[2].secret_count, 0);

    ring.wipe();
    assert!(ring.is_empty());

    // 2. Local Notification Queue & DND rules
    let mut q = NotifyQueue::default();
    let m1 = NotifyMessage {
        title: "USB Mounted".into(),
        body: "E:\\ ready".into(),
        urgency: NotifyUrgency::Normal,
        timestamp_unix: 100,
    };
    assert_eq!(m1.format_osd_line(), "USB Mounted: E:\\ ready");
    assert!(q.push(m1));
    q.dnd = true;
    assert!(!q.push(NotifyMessage {
        title: "Info".into(),
        body: "muted".into(),
        urgency: NotifyUrgency::Normal,
        timestamp_unix: 101,
    }));
    assert!(q.push(NotifyMessage {
        title: "Update Reboot".into(),
        body: "Security patch staged".into(),
        urgency: NotifyUrgency::Critical,
        timestamp_unix: 102,
    }));
    assert_eq!(q.history().len(), 3);

    // 3. Win32 DEV_BROADCAST_VOLUME unitmask decoder
    assert_eq!(decode_unitmask_drives(0), Vec::<char>::new());
    assert_eq!(decode_unitmask_drives((1 << 2) | (1 << 4) | (1 << 25)), vec!['C', 'E', 'Z']);

    // 4. SecurityCenterSummary status transitions
    let mut sec = SecurityCenterSummary {
        overall_status: String::new(),
        defender_service_ok: true,
        firewall_service_ok: true,
        uac_enabled: true,
        windows_update_ok: true,
        update_reboot_pending: false,
        update_reboot_reason: String::new(),
        telemetry_minimised: true,
        recall_disabled: true,
        explorer_free: true,
        secure_boot_enabled: Some(true),
        bitlocker_protected: Some(true),
    };
    sec.compute_overall_status();
    assert_eq!(sec.overall_status, "secure");
    sec.update_reboot_pending = true;
    sec.compute_overall_status();
    assert_eq!(sec.overall_status, "update-pending");
    sec.defender_service_ok = false;
    sec.compute_overall_status();
    assert_eq!(sec.overall_status, "attention");
}

#[test]
fn phase3_sys_parsers_and_bloat_audit_estimates_work() {
    use crate::subsystems::{
        parse_netsh_wlan_interfaces, parse_powercfg_active_scheme, BloatAuditReport,
    };

    let wlan_sample = r#"
There is 1 interface on the system:

    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Obuntu-5G
    Signal                 : 88%
"#;
    let (conn, ssid, sig) = parse_netsh_wlan_interfaces(wlan_sample);
    assert!(conn);
    assert_eq!(ssid.as_deref(), Some("Obuntu-5G"));
    assert_eq!(sig, Some(88));
    assert_eq!(parse_netsh_wlan_interfaces("State : disconnected"), (false, None, None));

    assert_eq!(
        parse_powercfg_active_scheme("Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)"),
        "balanced"
    );
    assert_eq!(
        parse_powercfg_active_scheme("Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)"),
        "performance"
    );
    assert_eq!(
        parse_powercfg_active_scheme("Power Scheme GUID: a1841308-3541-4fab-bc81-f71556f20b4a  (Power saver)"),
        "saver"
    );

    let mut audit = BloatAuditReport {
        os_name: "Windows 11 Home (26H2)".into(),
        used_ram_mb: 2050,
        total_ram_mb: 16384,
        process_count: 151,
        svchost_count: 72,
        svchost_ram_mb: 420,
        svchost_split_kb: Some(33_554_432),
        svchost_reboot_pending: true,
        mem_compression_mb: 120,
        explorer_ram_mb: 0,
        waste_ram_mb: 30,
        active_slimmable_services: vec!["Spooler".into(), "WwanSvc".into()],
        active_telemetry_autologgers: vec!["ReadyBoot".into(), "DiagLog".into()],
        windows_edb_mb: 640,
        reclaimable_cache_mb: 250,
        hiberfil_mb: 6400,
        pagefile_mb: 4096,
        superseded_oem_drivers: 3,
        estimated_reclaimable_ram_mb: 0,
        estimated_reclaimable_disk_mb: 0,
    };
    audit.compute_estimates();
    assert!(audit.estimated_reclaimable_ram_mb >= 400);
    assert!(audit.estimated_reclaimable_disk_mb >= 1400);

    // Confirm new privacy/background-app policies parsed cleanly
    let priv_m = PrivacyManifest::embedded().unwrap();
    assert!(priv_m
        .registry_policies
        .iter()
        .any(|p| p.name == "LetAppsRunInBackground" && p.value == serde_json::json!(2)));
    assert!(priv_m
        .registry_policies
        .iter()
        .any(|p| p.name == "DisableOneSettingsDownloads"));
}

#[test]
fn phase4_startup_eventlog_gamma_netstat_and_dupe_finder_work() {
    use crate::win_utils::{
        build_kelvin_gamma_ramp, decode_startup_approved, encode_startup_approved,
        find_duplicate_files, format_ipv4_nbo, is_bloat_startup, is_protected_startup,
        parse_wevtutil_xml, tcp_state_label,
    };

    // 1. Startup protection & StartupApproved binary encoding
    assert!(is_protected_startup("SecurityHealth", r"C:\Windows\system32\SecurityHealthSystray.exe"));
    assert!(!is_bloat_startup("SecurityHealth", r"C:\Windows\system32\SecurityHealthSystray.exe"));
    assert!(is_bloat_startup("OneDrive", r"C:\Users\Me\OneDrive.exe /background"));
    assert!(decode_startup_approved(&encode_startup_approved(true)));
    assert!(!decode_startup_approved(&encode_startup_approved(false)));

    // 2. Fast Event Log XML parser
    let sample_xml = r#"
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Service Control Manager'/>
    <EventID>7034</EventID>
    <Level>2</Level>
    <TimeCreated SystemTime='2026-12-24T18:00:00.123Z'/>
    <Channel>System</Channel>
  </System>
  <EventData>
    <Data Name='param1'>Print Spooler</Data>
    <Data Name='param2'>1</Data>
  </EventData>
</Event>"#;
    let evs = parse_wevtutil_xml(sample_xml, "System");
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].event_id, 7034);
    assert_eq!(evs[0].level, "error");
    assert_eq!(evs[0].provider, "Service Control Manager");
    assert!(evs[0].message.contains("Print Spooler"));

    // 3. Kelvin Night Light gamma ramp
    let neutral = build_kelvin_gamma_ramp(6500);
    assert_eq!(neutral[255], 65535);
    assert_eq!(neutral[511], 65535);
    assert_eq!(neutral[767], 65535);
    let warm = build_kelvin_gamma_ramp(3400);
    assert_eq!(warm[255], 65535); // Red preserved
    assert!(warm[511] < 60000); // Green slightly warmed
    assert!(warm[767] < 45000); // Blue strongly reduced

    // 4. TCP state & IPv4 formatting
    assert_eq!(tcp_state_label(2), "LISTEN");
    assert_eq!(tcp_state_label(5), "ESTABLISHED");
    assert_eq!(format_ipv4_nbo(u32::from_ne_bytes([127, 0, 0, 1])), "127.0.0.1");

    // 5. 3-stage SSE4.2 CRC32C duplicate finder
    let tmp = std::env::temp_dir().join(format!("obuntu-dupe-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let payload = vec![0x5Au8; 8192];
    let diff = vec![0xA5u8; 8192];
    std::fs::write(tmp.join("a.bin"), &payload).unwrap();
    std::fs::write(tmp.join("b.bin"), &payload).unwrap();
    std::fs::write(tmp.join("c.bin"), &diff).unwrap();
    let dupes = find_duplicate_files(&tmp, 1024, 10);
    assert_eq!(dupes.len(), 1);
    assert_eq!(dupes[0].files.len(), 2);
    assert_eq!(dupes[0].wasted_bytes, 8192);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn phase5_pnp_path_tasks_firewall_and_apps_parsers_work() {
    use crate::win_phase5_core::{
        classify_installed_app, is_protected_scheduled_task, merge_path_dedup,
        parse_netsh_firewall_profiles, parse_netsh_firewall_rules, parse_pnputil_devices,
        parse_schtasks_csv, remove_path_entry,
    };

    // 1. PnP device parser
    let pnp_sample = r#"
Instance ID:                USB\VID_046D&PID_C52B\6&1234
Device Description:         USB Input Device
Class Name:                 HIDClass
Manufacturer Name:          Logitech
Status:                     Started

Instance ID:                PCI\VEN_8086&DEV_9999\3&0
Device Description:         Broken Sensor
Class Name:                 System
Manufacturer Name:          Intel
Status:                     Problem
Problem Code:               0x0000001C (28)
"#;
    let devs = parse_pnputil_devices(pnp_sample);
    assert_eq!(devs.len(), 2);
    assert!(devs[0].problem_code.is_none());
    assert!(devs[1].problem_code.as_deref().unwrap().contains("0x0000001C"));

    // 2. Deduplicated Windows PATH helper
    let p1 = merge_path_dedup(r"C:\Windows\System32;C:\Obuntu\bin\", r"c:\obuntu\bin");
    assert_eq!(p1, r"C:\Windows\System32;C:\Obuntu\bin\");
    let p2 = merge_path_dedup(&p1, r"C:\Tools");
    assert_eq!(p2, r"C:\Windows\System32;C:\Obuntu\bin\;C:\Tools");
    assert_eq!(remove_path_entry(&p2, r"c:\obuntu\bin"), r"C:\Windows\System32;C:\Tools");

    // 3. Scheduled task security guards & CSV parser
    assert!(is_protected_scheduled_task(r"\Microsoft\Windows\WindowsUpdate\Scheduled Start"));
    assert!(is_protected_scheduled_task(r"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan"));
    assert!(is_protected_scheduled_task(r"\Microsoft\Windows\Defrag\ScheduledDefrag"));
    assert!(is_protected_scheduled_task(r"\ObuntuWinShellWatchdog"));
    assert!(!is_protected_scheduled_task(r"\Microsoft\Windows\Maintenance\WinSAT"));

    let csv = "\"\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start\",\"N/A\",\"Ready\"\n\"\\Microsoft\\Windows\\Maintenance\\WinSAT\",\"N/A\",\"Disabled\"\n";
    let tasks = parse_schtasks_csv(csv);
    assert_eq!(tasks.len(), 2);
    assert!(tasks[0].protected);
    assert!(!tasks[1].protected);

    // 4. Firewall profile & rule parsers
    let fw_prof = r#"
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
"#;
    let profs = parse_netsh_firewall_profiles(fw_prof);
    assert_eq!(profs.len(), 2);
    assert!(profs[0].enabled);
    assert_eq!(profs[0].inbound_policy, "BlockInbound");

    let fw_rules = r#"
Rule Name:                            Tailscale
Enabled:                              Yes
Direction:                            In
Protocol:                             UDP
LocalPort:                            41641
Action:                               Allow
"#;
    let rules = parse_netsh_firewall_rules(fw_rules);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].local_port, "41641");
    assert!(rules[0].enabled);

    // 5. Installed apps classifier
    assert_eq!(classify_installed_app("Microsoft Edge WebView2 Runtime", "Microsoft"), (true, false));
    assert_eq!(classify_installed_app("HP JumpStarts", "HP Inc."), (false, true));
}

#[test]
fn phase6_qml_bridge_formatters_and_shims_work() {
    use crate::linux_compat::NATIVE_LINUX_SHIMS;
    use crate::qml_bridge::{
        build_display_qml_json, build_malware_qml_json, build_netinfo_active_json,
        build_secureboot_qml_json, format_brightnessctl_machine, format_wpctl_volume,
        parse_netsh_wifi_scan, parse_windows_ping_ms, parse_wpctl_volume_target,
    };
    use crate::subsystems::{AudioStatus, NetworkStatus};
    use crate::win_utils::DisplayInfo;

    // 1. wpctl exact stdout & target math
    assert_eq!(
        format_wpctl_volume(&AudioStatus { volume_pct: 75, muted: false, backend: "wasapi".into() }),
        "Volume: 0.75"
    );
    assert_eq!(
        format_wpctl_volume(&AudioStatus { volume_pct: 40, muted: true, backend: "wasapi".into() }),
        "Volume: 0.40 [MUTED]"
    );
    assert_eq!(parse_wpctl_volume_target("5%+", 70), Some(75));
    assert_eq!(parse_wpctl_volume_target("5%-", 3), Some(0));
    assert_eq!(parse_wpctl_volume_target("0.60", 10), Some(60));

    // 2. brightnessctl machine CSV
    assert_eq!(format_brightnessctl_machine(82), "backlight,backlight,82,82%,100");

    // 3. netsh wifi scan -> nmcli -t terse lines
    let scan = r#"
SSID 1 : Obuntu:Home
    Authentication          : WPA2-Personal
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 91%
SSID 2 : CafeFree
    Authentication          : Open
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 64%
"#;
    let lines = parse_netsh_wifi_scan(scan, Some("Obuntu:Home"));
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "*:Obuntu\\:Home:91:WPA2-Personal");
    assert_eq!(lines[1], ":CafeFree:64:");

    // 4. ping.exe ms parser
    assert_eq!(parse_windows_ping_ms("Reply from 1.1.1.1: bytes=32 time=14ms TTL=56"), (true, 14.0));
    assert_eq!(parse_windows_ping_ms("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"), (true, 0.5));
    assert_eq!(parse_windows_ping_ms("Request timed out."), (false, -1.0));

    // 5. Real QML JSON contracts
    assert_eq!(build_secureboot_qml_json(Some(true))["state"], "on");
    assert_eq!(build_malware_qml_json(true)["mode"], "full");
    let djson = build_display_qml_json(&[DisplayInfo {
        name: r"\\.\DISPLAY1".into(),
        primary: true,
        width: 1920,
        height: 1080,
        refresh_hz: 60,
        x: 0,
        y: 0,
    }]);
    assert_eq!(djson["monitors"][0]["width"], 1920);
    let njson = build_netinfo_active_json(&NetworkStatus {
        connected: true,
        wifi_ssid: Some("Obuntu-5G".into()),
        wifi_signal_pct: Some(90),
        ethernet_up: false,
        tailscale_ip: Some("100.64.0.1".into()),
    });
    assert_eq!(njson["ok"], true);
    assert_eq!(njson["dev"], "Wi-Fi");

    // 6. All essential Quickshell QML shims registered
    for req in [
        "wl-copy",
        "wl-paste",
        "xdg-open",
        "wpctl",
        "pactl",
        "brightnessctl",
        "nmcli",
        "notify-send",
        "obuntu-secureboot",
        "obuntu-malware",
        "obuntu-display",
        "obuntu-window",
        "obuntu-menu",
        "obuntu-cooling",
        "obuntu-wallpaper",
        "obuntu-bar",
        "obuntu-titlebars",
        "obuntu-font",
        "cliphist",
        "powerprofilesctl",
    ] {
        assert!(NATIVE_LINUX_SHIMS.iter().any(|(k, _)| *k == req), "missing QML shim {req}");
    }

    // 7. Phase 7 cooling, pactl & powerprofilesctl helpers
    assert_eq!(
        crate::qml_bridge::build_cooling_qml_json("saver")["mode"],
        "quiet"
    );
    assert_eq!(
        crate::qml_bridge::build_cooling_qml_json("performance")["mode"],
        "performance"
    );
    let sinks = crate::qml_bridge::build_pactl_sinks_json(&AudioStatus {
        volume_pct: 50,
        muted: false,
        backend: "wasapi".into(),
    });
    assert_eq!(sinks[0]["volume"]["front-left"]["value_percent"], "50%");
    assert_eq!(
        crate::qml_bridge::map_scheme_to_powerprofilesctl("saver"),
        "power-saver"
    );
}

#[test]
fn rebootless_patching_hotpatch_pfro_running_apps_and_ceplus_sla() {
    use crate::updates::{
        classify_pfro_entries, classify_running_app_strategy, evaluate_ceplus_sla,
        match_running_processes_for_app, parse_winget_upgrade_table, HotpatchEligibility,
        KernelBaselineState, LiveLayerStatus, LiveLayersSummary, PendingKb, RebootClassification,
        RunningAppStrategy, UpdateStateSnapshot,
    };

    // 1. Honest Microsoft Hotpatch eligibility (Home/Pro vs Enterprise + VBS + Autopatch)
    let home = HotpatchEligibility::evaluate("Windows 11 Home 26H2", Some(true), Some(true), false);
    assert!(!home.eligible && !home.active);
    let pro = HotpatchEligibility::evaluate("Windows 11 Pro 26H2", Some(true), Some(true), true);
    assert!(!pro.eligible && !pro.active);
    let ent_no_vbs =
        HotpatchEligibility::evaluate("Windows 11 Enterprise 24H2", Some(false), Some(false), true);
    assert!(!ent_no_vbs.eligible && !ent_no_vbs.active);
    let ent_active =
        HotpatchEligibility::evaluate("Windows 11 Enterprise 24H2", Some(true), Some(true), true);
    assert!(ent_active.eligible && ent_active.active);

    // 2. PFRO false-positive noise filtering
    let (sys_pfro, noise_pfro) = classify_pfro_entries(&[
        r"\??\C:\Users\Jordan\AppData\Local\Temp\zen_update.tmp".into(),
        r"\??\C:\ProgramData\Microsoft\Windows Defender\Scans\tmp.bin".into(),
        r"\??\C:\Windows\System32\drivers\tcpip.sys".into(),
        r"\??\C:\Windows\WinSxS\Temp\PendingRenames\abc.dll".into(),
    ]);
    assert_eq!(sys_pfro.len(), 2);
    assert_eq!(noise_pfro, 2);

    // 3. Smart running-app detection & strategy selection
    let procs = vec![
        (1001u32, "Code.exe".to_string()),
        (1002u32, "zen.exe".to_string()),
        (1003u32, "Discord.exe".to_string()),
        (1004u32, "WindowsTerminal.exe".to_string()),
    ];
    assert_eq!(
        match_running_processes_for_app("Microsoft.VisualStudioCode", "VS Code", &procs),
        vec![1001]
    );
    assert_eq!(
        match_running_processes_for_app("Zen-Team.Zen-Browser", "Zen Browser", &procs),
        vec![1002]
    );
    assert_eq!(
        classify_running_app_strategy("Microsoft.VisualStudioCode", "VS Code", "winget", true),
        RunningAppStrategy::SideBySideLive
    );
    assert_eq!(
        classify_running_app_strategy("9N0DX20HK701", "Windows Terminal", "msstore", true),
        RunningAppStrategy::MsixDeferInUse
    );
    assert_eq!(
        classify_running_app_strategy("Discord.Discord", "Discord", "winget", true),
        RunningAppStrategy::StageForExitOrRestart
    );
    assert_eq!(
        classify_running_app_strategy("Discord.Discord", "Discord", "winget", false),
        RunningAppStrategy::StandardSilent
    );
    assert_eq!(
        classify_running_app_strategy("obuntu-os.flea", "Flea", "winget", true),
        RunningAppStrategy::NtfsHotSwap
    );

    // 4. Winget upgrade table parser with running-app matching
    let table = "\
Name                         Id                           Version   Available Source
------------------------------------------------------------------------------------
Visual Studio Code           Microsoft.VisualStudioCode   1.95.0    1.96.2    winget
Discord                      Discord.Discord              1.0.9170  1.0.9175  winget
Windows Terminal             9N0DX20HK701                 1.21.0    1.22.0    msstore
Git                          Git.Git                      2.47.0    2.47.1    winget
4 upgrades available.
";
    let parsed = parse_winget_upgrade_table(table, &procs);
    assert_eq!(parsed.len(), 4);
    assert!(parsed[0].is_running);
    assert_eq!(parsed[0].strategy, RunningAppStrategy::SideBySideLive);
    assert!(parsed[1].is_running);
    assert_eq!(parsed[1].strategy, RunningAppStrategy::StageForExitOrRestart);
    assert!(parsed[2].is_running);
    assert_eq!(parsed[2].strategy, RunningAppStrategy::MsixDeferInUse);
    assert!(!parsed[3].is_running);
    assert_eq!(parsed[3].strategy, RunningAppStrategy::StandardSilent);

    // 5. CE+ 14-day SLA & Top Bar badge transitions
    let kbs = vec![
        PendingKb {
            kb: "KB5051987".into(),
            title: "2026-12 Cumulative Update".into(),
            severity: "Critical".into(),
            reboot_behavior: 1,
            downloaded: true,
            published_days_ago: Some(12),
            ceplus_days_remaining: Some(2),
        },
        PendingKb {
            kb: "KB2267602".into(),
            title: "Defender Security Intelligence".into(),
            severity: "Unspecified".into(),
            reboot_behavior: 0,
            downloaded: true,
            published_days_ago: Some(0),
            ceplus_days_remaining: Some(14),
        },
    ];
    let sla = evaluate_ceplus_sla(&kbs);
    assert!(sla.compliant);
    assert_eq!(sla.worst_remaining_days, Some(2));

    let empty_layer = |avail: usize| LiveLayerStatus {
        status: "live_patched".into(),
        summary: "ok".into(),
        available: avail,
        applied_live: 0,
        staged_running: 0,
    };
    let mut snap = UpdateStateSnapshot {
        checked_unix: 1000,
        os_edition: "Windows 11 Home 26H2".into(),
        hotpatch: home,
        live_layers: LiveLayersSummary {
            defender: empty_layer(0),
            apps_winget: empty_layer(0),
            msix_store: empty_layer(0),
            obuntu_binaries: empty_layer(0),
            wua_non_reboot: empty_layer(0),
        },
        pending_apps: Vec::new(),
        staged_running_apps: Vec::new(),
        kernel_baseline: KernelBaselineState {
            reboot_required: false,
            classification: RebootClassification::Clean,
            reasons: Vec::new(),
            pfro_noise_filtered: 2,
            pfro_system_entries: Vec::new(),
            staged_kbs: Vec::new(),
            active_hours: Some((8, 23)),
        },
        ceplus_sla: sla,
        zero_patch_detected: false,
    };
    assert_eq!(snap.topbar_badge(), None, "clean state must stay silent on Top Bar");

    snap.live_layers.apps_winget.available = 3;
    assert_eq!(snap.topbar_badge(), Some(("↑ 3 live".into(), "cyan")));

    snap.kernel_baseline.reboot_required = true;
    snap.kernel_baseline.staged_kbs = vec![kbs[0].clone()];
    assert_eq!(snap.topbar_badge(), Some(("⟳ KB5051987 (2d)".into(), "red")));

    // 6. Quickshell `.qml` / Portable Plugin 1-line JSON chip + safe PnP driver class guard
    let chip = snap.to_bar_chip_json();
    assert_eq!(chip["text"], "⟳ KB5051987 (2d)");
    assert_eq!(chip["color"], "red");
    assert_eq!(chip["reboot_required"], true);
    assert!(crate::updates::is_safe_live_reload_driver_class("Display"));
    assert!(crate::updates::is_safe_live_reload_driver_class("Net"));
    assert!(!crate::updates::is_safe_live_reload_driver_class("DiskDrive"));
    assert!(!crate::updates::is_safe_live_reload_driver_class("System"));
    assert_eq!(
        crate::updates::winget_norestart_args("Microsoft.VisualStudio.2022.Community"),
        &["--override", "update --quiet --wait --norestart"]
    );
    assert_eq!(
        crate::updates::winget_norestart_args("Microsoft.VisualStudio.2022.BuildTools"),
        &["--override", "update --quiet --wait --norestart"]
    );
    assert_eq!(
        crate::updates::winget_norestart_args("Microsoft.VisualStudioCode.Insiders"),
        &["--override", "/VERYSILENT /NORESTART /CLOSEAPPLICATIONS=no"]
    );
    assert_eq!(
        crate::updates::winget_norestart_args("Microsoft.VCRedist.2015+.x64"),
        &["--custom", "/norestart"]
    );
    assert!(crate::updates::winget_norestart_args("Git.Git").is_empty());
    assert!(crate::updates::is_winget_upgrade_success_code(Some(0)));
    assert!(crate::updates::is_winget_upgrade_success_code(Some(3010)));
    assert!(crate::updates::is_winget_upgrade_success_code(Some(-1_978_335_189)));
    assert!(!crate::updates::is_winget_upgrade_success_code(Some(1)));
    assert!(!crate::updates::is_winget_upgrade_success_code(None));
    assert_eq!(
        crate::updates::sanitize_stage_dir_name("OpenAI.ChatGPT"),
        "OpenAI.ChatGPT"
    );

    // 7. WmCommand::HotReload IPC codec roundtrip
    let line = encode_line(&WmCommand::HotReload).expect("encode hotreload");
    assert_eq!(decode_line::<WmCommand>(&line).expect("decode"), WmCommand::HotReload);
}

#[test]
fn phase8_super_hotkeys_extended_ipc_and_110_plus_qml_shims() {
    assert!(
        crate::linux_compat::NATIVE_LINUX_SHIMS.len() >= 110,
        "expected >=110 native zero-VM Obuntu shims, got {}",
        crate::linux_compat::NATIVE_LINUX_SHIMS.len()
    );
    let parsed_menu: serde_json::Value =
        serde_json::from_str(crate::linux_compat::EMBEDDED_OBUNTU_MENU_JSON)
            .expect("embedded obuntu-menu.json must be valid JSON");
    assert!(parsed_menu.get("menus").and_then(|v| v.as_object()).is_some());

    for cmd in [
        WmCommand::MinimizeWindow { hwnd: Some(0x1234) },
        WmCommand::MinimizeWindow { hwnd: None },
        WmCommand::RestoreLastMinimized,
        WmCommand::ToggleFullscreen,
        WmCommand::CloseActive,
        WmCommand::SetLayout { mode: LayoutMode::Floating },
        WmCommand::SwitchWorkspaceRelative { delta: 1 },
    ] {
        let wire = encode_line(&cmd).expect("encode wm cmd");
        let dec: WmCommand = decode_line(&wire).expect("decode wm cmd");
        assert_eq!(dec, cmd);
    }

    // Security & OS safety: Win+L and Ctrl+Alt+Del must NEVER be intercepted
    assert_eq!(crate::hotkeys::match_super_hotkey(b'L' as u32, false, false, false), None);
    assert_eq!(
        crate::hotkeys::match_super_hotkey(crate::hotkeys::VK_DELETE, false, true, true),
        None
    );

    // Enriched Windows Tools menu (Control Panel, Windows Defender Firewall, Windows Settings) + App Store shims
    let win_menu_str = crate::linux_compat::render_windows_obuntu_menu_json();
    let win_menu: serde_json::Value =
        serde_json::from_str(&win_menu_str).expect("rendered windows obuntu-menu.json must be valid JSON");
    assert!(win_menu["menus"]["windows.tools"]["items"].as_array().map(|a| a.len()).unwrap_or(0) >= 15);
    assert!(win_menu_str.contains("Control Panel"));
    assert!(win_menu_str.contains("Windows Defender Firewall"));
    assert!(crate::linux_compat::NATIVE_LINUX_SHIMS.iter().any(|&(s, _)| s == "obuntu-install-item"));
    assert!(crate::linux_compat::NATIVE_LINUX_SHIMS.iter().any(|&(s, _)| s == "obuntu-pkg"));
    assert!(crate::linux_compat::NATIVE_LINUX_SHIMS.iter().any(|&(s, _)| s == "obuntu-win-tool"));
}

#[test]
fn hyprland_parity_pin_snap_silent_move_gaps_and_extended_hotkeys() {
    use crate::hotkeys::*;
    use crate::layout::{solve_snap_zone, Rect, WorkspaceManager};

    // 1. Pinned window stays visible across workspace switches and hides on show_desktop
    let mut wm = WorkspaceManager::default();
    wm.add_window(10);
    wm.add_window(20);
    assert!(wm.toggle_pin(20));
    assert!(wm.floating.contains(&20));
    assert!(wm.pinned.contains(&20));
    assert!(wm.switch_workspace(2));
    assert_eq!(wm.previous_workspace, 1);
    assert!(wm.active_workspace_windows().contains(&20));
    assert!(!wm.hidden_workspace_windows().contains(&20));
    assert!(wm.hidden_workspace_windows().contains(&10));
    wm.show_desktop = true;
    assert!(
        wm.active_workspace_windows().is_empty(),
        "show_desktop must return zero active windows so execute_layout_plan never uncloaks hidden windows"
    );
    assert!(wm.hidden_workspace_windows().contains(&20));
    assert!(wm.hidden_workspace_windows().contains(&10));
    wm.show_desktop = false;
    assert!(wm.active_workspace_windows().contains(&20));
    assert!(wm.switch_previous_workspace());
    assert_eq!(wm.active_workspace, 1);

    // 2. Silent workspace move keeps current active workspace
    assert!(wm.move_window_to_workspace_silent(10, 3));
    assert_eq!(wm.active_workspace, 1);
    assert_eq!(wm.find_window_workspace(10), Some(3));

    // 3. Focus mode gaps toggle + dwindle split toggle
    let wa = Rect::new(0, 24, 1920, 1000);
    let mut wm2 = WorkspaceManager::default();
    wm2.add_window(1);
    wm2.add_window(2);
    let normal = wm2.solve_active(wa);
    assert_eq!(normal[0].1.x, 8);
    assert!(wm2.toggle_gaps());
    let nogaps = wm2.solve_active(wa);
    assert_eq!(nogaps[0].1.x, 0);
    assert_eq!(nogaps[0].1.width + nogaps[1].1.width, 1920);
    assert!(wm2.toggle_split());
    let flipped = wm2.solve_active(wa);
    // Flipped splits top/bottom instead of left/right
    assert_eq!(flipped[0].1.width, 1920);
    assert_eq!(flipped[0].1.height, 500);

    // 4. Aero Snap geometry
    let left = solve_snap_zone("left", wa, 8, 4).expect("left snap");
    let right = solve_snap_zone("right", wa, 8, 4).expect("right snap");
    assert_eq!(left.x, 8);
    assert_eq!(left.x + left.width + 4, right.x);
    assert_eq!(right.x + right.width, 1920 - 8);
    let max_r = solve_snap_zone("maximize", wa, 8, 4).expect("max snap");
    assert_eq!(max_r, Rect::new(8, 32, 1904, 984));
    assert!(solve_snap_zone("center", wa, 8, 4).is_some());

    // 5. Extended IPC commands round-trip cleanly
    for cmd in [
        WmCommand::FocusPreviousWorkspace,
        WmCommand::BringToTop { hwnd: Some(0xAA) },
        WmCommand::MoveWindowToWorkspace { hwnd: None, workspace: 4, silent: true },
        WmCommand::RestoreAllMinimized,
        WmCommand::CloseWindow { hwnd: 0xBB },
        WmCommand::TogglePin { hwnd: None },
        WmCommand::FloatPin { hwnd: Some(0xCC) },
        WmCommand::SnapWindow { hwnd: None, zone: "left".into() },
        WmCommand::MoveFocus { direction: "l".into() },
        WmCommand::SwapWindow { direction: "r".into() },
        WmCommand::CycleNext { reverse: false },
        WmCommand::ResizeActive { dx: 40, dy: 0 },
        WmCommand::ToggleSplit,
        WmCommand::ToggleGaps,
        WmCommand::ToggleScratchpad,
        WmCommand::SendToScratchpad { hwnd: None },
        WmCommand::ReloadConfig,
    ] {
        let wire = encode_line(&cmd).expect("encode");
        let back: WmCommand = decode_line(&wire).expect("decode");
        assert_eq!(back, cmd);
    }

    // 6. Newly added canonical Super+* bindings & repeatable resize check
    assert_eq!(match_super_hotkey(VK_LEFT, false, true, false), Some(HK_SNAP_LEFT));
    assert_eq!(match_super_hotkey(VK_RIGHT, false, true, false), Some(HK_SNAP_RIGHT));
    assert_eq!(match_super_hotkey(VK_UP, false, true, false), Some(HK_SNAP_MAX));
    assert_eq!(match_super_hotkey(VK_DOWN, false, true, false), Some(HK_SNAP_CENTER));
    assert_eq!(match_super_hotkey(VK_TAB, false, true, false), Some(HK_WS_PREV_USED));
    assert_eq!(match_super_hotkey(b'O' as u32, false, false, false), Some(HK_PIN));
    assert_eq!(match_super_hotkey(b'O' as u32, true, false, false), Some(HK_FLOAT_PIN));
    assert_eq!(match_super_hotkey(VK_BACK, true, false, false), Some(HK_GAPS_TOGGLE));
    assert_eq!(match_super_hotkey(VK_BACK, false, false, true), Some(HK_ASPECT_CENTER));
    let aspect_r = crate::layout::solve_aspect_center_rect(wa, 8);
    assert!(aspect_r.width < wa.width && aspect_r.x > 8);
    assert_eq!(
        decode_line::<WmCommand>(&encode_line(&WmCommand::ToggleAspectCenter).unwrap()).unwrap(),
        WmCommand::ToggleAspectCenter
    );
    assert_eq!(match_super_hotkey(b'E' as u32, false, false, true), Some(HK_EXPOSE_APP));
    assert_eq!(match_super_hotkey(b'3' as u32, true, false, true), Some(HK_MOVE_WS_SILENT_BASE + 3));
    assert!(is_repeatable_hotkey(HK_MASTER_SHRINK));
    assert!(is_repeatable_hotkey(HK_MASTER_GROW));
    assert!(is_repeatable_hotkey(HK_HEIGHT_SHRINK));
    assert!(is_repeatable_hotkey(HK_HEIGHT_GROW));
    assert!(!is_repeatable_hotkey(HK_TERM));
}

#[test]
fn windows_keymap_persistence_multimonitor_snap_and_windowrules_work() {
    use crate::hotkeys::*;
    use crate::layout::{
        detect_edge_snap_zone, find_neighbor_monitor, is_nchittest_resize_border,
        is_window_move_drag, is_window_resize_drag, Direction, Rect, WORKSPACE_COUNT,
    };
    use crate::wm_config::{hypr_pattern_matches, parse_hyprland_conf_str, WmUserConfig};
    use std::collections::HashSet;

    // 1. 10 Virtual Desktops
    assert_eq!(WORKSPACE_COUNT, 10);

    // 2. Live edge & corner Aero Snap detection
    let wa = Rect::new(0, 24, 1920, 1000);
    assert_eq!(detect_edge_snap_zone(4, 500, wa), Some(("left", "Left Half")));
    assert_eq!(detect_edge_snap_zone(1916, 500, wa), Some(("right", "Right Half")));
    assert_eq!(detect_edge_snap_zone(960, 28, wa), Some(("maximize", "Maximize")));
    assert_eq!(detect_edge_snap_zone(10, 30, wa), Some(("top-left", "Top Left")));
    assert_eq!(detect_edge_snap_zone(1910, 1015, wa), Some(("bottom-right", "Bottom Right")));
    assert_eq!(detect_edge_snap_zone(960, 500, wa), None);

    // 2b. Resize vs Move drag classification: resizing must NEVER trigger edge/quarter snap!
    assert!(is_nchittest_resize_border(10)); // HTLEFT
    assert!(is_nchittest_resize_border(17)); // HTBOTTOMRIGHT
    assert!(is_nchittest_resize_border(18)); // HTBORDER
    assert!(!is_nchittest_resize_border(1)); // HTCLIENT
    assert!(!is_nchittest_resize_border(2)); // HTCAPTION

    let start = Rect::new(200, 150, 800, 600);
    // Stationary press at t=0: neither resize nor move yet (no accidental snap flash)
    assert!(!is_window_resize_drag(start, start));
    assert!(!is_window_move_drag(start, start));
    // Pure move (titlebar drag): NOT resize, IS move -> snap zones active
    let moved = Rect::new(1100, 24, 800, 600);
    assert!(!is_window_resize_drag(start, moved));
    assert!(is_window_move_drag(start, moved));
    // All 8 resize borders & corners: IS resize, NOT move -> snap zones suppressed
    for resized in [
        Rect::new(200, 150, 1720, 600), // right border -> screen right edge
        Rect::new(0, 150, 1000, 600),   // left border -> screen left edge
        Rect::new(200, 24, 800, 726),   // top border -> screen top edge
        Rect::new(200, 150, 800, 874),  // bottom border -> screen bottom edge
        Rect::new(0, 24, 1000, 726),    // top-left corner -> quarter zone
        Rect::new(200, 24, 1720, 726),  // top-right corner -> quarter zone
        Rect::new(0, 150, 1000, 874),   // bottom-left corner -> quarter zone
        Rect::new(200, 150, 1720, 874), // bottom-right corner -> quarter zone
    ] {
        assert!(is_window_resize_drag(start, resized), "expected resize for {resized:?}");
        assert!(!is_window_move_drag(start, resized), "must not snap on resize {resized:?}");
    }
    // Maximized window dragged off top edge (un-maximizes & follows cursor): IS move, NOT resize
    let max_start = Rect::new(0, 24, 1920, 1000);
    let max_dragged = Rect::new(360, 80, 1100, 700);
    assert!(!is_window_resize_drag(max_start, max_dragged));
    assert!(is_window_move_drag(max_start, max_dragged));

    // 3. Multi-monitor neighbor lookup
    let mons = [
        Rect::new(0, 24, 1920, 1000),
        Rect::new(1920, 24, 2560, 1380),
        Rect::new(0, -1056, 1920, 1000),
    ];
    assert_eq!(find_neighbor_monitor(&mons, 0, Direction::Right), Some(1));
    assert_eq!(find_neighbor_monitor(&mons, 1, Direction::Left), Some(0));
    assert_eq!(find_neighbor_monitor(&mons, 0, Direction::Up), Some(2));
    assert_eq!(find_neighbor_monitor(&mons, 2, Direction::Down), Some(0));

    // 4. Structured Hyprland 0.53 windowrule matching (including regex PiP + pin + center + unbind)
    assert!(hypr_pattern_matches("^(Picture.?in.?[Pp]icture)$", "Picture-in-Picture"));
    assert!(hypr_pattern_matches("^(Picture.?in.?[Pp]icture)$", "Picture in picture"));
    let mut cfg = WmUserConfig::default();
    let mut visited = HashSet::new();
    parse_hyprland_conf_str(
        &mut cfg,
        r#"
windowrule {
    name = pip
    match:title = ^(Picture.?in.?[Pp]icture)$
    float = yes
    pin = yes
    center = yes
}
unbind = SUPER, Q
"#,
        &mut visited,
    );
    assert!(cfg.should_float("Picture-in-Picture", "Chrome_WidgetWin_1"));
    assert!(cfg.should_pin("Picture-in-Picture", "Chrome_WidgetWin_1"));
    assert!(cfg.should_center("Picture-in-Picture", "Chrome_WidgetWin_1"));
    assert_eq!(cfg.custom_unbinds.len(), 1);

    // 5. ShortcutsPanel.qml JSON schema + keys.json / obuntu-keys.conf persistence roundtrip
    let tmp = std::env::temp_dir().join(format!("obuntu-keys-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let keys_json = tmp.join("keys.json");
    let keys_conf = tmp.join("obuntu-keys.conf");

    let mut st = KeysState::default();
    match apply_add_shortcut(
        &mut st,
        "SUPER ALT, Y",
        "exec",
        "obuntu-launch terminal",
        "My Custom Terminal",
        "Your shortcuts",
        ConflictMode::Ask,
    ) {
        RemapOutcome::Ok { combo } => assert_eq!(combo, "Win + Alt + Y"),
        other => panic!("expected Ok, got {other:?}"),
    }
    save_keys_state_to(&st, &keys_json, &keys_conf).expect("save keys");
    let loaded = load_keys_state_from(&keys_json);
    assert_eq!(loaded.added.len(), 1);
    let conf_txt = std::fs::read_to_string(&keys_conf).expect("read obuntu-keys.conf");
    assert!(conf_txt.contains("bind = SUPER ALT, Y, exec, obuntu-launch terminal"));

    let panel = build_list_json(&loaded, &[], &[]);
    let rows = panel["rows"].as_array().expect("rows array");
    assert!(rows.len() > 80);
    // Verify Windows-friendly Win keycap labels (bare Win+V & Win+. pass through to native Windows Clipboard & Emoji)
    assert!(!rows.iter().any(|r| r["combo"] == "Win + V"));
    assert!(rows.iter().any(|r| r["combo"] == "Win + Ctrl + V" && r["arg"] == "obuntu-clipboard pick"));
    assert!(rows.iter().any(|r| r["combo"] == "Win + I" && r["arg"] == "obuntu-setup"));
    assert!(rows.iter().any(|r| r["combo"] == "Win + K" && r["arg"] == "obuntu-hotkeys"));
    assert!(build_actions_json().as_array().unwrap().len() >= 30);
    assert!(format_plain_shortcuts(&loaded, &[], &[]).contains("Win + Space"));

    // 6. New IPC commands roundtrip
    for cmd in [
        WmCommand::MoveWindowToMonitor { hwnd: None, direction: "r".into() },
        WmCommand::SetKeyCapture { enabled: true, timeout_secs: 10 },
    ] {
        let w = encode_line(&cmd).expect("encode");
        assert_eq!(decode_line::<WmCommand>(&w).expect("decode"), cmd);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn boot_optimize_greeter_zero_powershell_and_expanded_service_guards() {
    use crate::boot_greeter::*;
    use crate::manifests::ServicesManifest;

    // 1. Expanded services.json guards: core security/thermal/network services strictly protected
    let svcs = ServicesManifest::embedded().expect("services.json");
    for prot in ["MDCoreSvc", "WinDefend", "wuauserv", "mpssvc", "esifsvc", "WlanSvc", "Audiosrv", "Tailscale"] {
        assert!(svcs.is_protected(prot), "{prot} must be hard-protected");
    }
    // No overlap between protected_never_touch and tunable / OEM / boot_delayed_services
    for s in svcs.tunable_services(crate::manifests::Profile::Workstation, false, true) {
        assert!(!svcs.is_protected(&s.name), "tunable service {} overlaps protected!", s.name);
    }
    for oem in svcs.safe_oem_services() {
        assert!(!svcs.is_protected(oem), "OEM service {oem} overlaps protected!");
    }
    for del in svcs.safe_boot_delayed_services() {
        assert!(!svcs.is_protected(del), "delayed service {del} overlaps protected!");
    }
    assert!(svcs.safe_oem_services().contains(&"HotKeyServiceUWP"));
    assert!(svcs.safe_oem_services().contains(&"LanWlanWwanSwitchingServiceUWP"));
    assert!(svcs.safe_oem_services().contains(&"NvTelemetryContainer"));
    assert!(svcs.safe_autologgers().contains(&"1DSListener"));
    assert!(svcs.safe_autologgers().contains(&"8696EAC4-1288-4288-A4EE-49EE431B0AD9"));
    assert!(svcs.safe_autologgers().contains(&"ReFSLog"));
    assert!(svcs.safe_autologgers().contains(&"WiFiSession"));
    assert!(svcs.safe_autologgers().contains(&"RadioMgr"));
    assert!(svcs.safe_autologgers().contains(&"WINNETESP"));
    assert!(svcs.safe_autologgers().contains(&"MoUxCoreWorker"));
    assert!(svcs.is_protected_autologger("EventLog-Security"));
    assert!(svcs.is_protected_autologger("DefenderApiLogger"));
    assert!(svcs.services.iter().any(|s| s.name == "W32Time" && s.target_startup == "Manual"));
    assert!(svcs.services.iter().any(|s| s.name == "iphlpsvc" && s.target_startup == "Manual"));
    assert!(svcs.services.iter().any(|s| s.name == "CscService" && s.target_startup == "Disabled"));
    assert!(svcs.services.iter().any(|s| s.name == "DusmSvc" && s.target_startup == "Disabled"));
    assert!(svcs.services.iter().any(|s| s.name == "CDPSvc" && s.target_startup == "Disabled"));
    let priv_manifest = PrivacyManifest::embedded().unwrap();
    assert!(priv_manifest.registry_policies.iter().any(|p| p.name == "DODownloadMode" && p.value == 0));
    assert!(priv_manifest.registry_policies.iter().any(|p| p.name == "LetAppsRunInBackground" && p.value == 2));
    assert!(priv_manifest.registry_policies.iter().any(|p| p.name == "AllowCrossDeviceResume" && p.value == 0));
    assert!(priv_manifest.registry_policies.iter().any(|p| p.name == "DisablePCA" && p.value == 1));

    // 2. Boot Diagnostics Event 100 & Event 101 XML parsers
    let sample_100 = r#"<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>
        <Data Name='BootStartTime'>2026-12-21T22:38:10.500Z</Data>
        <Data Name='BootTime'>109545</Data>
        <Data Name='MainPathBootTime'>28911</Data>
        <Data Name='BootPostBootTime'>80634</Data>
        <Data Name='BootExplorerInitTime'>12106</Data>
        <Data Name='WinLogonStartTimeMS'>13506</Data>
        <Data Name='BootSmssInitTime'>10819</Data>
        <Data Name='OSLoaderDuration'>1568</Data>
        <Data Name='BootKernelInitTime'>122</Data>
        <Data Name='BootDriverInitTime'>929</Data>
    </EventData></Event></Events>"#;
    let boots = parse_boot_event100_xml(sample_100);
    assert_eq!(boots.len(), 1);
    assert_eq!(boots[0].boot_time_ms, 109545);
    assert_eq!(boots[0].main_path_ms, 28911);
    assert_eq!(boots[0].explorer_init_ms, 12106);

    let sample_101 = r#"<Events><Event><System><EventID>101</EventID></System><EventData>
        <Data Name='Name'>msedgewebview2.exe</Data>
        <Data Name='TotalTime'>40025</Data>
        <Data Name='DegradationTime'>35025</Data>
    </EventData></Event></Events>"#;
    let slow = parse_slow_boot_events_xml(sample_101);
    assert_eq!(slow.len(), 1);
    assert_eq!(slow[0].kind, "startup_app");
    assert_eq!(slow[0].name, "msedgewebview2.exe");
    assert_eq!(slow[0].total_ms, 40025);

    // 3. Stale RunOnce bloat classification protects security/update entries
    assert!(is_safe_stale_runonce_bloat("CxProper", r#""C:\Program Files\Conexant\SSPConfig\CxProper.exe" -install_all"#));
    assert!(is_safe_stale_runonce_bloat("UIU_IROR_6B29AB072F6", r#"C:\WINDOWS\Temp\UIU_IROR_6B29AB072F6\setup.exe"#));
    assert!(is_safe_stale_runonce_bloat("msedge_cleanup_{F3017}", r#"...EdgeWebView\setup.exe --delete-old-versions"#));
    assert!(!is_safe_stale_runonce_bloat("WindowsUpdateCleanup", "wusa.exe /quiet"));
    assert!(!is_safe_stale_runonce_bloat("DefenderRepair", "MpCmdRun.exe"));
    assert!(!is_safe_stale_runonce_bloat("ObuntuSetup", "obuntu-win.exe"));

    // 4. Native Task Scheduler XML (zero PowerShell) & PT3M logon delay
    let wd_xml = build_watchdog_task_xml("Jordan", r"C:\Obuntu\obuntu-win-shell.exe", "--supervisor", true);
    assert!(wd_xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
    assert!(wd_xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(wd_xml.contains("<RestartOnFailure>"));
    let lp_xml = build_live_patch_task_xml("Jordan", r"C:\Obuntu\obuntu-win.exe", "update --check --apply-staged");
    assert!(lp_xml.contains("<Delay>PT3M</Delay>"));
    assert!(lp_xml.contains("<Interval>PT4H</Interval>"));

    // 5. Lock Screen policies NEVER disable Windows Lock Screen authentication
    assert!(!OBUNTU_LOCKSCREEN_DWORD_POLICIES.iter().any(|p| p.name == "NoLockScreen" && p.value == 1));
    assert!(OBUNTU_LOCKSCREEN_DWORD_POLICIES.iter().any(|p| p.name == "OEMBackground" && p.value == 1));
    assert!(OBUNTU_LOCKSCREEN_DWORD_POLICIES.iter().any(|p| p.name == "StartupDelayInMSec" && p.value == 0));
    assert_eq!(hex_to_rgb_space_string("#0a0b0e"), "10 11 14");

    // 6. Security: LeastPrivilege watchdog XML & .deb path-traversal rejection
    let wd_least = build_watchdog_task_xml("Jordan", r"C:\Program Files\Obuntu\bin\obuntu-win-shell.exe", "--supervisor", false);
    assert!(wd_least.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    assert!(crate::linux_compat::validate_safe_deb_member("data.tar.zst").is_ok());
    assert!(crate::linux_compat::validate_safe_deb_member("../evil.tar").is_err());
    assert!(crate::linux_compat::validate_safe_archive_entry("./usr/bin/jq").is_ok());
    assert!(crate::linux_compat::validate_safe_archive_entry("../../Windows/System32/evil.dll").is_err());
    assert!(crate::linux_compat::validate_safe_archive_entry("/etc/passwd").is_err());
    assert!(crate::linux_compat::validate_safe_archive_entry("C:/Windows/evil.exe").is_err());
    assert!(crate::linux_compat::validate_safe_archive_entry("usr/bin/CON.exe").is_err());
}
