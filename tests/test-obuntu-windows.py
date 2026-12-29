#!/usr/bin/env python3
"""Standalone unit tests for obuntu-os/obuntu-windows manifests, safety guards,
upstream customization sync, PowerShell scripts, and native Rust suite.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
WIN_ROOT = REPO_ROOT / "windows"
MANIFESTS = WIN_ROOT / "manifests"


class ObuntuWindowsTests(unittest.TestCase):
    def test_required_files_exist(self) -> None:
        expected = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "scripts/obuntu-windows.ps1",
            REPO_ROOT / "scripts/build-obuntu-windows.sh",
            REPO_ROOT / "scripts/sync-from-obuntu.py",
            WIN_ROOT / "manifests/bloat-appx.json",
            WIN_ROOT / "manifests/services.json",
            WIN_ROOT / "manifests/privacy-policies.json",
            WIN_ROOT / "manifests/ceplus-hardening.json",
            WIN_ROOT / "manifests/packages.json",
            WIN_ROOT / "modules/Snapshot.psm1",
            WIN_ROOT / "modules/Debloat.psm1",
            WIN_ROOT / "modules/PrivacyAndSecurity.psm1",
            WIN_ROOT / "modules/Desktop.psm1",
            WIN_ROOT / "modules/ThemeSync.psm1",
            WIN_ROOT / "flea/PORTING-PLAN.md",
            WIN_ROOT / "scripts/build-slim-iso.ps1",
            WIN_ROOT / "scripts/run-win-vm.sh",
            WIN_ROOT / "themes/themes.json",
            REPO_ROOT / "upstream/SOURCE.json",
            REPO_ROOT / "upstream/hypr/hyprland.conf",
            REPO_ROOT / "upstream/quickshell/shell.qml",
            REPO_ROOT / "upstream/quickshell/security-center.qml",
            REPO_ROOT / "upstream/quickshell/theme/Theme.qml",
            REPO_ROOT / "upstream/quickshell/panels/TopBar.qml",
            REPO_ROOT / "upstream/quickshell/panels/Dock.qml",
            REPO_ROOT / "upstream/quickshell/overlays/SecurityCenter.qml",
            REPO_ROOT / "rust/obuntu-win/Cargo.toml",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/lib.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/ai_control.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/browsers.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/driver_prune.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/flea_compat.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/linux_compat.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/ntfs_index.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/obuntu_config.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/plugins.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/qml_bridge.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/redact.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/replacements.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/simd_ops.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/subsystems.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/updates.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/win_phase5_core.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/win_utils.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-core/src/wm_config.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-wm/src/win_wm.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-shell/src/win_shell.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win-files/src/win_gui.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_ai.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_index.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_linux.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_ops.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_phase4.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_phase5.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_qml_bridge.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_sys.rs",
            REPO_ROOT / "rust/obuntu-win/obuntu-win/src/win_update.rs",
            REPO_ROOT / "docs/OBUNTU-WINDOWS.md",
            REPO_ROOT / "docs/REBOOTLESS-PATCHING.md",
            REPO_ROOT / "docs/RUST-SUBSYSTEMS-AND-EXTREME-SLIM-PLAN.md",
        ]
        for path in expected:
            self.assertTrue(path.is_file(), f"Missing required file: {path}")

    def test_appx_never_removes_protected_packages(self) -> None:
        data = json.loads((MANIFESTS / "bloat-appx.json").read_text(encoding="utf-8"))
        protected = [p.lower() for p in data["protected_never_remove"]]
        self.assertIn("microsoft.sechealthui", protected)
        self.assertIn("microsoft.vclibs", protected)
        self.assertIn("microsoft.windowsappruntime", protected)

        for cat_name, cat in data["categories"].items():
            for pkg in cat["packages"]:
                low = pkg.lower()
                for guard in protected:
                    self.assertNotIn(
                        guard,
                        low,
                        f"Removable AppX '{pkg}' in '{cat_name}' collides with protected guard '{guard}'",
                    )

    def test_services_never_touch_critical_security_or_update_services(self) -> None:
        data = json.loads((MANIFESTS / "services.json").read_text(encoding="utf-8"))
        protected = {s.lower() for s in data["protected_never_touch"]}
        for critical in (
            "wuauserv",
            "usosvc",
            "windefend",
            "mpssvc",
            "bdesvc",
            "securityhealthservice",
            "trustedinstaller",
            "clipsvc",
            "webthreatdefsvc",
        ):
            self.assertIn(critical, protected, f"Critical service {critical} must be protected")

        for svc in data["services"]:
            self.assertNotIn(svc["name"].lower(), protected)
            self.assertIn(svc["target_startup"], ("Disabled", "Manual"))

        prot_al = {a.lower() for a in data.get("protected_autologgers", [])}
        self.assertIn("defenderapilogger", prot_al)
        self.assertIn("eventlog-security", prot_al)
        for al in data.get("safe_autologgers_disable", []):
            self.assertNotIn(al.lower(), prot_al)

        waste = {p.lower() for p in data.get("ram_waste_processes_kill_in_shell_replace", [])}
        for must_kill in ("explorer", "searchhost", "widgets", "msedgewebview2", "onedrive"):
            self.assertIn(must_kill, waste)

    def test_synced_themes_and_privacy_optouts_present(self) -> None:
        themes = json.loads((WIN_ROOT / "themes/themes.json").read_text(encoding="utf-8"))
        self.assertEqual(themes["default_theme"], "obuntu-obsidian")
        self.assertGreaterEqual(themes["count"], 27)
        self.assertIn("obuntu-obsidian", themes["themes"])

        privacy = json.loads((MANIFESTS / "privacy-policies.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(privacy["cli_env_optouts"]), 17)

    def test_rust_workspace_unit_tests_pass(self) -> None:
        rust_ws = REPO_ROOT / "rust/obuntu-win"
        env = {k: v for k, v in os.environ.items() if k != "RUSTFLAGS"}
        cargo_bin = shutil.which("cargo")
        if not cargo_bin:
            self.skipTest("cargo toolchain not installed in this container")
        cargo_home = pathlib.Path(cargo_bin).resolve().parents[1]
        if cargo_home.name == ".cargo":
            env.setdefault("CARGO_HOME", str(cargo_home))
            rustup_home = cargo_home.parent / ".rustup"
            if rustup_home.is_dir():
                env.setdefault("RUSTUP_HOME", str(rustup_home))
        res = subprocess.run(
            ["cargo", "test", "--workspace"],
            cwd=rust_ws,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"Rust workspace tests failed:\n{res.stdout}\n{res.stderr}")

    def test_ceplus_manifest_and_packages_schema(self) -> None:
        ce = json.loads((MANIFESTS / "ceplus-hardening.json").read_text(encoding="utf-8"))
        ids = {r["id"] for r in ce["registry_hardening"]}
        for req in ("uac-secure-desktop", "disable-autorun", "disable-smbv1", "defender-pua"):
            self.assertIn(req, ids)

        pkgs = json.loads((MANIFESTS / "packages.json").read_text(encoding="utf-8"))["packages"]
        for req in ("windows-terminal", "ripgrep", "fd"):
            self.assertIn(req, pkgs)
            self.assertTrue(pkgs[req]["winget_id"])

    def test_powershell_scripts_safety_and_no_iso_redistribution(self) -> None:
        entry = (REPO_ROOT / "scripts/obuntu-windows.ps1").read_text(encoding="utf-8")
        for required_flag in ("-DryRun", "-Restore", "-RestoreShell", "-Audit", "-BackupOnly"):
            self.assertIn(required_flag.lstrip("-"), entry)

        ps_files = (
            list(WIN_ROOT.rglob("*.ps1"))
            + list(WIN_ROOT.rglob("*.psm1"))
            + [REPO_ROOT / "scripts/obuntu-windows.ps1"]
        )
        for ps in ps_files:
            text = ps.read_text(encoding="utf-8")
            self.assertIn("Set-StrictMode -Version Latest", text, f"{ps} missing StrictMode")
            self.assertNotRegex(
                text,
                r"https?://[^\s\"']+\.iso\b",
                f"{ps} must never hardcode or redistribute a Windows ISO URL",
            )

    def test_rebrand_and_microsoft_store_packaging(self) -> None:
        for brand_file in ("packaging/brand.json", "packaging/brand.osmund.json"):
            brand_path = REPO_ROOT / brand_file
            self.assertTrue(brand_path.is_file(), f"{brand_file} missing")
            brand = json.loads(brand_path.read_text(encoding="utf-8"))
            for key in (
                "app_name",
                "short_name",
                "publisher",
                "package_identifier",
                "install_dir_name",
                "installer_base_prefix",
                "app_guid",
                "privacy_url",
                "store_switches",
                "azure_trusted_signing",
            ):
                self.assertIn(key, brand, f"{brand_file} missing {key}")

        self.assertTrue((REPO_ROOT / "docs/OSMUND-REBRAND-PLAN.md").is_file(), "OSMUND-REBRAND-PLAN.md missing")

        self.assertTrue((REPO_ROOT / "PRIVACY.md").is_file(), "PRIVACY.md missing")
        self.assertTrue(
            (REPO_ROOT / "packaging/store/build-store-release.ps1").is_file(),
            "build-store-release.ps1 missing",
        )
        self.assertTrue(
            (REPO_ROOT / ".github/workflows/release-store.yml").is_file(),
            "release-store.yml missing",
        )

        iss = (REPO_ROOT / "packaging/inno/obuntu-windows.iss").read_text(encoding="utf-8")
        for req in (
            "#ifndef MyAppName",
            "#ifndef MyInstallerPrefix",
            "skipifsilent",
            "greeter uninstall",
            "shell restore",
        ):
            self.assertIn(req, iss, f"Inno Setup Store compliance / rebrand hook missing: {req}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
