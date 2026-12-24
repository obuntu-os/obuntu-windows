#!/usr/bin/env python3
"""Pull canonical Obuntu customizations directly from https://github.com/obuntu-os/obuntu.

Single source of truth sync:
  1. All 27 Obuntu themes (overlay/usr/share/obuntu/themes/*) -> windows/themes/themes.json
  2. All CLI/SDK telemetry opt-outs (overlay/etc/profile.d/99-obuntu-privacy.sh) -> windows/manifests/privacy-policies.json
  3. Canonical Hyprland configs (hyprland.conf, windowrules.conf, bindings.conf) -> upstream/hypr/
  4. Canonical Flea Protocol v1 plugins (overlay/usr/share/obuntu/flea/plugins/*) -> upstream/flea/plugins/
  5. Canonical Quickshell UI references (Theme.qml, TopBar.qml, Dock.qml) -> upstream/quickshell/

Usage:
  python3 scripts/sync-from-obuntu.py                          # Pulls master from github.com/obuntu-os/obuntu
  python3 scripts/sync-from-obuntu.py --obuntu-repo ../obuntu  # Syncs from a local obuntu checkout
  python3 scripts/sync-from-obuntu.py --check --obuntu-repo ../obuntu
"""
from __future__ import annotations

import argparse
import io
import json
import pathlib
import re
import shutil
import sys
import tarfile
import tempfile
import tomllib
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_OBUNTU_REPO = "obuntu-os/obuntu"
DEFAULT_REF = "master"

REQUIRED_KEYS = (
    "bg",
    "surface",
    "fg",
    "muted",
    "accent",
    "accent2",
    "border",
    "red",
    "green",
    "yellow",
    "cyan",
)


def fetch_obuntu_archive(repo: str, ref: str, dest: pathlib.Path) -> pathlib.Path:
    url = f"https://github.com/{repo}/archive/refs/heads/{ref}.tar.gz"
    print(f"[sync] Downloading {url} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "obuntu-windows-sync/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = resp.read()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        tf.extractall(dest)
    roots = [p for p in dest.iterdir() if p.is_dir()]
    if not roots:
        raise RuntimeError("Downloaded archive had no root directory")
    return roots[0]


def build_themes_catalog(themes_dir: pathlib.Path) -> dict:
    themes: dict[str, dict] = {}
    for entry in sorted(themes_dir.iterdir()):
        if not entry.is_dir():
            continue
        colors_file = entry / "colors.toml"
        meta_file = entry / "theme.toml"
        if not colors_file.is_file():
            continue
        cdata = tomllib.loads(colors_file.read_text(encoding="utf-8"))
        colors = cdata.get("colors", cdata)
        palette = {}
        for key in REQUIRED_KEYS:
            val = colors.get(key)
            if not isinstance(val, str) or not val.startswith("#"):
                raise ValueError(f"Theme {entry.name} missing valid color '{key}'")
            palette[key] = val.lower()

        display_name = entry.name.replace("-", " ").title()
        mode = "dark"
        if meta_file.is_file():
            mdata = tomllib.loads(meta_file.read_text(encoding="utf-8"))
            tmeta = mdata.get("theme", mdata)
            display_name = tmeta.get("display_name") or tmeta.get("name") or display_name
            mode = tmeta.get("appearance") or tmeta.get("mode") or mode

        themes[entry.name] = {
            "id": entry.name,
            "name": display_name,
            "mode": mode,
            "colors": palette,
        }

    if "obuntu-obsidian" not in themes:
        raise RuntimeError("Canonical default theme 'obuntu-obsidian' missing from obuntu repo")
    return {
        "default_theme": "obuntu-obsidian",
        "count": len(themes),
        "themes": themes,
    }


def parse_cli_privacy_optouts(env_file: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in env_file.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^export\s+([A-Z0-9_]+)=(.+)$", line.strip())
        if m:
            out[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return out


def sync_from_root(obuntu_root: pathlib.Path, repo_label: str, ref_label: str, check: bool) -> int:
    themes_src = obuntu_root / "overlay/usr/share/obuntu/themes"
    privacy_src = obuntu_root / "overlay/etc/profile.d/99-obuntu-privacy.sh"
    hypr_src = obuntu_root / "overlay/usr/share/obuntu/hypr"
    flea_plugins_src = obuntu_root / "overlay/usr/share/obuntu/flea/plugins"
    qs_src = obuntu_root / "overlay/usr/share/obuntu/quickshell"

    # 1. Themes catalog
    catalog = build_themes_catalog(themes_src)
    themes_out = REPO_ROOT / "windows/themes/themes.json"
    themes_rendered = json.dumps(catalog, indent=2) + "\n"

    # 2. CLI privacy opt-outs merged into windows/manifests/privacy-policies.json
    optouts = parse_cli_privacy_optouts(privacy_src)
    privacy_out = REPO_ROOT / "windows/manifests/privacy-policies.json"
    privacy_doc = json.loads(privacy_out.read_text(encoding="utf-8"))
    privacy_doc["cli_env_optouts"] = optouts
    privacy_rendered = json.dumps(privacy_doc, indent=2) + "\n"

    if check:
        drift = []
        if not themes_out.is_file() or themes_out.read_text(encoding="utf-8") != themes_rendered:
            drift.append("windows/themes/themes.json")
        if privacy_out.read_text(encoding="utf-8") != privacy_rendered:
            drift.append("windows/manifests/privacy-policies.json")
        if drift:
            print(f"DRIFT DETECTED vs {repo_label} ({ref_label}): {', '.join(drift)}", file=sys.stderr)
            return 1
        print(f"OK: themes ({catalog['count']}) and CLI privacy opt-outs ({len(optouts)}) match {repo_label}@{ref_label}")
        return 0

    themes_out.parent.mkdir(parents=True, exist_ok=True)
    themes_out.write_text(themes_rendered, encoding="utf-8")
    privacy_out.write_text(privacy_rendered, encoding="utf-8")

    # 3. Canonical Hyprland configs
    up_hypr = REPO_ROOT / "upstream/hypr"
    up_hypr.mkdir(parents=True, exist_ok=True)
    for fname in ("hyprland.conf", "windowrules.conf", "bindings.conf"):
        src = hypr_src / fname
        if src.is_file():
            shutil.copy2(src, up_hypr / fname)

    # 4. Canonical Flea Protocol v1 plugins
    up_flea = REPO_ROOT / "upstream/flea/plugins"
    if up_flea.exists():
        shutil.rmtree(up_flea)
    flea_ids: list[str] = []
    if flea_plugins_src.is_dir():
        shutil.copytree(flea_plugins_src, up_flea)
        flea_ids = sorted(p.name for p in up_flea.iterdir() if p.is_dir())

    # 5. Canonical Quickshell UI token & TopBar/Dock specs
    up_qs = REPO_ROOT / "upstream/quickshell"
    up_qs.mkdir(parents=True, exist_ok=True)
    for rel in ("theme/Theme.qml", "panels/TopBar.qml", "panels/Dock.qml"):
        src = qs_src / rel
        if src.is_file():
            dst = up_qs / pathlib.Path(rel).name
            shutil.copy2(src, dst)

    # 5b. Canonical Obuntu theme wallpapers & Nerd Font symbols
    wp_out = REPO_ROOT / "windows/themes/wallpapers"
    wp_out.mkdir(parents=True, exist_ok=True)
    wp_count = 0
    for entry in sorted(themes_src.iterdir()):
        wp = entry / "wallpaper.jpg"
        if wp.is_file():
            shutil.copy2(wp, wp_out / f"{entry.name}.jpg")
            wp_count += 1

    fonts_out = REPO_ROOT / "windows/fonts"
    fonts_out.mkdir(parents=True, exist_ok=True)
    nerd_src = obuntu_root / "overlay/usr/local/share/fonts/NerdFonts/SymbolsNerdFontMono-Regular.ttf"
    if nerd_src.is_file():
        shutil.copy2(nerd_src, fonts_out / nerd_src.name)

    # 6. Provenance manifest
    source_meta = {
        "upstream_repo": repo_label,
        "upstream_ref": ref_label,
        "flea_windows_repo": "obuntu-os/flea",
        "flea_windows_ref": "feat/windows-layer",
        "themes_count": catalog["count"],
        "wallpapers_count": wp_count,
        "cli_privacy_optouts_count": len(optouts),
        "flea_plugins": flea_ids,
    }
    (REPO_ROOT / "upstream/SOURCE.json").write_text(
        json.dumps(source_meta, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"[sync] Pulled {catalog['count']} themes, {len(optouts)} CLI privacy opt-outs, "
        f"Hyprland configs, Quickshell specs, and {len(flea_ids)} Flea plugins from {repo_label}@{ref_label}."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync canonical Obuntu customizations from obuntu-os/obuntu")
    parser.add_argument("--obuntu-repo", type=pathlib.Path, default=None, help="Path to local obuntu-os/obuntu checkout")
    parser.add_argument("--repo", default=DEFAULT_OBUNTU_REPO, help="GitHub repo slug (default: obuntu-os/obuntu)")
    parser.add_argument("--ref", default=DEFAULT_REF, help="Git branch/ref (default: master)")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if themes or privacy opt-outs drifted")
    args = parser.parse_args()

    if args.obuntu_repo is not None:
        return sync_from_root(args.obuntu_repo.resolve(), str(args.obuntu_repo), "local", args.check)

    with tempfile.TemporaryDirectory(prefix="obuntu-sync-") as tmp:
        root = fetch_obuntu_archive(args.repo, args.ref, pathlib.Path(tmp))
        return sync_from_root(root, args.repo, args.ref, args.check)


if __name__ == "__main__":
    raise SystemExit(main())
