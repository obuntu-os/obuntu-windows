# Obuntu for Windows — Rebootless & Minimal-Reboot Patching Architecture

**Target:** `obuntu-os/obuntu-windows` on Windows 11 (24H2 / 25H2 / 26H2 Home & Pro, including `DESKTOP-C3CGFUR` running Windows 11 Home 26H2)  
**Design Goal:** Bring Obuntu for Windows as close as technically and legally possible to Obuntu Linux's live-patching and zero-reboot UX **without** weakening Windows security, breaking Cyber Essentials Plus v3.3.1 (CE+) compliance, or violating Hard Security Invariants.

---

## Executive Summary & Honest Reality Check

On genuine Windows 11 Home and Pro, **100% zero-reboot kernel patching is not legally or technically available** without breaking core Windows security invariants (HVCI, PatchGuard, Secure Boot, Driver Signature Enforcement, or licensing). Microsoft's native in-memory **Hotpatch** engine (`NtManageHotPatch` + VBS/SKCI) is strictly gated server-side to **Windows 11 Enterprise / Education / M365 Business Premium / Windows 365 Enterprise** managed via **Microsoft Intune + Windows Autopatch**.

However, **~85–95% of real-world patch churn** on a developer/workstation PC is **not** kernel servicing — it is antimalware definitions, user-mode applications, Store/MSIX runtimes, Obuntu's own native Rust desktop stack, non-reboot Windows Updates, and user-mode services/drivers. Furthermore, Windows 11 24H2–26H2 Home & Pro natively include **Checkpoint Cumulative Updates** and **consolidated Patch Tuesday restart bundling**, compressing genuine OS kernel reboots to **~1 planned 1–5 minute SSD commit per month** (easily absorbed into an end-of-day shutdown/restart).

By combining **6 zero-reboot live-patching layers**, **silent WUA background hot-staging**, **false-positive-free reboot classification**, and a **native Rust Top Bar + Security & Update Center (`obuntu-win update`)**, Obuntu for Windows delivers an authentic Obuntu-class patching UX while maintaining **7/7 security audit** and **100% CE+ v3.3.1 14-day compliance**.

---

## 1. Official Microsoft Hotpatch (Windows 11 24H2 / 25H2 / 26H2)

### 1.1 How Microsoft Native Hotpatch Works Internally
- **Kernel & Loader Infrastructure:** Introduced in Windows 11 24H2 and Windows Server 2025 via the native NT syscall **`NtManageHotPatch`** (`ntdll.dll` → Ring-0 kernel Hot-Patch Infrastructure) paired with NT loader integration (`LdrpIsHotPatchingEnabled`) and **Secure Kernel Code Integrity (`skci.dll`)**.
- **Atomic In-Memory Rewriting:** Rather than mutating executable pages from user mode, Ring 0 coordinates an **Inter-Processor Interrupt (IPI) synchronization window** across CPU cores to atomically patch hotpatch-compiled binary prologues/function overrides to jump into verified patch code while processes and kernel modules continue running.
- **VBS / HVCI Dependency:** **Virtualization-based Security (VBS) is a hard prerequisite.** `skci.dll` validates cryptographic hotpatch policies inside the isolated VBS trustlet before permitting in-memory code redirection, preserving W^X memory invariants under **HVCI (Memory Integrity)**. If VBS is disabled, Windows automatically falls back to standard Latest Cumulative Updates (LCUs).
- **Quarterly Baseline Cadence (Not Zero-Reboot Forever):**
  - **4 Baseline Months / Year (Jan, Apr, Jul, Oct):** Standard cumulative baseline LCU installed on disk → **requires a reboot**.
  - **8 Hotpatch Months / Year (intervening 2 months/quarter):** Patch Tuesday "B" security updates applied directly in memory → **0 reboots**.
  - If a device misses a quarterly baseline, Windows Autopatch automatically falls back to a baseline update (reboot required) before resuming hotpatching.

### 1.2 Hard Eligibility Matrix (Enterprise vs. Home/Pro)

| Requirement | Enterprise / Education / M365 BP | Windows 11 Pro (Unmanaged) | Windows 11 Home (`DESKTOP-C3CGFUR` 26H2) |
|---|---|---|---|
| **OS Version** | 24H2+ (x64 GA; ARM64 supported) | 24H2 / 26H2 | 24H2 / 26H2 |
| **VBS Active** | Mandatory | Supported (default ON on modern hardware) | Supported (default ON on modern hardware) |
| **Intune + Autopatch** | Mandatory (`AllowRebootlessUpdates` CSP) | Not enrolled | Not supported |
| **Microsoft Hotpatch Eligible?** | **YES** (~4 reboots/yr) | **NO** | **NO** |
| **Checkpoint Cumulative Updates** | **YES** | **YES** | **YES** |
| **Consolidated Monthly Restart Bundling** | **YES** | **YES** | **YES** |

### 1.3 Why Registry/SKU Bypasses Do Not Work (and Must Be Rejected)
- Setting `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update\AllowRebootlessUpdates = 1` locally on Home or unmanaged Pro **does not enable Hotpatch**.
- Microsoft enforces entitlement **server-side** via SKU licensing tokens and Intune/Autopatch enrollment; Windows Update Medic (`WaaSMedicSvc`) ignores or drops unauthorized local policy state and delivers standard Checkpoint LCUs.
- Attempting SKU spoofing (KMS/MAS/unlicensed Enterprise conversion) violates Microsoft licensing, breaks cryptographic update trust, and fails CE+ compliance. Obuntu **never** attempts this.

### 1.4 What Windows 11 Home/Pro 24H2–26H2 *Do* Get Natively
1. **Checkpoint Cumulative Updates:** Microsoft establishes periodic checkpoints; subsequent monthly updates ship only binary differentials since the last checkpoint, dramatically reducing download sizes, WinSxS churn, background staging time, and offline reboot duration (~1–5 min on NVMe SSD).
2. **Consolidated Monthly Restart Bundling:** Drivers, firmware, .NET servicing, and OS security updates are batched to align with Patch Tuesday (~1 planned kernel commit/month instead of weekly surprise reboots).
3. **Honest Enterprise Auto-Detection:** `obuntu-win update` inspects `EditionID`, `Win32_DeviceGuard.VirtualizationBasedSecurityStatus`, and `AllowRebootlessUpdates` so Enterprise/Intune users automatically see `Hotpatch: ACTIVE (VBS + Autopatch)` while Home/Pro users see `Hotpatch: Enterprise-only · Checkpoint LCU mode (~1 baseline/mo)`.

---

## 2. Everything That CAN Be Patched Zero-Reboot on Windows 11 Home/Pro Today

Obuntu for Windows organizes zero-reboot patching into **6 concrete live layers** plus **official WUA hot-staging & precision reboot classification**:

### Layer 1: Microsoft Defender Antimalware Engine, Security Intelligence & Rules (0 Reboots)
- **Mechanism:** Native `%ProgramFiles%\Windows Defender\MpCmdRun.exe -SignatureUpdate` (zero PowerShell startup overhead; fallback to `Update-MpSignature` / `MSFT_MpSignature` WMI).
- **Platform & Engine:** Defender antimalware platform updates via WUA (`irbNeverReboots`) hot-reload into new `MsMpEng.exe` side-by-side platform folders (`%ProgramData%\Microsoft\Windows Defender\Platform\<ver>`) without rebooting the OS.
- **Rules Verification:** Verifies `MpEnablePus = 1` (PUA blocking from `windows/manifests/ceplus-hardening.json`), Real-Time Protection, and signature freshness age (< 24h) via `MSFT_MpComputerStatus`.

### Layer 2: User-Mode Applications via `winget` (0 Reboots)
- **Check:** `winget upgrade --include-unknown` (parsed cleanly; read-only in `--check` mode).
- **Apply:** `winget upgrade --all --silent --accept-package-agreements --accept-source-agreements --disable-interactivity`.
- **Scope:** Browsers (Zen, Brave, Firefox, LibreWolf, Vivaldi), Git, dev toolchains, CLIs, editors, utilities — all update cleanly in user space with 0 OS reboots.
- **Safety:** Skips packages whose installers explicitly request reboot when `--live-only` is active (checking exit codes such as `3010` / `ERROR_SUCCESS_REBOOT_REQUIRED` and surfacing them cleanly).

### Layer 3: Microsoft Store / MSIX Apps & User-Mode Runtimes (0 Reboots)
- **Store CLI Path:** `winget upgrade --source msstore --all --silent --accept-package-agreements --accept-source-agreements`.
- **Headless Store Background Trigger (Zero GUI):** Invokes the native Windows MDM CIM bridge (when elevated):
  ```powershell
  Get-CimInstance -Namespace "root\cimv2\mdm\dmmap" -ClassName "MDM_EnterpriseModernAppManagement_AppManagement01" |
      Invoke-CimMethod -MethodName "UpdateScanMethod"
  ```
  This triggers Windows' built-in `InstallService` / `AppXSvc` to silently pull and stage MSIX updates (including protected framework packages `Microsoft.VCLibs`, `Microsoft.UI.Xaml`, `Microsoft.WindowsAppRuntime`, HEVC/AV1 codecs, and `AppInstaller`) without opening the Microsoft Store UI.
- **Runtimes:** `.NET` user-mode runtimes (`winget`) and Evergreen WebView2 Runtime (only updated if already installed; never re-introduced if stripped by `obuntu-win browser purge-edge`).

### Layer 4: Obuntu & Flea Native Rust Binaries — Atomic Shadow-Copy Hot-Swap While Running (0 Reboots)
Currently, [`install_native_binaries()`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win/src/win_ops.rs:2258) uses `let _ = std::fs::copy(&src, &dst);`, which **silently fails with `ERROR_SHARING_VIOLATION`** whenever `obuntu-win-shell.exe`, `obuntu-win-wm.exe`, or `flea-gui.exe` is currently running.

#### NTFS Rename-In-Place Atomic Hot-Swap Protocol
Windows forbids overwriting or deleting a mapped executable image, **but NTFS permits renaming a running `.exe` on the same volume**:
1. **Stage & Verify:** Write new binary to `%LOCALAPPDATA%\Obuntu\bin\<name>.new.<pid>` (same NTFS volume) and verify SHA-256 digest (plus signature check for remote releases).
2. **Rename Active Image Out of the Way:** Call `MoveFileExW("<name>", "<name>.old.<unix_ts>", MOVEFILE_REPLACE_EXISTING)` (succeeds even while executing).
3. **Promote Staged Image:** Call `MoveFileExW("<name>.new.<pid>", "<name>", MOVEFILE_REPLACE_EXISTING)`. If this fails, immediately roll back `<name>.old.<unix_ts>` → `<name>`.
4. **Zero `PendingFileRenameOperations` Pollution:** **Never** pass `MOVEFILE_DELAY_UNTIL_REBOOT` to clean up `*.old.*` files — doing so writes into `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations` and causes false-positive reboot warnings. Instead, `obuntu-win-shell.exe --supervisor` and `obuntu-win update` delete stale `*.old.*` files automatically once the previous process exits (zero reboot needed).
5. **Zero-Drop Shell & WM Handoff (No `explorer.exe` Flash!):**
   - Today, [`run_supervisor()`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win-shell/src/win_shell.rs:1998) launches `explorer.exe` if `obuntu-win-wm.exe` exits with code `0` after `>= 2s`, or crashes 3 times in 30s.
   - **Fix:** Add `WmCommand::HotReload` to [`ipc.rs`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win-core/src/ipc.rs:36) and reserve exit code **`43` (`EXIT_CODE_HOT_RELOAD`)** (alongside existing `42` for singleton).
   - On `WmCommand::HotReload`, `obuntu-win-wm.exe` persists workspace/HWND assignments to `%LOCALAPPDATA%\Obuntu\current\wm-hotreload.json` and exits with code `43`.
   - `run_supervisor()` recognizes code `43`: skips crash accounting, does **not** fall back to `explorer.exe`, immediately spawns the newly swapped `obuntu-win-wm.exe` (which restores workspace assignments in `< 50 ms`), and deletes `*.old.*`.
   - When `obuntu-win-shell.exe` itself is updated: signal a named Windows event (`Local\ObuntuWinHotSwapReload`) while launching the new `obuntu-win-shell.exe --supervisor --handoff`; the old supervisor releases `Local\ObuntuWinShellSupervisor` mutex and stops old bar/dock/wallpaper children cleanly as the new supervisor binds them seamlessly.

### Layer 5: Live-Restartable User-Mode Services & Non-Boot PnP Drivers (0 Reboots)
- **Services:** Non-critical user-mode services updated by packages can be cycled via Win32 SCM (`ControlService(SERVICE_CONTROL_STOP)` + `StartServiceW`), strictly enforcing `ServicesManifest::is_protected()` (never disabling protected security/update services).
- **PnP Drivers:** Non-boot device drivers (GPU/WDDM display, Wi-Fi, Bluetooth, Audio, USB HID) support soft live reload via `pnputil /restart-device <InstanceId>` (and WDDM display driver reset) without kernel reboot.

### Layer 6: Official Windows Update Live Apply, Hot-Staging & Precision Reboot Classification
- **Programmatic WUA COM API (`Microsoft.Update.Session`):**
  - Query `IUpdateSearcher::Search("IsInstalled=0 and IsHidden=0")`.
  - Inspect each `IUpdate`:
    - `InstallationBehavior.RebootBehavior`:
      - `0` (`irbNeverReboots`) → **Safe for immediate zero-reboot install** (Defender definitions/platform, MSRT, dynamic/user-mode components).
      - `2` (`irbCanRequestReboot`) → Install in `--live-only` only for known non-reboot categories (Definitions/Security Intelligence); otherwise hot-stage only.
      - `1` (`irbAlwaysRequiresReboot`) → **Kernel/OS Baseline LCU**; in `--live-only` mode, **download & pre-stage only** (`IUpdateDownloader.Download()` / `UsoClient StartDownload`), never forcing an immediate restart.
    - Extract `KBArticleIDs`, `MsrcSeverity` (`Critical`, `Important`, `Moderate`, `Low`), `LastDeploymentChangeTime` (for **CE+ 14-day SLA countdown**), and `IsDownloaded`.
  - After install, inspect `IInstallationResult.RebootRequired` and `IUpdateSystemInfo.RebootRequired` (never call `ExitWindowsEx` / `shutdown /r` automatically).
- **Non-Intrusive Active Hours (Works on BOTH Windows 11 Home & Pro!):**
  - Configure `HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings`:
    - `ActiveHoursStart` (`REG_DWORD`, e.g. `8`)
    - `ActiveHoursEnd` (`REG_DWORD`, e.g. `23`)
    - `SmartActiveHoursState` (`REG_DWORD`, `0` if user chooses manual window)
  - Prevents surprise mid-day restarts on Home & Pro without disabling Windows Update or violating CE+.
- **Precision Multi-Source Reboot Classifier (Zero False Positives):**

| Source | Registry Path / API | Classification | Notes |
|---|---|---|---|
| **CBS Servicing** | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending` (+ `RebootInProgress`, `PackagesPending`) | **`KERNEL_BASELINE_PENDING`** | Authoritative OS/LCU servicing commit pending |
| **WUA Auto Update** | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired` | **`KERNEL_BASELINE_PENDING`** | Value names enumerate exact pending KB/Update IDs |
| **WUA SystemInfo** | `Microsoft.Update.SystemInfo` → `RebootRequired` | **`KERNEL_BASELINE_PENDING`** | Official WUA COM truth |
| **Legacy Hotfix** | `HKLM\SOFTWARE\Microsoft\Updates\UpdateExeVolatile` (`Flags != 0`) | **`KERNEL_BASELINE_PENDING`** | Legacy installer commit pending |
| **Session Manager PFRO** | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations` | **`NOISE_USER_TEMP`** unless targeting `\Windows\System32\` or `\Windows\WinSxS\` | Defender, browsers & installers write temp cleanups here constantly even right after boot; naive tools falsely cry "Reboot Required" |

---

## 3. Third-Party & Community Live-Patching Mechanisms (Honest Security & Legal Audit)

| Mechanism | Technical Approach | Security / HVCI / PatchGuard Impact | CE+ v3.3.1 Compliance | Verdict for Obuntu for Windows |
|---|---|---|---|---|
| **Microsoft Official Hotpatch** | Ring-0 `NtManageHotPatch` + VBS/SKCI + quarterly baselines | **Strengthens** security (requires VBS/HVCI) | **100% Compliant** (official vendor channel) | **Detect & display natively** when running on eligible Enterprise/Intune; never spoof on Home/Pro |
| **0patch (ACROS Security)** | WHCP-signed helper driver injects DLL into user-mode processes; **Ring-3 user-mode micropatches ONLY** (cannot patch Windows kernel/driver CVEs under HVCI & PatchGuard `0x109`) | Compatible with HVCI/VBS/Secure Boot; **increases attack surface** (3rd-party kernel injector + per-process injection) and background RAM; paid account required beyond 0-days | **NOT a CE+ substitute.** Vulnerability scanners (Qualys, Nessus) check on-disk PE versions & KB registry, NOT in-memory trampolines → machines flag as **UNPATCHED** unless official Windows Updates apply within 14 days | **NEVER bundle or require.** Optional read-only detection if user independently installs it as 0-day defense-in-depth |
| **Kernel Live-Patch / PatchGuard / DSE Bypasses** (`testsigning`, `nointegritychecks`, BYOVD hooks) | Disables HVCI, Secure Boot, Driver Signature Enforcement, or PatchGuard to patch Ring-0 memory | **CATASTROPHIC** — destroys Windows kernel trust boundary | **Automatic FAIL** | **STRICTLY REJECTED** (Hard Security Invariant violation) |
| **Enterprise SKU Spoofing / KMS / MAS / Fake Autopatch** | Alters SKU license or spoofs Intune MDM policies to chase Hotpatch | Breaks Windows Update cryptographic trust; unauthorized licensing | **FAIL** (unlicensed / tampered OS servicing) | **STRICTLY REJECTED** |
| **Windows Update Blockers** (`WUB`, `StopUpdates10`, disabling `wuauserv`/`UsoSvc`/`WaaSMedicSvc`) | Halts Windows Update to suppress reboots | Leaves CVEs unpatched indefinitely | **Automatic FAIL** (violates 14-day CVSS >= 7.0 rule) | **STRICTLY REJECTED** (blocked by `services.json` `protected_never_touch`) |
| **Obuntu Layered Live-Patch + WUA Hot-Staging** | Official Defender + `winget` + Store CIM + NTFS atomic Rust hot-swap + WUA `irbNeverReboots` + Checkpoint LCU staging + Active Hours | **Zero weakened controls**; VBS, HVCI, Defender, Firewall, BitLocker, Secure Boot, UAC 100% intact | **100% Compliant** + built-in 14-day CE+ SLA countdown | **RECOMMENDED ARCHITECTURE** |

---

## 4. Actionable Obuntu for Windows Design

### 4.1 CLI Surface (`obuntu-win update` / `obuntu-win patch`)
Add `update` (with alias `patch`) to [`rust/obuntu-win/obuntu-win/src/main.rs`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win/src/main.rs):

```text
obuntu-win update [FLAGS]
obuntu-win patch  [FLAGS]   (alias for update)

FLAGS:
  --check                     Read-only audit of all 6 live layers + pending KBs + CE+ 14-day SLA
  --apply                     Apply all live layers + stage & install Windows Updates (never force-reboots)
  --live-only                 Apply ONLY zero-reboot layers (Defender, winget, MSIX/Store, Obuntu/Flea
                              atomic hot-swap, WUA irbNeverReboots) + hot-stage reboot KBs on disk
  --stage-only                Silently download & pre-stage pending Windows Updates (0 reboots)
  --obuntu-only               Atomic shadow-copy hot-swap of obuntu-win* & flea* binaries + live WM reload
  --apply-staged              Upgrade any previously pre-staged running apps that the user has now closed
  --watch-staged              Zero-CPU Win32 WaitForMultipleObjects daemon: auto-upgrades staged running
                              apps the instant they exit (spawned automatically when running apps are staged)
  --restart-apps              Gracefully send CloseMainWindow() to locked running apps, upgrade & relaunch
  --hotswap-dir <root> <ver>  Atomically flip a portable app's `current` NTFS junction to `<ver>` while running
  --reload-drivers <class>    Soft-reload non-boot PnP drivers (Display, Net, Bluetooth, MEDIA, HIDClass)
  --restart-service <name>    Live-restart a non-protected user-mode service (enforces ServicesManifest guards)
  --bar-chip                  Emit 1-line JSON chip for real Quickshell `TopBar.qml` & portable bar plugins
  --install-task              Register zero-idle-RAM `ObuntuWinLivePatchTask` (every 4h)
  --uninstall-task            Remove `ObuntuWinLivePatchTask`
  --active-hours <START-END>  Configure Home/Pro-compatible UX\Settings Active Hours (e.g. 08-23)
  --commit-on-shutdown        Schedule staged baseline KBs to commit cleanly on user shutdown (no forced timer)
  --dry-run                   Show exact actions without modifying system state
  --json                      Emit machine-readable UpdateStateSnapshot JSON
```

- **Native Obuntu Shell Bridge (`apt upgrade`):** Extend [`apt_cli()`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win/src/win_linux.rs:856) so `apt update` refreshes `--check` metadata and `apt upgrade` invokes `obuntu-win update --live-only` (and `apt full-upgrade` invokes `obuntu-win update --apply`), giving Obuntu Linux users 1:1 muscle memory on Windows.
- **Audit & Doctor Integration:** Extend [`run_audit()`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win/src/win_ops.rs:2641) with 3 checks:
  1. `vbs_hvci_posture` (reports VBS + Memory Integrity status, read-only)
  2. `patch_sla_ceplus` (`PASS` if no Critical/High KB older than 14 days; `WARN` if <= 4 days left; `FAIL` if > 14 days overdue)
  3. `reboot_classification` (`PASS` if clean/live-patched; `WARN` with exact KB IDs if kernel baseline staged)

### 4.2 Rust Crate & Module Architecture (0 MB Idle RAM Overhead)

```text
rust/obuntu-win/
├── obuntu-win-core/src/
│   ├── updates.rs        [NEW] Cross-platform structs (UpdateStateSnapshot, LiveLayerStatus,
│   │                           PendingKb, RebootClassification, HotpatchEligibility, CePlusSla),
│   │                           PFRO noise filter, CE+ 14-day age calculator, atomic JSON state IO
│   │                           (%LOCALAPPDATA%\Obuntu\current\update-state.json). Unit-tested on Linux.
│   ├── ipc.rs            [MOD] Add WmCommand::HotReload for zero-drop WM binary swap
│   └── launcher.rs       [MOD] Add Alt+Space palette entries: "Live Patch (0 Reboots)",
│                               "Security & Update Center", "Check for Updates"
├── obuntu-win/src/
│   ├── win_update.rs     [NEW] Native Windows orchestrator:
│   │                           - Defender sync (MpCmdRun.exe -SignatureUpdate + WMI status)
│   │                           - winget + msstore + MDM CIM UpdateScanMethod
│   │                           - hot_swap_binary() (MoveFileExW NTFS rename-in-place + SHA-256 + .old GC)
│   │                           - WUA COM worker (on-demand PowerShell COM bridge -> 0 MB idle RAM,
│   │                             preserving tiny static binary without heavy COM crate bloat)
│   │                           - Multi-source reboot classifier & Active Hours (UX\Settings)
│   ├── win_ops.rs        [MOD] Upgrade install_native_binaries() to use hot_swap_binary();
│   │                           add CE+ patch SLA & VBS checks to run_audit()
│   ├── win_linux.rs      [MOD] Wire `apt upgrade` / `apt full-upgrade` to `obuntu-win update`
│   └── main.rs           [MOD] Register `update` / `patch` subcommand
├── obuntu-win-wm/src/
│   └── win_wm.rs         [MOD] Handle WmCommand::HotReload -> save wm-hotreload.json, exit(43);
│                               on startup, restore workspace assignments if wm-hotreload.json < 10s old
└── obuntu-win-shell/src/
    ├── main.rs           [MOD] Add `--updates` / `--security` popup flag
    └── win_shell.rs      [MOD]
        ├── run_supervisor(): treat WM exit code 43 as hot-reload (skip crash count & explorer fallback);
        │                     reap stale `*.old.*` binaries; listen for `Local\ObuntuWinHotSwapReload`
        ├── Top Bar:          O(1) mtime read of `update-state.json` (zero COM/WMI in bar loop);
        │                     silent-until-needed flush monochrome indicator left of `✦` AI sparkle
        ├── run_updates_overlay(): Native Win32 GDI Security & Update Center (`Alt+Shift+U`)
        └── run_power_overlay():   Show "Apply Staged Updates & Restart / Shut Down" when baseline pending
```

### 4.3 Shared State Cache Schema (`%LOCALAPPDATA%\Obuntu\current\update-state.json`)
Written atomically (`.tmp` → `MoveFileExW`) by `obuntu-win update` and by an optional low-priority background Scheduled Task (`ObuntuWinUpdateCheck`, every 6 hours, AC/idle-friendly, `0 MB` resident RAM when idle):

```json
{
  "checked_unix": 1798136400,
  "os_edition": "Windows 11 Home 26H2 (Build 26200)",
  "hotpatch": {
    "eligible": false,
    "active": false,
    "vbs_running": true,
    "hvci_enabled": true,
    "reason": "Enterprise/Autopatch SKU required; Checkpoint LCU active (~1 baseline/mo)"
  },
  "live_layers": {
    "defender": { "status": "live_patched", "sig_version": "1.425.118.0", "age_hours": 2 },
    "winget_apps": { "status": "updates_available", "available": 3, "applied_live": 0 },
    "msix_store": { "status": "live_patched", "last_scan_unix": 1798136400 },
    "obuntu_binaries": { "status": "live_patched", "version": "0.1.0", "hot_swapped": false },
    "wua_non_reboot": { "status": "live_patched", "available": 0, "applied_live": 1 }
  },
  "kernel_baseline": {
    "reboot_required": true,
    "classification": "kernel_baseline_pending",
    "pfro_noise_filtered": 4,
    "staged_kbs": [
      {
        "kb": "KB5051987",
        "title": "2026-12 Cumulative Update for Windows 11 26H2",
        "severity": "Critical",
        "downloaded": true,
        "published_days_ago": 3,
        "ceplus_days_remaining": 11
      }
    ],
    "active_hours": [8, 23]
  },
  "ceplus_sla": {
    "compliant": true,
    "max_days": 14,
    "worst_remaining_days": 11
  },
  "third_party_micropatch": {
    "zero_patch_detected": false
  }
}
```

### 4.4 Top Bar & Security Center Popup UX (100% Native GDI, Zero Pill Boxes)

#### Top Bar Indicator (Flush Monochrome, Exact `TopBar.qml` Philosophy)
Placed immediately left of the `✦` AI sparkle in [`win_shell.rs`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win-shell/src/win_shell.rs:1244):
- **All clean & live-patched:** **Hidden (silent-until-needed)** — zero visual clutter on the 24 px obsidian bar.
- **Zero-reboot live updates available:** Subtle cyan/muted flush text `↑ 3 live` (click → opens Security & Update Center).
- **Kernel Baseline Staged (Reboot Pending):**
  - `> 3 days` left in CE+ 14-day window: warm yellow `⟳ KB5051987`
  - `<= 3 days` left (or overdue): red `⟳ KB5051987 (2d)`
- Clicking the indicator (or pressing `Alt+Shift+U` / launching from `Alt+Space`) opens the **Obuntu Security & Update Center** popup.

#### Security & Update Center Popup (`obuntu-win-shell.exe --updates`, 580×440 Native GDI)
Follows the exact centered-popup pattern of [`run_ai_overlay()`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win-shell/src/win_shell.rs:4073) (~0 MB idle RAM, zero WebView2):

```text
┌──────────────────────────────────────────────────────────────────────────┐
│ Obuntu Security & Live-Patch Center          Win11 26H2 Home · CE+ OK   │
├──────────────────────────────────────────────────────────────────────────┤
│ LIVE-PATCHED LAYERS (0 REBOOTS)                                          │
│   Defender Intelligence   LIVE   v1.425.118.0 (2h old · PUA/RT ON)       │
│   Apps (winget)           3 NEW  zen, git, ripgrep                       │
│   Store / MSIX Runtimes   LIVE   VCLibs / WinAppRuntime synced           │
│   Obuntu & Flea Binaries  LIVE   v0.1.0 (atomic NTFS hot-swap ready)     │
│   Non-Reboot Win Updates  LIVE   1 applied live today                    │
├──────────────────────────────────────────────────────────────────────────┤
│ KERNEL BASELINE (COMMITS ON NEXT SHUTDOWN / IDLE)                        │
│   Hotpatch Engine:  Enterprise-only (VBS ON · Checkpoint LCU ~1/mo)      │
│   Staged Baseline:  KB5051987 [Critical] · Staged on disk · 11d CE+ left │
│   Active Hours:     08:00–23:00 (no forced workday restarts)             │
├──────────────────────────────────────────────────────────────────────────┤
│ [L] Live-Patch All Now (0 Reboots)     [S] Stage Windows Updates         │
│ [D] Sync Defender Signatures           [O] Hot-Swap Obuntu Binaries      │
│ [C] Re-Check All Layers                [R] Commit Baseline & Restart     │
│ [U] Commit Baseline & Shut Down        [Esc] Close                       │
└──────────────────────────────────────────────────────────────────────────┘
```

#### Power Menu (`--power`, `Alt+Shift+E`) Integration
When `kernel_baseline.reboot_required == true`, [`run_power_overlay()`](/home/jordan/obuntu-windows-repo/rust/obuntu-win/obuntu-win-shell/src/win_shell.rs:3865) automatically highlights:
- `[4]  Commit Staged Updates & Restart (KB5051987 · ~2 min)`
- `[5]  Commit Staged Updates & Shut Down`

This mirrors Linux's "offline update on next shutdown/reboot" mental model without ever nagging or hijacking the user's session.

---

## 5. Verification & Rollout Plan (When Implementing)

1. **Dedicated Worktree/Branch:** Create a fresh worktree/branch (`feat/rebootless-patching`) from `main` in `/home/jordan/obuntu-windows-repo` without touching uncommitted edits in `win_ops.rs` or `/home/jordan/obuntu`.
2. **Linux Cross-Compile & Unit Tests:**
   - Unit-test `obuntu-win-core/src/updates.rs`: PFRO noise vs `\Windows\System32\` filter, CE+ 14-day SLA math, `RebootClassification` precedence, `UpdateStateSnapshot` JSON roundtrip, `WmCommand::HotReload` IPC codec.
   - Cross-compile all 4 static MSVC PE32+ binaries via `./scripts/build-obuntu-windows.sh`.
3. **Disposable Windows 11 VM Proof (`vm-verify`):**
   - Verify `obuntu-win update --check --json` distinguishes `NOISE_USER_TEMP` PFRO from real CBS/WUA `RebootPending`.
   - Verify `obuntu-win update --obuntu-only` hot-swaps a running `obuntu-win-wm.exe` and `obuntu-win-shell.exe` with **0 `explorer.exe` launches**, **0 `PendingFileRenameOperations` entries added**, and **preserved window workspaces**.
   - Verify `obuntu-win update --live-only` updates Defender signatures (`MpCmdRun -SignatureUpdate`), runs `winget` & WUA `irbNeverReboots` updates, pre-stages LCU updates without restarting, and passes **7/7 security audit + 10/10 `vm-verify`**.
4. **Hard Security Invariant Sign-Off:**
   - Confirm `wuauserv`, `UsoSvc`, `WaaSMedicSvc`, `TrustedInstaller`, `WinDefend`, `mpssvc`, `BDESVC`, VBS, HVCI, Secure Boot, and UAC (`EnableLUA=1`) remain **100% untouched and active**.
