# WormKit Extreme

Native 32-bit Win32 (**Windows 7 SP1 – Windows 11 & Wine/Proton**) WormKit module manager, `.ini` configurator, and **Frontend-Override / Replay Hook Conflict Analyzer** for *Worms Armageddon*.

No .NET, no WebView2, no VC++ Redistributable required — release binaries target `i686-win7-windows-msvc` with a statically linked CRT (`+crt-static`) and embed `wkProbeMonitor.dll` directly.

## Binaries

| Executable | Purpose |
| --- | --- |
| `WormKitExtreme.exe` | Full manager defaulting to **Simple View** with 1-click live switching to **Advanced / Developer View**, plus headless CLI diagnostics. |
| `WormKitSimple.exe` | Standalone player-focused build containing only the Simple Conflict Checker UI. |
| `wkProbeMonitor.dll` | 32-bit x86 in-process monitor (embedded inside both EXEs and also shipped alongside them in `dist\`). |

## Features

- **Simple & Advanced Views:**
  - **Simple View:** Plain-English verdict banner, profile picker (*WormBench*, *Standard WA*, *All Enabled*), module checklist (`OK` / `Conflicts!` / `Disabled`), and three primary actions: **Check for Conflicts**, **Fix Conflicts**, and **Play WA**.
  - **Advanced / Developer View:** Full hook diff table, conflict findings, isolated deep-scan controls, profile management, and Markdown/JSON report export.
- **Module Manager & Profiles:** Enable/disable `wk*.dll` modules with built-in and custom profiles, automatic `LoadWormKitModules=1` fixing in both the `HKCU` Registry and portable `WA.ini`, and SHA-256 config-aware scan caching.
- **Two Launch Backends:**
  - **Standard Safe Staging (default):** Moves disabled DLLs into `WormKit_Disabled\` before launching `WA.exe` — zero DLL injection and antivirus-friendly.
  - **In-Memory Filter:** Filters `FindFirstFileA/W` inside `WA.exe` so disabled DLLs are hidden without modifying files on disk (useful for read-only installs and Wine/FAT32).
- **Frontend-Override Diagnosis:**
  - Launches `WA.exe` suspended with `wkProbeMonitor.dll` injected and overrides its frontend creation so WA never opens a window, hijacks fullscreen, or plays audio.
  - Waits for async worker threads (such as WormBench's `wkLua.dll` or `wkJellyWorm.dll`) to finish hooking before snapshotting and diffing `WA.exe`'s code, data, and IAT.
  - Attributes `NtProtectVirtualMemory` patches, destructive byte overlaps, chained detours, IAT hooks, window-procedure / `SetWindowsHookEx` chains, runtime `.ini` reads, and load-time crashes (via chained `SetUnhandledExceptionFilter`, `LoadLibrary` error codes, and parent exit-code fallback).
  - **Deep Dev Scan:** Runs isolated single-DLL probes alongside the combined probe to detect **broken pattern scans** (where Module B fails to hook because Module A modified its signature bytes).
- **In-Game Replay Hook Probing:**
  - Fast-forward mode (`WA.exe /playat "<replay.WAgame>" 999 /nointro`) exercises the full in-game engine and renderer.
  - Headless mode (`WA.exe /getlog "<replay.WAgame>"`) probes hooks without full gameplay rendering.
- **4-Tier Conflict Analyzer & Curated Database:**
  - Classifies findings as `Clean`, `Warning`, `HardConflict`, or `Crash`.
  - Combines live hook/overlap telemetry with curated pairwise rules (catching semantic/netsync desyncs such as `wkLua.dll` + `wkJellyWorm.dll`) and *Worms Armageddon* version bounds detected from `VS_FIXEDFILEINFO`.
  - Exports developer-ready **Markdown** and **JSON** reports with exact `WA.exe+RVA` addresses and hex byte diffs.
  - Supports user-defined rules via `<wa_dir>\.wkmanager\conflicts_user.json`.
- **INI Auto-Detection & Editors:**
  - Discovers module config files via naming conventions, static PE string scanning, and runtime file-open tracing.
  - Comment-, BOM-, and CRLF-preserving generic INI editor for all modules.
  - Built-in interactive key-capture editor for `wkRemapKeys.ini`, plus curated schemas for popular community modules.
- **Optional Live Watchdog:** Logs runtime hook/session events to `<wa_dir>\.wkmanager\last_session.jsonl` when enabled.

## Architecture

The workspace consists of three crates:

| Crate | Description |
| --- | --- |
| `crates/wk-common` | Pure Rust shared library: IPC protocol (`protocol.rs`), INI editor (`ini.rs`), 32-bit PE & WA version scanner (`pe_scan.rs`), community schemas & `wkRemapKeys` VK mappings (`schemas.rs`), compatibility rules (`conflicts_db.rs`), 4-tier analyzer & report formatter (`analyzer.rs`), profiles/staging (`profiles.rs`), and SHA-256 scan cache (`cache.rs`). |
| `crates/wk-probe-monitor` | 32-bit `cdylib` (`wkProbeMonitor.dll`) injected into `WA.exe` via `CREATE_SUSPENDED` for frontend-override diagnosis, replay probing, in-memory `FindFirstFile` filtering, and watchdog logging. |
| `crates/wk-manager` | Native Win32 GUI binaries (`WormKitExtreme.exe`, `WormKitSimple.exe`), CLI entrypoint, probe orchestration (`probe_runner.rs`), and WA auto-detection/registry helpers (`registry.rs`). |

## Building & Testing

### Unit tests
```powershell
cargo test --workspace
```

### Development build
```powershell
cargo build --workspace
```

### Windows 7 SP1+ release build
```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\build-win7.ps1
```
Produces `dist\WormKitExtreme.exe`, `dist\WormKitSimple.exe`, and `dist\wkProbeMonitor.dll` with zero `VCRUNTIME140.dll` or Windows 8/10+ `api-ms-win-*` hard imports.

### Automated integration & GUI tests
```powershell
# Synthetic 32-bit E2E probe, overlap, broken pattern-scan & crash attribution tests
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\test-e2e.ps1

# Automated Win32 GUI interaction & repaint tests (Simple, mode-switch, Advanced)
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\test-gui-simple.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\test-gui.ps1 -ExePath dist\WormKitExtreme.exe
```

## CLI Usage

`WormKitExtreme.exe` launches the GUI when run with no analysis flags. Supported flags:

```text
WormKitExtreme.exe [--wa-dir <dir>] [--simple | --advanced]
WormKitExtreme.exe --analyze [options]
WormKitExtreme.exe --replay <file.WAgame> [options]

Options:
  --wa-dir <path>    WA directory (default: auto-detect)
  --exe <name>       Target executable name (default: WA.exe)
  --getlog           Use headless /getlog instead of fast-forward /playat 999
  --deep             Run isolated per-DLL probes + combined diff
  --json             Output full JSON report instead of Markdown
  --allow <a;b>      Explicit semicolon-separated wk*.dll allow-list
  --quiesce <ms>     Async hook quiescence window (default: 1100)
  --max-wait <ms>    Max probe timeout (default: 8000 / 15000 for replay)
  -h, --help         Show help
```

`WormKitSimple.exe` accepts `--wa-dir <path>`.

### Examples
```powershell
# Full Deep Scan outputting JSON
dist\WormKitExtreme.exe --wa-dir "C:\Path\To\Worms Armageddon" --analyze --deep --json

# Probe a specific module set without modifying files on disk
dist\WormKitExtreme.exe --wa-dir "C:\Path\To\Worms Armageddon" --analyze --allow "wkLua.dll;wkWormNAT2.dll"

# Fast-forward in-game replay hook probe
dist\WormKitExtreme.exe --wa-dir "C:\Path\To\Worms Armageddon" --replay "path\to\match.WAgame"

# Headless replay probe via /getlog
dist\WormKitExtreme.exe --wa-dir "C:\Path\To\Worms Armageddon" --replay "path\to\match.WAgame" --getlog
```

## Custom Conflict Rules

To add custom pairwise compatibility rules without rebuilding, place a JSON array of rule objects at `<wa_dir>\.wkmanager\conflicts_user.json`:

```json
[
  {
    "module_a": "wkExampleA.dll",
    "module_b": "wkExampleB.dll",
    "severity": "Conflict",
    "reason": "Describe why these two modules conflict.",
    "suggest_disable": "wkExampleB.dll"
  }
]
```

Valid `severity` values are `"Conflict"` and `"Warning"`. `suggest_disable` may be `null`.

## License

MIT — see workspace `Cargo.toml`.
