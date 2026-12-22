# AGENTS.md — WormKit Extreme

Working guide for AI agents and contributors working in this repository.

## Project Overview

Native 32-bit Win32 (**Windows 7 SP1 – Windows 11 & Wine/Proton**) WormKit module manager, `.ini` configurator, and **Frontend-Override / Replay Hook Conflict Analyzer** for *Worms Armageddon*.

Three workspace crates share one codebase:
* `crates/wk-common` — Pure Rust shared logic: IPC protocol (`protocol.rs`), comment/BOM/CRLF-preserving INI editor (`ini.rs`), 32-bit PE + `VS_FIXEDFILEINFO` WA version detector & static config scanner (`pe_scan.rs`), community schemas & `wkRemapKeys` VK mappings (`schemas.rs`), curated WormBench + WA version compatibility rules (`conflicts_db.rs`), 4-tier conflict classifier & Markdown/JSON exporter (`analyzer.rs`), profiles/staging (`profiles.rs`), and SHA-256 config-aware scan cache (`cache.rs`).
* `crates/wk-probe-monitor` (`cdylib` → `wkProbeMonitor.dll`) — 32-bit x86 in-process monitor injected into `WA.exe` via `CREATE_SUSPENDED` for silent **Frontend-Override Diagnosis**, **Fast-Forward / Headless Replay Hook Probing**, **In-Memory `FindFirstFile` Filtering**, and optional **Live Watchdog** logging.
* `crates/wk-manager` — Ships two Win32 GUI binaries from the same crate (both embed `wkProbeMonitor.dll` in release builds):
  * `WormKitExtreme.exe` (`src/main.rs`) — Full manager defaulting to **Simple View** (`gui_simple.rs`) with 1-click live switching to **Advanced / Developer View** (`gui.rs`), plus CLI (`--analyze`, `--deep`, `--replay`, `--getlog`, `--json`, `--simple`, `--advanced`).
  * `WormKitSimple.exe` (`src/main_simple.rs`) — Standalone player-only build showing only the Simple Conflict Checker UI.

## Hard-Won Invariants (Do Not Break These!)

### 1. Windows 7 SP1 Compatibility (`i686-win7-windows-msvc`)
* Always build release binaries with `tools/build-win7.ps1` (`i686-win7-windows-msvc`, `-Z build-std=std,panic_abort`, `+crt-static`, `RUSTC_BOOTSTRAP=1`).
* **Zero** `VCRUNTIME140.dll` and **zero** Windows 8/10+ `api-ms-win-*` hard imports.
* `wkProbeMonitor.dll` should keep its import table minimal (`kernel32.dll`, `ntdll.dll` only).

### 2. `wkProbeMonitor.dll` Windows Internals Traps
* **NEVER use Rust `thread_local!` inside `wk-probe-monitor`:** `WA.exe` is created `CREATE_SUSPENDED` and its main thread has no static PE `.tls` array (`fs:[0x2C] == NULL`) when `wkProbeMonitor.dll` is injected via `LoadLibraryW`. Always use Win32 dynamic TLS (`TlsAlloc` / `TlsGetValue` / `TlsSetValue`) and save/restore `GetLastError()`.
* **NEVER violate `DllMain` loader lock:** Do NOT call `LoadLibraryA("user32.dll")`, `std::thread::spawn`, or sleeping retry loops inside `init_monitor()` (`DllMain`). Hook `user32` only if already mapped (else lazily on `LoadLibrary`), and spawn the safety/heartbeat timer lazily on the first post-`DllMain` hook call.
* **NEVER use a first-chance VEH (`AddVectoredExceptionHandler`) to report crashes:** Benign handled SEH (`__try/__except`, `IsBadReadPtr`, D3D9/Wine driver probes) will trigger fake crashes and kill healthy runs. Use chained `SetUnhandledExceptionFilter` + `LoadLibrary` error (`998`/`1114`) + parent `ModuleLoading` exit-code fallback. Keep the crash path allocation-free on `STACK_OVERFLOW` (`0xC00000FD`) and never run `build_final_report()` on a crashed thread.
* **NEVER starve WA's `/getlog` `WM_PAINT` loop:** Do not force `SW_HIDE` in `ShowWindow` during `ReplayProbe` mode; WA's `/getlog` drives replay simulation from its progress dialog's paint/timer loop.
* **ALWAYS validate memory via `VirtualQuery`** (`MEM_COMMIT` and no `PAGE_NOACCESS | PAGE_GUARD`) before reading target bytes in `hook_nt_protect`, `flush_pending_writes_matching`, and `build_final_report`.
* **NEVER prematurely pop another thread's `PendingWrite`:** Tag `PendingWrite` with `tid`; flush on protection restore for that `tid`, on overlapping new writable ranges, or at finalization.
* **Keep `E9`/`E8`/`68..C3`/`FF 25` detours intact in diffs** (do not split a 5-byte `E9 rel32` detour when an interior byte happens to match the original instruction), and split contiguous runs whenever the owning module changes so chained detours never produce duplicate rows or erase adjacent modules.
* **Always unblock `ConnectNamedPipe` on spawn failure:** Call `unblock_named_pipe(&pipe_name)` and join `reader_handle` if `spawn_suspended_and_inject` fails.

### 3. Win32 GUI Invariants (`gui.rs` & `gui_simple.rs`)
* **NEVER hold a `RefCell` borrow across synchronous Win32 calls or modal loops:** `SendMessageW(LVM_SETITEMSTATE)` synchronously fires `WM_NOTIFY(LVN_ITEMCHANGED)`, and `MessageBoxW`/`SHBrowseForFolderW`/`GetOpenFileNameW`/key-capture spin nested message loops. In release (`panic = "abort"`), a `BorrowMutError` silently kills the app!
  * Keep all `HWND`s in a `Copy` struct (`UiHandles` / `SimpleUi`) so `WM_SIZE` / `layout()` never borrow app state.
  * Guard programmatic ListView updates with an `AtomicBool` (`SUPPRESS_LV_NOTIFY` / `SIMPLE_SUPPRESS_LV`) checked *before* touching `APP`.
  * Use `try_borrow_mut()` in re-entrant handlers, re-post `WM_APP_*_DONE` if busy, and return a `DeferredModal` enum to execute modals only after dropping the `APP` borrow.
* **Prevent resize white-screen & Tab 3 bleed-through:**
  * Put `WS_CLIPSIBLINGS` on every child control and pin `WC_TABCONTROLW` to `HWND_BOTTOM` in Z-order.
  * Never use hollow `BS_GROUPBOX` inside a `WS_CLIPCHILDREN` window over a `TabControl` (it creates a transparent hole showing previous windows/tabs); use an opaque `STATIC` header + `SS_ETCHEDHORZ` divider and handle `WM_CTLCOLORSTATIC` / `WM_CTLCOLORBTN`.
  * Call `RedrawWindow(hwnd, null, null, RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW)` after `layout()` and `switch_tab()`.

### 4. Compatibility Database & Profiles
* **Hook overlap alone cannot catch semantic/netsync desyncs** (e.g., `wkJellyWorm`, `wkHostingBuddyController`). Maintain curated pairwise rules and WA version bounds in `crates/wk-common/src/conflicts_db.rs`.
* Respect `LaunchBackend::InMemoryFilter`: never call `apply_staging_on_disk` when `InMemoryFilter` is active.
* Keep `effective_probe_timings()` centralized in `probe_runner.rs` so GUI, CLI, combined, and isolated Deep Scan runs give async-heavy modules (`wkLua.dll`, `wkJellyWorm.dll`) full quiescence time (`>= 2200 ms` / `12000 ms`).

## Build & Verification Commands

```powershell
# 1. Unit tests
cargo test --workspace

# 2. Windows 7 SP1+ release binaries (dist\WormKitSimple.exe, dist\WormKitExtreme.exe, dist\wkProbeMonitor.dll)
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\build-win7.ps1

# 3. Synthetic 32-bit E2E probe, overlap, broken pattern-scan & crash attribution tests
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\test-e2e.ps1

# 4. Automated Win32 GUI interaction & repaint tests (Simple + Mode-Switch + Advanced)
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\test-gui-simple.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File tools\test-gui.ps1 -ExePath dist\WormKitExtreme.exe

# 5. Headless CLI diagnosis against a real WA folder
dist\WormKitExtreme.exe --wa-dir "D:\Worms Armageddon" --analyze --deep --json
dist\WormKitExtreme.exe --wa-dir "D:\Worms Armageddon" --replay "path\to\match.WAgame"
```

Always run `cargo test --workspace` plus the relevant `tools\test-*.ps1` suite after modifying hooks, analyzer rules, or GUI code — and never modify a user's real `D:\Worms Armageddon` DLLs on disk during automated tests (use `test_fixtures\` sandboxes or `--allow` in-memory filtering).
