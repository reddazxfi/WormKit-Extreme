//! Launches WA.exe cleanly (standard staging) or with wkProbeMonitor.dll injected
//! for Frontend-Override Diagnosis, In-Memory Filtering, or Live Watchdog logging.

use crate::embedded::resolve_probe_dll;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use wk_common::analyzer::{analyze_with_version, append_wormkitds_finding, AnalysisResult};
use wk_common::conflicts_db::{is_version_incompatible, load_rules};
use wk_common::pe_scan::{detect_wa_version, detect_wormkitds, WormKitDsStatus};
use wk_common::profiles::{ManagerConfig, META_DIR_NAME};
use wk_common::protocol::{ProbeEvent, ProbeMode, ProbeReport};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, GetCurrentProcessId, GetExitCodeProcess, GetExitCodeThread,
    ResumeThread, TerminateProcess, WaitForSingleObject, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
};

static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Unblocks a thread waiting in `ConnectNamedPipe` by briefly opening & closing a client handle.
fn unblock_named_pipe(pipe_name: &str) {
    let w = to_wide(pipe_name);
    unsafe {
        let h = CreateFileW(
            w.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        );
        if h != INVALID_HANDLE_VALUE {
            CloseHandle(h);
        }
    }
}

/// Appends `/nowk` to a WA command-line argument string if not already present.
/// WormKitDS (`dsound.dll`) recognizes `/nowk` to skip loading `wk*.dll` in `DllMain`
/// and blanks the flag out in-place before `WA.exe` parses its command line.
pub fn append_nowk_arg(extra_args: &str) -> String {
    let trimmed = extra_args.trim();
    let already_has = trimmed
        .split_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case("/nowk"));
    if already_has {
        trimmed.to_string()
    } else if trimmed.is_empty() {
        "/nowk".to_string()
    } else {
        format!("{} /nowk", trimmed)
    }
}

/// If legacy WormKitDS (`dsound.dll`) is detected in `wa_dir` AND `WA.exe` has native
/// WormKit loading (`>= 3.8.0.0`, or unknown version such as synthetic test harnesses),
/// appends `/nowk` to `extra_args` so WormKitDS does not double-load or bypass filtering.
/// On WA `< 3.8` (e.g. 3.6.31 / 3.7.2.1), WormKitDS is the only loader, so `/nowk` is NOT added.
/// Returns `(effective_args, wormkitds_suppressed)`.
pub fn append_nowk_if_wormkitds(wa_dir: &Path, extra_args: &str) -> (String, bool) {
    let has_native_wk = detect_wa_version(wa_dir)
        .map(|v| (v.major, v.minor) >= (3, 8))
        .unwrap_or(true);
    if has_native_wk && detect_wormkitds(wa_dir) == WormKitDsStatus::WormKitDs {
        (append_nowk_arg(extra_args), true)
    } else {
        (extra_args.trim().to_string(), false)
    }
}

/// Computes consistent quiescence and max-wait timings for GUI, CLI, combined, and isolated probes.
/// Modules known to do multi-second async signature scanning (e.g. `wkLua.dll`) always get full
/// room even during isolated Deep Scan runs.
pub fn effective_probe_timings(
    modules: &[String],
    cfg: &ManagerConfig,
    is_isolated: bool,
) -> (u64, u64) {
    let has_slow_async = modules.iter().any(|m| {
        m.eq_ignore_ascii_case("wkLua.dll") || m.eq_ignore_ascii_case("wkJellyWorm.dll")
    });
    if has_slow_async {
        (
            cfg.probe_quiescence_ms.max(2200),
            cfg.probe_max_wait_ms.max(12_000),
        )
    } else if is_isolated {
        (
            cfg.probe_quiescence_ms.min(900),
            cfg.probe_max_wait_ms.min(6000),
        )
    } else {
        (cfg.probe_quiescence_ms, cfg.probe_max_wait_ms)
    }
}

/// Builds a Windows UTF-16 environment block inheriting current env + overriding `extra`.
fn build_env_block(extra: &[(&str, String)]) -> Vec<u16> {
    let mut vars: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();
    for (k, v) in std::env::vars() {
        vars.insert(k.to_ascii_uppercase(), (k, v));
    }
    for (k, v) in extra {
        vars.insert(k.to_ascii_uppercase(), ((*k).to_string(), v.clone()));
    }

    let mut block: Vec<u16> = Vec::new();
    for (_, (k, v)) in vars {
        let line = format!("{}={}", k, v);
        block.extend(OsStr::new(&line).encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// Launches `WA.exe` normally with zero DLL injection (Standard Staging mode).
pub fn launch_wa_standard(wa_dir: &Path, extra_args: &str) -> Result<u32, String> {
    let wa_exe = wa_dir.join("WA.exe");
    if !wa_exe.is_file() {
        return Err(format!("WA.exe not found in {}", wa_dir.display()));
    }
    let cmd = if extra_args.trim().is_empty() {
        format!("\"{}\"", wa_exe.display())
    } else {
        format!("\"{}\" {}", wa_exe.display(), extra_args.trim())
    };
    let mut cmd_w = to_wide(&cmd);
    let cwd_w = to_wide(&wa_dir.to_string_lossy());

    unsafe {
        let mut si: STARTUPINFOW = core::mem::zeroed();
        si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = core::mem::zeroed();

        let ok = CreateProcessW(
            ptr::null(),
            cmd_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            0,
            ptr::null(),
            cwd_w.as_ptr(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(format!(
                "Failed to launch WA.exe (Win32 error {})",
                GetLastError()
            ));
        }
        let pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Ok(pid)
    }
}

/// Launches `WA.exe` with `wkProbeMonitor.dll` injected before WA's entry point runs
/// (used for In-Memory Filter mode and optional Live Watchdog mode).
pub fn launch_wa_with_monitor(
    wa_dir: &Path,
    extra_args: &str,
    mode: ProbeMode,
    allow_list: Option<&[String]>,
    load_order: Option<&[String]>,
    watchdog_log: Option<&Path>,
) -> Result<u32, String> {
    let wa_exe = wa_dir.join("WA.exe");
    if !wa_exe.is_file() {
        return Err(format!("WA.exe not found in {}", wa_dir.display()));
    }
    let dll_path = resolve_probe_dll(wa_dir).map_err(|e| e.to_string())?;

    let mut env_overrides = vec![(
        "WKEX_MODE",
        match mode {
            ProbeMode::Probe => "probe".into(),
            ProbeMode::ReplayProbe => "replay_probe".into(),
            ProbeMode::Filter => "filter".into(),
            ProbeMode::Watchdog => "watchdog".into(),
        },
    )];
    if let Some(list) = allow_list {
        env_overrides.push(("WKEX_ALLOW_LIST", list.join(";")));
    }
    if let Some(order) = load_order {
        if !order.is_empty() {
            env_overrides.push(("WKEX_LOAD_ORDER", order.join(";")));
        }
    }
    if let Some(log) = watchdog_log {
        if let Some(p) = log.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        env_overrides.push(("WKEX_WATCHDOG_LOG", log.to_string_lossy().into_owned()));
    }

    let (effective_args, _) = append_nowk_if_wormkitds(wa_dir, extra_args);
    let (hproc, hthread, pid) = spawn_suspended_and_inject(
        &wa_exe,
        wa_dir,
        &effective_args,
        &dll_path,
        &env_overrides,
    )?;

    unsafe {
        ResumeThread(hthread);
        CloseHandle(hthread);
        CloseHandle(hproc);
    }
    Ok(pid)
}

/// Runs a single silent Frontend-Override Diagnosis probe against `WA.exe` (or a mock target exe).
pub fn run_single_probe<F>(
    wa_exe: &Path,
    wa_dir: &Path,
    allow_list: Option<&[String]>,
    isolated_module: Option<&str>,
    quiescence_ms: u64,
    max_wait_ms: u64,
    mut on_status: F,
) -> Result<ProbeReport, String>
where
    F: FnMut(&str),
{
    if !wa_exe.is_file() {
        return Err(format!("Target exe not found: {}", wa_exe.display()));
    }
    let dll_path = resolve_probe_dll(wa_dir).map_err(|e| e.to_string())?;

    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = unsafe { GetCurrentProcessId() };
    let pipe_name = format!(r"\\.\pipe\wkex_probe_{}_{}", pid, seq);
    let pipe_w = to_wide(&pipe_name);

    let pipe_handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            5000,
            ptr::null(),
        )
    };
    if pipe_handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateNamedPipeW failed (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }

    let mut env_overrides = vec![
        ("WKEX_MODE", "probe".to_string()),
        ("WKEX_PIPE", pipe_name.clone()),
        ("WKEX_QUIESCENCE_MS", quiescence_ms.to_string()),
        ("WKEX_MAX_WAIT_MS", max_wait_ms.to_string()),
    ];
    if let Some(list) = allow_list {
        env_overrides.push(("WKEX_ALLOW_LIST", list.join(";")));
        if list.len() > 1 {
            env_overrides.push(("WKEX_LOAD_ORDER", list.join(";")));
        }
    }
    if let Some(iso) = isolated_module {
        env_overrides.push(("WKEX_ISOLATED", iso.to_string()));
    }

    let label = isolated_module.unwrap_or("all enabled modules");
    on_status(&format!("Launching silent frontend-override probe ({})...", label));

    // Spawn pipe reader thread BEFORE injecting so ConnectNamedPipe is ready immediately
    let pipe_raw = pipe_handle as usize;
    let reader_handle = std::thread::spawn(move || {
        let mut events = Vec::new();
        unsafe {
            let connected = ConnectNamedPipe(pipe_raw as HANDLE, ptr::null_mut());
            let err = GetLastError();
            // ERROR_PIPE_CONNECTED (535) means client connected before ConnectNamedPipe
            if connected != 0 || err == 535 {
                let file = std::fs::File::from_raw_handle(pipe_raw as *mut _);
                let reader = BufReader::new(file);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(ev) = serde_json::from_str::<ProbeEvent>(&line) {
                        events.push(ev);
                    }
                }
            } else {
                CloseHandle(pipe_raw as HANDLE);
            }
        }
        events
    });

    let (effective_args, wkds_suppressed) = append_nowk_if_wormkitds(wa_dir, "");
    if wkds_suppressed {
        on_status("WormKitDS (dsound.dll) detected - passing /nowk to isolate probe.");
    }
    let (hproc, hthread, _child_pid) = match spawn_suspended_and_inject(
        wa_exe,
        wa_dir,
        &effective_args,
        &dll_path,
        &env_overrides,
    ) {
        Ok(t) => t,
        Err(e) => {
            // Unblock ConnectNamedPipe on reader thread and join cleanly — zero thread/handle leak!
            unblock_named_pipe(&pipe_name);
            let _ = reader_handle.join();
            return Err(e);
        }
    };

    unsafe {
        ResumeThread(hthread);
        CloseHandle(hthread);
    }

    // Wait for probe WA.exe to exit (capped at max_wait_ms + 5000ms hard safety cap)
    let hard_timeout = Duration::from_millis(max_wait_ms.saturating_add(5000));
    let start = Instant::now();
    let mut timed_out = false;
    loop {
        let wait = unsafe { WaitForSingleObject(hproc, 100) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
        if start.elapsed() >= hard_timeout {
            timed_out = true;
            unsafe {
                TerminateProcess(hproc, 1);
                WaitForSingleObject(hproc, 1000);
            }
            break;
        }
    }

    let mut exit_code: u32 = 0;
    unsafe {
        GetExitCodeProcess(hproc, &mut exit_code);
        CloseHandle(hproc);
    }

    // Ensure reader_handle cannot block forever in ConnectNamedPipe if child exited before connecting.
    unblock_named_pipe(&pipe_name);
    let events = reader_handle.join().unwrap_or_default();

    let mut final_report: Option<ProbeReport> = None;
    let mut loaded_fallback = Vec::new();
    let mut last_loading_mod: Option<String> = None;
    let mut crash_fallback = None;
    let mut override_trigger = None;

    for ev in events {
        match ev {
            ProbeEvent::Status { message, .. } => on_status(&message),
            ProbeEvent::ModuleLoading { name, .. } => {
                on_status(&format!("Loading {}...", name));
                last_loading_mod = Some(name);
            }
            ProbeEvent::ModuleLoaded { module } => {
                on_status(&format!("Loaded {}...", module.name));
                if last_loading_mod
                    .as_deref()
                    .map(|l| l.eq_ignore_ascii_case(&module.name))
                    .unwrap_or(false)
                {
                    last_loading_mod = None;
                }
                loaded_fallback.push(module);
            }
            ProbeEvent::FrontendOverridden { trigger, .. } => {
                on_status(&format!(
                    "Frontend overridden ({}) - waiting for async hooks...",
                    trigger
                ));
                override_trigger = Some(trigger);
            }
            ProbeEvent::Crash { crash } => {
                crash_fallback = Some(crash);
            }
            ProbeEvent::FinalReport { report } => {
                final_report = Some(report);
            }
        }
    }

    if let Some(mut rep) = final_report {
        if timed_out {
            rep.notes.push("Probe hit hard safety timeout and was terminated.".into());
        }
        return Ok(rep);
    }

    // If the probe process died or timed out BEFORE emitting FinalReport, NEVER let it silently
    // report Clean/OK! Always attach a CrashRecord attributed to the loading/isolated module.
    if crash_fallback.is_none() {
        let code = if timed_out {
            0x0000_0102 // WAIT_TIMEOUT (e.g. modal MessageBox or deadlock during probe)
        } else if exit_code != 0 {
            exit_code
        } else {
            0xE000_0001 // Premature probe exit without FinalReport
        };
        let culprit = last_loading_mod
            .clone()
            .or_else(|| isolated_module.map(|s| s.to_string()))
            .unwrap_or_else(|| "WA.exe (probe crashed)".into());
        crash_fallback = Some(wk_common::protocol::CrashRecord {
            exception_code: code,
            exception_addr: 0,
            faulting_module: culprit.clone(),
            faulting_rva: 0,
            last_loading_module: last_loading_mod,
            stack_modules: vec![culprit],
        });
    }

    // Even if probe died before FinalReport, return partial crash/loaded report!
    let mut fallback = ProbeReport {
        isolated_module: isolated_module.map(|s| s.to_string()),
        wa_path: wa_exe.to_string_lossy().into_owned(),
        frontend_overridden: override_trigger.is_some(),
        frontend_trigger: override_trigger,
        duration_ms: start.elapsed().as_millis() as u64,
        loaded_modules: loaded_fallback,
        crash: crash_fallback,
        ..Default::default()
    };
    if exit_code != 0 {
        fallback.notes.push(format!(
            "Probe process exited with code 0x{:08X} before emitting final report.",
            exit_code
        ));
    }
    if timed_out {
        fallback.notes.push("Probe timed out.".into());
    }
    Ok(fallback)
}

/// Runs an in-game replay hook probe:
/// - `fast_forward == true`: launches `WA.exe /playat "<replay.WAgame>" 999 /nointro` so WA runs the
///   full in-game engine + renderer and fast-forwards as fast as possible through the replay.
/// - `fast_forward == false`: launches `WA.exe /getlog "<replay.WAgame>"` headlessly.
pub fn run_replay_probe<F>(
    wa_exe: &Path,
    wa_dir: &Path,
    replay_path: &Path,
    enabled_modules: &[String],
    fast_forward: bool,
    max_wait_ms: u64,
    mut on_status: F,
) -> Result<AnalysisResult, String>
where
    F: FnMut(&str),
{
    if !wa_exe.is_file() {
        return Err(format!("Target exe not found: {}", wa_exe.display()));
    }
    if !replay_path.is_file() {
        return Err(format!("Replay file not found: {}", replay_path.display()));
    }
    let dll_path = resolve_probe_dll(wa_dir).map_err(|e| e.to_string())?;
    let rules = load_rules(wa_dir);
    let wa_ver = detect_wa_version(wa_dir);

    // Skip modules known to be incompatible with this WA version during the live replay probe
    // so they cannot crash or pop modal dialogs and ruin the test for healthy modules.
    let mut probe_modules = Vec::new();
    let mut skipped_old = Vec::new();
    for m in enabled_modules {
        if is_version_incompatible(m, wa_ver) {
            skipped_old.push(m.clone());
        } else {
            probe_modules.push(m.clone());
        }
    }
    if !skipped_old.is_empty() {
        on_status(&format!(
            "Skipping {} version-incompatible module(s) during replay probe: {}",
            skipped_old.len(),
            skipped_old.join(", ")
        ));
    }

    let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = unsafe { GetCurrentProcessId() };
    let pipe_name = format!(r"\\.\pipe\wkex_replay_{}_{}", pid, seq);
    let pipe_w = to_wide(&pipe_name);

    let pipe_handle = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            5000,
            ptr::null(),
        )
    };
    if pipe_handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateNamedPipeW failed (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }

    let replay_log = replay_path.with_extension("log");
    // Remove any stale `<replay>.log` from a previous run so "Game Ends" reflects THIS run
    if !fast_forward {
        let _ = std::fs::remove_file(&replay_log);
    }

    let mut env_overrides = vec![
        ("WKEX_MODE", "replay_probe".to_string()),
        ("WKEX_PIPE", pipe_name.clone()),
        ("WKEX_MAX_WAIT_MS", max_wait_ms.to_string()),
        ("WKEX_ALLOW_LIST", probe_modules.join(";")),
    ];
    if probe_modules.len() > 1 {
        env_overrides.push(("WKEX_LOAD_ORDER", probe_modules.join(";")));
    }
    if !fast_forward {
        env_overrides.push(("WKEX_REPLAY_LOG", replay_log.to_string_lossy().into_owned()));
    }

    let rname = replay_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("replay");
    if fast_forward {
        on_status(&format!(
            "Running fast-forward in-game replay probe (/playat {} 999)...",
            rname
        ));
    } else {
        on_status(&format!(
            "Running headless in-game replay probe (/getlog {})...",
            rname
        ));
    }

    // Stream events live as they arrive on the pipe via a channel so GUI status updates in real time!
    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<ProbeEvent>();
    let pipe_raw = pipe_handle as usize;
    let reader_handle = std::thread::spawn(move || {
        unsafe {
            let connected = ConnectNamedPipe(pipe_raw as HANDLE, ptr::null_mut());
            let err = GetLastError();
            if connected != 0 || err == 535 {
                let file = std::fs::File::from_raw_handle(pipe_raw as *mut _);
                let reader = BufReader::new(file);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(ev) = serde_json::from_str::<ProbeEvent>(&line) {
                        let _ = ev_tx.send(ev);
                    }
                }
            } else {
                CloseHandle(pipe_raw as HANDLE);
            }
        }
    });

    let extra_args = if fast_forward {
        format!("/playat \"{}\" 999 /nointro", replay_path.display())
    } else {
        format!("/getlog \"{}\"", replay_path.display())
    };
    let (effective_args, wkds_suppressed) = append_nowk_if_wormkitds(wa_dir, &extra_args);
    if wkds_suppressed {
        on_status("WormKitDS (dsound.dll) detected - passing /nowk to isolate replay probe.");
    }
    let (hproc, hthread, _child_pid) = match spawn_suspended_and_inject(
        wa_exe,
        wa_dir,
        &effective_args,
        &dll_path,
        &env_overrides,
    ) {
        Ok(t) => t,
        Err(e) => {
            unblock_named_pipe(&pipe_name);
            let _ = reader_handle.join();
            return Err(e);
        }
    };

    unsafe {
        ResumeThread(hthread);
        CloseHandle(hthread);
    }

    let mut final_report: Option<ProbeReport> = None;
    let mut loaded_fallback = Vec::new();
    let mut last_loading_mod: Option<String> = None;
    let mut crash_fallback = None;
    let mut timed_out = false;

    let hard_timeout = Duration::from_millis(max_wait_ms.saturating_add(6000));
    let start = Instant::now();
    loop {
        while let Ok(ev) = ev_rx.try_recv() {
            match ev {
                ProbeEvent::Status { message, .. } => on_status(&message),
                ProbeEvent::ModuleLoading { name, .. } => {
                    last_loading_mod = Some(name);
                }
                ProbeEvent::ModuleLoaded { module } => {
                    on_status(&format!("In-game probe loaded {}...", module.name));
                    if last_loading_mod
                        .as_deref()
                        .map(|l| l.eq_ignore_ascii_case(&module.name))
                        .unwrap_or(false)
                    {
                        last_loading_mod = None;
                    }
                    loaded_fallback.push(module);
                }
                ProbeEvent::Crash { crash } => crash_fallback = Some(crash),
                ProbeEvent::FinalReport { report } => final_report = Some(report),
                _ => {}
            }
        }
        let wait = unsafe { WaitForSingleObject(hproc, 80) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
        if start.elapsed() >= hard_timeout {
            timed_out = true;
            unsafe {
                TerminateProcess(hproc, 1);
                WaitForSingleObject(hproc, 1000);
            }
            break;
        }
    }
    let mut exit_code: u32 = 0;
    unsafe {
        GetExitCodeProcess(hproc, &mut exit_code);
        CloseHandle(hproc);
    }
    unblock_named_pipe(&pipe_name);
    let _ = reader_handle.join();

    while let Ok(ev) = ev_rx.try_recv() {
        match ev {
            ProbeEvent::Status { message, .. } => on_status(&message),
            ProbeEvent::ModuleLoading { name, .. } => last_loading_mod = Some(name),
            ProbeEvent::ModuleLoaded { module } => {
                if last_loading_mod
                    .as_deref()
                    .map(|l| l.eq_ignore_ascii_case(&module.name))
                    .unwrap_or(false)
                {
                    last_loading_mod = None;
                }
                loaded_fallback.push(module);
            }
            ProbeEvent::Crash { crash } => crash_fallback = Some(crash),
            ProbeEvent::FinalReport { report } => final_report = Some(report),
            _ => {}
        }
    }

    let rep = final_report.unwrap_or_else(|| {
        if crash_fallback.is_none() {
            let code = if timed_out {
                0x0000_0102
            } else if exit_code != 0 {
                exit_code
            } else {
                0xE000_0001
            };
            let culprit = last_loading_mod
                .clone()
                .unwrap_or_else(|| "WA.exe (replay probe crashed)".into());
            crash_fallback = Some(wk_common::protocol::CrashRecord {
                exception_code: code,
                exception_addr: 0,
                faulting_module: culprit.clone(),
                faulting_rva: 0,
                last_loading_module: last_loading_mod,
                stack_modules: vec![culprit],
            });
        }
        ProbeReport {
            wa_path: wa_exe.to_string_lossy().into_owned(),
            duration_ms: start.elapsed().as_millis() as u64,
            loaded_modules: loaded_fallback,
            crash: crash_fallback,
            ..Default::default()
        }
    });
    let mut result = analyze_with_version(
        enabled_modules,
        wa_ver,
        &rules,
        Some(&rep),
        &[],
    );
    append_wormkitds_finding(&mut result, detect_wormkitds(wa_dir), wa_ver);
    Ok(result)
}

/// Runs a complete diagnosis (combined probe + optional isolated per-module deep scan)
/// and classifies all conflicts.
pub fn run_full_diagnosis<F>(
    wa_exe: &Path,
    wa_dir: &Path,
    enabled_modules: &[String],
    cfg: &ManagerConfig,
    deep_scan: bool,
    mut on_status: F,
) -> Result<AnalysisResult, String>
where
    F: FnMut(&str),
{
    let rules = load_rules(wa_dir);
    let wa_ver = detect_wa_version(wa_dir);

    // Exclude modules known to be incompatible with this WA.exe version from live probing
    // so they cannot crash or hang the probe; they are still flagged by analyze_with_version.
    let mut probe_modules = Vec::new();
    let mut skipped_old = Vec::new();
    for m in enabled_modules {
        if is_version_incompatible(m, wa_ver) {
            skipped_old.push(m.clone());
        } else {
            probe_modules.push(m.clone());
        }
    }
    if !skipped_old.is_empty() {
        on_status(&format!(
            "Skipping {} version-incompatible module(s) during probe: {}",
            skipped_old.len(),
            skipped_old.join(", ")
        ));
    }

    // 1. Combined probe with all version-compatible enabled modules
    let (comb_q, comb_max) = effective_probe_timings(&probe_modules, cfg, false);
    let combined = run_single_probe(
        wa_exe,
        wa_dir,
        Some(&probe_modules),
        None,
        comb_q,
        comb_max,
        &mut on_status,
    )?;

    // 2. Deep Dev Scan (or auto-isolate if combined crashed!)
    let mut isolated_reports = Vec::new();
    let should_isolate = deep_scan || combined.crash.is_some();
    if should_isolate && probe_modules.len() > 1 {
        for (idx, m) in probe_modules.iter().enumerate() {
            on_status(&format!(
                "Deep scan [{}/{}]: probing {} in isolation...",
                idx + 1,
                probe_modules.len(),
                m
            ));
            let single = [m.clone()];
            let (iso_q, iso_max) = effective_probe_timings(&single, cfg, true);
            if let Ok(rep) = run_single_probe(
                wa_exe,
                wa_dir,
                Some(&single),
                Some(m),
                iso_q,
                iso_max,
                &mut on_status,
            ) {
                isolated_reports.push(rep);
            }
        }
    }

    let mut result = analyze_with_version(
        enabled_modules,
        wa_ver,
        &rules,
        Some(&combined),
        &isolated_reports,
    );
    append_wormkitds_finding(&mut result, detect_wormkitds(wa_dir), wa_ver);
    Ok(result)
}

unsafe fn inject_dll(hproc: HANDLE, dll_path: &Path) -> Result<(), String> {
    let wide = to_wide(&dll_path.to_string_lossy());
    let byte_len = wide.len() * 2;

    let remote_mem = VirtualAllocEx(
        hproc,
        ptr::null(),
        byte_len,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
    );
    if remote_mem.is_null() {
        return Err(format!(
            "VirtualAllocEx failed (Win32 error {})",
            GetLastError()
        ));
    }

    let mut written: usize = 0;
    let ok = WriteProcessMemory(
        hproc,
        remote_mem,
        wide.as_ptr() as *const _,
        byte_len,
        &mut written,
    );
    if ok == 0 {
        VirtualFreeEx(hproc, remote_mem, 0, MEM_RELEASE);
        return Err(format!(
            "WriteProcessMemory failed (Win32 error {})",
            GetLastError()
        ));
    }

    let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
    let load_lib_w = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr())
        .ok_or_else(|| "Could not resolve kernel32!LoadLibraryW".to_string())?;

    let mut tid: u32 = 0;
    let rthread = CreateRemoteThread(
        hproc,
        ptr::null(),
        0,
        Some(core::mem::transmute(load_lib_w)),
        remote_mem,
        0,
        &mut tid,
    );
    if rthread.is_null() {
        VirtualFreeEx(hproc, remote_mem, 0, MEM_RELEASE);
        return Err(format!(
            "CreateRemoteThread(LoadLibraryW) failed (Win32 error {})",
            GetLastError()
        ));
    }

    let wait = WaitForSingleObject(rthread, 10_000);
    let mut remote_hmod: u32 = 0;
    if wait == WAIT_OBJECT_0 {
        GetExitCodeThread(rthread, &mut remote_hmod);
    }
    CloseHandle(rthread);
    VirtualFreeEx(hproc, remote_mem, 0, MEM_RELEASE);

    if wait != WAIT_OBJECT_0 {
        return Err("Timed out waiting for wkProbeMonitor.dll initialization".into());
    }
    if remote_hmod == 0 {
        return Err(format!(
            "Failed to inject {} (remote LoadLibraryW returned NULL)",
            dll_path.display()
        ));
    }
    Ok(())
}

fn spawn_suspended_and_inject(
    exe_path: &Path,
    cwd: &Path,
    extra_args: &str,
    dll_path: &Path,
    env_overrides: &[(&str, String)],
) -> Result<(HANDLE, HANDLE, u32), String> {
    let cmd = if extra_args.trim().is_empty() {
        format!("\"{}\"", exe_path.display())
    } else {
        format!("\"{}\" {}", exe_path.display(), extra_args.trim())
    };
    let mut cmd_w = to_wide(&cmd);
    let cwd_w = to_wide(&cwd.to_string_lossy());
    let env_block = build_env_block(env_overrides);

    unsafe {
        let mut si: STARTUPINFOW = core::mem::zeroed();
        si.cb = core::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = core::mem::zeroed();

        let ok = CreateProcessW(
            ptr::null(),
            cmd_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr() as *const _,
            cwd_w.as_ptr(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(format!(
                "CreateProcessW failed for {} (Win32 error {})",
                exe_path.display(),
                GetLastError()
            ));
        }

        if let Err(e) = inject_dll(pi.hProcess, dll_path) {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return Err(e);
        }

        Ok((pi.hProcess, pi.hThread, pi.dwProcessId))
    }
}

#[allow(dead_code)]
pub fn default_watchdog_log_path(wa_dir: &Path) -> PathBuf {
    wa_dir.join(META_DIR_NAME).join("last_session.jsonl")
}

/// Finds the smallest valid `.WAgame` replay inside `dist\replays\`, `replays\`,
/// `User\Games\WormBench\`, or `User\Games\` so `/getlog` finishes quickly.
pub fn find_sample_replay(wa_dir: &Path) -> Option<PathBuf> {
    let search_roots = [
        wa_dir.join("dist").join("replays"),
        wa_dir.join("replays"),
        wa_dir.join("User").join("Games"),
    ];
    for root in search_roots {
        let mut candidates = Vec::new();
        collect_wagames(&root, 3, &mut candidates);
        candidates.sort_by_key(|(_, sz)| *sz);
        if let Some((path, _)) = candidates.into_iter().next() {
            return Some(path);
        }
    }
    None
}

fn collect_wagames(dir: &Path, depth: usize, out: &mut Vec<(PathBuf, u64)>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("WAgame") {
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    if sz > 128 {
                        out.push((p, sz));
                    }
                }
            }
        } else if p.is_dir() && depth > 0 {
            collect_wagames(&p, depth - 1, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_nowk_arg_handles_empty_existing_and_extra() {
        assert_eq!(append_nowk_arg(""), "/nowk");
        assert_eq!(append_nowk_arg("   "), "/nowk");
        assert_eq!(append_nowk_arg("/nointro"), "/nointro /nowk");
        assert_eq!(append_nowk_arg("/playat \"a.WAgame\" 999 /nointro"), "/playat \"a.WAgame\" 999 /nointro /nowk");
        assert_eq!(append_nowk_arg("/nowk"), "/nowk");
        assert_eq!(append_nowk_arg("/nointro /NOWK"), "/nointro /NOWK");
    }
}
