//! wkProbeMonitor.dll — In-process WormKit hook monitor, in-memory wk*.dll filter,
//! WA frontend-override diagnostic runner, and in-game replay hook monitor.

#![allow(non_snake_case)]

mod hook_x86;
mod snapshot;

use core::ffi::c_void;
use core::ptr;
use hook_x86::{install_detour, NtProtectVirtualMemoryFn};
use snapshot::{snapshot_module, ImageSnapshot};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use wk_common::protocol::{
    ConfigAccessRecord, CrashRecord, IatHookRecord, LoadedModuleRecord, PatchKind, PatchRecord,
    ProbeEvent, ProbeMode, ProbeReport, WinHookRecord, WndProcHookRecord,
};
use wk_common::sha256::to_hex;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetLastError, BOOL, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES,
    HANDLE, HINSTANCE, HMODULE, HWND, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FlushFileBuffers, WriteFile, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, WIN32_FIND_DATAA, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SetUnhandledExceptionFilter, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleA, GetProcAddress,
};
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, Sleep, TerminateProcess, TlsAlloc, TlsGetValue,
    TlsSetValue, TLS_OUT_OF_INDEXES,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{HHOOK, HMENU, HWND_MESSAGE};

extern "system" {
    fn RtlCaptureStackBackTrace(
        frames_to_skip: u32,
        frames_to_capture: u32,
        back_trace: *mut *mut c_void,
        back_trace_hash: *mut u32,
    ) -> u16;
}

// ---------- Original function pointer types ----------
type FindFirstFileAFn = unsafe extern "system" fn(*const u8, *mut WIN32_FIND_DATAA) -> HANDLE;
type FindNextFileAFn = unsafe extern "system" fn(HANDLE, *mut WIN32_FIND_DATAA) -> BOOL;
type FindFirstFileWFn = unsafe extern "system" fn(*const u16, *mut WIN32_FIND_DATAW) -> HANDLE;
type FindNextFileWFn = unsafe extern "system" fn(HANDLE, *mut WIN32_FIND_DATAW) -> BOOL;
type FindCloseFn = unsafe extern "system" fn(HANDLE) -> BOOL;
type LoadLibraryAFn = unsafe extern "system" fn(*const u8) -> HMODULE;
type LoadLibraryWFn = unsafe extern "system" fn(*const u16) -> HMODULE;
type LoadLibraryExAFn = unsafe extern "system" fn(*const u8, HANDLE, u32) -> HMODULE;
type LoadLibraryExWFn = unsafe extern "system" fn(*const u16, HANDLE, u32) -> HMODULE;
type CreateWindowExAFn = unsafe extern "system" fn(
    u32,
    *const u8,
    *const u8,
    u32,
    i32,
    i32,
    i32,
    i32,
    HWND,
    HMENU,
    HINSTANCE,
    *const c_void,
) -> HWND;
type CreateWindowExWFn = unsafe extern "system" fn(
    u32,
    *const u16,
    *const u16,
    u32,
    i32,
    i32,
    i32,
    i32,
    HWND,
    HMENU,
    HINSTANCE,
    *const c_void,
) -> HWND;
type DialogBoxParamAFn = unsafe extern "system" fn(
    HINSTANCE,
    *const u8,
    HWND,
    *const c_void,
    isize,
) -> isize;
type DialogBoxParamWFn = unsafe extern "system" fn(
    HINSTANCE,
    *const u16,
    HWND,
    *const c_void,
    isize,
) -> isize;
type ShowWindowFn = unsafe extern "system" fn(HWND, i32) -> BOOL;
type SetWindowLongAFn = unsafe extern "system" fn(HWND, i32, i32) -> i32;
type SetWindowLongWFn = unsafe extern "system" fn(HWND, i32, i32) -> i32;
type SetWindowsHookExAFn =
    unsafe extern "system" fn(i32, *const c_void, HINSTANCE, u32) -> HHOOK;
type SetWindowsHookExWFn =
    unsafe extern "system" fn(i32, *const c_void, HINSTANCE, u32) -> HHOOK;
type GetPrivateProfileStringAFn =
    unsafe extern "system" fn(*const u8, *const u8, *const u8, *mut u8, u32, *const u8) -> u32;
type GetPrivateProfileStringWFn =
    unsafe extern "system" fn(*const u16, *const u16, *const u16, *mut u16, u32, *const u16) -> u32;
type GetPrivateProfileIntAFn = unsafe extern "system" fn(*const u8, *const u8, i32, *const u8) -> u32;
type CreateFileAFn = unsafe extern "system" fn(
    *const u8,
    u32,
    u32,
    *const c_void,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
type CreateFileWFn = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    *const c_void,
    u32,
    u32,
    HANDLE,
) -> HANDLE;
type ExitProcessFn = unsafe extern "system" fn(u32);
type SetUnhandledExceptionFilterFn =
    unsafe extern "system" fn(Option<unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32>) -> Option<unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32>;

// ---------- Global Trampolines ----------
static mut ORIG_NT_PROTECT: Option<NtProtectVirtualMemoryFn> = None;
static mut ORIG_FIND_FIRST_A: Option<FindFirstFileAFn> = None;
static mut ORIG_FIND_NEXT_A: Option<FindNextFileAFn> = None;
static mut ORIG_FIND_FIRST_W: Option<FindFirstFileWFn> = None;
static mut ORIG_FIND_NEXT_W: Option<FindNextFileWFn> = None;
static mut ORIG_FIND_CLOSE: Option<FindCloseFn> = None;
static mut ORIG_LOAD_LIB_A: Option<LoadLibraryAFn> = None;
static mut ORIG_LOAD_LIB_W: Option<LoadLibraryWFn> = None;
static mut ORIG_LOAD_LIB_EX_A: Option<LoadLibraryExAFn> = None;
static mut ORIG_LOAD_LIB_EX_W: Option<LoadLibraryExWFn> = None;
static mut ORIG_CREATE_WND_A: Option<CreateWindowExAFn> = None;
static mut ORIG_CREATE_WND_W: Option<CreateWindowExWFn> = None;
static mut ORIG_DIALOG_A: Option<DialogBoxParamAFn> = None;
static mut ORIG_DIALOG_W: Option<DialogBoxParamWFn> = None;
static mut ORIG_SHOW_WINDOW: Option<ShowWindowFn> = None;
static mut ORIG_SET_WND_LONG_A: Option<SetWindowLongAFn> = None;
static mut ORIG_SET_WND_LONG_W: Option<SetWindowLongWFn> = None;
static mut ORIG_SET_WIN_HOOK_A: Option<SetWindowsHookExAFn> = None;
static mut ORIG_SET_WIN_HOOK_W: Option<SetWindowsHookExWFn> = None;
static mut ORIG_GET_PROF_STR_A: Option<GetPrivateProfileStringAFn> = None;
static mut ORIG_GET_PROF_STR_W: Option<GetPrivateProfileStringWFn> = None;
static mut ORIG_GET_PROF_INT_A: Option<GetPrivateProfileIntAFn> = None;
static mut ORIG_CREATE_FILE_A: Option<CreateFileAFn> = None;
static mut ORIG_CREATE_FILE_W: Option<CreateFileWFn> = None;
static mut ORIG_EXIT_PROCESS: Option<ExitProcessFn> = None;
static mut ORIG_SET_UEF: Option<SetUnhandledExceptionFilterFn> = None;
static mut CHAINED_APP_UEF: Option<unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32> = None;

// Dynamic Win32 TLS slot (never uses static PE `.tls` `fs:[0x2C]`)
static IN_HOOK_TLS: AtomicU32 = AtomicU32::new(TLS_OUT_OF_INDEXES);

fn ensure_tls_slot() -> u32 {
    let cur = IN_HOOK_TLS.load(Ordering::Acquire);
    if cur != TLS_OUT_OF_INDEXES {
        return cur;
    }
    let slot = unsafe { TlsAlloc() };
    if slot != TLS_OUT_OF_INDEXES {
        let _ = IN_HOOK_TLS.compare_exchange(
            TLS_OUT_OF_INDEXES,
            slot,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
    IN_HOOK_TLS.load(Ordering::Acquire)
}

struct HookGuard {
    slot: u32,
    saved_last_err: u32,
}

impl HookGuard {
    fn enter() -> Option<Self> {
        let slot = IN_HOOK_TLS.load(Ordering::Acquire);
        if slot == TLS_OUT_OF_INDEXES {
            return None;
        }
        unsafe {
            let saved_last_err = GetLastError();
            let v = TlsGetValue(slot);
            if !v.is_null() {
                SetLastError(saved_last_err);
                return None;
            }
            TlsSetValue(slot, 1usize as *const c_void);
            SetLastError(saved_last_err);
            Some(HookGuard {
                slot,
                saved_last_err,
            })
        }
    }
}

impl Drop for HookGuard {
    fn drop(&mut self) {
        unsafe {
            TlsSetValue(self.slot, ptr::null());
            SetLastError(self.saved_last_err);
        }
    }
}

#[derive(Debug, Clone)]
struct PendingWrite {
    tid: u32,
    owner_module: String,
    target_module: String,
    target_base: u32,
    start_addr: u32,
    pre_bytes: Vec<u8>,
    timestamp_ms: u64,
}

#[derive(Debug, Clone)]
struct ByteAttribution {
    owner: String,
    prev_owner: Option<String>,
    timestamp_ms: u64,
}

struct MonitorConfig {
    mode: ProbeMode,
    pipe_name: Option<String>,
    watchdog_log_path: Option<String>,
    replay_log_path: Option<String>,
    isolated_module: Option<String>,
    allow_list: Option<BTreeSet<String>>,
    load_order: Vec<String>,
    quiescence_ms: u64,
    max_wait_ms: u64,
}

struct MonitorState {
    start_instant: Instant,
    cfg: MonitorConfig,
    self_base: u32,
    self_size: u32,
    wa_path: String,
    wa_snap: Option<ImageSnapshot>,
    pipe_handle: usize,
    wk_find_handles: BTreeSet<usize>,
    pending_find_a: BTreeMap<usize, VecDeque<WIN32_FIND_DATAA>>,
    pending_find_w: BTreeMap<usize, VecDeque<WIN32_FIND_DATAW>>,
    loaded_wk: Vec<LoadedModuleRecord>,
    current_loading_module: Option<String>,
    pending_writes: Vec<PendingWrite>,
    byte_map: BTreeMap<(String, u32), ByteAttribution>,
    overwrite_patches: Vec<PatchRecord>,
    /// Incremental IAT hook log capturing multi-module IAT chains & overwrites.
    observed_iat_hooks: Vec<IatHookRecord>,
    /// Latest observed value per IAT RVA (to detect multi-writer IAT updates).
    iat_last_val: BTreeMap<u32, u32>,
    wndproc_hooks: Vec<WndProcHookRecord>,
    win_hooks: Vec<WinHookRecord>,
    config_accesses: Vec<ConfigAccessRecord>,
    config_seen: BTreeSet<(String, String, String)>,
    crash: Option<CrashRecord>,
    notes: Vec<String>,
}

static STATE: OnceLock<Mutex<MonitorState>> = OnceLock::new();
static LAST_ACTIVITY_MS: AtomicU64 = AtomicU64::new(0);
static FRONTEND_OVERRIDE_ACTIVE: AtomicBool = AtomicBool::new(false);
static REPORT_EMITTED: AtomicBool = AtomicBool::new(false);
static SELF_HMODULE: AtomicUsize = AtomicUsize::new(0);
static WK_SCAN_STARTED: AtomicBool = AtomicBool::new(false);
static WK_SCAN_FINISHED: AtomicBool = AtomicBool::new(false);
static USER32_HOOKED: AtomicBool = AtomicBool::new(false);
static TIMER_SPAWNED: AtomicBool = AtomicBool::new(false);
static RAW_PIPE_HANDLE: AtomicUsize = AtomicUsize::new(0);
static PROBE_MODE_CODE: AtomicU32 = AtomicU32::new(0); // 0=Probe, 1=ReplayProbe, 2=Filter, 3=Watchdog
static CRASH_HANDLED: AtomicBool = AtomicBool::new(false);

fn mode_to_code(m: ProbeMode) -> u32 {
    match m {
        ProbeMode::Probe => 0,
        ProbeMode::ReplayProbe => 1,
        ProbeMode::Filter => 2,
        ProbeMode::Watchdog => 3,
    }
}

/// Validates that `[addr, addr+len)` is committed, readable memory without `PAGE_NOACCESS` / `PAGE_GUARD`.
unsafe fn is_readable_range(addr: u32, len: usize) -> bool {
    if addr == 0 || len == 0 {
        return false;
    }
    let mut cur = addr as usize;
    let end = cur.saturating_add(len);
    while cur < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
        let q = VirtualQuery(
            cur as *const c_void,
            &mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if q == 0 {
            return false;
        }
        if mbi.State != MEM_COMMIT {
            return false;
        }
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 {
            return false;
        }
        let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        if region_end <= cur {
            return false;
        }
        cur = region_end;
    }
    true
}

fn ranges_overlap_u32(a: u32, alen: u32, b: u32, blen: u32) -> bool {
    let ae = a.saturating_add(alen.max(1));
    let be = b.saturating_add(blen.max(1));
    a < be && b < ae
}

impl MonitorState {
    fn elapsed_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    fn touch_activity(&self) {
        LAST_ACTIVITY_MS.store(self.elapsed_ms(), Ordering::SeqCst);
    }

    fn send_event(&mut self, ev: &ProbeEvent) {
        let Ok(mut line) = serde_json::to_string(ev) else {
            return;
        };
        line.push('\n');

        if self.pipe_handle != 0 && self.pipe_handle != INVALID_HANDLE_VALUE as usize {
            let mut written: u32 = 0;
            unsafe {
                WriteFile(
                    self.pipe_handle as HANDLE,
                    line.as_ptr(),
                    line.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                );
                FlushFileBuffers(self.pipe_handle as HANDLE);
            }
        }

        if let Some(log_path) = &self.cfg.watchdog_log_path {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }

    fn resolve_wk_by_addr(&self, addr: u32) -> Option<String> {
        for m in &self.loaded_wk {
            if addr >= m.base && addr < m.base.saturating_add(m.size) {
                return Some(m.name.clone());
            }
        }
        None
    }

    fn is_addr_in_self(&self, addr: u32) -> bool {
        addr >= self.self_base && addr < self.self_base.saturating_add(self.self_size)
    }

    fn is_addr_in_wa(&self, addr: u32) -> bool {
        if let Some(s) = &self.wa_snap {
            addr >= s.base && addr < s.base.saturating_add(s.image_size)
        } else {
            false
        }
    }

    fn attribute_caller(&self) -> Option<String> {
        let mut frames: [*mut c_void; 20] = [ptr::null_mut(); 20];
        let n = unsafe { RtlCaptureStackBackTrace(1, 20, frames.as_mut_ptr(), ptr::null_mut()) };
        for &f in &frames[..n as usize] {
            let addr = f as u32;
            if self.is_addr_in_self(addr) {
                continue;
            }
            if let Some(wk) = self.resolve_wk_by_addr(addr) {
                return Some(wk);
            }
        }
        self.current_loading_module.clone()
    }

    fn is_caller_from_wk_module(&self) -> bool {
        let mut frames: [*mut c_void; 16] = [ptr::null_mut(); 16];
        let n = unsafe { RtlCaptureStackBackTrace(1, 16, frames.as_mut_ptr(), ptr::null_mut()) };
        for &f in &frames[..n as usize] {
            let addr = f as u32;
            if self.is_addr_in_self(addr) {
                continue;
            }
            if self.resolve_wk_by_addr(addr).is_some() {
                return true;
            }
            if self.is_addr_in_wa(addr) {
                return false;
            }
        }
        false
    }

    /// Flushes selected `PendingWrite` entries (either all on finalization, or only those
    /// matching `filter_tid` / overlapping `overlap_range`) so we NEVER prematurely pop
    /// another thread's active in-flight write!
    unsafe fn flush_pending_writes_matching(
        &mut self,
        flush_all: bool,
        only_tid: Option<u32>,
        overlap_range: Option<(u32, u32)>,
    ) {
        let existing = std::mem::take(&mut self.pending_writes);
        let mut keep = Vec::new();
        let mut to_flush = Vec::new();

        for pw in existing {
            let matched = flush_all
                || only_tid.map(|t| pw.tid == t).unwrap_or(false)
                || overlap_range
                    .map(|(oa, olen)| {
                        ranges_overlap_u32(pw.start_addr, pw.pre_bytes.len() as u32, oa, olen)
                    })
                    .unwrap_or(false);
            if matched {
                to_flush.push(pw);
            } else {
                keep.push(pw);
            }
        }
        self.pending_writes = keep;

        for pw in to_flush {
            let len = pw.pre_bytes.len();
            if len == 0 || !is_readable_range(pw.start_addr, len) {
                continue;
            }
            let ptr = pw.start_addr as *const u8;
            let mut cur = vec![0u8; len];
            ptr::copy_nonoverlapping(ptr, cur.as_mut_ptr(), len);

            // Check if this write modified any WA.exe IAT slot (captures multi-writer IAT chains!)
            if let Some(snap) = &self.wa_snap {
                if pw.target_module.eq_ignore_ascii_case(&snap.module_name) {
                    let write_rva_start = pw.start_addr.saturating_sub(pw.target_base);
                    let write_rva_end = write_rva_start.saturating_add(len as u32);
                    for entry in &snap.iat_entries {
                        if entry.iat_rva >= write_rva_start
                            && entry.iat_rva.saturating_add(4) <= write_rva_end
                        {
                            let off = (entry.iat_rva - write_rva_start) as usize;
                            let new_val = u32::from_le_bytes([
                                cur[off],
                                cur[off + 1],
                                cur[off + 2],
                                cur[off + 3],
                            ]);
                            let prev_val = self
                                .iat_last_val
                                .get(&entry.iat_rva)
                                .copied()
                                .unwrap_or(entry.orig_addr);
                            if new_val != prev_val && new_val != 0 {
                                self.iat_last_val.insert(entry.iat_rva, new_val);
                                let hook_mod = self
                                    .resolve_wk_by_addr(new_val)
                                    .unwrap_or_else(|| format!("0x{:08X}", new_val));
                                self.observed_iat_hooks.push(IatHookRecord {
                                    owner_module: pw.owner_module.clone(),
                                    target_module: snap.module_name.clone(),
                                    import_dll: entry.import_dll.clone(),
                                    import_name: entry.import_name.clone(),
                                    iat_rva: entry.iat_rva,
                                    orig_addr: prev_val,
                                    new_addr: new_val,
                                    hook_module: hook_mod,
                                });
                            }
                        }
                    }
                }
            }

            // Scan changed runs and widen E9/E8 displacement edits to full 5-byte instructions
            let mut i = 0usize;
            while i < len {
                if cur[i] == pw.pre_bytes[i] {
                    i += 1;
                    continue;
                }
                let mut run_start = i;
                while i < len && cur[i] != pw.pre_bytes[i] {
                    i += 1;
                }
                let mut run_end = i;

                // Widen 1..=4 byte displacement edits right after an identical E9/E8 opcode
                // (e.g. MinHook chaining E9 onto another module's E9 at the same function entry)
                if run_end - run_start <= 4 {
                    for back in 1..=2usize {
                        if run_start >= back {
                            let op_idx = run_start - back;
                            let op = cur[op_idx];
                            if (op == 0xE9 || op == 0xE8)
                                && pw.pre_bytes[op_idx] == op
                                && op_idx + 5 <= len
                                && run_end <= op_idx + 5
                            {
                                run_start = op_idx;
                                run_end = op_idx + 5;
                                i = i.max(run_end);
                                break;
                            }
                        }
                    }
                }
                // Also if a new E9/E8 detour starts at run_start and an interior rel32 byte matched,
                // keep the full 5-byte instruction together!
                if run_start + 5 <= len
                    && (cur[run_start] == 0xE9 || cur[run_start] == 0xE8)
                    && (run_end - run_start) < 5
                {
                    run_end = run_start + 5;
                    i = i.max(run_end);
                }

                let run_len = run_end - run_start;
                let rva = (pw.start_addr + run_start as u32).saturating_sub(pw.target_base);

                let mut prev_owner_found: Option<String> = None;
                for off in 0..run_len {
                    let key = (pw.target_module.clone(), rva + off as u32);
                    if let Some(prev) = self.byte_map.get(&key) {
                        if !prev.owner.eq_ignore_ascii_case(&pw.owner_module) {
                            prev_owner_found = Some(prev.owner.clone());
                        }
                    }
                    let existing_prev = self.byte_map.get(&key).cloned();
                    self.byte_map.insert(
                        key,
                        ByteAttribution {
                            owner: pw.owner_module.clone(),
                            prev_owner: existing_prev.as_ref().map(|e| e.owner.clone()),
                            timestamp_ms: pw.timestamp_ms,
                        },
                    );
                }

                if let Some(prev_own) = prev_owner_found {
                    let orig_slice = self.lookup_wa_orig_bytes(rva, run_len);
                    let new_slice = &cur[run_start..run_start + run_len];
                    let prev_slice = &pw.pre_bytes[run_start..run_start + run_len];
                    let kind = classify_patch(&pw.target_module, new_slice, true);
                    let jump_target_module =
                        resolve_jump_target(self, pw.start_addr + run_start as u32, new_slice);
                    self.overwrite_patches.push(PatchRecord {
                        owner_module: pw.owner_module.clone(),
                        target_module: pw.target_module.clone(),
                        rva,
                        address: pw.start_addr + run_start as u32,
                        length: run_len as u32,
                        orig_hex: to_hex(&orig_slice),
                        new_hex: to_hex(new_slice),
                        prev_hex: Some(to_hex(prev_slice)),
                        prev_owner: Some(prev_own),
                        kind,
                        jump_target_module,
                        timestamp_ms: pw.timestamp_ms,
                    });
                }
            }
        }
    }

    fn lookup_wa_orig_bytes(&self, rva: u32, len: usize) -> Vec<u8> {
        if let Some(snap) = &self.wa_snap {
            for sec in &snap.sections {
                if rva >= sec.rva && (rva - sec.rva) as usize + len <= sec.orig_bytes.len() {
                    let start = (rva - sec.rva) as usize;
                    return sec.orig_bytes[start..start + len].to_vec();
                }
            }
        }
        vec![0u8; len]
    }

    unsafe fn build_final_report(
        &mut self,
        frontend_overridden: bool,
        trigger: Option<String>,
    ) -> ProbeReport {
        self.flush_pending_writes_matching(true, None, None);

        let mut patches = Vec::new();
        let mut iat_hooks = self.observed_iat_hooks.clone();

        // Start with explicit overwrite collision records so multi-writer overwrites are never lost
        patches.extend(self.overwrite_patches.clone());

        if let Some(snap) = self.wa_snap.clone() {
            let base_ptr = snap.base as *const u8;

            for sec in &snap.sections {
                let len = sec.orig_bytes.len();
                let cur_ptr = base_ptr.add(sec.rva as usize);
                if !is_readable_range(snap.base + sec.rva, len) {
                    continue;
                }

                let mut i = 0usize;
                while i < len {
                    if *cur_ptr.add(i) == sec.orig_bytes[i] {
                        i += 1;
                        continue;
                    }
                    let start = i;
                    let start_rva = sec.rva + start as u32;
                    let start_owner = self
                        .byte_map
                        .get(&(snap.module_name.clone(), start_rva))
                        .map(|a| a.owner.clone());

                    // Advance while bytes differ AND belong to the same owner (prevents merging
                    // adjacent patches by different modules or merging a 5-byte chained E9 with
                    // a previous module's trailing 2-byte NOP padding!)
                    let mut end = start + 1;
                    while end < len {
                        let rva_e = sec.rva + end as u32;
                        let cur_b = *cur_ptr.add(end);
                        let orig_b = sec.orig_bytes[end];
                        let owner_e = self
                            .byte_map
                            .get(&(snap.module_name.clone(), rva_e))
                            .map(|a| a.owner.as_str());

                        // Keep 5-byte E9/E8 detours or 6-byte 68..C3 / FF25 detours intact even if
                        // an interior rel32 byte happens to match original WA bytes!
                        let in_detour_body = sec.is_exec && {
                            let b0 = *cur_ptr.add(start);
                            let dist = end - start;
                            ((b0 == 0xE9 || b0 == 0xE8) && dist < 5)
                                || (b0 == 0x68
                                    && start + 5 < len
                                    && *cur_ptr.add(start + 5) == 0xC3
                                    && dist < 6)
                                || (b0 == 0xFF
                                    && start + 5 < len
                                    && (*cur_ptr.add(start + 1) == 0x25
                                        || *cur_ptr.add(start + 1) == 0x15)
                                    && dist < 6)
                        };

                        let same_owner = match (&start_owner, owner_e) {
                            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                            (None, None) => true,
                            _ => in_detour_body,
                        };
                        if !same_owner {
                            break;
                        }
                        if cur_b == orig_b && !in_detour_body {
                            break;
                        }
                        end += 1;
                    }

                    i = end;
                    let run_len = end - start;
                    let rva = start_rva;
                    let addr = snap.base + rva;

                    let orig_slice = &sec.orig_bytes[start..end];
                    let mut new_slice = vec![0u8; run_len];
                    ptr::copy_nonoverlapping(cur_ptr.add(start), new_slice.as_mut_ptr(), run_len);

                    let jump_target_module = resolve_jump_target(self, addr, &new_slice);

                    // True majority-vote owner across all attributed bytes in this run
                    let mut counts: BTreeMap<String, (usize, Option<String>, u64)> =
                        BTreeMap::new();
                    for off in 0..run_len {
                        if let Some(attr) =
                            self.byte_map.get(&(snap.module_name.clone(), rva + off as u32))
                        {
                            let entry = counts
                                .entry(attr.owner.clone())
                                .or_insert((0, attr.prev_owner.clone(), attr.timestamp_ms));
                            entry.0 += 1;
                            if entry.1.is_none() {
                                entry.1 = attr.prev_owner.clone();
                            }
                        }
                    }

                    let (mut owner, prev_owner, ts) = counts
                        .into_iter()
                        .max_by_key(|(_, (cnt, _, _))| *cnt)
                        .map(|(own, (_, prev, t))| (own, prev, t))
                        .unwrap_or_else(|| (String::from("<unknown>"), None, 0));

                    if owner == "<unknown>" {
                        if let Some(jm) = &jump_target_module {
                            owner = jm.clone();
                        }
                    }

                    // Deduplicate against overwrite_patches when the same owner already recorded
                    // an identical or covering patch at this RVA.
                    let already_in = patches.iter().any(|p| {
                        p.owner_module.eq_ignore_ascii_case(&owner)
                            && p.target_module.eq_ignore_ascii_case(&snap.module_name)
                            && p.rva == rva
                            && p.length == run_len as u32
                    });
                    if !already_in {
                        let kind = classify_patch(&snap.module_name, &new_slice, sec.is_exec);
                        patches.push(PatchRecord {
                            owner_module: owner,
                            target_module: snap.module_name.clone(),
                            rva,
                            address: addr,
                            length: run_len as u32,
                            orig_hex: to_hex(orig_slice),
                            new_hex: to_hex(&new_slice),
                            prev_hex: None,
                            prev_owner,
                            kind,
                            jump_target_module,
                            timestamp_ms: ts,
                        });
                    }
                }
            }

            // Final sweep of WA.exe IAT entries for any IAT modification missed by VirtualProtect
            for entry in &snap.iat_entries {
                if !is_readable_range(snap.base + entry.iat_rva, 4) {
                    continue;
                }
                let cur_addr =
                    ptr::read_unaligned(base_ptr.add(entry.iat_rva as usize) as *const u32);
                if cur_addr != entry.orig_addr && cur_addr != 0 {
                    let already = iat_hooks
                        .iter()
                        .any(|h| h.iat_rva == entry.iat_rva && h.new_addr == cur_addr);
                    if !already {
                        let hook_mod = self
                            .resolve_wk_by_addr(cur_addr)
                            .unwrap_or_else(|| format!("0x{:08X}", cur_addr));
                        let owner = self
                            .byte_map
                            .get(&(snap.module_name.clone(), entry.iat_rva))
                            .map(|a| a.owner.clone())
                            .unwrap_or_else(|| hook_mod.clone());
                        iat_hooks.push(IatHookRecord {
                            owner_module: owner,
                            target_module: snap.module_name.clone(),
                            import_dll: entry.import_dll.clone(),
                            import_name: entry.import_name.clone(),
                            iat_rva: entry.iat_rva,
                            orig_addr: entry.orig_addr,
                            new_addr: cur_addr,
                            hook_module: hook_mod,
                        });
                    }
                }
            }
        }

        ProbeReport {
            isolated_module: self.cfg.isolated_module.clone(),
            wa_path: self.wa_path.clone(),
            wa_base: self.wa_snap.as_ref().map(|s| s.base).unwrap_or(0),
            frontend_overridden,
            frontend_trigger: trigger,
            duration_ms: self.elapsed_ms(),
            loaded_modules: self.loaded_wk.clone(),
            patches,
            iat_hooks,
            wndproc_hooks: self.wndproc_hooks.clone(),
            win_hooks: self.win_hooks.clone(),
            config_accesses: self.config_accesses.clone(),
            crash: self.crash.clone(),
            notes: self.notes.clone(),
        }
    }
}

fn classify_patch(_target: &str, new_bytes: &[u8], is_exec: bool) -> PatchKind {
    if !is_exec {
        return PatchKind::DataOrVtablePatch;
    }
    if new_bytes.len() >= 5 && (new_bytes[0] == 0xE9 || new_bytes[0] == 0xE8) {
        return PatchKind::DetourJumpOrCall;
    }
    if new_bytes.len() >= 6 && new_bytes[0] == 0x68 && new_bytes[5] == 0xC3 {
        return PatchKind::DetourJumpOrCall;
    }
    if new_bytes.len() >= 6
        && new_bytes[0] == 0xFF
        && (new_bytes[1] == 0x25 || new_bytes[1] == 0x15)
    {
        return PatchKind::DetourJumpOrCall;
    }
    PatchKind::InlineCodePatch
}

fn resolve_jump_target(state: &MonitorState, addr: u32, bytes: &[u8]) -> Option<String> {
    if bytes.len() >= 5 && (bytes[0] == 0xE9 || bytes[0] == 0xE8) {
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let dst = addr.wrapping_add(5).wrapping_add(rel as u32);
        return state.resolve_wk_by_addr(dst);
    }
    if bytes.len() >= 6 && bytes[0] == 0x68 && bytes[5] == 0xC3 {
        let dst = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        return state.resolve_wk_by_addr(dst);
    }
    None
}

// ---------- Lazy Background Safety/Heartbeat Thread (NEVER spawned in DllMain!) ----------
fn ensure_safety_timer_spawned() {
    if TIMER_SPAWNED.swap(true, Ordering::SeqCst) {
        return;
    }
    let Some(m) = STATE.get() else {
        return;
    };
    let (mode, max_wait_ms, replay_log_path) = {
        let Ok(st) = m.try_lock() else {
            TIMER_SPAWNED.store(false, Ordering::SeqCst);
            return;
        };
        (
            st.cfg.mode,
            st.cfg.max_wait_ms,
            st.cfg.replay_log_path.clone(),
        )
    };

    if mode != ProbeMode::Probe && mode != ProbeMode::ReplayProbe {
        return;
    }

    let _ = std::thread::spawn(move || {
        let mut waited = 0u64;
        let step = 500u64;
        let mut game_ended_at: Option<u64> = None;

        while waited < max_wait_ms {
            unsafe { Sleep(step as u32) };
            waited += step;
            if REPORT_EMITTED.load(Ordering::SeqCst) {
                return;
            }

            if mode == ProbeMode::ReplayProbe {
                // 1. Check if WA's `/getlog` wrote "Game Ends"
                if game_ended_at.is_none() {
                    if let Some(lp) = &replay_log_path {
                        if let Ok(bytes) = std::fs::read(lp) {
                            if bytes.windows(9).any(|w| w == b"Game Ends") {
                                game_ended_at = Some(waited);
                            }
                        }
                    }
                } else if let Some(done_ms) = game_ended_at {
                    if waited.saturating_sub(done_ms) >= 1500 {
                        unsafe {
                            emit_final_report_once(false, Some("ReplayCompleted".into()));
                            TerminateProcess(GetCurrentProcess(), 0);
                        }
                        return;
                    }
                }

                // 2. For `/getlog` on very long replays: if modules loaded & patches have been
                //    completely quiet for 7s (after at least 4s of playback), finish early cleanly.
                if replay_log_path.is_some() && WK_SCAN_FINISHED.load(Ordering::SeqCst) && waited >= 4000 {
                    let last = LAST_ACTIVITY_MS.load(Ordering::SeqCst);
                    if waited.saturating_sub(last) >= 7000 {
                        unsafe {
                            emit_final_report_once(false, Some("ReplayHooksQuiesced".into()));
                            TerminateProcess(GetCurrentProcess(), 0);
                        }
                        return;
                    }
                }

                // 3. Stream 1-second heartbeat to GUI (never pops other threads' PendingWrites!)
                if waited % 1000 == 0 {
                    if let Some(m) = STATE.get() {
                        if let Ok(mut st) = m.try_lock() {
                            let _g = HookGuard::enter();
                            let mods = st.loaded_wk.len();
                            let bytes_touched = st.byte_map.len();
                            let el = st.elapsed_ms();
                            st.send_event(&ProbeEvent::Status {
                                message: format!(
                                    "In-game replay running ({:.0}s / {:.0}s) - {} module(s), {} patched byte(s) tracked...",
                                    waited as f64 / 1000.0,
                                    max_wait_ms as f64 / 1000.0,
                                    mods,
                                    bytes_touched
                                ),
                                elapsed_ms: el,
                            });
                        }
                    }
                }
            }
        }

        if !REPORT_EMITTED.load(Ordering::SeqCst) {
            let tag = if mode == ProbeMode::ReplayProbe {
                "ReplayTimerWindow"
            } else {
                "ProbeSafetyTimer"
            };
            unsafe {
                emit_final_report_once(mode == ProbeMode::Probe, Some(tag.into()));
                TerminateProcess(GetCurrentProcess(), 0);
            }
        }
    });
}

// ---------- Frontend-Override Diagnosis Runner ----------
unsafe fn run_frontend_override_and_exit(trigger: &str) -> ! {
    if FRONTEND_OVERRIDE_ACTIVE.swap(true, Ordering::SeqCst) {
        loop {
            Sleep(500);
        }
    }

    let (quiescence_ms, max_wait_ms, override_start) = {
        let mut st = STATE.get().unwrap().lock().unwrap();
        let el = st.elapsed_ms();
        st.send_event(&ProbeEvent::FrontendOverridden {
            trigger: trigger.to_string(),
            elapsed_ms: el,
        });
        st.touch_activity();
        (st.cfg.quiescence_ms, st.cfg.max_wait_ms, el)
    };

    // Wait for async worker threads (such as wkLua.dll's signature/hook thread) to finish
    // without popping their in-flight PendingWrites prematurely!
    let min_hold_ms = 400u64;
    loop {
        Sleep(50);
        let now = STATE
            .get()
            .and_then(|m| m.try_lock().ok())
            .map(|st| st.elapsed_ms())
            .unwrap_or(max_wait_ms);
        let last = LAST_ACTIVITY_MS.load(Ordering::SeqCst);
        let since_override = now.saturating_sub(override_start);
        let quiet_for = now.saturating_sub(last);

        if since_override >= min_hold_ms && quiet_for >= quiescence_ms {
            break;
        }
        if now >= max_wait_ms {
            if let Some(m) = STATE.get() {
                if let Ok(mut st) = m.lock() {
                    st.notes.push(format!(
                        "Reached max probe wait ({} ms) while waiting for async hook quiescence.",
                        max_wait_ms
                    ));
                }
            }
            break;
        }
    }

    emit_final_report_once(true, Some(trigger.to_string()));
    TerminateProcess(GetCurrentProcess(), 0);
    loop {
        Sleep(1000);
    }
}

unsafe fn emit_final_report_once(frontend_overridden: bool, trigger: Option<String>) {
    if REPORT_EMITTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _g = HookGuard::enter();
    if let Some(m) = STATE.get() {
        if let Ok(mut st) = m.lock() {
            let report = st.build_final_report(frontend_overridden, trigger);
            st.send_event(&ProbeEvent::FinalReport { report });
            if st.pipe_handle != 0 && st.pipe_handle != INVALID_HANDLE_VALUE as usize {
                CloseHandle(st.pipe_handle as HANDLE);
                st.pipe_handle = 0;
                RAW_PIPE_HANDLE.store(0, Ordering::SeqCst);
            }
        }
    }
}

// ---------- Hook Implementations ----------

unsafe extern "system" fn hook_nt_protect(
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    let orig = ORIG_NT_PROTECT.unwrap();
    let is_self_proc =
        process_handle as isize == -1 || process_handle == GetCurrentProcess();

    let writable = matches!(
        new_protect & 0xFF,
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
    );

    if is_self_proc && !base_address.is_null() && !region_size.is_null() {
        if let Some(_g) = HookGuard::enter() {
            if let Some(m) = STATE.get() {
                if let Ok(mut st) = m.lock() {
                    let req_addr = (*base_address) as u32;
                    let req_size = (*region_size).min(256 * 1024);
                    let tid = GetCurrentThreadId();

                    if !writable {
                        // Thread is restoring protection — flush THIS thread's pending writes!
                        if !st.pending_writes.is_empty() {
                            st.flush_pending_writes_matching(false, Some(tid), None);
                        }
                    } else if req_size > 0 && st.is_addr_in_wa(req_addr) {
                        // Flush any earlier pending write overlapping this range BEFORE the new writer modifies it!
                        if !st.pending_writes.is_empty() {
                            st.flush_pending_writes_matching(
                                false,
                                None,
                                Some((req_addr, req_size as u32)),
                            );
                        }

                        if let Some(owner) = st.attribute_caller() {
                            if let Some(snap) = &st.wa_snap {
                                let clamped_end = req_addr
                                    .saturating_add(req_size as u32)
                                    .min(snap.base.saturating_add(snap.image_size));
                                let clamped_len = clamped_end.saturating_sub(req_addr) as usize;
                                // Validate pages are committed & readable before copying pre_bytes!
                                if clamped_len > 0 && is_readable_range(req_addr, clamped_len) {
                                    let mut pre = vec![0u8; clamped_len];
                                    ptr::copy_nonoverlapping(
                                        req_addr as *const u8,
                                        pre.as_mut_ptr(),
                                        clamped_len,
                                    );
                                    let ts = st.elapsed_ms();
                                    let target_mod = snap.module_name.clone();
                                    let target_base = snap.base;
                                    st.pending_writes.push(PendingWrite {
                                        tid,
                                        owner_module: owner,
                                        target_module: target_mod,
                                        target_base,
                                        start_addr: req_addr,
                                        pre_bytes: pre,
                                        timestamp_ms: ts,
                                    });
                                    st.touch_activity();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    orig(process_handle, base_address, region_size, new_protect, old_protect)
}

fn is_wk_dll_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("wk") && lower.ends_with(".dll")
}

/// Only matches actual WormKit search patterns (basename starts with `wk` and ends with `.dll`),
/// preventing false matches on parent directories like `C:\Users\wk_dev\foo.dll`.
fn is_wk_pattern_str(pat: &str) -> bool {
    let basename = pat
        .rsplit(|c| c == '\\' || c == '/')
        .next()
        .unwrap_or(pat)
        .to_ascii_lowercase();
    basename.starts_with("wk") && basename.ends_with(".dll")
}

fn should_allow_wk_name(st: &MonitorState, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "wkprobemonitor.dll" {
        return false;
    }
    if !is_wk_dll_name(&lower) {
        return true;
    }
    if let Some(allow) = &st.cfg.allow_list {
        allow.contains(&lower)
    } else {
        true
    }
}

unsafe fn cstr_a(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut v = Vec::new();
    for i in 0..512 {
        let b = *p.add(i);
        if b == 0 {
            break;
        }
        v.push(b);
    }
    String::from_utf8_lossy(&v).into_owned()
}

unsafe fn cstr_w(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut v = Vec::new();
    for i in 0..512 {
        let ch = *p.add(i);
        if ch == 0 {
            break;
        }
        v.push(ch);
    }
    OsString::from_wide(&v).to_string_lossy().into_owned()
}

fn load_order_rank(load_order: &[String], lower_name: &str) -> usize {
    load_order
        .iter()
        .position(|o| o == lower_name)
        .unwrap_or(usize::MAX)
}

unsafe extern "system" fn hook_find_first_a(
    pattern: *const u8,
    data: *mut WIN32_FIND_DATAA,
) -> HANDLE {
    ensure_safety_timer_spawned();
    let orig = ORIG_FIND_FIRST_A.unwrap();
    let h = orig(pattern, data);
    if h == INVALID_HANDLE_VALUE || data.is_null() {
        // Even if FindFirstFileA found 0 wk*.dll files on disk, mark WK scan finished!
        let pat_str = cstr_a(pattern);
        if is_wk_pattern_str(&pat_str) {
            WK_SCAN_STARTED.store(true, Ordering::SeqCst);
            WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
        }
        return h;
    }

    let Some(_g) = HookGuard::enter() else {
        return h;
    };
    let pat_str = cstr_a(pattern);
    if !is_wk_pattern_str(&pat_str) {
        return h;
    }

    let Some(m) = STATE.get() else {
        return h;
    };
    let Ok(mut st) = m.lock() else {
        return h;
    };
    WK_SCAN_STARTED.store(true, Ordering::SeqCst);
    st.wk_find_handles.insert(h as usize);

    let Some(orig_next) = ORIG_FIND_NEXT_A else {
        return h;
    };

    // Custom load order: drain all matching entries, filter, sort by load_order, and buffer them.
    if !st.cfg.load_order.is_empty() {
        let mut collected: Vec<(usize, String, WIN32_FIND_DATAA)> = Vec::new();
        loop {
            let name = cstr_a((*data).cFileName.as_ptr() as *const u8);
            if should_allow_wk_name(&st, &name) {
                let lower = name.to_ascii_lowercase();
                let rank = load_order_rank(&st.cfg.load_order, &lower);
                collected.push((rank, lower, ptr::read(data)));
            }
            if orig_next(h, data) == 0 {
                break;
            }
        }
        if collected.is_empty() {
            st.wk_find_handles.remove(&(h as usize));
            WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
            if let Some(fc) = ORIG_FIND_CLOSE {
                fc(h);
            } else {
                FindClose(h);
            }
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut queue: VecDeque<WIN32_FIND_DATAA> =
            collected.into_iter().map(|(_, _, entry)| entry).collect();
        if let Some(first) = queue.pop_front() {
            ptr::write(data, first);
        }
        st.pending_find_a.insert(h as usize, queue);
        return h;
    }

    loop {
        let name = cstr_a((*data).cFileName.as_ptr() as *const u8);
        if should_allow_wk_name(&st, &name) {
            return h;
        }
        if orig_next(h, data) == 0 {
            st.wk_find_handles.remove(&(h as usize));
            // All matching wk*.dll entries were filtered out -> WK scan is finished!
            WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
            if let Some(fc) = ORIG_FIND_CLOSE {
                fc(h);
            } else {
                FindClose(h);
            }
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }
}

unsafe extern "system" fn hook_find_next_a(h: HANDLE, data: *mut WIN32_FIND_DATAA) -> BOOL {
    if !data.is_null() {
        if let Some(_g) = HookGuard::enter() {
            if let Some(m) = STATE.get() {
                if let Ok(mut st) = m.lock() {
                    if let Some(queue) = st.pending_find_a.get_mut(&(h as usize)) {
                        if let Some(next) = queue.pop_front() {
                            ptr::write(data, next);
                            return 1;
                        } else {
                            st.pending_find_a.remove(&(h as usize));
                            SetLastError(ERROR_NO_MORE_FILES);
                            return 0;
                        }
                    }
                }
            }
        }
    }

    let orig = ORIG_FIND_NEXT_A.unwrap();
    let ok = orig(h, data);
    if ok == 0 || data.is_null() {
        return ok;
    }

    let Some(_g) = HookGuard::enter() else {
        return ok;
    };
    let Some(m) = STATE.get() else {
        return ok;
    };
    let Ok(st) = m.lock() else {
        return ok;
    };
    if !st.wk_find_handles.contains(&(h as usize)) {
        return ok;
    }

    loop {
        let name = cstr_a((*data).cFileName.as_ptr() as *const u8);
        if should_allow_wk_name(&st, &name) {
            return 1;
        }
        if orig(h, data) == 0 {
            SetLastError(ERROR_NO_MORE_FILES);
            return 0;
        }
    }
}

unsafe extern "system" fn hook_find_first_w(
    pattern: *const u16,
    data: *mut WIN32_FIND_DATAW,
) -> HANDLE {
    ensure_safety_timer_spawned();
    let orig = ORIG_FIND_FIRST_W.unwrap();
    let h = orig(pattern, data);
    if h == INVALID_HANDLE_VALUE || data.is_null() {
        let pat_str = cstr_w(pattern);
        if is_wk_pattern_str(&pat_str) {
            WK_SCAN_STARTED.store(true, Ordering::SeqCst);
            WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
        }
        return h;
    }
    let Some(_g) = HookGuard::enter() else {
        return h;
    };
    let pat_str = cstr_w(pattern);
    if !is_wk_pattern_str(&pat_str) {
        return h;
    }
    let Some(m) = STATE.get() else {
        return h;
    };
    let Ok(mut st) = m.lock() else {
        return h;
    };
    WK_SCAN_STARTED.store(true, Ordering::SeqCst);
    st.wk_find_handles.insert(h as usize);

    let Some(orig_next) = ORIG_FIND_NEXT_W else {
        return h;
    };

    if !st.cfg.load_order.is_empty() {
        let mut collected: Vec<(usize, String, WIN32_FIND_DATAW)> = Vec::new();
        loop {
            let name = cstr_w((*data).cFileName.as_ptr());
            if should_allow_wk_name(&st, &name) {
                let lower = name.to_ascii_lowercase();
                let rank = load_order_rank(&st.cfg.load_order, &lower);
                collected.push((rank, lower, ptr::read(data)));
            }
            if orig_next(h, data) == 0 {
                break;
            }
        }
        if collected.is_empty() {
            st.wk_find_handles.remove(&(h as usize));
            WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
            if let Some(fc) = ORIG_FIND_CLOSE {
                fc(h);
            } else {
                FindClose(h);
            }
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut queue: VecDeque<WIN32_FIND_DATAW> =
            collected.into_iter().map(|(_, _, entry)| entry).collect();
        if let Some(first) = queue.pop_front() {
            ptr::write(data, first);
        }
        st.pending_find_w.insert(h as usize, queue);
        return h;
    }

    loop {
        let name = cstr_w((*data).cFileName.as_ptr());
        if should_allow_wk_name(&st, &name) {
            return h;
        }
        if orig_next(h, data) == 0 {
            st.wk_find_handles.remove(&(h as usize));
            WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
            if let Some(fc) = ORIG_FIND_CLOSE {
                fc(h);
            } else {
                FindClose(h);
            }
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }
}

unsafe extern "system" fn hook_find_next_w(h: HANDLE, data: *mut WIN32_FIND_DATAW) -> BOOL {
    if !data.is_null() {
        if let Some(_g) = HookGuard::enter() {
            if let Some(m) = STATE.get() {
                if let Ok(mut st) = m.lock() {
                    if let Some(queue) = st.pending_find_w.get_mut(&(h as usize)) {
                        if let Some(next) = queue.pop_front() {
                            ptr::write(data, next);
                            return 1;
                        } else {
                            st.pending_find_w.remove(&(h as usize));
                            SetLastError(ERROR_NO_MORE_FILES);
                            return 0;
                        }
                    }
                }
            }
        }
    }

    let orig = ORIG_FIND_NEXT_W.unwrap();
    let ok = orig(h, data);
    if ok == 0 || data.is_null() {
        return ok;
    }
    let Some(_g) = HookGuard::enter() else {
        return ok;
    };
    let Some(m) = STATE.get() else {
        return ok;
    };
    let Ok(st) = m.lock() else {
        return ok;
    };
    if !st.wk_find_handles.contains(&(h as usize)) {
        return ok;
    }
    loop {
        let name = cstr_w((*data).cFileName.as_ptr());
        if should_allow_wk_name(&st, &name) {
            return 1;
        }
        if orig(h, data) == 0 {
            SetLastError(ERROR_NO_MORE_FILES);
            return 0;
        }
    }
}

unsafe extern "system" fn hook_find_close(h: HANDLE) -> BOOL {
    if let Some(_g) = HookGuard::enter() {
        if let Some(m) = STATE.get() {
            // Blocking lock so WK_SCAN_FINISHED is NEVER silently dropped under contention!
            if let Ok(mut st) = m.lock() {
                st.pending_find_a.remove(&(h as usize));
                st.pending_find_w.remove(&(h as usize));
                if st.wk_find_handles.remove(&(h as usize)) {
                    WK_SCAN_FINISHED.store(true, Ordering::SeqCst);
                }
            }
        }
    }
    ORIG_FIND_CLOSE.unwrap()(h)
}

unsafe fn pe_image_size(base: *const u8) -> u32 {
    if base.is_null() || *base != b'M' || *base.add(1) != b'Z' {
        return 0x10000;
    }
    let pe_off = ptr::read_unaligned(base.add(0x3C) as *const u32) as usize;
    let opt = base.add(pe_off + 24);
    ptr::read_unaligned(opt.add(56) as *const u32)
}

unsafe fn record_module_load_pre(path_str: &str) -> Option<String> {
    ensure_safety_timer_spawned();
    let fname = std::path::Path::new(path_str)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path_str);
    if !is_wk_dll_name(fname) || fname.eq_ignore_ascii_case("wkProbeMonitor.dll") {
        return None;
    }
    let Some(_g) = HookGuard::enter() else {
        return None;
    };
    if let Some(m) = STATE.get() {
        if let Ok(mut st) = m.lock() {
            st.current_loading_module = Some(fname.to_string());
            let el = st.elapsed_ms();
            st.send_event(&ProbeEvent::ModuleLoading {
                name: fname.to_string(),
                elapsed_ms: el,
            });
            st.touch_activity();
            return Some(fname.to_string());
        }
    }
    None
}

unsafe fn record_module_load_post(path_str: &str, fname: Option<String>, hmod: HMODULE) {
    // Lazily hook user32.dll if it wasn't loaded yet during DllMain!
    if !USER32_HOOKED.load(Ordering::Acquire) && path_str.to_ascii_lowercase().contains("user32") {
        let mode = match PROBE_MODE_CODE.load(Ordering::Acquire) {
            0 => ProbeMode::Probe,
            1 => ProbeMode::ReplayProbe,
            2 => ProbeMode::Filter,
            _ => ProbeMode::Watchdog,
        };
        try_install_user32_hooks(mode, ORIG_NT_PROTECT);
    }

    let Some(name) = fname else {
        return;
    };
    let load_err = if hmod.is_null() {
        GetLastError()
    } else {
        0
    };
    let Some(_g) = HookGuard::enter() else {
        return;
    };
    if let Some(m) = STATE.get() {
        if let Ok(mut st) = m.lock() {
            let tid = GetCurrentThreadId();
            st.flush_pending_writes_matching(false, Some(tid), None);
            st.current_loading_module = None;
            if hmod.is_null() {
                // LoadLibrary failed (e.g. ERROR_NOACCESS=998 when DllMain threw 0xC0000005 and
                // ntdll!LdrpCallInitRoutine caught it, or ERROR_DLL_INIT_FAILED=1114, or missing dep 126).
                if load_err == 998 || load_err == 1114 {
                    let exc_code = if load_err == 998 { 0xC000_0005 } else { 0xC000_0142 };
                    let crash = CrashRecord {
                        exception_code: exc_code,
                        exception_addr: 0,
                        faulting_module: name.clone(),
                        faulting_rva: 0,
                        last_loading_module: Some(name.clone()),
                        stack_modules: vec![name.clone()],
                    };
                    st.crash = Some(crash.clone());
                    st.send_event(&ProbeEvent::Crash { crash });
                } else {
                    st.notes.push(format!(
                        "LoadLibrary failed for {} (Win32 error {})",
                        name, load_err
                    ));
                }
                st.touch_activity();
                return;
            }
            if !hmod.is_null() {
                let base = hmod as u32;
                let size = pe_image_size(hmod as *const u8);
                let already = st.loaded_wk.iter().any(|x| x.base == base);
                if !already {
                    let mut buf = [0u16; 512];
                    let n = GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) as usize;
                    let full_path = if n > 0 {
                        OsString::from_wide(&buf[..n]).to_string_lossy().into_owned()
                    } else {
                        name.clone()
                    };
                    let rec = LoadedModuleRecord {
                        name: name.clone(),
                        path: full_path,
                        base,
                        size,
                        load_order: st.loaded_wk.len() + 1,
                        timestamp_ms: st.elapsed_ms(),
                    };
                    st.loaded_wk.push(rec.clone());
                    st.send_event(&ProbeEvent::ModuleLoaded { module: rec });
                }
                st.touch_activity();
            }
        }
    }
}

unsafe extern "system" fn hook_load_lib_a(name: *const u8) -> HMODULE {
    let s = cstr_a(name);
    let wk = record_module_load_pre(&s);
    let h = ORIG_LOAD_LIB_A.unwrap()(name);
    record_module_load_post(&s, wk, h);
    h
}

unsafe extern "system" fn hook_load_lib_w(name: *const u16) -> HMODULE {
    let s = cstr_w(name);
    let wk = record_module_load_pre(&s);
    let h = ORIG_LOAD_LIB_W.unwrap()(name);
    record_module_load_post(&s, wk, h);
    h
}

unsafe extern "system" fn hook_load_lib_ex_a(name: *const u8, f: HANDLE, flags: u32) -> HMODULE {
    let s = cstr_a(name);
    let wk = record_module_load_pre(&s);
    let h = ORIG_LOAD_LIB_EX_A.unwrap()(name, f, flags);
    record_module_load_post(&s, wk, h);
    h
}

unsafe extern "system" fn hook_load_lib_ex_w(name: *const u16, f: HANDLE, flags: u32) -> HMODULE {
    let s = cstr_w(name);
    let wk = record_module_load_pre(&s);
    let h = ORIG_LOAD_LIB_EX_W.unwrap()(name, f, flags);
    record_module_load_post(&s, wk, h);
    h
}

// ---------- Frontend-Override Hooks (Probe Mode) ----------

fn should_override_frontend(style: u32, hwnd_parent: HWND, is_dialog: bool) -> bool {
    if hwnd_parent == HWND_MESSAGE {
        return false;
    }
    if !WK_SCAN_FINISHED.load(Ordering::SeqCst) {
        return false;
    }
    if !is_dialog && (style & 0x1000_0000) == 0 {
        return false;
    }
    let Some(_g) = HookGuard::enter() else {
        return false;
    };
    let Some(m) = STATE.get() else {
        return false;
    };
    let Ok(st) = m.try_lock() else {
        return false;
    };
    if st.cfg.mode != ProbeMode::Probe {
        return false;
    }
    !st.is_caller_from_wk_module()
}

unsafe extern "system" fn hook_create_wnd_a(
    ex_style: u32,
    class_name: *const u8,
    window_name: *const u8,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: HWND,
    menu: HMENU,
    inst: HINSTANCE,
    param: *const c_void,
) -> HWND {
    ensure_safety_timer_spawned();
    if should_override_frontend(style, parent, false) {
        run_frontend_override_and_exit("CreateWindowExA");
    }
    ORIG_CREATE_WND_A.unwrap()(
        ex_style,
        class_name,
        window_name,
        style,
        x,
        y,
        w,
        h,
        parent,
        menu,
        inst,
        param,
    )
}

unsafe extern "system" fn hook_create_wnd_w(
    ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: HWND,
    menu: HMENU,
    inst: HINSTANCE,
    param: *const c_void,
) -> HWND {
    ensure_safety_timer_spawned();
    if should_override_frontend(style, parent, false) {
        run_frontend_override_and_exit("CreateWindowExW");
    }
    ORIG_CREATE_WND_W.unwrap()(
        ex_style,
        class_name,
        window_name,
        style,
        x,
        y,
        w,
        h,
        parent,
        menu,
        inst,
        param,
    )
}

unsafe extern "system" fn hook_dialog_a(
    inst: HINSTANCE,
    tmpl: *const u8,
    parent: HWND,
    dlg_proc: *const c_void,
    init_param: isize,
) -> isize {
    ensure_safety_timer_spawned();
    if should_override_frontend(0, parent, true) {
        run_frontend_override_and_exit("DialogBoxParamA");
    }
    ORIG_DIALOG_A.unwrap()(inst, tmpl, parent, dlg_proc, init_param)
}

unsafe extern "system" fn hook_dialog_w(
    inst: HINSTANCE,
    tmpl: *const u16,
    parent: HWND,
    dlg_proc: *const c_void,
    init_param: isize,
) -> isize {
    ensure_safety_timer_spawned();
    if should_override_frontend(0, parent, true) {
        run_frontend_override_and_exit("DialogBoxParamW");
    }
    ORIG_DIALOG_W.unwrap()(inst, tmpl, parent, dlg_proc, init_param)
}

unsafe extern "system" fn hook_show_window(hwnd: HWND, cmd_show: i32) -> BOOL {
    if PROBE_MODE_CODE.load(Ordering::Acquire) == 0
        && cmd_show != 0
        && should_override_frontend(0x1000_0000, ptr::null_mut(), false)
    {
        run_frontend_override_and_exit("ShowWindow");
    }
    ORIG_SHOW_WINDOW.unwrap()(hwnd, cmd_show)
}

// ---------- WndProc, SetWindowsHookEx, INI/File Tracking ----------

unsafe extern "system" fn hook_set_wnd_long_a(hwnd: HWND, idx: i32, new_val: i32) -> i32 {
    let prev = ORIG_SET_WND_LONG_A.unwrap()(hwnd, idx, new_val);
    if idx == -4 {
        if let Some(_g) = HookGuard::enter() {
            if let Some(m) = STATE.get() {
                if let Ok(mut st) = m.try_lock() {
                    if let Some(owner) = st.attribute_caller() {
                        let ts = st.elapsed_ms();
                        st.wndproc_hooks.push(WndProcHookRecord {
                            owner_module: owner,
                            hwnd: hwnd as u32,
                            prev_proc: prev as u32,
                            new_proc: new_val as u32,
                            timestamp_ms: ts,
                        });
                    }
                }
            }
        }
    }
    prev
}

unsafe extern "system" fn hook_set_wnd_long_w(hwnd: HWND, idx: i32, new_val: i32) -> i32 {
    let prev = ORIG_SET_WND_LONG_W.unwrap()(hwnd, idx, new_val);
    if idx == -4 {
        if let Some(_g) = HookGuard::enter() {
            if let Some(m) = STATE.get() {
                if let Ok(mut st) = m.try_lock() {
                    if let Some(owner) = st.attribute_caller() {
                        let ts = st.elapsed_ms();
                        st.wndproc_hooks.push(WndProcHookRecord {
                            owner_module: owner,
                            hwnd: hwnd as u32,
                            prev_proc: prev as u32,
                            new_proc: new_val as u32,
                            timestamp_ms: ts,
                        });
                    }
                }
            }
        }
    }
    prev
}

unsafe extern "system" fn hook_set_win_hook_a(
    id: i32,
    proc_fn: *const c_void,
    inst: HINSTANCE,
    tid: u32,
) -> HHOOK {
    if let Some(_g) = HookGuard::enter() {
        if let Some(m) = STATE.get() {
            if let Ok(mut st) = m.try_lock() {
                if let Some(owner) = st.attribute_caller() {
                    let ts = st.elapsed_ms();
                    st.win_hooks.push(WinHookRecord {
                        owner_module: owner,
                        hook_id: id,
                        proc_addr: proc_fn as u32,
                        timestamp_ms: ts,
                    });
                }
            }
        }
    }
    ORIG_SET_WIN_HOOK_A.unwrap()(id, proc_fn, inst, tid)
}

unsafe extern "system" fn hook_set_win_hook_w(
    id: i32,
    proc_fn: *const c_void,
    inst: HINSTANCE,
    tid: u32,
) -> HHOOK {
    if let Some(_g) = HookGuard::enter() {
        if let Some(m) = STATE.get() {
            if let Ok(mut st) = m.try_lock() {
                if let Some(owner) = st.attribute_caller() {
                    let ts = st.elapsed_ms();
                    st.win_hooks.push(WinHookRecord {
                        owner_module: owner,
                        hook_id: id,
                        proc_addr: proc_fn as u32,
                        timestamp_ms: ts,
                    });
                }
            }
        }
    }
    ORIG_SET_WIN_HOOK_W.unwrap()(id, proc_fn, inst, tid)
}

fn record_config_access(kind: &str, path: &str) {
    let lower = path.to_ascii_lowercase();
    if !(lower.ends_with(".ini")
        || lower.ends_with(".cfg")
        || lower.ends_with(".toml")
        || lower.ends_with(".json"))
    {
        return;
    }
    let Some(_g) = HookGuard::enter() else {
        return;
    };
    if let Some(m) = STATE.get() {
        if let Ok(mut st) = m.try_lock() {
            if let Some(owner) = st.attribute_caller() {
                let key = (owner.to_ascii_lowercase(), kind.to_string(), lower);
                if st.config_seen.insert(key) {
                    st.config_accesses.push(ConfigAccessRecord {
                        owner_module: owner,
                        kind: kind.to_string(),
                        target: path.to_string(),
                    });
                }
            }
        }
    }
}

unsafe extern "system" fn hook_get_prof_str_a(
    app: *const u8,
    key: *const u8,
    def: *const u8,
    buf: *mut u8,
    sz: u32,
    file: *const u8,
) -> u32 {
    let f = cstr_a(file);
    if !f.is_empty() {
        record_config_access("ini", &f);
    }
    ORIG_GET_PROF_STR_A.unwrap()(app, key, def, buf, sz, file)
}

unsafe extern "system" fn hook_get_prof_str_w(
    app: *const u16,
    key: *const u16,
    def: *const u16,
    buf: *mut u16,
    sz: u32,
    file: *const u16,
) -> u32 {
    let f = cstr_w(file);
    if !f.is_empty() {
        record_config_access("ini", &f);
    }
    ORIG_GET_PROF_STR_W.unwrap()(app, key, def, buf, sz, file)
}

unsafe extern "system" fn hook_get_prof_int_a(
    app: *const u8,
    key: *const u8,
    def: i32,
    file: *const u8,
) -> u32 {
    let f = cstr_a(file);
    if !f.is_empty() {
        record_config_access("ini", &f);
    }
    ORIG_GET_PROF_INT_A.unwrap()(app, key, def, file)
}

unsafe extern "system" fn hook_create_file_a(
    name: *const u8,
    access: u32,
    share: u32,
    sec: *const c_void,
    disp: u32,
    flags: u32,
    tmpl: HANDLE,
) -> HANDLE {
    let f = cstr_a(name);
    if !f.is_empty() {
        record_config_access("file", &f);
    }
    ORIG_CREATE_FILE_A.unwrap()(name, access, share, sec, disp, flags, tmpl)
}

unsafe extern "system" fn hook_create_file_w(
    name: *const u16,
    access: u32,
    share: u32,
    sec: *const c_void,
    disp: u32,
    flags: u32,
    tmpl: HANDLE,
) -> HANDLE {
    let f = cstr_w(name);
    if !f.is_empty() {
        record_config_access("file", &f);
    }
    ORIG_CREATE_FILE_W.unwrap()(name, access, share, sec, disp, flags, tmpl)
}

unsafe extern "system" fn hook_exit_process(code: u32) {
    let mode_code = PROBE_MODE_CODE.load(Ordering::Acquire);
    if mode_code == 0 && !REPORT_EMITTED.load(Ordering::SeqCst) {
        if !FRONTEND_OVERRIDE_ACTIVE.load(Ordering::SeqCst) {
            run_frontend_override_and_exit("ExitProcess");
        } else {
            emit_final_report_once(true, Some("ExitProcess".into()));
        }
    } else if mode_code == 1 && !REPORT_EMITTED.load(Ordering::SeqCst) {
        emit_final_report_once(false, Some("ReplayExitProcess".into()));
    }
    ORIG_EXIT_PROCESS.unwrap()(code);
}

// ---------- Unhandled Exception Handlers (NO first-chance VEH, NO 32MB diff on crashed stack!) ----------

/// Minimal stack-safe crash reporter called ONLY for genuinely unhandled exceptions
/// (via `SetUnhandledExceptionFilter` and `AddVectoredContinueHandler`, never first-chance VEH!).
unsafe fn report_unhandled_crash(info: *mut EXCEPTION_POINTERS) {
    if info.is_null() || (*info).ExceptionRecord.is_null() {
        return;
    }
    let rec = &*(*info).ExceptionRecord;
    let code = rec.ExceptionCode as u32;
    let is_fatal = matches!(
        code,
        0xC0000005 // ACCESS_VIOLATION
            | 0xC000001D // ILLEGAL_INSTRUCTION
            | 0xC0000094 // INT_DIVIDE_BY_ZERO
            | 0xC00000FD // STACK_OVERFLOW
            | 0xC0000096 // PRIV_INSTRUCTION
            | 0xC0000409 // STACK_BUFFER_OVERRUN
    );
    if !is_fatal || CRASH_HANDLED.swap(true, Ordering::SeqCst) {
        return;
    }

    let _g = HookGuard::enter();
    let addr = rec.ExceptionAddress as u32;
    let mode_code = PROBE_MODE_CODE.load(Ordering::Acquire);
    let is_probe_or_replay = mode_code == 0 || mode_code == 1;

    // On STACK_OVERFLOW (0xC00000FD), avoid Rust heap allocations completely and emit a
    // fixed-buffer JSON line straight to RAW_PIPE_HANDLE!
    if code == 0xC00000FD {
        write_stack_safe_crash(code, addr);
        if is_probe_or_replay {
            TerminateProcess(GetCurrentProcess(), code);
        }
        return;
    }

    let mut sent = false;
    if let Some(m) = STATE.get() {
        if let Ok(mut st) = m.try_lock() {
            let mut faulting_module = String::from("<unknown>");
            let mut faulting_rva = addr;
            if let Some(wk) = st.resolve_wk_by_addr(addr) {
                if let Some(entry) = st.loaded_wk.iter().find(|x| x.name == wk) {
                    faulting_rva = addr.saturating_sub(entry.base);
                }
                faulting_module = wk;
            } else if let Some(snap) = &st.wa_snap {
                if addr >= snap.base && addr < snap.base.saturating_add(snap.image_size) {
                    faulting_module = snap.module_name.clone();
                    faulting_rva = addr.saturating_sub(snap.base);
                }
            }
            if faulting_module == "<unknown>" {
                if let Some(cur) = &st.current_loading_module {
                    faulting_module = cur.clone();
                }
            }

            let mut stack_modules = Vec::new();
            let mut frames: [*mut c_void; 12] = [ptr::null_mut(); 12];
            let n = RtlCaptureStackBackTrace(0, 12, frames.as_mut_ptr(), ptr::null_mut());
            for &f in &frames[..n as usize] {
                let fa = f as u32;
                if let Some(wk) = st.resolve_wk_by_addr(fa) {
                    if !stack_modules.contains(&wk) {
                        stack_modules.push(wk);
                    }
                }
            }

            let crash = CrashRecord {
                exception_code: code,
                exception_addr: addr,
                faulting_module,
                faulting_rva,
                last_loading_module: st.current_loading_module.clone(),
                stack_modules,
            };
            st.crash = Some(crash.clone());
            // Emit lightweight Crash event only (do NOT run 32 MB build_final_report on crashed thread!)
            st.send_event(&ProbeEvent::Crash { crash });
            sent = true;
            if is_probe_or_replay {
                if st.pipe_handle != 0 && st.pipe_handle != INVALID_HANDLE_VALUE as usize {
                    CloseHandle(st.pipe_handle as HANDLE);
                    st.pipe_handle = 0;
                    RAW_PIPE_HANDLE.store(0, Ordering::SeqCst);
                }
            }
        }
    }

    if !sent {
        write_stack_safe_crash(code, addr);
    }

    if is_probe_or_replay {
        TerminateProcess(GetCurrentProcess(), code);
    }
}

/// Allocation-free crash writer using a fixed 256-byte stack buffer (safe even on STACK_OVERFLOW
/// or heap-lock crashes).
unsafe fn write_stack_safe_crash(code: u32, addr: u32) {
    let ph = RAW_PIPE_HANDLE.load(Ordering::SeqCst);
    if ph == 0 || ph == INVALID_HANDLE_VALUE as usize {
        return;
    }
    let mut buf = [0u8; 256];
    let mut pos = 0usize;
    let push = |buf: &mut [u8; 256], pos: &mut usize, s: &[u8]| {
        let avail = buf.len().saturating_sub(*pos);
        let n = s.len().min(avail);
        buf[*pos..*pos + n].copy_from_slice(&s[..n]);
        *pos += n;
    };
    let push_u32_dec = |buf: &mut [u8; 256], pos: &mut usize, mut v: u32| {
        let mut tmp = [0u8; 10];
        let mut idx = 10usize;
        if v == 0 {
            idx -= 1;
            tmp[idx] = b'0';
        } else {
            while v > 0 {
                idx -= 1;
                tmp[idx] = b'0' + (v % 10) as u8;
                v /= 10;
            }
        }
        let slice = &tmp[idx..10];
        let avail = buf.len().saturating_sub(*pos);
        let n = slice.len().min(avail);
        buf[*pos..*pos + n].copy_from_slice(&slice[..n]);
        *pos += n;
    };

    push(&mut buf, &mut pos, br#"{"type":"Crash","crash":{"exception_code":"#);
    push_u32_dec(&mut buf, &mut pos, code);
    push(&mut buf, &mut pos, br#","exception_addr":"#);
    push_u32_dec(&mut buf, &mut pos, addr);
    push(&mut buf, &mut pos, br#","faulting_module":"<unknown>","faulting_rva":"#);
    push_u32_dec(&mut buf, &mut pos, addr);
    push(&mut buf, &mut pos, br#","last_loading_module":null,"stack_modules":[]}}"#);
    push(&mut buf, &mut pos, b"\n");

    let mut written = 0u32;
    WriteFile(ph as HANDLE, buf.as_ptr(), pos as u32, &mut written, ptr::null_mut());
    FlushFileBuffers(ph as HANDLE);
}

unsafe extern "system" fn unhandled_exc_filter(info: *const EXCEPTION_POINTERS) -> i32 {
    report_unhandled_crash(info as *mut EXCEPTION_POINTERS);
    if let Some(app_uef) = CHAINED_APP_UEF {
        return app_uef(info);
    }
    0 // EXCEPTION_CONTINUE_SEARCH
}

/// Intercepts `SetUnhandledExceptionFilter` in Probe/ReplayProbe mode so WA.exe or CRT
/// cannot overwrite our unhandled crash reporter, while still chaining their filter!
unsafe extern "system" fn hook_set_uef(
    filter: Option<unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32>,
) -> Option<unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32> {
    let prev = CHAINED_APP_UEF;
    CHAINED_APP_UEF = filter;
    prev
}

// ---------- Initialization & Hook Installation ----------

fn read_config_from_env() -> MonitorConfig {
    let mode = match std::env::var("WKEX_MODE")
        .unwrap_or_else(|_| "probe".into())
        .to_ascii_lowercase()
        .as_str()
    {
        "replay_probe" | "replay" => ProbeMode::ReplayProbe,
        "filter" => ProbeMode::Filter,
        "watchdog" => ProbeMode::Watchdog,
        _ => ProbeMode::Probe,
    };
    let pipe_name = std::env::var("WKEX_PIPE").ok().filter(|s| !s.is_empty());
    let watchdog_log_path = std::env::var("WKEX_WATCHDOG_LOG")
        .ok()
        .filter(|s| !s.is_empty());
    let replay_log_path = std::env::var("WKEX_REPLAY_LOG")
        .ok()
        .filter(|s| !s.is_empty());
    let isolated_module = std::env::var("WKEX_ISOLATED")
        .ok()
        .filter(|s| !s.is_empty());
    let allow_list = std::env::var("WKEX_ALLOW_LIST").ok().map(|s| {
        s.split(';')
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect::<BTreeSet<String>>()
    });
    let load_order = std::env::var("WKEX_LOAD_ORDER")
        .ok()
        .map(|s| {
            s.split(';')
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    let quiescence_ms = std::env::var("WKEX_QUIESCENCE_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1100);
    let max_wait_ms = std::env::var("WKEX_MAX_WAIT_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8000);

    MonitorConfig {
        mode,
        pipe_name,
        watchdog_log_path,
        replay_log_path,
        isolated_module,
        allow_list,
        load_order,
        quiescence_ms,
        max_wait_ms,
    }
}

/// Non-sleeping single attempt inside DllMain (parent already called CreateNamedPipeW!).
unsafe fn open_pipe_client_nowait(pipe_name: &str) -> HANDLE {
    let mut wide: Vec<u16> = pipe_name.encode_utf16().collect();
    wide.push(0);
    CreateFileW(
        wide.as_ptr(),
        FILE_GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        ptr::null(),
        OPEN_EXISTING,
        0,
        ptr::null_mut(),
    )
}

unsafe fn hook_export<T: Copy>(
    dll: &[u8],
    func: &[u8],
    detour: *const u8,
    out_slot: *mut Option<T>,
    raw_nt: Option<NtProtectVirtualMemoryFn>,
) -> bool {
    let hmod = GetModuleHandleA(dll.as_ptr());
    if hmod.is_null() {
        return false;
    }
    let Some(addr) = GetProcAddress(hmod, func.as_ptr()) else {
        return false;
    };
    install_detour(addr as *mut u8, detour, out_slot, raw_nt)
}

unsafe fn try_install_user32_hooks(mode: ProbeMode, raw_nt: Option<NtProtectVirtualMemoryFn>) {
    if GetModuleHandleA(b"user32.dll\0".as_ptr()).is_null() {
        return;
    }
    if USER32_HOOKED.swap(true, Ordering::SeqCst) {
        return;
    }
    hook_export(b"user32.dll\0", b"SetWindowLongA\0", hook_set_wnd_long_a as *const u8, ptr::addr_of_mut!(ORIG_SET_WND_LONG_A), raw_nt);
    hook_export(b"user32.dll\0", b"SetWindowLongW\0", hook_set_wnd_long_w as *const u8, ptr::addr_of_mut!(ORIG_SET_WND_LONG_W), raw_nt);
    hook_export(b"user32.dll\0", b"SetWindowsHookExA\0", hook_set_win_hook_a as *const u8, ptr::addr_of_mut!(ORIG_SET_WIN_HOOK_A), raw_nt);
    hook_export(b"user32.dll\0", b"SetWindowsHookExW\0", hook_set_win_hook_w as *const u8, ptr::addr_of_mut!(ORIG_SET_WIN_HOOK_W), raw_nt);

    if mode == ProbeMode::Probe {
        hook_export(b"user32.dll\0", b"CreateWindowExA\0", hook_create_wnd_a as *const u8, ptr::addr_of_mut!(ORIG_CREATE_WND_A), raw_nt);
        hook_export(b"user32.dll\0", b"CreateWindowExW\0", hook_create_wnd_w as *const u8, ptr::addr_of_mut!(ORIG_CREATE_WND_W), raw_nt);
        hook_export(b"user32.dll\0", b"DialogBoxParamA\0", hook_dialog_a as *const u8, ptr::addr_of_mut!(ORIG_DIALOG_A), raw_nt);
        hook_export(b"user32.dll\0", b"DialogBoxParamW\0", hook_dialog_w as *const u8, ptr::addr_of_mut!(ORIG_DIALOG_W), raw_nt);
        hook_export(b"user32.dll\0", b"ShowWindow\0", hook_show_window as *const u8, ptr::addr_of_mut!(ORIG_SHOW_WINDOW), raw_nt);
    }
}

unsafe fn install_all_hooks(mode: ProbeMode) {
    // 1. Hook ntdll!NtProtectVirtualMemory FIRST so we capture its raw trampoline
    hook_export(
        b"ntdll.dll\0",
        b"NtProtectVirtualMemory\0",
        hook_nt_protect as *const u8,
        ptr::addr_of_mut!(ORIG_NT_PROTECT),
        None,
    );
    let raw_nt = ORIG_NT_PROTECT;

    // 2. Kernel32 loader & file discovery hooks (only hook FindFirst if FindNext succeeded!)
    if hook_export(b"kernel32.dll\0", b"FindNextFileA\0", hook_find_next_a as *const u8, ptr::addr_of_mut!(ORIG_FIND_NEXT_A), raw_nt) {
        hook_export(b"kernel32.dll\0", b"FindFirstFileA\0", hook_find_first_a as *const u8, ptr::addr_of_mut!(ORIG_FIND_FIRST_A), raw_nt);
    }
    if hook_export(b"kernel32.dll\0", b"FindNextFileW\0", hook_find_next_w as *const u8, ptr::addr_of_mut!(ORIG_FIND_NEXT_W), raw_nt) {
        hook_export(b"kernel32.dll\0", b"FindFirstFileW\0", hook_find_first_w as *const u8, ptr::addr_of_mut!(ORIG_FIND_FIRST_W), raw_nt);
    }
    hook_export(b"kernel32.dll\0", b"FindClose\0", hook_find_close as *const u8, ptr::addr_of_mut!(ORIG_FIND_CLOSE), raw_nt);
    hook_export(b"kernel32.dll\0", b"LoadLibraryA\0", hook_load_lib_a as *const u8, ptr::addr_of_mut!(ORIG_LOAD_LIB_A), raw_nt);
    hook_export(b"kernel32.dll\0", b"LoadLibraryW\0", hook_load_lib_w as *const u8, ptr::addr_of_mut!(ORIG_LOAD_LIB_W), raw_nt);
    hook_export(b"kernel32.dll\0", b"LoadLibraryExA\0", hook_load_lib_ex_a as *const u8, ptr::addr_of_mut!(ORIG_LOAD_LIB_EX_A), raw_nt);
    hook_export(b"kernel32.dll\0", b"LoadLibraryExW\0", hook_load_lib_ex_w as *const u8, ptr::addr_of_mut!(ORIG_LOAD_LIB_EX_W), raw_nt);

    // 3. INI / Config access hooks
    hook_export(b"kernel32.dll\0", b"GetPrivateProfileStringA\0", hook_get_prof_str_a as *const u8, ptr::addr_of_mut!(ORIG_GET_PROF_STR_A), raw_nt);
    hook_export(b"kernel32.dll\0", b"GetPrivateProfileStringW\0", hook_get_prof_str_w as *const u8, ptr::addr_of_mut!(ORIG_GET_PROF_STR_W), raw_nt);
    hook_export(b"kernel32.dll\0", b"GetPrivateProfileIntA\0", hook_get_prof_int_a as *const u8, ptr::addr_of_mut!(ORIG_GET_PROF_INT_A), raw_nt);
    hook_export(b"kernel32.dll\0", b"CreateFileA\0", hook_create_file_a as *const u8, ptr::addr_of_mut!(ORIG_CREATE_FILE_A), raw_nt);
    hook_export(b"kernel32.dll\0", b"CreateFileW\0", hook_create_file_w as *const u8, ptr::addr_of_mut!(ORIG_CREATE_FILE_W), raw_nt);

    // 4. Hook user32 ONLY if already loaded (never call LoadLibraryA under DllMain loader lock!)
    try_install_user32_hooks(mode, raw_nt);

    if mode == ProbeMode::Probe || mode == ProbeMode::ReplayProbe {
        hook_export(b"kernel32.dll\0", b"ExitProcess\0", hook_exit_process as *const u8, ptr::addr_of_mut!(ORIG_EXIT_PROCESS), raw_nt);
    }

    // 5. Unhandled exception filter (NEVER first-chance VEH — benign handled SEH passes undisturbed!)
    // Install our UEF first, then hook SetUnhandledExceptionFilter so WA.exe/CRT cannot clobber it.
    SetUnhandledExceptionFilter(Some(unhandled_exc_filter));
    if mode == ProbeMode::Probe || mode == ProbeMode::ReplayProbe {
        hook_export(
            b"kernel32.dll\0",
            b"SetUnhandledExceptionFilter\0",
            hook_set_uef as *const u8,
            ptr::addr_of_mut!(ORIG_SET_UEF),
            raw_nt,
        );
    }
}

unsafe fn init_monitor(hinst: HINSTANCE) {
    let _ = ensure_tls_slot();
    let _g = HookGuard::enter();
    SELF_HMODULE.store(hinst as usize, Ordering::SeqCst);

    let cfg = read_config_from_env();
    let mode = cfg.mode;
    PROBE_MODE_CODE.store(mode_to_code(mode), Ordering::SeqCst);

    let wa_base = GetModuleHandleA(ptr::null());
    let mut path_buf = [0u16; 512];
    let n = GetModuleFileNameW(wa_base, path_buf.as_mut_ptr(), path_buf.len() as u32) as usize;
    let wa_path = if n > 0 {
        OsString::from_wide(&path_buf[..n]).to_string_lossy().into_owned()
    } else {
        "WA.exe".to_string()
    };
    let exe_name = std::path::Path::new(&wa_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("WA.exe")
        .to_string();

    let wa_snap = snapshot_module(wa_base as *const u8, &exe_name);
    let self_base = hinst as u32;
    let self_size = pe_image_size(hinst as *const u8);

    let pipe_handle = cfg
        .pipe_name
        .as_deref()
        .map(|p| open_pipe_client_nowait(p) as usize)
        .unwrap_or(0);
    RAW_PIPE_HANDLE.store(pipe_handle, Ordering::SeqCst);

    let mut state = MonitorState {
        start_instant: Instant::now(),
        cfg,
        self_base,
        self_size,
        wa_path,
        wa_snap,
        pipe_handle,
        wk_find_handles: BTreeSet::new(),
        pending_find_a: BTreeMap::new(),
        pending_find_w: BTreeMap::new(),
        loaded_wk: Vec::new(),
        current_loading_module: None,
        pending_writes: Vec::new(),
        byte_map: BTreeMap::new(),
        overwrite_patches: Vec::new(),
        observed_iat_hooks: Vec::new(),
        iat_last_val: BTreeMap::new(),
        wndproc_hooks: Vec::new(),
        win_hooks: Vec::new(),
        config_accesses: Vec::new(),
        config_seen: BTreeSet::new(),
        crash: None,
        notes: Vec::new(),
    };

    state.send_event(&ProbeEvent::Status {
        message: format!("wkProbeMonitor attached ({:?} mode)", mode),
        elapsed_ms: 0,
    });

    let _ = STATE.set(Mutex::new(state));
    install_all_hooks(mode);
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst: HINSTANCE,
    reason: u32,
    _reserved: *mut c_void,
) -> BOOL {
    match reason {
        DLL_PROCESS_ATTACH => {
            init_monitor(hinst);
            1
        }
        DLL_PROCESS_DETACH => {
            emit_final_report_once(false, Some("ProcessDetach".into()));
            1
        }
        _ => 1,
    }
}
