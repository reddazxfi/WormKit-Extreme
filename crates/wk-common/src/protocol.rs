//! Shared IPC protocol between wkProbeMonitor.dll and WormKitExtreme.exe.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeMode {
    /// Override WA frontend, wait for async hooks to quiesce, report and exit.
    Probe,
    /// Allow WA to run headlessly (e.g. `WA.exe /getlog <replay.WAgame>`) and capture
    /// all startup + in-match gameplay hooks until ExitProcess or timeout.
    ReplayProbe,
    /// Allow WA to boot normally while filtering wk*.dll in-memory via FindFirstFileA/W.
    Filter,
    /// Allow WA to boot normally while passively logging hooks & crashes to disk.
    Watchdog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PatchKind {
    /// Standard 5-byte relative JMP (E9) or CALL (E8) or push+ret (68..C3) hook.
    DetourJumpOrCall,
    /// Hotpatch / short JMP (EB) / NOP sled or mid-function inline code edit.
    InlineCodePatch,
    /// Read-only data / vtable / jump-table / constant patch.
    DataOrVtablePatch,
    /// Import Address Table pointer replacement.
    IatHook,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedModuleRecord {
    pub name: String,
    pub path: String,
    pub base: u32,
    pub size: u32,
    pub load_order: usize,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchRecord {
    /// Owning wk*.dll filename (lowercase or canonical), or "<unknown>".
    pub owner_module: String,
    /// Target module being patched (e.g. "WA.exe", "user32.dll").
    pub target_module: String,
    /// Relative Virtual Address inside target_module.
    pub rva: u32,
    /// Absolute runtime address at capture time.
    pub address: u32,
    /// Number of consecutive modified bytes.
    pub length: u32,
    /// Original pristine bytes (hex string).
    pub orig_hex: String,
    /// Bytes written by this module (hex string).
    pub new_hex: String,
    /// Bytes observed immediately before this write (non-empty if overwriting another patch).
    pub prev_hex: Option<String>,
    /// Previous owner if this patch touched bytes already modified by another module.
    pub prev_owner: Option<String>,
    /// Classified patch kind.
    pub kind: PatchKind,
    /// If the patch jumps/calls into a module, the resolved target module name.
    pub jump_target_module: Option<String>,
    /// Milliseconds since probe start.
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IatHookRecord {
    pub owner_module: String,
    pub target_module: String,
    pub import_dll: String,
    pub import_name: String,
    pub iat_rva: u32,
    pub orig_addr: u32,
    pub new_addr: u32,
    pub hook_module: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WndProcHookRecord {
    pub owner_module: String,
    pub hwnd: u32,
    pub prev_proc: u32,
    pub new_proc: u32,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinHookRecord {
    pub owner_module: String,
    pub hook_id: i32,
    pub proc_addr: u32,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigAccessRecord {
    pub owner_module: String,
    pub kind: String, // "ini", "file", "registry"
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashRecord {
    pub exception_code: u32,
    pub exception_addr: u32,
    pub faulting_module: String,
    pub faulting_rva: u32,
    pub last_loading_module: Option<String>,
    pub stack_modules: Vec<String>,
}

/// Complete report emitted by one probe run (either combined or isolated for a single DLL).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeReport {
    /// None for a combined scan of all enabled DLLs; Some("wkFoo.dll") for isolated probe.
    pub isolated_module: Option<String>,
    pub wa_path: String,
    pub wa_base: u32,
    pub frontend_overridden: bool,
    pub frontend_trigger: Option<String>,
    pub duration_ms: u64,
    pub loaded_modules: Vec<LoadedModuleRecord>,
    pub patches: Vec<PatchRecord>,
    pub iat_hooks: Vec<IatHookRecord>,
    pub wndproc_hooks: Vec<WndProcHookRecord>,
    pub win_hooks: Vec<WinHookRecord>,
    pub config_accesses: Vec<ConfigAccessRecord>,
    pub crash: Option<CrashRecord>,
    pub notes: Vec<String>,
}

/// Streaming events sent over the Named Pipe as newline-delimited JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ProbeEvent {
    Status { message: String, elapsed_ms: u64 },
    ModuleLoading { name: String, elapsed_ms: u64 },
    ModuleLoaded { module: LoadedModuleRecord },
    FrontendOverridden { trigger: String, elapsed_ms: u64 },
    Crash { crash: CrashRecord },
    FinalReport { report: ProbeReport },
}
