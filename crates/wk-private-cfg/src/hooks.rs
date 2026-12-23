//! Win32 `ADVAPI32.dll` Registry hook implementations for `wkExPrivateCfg.dll`.
//!
//! All non-WA keys bypass locking via an O(1) `is_fake_hkey` check and tail-call
//! the saved original IAT function pointer without clobbering `GetLastError()`.

#![allow(non_snake_case)]

use crate::handles::{has_tracked_ancestors, is_fake_hkey};
use crate::hook_x86::install_detour;
use crate::iat::IatHookSpec;
use crate::store::store;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_OUTOFMEMORY, ERROR_SUCCESS, FILETIME,
};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, WideCharToMultiByte, CP_ACP};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPENED_EXISTING_KEY, REG_SZ,
};
use wk_common::reg_tree::{RegTree, RegValue};

const WA_ROOT_PREFIX: &str = "software\\team17softwareltd\\wormsarmageddon";
const WA_ANCESTOR_SOFT: &str = "software";
const WA_ANCESTOR_T17: &str = "software\\team17softwareltd";

// Saved original IAT function pointers.
static ORIG_REG_OPEN_KEY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_OPEN_KEY_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_OPEN_KEY_EX_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_OPEN_KEY_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_CREATE_KEY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_CREATE_KEY_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_CREATE_KEY_EX_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_CREATE_KEY_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_CLOSE_KEY: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_FLUSH_KEY: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_QUERY_VALUE_EX_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_QUERY_VALUE_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_QUERY_VALUE_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_QUERY_VALUE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_SET_VALUE_EX_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_SET_VALUE_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_SET_VALUE_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_SET_VALUE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_DELETE_VALUE_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_DELETE_VALUE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_DELETE_KEY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_DELETE_KEY_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_ENUM_VALUE_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_ENUM_VALUE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_ENUM_KEY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_ENUM_KEY_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_ENUM_KEY_EX_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_ENUM_KEY_EX_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_QUERY_INFO_KEY_A: AtomicUsize = AtomicUsize::new(0);
static ORIG_REG_QUERY_INFO_KEY_W: AtomicUsize = AtomicUsize::new(0);

/// Returns saved unhooked trampolines for `(RegOpenKeyExW, RegEnumValueW, RegEnumKeyExW, RegCloseKey)`
/// so one-time `WA.ini` seeding from real HKCU never recurses into our hooks.
pub fn orig_advapi_for_seed() -> (usize, usize, usize, usize) {
    (
        ORIG_REG_OPEN_KEY_EX_W.load(Ordering::Acquire),
        ORIG_REG_ENUM_VALUE_W.load(Ordering::Acquire),
        ORIG_REG_ENUM_KEY_EX_W.load(Ordering::Acquire),
        ORIG_REG_CLOSE_KEY.load(Ordering::Acquire),
    )
}

/// Installs inline x86 detours on all exported `ADVAPI32.dll` `Reg*` functions so
/// `WA.exe` AND every WormKit DLL (including `wkSuperFrontend.dll` during its own
/// `DllMain`) read/write `WA.ini` seamlessly.
pub unsafe fn install_advapi32_inline_hooks() -> usize {
    let mod_w: [u16; 13] = [
        b'a' as u16, b'd' as u16, b'v' as u16, b'a' as u16, b'p' as u16, b'i' as u16,
        b'3' as u16, b'2' as u16, b'.' as u16, b'd' as u16, b'l' as u16, b'l' as u16, 0,
    ];
    let hmod = GetModuleHandleW(mod_w.as_ptr());
    if hmod.is_null() {
        return 0;
    }

    let specs = hook_specs();
    let mut hooked_addrs = [0usize; 32];
    let mut hooked_count = 0usize;

    for spec in &specs {
        let mut name_buf = [0u8; 40];
        let nb = spec.fn_name.as_bytes();
        if nb.len() >= name_buf.len() {
            continue;
        }
        name_buf[..nb.len()].copy_from_slice(nb);
        name_buf[nb.len()] = 0;

        let Some(proc_fn) = GetProcAddress(hmod, name_buf.as_ptr()) else {
            continue;
        };
        let target_addr = proc_fn as usize;
        if target_addr == 0 || hooked_addrs[..hooked_count].contains(&target_addr) {
            continue;
        }

        let mut tramp_opt: Option<usize> = None;
        if install_detour::<usize>(
            target_addr as *mut u8,
            spec.detour as *const u8,
            &mut tramp_opt,
            None,
        ) {
            if let Some(tramp) = tramp_opt {
                spec.orig_slot.store(tramp, Ordering::Release);
                if hooked_count < hooked_addrs.len() {
                    hooked_addrs[hooked_count] = target_addr;
                }
                hooked_count += 1;
            }
        }
    }
    hooked_count
}

pub fn hook_specs() -> [IatHookSpec; 30] {
    [
        IatHookSpec { fn_name: "RegOpenKeyA", detour: hook_RegOpenKeyA as *const () as usize, orig_slot: &ORIG_REG_OPEN_KEY_A },
        IatHookSpec { fn_name: "RegOpenKeyW", detour: hook_RegOpenKeyW as *const () as usize, orig_slot: &ORIG_REG_OPEN_KEY_W },
        IatHookSpec { fn_name: "RegOpenKeyExA", detour: hook_RegOpenKeyExA as *const () as usize, orig_slot: &ORIG_REG_OPEN_KEY_EX_A },
        IatHookSpec { fn_name: "RegOpenKeyExW", detour: hook_RegOpenKeyExW as *const () as usize, orig_slot: &ORIG_REG_OPEN_KEY_EX_W },
        IatHookSpec { fn_name: "RegCreateKeyA", detour: hook_RegCreateKeyA as *const () as usize, orig_slot: &ORIG_REG_CREATE_KEY_A },
        IatHookSpec { fn_name: "RegCreateKeyW", detour: hook_RegCreateKeyW as *const () as usize, orig_slot: &ORIG_REG_CREATE_KEY_W },
        IatHookSpec { fn_name: "RegCreateKeyExA", detour: hook_RegCreateKeyExA as *const () as usize, orig_slot: &ORIG_REG_CREATE_KEY_EX_A },
        IatHookSpec { fn_name: "RegCreateKeyExW", detour: hook_RegCreateKeyExW as *const () as usize, orig_slot: &ORIG_REG_CREATE_KEY_EX_W },
        IatHookSpec { fn_name: "RegCloseKey", detour: hook_RegCloseKey as *const () as usize, orig_slot: &ORIG_REG_CLOSE_KEY },
        IatHookSpec { fn_name: "RegFlushKey", detour: hook_RegFlushKey as *const () as usize, orig_slot: &ORIG_REG_FLUSH_KEY },
        IatHookSpec { fn_name: "RegQueryValueExA", detour: hook_RegQueryValueExA as *const () as usize, orig_slot: &ORIG_REG_QUERY_VALUE_EX_A },
        IatHookSpec { fn_name: "RegQueryValueExW", detour: hook_RegQueryValueExW as *const () as usize, orig_slot: &ORIG_REG_QUERY_VALUE_EX_W },
        IatHookSpec { fn_name: "RegQueryValueA", detour: hook_RegQueryValueA as *const () as usize, orig_slot: &ORIG_REG_QUERY_VALUE_A },
        IatHookSpec { fn_name: "RegQueryValueW", detour: hook_RegQueryValueW as *const () as usize, orig_slot: &ORIG_REG_QUERY_VALUE_W },
        IatHookSpec { fn_name: "RegSetValueExA", detour: hook_RegSetValueExA as *const () as usize, orig_slot: &ORIG_REG_SET_VALUE_EX_A },
        IatHookSpec { fn_name: "RegSetValueExW", detour: hook_RegSetValueExW as *const () as usize, orig_slot: &ORIG_REG_SET_VALUE_EX_W },
        IatHookSpec { fn_name: "RegSetValueA", detour: hook_RegSetValueA as *const () as usize, orig_slot: &ORIG_REG_SET_VALUE_A },
        IatHookSpec { fn_name: "RegSetValueW", detour: hook_RegSetValueW as *const () as usize, orig_slot: &ORIG_REG_SET_VALUE_W },
        IatHookSpec { fn_name: "RegDeleteValueA", detour: hook_RegDeleteValueA as *const () as usize, orig_slot: &ORIG_REG_DELETE_VALUE_A },
        IatHookSpec { fn_name: "RegDeleteValueW", detour: hook_RegDeleteValueW as *const () as usize, orig_slot: &ORIG_REG_DELETE_VALUE_W },
        IatHookSpec { fn_name: "RegDeleteKeyA", detour: hook_RegDeleteKeyA as *const () as usize, orig_slot: &ORIG_REG_DELETE_KEY_A },
        IatHookSpec { fn_name: "RegDeleteKeyW", detour: hook_RegDeleteKeyW as *const () as usize, orig_slot: &ORIG_REG_DELETE_KEY_W },
        IatHookSpec { fn_name: "RegEnumValueA", detour: hook_RegEnumValueA as *const () as usize, orig_slot: &ORIG_REG_ENUM_VALUE_A },
        IatHookSpec { fn_name: "RegEnumValueW", detour: hook_RegEnumValueW as *const () as usize, orig_slot: &ORIG_REG_ENUM_VALUE_W },
        IatHookSpec { fn_name: "RegEnumKeyA", detour: hook_RegEnumKeyA as *const () as usize, orig_slot: &ORIG_REG_ENUM_KEY_A },
        IatHookSpec { fn_name: "RegEnumKeyW", detour: hook_RegEnumKeyW as *const () as usize, orig_slot: &ORIG_REG_ENUM_KEY_W },
        IatHookSpec { fn_name: "RegEnumKeyExA", detour: hook_RegEnumKeyExA as *const () as usize, orig_slot: &ORIG_REG_ENUM_KEY_EX_A },
        IatHookSpec { fn_name: "RegEnumKeyExW", detour: hook_RegEnumKeyExW as *const () as usize, orig_slot: &ORIG_REG_ENUM_KEY_EX_W },
        IatHookSpec { fn_name: "RegQueryInfoKeyA", detour: hook_RegQueryInfoKeyA as *const () as usize, orig_slot: &ORIG_REG_QUERY_INFO_KEY_A },
        IatHookSpec { fn_name: "RegQueryInfoKeyW", detour: hook_RegQueryInfoKeyW as *const () as usize, orig_slot: &ORIG_REG_QUERY_INFO_KEY_W },
    ]
}

// ---------------------------------------------------------------------------
// String & Path Helpers
// ---------------------------------------------------------------------------

unsafe fn ansi_cstr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    if len == 0 {
        return String::new();
    }
    ansi_bytes_to_string(core::slice::from_raw_parts(ptr, len))
}

unsafe fn ansi_bytes_to_string(bytes: &[u8]) -> String {
    let trimmed = match bytes.iter().position(|&b| b == 0) {
        Some(pos) => &bytes[..pos],
        None => bytes,
    };
    if trimmed.is_empty() {
        return String::new();
    }
    let needed = MultiByteToWideChar(
        CP_ACP,
        0,
        trimmed.as_ptr(),
        trimmed.len() as i32,
        ptr::null_mut(),
        0,
    );
    if needed <= 0 {
        return String::from_utf8_lossy(trimmed).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    let written = MultiByteToWideChar(
        CP_ACP,
        0,
        trimmed.as_ptr(),
        trimmed.len() as i32,
        wide.as_mut_ptr(),
        needed,
    );
    if written <= 0 {
        return String::from_utf8_lossy(trimmed).into_owned();
    }
    OsString::from_wide(&wide[..written as usize])
        .to_string_lossy()
        .into_owned()
}

unsafe fn string_to_ansi_nul(s: &str) -> Vec<u8> {
    if s.is_empty() {
        return vec![0u8];
    }
    let wide: Vec<u16> = std::ffi::OsStr::new(s).encode_wide().collect();
    let needed = WideCharToMultiByte(
        CP_ACP,
        0,
        wide.as_ptr(),
        wide.len() as i32,
        ptr::null_mut(),
        0,
        ptr::null(),
        ptr::null_mut(),
    );
    if needed <= 0 {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        return v;
    }
    let mut out = vec![0u8; (needed as usize) + 1];
    WideCharToMultiByte(
        CP_ACP,
        0,
        wide.as_ptr(),
        wide.len() as i32,
        out.as_mut_ptr(),
        needed,
        ptr::null(),
        ptr::null_mut(),
    );
    out[needed as usize] = 0;
    out
}

unsafe fn wide_cstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    if len == 0 {
        return String::new();
    }
    let slice = core::slice::from_raw_parts(ptr, len);
    OsString::from_wide(slice).to_string_lossy().into_owned()
}

fn wide_bytes_to_string(bytes: &[u8]) -> String {
    let u16s: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    OsString::from_wide(&u16s[..end])
        .to_string_lossy()
        .into_owned()
}

fn string_to_wide_nul(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(core::iter::once(0))
        .collect()
}

/// Outcome of classifying an `(hKey, subkey)` open/create call.
enum TargetMatch {
    /// Inside `HKCU\Software\Team17SoftwareLTD\WormsArmageddon` (relative path).
    Virtual(String),
    /// An ancestor prefix (`software` or `software\team17softwareltd`): pass through
    /// to real `ADVAPI32`, and track the returned real `HKEY` for child opens.
    Ancestor(String),
    /// Completely unrelated key: pass straight through.
    PassThrough,
}

fn classify_hkcu_path(full_path: &str) -> TargetMatch {
    let norm = RegTree::normalize_rel_path(full_path);
    let lower = norm.to_ascii_lowercase();
    if lower == WA_ROOT_PREFIX {
        return TargetMatch::Virtual(String::new());
    }
    if lower.len() > WA_ROOT_PREFIX.len()
        && lower.as_bytes()[WA_ROOT_PREFIX.len()] == b'\\'
        && &lower[..WA_ROOT_PREFIX.len()] == WA_ROOT_PREFIX
    {
        return TargetMatch::Virtual(norm[WA_ROOT_PREFIX.len() + 1..].to_string());
    }
    if lower == WA_ANCESTOR_SOFT || lower == WA_ANCESTOR_T17 {
        return TargetMatch::Ancestor(lower);
    }
    TargetMatch::PassThrough
}

fn join_rel(parent: &str, child: &str) -> String {
    let c = RegTree::normalize_rel_path(child);
    if parent.is_empty() {
        c
    } else if c.is_empty() {
        parent.to_string()
    } else {
        format!("{}\\{}", parent, c)
    }
}

/// Resolves whether `(hKey, subkey)` targets our virtualized WA tree or a WA ancestor.
fn classify_target(hKey: HKEY, subkey: &str) -> TargetMatch {
    if hKey == HKEY_CURRENT_USER {
        return classify_hkcu_path(subkey);
    }
    if is_fake_hkey(hKey) {
        if let Ok(guard) = store().lock() {
            if let Some(parent) = guard.handles.get(hKey) {
                return TargetMatch::Virtual(join_rel(parent, subkey));
            }
        }
        return TargetMatch::PassThrough;
    }
    if has_tracked_ancestors() {
        if let Ok(guard) = store().lock() {
            if let Some(anc_path) = guard.handles.get_ancestor(hKey) {
                let full = join_rel(anc_path, subkey);
                return classify_hkcu_path(&full);
            }
        }
    }
    TargetMatch::PassThrough
}

fn resolve_virtual_target(hKey: HKEY, subkey: &str) -> Option<String> {
    match classify_target(hKey, subkey) {
        TargetMatch::Virtual(rel) => Some(rel),
        _ => None,
    }
}

fn record_ancestor_if_ok(rc: u32, phkResult: *mut HKEY, ancestor_path: String) {
    if rc == ERROR_SUCCESS && !phkResult.is_null() {
        let h = unsafe { *phkResult };
        if let Ok(mut guard) = store().lock() {
            guard.handles.track_ancestor(h, ancestor_path);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Virtualized Operations
// ---------------------------------------------------------------------------

unsafe fn virtual_open_key(rel_path: String, phkResult: *mut HKEY) -> u32 {
    if phkResult.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_fresh();
    let exists = rel_path.is_empty() || st.tree.has_key_ci(&rel_path);
    if !exists {
        return ERROR_FILE_NOT_FOUND;
    }
    let canonical = st
        .tree
        .find_section_key_ci(&rel_path)
        .unwrap_or(rel_path);
    match st.handles.alloc(canonical) {
        Some(h) => {
            *phkResult = h;
            ERROR_SUCCESS
        }
        None => ERROR_OUTOFMEMORY,
    }
}

unsafe fn virtual_create_key(
    rel_path: String,
    phkResult: *mut HKEY,
    lpdwDisposition: *mut u32,
) -> u32 {
    if phkResult.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_fresh();
    let existed = st.tree.has_key_ci(&rel_path);
    let (canonical, created) = st.tree.ensure_section_ci(&rel_path);
    if created {
        st.dirty = true;
    }
    match st.handles.alloc(canonical) {
        Some(h) => {
            *phkResult = h;
            if !lpdwDisposition.is_null() {
                *lpdwDisposition = if existed {
                    REG_OPENED_EXISTING_KEY
                } else {
                    REG_CREATED_NEW_KEY
                };
            }
            ERROR_SUCCESS
        }
        None => ERROR_OUTOFMEMORY,
    }
}

unsafe fn encode_value_bytes(val: &RegValue, wide: bool) -> (u32, Vec<u8>) {
    match val {
        RegValue::Dword(d) => (REG_DWORD, d.to_le_bytes().to_vec()),
        RegValue::String(s) => {
            if wide {
                let w = string_to_wide_nul(s);
                let mut b = Vec::with_capacity(w.len() * 2);
                for u in w {
                    b.extend_from_slice(&u.to_le_bytes());
                }
                (REG_SZ, b)
            } else {
                (REG_SZ, string_to_ansi_nul(s))
            }
        }
        RegValue::ExpandString(s) => {
            if wide {
                let w = string_to_wide_nul(s);
                let mut b = Vec::with_capacity(w.len() * 2);
                for u in w {
                    b.extend_from_slice(&u.to_le_bytes());
                }
                (REG_EXPAND_SZ, b)
            } else {
                (REG_EXPAND_SZ, string_to_ansi_nul(s))
            }
        }
        RegValue::Binary(bytes) => (REG_BINARY, bytes.clone()),
        RegValue::Raw { reg_type, data } => (*reg_type, data.clone()),
    }
}

unsafe fn decode_value_bytes(dwType: u32, lpData: *const u8, cbData: u32, wide: bool) -> RegValue {
    let slice = if lpData.is_null() || cbData == 0 {
        &[][..]
    } else {
        core::slice::from_raw_parts(lpData, cbData as usize)
    };
    match dwType {
        REG_DWORD if slice.len() >= 4 => {
            let v = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
            RegValue::Dword(v)
        }
        REG_SZ => {
            let s = if wide {
                wide_bytes_to_string(slice)
            } else {
                ansi_bytes_to_string(slice)
            };
            RegValue::String(s)
        }
        REG_EXPAND_SZ => {
            let s = if wide {
                wide_bytes_to_string(slice)
            } else {
                ansi_bytes_to_string(slice)
            };
            RegValue::ExpandString(s)
        }
        REG_BINARY => RegValue::Binary(slice.to_vec()),
        other => RegValue::Raw {
            reg_type: other,
            data: slice.to_vec(),
        },
    }
}

unsafe fn virtual_query_value_ex(
    hKey: HKEY,
    val_name: &str,
    lpType: *mut u32,
    lpData: *mut u8,
    lpcbData: *mut u32,
    wide: bool,
) -> u32 {
    if !lpData.is_null() && lpcbData.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    let Some(rel_path) = st.handles.get(hKey).map(|s| s.to_string()) else {
        return ERROR_INVALID_HANDLE;
    };
    let Some(val) = st.tree.get_value_ci(&rel_path, val_name) else {
        return ERROR_FILE_NOT_FOUND;
    };
    let (reg_type, bytes) = encode_value_bytes(val, wide);
    if !lpType.is_null() {
        *lpType = reg_type;
    }
    let needed = bytes.len() as u32;
    if lpData.is_null() {
        if !lpcbData.is_null() {
            *lpcbData = needed;
        }
        return ERROR_SUCCESS;
    }
    let avail = *lpcbData;
    *lpcbData = needed;
    if avail < needed {
        return ERROR_MORE_DATA;
    }
    if !bytes.is_empty() {
        ptr::copy_nonoverlapping(bytes.as_ptr(), lpData, bytes.len());
    }
    ERROR_SUCCESS
}

unsafe fn virtual_set_value_ex(
    hKey: HKEY,
    val_name: &str,
    dwType: u32,
    lpData: *const u8,
    cbData: u32,
    wide: bool,
) -> u32 {
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    let Some(rel_path) = st.handles.get(hKey).map(|s| s.to_string()) else {
        return ERROR_INVALID_HANDLE;
    };
    let val = decode_value_bytes(dwType, lpData, cbData, wide);
    st.tree.set_value_ci(&rel_path, val_name, val);
    st.dirty = true;
    ERROR_SUCCESS
}

unsafe fn virtual_delete_value(hKey: HKEY, val_name: &str) -> u32 {
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    let Some(rel_path) = st.handles.get(hKey).map(|s| s.to_string()) else {
        return ERROR_INVALID_HANDLE;
    };
    if st.tree.delete_value_ci(&rel_path, val_name) {
        st.dirty = true;
        ERROR_SUCCESS
    } else {
        ERROR_FILE_NOT_FOUND
    }
}

unsafe fn virtual_delete_key(rel_path: &str) -> u32 {
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    match st.tree.delete_key_ci(rel_path) {
        Ok(true) => {
            st.dirty = true;
            ERROR_SUCCESS
        }
        Ok(false) => ERROR_FILE_NOT_FOUND,
        Err(()) => ERROR_ACCESS_DENIED,
    }
}

unsafe fn virtual_enum_value(
    hKey: HKEY,
    dwIndex: u32,
    lpValueName: *mut c_void,
    lpcchValueName: *mut u32,
    lpType: *mut u32,
    lpData: *mut u8,
    lpcbData: *mut u32,
    wide: bool,
) -> u32 {
    if lpValueName.is_null() || lpcchValueName.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    if !lpData.is_null() && lpcbData.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    let Some(rel_path) = st.handles.get(hKey).map(|s| s.to_string()) else {
        return ERROR_INVALID_HANDLE;
    };
    let vals = st.tree.values_in_section_ci(&rel_path);
    let Some(&(name, val)) = vals.get(dwIndex as usize) else {
        return ERROR_NO_MORE_ITEMS;
    };

    let (reg_type, data_bytes) = encode_value_bytes(val, wide);
    if !lpType.is_null() {
        *lpType = reg_type;
    }

    // Check name buffer capacity (in characters, including trailing NUL).
    let name_fits = if wide {
        let w = string_to_wide_nul(name);
        let needed_chars = w.len() as u32; // includes NUL
        let cap = *lpcchValueName;
        if cap < needed_chars {
            false
        } else {
            ptr::copy_nonoverlapping(w.as_ptr(), lpValueName as *mut u16, w.len());
            *lpcchValueName = needed_chars - 1; // excludes NUL on success
            true
        }
    } else {
        let a = string_to_ansi_nul(name);
        let needed_chars = a.len() as u32; // includes NUL
        let cap = *lpcchValueName;
        if cap < needed_chars {
            false
        } else {
            ptr::copy_nonoverlapping(a.as_ptr(), lpValueName as *mut u8, a.len());
            *lpcchValueName = needed_chars - 1;
            true
        }
    };

    let data_needed = data_bytes.len() as u32;
    let data_fits = if lpData.is_null() {
        if !lpcbData.is_null() {
            *lpcbData = data_needed;
        }
        true
    } else {
        let cap = *lpcbData;
        *lpcbData = data_needed;
        if cap < data_needed {
            false
        } else {
            if !data_bytes.is_empty() {
                ptr::copy_nonoverlapping(data_bytes.as_ptr(), lpData, data_bytes.len());
            }
            true
        }
    };

    if !name_fits || !data_fits {
        return ERROR_MORE_DATA;
    }
    ERROR_SUCCESS
}

unsafe fn virtual_enum_key_ex(
    hKey: HKEY,
    dwIndex: u32,
    lpName: *mut c_void,
    lpcchName: *mut u32,
    lpftLastWriteTime: *mut FILETIME,
    wide: bool,
) -> u32 {
    if lpName.is_null() || lpcchName.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    let Some(rel_path) = st.handles.get(hKey).map(|s| s.to_string()) else {
        return ERROR_INVALID_HANDLE;
    };
    let children = st.tree.child_subkeys_ci(&rel_path);
    let Some(child) = children.get(dwIndex as usize) else {
        return ERROR_NO_MORE_ITEMS;
    };

    if !lpftLastWriteTime.is_null() {
        *lpftLastWriteTime = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
    }

    if wide {
        let w = string_to_wide_nul(child);
        let needed = w.len() as u32;
        if *lpcchName < needed {
            return ERROR_MORE_DATA;
        }
        ptr::copy_nonoverlapping(w.as_ptr(), lpName as *mut u16, w.len());
        *lpcchName = needed - 1;
    } else {
        let a = string_to_ansi_nul(child);
        let needed = a.len() as u32;
        if *lpcchName < needed {
            return ERROR_MORE_DATA;
        }
        ptr::copy_nonoverlapping(a.as_ptr(), lpName as *mut u8, a.len());
        *lpcchName = needed - 1;
    }
    ERROR_SUCCESS
}

unsafe fn virtual_query_info_key(
    hKey: HKEY,
    lpcchClass: *mut u32,
    lpcSubKeys: *mut u32,
    lpcMaxSubKeyLen: *mut u32,
    lpcMaxClassLen: *mut u32,
    lpcValues: *mut u32,
    lpcMaxValueNameLen: *mut u32,
    lpcMaxValueLen: *mut u32,
    lpcbSecurityDescriptor: *mut u32,
    lpftLastWriteTime: *mut FILETIME,
    wide: bool,
) -> u32 {
    let Ok(mut st) = store().lock() else {
        return ERROR_INVALID_HANDLE;
    };
    st.ensure_initialized();
    let Some(rel_path) = st.handles.get(hKey).map(|s| s.to_string()) else {
        return ERROR_INVALID_HANDLE;
    };
    let children = st.tree.child_subkeys_ci(&rel_path);
    let vals = st.tree.values_in_section_ci(&rel_path);

    if !lpcchClass.is_null() {
        *lpcchClass = 0;
    }
    if !lpcSubKeys.is_null() {
        *lpcSubKeys = children.len() as u32;
    }
    if !lpcMaxSubKeyLen.is_null() {
        let max_len = children
            .iter()
            .map(|c| {
                if wide {
                    string_to_wide_nul(c).len().saturating_sub(1)
                } else {
                    string_to_ansi_nul(c).len().saturating_sub(1)
                }
            })
            .max()
            .unwrap_or(0);
        *lpcMaxSubKeyLen = max_len as u32;
    }
    if !lpcMaxClassLen.is_null() {
        *lpcMaxClassLen = 0;
    }
    if !lpcValues.is_null() {
        *lpcValues = vals.len() as u32;
    }
    if !lpcMaxValueNameLen.is_null() {
        let max_vn = vals
            .iter()
            .map(|(n, _)| {
                if wide {
                    string_to_wide_nul(n).len().saturating_sub(1)
                } else {
                    string_to_ansi_nul(n).len().saturating_sub(1)
                }
            })
            .max()
            .unwrap_or(0);
        *lpcMaxValueNameLen = max_vn as u32;
    }
    if !lpcMaxValueLen.is_null() {
        let max_vl = vals
            .iter()
            .map(|(_, v)| encode_value_bytes(v, wide).1.len())
            .max()
            .unwrap_or(0);
        *lpcMaxValueLen = max_vl as u32;
    }
    if !lpcbSecurityDescriptor.is_null() {
        *lpcbSecurityDescriptor = 0;
    }
    if !lpftLastWriteTime.is_null() {
        *lpftLastWriteTime = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
    }
    ERROR_SUCCESS
}

// ---------------------------------------------------------------------------
// Extern "system" Hook Entrypoints
// ---------------------------------------------------------------------------

unsafe extern "system" fn hook_RegOpenKeyExA(
    hKey: HKEY,
    lpSubKey: *const u8,
    ulOptions: u32,
    samDesired: u32,
    phkResult: *mut HKEY,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = ansi_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_open_key(rel, phkResult),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, u32, u32, *mut HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_OPEN_KEY_EX_A.load(Ordering::Acquire));
    let rc = orig(hKey, lpSubKey, ulOptions, samDesired, phkResult);
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegOpenKeyExW(
    hKey: HKEY,
    lpSubKey: *const u16,
    ulOptions: u32,
    samDesired: u32,
    phkResult: *mut HKEY,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = wide_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_open_key(rel, phkResult),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, u32, u32, *mut HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_OPEN_KEY_EX_W.load(Ordering::Acquire));
    let rc = orig(hKey, lpSubKey, ulOptions, samDesired, phkResult);
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegOpenKeyA(
    hKey: HKEY,
    lpSubKey: *const u8,
    phkResult: *mut HKEY,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = ansi_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_open_key(rel, phkResult),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, *mut HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_OPEN_KEY_A.load(Ordering::Acquire));
    let rc = orig(hKey, lpSubKey, phkResult);
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegOpenKeyW(
    hKey: HKEY,
    lpSubKey: *const u16,
    phkResult: *mut HKEY,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = wide_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_open_key(rel, phkResult),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, *mut HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_OPEN_KEY_W.load(Ordering::Acquire));
    let rc = orig(hKey, lpSubKey, phkResult);
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegCreateKeyExA(
    hKey: HKEY,
    lpSubKey: *const u8,
    Reserved: u32,
    lpClass: *const u8,
    dwOptions: u32,
    samDesired: u32,
    lpSecurityAttributes: *const c_void,
    phkResult: *mut HKEY,
    lpdwDisposition: *mut u32,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = ansi_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_create_key(rel, phkResult, lpdwDisposition),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        *const u8,
        u32,
        *const u8,
        u32,
        u32,
        *const c_void,
        *mut HKEY,
        *mut u32,
    ) -> u32 = core::mem::transmute(ORIG_REG_CREATE_KEY_EX_A.load(Ordering::Acquire));
    let rc = orig(
        hKey,
        lpSubKey,
        Reserved,
        lpClass,
        dwOptions,
        samDesired,
        lpSecurityAttributes,
        phkResult,
        lpdwDisposition,
    );
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegCreateKeyExW(
    hKey: HKEY,
    lpSubKey: *const u16,
    Reserved: u32,
    lpClass: *const u16,
    dwOptions: u32,
    samDesired: u32,
    lpSecurityAttributes: *const c_void,
    phkResult: *mut HKEY,
    lpdwDisposition: *mut u32,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = wide_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_create_key(rel, phkResult, lpdwDisposition),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        *const u16,
        u32,
        *const u16,
        u32,
        u32,
        *const c_void,
        *mut HKEY,
        *mut u32,
    ) -> u32 = core::mem::transmute(ORIG_REG_CREATE_KEY_EX_W.load(Ordering::Acquire));
    let rc = orig(
        hKey,
        lpSubKey,
        Reserved,
        lpClass,
        dwOptions,
        samDesired,
        lpSecurityAttributes,
        phkResult,
        lpdwDisposition,
    );
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegCreateKeyA(
    hKey: HKEY,
    lpSubKey: *const u8,
    phkResult: *mut HKEY,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = ansi_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_create_key(rel, phkResult, ptr::null_mut()),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, *mut HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_CREATE_KEY_A.load(Ordering::Acquire));
    let rc = orig(hKey, lpSubKey, phkResult);
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegCreateKeyW(
    hKey: HKEY,
    lpSubKey: *const u16,
    phkResult: *mut HKEY,
) -> u32 {
    let mut track_anc = None;
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) || has_tracked_ancestors() {
        let sub = wide_cstr_to_string(lpSubKey);
        match classify_target(hKey, &sub) {
            TargetMatch::Virtual(rel) => return virtual_create_key(rel, phkResult, ptr::null_mut()),
            TargetMatch::Ancestor(anc) => track_anc = Some(anc),
            TargetMatch::PassThrough => {}
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, *mut HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_CREATE_KEY_W.load(Ordering::Acquire));
    let rc = orig(hKey, lpSubKey, phkResult);
    if let Some(anc) = track_anc {
        record_ancestor_if_ok(rc, phkResult, anc);
    }
    rc
}

unsafe extern "system" fn hook_RegCloseKey(hKey: HKEY) -> u32 {
    if is_fake_hkey(hKey) {
        let Ok(mut st) = store().lock() else {
            return ERROR_INVALID_HANDLE;
        };
        if !st.handles.close(hKey) {
            return ERROR_INVALID_HANDLE;
        }
        if st.dirty {
            st.flush();
        }
        return ERROR_SUCCESS;
    }
    if has_tracked_ancestors() {
        if let Ok(mut st) = store().lock() {
            st.handles.untrack_ancestor(hKey);
        }
    }
    let orig: unsafe extern "system" fn(HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_CLOSE_KEY.load(Ordering::Acquire));
    orig(hKey)
}

unsafe extern "system" fn hook_RegFlushKey(hKey: HKEY) -> u32 {
    if is_fake_hkey(hKey) {
        let Ok(mut st) = store().lock() else {
            return ERROR_INVALID_HANDLE;
        };
        if st.handles.get(hKey).is_none() {
            return ERROR_INVALID_HANDLE;
        }
        st.flush();
        return ERROR_SUCCESS;
    }
    let orig: unsafe extern "system" fn(HKEY) -> u32 =
        core::mem::transmute(ORIG_REG_FLUSH_KEY.load(Ordering::Acquire));
    orig(hKey)
}

unsafe extern "system" fn hook_RegQueryValueExA(
    hKey: HKEY,
    lpValueName: *const u8,
    lpReserved: *mut u32,
    lpType: *mut u32,
    lpData: *mut u8,
    lpcbData: *mut u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        let vn = ansi_cstr_to_string(lpValueName);
        return virtual_query_value_ex(hKey, &vn, lpType, lpData, lpcbData, false);
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, *mut u32, *mut u32, *mut u8, *mut u32) -> u32 =
        core::mem::transmute(ORIG_REG_QUERY_VALUE_EX_A.load(Ordering::Acquire));
    orig(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData)
}

unsafe extern "system" fn hook_RegQueryValueExW(
    hKey: HKEY,
    lpValueName: *const u16,
    lpReserved: *mut u32,
    lpType: *mut u32,
    lpData: *mut u8,
    lpcbData: *mut u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        let vn = wide_cstr_to_string(lpValueName);
        return virtual_query_value_ex(hKey, &vn, lpType, lpData, lpcbData, true);
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> u32 =
        core::mem::transmute(ORIG_REG_QUERY_VALUE_EX_W.load(Ordering::Acquire));
    orig(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData)
}

unsafe extern "system" fn hook_RegQueryValueA(
    hKey: HKEY,
    lpSubKey: *const u8,
    lpData: *mut u8,
    lpcbData: *mut i32,
) -> u32 {
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) {
        let sub = ansi_cstr_to_string(lpSubKey);
        if let Some(rel) = resolve_virtual_target(hKey, &sub) {
            if lpcbData.is_null() {
                return ERROR_INVALID_PARAMETER;
            }
            let Ok(mut st) = store().lock() else {
                return ERROR_INVALID_HANDLE;
            };
            st.ensure_fresh();
            let Some(val) = st.tree.get_value_ci(&rel, "") else {
                return ERROR_FILE_NOT_FOUND;
            };
            let (_, bytes) = encode_value_bytes(val, false);
            let needed = bytes.len() as i32;
            if lpData.is_null() {
                *lpcbData = needed;
                return ERROR_SUCCESS;
            }
            let avail = *lpcbData;
            *lpcbData = needed;
            if avail < needed {
                return ERROR_MORE_DATA;
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), lpData, bytes.len());
            return ERROR_SUCCESS;
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, *mut u8, *mut i32) -> u32 =
        core::mem::transmute(ORIG_REG_QUERY_VALUE_A.load(Ordering::Acquire));
    orig(hKey, lpSubKey, lpData, lpcbData)
}

unsafe extern "system" fn hook_RegQueryValueW(
    hKey: HKEY,
    lpSubKey: *const u16,
    lpData: *mut u16,
    lpcbData: *mut i32,
) -> u32 {
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) {
        let sub = wide_cstr_to_string(lpSubKey);
        if let Some(rel) = resolve_virtual_target(hKey, &sub) {
            if lpcbData.is_null() {
                return ERROR_INVALID_PARAMETER;
            }
            let Ok(mut st) = store().lock() else {
                return ERROR_INVALID_HANDLE;
            };
            st.ensure_fresh();
            let Some(val) = st.tree.get_value_ci(&rel, "") else {
                return ERROR_FILE_NOT_FOUND;
            };
            let (_, bytes) = encode_value_bytes(val, true);
            let needed = bytes.len() as i32;
            if lpData.is_null() {
                *lpcbData = needed;
                return ERROR_SUCCESS;
            }
            let avail = *lpcbData;
            *lpcbData = needed;
            if avail < needed {
                return ERROR_MORE_DATA;
            }
            ptr::copy_nonoverlapping(bytes.as_ptr(), lpData as *mut u8, bytes.len());
            return ERROR_SUCCESS;
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, *mut u16, *mut i32) -> u32 =
        core::mem::transmute(ORIG_REG_QUERY_VALUE_W.load(Ordering::Acquire));
    orig(hKey, lpSubKey, lpData, lpcbData)
}

unsafe extern "system" fn hook_RegSetValueExA(
    hKey: HKEY,
    lpValueName: *const u8,
    Reserved: u32,
    dwType: u32,
    lpData: *const u8,
    cbData: u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        let vn = ansi_cstr_to_string(lpValueName);
        return virtual_set_value_ex(hKey, &vn, dwType, lpData, cbData, false);
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, u32, u32, *const u8, u32) -> u32 =
        core::mem::transmute(ORIG_REG_SET_VALUE_EX_A.load(Ordering::Acquire));
    orig(hKey, lpValueName, Reserved, dwType, lpData, cbData)
}

unsafe extern "system" fn hook_RegSetValueExW(
    hKey: HKEY,
    lpValueName: *const u16,
    Reserved: u32,
    dwType: u32,
    lpData: *const u8,
    cbData: u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        let vn = wide_cstr_to_string(lpValueName);
        return virtual_set_value_ex(hKey, &vn, dwType, lpData, cbData, true);
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, u32, u32, *const u8, u32) -> u32 =
        core::mem::transmute(ORIG_REG_SET_VALUE_EX_W.load(Ordering::Acquire));
    orig(hKey, lpValueName, Reserved, dwType, lpData, cbData)
}

unsafe extern "system" fn hook_RegSetValueA(
    hKey: HKEY,
    lpSubKey: *const u8,
    dwType: u32,
    lpData: *const u8,
    cbData: u32,
) -> u32 {
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) {
        let sub = ansi_cstr_to_string(lpSubKey);
        if let Some(rel) = resolve_virtual_target(hKey, &sub) {
            let Ok(mut st) = store().lock() else {
                return ERROR_INVALID_HANDLE;
            };
            st.ensure_initialized();
            let s = if lpData.is_null() {
                String::new()
            } else {
                ansi_cstr_to_string(lpData)
            };
            st.tree.set_value_ci(&rel, "", RegValue::String(s));
            st.dirty = true;
            st.flush();
            return ERROR_SUCCESS;
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8, u32, *const u8, u32) -> u32 =
        core::mem::transmute(ORIG_REG_SET_VALUE_A.load(Ordering::Acquire));
    orig(hKey, lpSubKey, dwType, lpData, cbData)
}

unsafe extern "system" fn hook_RegSetValueW(
    hKey: HKEY,
    lpSubKey: *const u16,
    dwType: u32,
    lpData: *const u16,
    cbData: u32,
) -> u32 {
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) {
        let sub = wide_cstr_to_string(lpSubKey);
        if let Some(rel) = resolve_virtual_target(hKey, &sub) {
            let Ok(mut st) = store().lock() else {
                return ERROR_INVALID_HANDLE;
            };
            st.ensure_initialized();
            let s = if lpData.is_null() {
                String::new()
            } else {
                wide_cstr_to_string(lpData)
            };
            st.tree.set_value_ci(&rel, "", RegValue::String(s));
            st.dirty = true;
            st.flush();
            return ERROR_SUCCESS;
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16, u32, *const u16, u32) -> u32 =
        core::mem::transmute(ORIG_REG_SET_VALUE_W.load(Ordering::Acquire));
    orig(hKey, lpSubKey, dwType, lpData, cbData)
}

unsafe extern "system" fn hook_RegDeleteValueA(hKey: HKEY, lpValueName: *const u8) -> u32 {
    if is_fake_hkey(hKey) {
        let vn = ansi_cstr_to_string(lpValueName);
        return virtual_delete_value(hKey, &vn);
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8) -> u32 =
        core::mem::transmute(ORIG_REG_DELETE_VALUE_A.load(Ordering::Acquire));
    orig(hKey, lpValueName)
}

unsafe extern "system" fn hook_RegDeleteValueW(hKey: HKEY, lpValueName: *const u16) -> u32 {
    if is_fake_hkey(hKey) {
        let vn = wide_cstr_to_string(lpValueName);
        return virtual_delete_value(hKey, &vn);
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16) -> u32 =
        core::mem::transmute(ORIG_REG_DELETE_VALUE_W.load(Ordering::Acquire));
    orig(hKey, lpValueName)
}

unsafe extern "system" fn hook_RegDeleteKeyA(hKey: HKEY, lpSubKey: *const u8) -> u32 {
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) {
        let sub = ansi_cstr_to_string(lpSubKey);
        if let Some(rel) = resolve_virtual_target(hKey, &sub) {
            return virtual_delete_key(&rel);
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u8) -> u32 =
        core::mem::transmute(ORIG_REG_DELETE_KEY_A.load(Ordering::Acquire));
    orig(hKey, lpSubKey)
}

unsafe extern "system" fn hook_RegDeleteKeyW(hKey: HKEY, lpSubKey: *const u16) -> u32 {
    if hKey == HKEY_CURRENT_USER || is_fake_hkey(hKey) {
        let sub = wide_cstr_to_string(lpSubKey);
        if let Some(rel) = resolve_virtual_target(hKey, &sub) {
            return virtual_delete_key(&rel);
        }
    }
    let orig: unsafe extern "system" fn(HKEY, *const u16) -> u32 =
        core::mem::transmute(ORIG_REG_DELETE_KEY_W.load(Ordering::Acquire));
    orig(hKey, lpSubKey)
}

unsafe extern "system" fn hook_RegEnumValueA(
    hKey: HKEY,
    dwIndex: u32,
    lpValueName: *mut u8,
    lpcchValueName: *mut u32,
    lpReserved: *mut u32,
    lpType: *mut u32,
    lpData: *mut u8,
    lpcbData: *mut u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        return virtual_enum_value(
            hKey,
            dwIndex,
            lpValueName as *mut c_void,
            lpcchValueName,
            lpType,
            lpData,
            lpcbData,
            false,
        );
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        u32,
        *mut u8,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u8,
        *mut u32,
    ) -> u32 = core::mem::transmute(ORIG_REG_ENUM_VALUE_A.load(Ordering::Acquire));
    orig(
        hKey,
        dwIndex,
        lpValueName,
        lpcchValueName,
        lpReserved,
        lpType,
        lpData,
        lpcbData,
    )
}

unsafe extern "system" fn hook_RegEnumValueW(
    hKey: HKEY,
    dwIndex: u32,
    lpValueName: *mut u16,
    lpcchValueName: *mut u32,
    lpReserved: *mut u32,
    lpType: *mut u32,
    lpData: *mut u8,
    lpcbData: *mut u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        return virtual_enum_value(
            hKey,
            dwIndex,
            lpValueName as *mut c_void,
            lpcchValueName,
            lpType,
            lpData,
            lpcbData,
            true,
        );
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        u32,
        *mut u16,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u8,
        *mut u32,
    ) -> u32 = core::mem::transmute(ORIG_REG_ENUM_VALUE_W.load(Ordering::Acquire));
    orig(
        hKey,
        dwIndex,
        lpValueName,
        lpcchValueName,
        lpReserved,
        lpType,
        lpData,
        lpcbData,
    )
}

unsafe extern "system" fn hook_RegEnumKeyA(
    hKey: HKEY,
    dwIndex: u32,
    lpName: *mut u8,
    cchName: u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        let mut len = cchName;
        return virtual_enum_key_ex(
            hKey,
            dwIndex,
            lpName as *mut c_void,
            &mut len,
            ptr::null_mut(),
            false,
        );
    }
    let orig: unsafe extern "system" fn(HKEY, u32, *mut u8, u32) -> u32 =
        core::mem::transmute(ORIG_REG_ENUM_KEY_A.load(Ordering::Acquire));
    orig(hKey, dwIndex, lpName, cchName)
}

unsafe extern "system" fn hook_RegEnumKeyW(
    hKey: HKEY,
    dwIndex: u32,
    lpName: *mut u16,
    cchName: u32,
) -> u32 {
    if is_fake_hkey(hKey) {
        let mut len = cchName;
        return virtual_enum_key_ex(
            hKey,
            dwIndex,
            lpName as *mut c_void,
            &mut len,
            ptr::null_mut(),
            true,
        );
    }
    let orig: unsafe extern "system" fn(HKEY, u32, *mut u16, u32) -> u32 =
        core::mem::transmute(ORIG_REG_ENUM_KEY_W.load(Ordering::Acquire));
    orig(hKey, dwIndex, lpName, cchName)
}

unsafe extern "system" fn hook_RegEnumKeyExA(
    hKey: HKEY,
    dwIndex: u32,
    lpName: *mut u8,
    lpcchName: *mut u32,
    lpReserved: *mut u32,
    lpClass: *mut u8,
    lpcchClass: *mut u32,
    lpftLastWriteTime: *mut FILETIME,
) -> u32 {
    if is_fake_hkey(hKey) {
        if !lpcchClass.is_null() {
            *lpcchClass = 0;
        }
        return virtual_enum_key_ex(
            hKey,
            dwIndex,
            lpName as *mut c_void,
            lpcchName,
            lpftLastWriteTime,
            false,
        );
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        u32,
        *mut u8,
        *mut u32,
        *mut u32,
        *mut u8,
        *mut u32,
        *mut FILETIME,
    ) -> u32 = core::mem::transmute(ORIG_REG_ENUM_KEY_EX_A.load(Ordering::Acquire));
    orig(
        hKey,
        dwIndex,
        lpName,
        lpcchName,
        lpReserved,
        lpClass,
        lpcchClass,
        lpftLastWriteTime,
    )
}

unsafe extern "system" fn hook_RegEnumKeyExW(
    hKey: HKEY,
    dwIndex: u32,
    lpName: *mut u16,
    lpcchName: *mut u32,
    lpReserved: *mut u32,
    lpClass: *mut u16,
    lpcchClass: *mut u32,
    lpftLastWriteTime: *mut FILETIME,
) -> u32 {
    if is_fake_hkey(hKey) {
        if !lpcchClass.is_null() {
            *lpcchClass = 0;
        }
        return virtual_enum_key_ex(
            hKey,
            dwIndex,
            lpName as *mut c_void,
            lpcchName,
            lpftLastWriteTime,
            true,
        );
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        u32,
        *mut u16,
        *mut u32,
        *mut u32,
        *mut u16,
        *mut u32,
        *mut FILETIME,
    ) -> u32 = core::mem::transmute(ORIG_REG_ENUM_KEY_EX_W.load(Ordering::Acquire));
    orig(
        hKey,
        dwIndex,
        lpName,
        lpcchName,
        lpReserved,
        lpClass,
        lpcchClass,
        lpftLastWriteTime,
    )
}

unsafe extern "system" fn hook_RegQueryInfoKeyA(
    hKey: HKEY,
    lpClass: *mut u8,
    lpcchClass: *mut u32,
    lpReserved: *mut u32,
    lpcSubKeys: *mut u32,
    lpcMaxSubKeyLen: *mut u32,
    lpcMaxClassLen: *mut u32,
    lpcValues: *mut u32,
    lpcMaxValueNameLen: *mut u32,
    lpcMaxValueLen: *mut u32,
    lpcbSecurityDescriptor: *mut u32,
    lpftLastWriteTime: *mut FILETIME,
) -> u32 {
    if is_fake_hkey(hKey) {
        return virtual_query_info_key(
            hKey,
            lpcchClass,
            lpcSubKeys,
            lpcMaxSubKeyLen,
            lpcMaxClassLen,
            lpcValues,
            lpcMaxValueNameLen,
            lpcMaxValueLen,
            lpcbSecurityDescriptor,
            lpftLastWriteTime,
            false,
        );
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        *mut u8,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut FILETIME,
    ) -> u32 = core::mem::transmute(ORIG_REG_QUERY_INFO_KEY_A.load(Ordering::Acquire));
    orig(
        hKey,
        lpClass,
        lpcchClass,
        lpReserved,
        lpcSubKeys,
        lpcMaxSubKeyLen,
        lpcMaxClassLen,
        lpcValues,
        lpcMaxValueNameLen,
        lpcMaxValueLen,
        lpcbSecurityDescriptor,
        lpftLastWriteTime,
    )
}

unsafe extern "system" fn hook_RegQueryInfoKeyW(
    hKey: HKEY,
    lpClass: *mut u16,
    lpcchClass: *mut u32,
    lpReserved: *mut u32,
    lpcSubKeys: *mut u32,
    lpcMaxSubKeyLen: *mut u32,
    lpcMaxClassLen: *mut u32,
    lpcValues: *mut u32,
    lpcMaxValueNameLen: *mut u32,
    lpcMaxValueLen: *mut u32,
    lpcbSecurityDescriptor: *mut u32,
    lpftLastWriteTime: *mut FILETIME,
) -> u32 {
    if is_fake_hkey(hKey) {
        return virtual_query_info_key(
            hKey,
            lpcchClass,
            lpcSubKeys,
            lpcMaxSubKeyLen,
            lpcMaxClassLen,
            lpcValues,
            lpcMaxValueNameLen,
            lpcMaxValueLen,
            lpcbSecurityDescriptor,
            lpftLastWriteTime,
            true,
        );
    }
    let orig: unsafe extern "system" fn(
        HKEY,
        *mut u16,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut u32,
        *mut FILETIME,
    ) -> u32 = core::mem::transmute(ORIG_REG_QUERY_INFO_KEY_W.load(Ordering::Acquire));
    orig(
        hKey,
        lpClass,
        lpcchClass,
        lpReserved,
        lpcSubKeys,
        lpcMaxSubKeyLen,
        lpcMaxClassLen,
        lpcValues,
        lpcMaxValueNameLen,
        lpcMaxValueLen,
        lpcbSecurityDescriptor,
        lpftLastWriteTime,
    )
}
