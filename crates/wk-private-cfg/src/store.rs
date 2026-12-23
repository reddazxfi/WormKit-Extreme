//! In-memory `RegTree` + `WA.ini` persistence, mtime hot-reload, and one-time
//! first-run seeding from real HKCU (using dynamic `GetProcAddress` on already-
//! loaded `advapi32.dll` so `wkExPrivateCfg.dll` has zero static `advapi32` imports).

use crate::handles::HandleTable;
use core::ffi::c_void;
use core::ptr;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, FILETIME};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesExW, GetFileExInfoStandard, MoveFileExW, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, REG_BINARY, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ,
};
use wk_common::reg_tree::{
    parse_wa_ini_to_reg_tree, reg_tree_to_wa_ini, RegTree, RegValue,
};

const WA_ROOT_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon";

pub struct StoreState {
    pub initialized: bool,
    pub wa_ini_path: PathBuf,
    pub tree: RegTree,
    pub dirty: bool,
    pub last_mtime: Option<(u32, u32)>,
    pub handles: HandleTable,
}

static STORE: OnceLock<Mutex<StoreState>> = OnceLock::new();
static WA_INI_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn set_wa_ini_path(path: PathBuf) {
    let _ = WA_INI_PATH.set(path);
}

pub fn store() -> &'static Mutex<StoreState> {
    STORE.get_or_init(|| {
        let path = WA_INI_PATH
            .get()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("WA.ini"));
        Mutex::new(StoreState {
            initialized: false,
            wa_ini_path: path,
            tree: RegTree::default(),
            dirty: false,
            last_mtime: None,
            handles: HandleTable::default(),
        })
    })
}

/// Best-effort flush on `DLL_PROCESS_DETACH` — never blocks if lock is contended.
pub fn flush_on_detach() {
    if let Some(m) = STORE.get() {
        if let Ok(mut guard) = m.try_lock() {
            if guard.initialized && guard.dirty {
                guard.flush();
            }
        }
    }
}

impl StoreState {
    /// Lazy-initializes from `WA.ini` (or seeds once from real HKCU if `WA.ini`
    /// does not exist yet). Must only be called outside `DllMain`.
    pub fn ensure_initialized(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        if self.wa_ini_path.is_file() {
            self.reload_from_disk();
        } else {
            // First run with no WA.ini: seed once from real HKCU so the player's
            // existing WA configuration is preserved seamlessly.
            if let Some(seeded) = unsafe { seed_from_real_hkcu() } {
                self.tree = seeded;
            }
            self.dirty = true;
            self.flush();
        }
    }

    /// Checks `WA.ini`'s last-write timestamp when clean and reloads if edited
    /// externally while `WA.exe` is running.
    pub fn ensure_fresh(&mut self) {
        self.ensure_initialized();
        if self.dirty {
            return;
        }
        let mtime = get_file_mtime(&self.wa_ini_path);
        if mtime.is_some() && mtime != self.last_mtime {
            self.reload_from_disk();
        }
    }

    fn reload_from_disk(&mut self) {
        if let Ok(text) = fs::read_to_string(&self.wa_ini_path) {
            if let Ok(parsed) = parse_wa_ini_to_reg_tree(&text) {
                self.tree = parsed;
                self.last_mtime = get_file_mtime(&self.wa_ini_path);
            }
        }
    }

    /// Atomically flushes the in-memory `RegTree` to `WA.ini` via `WA.ini.tmp`.
    pub fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        let text = reg_tree_to_wa_ini(&self.tree);
        let tmp_path = self.wa_ini_path.with_extension("ini.tmp");
        let atomic_ok = if fs::write(&tmp_path, text.as_bytes()).is_ok() {
            let src_w = to_wide_os(tmp_path.as_os_str());
            let dst_w = to_wide_os(self.wa_ini_path.as_os_str());
            unsafe {
                MoveFileExW(
                    src_w.as_ptr(),
                    dst_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                ) != 0
            }
        } else {
            false
        };
        if !atomic_ok {
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::write(&self.wa_ini_path, text.as_bytes());
        }
        self.last_mtime = get_file_mtime(&self.wa_ini_path);
        self.dirty = false;
    }
}

fn to_wide_str(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(core::iter::once(0))
        .collect()
}

fn to_wide_os(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(core::iter::once(0)).collect()
}

fn get_file_mtime(path: &Path) -> Option<(u32, u32)> {
    let wide = to_wide_os(path.as_os_str());
    let mut data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { core::mem::zeroed() };
    let ok = unsafe {
        GetFileAttributesExW(
            wide.as_ptr(),
            GetFileExInfoStandard,
            &mut data as *mut WIN32_FILE_ATTRIBUTE_DATA as *mut c_void,
        )
    };
    if ok != 0 {
        let ft: FILETIME = data.ftLastWriteTime;
        Some((ft.dwLowDateTime, ft.dwHighDateTime))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Dynamic advapi32.dll reader for one-time first-run HKCU seeding
// ---------------------------------------------------------------------------

type RegOpenKeyExWFn = unsafe extern "system" fn(
    hkey: HKEY,
    lpsubkey: *const u16,
    uloptions: u32,
    samdesired: u32,
    phkresult: *mut HKEY,
) -> u32;

type RegEnumValueWFn = unsafe extern "system" fn(
    hkey: HKEY,
    dwindex: u32,
    lpvaluename: *mut u16,
    lpcchvaluename: *mut u32,
    lpreserved: *mut u32,
    lptype: *mut u32,
    lpdata: *mut u8,
    lpcbdata: *mut u32,
) -> u32;

type RegEnumKeyExWFn = unsafe extern "system" fn(
    hkey: HKEY,
    dwindex: u32,
    lpname: *mut u16,
    lpcchname: *mut u32,
    lpreserved: *mut u32,
    lpclass: *mut u16,
    lpcchclass: *mut u32,
    lpftlastwritetime: *mut FILETIME,
) -> u32;

type RegCloseKeyFn = unsafe extern "system" fn(hkey: HKEY) -> u32;

struct AdvapiReader {
    open_w: RegOpenKeyExWFn,
    enum_val_w: RegEnumValueWFn,
    enum_key_w: RegEnumKeyExWFn,
    close_key: RegCloseKeyFn,
}

unsafe fn seed_from_real_hkcu() -> Option<RegTree> {
    let (mut open_p, mut enum_val_p, mut enum_key_p, mut close_p) =
        crate::hooks::orig_advapi_for_seed();
    if open_p == 0 || enum_val_p == 0 || enum_key_p == 0 || close_p == 0 {
        let mod_name = to_wide_str("advapi32.dll");
        let hmod = GetModuleHandleW(mod_name.as_ptr());
        if hmod.is_null() {
            return None;
        }
        if open_p == 0 {
            open_p = GetProcAddress(hmod, b"RegOpenKeyExW\0".as_ptr())? as usize;
        }
        if enum_val_p == 0 {
            enum_val_p = GetProcAddress(hmod, b"RegEnumValueW\0".as_ptr())? as usize;
        }
        if enum_key_p == 0 {
            enum_key_p = GetProcAddress(hmod, b"RegEnumKeyExW\0".as_ptr())? as usize;
        }
        if close_p == 0 {
            close_p = GetProcAddress(hmod, b"RegCloseKey\0".as_ptr())? as usize;
        }
    }

    let api = AdvapiReader {
        open_w: core::mem::transmute(open_p),
        enum_val_w: core::mem::transmute(enum_val_p),
        enum_key_w: core::mem::transmute(enum_key_p),
        close_key: core::mem::transmute(close_p),
    };

    let mut tree = RegTree::default();
    read_hkcu_recursive(&api, WA_ROOT_KEY, "", &mut tree);
    if tree.sections.is_empty() {
        None
    } else {
        Some(tree)
    }
}

unsafe fn read_hkcu_recursive(
    api: &AdvapiReader,
    full_subkey: &str,
    rel_path: &str,
    tree: &mut RegTree,
) {
    let sk = to_wide_str(full_subkey);
    let mut hkey: HKEY = ptr::null_mut();
    if (api.open_w)(
        HKEY_CURRENT_USER,
        sk.as_ptr(),
        0,
        KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
        &mut hkey,
    ) != 0
    {
        return;
    }

    let mut values = BTreeMap::new();
    let mut idx: u32 = 0;
    let mut name_buf = vec![0u16; 1024];
    let mut data_buf = vec![0u8; 4096];

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut ty: u32 = 0;
        let err = (api.enum_val_w)(
            hkey,
            idx,
            name_buf.as_mut_ptr(),
            &mut name_len,
            ptr::null_mut(),
            &mut ty,
            data_buf.as_mut_ptr(),
            &mut data_len,
        );
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if err == 234 {
            if data_len as usize > data_buf.len() {
                data_buf.resize(data_len as usize + 64, 0);
                continue;
            }
            if name_buf.len() < 32_768 {
                let next = (name_buf.len() * 2).min(32_768);
                name_buf.resize(next, 0);
                continue;
            }
            idx += 1;
            continue;
        }
        idx += 1;
        if err != 0 {
            continue;
        }
        let val_name = OsString::from_wide(&name_buf[..name_len as usize])
            .to_string_lossy()
            .into_owned();
        let raw = &data_buf[..data_len as usize];
        match ty {
            REG_DWORD if raw.len() == 4 => {
                let v = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                values.insert(val_name, RegValue::Dword(v));
            }
            REG_SZ => {
                values.insert(val_name, RegValue::String(decode_utf16_bytes(raw)));
            }
            REG_EXPAND_SZ => {
                values.insert(val_name, RegValue::ExpandString(decode_utf16_bytes(raw)));
            }
            REG_BINARY => {
                values.insert(val_name, RegValue::Binary(raw.to_vec()));
            }
            other => {
                values.insert(
                    val_name,
                    RegValue::Raw {
                        reg_type: other,
                        data: raw.to_vec(),
                    },
                );
            }
        }
    }
    tree.sections.insert(rel_path.to_string(), values);

    let mut subkeys = Vec::new();
    let mut s_idx: u32 = 0;
    loop {
        let mut sub_len = name_buf.len() as u32;
        let err = (api.enum_key_w)(
            hkey,
            s_idx,
            name_buf.as_mut_ptr(),
            &mut sub_len,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if err == 234 && name_buf.len() < 32_768 {
            let next = (name_buf.len() * 2).min(32_768);
            name_buf.resize(next, 0);
            continue;
        }
        s_idx += 1;
        if err == 0 {
            let sub_name = OsString::from_wide(&name_buf[..sub_len as usize])
                .to_string_lossy()
                .into_owned();
            subkeys.push(sub_name);
        }
    }
    (api.close_key)(hkey);

    for sub in subkeys {
        let child_full = format!("{}\\{}", full_subkey, sub);
        let child_rel = if rel_path.is_empty() {
            sub
        } else {
            format!("{}\\{}", rel_path, sub)
        };
        read_hkcu_recursive(api, &child_full, &child_rel, tree);
    }
}

fn decode_utf16_bytes(raw: &[u8]) -> String {
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    OsString::from_wide(&u16s[..end])
        .to_string_lossy()
        .into_owned()
}
