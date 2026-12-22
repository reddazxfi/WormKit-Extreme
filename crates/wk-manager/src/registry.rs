//! Windows Registry helpers for Worms Armageddon (`LoadWormKitModules` and WA install path).

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ,
};

const WA_OPTIONS_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon\\Options";
const WA_ROOT_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon";

fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn read_hkcu_load_wormkit() -> Option<bool> {
    unsafe {
        let subkey = to_wide(WA_OPTIONS_KEY);
        let mut hkey: HKEY = ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        ) != 0
        {
            return None;
        }
        let val_name = to_wide("LoadWormKitModules");
        let mut data: u32 = 0;
        let mut data_len: u32 = 4;
        let mut ty: u32 = 0;
        let res = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            ptr::null_mut(),
            &mut ty,
            &mut data as *mut u32 as *mut u8,
            &mut data_len,
        );
        RegCloseKey(hkey);
        if res == 0 && ty == REG_DWORD {
            Some(data != 0)
        } else {
            None
        }
    }
}

pub fn write_hkcu_load_wormkit(enabled: bool) -> Result<(), String> {
    unsafe {
        let subkey = to_wide(WA_OPTIONS_KEY);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_SET_VALUE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        );
        if rc != 0 {
            return Err(format!("RegCreateKeyExW failed with error {}", rc));
        }
        let val_name = to_wide("LoadWormKitModules");
        let val: u32 = if enabled { 1 } else { 0 };
        let rc2 = RegSetValueExW(
            hkey,
            val_name.as_ptr(),
            0,
            REG_DWORD,
            &val as *const u32 as *const u8,
            4,
        );
        RegCloseKey(hkey);
        if rc2 != 0 {
            return Err(format!("RegSetValueExW failed with error {}", rc2));
        }
        Ok(())
    }
}

/// Auto-detects the Worms Armageddon directory:
/// 1. Current executable directory (if `WA.exe` exists there)
/// 2. Current working directory (if `WA.exe` exists there)
/// 3. HKCU / HKLM WA Registry `Path`
/// 4. Common Steam / GOG install locations
pub fn detect_wa_dir() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("WA.exe").is_file() {
                return Some(dir.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("WA.exe").is_file() {
            return Some(cwd);
        }
    }
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        if let Some(p) = read_reg_string(root, WA_ROOT_KEY, "PATH") {
            let pb = PathBuf::from(p);
            if pb.join("WA.exe").is_file() {
                return Some(pb);
            }
        }
    }
    let common = [
        r"C:\Program Files (x86)\Steam\steamapps\common\Worms Armageddon",
        r"C:\Program Files\Steam\steamapps\common\Worms Armageddon",
        r"C:\GOG Games\Worms Armageddon",
        r"C:\Team17\Worms Armageddon",
    ];
    for c in common {
        let pb = PathBuf::from(c);
        if pb.join("WA.exe").is_file() {
            return Some(pb);
        }
    }
    None
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let sk = to_wide(subkey);
        let mut hkey: HKEY = ptr::null_mut();
        if RegOpenKeyExW(root, sk.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) != 0 {
            return None;
        }
        let vn = to_wide(value_name);
        let mut ty: u32 = 0;
        let mut buf = vec![0u16; 512];
        let mut bytes_len: u32 = (buf.len() * 2) as u32;
        let rc = RegQueryValueExW(
            hkey,
            vn.as_ptr(),
            ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr() as *mut u8,
            &mut bytes_len,
        );
        RegCloseKey(hkey);
        if rc == 0 && ty == REG_SZ && bytes_len >= 2 {
            let u16_len = (bytes_len as usize) / 2;
            let trimmed = buf[..u16_len]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(u16_len);
            Some(OsString::from_wide(&buf[..trimmed]).to_string_lossy().into_owned())
        } else {
            None
        }
    }
}
