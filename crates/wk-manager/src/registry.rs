//! Windows Registry helpers for Worms Armageddon (`LoadWormKitModules`, WA install path,
//! and `wkExPrivateCfg.dll` deployment / `WA.ini` profile switching).
//!
//! All runtime Registry <-> `WA.ini` virtualization is handled in-process by
//! `wkExPrivateCfg.dll` (IAT hook on `WA.exe`); WormKit Extreme never swaps or
//! overwrites the user's real `HKCU\Software\Team17SoftwareLTD\WormsArmageddon` tree.

use crate::embedded::{deploy_private_cfg_dll, remove_private_cfg_dll};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use wk_common::ini::{
    ensure_wa_ini_renderer, load_wa_ini_from_profile, save_wa_ini_to_profile,
    WA_RENDERER_D3D9_SHADER,
};
use wk_common::profiles::profile_wa_ini_path;
use wk_common::reg_tree::{reg_tree_to_wa_ini, RegTree, RegValue};

const WA_OPTIONS_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon\\Options";
const WA_ROOT_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon";

fn to_wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[allow(dead_code)]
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

pub fn write_hkcu_renderer(renderer: u32) -> Result<(), String> {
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
        let val_name = to_wide("Renderer");
        let rc2 = RegSetValueExW(
            hkey,
            val_name.as_ptr(),
            0,
            REG_DWORD,
            &renderer as *const u32 as *const u8,
            4,
        );
        RegCloseKey(hkey);
        if rc2 != 0 {
            return Err(format!("RegSetValueExW(Renderer) failed with error {}", rc2));
        }
        Ok(())
    }
}

/// Enforces Direct3D 9 (Shader Palette, `Renderer=4`) for WormBench (`wkLua.dll`).
/// - When `wkExPrivateCfg.dll` is enabled, updates `[Options] Renderer=4` in `WA.ini`
///   and saves it to the active profile slot without touching real HKCU.
/// - When `wkExPrivateCfg.dll` is disabled, writes `Renderer=4` to real HKCU (and
///   updates `WA.ini` if present).
pub fn enforce_wormbench_dx9_shader(
    wa_dir: &Path,
    private_cfg_enabled: bool,
    profile_name: &str,
) {
    if private_cfg_enabled {
        let _ = ensure_wa_ini_renderer(wa_dir, WA_RENDERER_D3D9_SHADER);
        let _ = save_wa_ini_to_profile(wa_dir, profile_name);
    } else {
        let _ = write_hkcu_renderer(WA_RENDERER_D3D9_SHADER);
        let _ = ensure_wa_ini_renderer(wa_dir, WA_RENDERER_D3D9_SHADER);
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

/// Read-only recursive export of `HKCU\Software\Team17SoftwareLTD\WormsArmageddon`.
pub fn export_wa_registry_tree() -> Result<RegTree, String> {
    let mut tree = RegTree::default();
    export_key_recursive(WA_ROOT_KEY, "", &mut tree)?;
    Ok(tree)
}

fn export_key_recursive(full_subkey: &str, rel_path: &str, tree: &mut RegTree) -> Result<(), String> {
    unsafe {
        let sk = to_wide(full_subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            sk.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS,
            &mut hkey,
        );
        if rc != 0 {
            return Ok(());
        }

        let mut values = BTreeMap::new();
        let mut idx: u32 = 0;
        let mut name_buf = vec![0u16; 1024];
        let mut data_buf = vec![0u8; 4096];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut ty: u32 = 0;
            let err = RegEnumValueW(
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
                    values.insert(val_name, RegValue::String(decode_reg_wide_string(raw)));
                }
                REG_EXPAND_SZ => {
                    values.insert(
                        val_name,
                        RegValue::ExpandString(decode_reg_wide_string(raw)),
                    );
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
            let err = RegEnumKeyExW(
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
        RegCloseKey(hkey);

        for sub in subkeys {
            let child_full = format!("{}\\{}", full_subkey, sub);
            let child_rel = if rel_path.is_empty() {
                sub
            } else {
                format!("{}\\{}", rel_path, sub)
            };
            export_key_recursive(&child_full, &child_rel, tree)?;
        }
        Ok(())
    }
}

fn decode_reg_wide_string(raw: &[u8]) -> String {
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    OsString::from_wide(&u16s[..end])
        .to_string_lossy()
        .into_owned()
}

/// Enables `wkExPrivateCfg.dll`: deploys the native IAT virtualizer DLL into
/// `<wa_dir>\wkExPrivateCfg.dll`, ensures `WA.ini` exists (seeding once from
/// real HKCU if neither `WA.ini` nor a saved profile slot exists yet), and
/// leaves the real Windows Registry untouched.
pub fn enable_private_cfg(
    wa_dir: &Path,
    profile_name: &str,
    wormkit_enabled: bool,
) -> Result<String, String> {
    deploy_private_cfg_dll(wa_dir)
        .map_err(|e| format!("Failed to deploy wkExPrivateCfg.dll: {}", e))?;

    if wormkit_enabled {
        let _ = write_hkcu_load_wormkit(true);
    }

    let wa_ini = wa_dir.join("WA.ini");
    let slot = profile_wa_ini_path(wa_dir, profile_name);
    if !wa_ini.is_file() && !slot.is_file() {
        if let Ok(live) = export_wa_registry_tree() {
            if !live.sections.is_empty() {
                let ini_text = reg_tree_to_wa_ini(&live);
                fs::write(&wa_ini, ini_text)
                    .map_err(|e| format!("Failed to write WA.ini: {}", e))?;
                let _ = save_wa_ini_to_profile(wa_dir, profile_name);
                return Ok(format!(
                    "wkExPrivateCfg.dll ENABLED (seeded WA.ini from Registry for '{}')",
                    profile_name
                ));
            }
        }
    }

    let created_default = load_wa_ini_from_profile(wa_dir, profile_name, wormkit_enabled)
        .map_err(|e| format!("Failed to prepare WA.ini: {}", e))?;
    if created_default {
        Ok(format!(
            "wkExPrivateCfg.dll ENABLED (created default WA.ini for '{}')",
            profile_name
        ))
    } else {
        Ok(format!(
            "wkExPrivateCfg.dll ENABLED (active WA.ini for '{}')",
            profile_name
        ))
    }
}

/// Disables `wkExPrivateCfg.dll`: saves `WA.ini` to the active profile slot and
/// removes `wkExPrivateCfg.dll` from `<wa_dir>` so `WA.exe` uses real HKCU again.
pub fn disable_private_cfg(wa_dir: &Path, profile_name: &str) -> Result<String, String> {
    let _ = save_wa_ini_to_profile(wa_dir, profile_name);
    remove_private_cfg_dll(wa_dir)
        .map_err(|e| format!("Failed to remove wkExPrivateCfg.dll: {}", e))?;
    Ok("wkExPrivateCfg.dll DISABLED (WA.exe will use real Windows Registry)".to_string())
}

/// Switches the active profile's `WA.ini` while `wkExPrivateCfg.dll` is enabled.
/// Never modifies the Windows Registry.
pub fn switch_private_cfg_profile(
    wa_dir: &Path,
    old_profile: &str,
    new_profile: &str,
    wormkit_enabled: bool,
) -> Result<(), String> {
    let _ = save_wa_ini_to_profile(wa_dir, old_profile);
    let _ = load_wa_ini_from_profile(wa_dir, new_profile, wormkit_enabled)
        .map_err(|e| format!("Failed to switch WA.ini profile: {}", e))?;
    Ok(())
}

/// Imports the user's live real HKCU Registry (read-only) into `WA.ini` and the
/// active profile slot, and ensures `wkExPrivateCfg.dll` is deployed.
pub fn import_registry_to_wa_ini(wa_dir: &Path, profile_name: &str) -> Result<String, String> {
    let live = export_wa_registry_tree()?;
    let ini_text = reg_tree_to_wa_ini(&live);
    let wa_ini = wa_dir.join("WA.ini");
    fs::write(&wa_ini, ini_text).map_err(|e| format!("Failed to write WA.ini: {}", e))?;
    save_wa_ini_to_profile(wa_dir, profile_name)
        .map_err(|e| format!("Failed to save profile WA.ini: {}", e))?;
    deploy_private_cfg_dll(wa_dir)
        .map_err(|e| format!("Failed to deploy wkExPrivateCfg.dll: {}", e))?;
    Ok(format!(
        "Imported Registry into WA.ini for profile '{}' and enabled wkExPrivateCfg.dll",
        profile_name
    ))
}
