//! Windows Registry helpers for Worms Armageddon (`LoadWormKitModules`, WA install path,
//! and `wkExPrivateCfg` lossless HKCU <-> `WA.ini` swapping).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_SZ,
};
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE};
use wk_common::ini::{load_wa_ini_from_profile, save_wa_ini_to_profile};
use wk_common::profiles::{ManagerConfig, META_DIR_NAME};

const WA_OPTIONS_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon\\Options";
const WA_ROOT_KEY: &str = "Software\\Team17SoftwareLTD\\WormsArmageddon";
const REGISTRY_BACKUP_FILE: &str = "registry_backup.json";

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

// ---------------------------------------------------------------------------
// wkExPrivateCfg: Lossless HKCU <-> WA.ini Swapper
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "value")]
pub enum RegValue {
    Dword(u32),
    String(String),
    ExpandString(String),
    Binary(Vec<u8>),
    Raw { reg_type: u32, data: Vec<u8> },
}

/// Recursive snapshot of `HKCU\Software\Team17SoftwareLTD\WormsArmageddon`.
/// Keys are relative subkey paths (empty string `""` for root key values).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegTree {
    pub sections: BTreeMap<String, BTreeMap<String, RegValue>>,
}

pub fn registry_backup_path(wa_dir: &Path) -> PathBuf {
    wa_dir.join(META_DIR_NAME).join(REGISTRY_BACKUP_FILE)
}

pub fn backup_exists(wa_dir: &Path) -> bool {
    registry_backup_path(wa_dir).is_file()
}

pub fn save_registry_backup(wa_dir: &Path, tree: &RegTree) -> Result<(), String> {
    let dir = wa_dir.join(META_DIR_NAME);
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create .wkmanager dir: {}", e))?;
    let json = serde_json::to_string_pretty(tree)
        .map_err(|e| format!("Failed to serialize registry backup: {}", e))?;
    fs::write(registry_backup_path(wa_dir), json)
        .map_err(|e| format!("Failed to write registry backup: {}", e))
}

pub fn load_registry_backup(wa_dir: &Path) -> Option<RegTree> {
    let text = fs::read_to_string(registry_backup_path(wa_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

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
                // ERROR_MORE_DATA: grow whichever buffer was too small and retry this index
                if data_len as usize > data_buf.len() {
                    data_buf.resize(data_len as usize + 64, 0);
                    continue;
                }
                if name_buf.len() < 32_768 {
                    let next = (name_buf.len() * 2).min(32_768);
                    name_buf.resize(next, 0);
                    continue;
                }
                // Guard against pathological infinite loops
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

/// Writes a `RegTree` back into `HKCU\Software\Team17SoftwareLTD\WormsArmageddon`.
/// When `clear_extra` is true, deletes values and subkeys absent from `tree` so
/// restoring a backup produces a clean revert.
pub fn import_wa_registry_tree(tree: &RegTree, clear_extra: bool) -> Result<(), String> {
    if clear_extra {
        let current = export_wa_registry_tree()?;
        // Remove extra values inside keys that exist in both or only in current
        for (rel, cur_vals) in &current.sections {
            let full = if rel.is_empty() {
                WA_ROOT_KEY.to_string()
            } else {
                format!("{}\\{}", WA_ROOT_KEY, rel)
            };
            let target_vals = tree.sections.get(rel);
            unsafe {
                let sk = to_wide(&full);
                let mut hkey: HKEY = ptr::null_mut();
                let open_rc =
                    RegOpenKeyExW(HKEY_CURRENT_USER, sk.as_ptr(), 0, KEY_SET_VALUE, &mut hkey);
                if open_rc == 0 {
                    let mut first_err: Option<String> = None;
                    for name in cur_vals.keys() {
                        let keep = target_vals.map(|m| m.contains_key(name)).unwrap_or(false);
                        if !keep {
                            let vn = to_wide(name);
                            let rc = RegDeleteValueW(hkey, vn.as_ptr());
                            if rc != 0 && rc != ERROR_FILE_NOT_FOUND && first_err.is_none() {
                                first_err = Some(format!(
                                    "RegDeleteValueW({}\\{}) failed with error {}",
                                    full, name, rc
                                ));
                            }
                        }
                    }
                    RegCloseKey(hkey);
                    if let Some(e) = first_err {
                        return Err(e);
                    }
                }
            }
        }
        // Remove extra empty subkeys deepest-first (never delete an implicit ancestor of a target key)
        let target_keys_lower: Vec<String> = tree
            .sections
            .keys()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let mut extra_keys: Vec<&String> = current
            .sections
            .keys()
            .filter(|k| {
                if k.is_empty() || tree.sections.contains_key(*k) {
                    return false;
                }
                let kl = k.to_ascii_lowercase();
                let prefix = format!("{}\\", kl);
                !target_keys_lower
                    .iter()
                    .any(|tk| tk == &kl || tk.starts_with(&prefix))
            })
            .collect();
        extra_keys.sort_by(|a, b| b.len().cmp(&a.len()));
        for rel in extra_keys {
            let full = format!("{}\\{}", WA_ROOT_KEY, rel);
            unsafe {
                let sk = to_wide(&full);
                let rc = RegDeleteKeyW(HKEY_CURRENT_USER, sk.as_ptr());
                if rc != 0 && rc != ERROR_FILE_NOT_FOUND {
                    return Err(format!("RegDeleteKeyW({}) failed with error {}", full, rc));
                }
            }
        }
    }

    for (rel, vals) in &tree.sections {
        let full = if rel.is_empty() {
            WA_ROOT_KEY.to_string()
        } else {
            format!("{}\\{}", WA_ROOT_KEY, rel)
        };
        unsafe {
            let sk = to_wide(&full);
            let mut hkey: HKEY = ptr::null_mut();
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sk.as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_SET_VALUE,
                ptr::null(),
                &mut hkey,
                ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("RegCreateKeyExW({}) failed with error {}", full, rc));
            }
            let mut first_err: Option<String> = None;
            for (name, val) in vals {
                let vn = to_wide(name);
                let set_rc = match val {
                    RegValue::Dword(d) => {
                        let bytes = d.to_le_bytes();
                        RegSetValueExW(hkey, vn.as_ptr(), 0, REG_DWORD, bytes.as_ptr(), 4)
                    }
                    RegValue::String(s) => {
                        let wide = to_wide(s);
                        let byte_len = (wide.len() * 2) as u32;
                        RegSetValueExW(
                            hkey,
                            vn.as_ptr(),
                            0,
                            REG_SZ,
                            wide.as_ptr() as *const u8,
                            byte_len,
                        )
                    }
                    RegValue::ExpandString(s) => {
                        let wide = to_wide(s);
                        let byte_len = (wide.len() * 2) as u32;
                        RegSetValueExW(
                            hkey,
                            vn.as_ptr(),
                            0,
                            REG_EXPAND_SZ,
                            wide.as_ptr() as *const u8,
                            byte_len,
                        )
                    }
                    RegValue::Binary(b) => RegSetValueExW(
                        hkey,
                        vn.as_ptr(),
                        0,
                        REG_BINARY,
                        b.as_ptr(),
                        b.len() as u32,
                    ),
                    RegValue::Raw { reg_type, data } => RegSetValueExW(
                        hkey,
                        vn.as_ptr(),
                        0,
                        *reg_type,
                        data.as_ptr(),
                        data.len() as u32,
                    ),
                };
                if set_rc != 0 && first_err.is_none() {
                    first_err = Some(format!(
                        "RegSetValueExW({}\\{}) failed with error {}",
                        full, name, set_rc
                    ));
                }
            }
            RegCloseKey(hkey);
            if let Some(e) = first_err {
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Formats a `RegTree` into human-readable, lossless typed `WA.ini` text.
/// Format:
///   - Root values live under `[Root]`; subkeys become `[Options]`, `[NetSettings]`, etc.
///   - Plain integers -> `REG_DWORD`
///   - Quoted strings `"..."` -> `REG_SZ`
///   - `expand:"..."` -> `REG_EXPAND_SZ`
///   - `hex:aa,bb,...` -> `REG_BINARY`
///   - `hex(t):aa,bb,...` -> arbitrary Registry type `t` (hex, matching `.reg` format)
pub fn reg_tree_to_wa_ini(tree: &RegTree) -> String {
    let mut out = String::new();
    out.push_str("; Worms Armageddon config managed by WormKit Extreme (wkExPrivateCfg)\r\n");
    out.push_str(
        "; Integers = REG_DWORD, \"quoted\" = REG_SZ, expand:\"...\" = REG_EXPAND_SZ, hex:... = REG_BINARY, hex(t):... = raw type\r\n",
    );

    let mut sections: Vec<(&String, &BTreeMap<String, RegValue>)> =
        tree.sections.iter().collect();
    sections.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (rel, vals) in sections {
        if rel.is_empty() && vals.is_empty() {
            continue;
        }
        let sec_name = if rel.is_empty() { "Root" } else { rel.as_str() };
        out.push_str(&format!("\r\n[{}]\r\n", sec_name));
        for (k, v) in vals {
            let key_label = if k.is_empty() { "@" } else { k.as_str() };
            match v {
                RegValue::Dword(d) => out.push_str(&format!("{}={}\r\n", key_label, d)),
                RegValue::String(s) => {
                    out.push_str(&format!("{}=\"{}\"\r\n", key_label, escape_ini_string(s)));
                }
                RegValue::ExpandString(s) => {
                    out.push_str(&format!(
                        "{}=expand:\"{}\"\r\n",
                        key_label,
                        escape_ini_string(s)
                    ));
                }
                RegValue::Binary(bytes) => {
                    out.push_str(&format!("{}={}\r\n", key_label, format!("hex:{}", format_hex_bytes(bytes))));
                }
                RegValue::Raw { reg_type, data } => {
                    out.push_str(&format!(
                        "{}=hex({:x}):{}\r\n",
                        key_label,
                        reg_type,
                        format_hex_bytes(data)
                    ));
                }
            }
        }
    }
    out
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    hex.join(",")
}

fn escape_ini_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn parse_hex_bytes(hex_body: &str, key: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    for part in hex_body.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let b = u8::from_str_radix(p, 16)
            .map_err(|_| format!("Invalid hex byte '{}' in WA.ini key '{}'", p, key))?;
        bytes.push(b);
    }
    Ok(bytes)
}

/// Parses a typed `WA.ini` file back into a `RegTree`.
pub fn wa_ini_to_reg_tree(wa_ini_path: &Path) -> Result<RegTree, String> {
    let text = fs::read_to_string(wa_ini_path)
        .map_err(|e| format!("Failed to read WA.ini: {}", e))?;
    parse_wa_ini_to_reg_tree(&text)
}

/// Parses typed `WA.ini` text back into a `RegTree`.
pub fn parse_wa_ini_to_reg_tree(text: &str) -> Result<RegTree, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut tree = RegTree::default();
    let mut current_sec = "Options".to_string();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            let name = line[1..line.len() - 1].trim();
            current_sec = if name.eq_ignore_ascii_case("Root") {
                String::new()
            } else {
                name.to_string()
            };
            tree.sections.entry(current_sec.clone()).or_default();
            continue;
        }
        let Some((k, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key_trimmed = k.trim();
        let key = if key_trimmed == "@" {
            String::new()
        } else if key_trimmed.is_empty() {
            continue;
        } else {
            key_trimmed.to_string()
        };
        let val_str = strip_inline_comment(v_raw.trim());

        let parsed = if val_str.starts_with('"') && val_str.ends_with('"') && val_str.len() >= 2 {
            let inner = &val_str[1..val_str.len() - 1];
            RegValue::String(unescape_ini_string(inner))
        } else if let Some(rest) = val_str.strip_prefix("expand:") {
            if rest.starts_with('"') && rest.ends_with('"') && rest.len() >= 2 {
                let inner = &rest[1..rest.len() - 1];
                RegValue::ExpandString(unescape_ini_string(inner))
            } else {
                RegValue::ExpandString(unescape_ini_string(rest))
            }
        } else if let Some(hex_body) = val_str.strip_prefix("hex:") {
            RegValue::Binary(parse_hex_bytes(hex_body, &key)?)
        } else if let Some(after_prefix) = val_str.strip_prefix("hex(") {
            let Some((ty_hex, body)) = after_prefix.split_once("):") else {
                return Err(format!("Malformed hex(type): value for WA.ini key '{}'", key));
            };
            let reg_type = u32::from_str_radix(ty_hex.trim(), 16).map_err(|_| {
                format!(
                    "Invalid registry type '{}' in WA.ini key '{}'",
                    ty_hex.trim(),
                    key
                )
            })?;
            let data = parse_hex_bytes(body, &key)?;
            RegValue::Raw { reg_type, data }
        } else if let Ok(n) = val_str.parse::<u32>() {
            RegValue::Dword(n)
        } else if let Some(h) = val_str
            .strip_prefix("0x")
            .or_else(|| val_str.strip_prefix("0X"))
        {
            if let Ok(n) = u32::from_str_radix(h, 16) {
                RegValue::Dword(n)
            } else {
                RegValue::String(val_str.to_string())
            }
        } else {
            RegValue::String(val_str.to_string())
        };

        tree.sections
            .entry(current_sec.clone())
            .or_default()
            .insert(key, parsed);
    }
    Ok(tree)
}

fn strip_inline_comment(val: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut prev_ws = false;
    for (idx, ch) in val.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            prev_ws = false;
            continue;
        }
        if ch == '"' {
            in_quotes = true;
            prev_ws = false;
        } else if (ch == ';' || ch == '#') && prev_ws {
            return val[..idx].trim_end();
        } else {
            prev_ws = ch.is_whitespace();
        }
    }
    val
}

fn unescape_ini_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('r') => out.push('\r'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Enables `wkExPrivateCfg`: snapshots real HKCU Registry if not yet backed up,
/// loads/creates `WA.ini` for the active profile, and applies it to HKCU.
pub fn enable_private_cfg(
    wa_dir: &Path,
    profile_name: &str,
    wormkit_enabled: bool,
) -> Result<String, String> {
    if !backup_exists(wa_dir) {
        let snap = export_wa_registry_tree()?;
        save_registry_backup(wa_dir, &snap)?;
    }
    let created_default = load_wa_ini_from_profile(wa_dir, profile_name, wormkit_enabled)
        .map_err(|e| format!("Failed to prepare WA.ini: {}", e))?;
    apply_wa_ini_to_registry(wa_dir)?;
    if created_default {
        Ok(format!(
            "wkExPrivateCfg ENABLED (created default WA.ini for '{}')",
            profile_name
        ))
    } else {
        Ok(format!(
            "wkExPrivateCfg ENABLED (applied WA.ini for '{}')",
            profile_name
        ))
    }
}

/// Disables `wkExPrivateCfg`: saves `WA.ini` to the active profile slot, restores
/// the backed-up real HKCU Registry tree, and deletes the backup snapshot so a future
/// re-enable captures any edits made while `wkExPrivateCfg` was off.
pub fn disable_private_cfg(wa_dir: &Path, profile_name: &str) -> Result<String, String> {
    let _ = save_wa_ini_to_profile(wa_dir, profile_name);
    if let Some(backup) = load_registry_backup(wa_dir) {
        import_wa_registry_tree(&backup, true)?;
        let _ = fs::remove_file(registry_backup_path(wa_dir));
        Ok("wkExPrivateCfg DISABLED (restored original Registry settings)".to_string())
    } else {
        Ok("wkExPrivateCfg DISABLED (no Registry backup found; left HKCU unchanged)".to_string())
    }
}

/// Switches the active profile's `WA.ini` while `wkExPrivateCfg` is enabled.
pub fn switch_private_cfg_profile(
    wa_dir: &Path,
    old_profile: &str,
    new_profile: &str,
    wormkit_enabled: bool,
) -> Result<(), String> {
    let _ = save_wa_ini_to_profile(wa_dir, old_profile);
    let _ = load_wa_ini_from_profile(wa_dir, new_profile, wormkit_enabled)
        .map_err(|e| format!("Failed to switch WA.ini profile: {}", e))?;
    apply_wa_ini_to_registry(wa_dir)
}

/// Parses `WA.ini` and applies it cleanly to `HKCU\Software\Team17SoftwareLTD\WormsArmageddon`.
/// When a baseline `registry_backup.json` exists, resets HKCU to that baseline first so
/// keys added by a previous profile never leak into the active profile (while preserving
/// baseline values like `PATH` if `WA.ini` only contains a subset of keys).
pub fn apply_wa_ini_to_registry(wa_dir: &Path) -> Result<(), String> {
    let wa_ini = wa_dir.join("WA.ini");
    if !wa_ini.is_file() {
        return Ok(());
    }
    let tree = wa_ini_to_reg_tree(&wa_ini)?;
    if let Some(backup) = load_registry_backup(wa_dir) {
        import_wa_registry_tree(&backup, true)?;
    }
    import_wa_registry_tree(&tree, false)
}

/// Exports current `HKCU\Software\Team17SoftwareLTD\WormsArmageddon` back into `WA.ini`
/// and saves it to the active profile slot. Skips rewriting `WA.ini` if its parsed tree
/// already matches HKCU (preserving user comments and formatting).
pub fn sync_registry_to_wa_ini(wa_dir: &Path, profile_name: &str) -> Result<(), String> {
    let tree = export_wa_registry_tree()?;
    let wa_ini = wa_dir.join("WA.ini");
    let unchanged = wa_ini.is_file() && wa_ini_to_reg_tree(&wa_ini).ok().as_ref() == Some(&tree);
    if !unchanged {
        let ini_text = reg_tree_to_wa_ini(&tree);
        fs::write(&wa_ini, ini_text).map_err(|e| format!("Failed to write WA.ini: {}", e))?;
    }
    save_wa_ini_to_profile(wa_dir, profile_name)
        .map_err(|e| format!("Failed to save profile WA.ini: {}", e))?;
    Ok(())
}

/// Imports the user's real Registry (backup if `wkExPrivateCfg` is already ON,
/// otherwise live HKCU) into `WA.ini` and the active profile slot, then applies it.
pub fn import_registry_to_wa_ini(
    wa_dir: &Path,
    profile_name: &str,
    private_cfg_currently_on: bool,
) -> Result<String, String> {
    let source_tree = if private_cfg_currently_on {
        if let Some(backup) = load_registry_backup(wa_dir) {
            backup
        } else {
            export_wa_registry_tree()?
        }
    } else {
        let live = export_wa_registry_tree()?;
        save_registry_backup(wa_dir, &live)?;
        live
    };

    let ini_text = reg_tree_to_wa_ini(&source_tree);
    let wa_ini = wa_dir.join("WA.ini");
    fs::write(&wa_ini, ini_text).map_err(|e| format!("Failed to write WA.ini: {}", e))?;
    save_wa_ini_to_profile(wa_dir, profile_name)
        .map_err(|e| format!("Failed to save profile WA.ini: {}", e))?;
    import_wa_registry_tree(&source_tree, true)?;
    Ok(format!(
        "Imported Registry into WA.ini for profile '{}' and enabled wkExPrivateCfg",
        profile_name
    ))
}

/// Spawns a lightweight background thread that waits for `WA.exe` (`pid`) to exit
/// and writes back any HKCU changes into `WA.ini` and the active profile slot — only
/// if `wkExPrivateCfg` is still enabled and the same profile is still active.
pub fn spawn_wa_ini_writeback_watcher(pid: u32, wa_dir: PathBuf, profile_name: String) {
    std::thread::spawn(move || unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return;
        }
        WaitForSingleObject(handle, INFINITE);
        CloseHandle(handle);
        let cfg = ManagerConfig::load(&wa_dir);
        if cfg.private_cfg_enabled && cfg.active_profile.eq_ignore_ascii_case(&profile_name) {
            let _ = sync_registry_to_wa_ini(&wa_dir, &profile_name);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_tree_wa_ini_roundtrip_all_types() {
        let mut tree = RegTree::default();
        let mut root_vals = BTreeMap::new();
        root_vals.insert(
            "PATH".into(),
            RegValue::String(r"D:\Worms Armageddon\new\test".into()),
        );
        root_vals.insert("EmptyStr".into(), RegValue::String(String::new()));
        root_vals.insert(
            "MultiLine".into(),
            RegValue::String("line1\r\nline2\t\"quoted\"\\end".into()),
        );
        tree.sections.insert(String::new(), root_vals);

        let mut opts = BTreeMap::new();
        opts.insert("LoadWormKitModules".into(), RegValue::Dword(1));
        opts.insert("Renderer".into(), RegValue::Dword(4));
        opts.insert(
            "EnvPath".into(),
            RegValue::ExpandString(r"%LOCALAPPDATA%\Team17".into()),
        );
        opts.insert("Blob".into(), RegValue::Binary(vec![0x00, 0x0a, 0xfe, 0xff]));
        opts.insert("EmptyBlob".into(), RegValue::Binary(Vec::new()));
        opts.insert(
            "MultiSz".into(),
            RegValue::Raw {
                reg_type: 7,
                data: b"a\0b\0\0".to_vec(),
            },
        );
        opts.insert(
            "Qword".into(),
            RegValue::Raw {
                reg_type: 11,
                data: 0x0102030405060708u64.to_le_bytes().to_vec(),
            },
        );
        tree.sections.insert("Options".into(), opts);
        tree.sections.insert("EmptySubkey".into(), BTreeMap::new());

        let ini = reg_tree_to_wa_ini(&tree);
        let parsed = parse_wa_ini_to_reg_tree(&ini).expect("parse should succeed");
        assert_eq!(parsed, tree);
    }

    #[test]
    fn parse_wa_ini_rejects_invalid_hex() {
        assert!(parse_wa_ini_to_reg_tree("[Options]\r\nBad=hex:zz\r\n").is_err());
        assert!(parse_wa_ini_to_reg_tree("[Options]\r\nBad=hex(nothex):01\r\n").is_err());
        assert!(parse_wa_ini_to_reg_tree("[Options]\r\nBad=hex(7)01\r\n").is_err());
    }

    #[test]
    fn unescape_ini_string_preserves_windows_paths_and_controls() {
        assert_eq!(unescape_ini_string(r"D:\\new\\test"), r"D:\new\test");
        assert_eq!(unescape_ini_string(r#"a\r\nb\t\"c\""#), "a\r\nb\t\"c\"");
    }

    #[test]
    fn parse_wa_ini_handles_bom_inline_comments_and_default_value() {
        let raw = "\u{feff}[Root]\r\n@=\"default val\"\r\n[Options]\r\nLoadWormKitModules=1 ; enabled\r\nNote=\"keep ; inside quotes\" ; trailing comment\r\n";
        let parsed = parse_wa_ini_to_reg_tree(raw).expect("parse should succeed");
        assert_eq!(
            parsed.sections.get("").and_then(|m| m.get("")),
            Some(&RegValue::String("default val".into()))
        );
        assert_eq!(
            parsed
                .sections
                .get("Options")
                .and_then(|m| m.get("LoadWormKitModules")),
            Some(&RegValue::Dword(1))
        );
        assert_eq!(
            parsed.sections.get("Options").and_then(|m| m.get("Note")),
            Some(&RegValue::String("keep ; inside quotes".into()))
        );
        // Round-trip (Default) value
        let re_ini = reg_tree_to_wa_ini(&parsed);
        assert_eq!(parse_wa_ini_to_reg_tree(&re_ini).unwrap(), parsed);
    }
}
