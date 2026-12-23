//! Lossless typed `WA.ini` <-> Windows Registry tree codec shared between
//! `wkExPrivateCfg.dll` (in-process IAT virtualizer) and `wk-manager`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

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

impl RegTree {
    /// Normalizes a relative subkey path: trims leading/trailing `\` and collapses `\\`.
    pub fn normalize_rel_path(path: &str) -> String {
        let mut parts = Vec::new();
        for seg in path.split('\\') {
            if !seg.is_empty() {
                parts.push(seg);
            }
        }
        parts.join("\\")
    }

    /// Finds the canonical section key matching `rel_path` case-insensitively.
    pub fn find_section_key_ci(&self, rel_path: &str) -> Option<String> {
        let norm = Self::normalize_rel_path(rel_path);
        if self.sections.contains_key(&norm) {
            return Some(norm);
        }
        self.sections
            .keys()
            .find(|k| k.eq_ignore_ascii_case(&norm))
            .cloned()
    }

    /// Returns true if `rel_path` exists as a section or has any descendant subkey.
    pub fn has_key_ci(&self, rel_path: &str) -> bool {
        let norm = Self::normalize_rel_path(rel_path);
        if norm.is_empty() {
            return !self.sections.is_empty();
        }
        if self.find_section_key_ci(&norm).is_some() {
            return true;
        }
        let prefix_len = norm.len();
        self.sections.keys().any(|k| {
            k.len() > prefix_len
                && k.as_bytes()[prefix_len] == b'\\'
                && k[..prefix_len].eq_ignore_ascii_case(&norm)
        })
    }

    /// Ensures a section (and its ancestor keys if needed) exists; returns `(canonical_key, created)`.
    pub fn ensure_section_ci(&mut self, rel_path: &str) -> (String, bool) {
        let norm = Self::normalize_rel_path(rel_path);
        if let Some(existing) = self.find_section_key_ci(&norm) {
            return (existing, false);
        }
        // Ensure parent chain exists so RegEnumKeyEx always sees intermediate keys.
        let mut acc = String::new();
        for seg in norm.split('\\') {
            if seg.is_empty() {
                continue;
            }
            if !acc.is_empty() {
                acc.push('\\');
            }
            acc.push_str(seg);
            if self.find_section_key_ci(&acc).is_none() {
                self.sections.entry(acc.clone()).or_default();
            }
        }
        if norm.is_empty() {
            self.sections.entry(String::new()).or_default();
        }
        let canonical = self.find_section_key_ci(&norm).unwrap_or(norm);
        (canonical, true)
    }

    /// Looks up a value case-insensitively inside `rel_path`.
    pub fn get_value_ci(&self, rel_path: &str, value_name: &str) -> Option<&RegValue> {
        let sec_key = self.find_section_key_ci(rel_path)?;
        let vals = self.sections.get(&sec_key)?;
        if let Some(v) = vals.get(value_name) {
            return Some(v);
        }
        vals.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(value_name))
            .map(|(_, v)| v)
    }

    /// Sets a value inside `rel_path` (creating the section if needed), replacing any
    /// existing case-insensitive match while preserving the existing key name if matched.
    pub fn set_value_ci(&mut self, rel_path: &str, value_name: &str, val: RegValue) {
        let (sec_key, _) = self.ensure_section_ci(rel_path);
        let vals = self.sections.entry(sec_key).or_default();
        let existing_key = vals
            .keys()
            .find(|k| k.eq_ignore_ascii_case(value_name))
            .cloned();
        let key = existing_key.unwrap_or_else(|| value_name.to_string());
        vals.insert(key, val);
    }

    /// Deletes a value case-insensitively; returns true if removed.
    pub fn delete_value_ci(&mut self, rel_path: &str, value_name: &str) -> bool {
        let Some(sec_key) = self.find_section_key_ci(rel_path) else {
            return false;
        };
        let Some(vals) = self.sections.get_mut(&sec_key) else {
            return false;
        };
        let Some(existing_key) = vals
            .keys()
            .find(|k| k.eq_ignore_ascii_case(value_name))
            .cloned()
        else {
            return false;
        };
        vals.remove(&existing_key).is_some()
    }

    /// Deletes a section (only if it has no child subkeys, matching Win32 `RegDeleteKey`).
    /// Returns `Ok(true)` if deleted, `Ok(false)` if not found, `Err(())` if it has subkeys.
    pub fn delete_key_ci(&mut self, rel_path: &str) -> Result<bool, ()> {
        let norm = Self::normalize_rel_path(rel_path);
        if !self.child_subkeys_ci(&norm).is_empty() {
            return Err(());
        }
        let Some(sec_key) = self.find_section_key_ci(&norm) else {
            return Ok(false);
        };
        self.sections.remove(&sec_key);
        Ok(true)
    }

    /// Returns direct child subkey names under `rel_path` in deterministic order.
    pub fn child_subkeys_ci(&self, rel_path: &str) -> Vec<String> {
        let norm = Self::normalize_rel_path(rel_path);
        let mut seen_lower = BTreeSet::new();
        let mut children = Vec::new();
        for sec in self.sections.keys() {
            if sec.is_empty() {
                continue;
            }
            let remainder = if norm.is_empty() {
                sec.as_str()
            } else if sec.len() > norm.len()
                && sec.as_bytes()[norm.len()] == b'\\'
                && sec[..norm.len()].eq_ignore_ascii_case(&norm)
            {
                &sec[norm.len() + 1..]
            } else {
                continue;
            };
            let direct = remainder.split('\\').next().unwrap_or("");
            if !direct.is_empty() && seen_lower.insert(direct.to_ascii_lowercase()) {
                children.push(direct.to_string());
            }
        }
        children
    }

    /// Returns all `(name, value)` pairs in `rel_path` in deterministic order.
    pub fn values_in_section_ci(&self, rel_path: &str) -> Vec<(&str, &RegValue)> {
        let Some(sec_key) = self.find_section_key_ci(rel_path) else {
            return Vec::new();
        };
        let Some(vals) = self.sections.get(&sec_key) else {
            return Vec::new();
        };
        vals.iter().map(|(k, v)| (k.as_str(), v)).collect()
    }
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
    out.push_str("; Worms Armageddon config managed by WormKit Extreme (wkExPrivateCfg.dll)\r\n");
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
                    out.push_str(&format!("{}=hex:{}\r\n", key_label, format_hex_bytes(bytes)));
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
                RegTree::normalize_rel_path(name)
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
        let re_ini = reg_tree_to_wa_ini(&parsed);
        assert_eq!(parse_wa_ini_to_reg_tree(&re_ini).unwrap(), parsed);
    }

    #[test]
    fn case_insensitive_lookup_and_subkeys() {
        let mut tree = RegTree::default();
        tree.set_value_ci("Options\\Frontend", "DisplayMode", RegValue::Dword(2));
        assert!(tree.has_key_ci("options"));
        assert!(tree.has_key_ci("OPTIONS\\frontend"));
        assert_eq!(
            tree.get_value_ci("options\\FRONTEND", "displaymode"),
            Some(&RegValue::Dword(2))
        );
        assert_eq!(tree.child_subkeys_ci(""), vec!["Options".to_string()]);
        assert_eq!(tree.child_subkeys_ci("options"), vec!["Frontend".to_string()]);

        // Overwrite preserves canonical key name
        tree.set_value_ci("options\\frontend", "DISPLAYMODE", RegValue::Dword(3));
        assert_eq!(
            tree.sections
                .get("Options\\Frontend")
                .and_then(|m| m.get("DisplayMode")),
            Some(&RegValue::Dword(3))
        );

        // Cannot delete parent while child exists
        assert!(tree.delete_key_ci("Options").is_err());
        assert_eq!(tree.delete_key_ci("options\\frontend"), Ok(true));
        assert_eq!(tree.delete_key_ci("Options"), Ok(true));
    }
}
