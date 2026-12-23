//! Comment-, encoding-, and line-ending-preserving INI parser & editor.
//! Also handles WA.ini `LoadWormKitModules=1` updates safely.

use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
    Latin1,
}

#[derive(Debug, Clone)]
pub enum IniLine {
    Blank(String),
    Comment(String),
    Section {
        raw: String,
        name: String,
    },
    Entry {
        section: String,
        key: String,
        value: String,
        inline_comment: Option<String>,
        raw_prefix: String,
        separator: String,
    },
}

#[derive(Debug, Clone)]
pub struct IniDocument {
    pub encoding: TextEncoding,
    pub newline: String,
    pub lines: Vec<IniLine>,
}

impl IniDocument {
    pub fn new() -> Self {
        Self {
            encoding: TextEncoding::Utf8,
            newline: "\r\n".to_string(),
            lines: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path)?;
        Ok(Self::from_bytes(&bytes))
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        let (encoding, text) = decode_text(bytes);
        let newline = if text.contains("\r\n") || !text.contains('\n') {
            "\r\n".to_string()
        } else {
            "\n".to_string()
        };

        let mut lines = Vec::new();
        let mut current_section = String::new();

        for raw_line in text.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                lines.push(IniLine::Blank(line.to_string()));
            } else if trimmed.starts_with(';') || trimmed.starts_with('#') || trimmed.starts_with("//") {
                lines.push(IniLine::Comment(line.to_string()));
            } else if trimmed.starts_with('[') {
                if let Some(end) = trimmed.find(']') {
                    let name = trimmed[1..end].trim().to_string();
                    current_section = name.clone();
                    lines.push(IniLine::Section {
                        raw: line.to_string(),
                        name,
                    });
                } else {
                    lines.push(IniLine::Comment(line.to_string()));
                }
            } else if let Some(eq_idx) = line.find('=') {
                let left = &line[..eq_idx];
                let right = &line[eq_idx + 1..];
                let lead_ws_len = left.len() - left.trim_start().len();
                let raw_prefix = left[..lead_ws_len].to_string();
                let key = left.trim().to_string();

                let trail_ws_left = left.len() - left.trim_end().len();
                let lead_ws_right = right.len() - right.trim_start().len();
                let sep = format!(
                    "{}={}",
                    &left[left.len() - trail_ws_left..],
                    &right[..lead_ws_right]
                );
                let val_part = &right[lead_ws_right..];

                let (value, inline_comment) = split_inline_comment(val_part);

                lines.push(IniLine::Entry {
                    section: current_section.clone(),
                    key,
                    value: value.trim_end().to_string(),
                    inline_comment,
                    raw_prefix,
                    separator: sep,
                });
            } else {
                lines.push(IniLine::Comment(line.to_string()));
            }
        }

        Self {
            encoding,
            newline,
            lines,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        for (idx, line) in self.lines.iter().enumerate() {
            if idx > 0 {
                out.push_str(&self.newline);
            }
            match line {
                IniLine::Blank(s) | IniLine::Comment(s) => out.push_str(s),
                IniLine::Section { raw, .. } => out.push_str(raw),
                IniLine::Entry {
                    key,
                    value,
                    inline_comment,
                    raw_prefix,
                    separator,
                    ..
                } => {
                    out.push_str(raw_prefix);
                    out.push_str(key);
                    out.push_str(separator);
                    out.push_str(value);
                    if let Some(c) = inline_comment {
                        out.push_str(c);
                    }
                }
            }
        }
        encode_text(self.encoding, &out)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, self.to_bytes())
    }

    pub fn sections(&self) -> Vec<String> {
        let mut out = Vec::new();
        for line in &self.lines {
            if let IniLine::Section { name, .. } = line {
                if !out.iter().any(|s: &String| s.eq_ignore_ascii_case(name)) {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    pub fn entries(&self) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for line in &self.lines {
            if let IniLine::Entry {
                section,
                key,
                value,
                ..
            } = line
            {
                out.push((section.clone(), key.clone(), value.clone()));
            }
        }
        out
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        for line in &self.lines {
            if let IniLine::Entry {
                section: s,
                key: k,
                value: v,
                ..
            } = line
            {
                if s.eq_ignore_ascii_case(section) && k.eq_ignore_ascii_case(key) {
                    return Some(v.as_str());
                }
            }
        }
        None
    }

    /// Sets key=value inside `section`, creating the key or section if missing.
    /// Returns true if the document was modified.
    pub fn set(&mut self, section: &str, key: &str, value: &str) -> bool {
        // 1. Update existing entry in-place
        for line in &mut self.lines {
            if let IniLine::Entry {
                section: s,
                key: k,
                value: v,
                ..
            } = line
            {
                if s.eq_ignore_ascii_case(section) && k.eq_ignore_ascii_case(key) {
                    if v == value {
                        return false;
                    }
                    *v = value.to_string();
                    return true;
                }
            }
        }

        // 2. Insert right after the last entry of the matching section (or right after its header)
        let mut section_header_idx = None;
        let mut last_entry_in_section = None;
        let mut in_target = section.is_empty();

        for (i, line) in self.lines.iter().enumerate() {
            match line {
                IniLine::Section { name, .. } => {
                    if name.eq_ignore_ascii_case(section) {
                        in_target = true;
                        section_header_idx = Some(i);
                    } else if in_target {
                        break;
                    }
                }
                IniLine::Entry { .. } if in_target => {
                    last_entry_in_section = Some(i);
                }
                _ => {}
            }
        }

        let new_entry = IniLine::Entry {
            section: section.to_string(),
            key: key.to_string(),
            value: value.to_string(),
            inline_comment: None,
            raw_prefix: String::new(),
            separator: "=".to_string(),
        };

        if let Some(idx) = last_entry_in_section.or(section_header_idx) {
            self.lines.insert(idx + 1, new_entry);
            return true;
        }

        // 3. Append a new section at the end
        if !section.is_empty() {
            if let Some(last) = self.lines.last() {
                if !matches!(last, IniLine::Blank(_)) {
                    self.lines.push(IniLine::Blank(String::new()));
                }
            }
            self.lines.push(IniLine::Section {
                raw: format!("[{}]", section),
                name: section.to_string(),
            });
        }
        self.lines.push(new_entry);
        true
    }

    pub fn remove(&mut self, section: &str, key: &str) -> bool {
        let before = self.lines.len();
        self.lines.retain(|line| match line {
            IniLine::Entry {
                section: s,
                key: k,
                ..
            } => !(s.eq_ignore_ascii_case(section) && k.eq_ignore_ascii_case(key)),
            _ => true,
        });
        self.lines.len() != before
    }
}

/// Worms Armageddon `Options\Renderer` DWORD value for Direct3D 9 (Shader Palette),
/// required by WormBench (`wkLua.dll`). Matches `Tweaks\Renderer_Direct3D_9_Shader_Palette.reg`.
pub const WA_RENDERER_D3D9_SHADER: u32 = 4;

/// Ensures `WA.ini` has `Renderer=<renderer>` under `[Options]`.
/// Returns Ok(true) if modified, Ok(false) if already set or WA.ini absent.
pub fn ensure_wa_ini_renderer(wa_dir: &Path, renderer: u32) -> io::Result<bool> {
    let wa_ini = wa_dir.join("WA.ini");
    if !wa_ini.exists() {
        return Ok(false);
    }
    let mut doc = IniDocument::load(&wa_ini)?;
    let target = renderer.to_string();
    let changed = doc.set("Options", "Renderer", &target);
    if changed {
        doc.save(&wa_ini)?;
    }
    Ok(changed)
}

/// Ensures `WA.ini` has `LoadWormKitModules=1` (or `0`) under `[Options]`.
/// Returns Ok(true) if modified, Ok(false) if already set or WA.ini absent.
pub fn ensure_wa_ini_load_wormkit(wa_dir: &Path, enabled: bool) -> io::Result<bool> {
    let wa_ini = wa_dir.join("WA.ini");
    if !wa_ini.exists() {
        return Ok(false);
    }
    let mut doc = IniDocument::load(&wa_ini)?;
    let target = if enabled { "1" } else { "0" };
    let changed = doc.set("Options", "LoadWormKitModules", target);
    if changed {
        doc.save(&wa_ini)?;
    }
    Ok(changed)
}

pub fn read_wa_ini_load_wormkit(wa_dir: &Path) -> Option<bool> {
    let wa_ini = wa_dir.join("WA.ini");
    if !wa_ini.exists() {
        return None;
    }
    let doc = IniDocument::load(&wa_ini).ok()?;
    let val = doc.get("Options", "LoadWormKitModules")?;
    Some(val.trim() == "1" || val.eq_ignore_ascii_case("true"))
}

/// Generates a clean default `WA.ini` for `wkExPrivateCfg` using typed values.
pub fn default_wa_ini_content(wormkit_enabled: bool) -> String {
    let wk = if wormkit_enabled { 1 } else { 0 };
    format!(
        "; Generated by WormKit Extreme (wkExPrivateCfg)\r\n\
         ; Integers = REG_DWORD, \"quoted\" = REG_SZ, hex:... = REG_BINARY\r\n\
         [Options]\r\n\
         LoadWormKitModules={}\r\n\
         Renderer=4\r\n\
         WindowedMode=0\r\n",
        wk
    )
}

/// Ensures `WA.ini` exists in the WA folder; creates it with defaults if absent.
/// Returns `Ok(true)` if a new default file was created.
pub fn ensure_default_wa_ini(wa_dir: &Path, wormkit_enabled: bool) -> io::Result<bool> {
    let wa_ini = wa_dir.join("WA.ini");
    if wa_ini.exists() {
        return Ok(false);
    }
    fs::write(&wa_ini, default_wa_ini_content(wormkit_enabled))?;
    Ok(true)
}

/// Copies the active `WA.ini` into `.wkmanager\wa_ini_profiles\<slug>.ini`.
pub fn save_wa_ini_to_profile(wa_dir: &Path, profile_name: &str) -> io::Result<()> {
    let wa_ini = wa_dir.join("WA.ini");
    if !wa_ini.exists() {
        return Ok(());
    }
    let dest = crate::profiles::profile_wa_ini_path(wa_dir, profile_name);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&wa_ini, &dest)?;
    Ok(())
}

/// Loads `.wkmanager\wa_ini_profiles\<slug>.ini` into `WA.ini`.
/// If the profile has no saved `.ini` yet, keeps the current `WA.ini` (if present)
/// or creates a default `WA.ini`, and saves a copy under the profile slot.
pub fn load_wa_ini_from_profile(
    wa_dir: &Path,
    profile_name: &str,
    wormkit_enabled: bool,
) -> io::Result<bool> {
    let src = crate::profiles::profile_wa_ini_path(wa_dir, profile_name);
    let wa_ini = wa_dir.join("WA.ini");
    if src.is_file() {
        fs::copy(&src, &wa_ini)?;
        return Ok(false);
    }
    let created_default = ensure_default_wa_ini(wa_dir, wormkit_enabled)?;
    save_wa_ini_to_profile(wa_dir, profile_name)?;
    Ok(created_default)
}

fn split_inline_comment(val: &str) -> (&str, Option<String>) {
    // Only treat `;` preceded by whitespace (and outside quotes) as an inline comment.
    let mut in_quotes = false;
    let bytes = val.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && b == b';' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            let mut start = i;
            while start > 0 && bytes[start - 1].is_ascii_whitespace() {
                start -= 1;
            }
            return (&val[..start], Some(val[start..].to_string()));
        }
    }
    (val, None)
}

fn decode_text(bytes: &[u8]) -> (TextEncoding, String) {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return (
            TextEncoding::Utf8Bom,
            String::from_utf8_lossy(&bytes[3..]).into_owned(),
        );
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return (TextEncoding::Utf16LeBom, String::from_utf16_lossy(&u16s));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return (TextEncoding::Utf16BeBom, String::from_utf16_lossy(&u16s));
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => (TextEncoding::Utf8, s.to_string()),
        Err(_) => (
            TextEncoding::Latin1,
            bytes.iter().map(|&b| b as char).collect(),
        ),
    }
}

fn encode_text(enc: TextEncoding, text: &str) -> Vec<u8> {
    match enc {
        TextEncoding::Utf8 => text.as_bytes().to_vec(),
        TextEncoding::Utf8Bom => {
            let mut out = vec![0xEF, 0xBB, 0xBF];
            out.extend_from_slice(text.as_bytes());
            out
        }
        TextEncoding::Utf16LeBom => {
            let mut out = vec![0xFF, 0xFE];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        }
        TextEncoding::Utf16BeBom => {
            let mut out = vec![0xFE, 0xFF];
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_be_bytes());
            }
            out
        }
        TextEncoding::Latin1 => text
            .chars()
            .map(|c| if (c as u32) <= 0xFF { c as u8 } else { b'?' })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_comments_and_updates_in_place() {
        let src = "; header comment\r\n[Options]\r\nRenderer=Direct3D9 ; user choice\r\nLoadWormKitModules=0\r\n[Other]\r\nFoo=Bar\r\n";
        let mut doc = IniDocument::from_bytes(src.as_bytes());
        assert!(doc.set("Options", "LoadWormKitModules", "1"));
        let out = String::from_utf8(doc.to_bytes()).unwrap();
        assert!(out.contains("; header comment\r\n"));
        assert!(out.contains("Renderer=Direct3D9 ; user choice\r\n"));
        assert!(out.contains("LoadWormKitModules=1\r\n"));
        assert!(out.contains("[Other]\r\nFoo=Bar\r\n"));
    }

    #[test]
    fn inserts_missing_options_section() {
        let src = "[Misc]\nA=1\n";
        let mut doc = IniDocument::from_bytes(src.as_bytes());
        assert!(doc.set("Options", "LoadWormKitModules", "1"));
        assert_eq!(doc.get("Options", "LoadWormKitModules"), Some("1"));
        let out = String::from_utf8(doc.to_bytes()).unwrap();
        assert!(out.contains("[Options]\nLoadWormKitModules=1"));
    }

    #[test]
    fn wa_ini_profile_helpers_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "wk_ini_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let created = load_wa_ini_from_profile(&dir, "Profile A", true).unwrap();
        assert!(created);
        let wa_ini = dir.join("WA.ini");
        let text_a = fs::read_to_string(&wa_ini).unwrap();
        assert!(text_a.contains("LoadWormKitModules=1"));
        assert!(text_a.contains("Renderer=4"));
        assert!(text_a.contains("WindowedMode=0"));

        let custom_b = default_wa_ini_content(false) + "CustomKey=42\r\n";
        let slot_b = crate::profiles::profile_wa_ini_path(&dir, "Profile B");
        fs::create_dir_all(slot_b.parent().unwrap()).unwrap();
        fs::write(&slot_b, &custom_b).unwrap();

        // Switch from A -> B -> A
        save_wa_ini_to_profile(&dir, "Profile A").unwrap();
        assert!(!load_wa_ini_from_profile(&dir, "Profile B", true).unwrap());
        assert!(fs::read_to_string(&wa_ini).unwrap().contains("CustomKey=42"));

        assert!(!load_wa_ini_from_profile(&dir, "Profile A", true).unwrap());
        assert!(!fs::read_to_string(&wa_ini).unwrap().contains("CustomKey=42"));

        // Enforce DX9 Shader renderer in WA.ini preserves comments and updates in place
        fs::write(&wa_ini, "[Options]\r\nRenderer=1 ; old dd32\r\nLoadWormKitModules=1\r\n").unwrap();
        assert!(ensure_wa_ini_renderer(&dir, WA_RENDERER_D3D9_SHADER).unwrap());
        let updated = fs::read_to_string(&wa_ini).unwrap();
        assert!(updated.contains("Renderer=4 ; old dd32"));
        assert!(!ensure_wa_ini_renderer(&dir, WA_RENDERER_D3D9_SHADER).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }
}
