//! Lightweight 32-bit PE inspector & static `.ini` / registry / import scanner.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WaVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub build: u16,
}

impl WaVersion {
    pub const fn new(major: u16, minor: u16, patch: u16, build: u16) -> Self {
        Self {
            major,
            minor,
            patch,
            build,
        }
    }
}

impl fmt::Display for WaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.major, self.minor, self.patch, self.build)
    }
}

/// Reads WA.exe's `VS_FIXEDFILEINFO` version resource (signature `0xFEEF04BD`) directly from disk.
pub fn detect_wa_version(wa_dir: &Path) -> Option<WaVersion> {
    let bytes = fs::read(wa_dir.join("WA.exe")).ok()?;
    detect_pe_version_bytes(&bytes)
}

pub fn detect_pe_version_bytes(bytes: &[u8]) -> Option<WaVersion> {
    const SIG: [u8; 4] = [0xBD, 0x04, 0xEF, 0xFE];
    let pos = bytes.windows(4).position(|w| w == SIG)?;
    if pos + 16 > bytes.len() {
        return None;
    }
    let ms = read_u32(bytes, pos + 8);
    let ls = read_u32(bytes, pos + 12);
    let ver = WaVersion::new(
        (ms >> 16) as u16,
        (ms & 0xFFFF) as u16,
        (ls >> 16) as u16,
        (ls & 0xFFFF) as u16,
    );
    if ver.major == 0 && ver.minor == 0 {
        return None;
    }
    Some(ver)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeStaticInfo {
    pub is_valid_pe: bool,
    pub is_x86_32: bool,
    pub is_dll: bool,
    pub timestamp: u32,
    pub image_size: u32,
    pub file_size: u64,
    pub imported_dlls: Vec<String>,
    pub referenced_configs: Vec<String>,
    pub referenced_reg_keys: Vec<String>,
}

pub fn inspect_pe_file(path: &Path) -> PeStaticInfo {
    let mut info = PeStaticInfo::default();
    let Ok(bytes) = fs::read(path) else {
        return info;
    };
    info.file_size = bytes.len() as u64;
    inspect_pe_bytes(&bytes, &mut info);
    info
}

pub fn inspect_pe_bytes(bytes: &[u8], info: &mut PeStaticInfo) {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return;
    }
    let pe_off = read_u32(bytes, 0x3C) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return;
    }
    info.is_valid_pe = true;
    let machine = read_u16(bytes, pe_off + 4);
    let num_sections = read_u16(bytes, pe_off + 6) as usize;
    info.timestamp = read_u32(bytes, pe_off + 8);
    let opt_size = read_u16(bytes, pe_off + 20) as usize;
    let chars = read_u16(bytes, pe_off + 22);
    info.is_x86_32 = machine == 0x014C;
    info.is_dll = (chars & 0x2000) != 0;

    let opt_off = pe_off + 24;
    let sec_off = opt_off + opt_size;

    let mut sections = Vec::new();
    for i in 0..num_sections {
        let s = sec_off + i * 40;
        if s + 40 > bytes.len() {
            break;
        }
        let virt_size = read_u32(bytes, s + 8);
        let virt_addr = read_u32(bytes, s + 12);
        let raw_size = read_u32(bytes, s + 16);
        let raw_ptr = read_u32(bytes, s + 20);
        sections.push((virt_addr, virt_size.max(raw_size), raw_ptr, raw_size));
    }

    if opt_off + 96 <= bytes.len() {
        let magic = read_u16(bytes, opt_off);
        if magic == 0x010B && opt_off + 112 <= bytes.len() {
            info.image_size = read_u32(bytes, opt_off + 56);
            // DataDirectory[1] = Import Table at opt_off + 104
            let import_rva = read_u32(bytes, opt_off + 104);
            if import_rva != 0 {
                if let Some(mut desc_off) = rva_to_off(import_rva, &sections) {
                    let mut dlls = BTreeSet::new();
                    while desc_off + 20 <= bytes.len() {
                        let name_rva = read_u32(bytes, desc_off + 12);
                        let orig_thunk = read_u32(bytes, desc_off);
                        let first_thunk = read_u32(bytes, desc_off + 16);
                        if name_rva == 0 && orig_thunk == 0 && first_thunk == 0 {
                            break;
                        }
                        if let Some(noff) = rva_to_off(name_rva, &sections) {
                            if let Some(name) = read_cstr(bytes, noff, 128) {
                                dlls.insert(name.to_ascii_lowercase());
                            }
                        }
                        desc_off += 20;
                    }
                    info.imported_dlls = dlls.into_iter().collect();
                }
            }
        }
    }

    // Static string scan for .ini / .cfg / .toml / .json and Software\... registry paths
    let (configs, regs) = scan_config_strings(bytes);
    info.referenced_configs = configs;
    info.referenced_reg_keys = regs;
}

/// Discovers candidate `.ini`/config paths on disk for a WormKit module matching
/// its DLL name (`<stem>.ini`, etc.), avoiding cross-module false positives from
/// unrelated PE strings or runtime file probes.
pub fn discover_module_configs(
    wa_dir: &Path,
    dll_name: &str,
    _static_info: &PeStaticInfo,
    _runtime_configs: &[String],
) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();

    let mut push_if_exists = |p: PathBuf| {
        if p.is_file() {
            let key = p.to_string_lossy().to_ascii_lowercase();
            if seen_lower.insert(key) {
                found.push(p);
            }
        }
    };

    let stem = dll_name
        .strip_suffix(".dll")
        .or_else(|| dll_name.strip_suffix(".DLL"))
        .unwrap_or(dll_name);

    // Exact DLL-stem config files in WA folder (e.g. wkWormNAT2.dll -> wkWormNAT2.ini)
    for ext in ["ini", "cfg", "toml", "json"] {
        push_if_exists(wa_dir.join(format!("{stem}.{ext}")));
    }

    // Verified module-specific config filenames from worms2d.info / GitHub repos
    if dll_name.eq_ignore_ascii_case("wkLua.dll") {
        push_if_exists(wa_dir.join("Mods").join("WormBench.toml"));
        push_if_exists(wa_dir.join("Mods").join("settings.toml"));
        push_if_exists(wa_dir.join("WormBench").join("settings.ini"));
    } else if dll_name.eq_ignore_ascii_case("wkGolf.dll") {
        push_if_exists(wa_dir.join("golf.toml"));
    } else if dll_name.eq_ignore_ascii_case("wkMyBlas.dll") {
        push_if_exists(wa_dir.join("blas.toml"));
    } else if dll_name.eq_ignore_ascii_case("wkZRealTime.dll") {
        push_if_exists(wa_dir.join("wkRealTime.ini"));
    } else if dll_name.eq_ignore_ascii_case("wkTrackMeBetter381.dll") {
        push_if_exists(wa_dir.join("wkTrackMeBetter.ini"));
    } else if dll_name.eq_ignore_ascii_case("wkPx.dll") {
        push_if_exists(wa_dir.join("PX.ini"));
    }

    found
}

fn scan_config_strings(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut configs = BTreeSet::new();
    let mut regs = BTreeSet::new();

    // ASCII scan
    let mut i = 0;
    while i < bytes.len() {
        if is_printable_path_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_printable_path_byte(bytes[i]) && (i - start) < 200 {
                i += 1;
            }
            if i - start >= 5 {
                if let Ok(s) = std::str::from_utf8(&bytes[start..i]) {
                    classify_extracted_string(s, &mut configs, &mut regs);
                }
            }
        } else {
            i += 1;
        }
    }

    // UTF-16LE scan (simple ASCII subset in UTF-16LE)
    let mut j = 0;
    let mut buf = String::new();
    while j + 1 < bytes.len() {
        if is_printable_path_byte(bytes[j]) && bytes[j + 1] == 0 {
            buf.clear();
            while j + 1 < bytes.len()
                && is_printable_path_byte(bytes[j])
                && bytes[j + 1] == 0
                && buf.len() < 200
            {
                buf.push(bytes[j] as char);
                j += 2;
            }
            if buf.len() >= 5 {
                classify_extracted_string(&buf, &mut configs, &mut regs);
            }
        } else {
            j += 1;
        }
    }

    (configs.into_iter().collect(), regs.into_iter().collect())
}

fn classify_extracted_string(s: &str, configs: &mut BTreeSet<String>, regs: &mut BTreeSet<String>) {
    let trimmed = s.trim();
    let lower = trimmed.to_ascii_lowercase();
    if (lower.ends_with(".ini")
        || lower.ends_with(".cfg")
        || lower.ends_with(".toml")
        || lower.ends_with(".json"))
        && !lower.contains('*')
        && !lower.contains('?')
        && !lower.contains('%')
        && !lower.starts_with("http")
        && lower != "wa.ini"
        && lower != "desktop.ini"
        && lower != "win.ini"
        && lower != "system.ini"
        && trimmed.len() <= 96
    {
        configs.insert(trimmed.to_string());
    } else if lower.starts_with("software\\") && trimmed.len() <= 128 {
        regs.insert(trimmed.to_string());
    }
}

fn is_printable_path_byte(b: u8) -> bool {
    matches!(
        b,
        b'a'..=b'z'
            | b'A'..=b'Z'
            | b'0'..=b'9'
            | b'_'
            | b'-'
            | b'.'
            | b'\\'
            | b'/'
            | b' '
    )
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rva_to_off(rva: u32, sections: &[(u32, u32, u32, u32)]) -> Option<usize> {
    for &(va, vsz, raw_ptr, raw_sz) in sections {
        let span = vsz.max(raw_sz);
        if rva >= va && rva < va.saturating_add(span) {
            return Some((raw_ptr + (rva - va)) as usize);
        }
    }
    None
}

fn read_cstr(b: &[u8], off: usize, max: usize) -> Option<String> {
    if off >= b.len() {
        return None;
    }
    let end = (off + max).min(b.len());
    let slice = &b[off..end];
    let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..nul]).ok().map(|s| s.to_string())
}
