//! Locates or extracts `wkProbeMonitor.dll` for probe / filter / watchdog modes.

#[cfg(has_embedded_probe_dll)]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use wk_common::profiles::META_DIR_NAME;

#[cfg(has_embedded_probe_dll)]
static EMBEDDED_DLL: &[u8] = include_bytes!(env!("WK_EMBED_PROBE_DLL"));

pub fn resolve_probe_dll(wa_dir: &Path) -> io::Result<PathBuf> {
    let abs_wa_dir = if wa_dir.is_relative() {
        std::env::current_dir().map(|cwd| cwd.join(wa_dir)).unwrap_or_else(|_| wa_dir.to_path_buf())
    } else {
        wa_dir.to_path_buf()
    };

    // 1. If built with embedded DLL, extract to `<wa_dir>/.wkmanager/wkProbeMonitor.dll`
    //    (falling back to %TEMP% if wa_dir is read-only!).
    #[cfg(has_embedded_probe_dll)]
    {
        let preferred = abs_wa_dir.join(META_DIR_NAME).join("wkProbeMonitor.dll");
        if ensure_extracted(&preferred, EMBEDDED_DLL).is_ok() {
            return Ok(preferred);
        }
        let temp = std::env::temp_dir()
            .join("WormKitExtreme")
            .join("wkProbeMonitor.dll");
        ensure_extracted(&temp, EMBEDDED_DLL)?;
        return Ok(temp);
    }

    // 2. Development fallback: look next to current exe or in Cargo target output dir.
    #[cfg(not(has_embedded_probe_dll))]
    {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wkProbeMonitor.dll"));
                if let Some(parent) = dir.parent() {
                    candidates.push(parent.join("wkProbeMonitor.dll"));
                }
            }
        }
        candidates.push(abs_wa_dir.join("wkProbeMonitor.dll"));
        candidates.push(abs_wa_dir.join(META_DIR_NAME).join("wkProbeMonitor.dll"));

        for c in candidates {
            if c.is_file() {
                return Ok(c);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wkProbeMonitor.dll not found next to WormKitExtreme.exe. Build wk-probe-monitor first.",
        ))
    }
}

#[cfg(has_embedded_probe_dll)]
fn ensure_extracted(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(existing) = fs::read(dest) {
        if existing.len() == bytes.len() && existing == bytes {
            return Ok(());
        }
    }
    fs::write(dest, bytes)
}
