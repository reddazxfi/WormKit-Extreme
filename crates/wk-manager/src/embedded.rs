//! Locates or extracts embedded WormKit Extreme helper DLLs:
//! - `wkProbeMonitor.dll` (probe / filter / watchdog modes)
//! - `wkExPrivateCfg` (`dsound.dll` pre-WinMain IAT Registry -> `WA.ini` virtualizer)

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use wk_common::profiles::{BUILTIN_PRIVATE_CFG_DLL, DISABLED_DIR_NAME, META_DIR_NAME};

const PRIVATE_CFG_DSOUND_NAME: &str = "dsound.dll";
const PRIVATE_CFG_MARKER: &[u8] = b"WK_EX_PRIVATE_CFG_DSOUND_PROXY_V1";
const PRIVATE_CFG_LEGACY_MARKER: &[u8] = b"WormKit Extreme (wkExPrivateCfg.dll)";

#[cfg(has_embedded_probe_dll)]
static EMBEDDED_DLL: &[u8] = include_bytes!(env!("WK_EMBED_PROBE_DLL"));

#[cfg(has_embedded_private_cfg_dll)]
static EMBEDDED_PRIVATE_CFG_DLL: &[u8] = include_bytes!(env!("WK_EMBED_PRIVATE_CFG_DLL"));

pub fn resolve_probe_dll(wa_dir: &Path) -> io::Result<PathBuf> {
    let abs_wa_dir = if wa_dir.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(wa_dir))
            .unwrap_or_else(|_| wa_dir.to_path_buf())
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

/// Returns true if `path` is a `dsound.dll` proxy built by WormKit Extreme.
pub fn is_our_private_cfg_dsound(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    bytes
        .windows(PRIVATE_CFG_MARKER.len())
        .any(|w| w == PRIVATE_CFG_MARKER)
        || bytes
            .windows(PRIVATE_CFG_LEGACY_MARKER.len())
            .any(|w| w == PRIVATE_CFG_LEGACY_MARKER)
}

/// Deploys `wkExPrivateCfg` as `<wa_dir>\dsound.dll` (pre-WinMain static-import proxy)
/// so `WA.exe` intercepts 100% of startup `Options` reads from `WA.ini` even when
/// launched directly without WormKit Extreme.
///
/// Refuses to overwrite a third-party `dsound.dll` (e.g. DSOAL or legacy WormKitDS).
pub fn deploy_private_cfg_dll(wa_dir: &Path) -> io::Result<PathBuf> {
    let dest = wa_dir.join(PRIVATE_CFG_DSOUND_NAME);
    if dest.is_file() && !is_our_private_cfg_dsound(&dest) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "A third-party dsound.dll already exists in your WA folder (e.g. WormKitDS or an audio wrapper). Remove or rename it before enabling wkExPrivateCfg.",
        ));
    }

    // Clean up any legacy `wkExPrivateCfg.dll` left from earlier builds.
    for old in [
        wa_dir.join(BUILTIN_PRIVATE_CFG_DLL),
        wa_dir.join(DISABLED_DIR_NAME).join(BUILTIN_PRIVATE_CFG_DLL),
    ] {
        if old.is_file() {
            let _ = fs::remove_file(old);
        }
    }

    #[cfg(has_embedded_private_cfg_dll)]
    {
        ensure_extracted(&dest, EMBEDDED_PRIVATE_CFG_DLL)?;
        return Ok(dest);
    }

    #[cfg(not(has_embedded_private_cfg_dll))]
    {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join(BUILTIN_PRIVATE_CFG_DLL));
                if let Some(parent) = dir.parent() {
                    candidates.push(parent.join(BUILTIN_PRIVATE_CFG_DLL));
                }
            }
        }
        for c in candidates {
            if c.is_file() {
                let bytes = fs::read(&c)?;
                ensure_extracted(&dest, &bytes)?;
                return Ok(dest);
            }
        }
        if dest.is_file() && is_our_private_cfg_dsound(&dest) {
            return Ok(dest);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wkExPrivateCfg.dll not found next to WormKitExtreme.exe. Build wk-private-cfg first.",
        ))
    }
}

/// Removes WormKit Extreme's `dsound.dll` proxy (and any legacy `wkExPrivateCfg.dll`).
/// Never deletes a third-party `dsound.dll`.
pub fn remove_private_cfg_dll(wa_dir: &Path) -> io::Result<()> {
    let dsound = wa_dir.join(PRIVATE_CFG_DSOUND_NAME);
    if dsound.is_file() && is_our_private_cfg_dsound(&dsound) {
        fs::remove_file(dsound)?;
    }
    for old in [
        wa_dir.join(BUILTIN_PRIVATE_CFG_DLL),
        wa_dir.join(DISABLED_DIR_NAME).join(BUILTIN_PRIVATE_CFG_DLL),
    ] {
        if old.is_file() {
            let _ = fs::remove_file(old);
        }
    }
    Ok(())
}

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
