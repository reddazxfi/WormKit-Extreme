//! Hash-based diagnosis cache so unchanged WA.exe + wk*.dll + module configs skip re-probing.

use crate::analyzer::AnalysisResult;
use crate::pe_scan::{discover_module_configs, inspect_pe_file};
use crate::profiles::{LaunchBackend, META_DIR_NAME};
use crate::sha256::sha256_file;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheFingerprint {
    pub wa_sha256: String,
    pub modules: Vec<(String, String)>,
    #[serde(default)]
    pub load_order: Vec<String>,
    pub config_hashes: Vec<(String, String)>,
    pub launch_backend: LaunchBackend,
    pub deep_scan: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedAnalysis {
    pub fingerprint: CacheFingerprint,
    pub analysis: AnalysisResult,
}

pub fn compute_fingerprint(
    wa_dir: &Path,
    enabled_module_paths: &[(String, PathBuf)],
    launch_backend: LaunchBackend,
    deep_scan: bool,
) -> io::Result<CacheFingerprint> {
    let wa_exe = wa_dir.join("WA.exe");
    let wa_sha256 = sha256_file(&wa_exe)?;
    let mut modules = Vec::with_capacity(enabled_module_paths.len());
    let mut cfg_paths = BTreeSet::new();

    for (name, path) in enabled_module_paths {
        let h = sha256_file(path).unwrap_or_default();
        modules.push((name.to_ascii_lowercase(), h));
        let pe = inspect_pe_file(path);
        for cp in discover_module_configs(wa_dir, name, &pe, &[]) {
            cfg_paths.insert(cp);
        }
    }
    let load_order: Vec<String> = modules.iter().map(|(n, _)| n.clone()).collect();
    modules.sort();

    let mut config_hashes = Vec::new();
    for cp in cfg_paths {
        if let Ok(h) = sha256_file(&cp) {
            let rel = cp
                .strip_prefix(wa_dir)
                .unwrap_or(&cp)
                .to_string_lossy()
                .to_ascii_lowercase();
            config_hashes.push((rel, h));
        }
    }
    config_hashes.sort();

    Ok(CacheFingerprint {
        wa_sha256,
        modules,
        load_order,
        config_hashes,
        launch_backend,
        deep_scan,
    })
}

pub fn load_cached(wa_dir: &Path, fp: &CacheFingerprint) -> Option<AnalysisResult> {
    let p = wa_dir.join(META_DIR_NAME).join("cache.json");
    let text = fs::read_to_string(p).ok()?;
    let cached: CachedAnalysis = serde_json::from_str(&text).ok()?;
    if cached.fingerprint == *fp {
        Some(cached.analysis)
    } else {
        None
    }
}

pub fn save_cached(
    wa_dir: &Path,
    fp: CacheFingerprint,
    analysis: &AnalysisResult,
) -> io::Result<()> {
    let dir = wa_dir.join(META_DIR_NAME);
    fs::create_dir_all(&dir)?;
    let payload = CachedAnalysis {
        fingerprint: fp,
        analysis: analysis.clone(),
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    fs::write(dir.join("cache.json"), json)
}

pub fn clear_cache(wa_dir: &Path) -> io::Result<()> {
    let p = wa_dir.join(META_DIR_NAME).join("cache.json");
    if p.exists() {
        fs::remove_file(p)?;
    }
    Ok(())
}
