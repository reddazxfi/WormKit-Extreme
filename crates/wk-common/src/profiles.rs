//! Profiles, manager settings, and crash-safe DLL staging (`WormKit_Disabled\`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const DISABLED_DIR_NAME: &str = "WormKit_Disabled";
pub const META_DIR_NAME: &str = ".wkmanager";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchBackend {
    /// Moves disabled wk*.dll into WormKit_Disabled\ before launching WA.exe (zero injection).
    StandardStaging,
    /// Launches WA.exe with wkProbeMonitor.dll filtering FindFirstFileA/W in memory (zero disk moves).
    InMemoryFilter,
}

impl Default for LaunchBackend {
    fn default() -> Self {
        Self::StandardStaging
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    /// Case-insensitive list of disabled wk*.dll filenames.
    pub disabled_modules: Vec<String>,
    pub extra_args: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiMode {
    Simple,
    Advanced,
}

impl Default for UiMode {
    fn default() -> Self {
        Self::Simple
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagerConfig {
    pub active_profile: String,
    #[serde(default)]
    pub ui_mode: UiMode,
    pub launch_backend: LaunchBackend,
    pub enable_watchdog: bool,
    pub auto_fix_load_wormkit: bool,
    pub disable_stale_wormbench_100: bool,
    #[serde(default = "default_true")]
    pub replay_fast_forward: bool,
    #[serde(default = "default_replay_wait_ms")]
    pub replay_max_wait_ms: u64,
    pub probe_quiescence_ms: u64,
    pub probe_max_wait_ms: u64,
    pub profiles: Vec<Profile>,
}

fn default_true() -> bool {
    true
}

fn default_replay_wait_ms() -> u64 {
    15_000
}

impl Default for ManagerConfig {
    fn default() -> Self {
        Self {
            active_profile: "WormBench".into(),
            ui_mode: UiMode::Simple,
            launch_backend: LaunchBackend::StandardStaging,
            enable_watchdog: false,
            auto_fix_load_wormkit: true,
            disable_stale_wormbench_100: false,
            replay_fast_forward: true,
            replay_max_wait_ms: 15_000,
            probe_quiescence_ms: 1100,
            probe_max_wait_ms: 8000,
            profiles: vec![
                Profile {
                    name: "WormBench".into(),
                    disabled_modules: vec![
                        "wkRealTime.dll".into(),
                        "wkFKeyRearrange.dll".into(),
                        "wkHostingBuddyController.dll".into(),
                        "wkJellyWorm.dll".into(),
                        "wkZoom.dll".into(),
                        "wkFow.dll".into(),
                    ],
                    extra_args: String::new(),
                },
                Profile {
                    name: "Standard WA / TUS".into(),
                    disabled_modules: vec!["wkLua.dll".into()],
                    extra_args: String::new(),
                },
                Profile {
                    name: "All Enabled".into(),
                    disabled_modules: Vec::new(),
                    extra_args: String::new(),
                },
            ],
        }
    }
}

impl ManagerConfig {
    pub fn load(wa_dir: &Path) -> Self {
        let p = wa_dir.join(META_DIR_NAME).join("config.json");
        if let Ok(text) = fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str::<Self>(&text) {
                if !cfg.profiles.is_empty() {
                    return cfg;
                }
            }
        }
        Self::default()
    }

    pub fn save(&self, wa_dir: &Path) -> io::Result<()> {
        let dir = wa_dir.join(META_DIR_NAME);
        fs::create_dir_all(&dir)?;
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(dir.join("config.json"), json)
    }

    pub fn current_profile(&self) -> &Profile {
        self.profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&self.active_profile))
            .unwrap_or(&self.profiles[0])
    }

    pub fn current_profile_mut(&mut self) -> &mut Profile {
        let idx = self
            .profiles
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(&self.active_profile))
            .unwrap_or(0);
        &mut self.profiles[idx]
    }

    pub fn is_module_enabled(&self, dll_name: &str) -> bool {
        !self
            .current_profile()
            .disabled_modules
            .iter()
            .any(|d| d.eq_ignore_ascii_case(dll_name))
    }

    pub fn set_module_enabled(&mut self, dll_name: &str, enabled: bool) {
        let prof = self.current_profile_mut();
        prof.disabled_modules
            .retain(|d| !d.eq_ignore_ascii_case(dll_name));
        if !enabled {
            prof.disabled_modules.push(dll_name.to_string());
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredModule {
    pub name: String,
    pub path: PathBuf,
    pub in_disabled_folder: bool,
    pub file_size: u64,
}

/// Discovers all `wk*.dll` modules in both the WA root and `WormKit_Disabled\`.
pub fn discover_wk_modules(wa_dir: &Path) -> Vec<DiscoveredModule> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    for (dir, in_disabled) in [
        (wa_dir.to_path_buf(), false),
        (wa_dir.join(DISABLED_DIR_NAME), true),
    ] {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !lower.starts_with("wk") || !lower.ends_with(".dll") {
                continue;
            }
            // Skip our own probe monitor DLL if placed next to WA.exe
            if lower == "wkprobemonitor.dll" {
                continue;
            }
            if seen.insert(lower) {
                let file_size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                found.push(DiscoveredModule {
                    name: name.to_string(),
                    path,
                    in_disabled_folder: in_disabled,
                    file_size,
                });
            }
        }
    }

    found.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    found
}

/// Applies the active profile on disk by placing enabled `wk*.dll` in `wa_dir` and
/// disabled `wk*.dll` in `wa_dir/WormKit_Disabled/`.
/// Returns any non-fatal warnings (e.g. locked file or read-only folder).
pub fn apply_staging_on_disk(wa_dir: &Path, cfg: &ManagerConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    let disabled_dir = wa_dir.join(DISABLED_DIR_NAME);
    let modules = discover_wk_modules(wa_dir);

    for m in modules {
        let want_enabled = cfg.is_module_enabled(&m.name);
        if want_enabled && m.in_disabled_folder {
            let dst = wa_dir.join(&m.name);
            if let Err(e) = fs::rename(&m.path, &dst) {
                warnings.push(format!("Could not enable {}: {}", m.name, e));
            }
        } else if !want_enabled && !m.in_disabled_folder {
            if let Err(e) = fs::create_dir_all(&disabled_dir) {
                warnings.push(format!("Could not create {}: {}", DISABLED_DIR_NAME, e));
                continue;
            }
            let dst = disabled_dir.join(&m.name);
            if dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            if let Err(e) = fs::rename(&m.path, &dst) {
                warnings.push(format!(
                    "Could not disable {} (try In-Memory Filter mode if folder is read-only): {}",
                    m.name, e
                ));
            }
        }
    }

    // Also recover any legacy `.wb_off` files left behind by LaunchWormBench.bat
    if let Ok(rd) = fs::read_dir(wa_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if let Some(orig) = name.strip_suffix(".wb_off") {
                    let dst = wa_dir.join(orig);
                    if !dst.exists() {
                        let _ = fs::rename(&p, &dst);
                    }
                }
            }
        }
    }

    // Optional stale WormBench 1.0.0 DLL cleanup (matches LaunchWormBench.bat step 3)
    if cfg.disable_stale_wormbench_100 {
        let stale = wa_dir
            .join("WormBench")
            .join("bin")
            .join("20261127-v1.0.0")
            .join("wkLua.dll");
        if stale.exists() {
            let bak = stale.with_file_name("wkLua.dll.bak");
            let _ = fs::remove_file(&bak);
            if let Err(e) = fs::rename(&stale, &bak) {
                warnings.push(format!("Could not move aside stale 1.0.0 wkLua.dll: {}", e));
            }
        }
    }

    warnings
}
