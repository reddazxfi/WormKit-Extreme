//! Profiles, manager settings, and crash-safe DLL staging (`WormKit_Disabled\`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const DISABLED_DIR_NAME: &str = "WormKit_Disabled";
pub const META_DIR_NAME: &str = ".wkmanager";
pub const WA_INI_PROFILES_DIR: &str = "wa_ini_profiles";
/// Built-in WormKit Extreme module for safe WA.exe IAT Registry -> `WA.ini` virtualization.
pub const BUILTIN_PRIVATE_CFG_DLL: &str = "wkExPrivateCfg.dll";

/// Returns true if `name` refers to the virtual built-in `wkExPrivateCfg.dll` module.
pub fn is_builtin_private_cfg(name: &str) -> bool {
    name.eq_ignore_ascii_case(BUILTIN_PRIVATE_CFG_DLL)
}

/// Converts a profile name into a safe, collision-free lowercase filename slug.
pub fn profile_ini_slug(name: &str) -> String {
    let mut out = String::new();
    let mut prev_us = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    let base = if trimmed.is_empty() {
        "default"
    } else {
        trimmed
    };
    // Deterministic 32-bit FNV-1a hash of lowercased full name prevents collisions
    // between names like "My Profile", "My-Profile", "my_profile", or non-ASCII names.
    let mut hash: u32 = 0x811c_9dc5;
    for b in name.to_lowercase().as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{}_{:08x}", base, hash)
}

/// Returns the stored `WA.ini` path for a specific profile under `.wkmanager\wa_ini_profiles\`.
pub fn profile_wa_ini_path(wa_dir: &Path, profile_name: &str) -> PathBuf {
    wa_dir
        .join(META_DIR_NAME)
        .join(WA_INI_PROFILES_DIR)
        .join(format!("{}.ini", profile_ini_slug(profile_name)))
}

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
    /// Optional explicit load order for wk*.dll modules (case-insensitive).
    /// Modules not listed here follow alphabetically after ordered ones.
    #[serde(default)]
    pub load_order: Vec<String>,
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
    #[serde(default = "default_true")]
    pub wormkit_enabled: bool,
    #[serde(default)]
    pub private_cfg_enabled: bool,
    pub auto_fix_load_wormkit: bool,
    #[serde(default = "default_true")]
    pub enforce_wormbench_dx9_shader: bool,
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
            wormkit_enabled: true,
            private_cfg_enabled: false,
            auto_fix_load_wormkit: true,
            enforce_wormbench_dx9_shader: true,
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
                    load_order: Vec::new(),
                    extra_args: String::new(),
                },
                Profile {
                    name: "Standard WA / TUS".into(),
                    disabled_modules: vec![
                        "wkLua.dll".into(),
                        "wkJellyWorm.dll".into(),
                        "wkRealTime.dll".into(),
                        "wkZRealTime.dll".into(),
                        "wkPx.dll".into(),
                        "wkProjectX.dll".into(),
                    ],
                    load_order: Vec::new(),
                    extra_args: String::new(),
                },
                Profile {
                    name: "All Enabled".into(),
                    disabled_modules: Vec::new(),
                    load_order: Vec::new(),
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

    /// Sort rank for `dll_name` within the active profile's `load_order`.
    pub fn load_order_rank(&self, dll_name: &str) -> usize {
        self.current_profile()
            .load_order
            .iter()
            .position(|o| o.eq_ignore_ascii_case(dll_name))
            .unwrap_or(usize::MAX)
    }

    /// Sorts a slice of module filenames by the active profile's `load_order`,
    /// falling back to case-insensitive alphabetical order for unlisted modules.
    pub fn sort_names_by_load_order(&self, names: &mut [String]) {
        let order = &self.current_profile().load_order;
        names.sort_by(|a, b| {
            let ra = order
                .iter()
                .position(|o| o.eq_ignore_ascii_case(a))
                .unwrap_or(usize::MAX);
            let rb = order
                .iter()
                .position(|o| o.eq_ignore_ascii_case(b))
                .unwrap_or(usize::MAX);
            ra.cmp(&rb)
                .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
        });
    }

    /// Sorts discovered modules in-place by the active profile's `load_order`,
    /// falling back to case-insensitive alphabetical order.
    pub fn sort_discovered_by_load_order(&self, modules: &mut [DiscoveredModule]) {
        let order = &self.current_profile().load_order;
        modules.sort_by(|a, b| {
            let ra = order
                .iter()
                .position(|o| o.eq_ignore_ascii_case(&a.name))
                .unwrap_or(usize::MAX);
            let rb = order
                .iter()
                .position(|o| o.eq_ignore_ascii_case(&b.name))
                .unwrap_or(usize::MAX);
            ra.cmp(&rb).then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
        });
    }

    /// Returns `true` if `enabled_names` (assumed to already be sorted by `load_order`)
    /// differs from standard alphabetical order.
    pub fn is_custom_load_order(&self, enabled_names: &[String]) -> bool {
        if self.current_profile().load_order.is_empty() || enabled_names.len() < 2 {
            return false;
        }
        let mut alpha = enabled_names.to_vec();
        alpha.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));
        !enabled_names
            .iter()
            .zip(alpha.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Moves `dll_name` up (`delta < 0`) or down (`delta > 0`) in the active profile's
    /// `load_order`, normalized against the currently displayed `current_names` list.
    /// Returns `true` if the order changed.
    pub fn move_module_in_order(
        &mut self,
        current_names: &[String],
        dll_name: &str,
        delta: isize,
    ) -> bool {
        if delta == 0 || current_names.len() < 2 {
            return false;
        }
        let mut ordered = current_names.to_vec();
        let Some(pos) = ordered.iter().position(|n| n.eq_ignore_ascii_case(dll_name)) else {
            return false;
        };
        let target = pos as isize + delta;
        if target < 0 || target >= ordered.len() as isize {
            return false;
        }
        ordered.swap(pos, target as usize);
        self.current_profile_mut().load_order = ordered;
        true
    }

    /// Clears custom load order on the active profile (restores alphabetical default).
    pub fn reset_load_order(&mut self) -> bool {
        let prof = self.current_profile_mut();
        if prof.load_order.is_empty() {
            return false;
        }
        prof.load_order.clear();
        true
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
            // Skip our own helper DLLs if placed next to WA.exe
            if lower == "wkprobemonitor.dll" || lower == "wkexprivatecfg.dll" {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_order_move_sort_and_reset() {
        let mut cfg = ManagerConfig::default();
        let initial = vec![
            "wkAlpha.dll".to_string(),
            "wkBeta.dll".to_string(),
            "wkGamma.dll".to_string(),
        ];
        assert!(!cfg.is_custom_load_order(&initial));

        // Move wkGamma up once -> Alpha, Gamma, Beta
        assert!(cfg.move_module_in_order(&initial, "wkGamma.dll", -1));
        let mut sorted = initial.clone();
        cfg.sort_names_by_load_order(&mut sorted);
        assert_eq!(sorted, vec!["wkAlpha.dll", "wkGamma.dll", "wkBeta.dll"]);
        assert!(cfg.is_custom_load_order(&sorted));

        // Boundary moves are no-ops
        assert!(!cfg.move_module_in_order(&sorted, "wkAlpha.dll", -1));
        assert!(!cfg.move_module_in_order(&sorted, "wkBeta.dll", 1));

        // Unknown/new modules appear after explicitly ordered ones alphabetically
        let mut with_new = vec![
            "wkZed.dll".to_string(),
            "wkBeta.dll".to_string(),
            "wkAaron.dll".to_string(),
            "wkGamma.dll".to_string(),
        ];
        cfg.sort_names_by_load_order(&mut with_new);
        assert_eq!(
            with_new,
            vec!["wkGamma.dll", "wkBeta.dll", "wkAaron.dll", "wkZed.dll"]
        );

        // Reset clears custom order
        assert!(cfg.reset_load_order());
        assert!(!cfg.reset_load_order());
        let mut after_reset = initial.clone();
        cfg.sort_names_by_load_order(&mut after_reset);
        assert_eq!(after_reset, initial);
        assert!(!cfg.is_custom_load_order(&after_reset));
    }

    #[test]
    fn legacy_profile_json_without_load_order_deserializes() {
        let raw = r#"{
            "name": "Legacy",
            "disabled_modules": ["wkFoo.dll"],
            "extra_args": ""
        }"#;
        let prof: Profile = serde_json::from_str(raw).unwrap();
        assert!(prof.load_order.is_empty());
    }

    #[test]
    fn profile_ini_slug_avoids_collisions() {
        let a = profile_ini_slug("My Profile");
        let b = profile_ini_slug("My-Profile");
        let c = profile_ini_slug("my_profile");
        let d = profile_ini_slug("My Profile");
        assert_eq!(a, d);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);

        let jp = profile_ini_slug("日本");
        let kr = profile_ini_slug("한국");
        assert!(jp.starts_with("default_"));
        assert!(kr.starts_with("default_"));
        assert_ne!(jp, kr);

        assert!(a.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_'));
    }
}
