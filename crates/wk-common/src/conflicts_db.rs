//! Curated database of known WormKit compatibility rules:
//! 1. Pairwise semantic/netsync/logic conflicts (e.g. WormBench vs wkJellyWorm/wkZoom/wkFow/wkRealTime).
//! 2. WA.exe version compatibility rules (flagging outdated modules that cannot run on detected WA version).
//! 3. Verified WormBench-compatible community modules.

use crate::pe_scan::WaVersion;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KnownSeverity {
    Conflict,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownConflictRule {
    pub module_a: String,
    pub module_b: String,
    pub severity: KnownSeverity,
    pub reason: String,
    /// Optional suggested module to disable when resolving automatically.
    pub suggest_disable: Option<String>,
}

/// Version bounds & obsolescence metadata for known WormKit modules (from worms2d.info catalog).
#[derive(Debug, Clone)]
pub struct ModuleVersionRule {
    pub dll_name: &'static str,
    pub min_wa: Option<WaVersion>,
    pub max_wa: Option<WaVersion>,
    /// True if superseded/obsolete regardless of WA 3.8+ (e.g. already integrated into WA 3.8).
    pub integrated_in_38: bool,
    pub reason: &'static str,
    pub suggest_disable: bool,
}

/// Modules players have used in WormBench matches without known problems.
pub static VERIFIED_WORMBENCH_SAFE: &[&str] = &[
    "wkWormNAT2.dll",
    "wkTerrainSync.dll",
    "wkZRealTime.dll",
    "wkRemapKeys.dll",
    "wkSuperFrontend.dll",
    "wkSuperFrontendHD.dll",
    "wkKick38.dll",
    "wkMapGEN.dll",
    "wkTrackMeBetter381.dll",
    "wkTrackMeBetter.dll",
    "wkPin.dll",
    "wkWormOrder.dll",
];

pub fn is_verified_wormbench_safe(dll_name: &str) -> bool {
    VERIFIED_WORMBENCH_SAFE
        .iter()
        .any(|s| s.eq_ignore_ascii_case(dll_name))
}

const V3_6_26_5: WaVersion = WaVersion::new(3, 6, 26, 5);
const V3_6_28_0: WaVersion = WaVersion::new(3, 6, 28, 0);
const V3_6_29_0: WaVersion = WaVersion::new(3, 6, 29, 0);
const V3_6_31_0: WaVersion = WaVersion::new(3, 6, 31, 0);
const V3_7_0_0: WaVersion = WaVersion::new(3, 7, 0, 0);
const V3_7_2_1: WaVersion = WaVersion::new(3, 7, 2, 1);
const V3_7_99_0: WaVersion = WaVersion::new(3, 7, 99, 0);
const V3_8_0_0: WaVersion = WaVersion::new(3, 8, 0, 0);
const V3_8_1_0: WaVersion = WaVersion::new(3, 8, 1, 0);

pub static VERSION_RULES: &[ModuleVersionRule] = &[
    // --- Integrated into WA 3.8+ ---
    ModuleVersionRule {
        dll_name: "wkRubberWorm.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: true,
        reason: "RubberWorm is built into WA 3.8+; the legacy 3.7.2.1 DLL is incompatible with WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkD3D9Wnd.dll",
        min_wa: None,
        max_wa: Some(V3_7_99_0),
        integrated_in_38: true,
        reason: "D3D9Wnd is built into WA 3.8+; the legacy 3.7.x DLL is obsolete and will not run properly.",
        suggest_disable: true,
    },
    // --- Pre-3.8 incompatible modules (worms2d.info "Not compatible with latest release" & "Obsolete") ---
    ModuleVersionRule {
        dll_name: "wkProjectX.dll",
        min_wa: None,
        max_wa: Some(V3_6_31_0),
        integrated_in_38: false,
        reason: "Project X only supports WA 3.6.31.0 and will not run on newer WA versions.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkPx.dll",
        min_wa: None,
        max_wa: Some(V3_6_31_0),
        integrated_in_38: false,
        reason: "Project X (wkPx.dll) only supports WA 3.6.31.0 and will not run on newer WA versions.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkUnlimiter.dll",
        min_wa: None,
        max_wa: Some(V3_8_0_0),
        integrated_in_38: false,
        reason: "wkUnlimiter only supports WA 3.6.31.0, 3.7.2.1, and 3.8.0.0 CD (pops a modal warning and skips patching on WA 3.8.1+).",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkPXColorPwnage.dll",
        min_wa: None,
        max_wa: Some(V3_6_31_0),
        integrated_in_38: false,
        reason: "PXColorPwnage only supports Project X on WA 3.6.31.0.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkLocalizer.dll",
        min_wa: None,
        max_wa: Some(V3_6_31_0),
        integrated_in_38: false,
        reason: "Localizer only supports WA 3.6.31.0.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkPointerScan.dll",
        min_wa: None,
        max_wa: Some(V3_6_31_0),
        integrated_in_38: false,
        reason: "PointerScan only supports up to WA 3.6.31.0.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkCinusKick.dll",
        min_wa: None,
        max_wa: Some(V3_6_29_0),
        integrated_in_38: false,
        reason: "CinusKick only supports WA 3.6.29.0 (use wkKick38.dll on WA 3.8.x).",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkJetFix.dll",
        min_wa: None,
        max_wa: Some(V3_6_29_0),
        integrated_in_38: false,
        reason: "JetFix only supports WA 3.6.29.0 (fixed in newer WA).",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkLaserFix.dll",
        min_wa: None,
        max_wa: Some(V3_6_29_0),
        integrated_in_38: false,
        reason: "LaserFix only supports WA 3.6.29.0 (fixed in newer WA).",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wKick.dll",
        min_wa: None,
        max_wa: Some(V3_6_28_0),
        integrated_in_38: false,
        reason: "wKick only supports WA 3.6.28.0 (use wkKick38.dll on WA 3.8.x).",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkMagic.dll",
        min_wa: None,
        max_wa: Some(V3_6_26_5),
        integrated_in_38: false,
        reason: "wkMagic only supports WA 3.6.26.5.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkPrivateCfg.dll",
        min_wa: None,
        max_wa: Some(V3_7_0_0),
        integrated_in_38: false,
        reason: "Legacy wkPrivateCfg targets WA 3.6.31.0 / 3.7.0.0; use built-in wkExPrivateCfg.dll instead.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkKawooshKick.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: false,
        reason: "KawooshKick only supports up to WA 3.7.2.1; use wkKick38.dll on WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkLobbyCmd.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: false,
        reason: "LobbyCmd only supports up to WA 3.7.2.1 and will not run on WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkRehost.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: false,
        reason: "Rehost only supports up to WA 3.7.2.1 and will not run on WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkReplayShark.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: false,
        reason: "ReplayShark only supports up to WA 3.7.2.1 and will not run on WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkSnow.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: false,
        reason: "Snow only supports up to WA 3.7.2.1 and will not run on WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkRandomMap.dll",
        min_wa: None,
        max_wa: Some(V3_7_0_0),
        integrated_in_38: false,
        reason: "wkRandomMap stopped working after WA 3.7.0.0; use wkWMDB.dll instead.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkTrackMeBetter.dll",
        min_wa: None,
        max_wa: Some(V3_7_2_1),
        integrated_in_38: false,
        reason: "Original wkTrackMeBetter (StepS) only supports WA 3.7.2.1; use wkTrackMeBetter381.dll on WA 3.8.1.",
        suggest_disable: true,
    },
    // --- Minimum WA 3.8.x / 3.8.1 requirements ---
    ModuleVersionRule {
        dll_name: "wkLua.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "WormBench (wkLua.dll) requires WA 3.8.1.",
        suggest_disable: false,
    },
    ModuleVersionRule {
        dll_name: "wkPin.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkPin requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkGolf.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkGolf requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkMyBlas.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkMyBlas requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkRopeGp.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkRopeGp requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkToolAssist.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkToolAssist requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkRandomMaps.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkRandomMaps requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkTrackMeBetter381.dll",
        min_wa: Some(V3_8_1_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkTrackMeBetter381 requires WA 3.8.1.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkKick38.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkKick38 requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkTerrainSync.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkTerrainSync requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkWormOrder.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkWormOrder requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkZRealTime.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkZRealTime requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkFlamingHealthBars.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkFlamingHealthBars requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkTextMacros.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkTextMacros requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkTTS.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkTTS requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkRealTime.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkRealTime requires WA 3.8.x.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkTerrain.dll",
        min_wa: Some(V3_8_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkTerrain requires WA 3.8.x (superseded by wkTerrainSync.dll).",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkRemapKeys.dll",
        min_wa: Some(V3_7_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "wkRemapKeys requires WA 3.7+.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkSuperFrontend.dll",
        min_wa: Some(V3_7_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "SuperFrontendHD requires WA 3.7+.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkSuperFrontendHD.dll",
        min_wa: Some(V3_7_0_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "SuperFrontendHD requires WA 3.7+.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkWormNAT2.dll",
        min_wa: Some(V3_6_28_0),
        max_wa: None,
        integrated_in_38: false,
        reason: "WormNAT2 requires WA 3.6.28.0+.",
        suggest_disable: true,
    },
    ModuleVersionRule {
        dll_name: "wkFKeyRearrange.dll",
        min_wa: None,
        max_wa: Some(V3_8_1_0),
        integrated_in_38: false,
        reason: "wkFKeyRearrange supports up to WA 3.8.1.",
        suggest_disable: true,
    },
];

pub fn check_module_version(
    dll_name: &str,
    wa_ver: Option<WaVersion>,
) -> Option<(KnownSeverity, String, bool)> {
    let rule = VERSION_RULES
        .iter()
        .find(|r| r.dll_name.eq_ignore_ascii_case(dll_name))?;
    let ver = wa_ver?;

    if let Some(max_v) = rule.max_wa {
        if ver > max_v {
            return Some((
                KnownSeverity::Conflict,
                format!(
                    "{} only supports up to WA {} (your WA.exe is {}). {}",
                    dll_name, max_v, ver, rule.reason
                ),
                rule.suggest_disable,
            ));
        }
    }
    if let Some(min_v) = rule.min_wa {
        if ver < min_v {
            return Some((
                KnownSeverity::Conflict,
                format!(
                    "{} requires WA {}+ (your WA.exe is {}). {}",
                    dll_name, min_v, ver, rule.reason
                ),
                rule.suggest_disable,
            ));
        }
    }
    None
}

/// Returns true if `dll_name` is known to be version-incompatible with `wa_ver`
/// (so probes can skip loading it and avoid crashes or modal DllMain popups).
pub fn is_version_incompatible(dll_name: &str, wa_ver: Option<WaVersion>) -> bool {
    matches!(
        check_module_version(dll_name, wa_ver),
        Some((KnownSeverity::Conflict, _, _))
    )
}

pub fn builtin_rules() -> Vec<KnownConflictRule> {
    vec![
        // --- WormBench (wkLua.dll) hard conflicts (logic / netsync / rendering / weapon-table) ---
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkJellyWorm.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkJellyWorm hooks core gameplay/physics/Lua logic and causes online netsync desyncs with WormBench (wkLua.dll).".into(),
            suggest_disable: Some("wkJellyWorm.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkZoom.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkZoom clashes with WormBench's built-in GPU camera zoom and viewport hooks.".into(),
            suggest_disable: Some("wkZoom.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkFow.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkFow (Fog of War) clashes with WormBench's built-in fog/rendering logic and online sync.".into(),
            suggest_disable: Some("wkFow.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkFKeyRearrange.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkFKeyRearrange patches WA's weapon panel F-key tables that WormBench manages dynamically.".into(),
            suggest_disable: Some("wkFKeyRearrange.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkRealTime.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "Legacy wkRealTime alters turn/tick loop and camera logic incompatibly with WormBench (use wkZRealTime.dll instead).".into(),
            suggest_disable: Some("wkRealTime.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkHostingBuddyController.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkHostingBuddyController clashes with WormBench's frontend/lobby hooks and causes online desyncs.".into(),
            suggest_disable: Some("wkHostingBuddyController.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkPrivateCfg.dll".into(),
            module_b: "wkExPrivateCfg.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "Both wkPrivateCfg.dll and wkExPrivateCfg.dll virtualize WA's Registry keys to WA.ini; disable legacy wkPrivateCfg.dll.".into(),
            suggest_disable: Some("wkPrivateCfg.dll".into()),
        },
        // --- WormBench cautions ---
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkGolf.dll".into(),
            severity: KnownSeverity::Warning,
            reason: "wkGolf alters core game-mode rules and may desync or clash with WormBench custom packs.".into(),
            suggest_disable: None,
        },
        KnownConflictRule {
            module_a: "wkLua.dll".into(),
            module_b: "wkToolAssist.dll".into(),
            severity: KnownSeverity::Warning,
            reason: "wkToolAssist save/restore & slow-motion hooks may interfere with WormBench state tracking.".into(),
            suggest_disable: None,
        },
        // --- Non-WormBench pairwise conflicts ---
        KnownConflictRule {
            module_a: "wkRealTime.dll".into(),
            module_b: "wkZRealTime.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkRealTime and wkZRealTime both implement Real-Time multiplayer; disable legacy wkRealTime.dll.".into(),
            suggest_disable: Some("wkRealTime.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkSuperFrontend.dll".into(),
            module_b: "wkSuperFrontendHD.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "Two SuperFrontend variants cannot both hook WA's frontend resolution/UI routines.".into(),
            suggest_disable: Some("wkSuperFrontend.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkTerrain.dll".into(),
            module_b: "wkTerrainSync.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkTerrain and wkTerrainSync both hook custom terrain generation; disable obsolete wkTerrain.dll.".into(),
            suggest_disable: Some("wkTerrain.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkTerrain38.dll".into(),
            module_b: "wkTerrainSync.dll".into(),
            severity: KnownSeverity::Conflict,
            reason: "wkTerrain38 is incompatible with wkTerrainSync online (both refuse custom terrains); disable obsolete wkTerrain38.dll.".into(),
            suggest_disable: Some("wkTerrain38.dll".into()),
        },
        KnownConflictRule {
            module_a: "wkRemapKeys.dll".into(),
            module_b: "wkBindKeys.dll".into(),
            severity: KnownSeverity::Warning,
            reason: "Both wkRemapKeys and wkBindKeys remap keyboard input; running both at once may double-remap keys.".into(),
            suggest_disable: None,
        },
        KnownConflictRule {
            module_a: "wkToolAssist.dll".into(),
            module_b: "wkRemapKeys.dll".into(),
            severity: KnownSeverity::Warning,
            reason: "wkToolAssist uses custom keyboard logic at <=0.25x speed that ignores wkRemapKeys mappings.".into(),
            suggest_disable: None,
        },
        KnownConflictRule {
            module_a: "wkZRealTime.dll".into(),
            module_b: "wkWormNAT2.dll".into(),
            severity: KnownSeverity::Warning,
            reason: "wkRealTime (wkZRealTime) has known connectivity/desync issues with WormNAT2; Direct IP hosting is recommended.".into(),
            suggest_disable: None,
        },
        KnownConflictRule {
            module_a: "wkVista.dll".into(),
            module_b: "wkColorFix.dll".into(),
            severity: KnownSeverity::Warning,
            reason: "Both modules target legacy Windows DirectDraw palette/color fixes; running both is redundant.".into(),
            suggest_disable: Some("wkColorFix.dll".into()),
        },
    ]
}

/// Loads built-in rules plus optional user overrides from `<wa_dir>/.wkmanager/conflicts_user.json`.
pub fn load_rules(wa_dir: &Path) -> Vec<KnownConflictRule> {
    let mut rules = builtin_rules();
    let user_file = wa_dir.join(".wkmanager").join("conflicts_user.json");
    if let Ok(text) = fs::read_to_string(user_file) {
        if let Ok(extra) = serde_json::from_str::<Vec<KnownConflictRule>>(&text) {
            rules.extend(extra);
        }
    }
    rules
}

impl KnownConflictRule {
    pub fn matches_pair(&self, a: &str, b: &str) -> bool {
        (self.module_a.eq_ignore_ascii_case(a) && self.module_b.eq_ignore_ascii_case(b))
            || (self.module_a.eq_ignore_ascii_case(b) && self.module_b.eq_ignore_ascii_case(a))
    }
}
