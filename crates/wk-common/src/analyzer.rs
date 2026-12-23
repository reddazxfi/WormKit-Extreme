//! 4-tier conflict analyzer + developer Markdown/JSON report exporter.

use crate::conflicts_db::{check_module_version, KnownConflictRule, KnownSeverity};
use crate::pe_scan::{WaVersion, WormKitDsStatus};
use crate::protocol::{PatchKind, PatchRecord, ProbeReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConflictSeverity {
    Clean,
    Warning,
    HardConflict,
    Crash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictFinding {
    pub severity: ConflictSeverity,
    pub category: String,
    pub modules: Vec<String>,
    pub target: Option<String>,
    pub rva: Option<u32>,
    pub summary: String,
    pub detail: String,
    pub suggest_disable: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub findings: Vec<ConflictFinding>,
    pub module_status: BTreeMap<String, ConflictSeverity>,
    pub combined_report: Option<ProbeReport>,
    pub isolated_reports: Vec<ProbeReport>,
}

impl AnalysisResult {
    pub fn worst_severity(&self) -> ConflictSeverity {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(ConflictSeverity::Clean)
    }

    pub fn status_for(&self, dll_name: &str) -> ConflictSeverity {
        for (k, &v) in &self.module_status {
            if k.eq_ignore_ascii_case(dll_name) {
                return v;
            }
        }
        ConflictSeverity::Clean
    }
}

/// Convenience wrapper without WA version info (used in unit tests / mock targets).
pub fn analyze(
    enabled_modules: &[String],
    known_rules: &[KnownConflictRule],
    combined: Option<&ProbeReport>,
    isolated: &[ProbeReport],
) -> AnalysisResult {
    analyze_with_version(enabled_modules, None, known_rules, combined, isolated)
}

/// Runs full conflict analysis across:
/// - WA.exe version compatibility checks (flagging outdated modules that cannot run on detected WA),
/// - curated semantic/netsync conflict rules,
/// - combined probe report (live patches, IAT, WndProc, WinHooks, crashes),
/// - optional isolated per-module probe reports (broken pattern-scan detection).
pub fn analyze_with_version(
    enabled_modules: &[String],
    wa_version: Option<WaVersion>,
    known_rules: &[KnownConflictRule],
    combined: Option<&ProbeReport>,
    isolated: &[ProbeReport],
) -> AnalysisResult {
    let mut res = AnalysisResult {
        findings: Vec::new(),
        module_status: BTreeMap::new(),
        combined_report: combined.cloned(),
        isolated_reports: isolated.to_vec(),
    };

    for m in enabled_modules {
        res.module_status.insert(m.clone(), ConflictSeverity::Clean);
    }

    let bump_status = |module_status: &mut BTreeMap<String, ConflictSeverity>,
                           name: &str,
                           sev: ConflictSeverity| {
        if let Some(existing_key) = module_status
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned()
        {
            let entry = module_status.get_mut(&existing_key).unwrap();
            if sev > *entry {
                *entry = sev;
            }
        } else {
            module_status.insert(name.to_string(), sev);
        }
    };

    // 1a. Curated pairwise semantic/netsync conflict rules (works even without running a probe!)
    for i in 0..enabled_modules.len() {
        for j in (i + 1)..enabled_modules.len() {
            let a = &enabled_modules[i];
            let b = &enabled_modules[j];
            for rule in known_rules {
                if rule.matches_pair(a, b) {
                    let sev = match rule.severity {
                        KnownSeverity::Conflict => ConflictSeverity::HardConflict,
                        KnownSeverity::Warning => ConflictSeverity::Warning,
                    };
                    bump_status(&mut res.module_status, a, sev);
                    bump_status(&mut res.module_status, b, sev);
                    res.findings.push(ConflictFinding {
                        severity: sev,
                        category: "Known Compatibility Rule".into(),
                        modules: vec![a.clone(), b.clone()],
                        target: None,
                        rva: None,
                        summary: format!("{} <-> {}: known incompatibility", a, b),
                        detail: rule.reason.clone(),
                        suggest_disable: rule.suggest_disable.clone(),
                    });
                }
            }
        }
    }

    // 1b. WA.exe version compatibility checks (flags outdated/unsupported modules for detected WA version)
    for m in enabled_modules {
        if let Some((ksev, reason, suggest_dis)) = check_module_version(m, wa_version) {
            let sev = match ksev {
                KnownSeverity::Conflict => ConflictSeverity::HardConflict,
                KnownSeverity::Warning => ConflictSeverity::Warning,
            };
            bump_status(&mut res.module_status, m, sev);
            res.findings.push(ConflictFinding {
                severity: sev,
                category: "Incompatible WA Version".into(),
                modules: vec![m.clone()],
                target: None,
                rva: None,
                summary: format!(
                    "{} is incompatible with WA {}",
                    m,
                    wa_version
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unknown".into())
                ),
                detail: reason,
                suggest_disable: if suggest_dis { Some(m.clone()) } else { None },
            });
        }
    }

    // 2. Crash attribution (combined or isolated)
    if let Some(rep) = combined {
        if let Some(crash) = &rep.crash {
            // Prefer faulting_module when it is an identified wk*.dll so an async worker thread
            // crashing in Module A while Module B is in LoadLibrary doesn't blame Module B!
            let fault_lower = crash.faulting_module.to_ascii_lowercase();
            let fault_is_wk = fault_lower.starts_with("wk") && fault_lower.ends_with(".dll");
            let culprit = if fault_is_wk {
                crash.faulting_module.clone()
            } else {
                crash
                    .last_loading_module
                    .clone()
                    .unwrap_or_else(|| crash.faulting_module.clone())
            };
            bump_status(&mut res.module_status, &culprit, ConflictSeverity::Crash);
            res.findings.push(ConflictFinding {
                severity: ConflictSeverity::Crash,
                category: "Load-Time Crash".into(),
                modules: vec![culprit.clone()],
                target: Some(crash.faulting_module.clone()),
                rva: Some(crash.faulting_rva),
                summary: format!(
                    "{} crashed during probe (0x{:08X} at {}+0x{:X})",
                    culprit, crash.exception_code, crash.faulting_module, crash.faulting_rva
                ),
                detail: format!(
                    "Exception 0x{:08X} at 0x{:08X}. Stack modules: {}",
                    crash.exception_code,
                    crash.exception_addr,
                    crash.stack_modules.join(" -> ")
                ),
                suggest_disable: Some(culprit),
            });
        }

        // 3. Direct patch overlaps in combined report
        analyze_patch_overlaps(&rep.patches, &mut res.findings, &mut res.module_status);

        // 4. Shared IAT hooks
        let mut iat_by_slot: BTreeMap<(String, u32), Vec<(String, String)>> = BTreeMap::new();
        for h in &rep.iat_hooks {
            iat_by_slot
                .entry((h.target_module.to_ascii_lowercase(), h.iat_rva))
                .or_default()
                .push((h.owner_module.clone(), format!("{}!{}", h.import_dll, h.import_name)));
        }
        for ((target, rva), entries) in iat_by_slot {
            let distinct: BTreeSet<String> = entries
                .iter()
                .map(|(m, _)| m.to_ascii_lowercase())
                .collect();
            if distinct.len() > 1 {
                let mods: Vec<String> = entries.iter().map(|(m, _)| m.clone()).collect();
                let api = entries[0].1.clone();
                for m in &mods {
                    bump_status(&mut res.module_status, m, ConflictSeverity::Warning);
                }
                res.findings.push(ConflictFinding {
                    severity: ConflictSeverity::Warning,
                    category: "Shared IAT Hook".into(),
                    modules: mods.clone(),
                    target: Some(target.clone()),
                    rva: Some(rva),
                    summary: format!("Multiple modules hook IAT slot {} ({}+0x{:X})", api, target, rva),
                    detail: format!(
                        "Modules {} both replaced IAT entry {}. Chained IAT hooks are often compatible, but load order determines who runs first.",
                        mods.join(", "),
                        api
                    ),
                    suggest_disable: None,
                });
            }
        }

        // 5. Shared WndProc subclassing
        let mut wndproc_mods: BTreeSet<String> = BTreeSet::new();
        for w in &rep.wndproc_hooks {
            wndproc_mods.insert(w.owner_module.clone());
        }
        if wndproc_mods.len() > 1 {
            let mods: Vec<String> = wndproc_mods.into_iter().collect();
            for m in &mods {
                bump_status(&mut res.module_status, m, ConflictSeverity::Warning);
            }
            res.findings.push(ConflictFinding {
                severity: ConflictSeverity::Warning,
                category: "Shared WndProc Chain".into(),
                modules: mods.clone(),
                target: Some("user32!GWL_WNDPROC".into()),
                rva: None,
                summary: format!("{} modules subclass WA's WndProc", mods.len()),
                detail: format!(
                    "Modules {} all called SetWindowLong(GWL_WNDPROC). Usually compatible if every module forwards to CallWindowProc.",
                    mods.join(", ")
                ),
                suggest_disable: None,
            });
        }
    }

    // 6. Isolated-vs-Combined diff: detect crashes in isolation AND broken pattern scans!
    for iso in isolated {
        let Some(mod_name) = &iso.isolated_module else {
            continue;
        };
        if let Some(crash) = &iso.crash {
            bump_status(&mut res.module_status, mod_name, ConflictSeverity::Crash);
            res.findings.push(ConflictFinding {
                severity: ConflictSeverity::Crash,
                category: "Isolated Load Crash".into(),
                modules: vec![mod_name.clone()],
                target: Some(crash.faulting_module.clone()),
                rva: Some(crash.faulting_rva),
                summary: format!("{} crashed even when loaded alone", mod_name),
                detail: format!(
                    "Exception 0x{:08X} at {}+0x{:X}. This DLL may be incompatible with your WA.exe version or corrupt.",
                    crash.exception_code, crash.faulting_module, crash.faulting_rva
                ),
                suggest_disable: Some(mod_name.clone()),
            });
            continue;
        }

        if let Some(comb) = combined {
            // Check every patch this module made in isolation: is it missing in combined?
            // Note: if another module cleanly chained over this module's patch (prev_owner == mod_name),
            // this module DID succeed in applying its hook, so do NOT flag a false Broken Pattern Scan!
            let mut missing_rvas = Vec::new();
            for p in &iso.patches {
                if !p.owner_module.eq_ignore_ascii_case(mod_name) {
                    continue;
                }
                let present_in_combined = comb.patches.iter().any(|cp| {
                    let owned_or_chained = cp.owner_module.eq_ignore_ascii_case(mod_name)
                        || cp
                            .prev_owner
                            .as_deref()
                            .map(|po| po.eq_ignore_ascii_case(mod_name))
                            .unwrap_or(false);
                    owned_or_chained
                        && cp.target_module.eq_ignore_ascii_case(&p.target_module)
                        && ranges_overlap(cp.rva, cp.length, p.rva, p.length)
                });
                if !present_in_combined {
                    // Find who DID patch nearest this RVA (within +/- 48 bytes for a broken signature)
                    let suspect = comb
                        .patches
                        .iter()
                        .filter(|cp| {
                            !cp.owner_module.eq_ignore_ascii_case(mod_name)
                                && cp.target_module.eq_ignore_ascii_case(&p.target_module)
                                && cp.rva.abs_diff(p.rva) <= 48
                        })
                        .min_by_key(|cp| cp.rva.abs_diff(p.rva));
                    missing_rvas.push((p.target_module.clone(), p.rva, suspect.map(|s| s.owner_module.clone())));
                }
            }

            if !missing_rvas.is_empty() {
                let mut involved = vec![mod_name.clone()];
                let mut details = Vec::new();
                for (tgt, rva, suspect) in &missing_rvas {
                    if let Some(s) = suspect {
                        if !involved.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                            involved.push(s.clone());
                        }
                        details.push(format!("{}+0x{:X} (nearby patch by {})", tgt, rva, s));
                    } else {
                        details.push(format!("{}+0x{:X}", tgt, rva));
                    }
                }
                for m in &involved {
                    bump_status(&mut res.module_status, m, ConflictSeverity::HardConflict);
                }
                res.findings.push(ConflictFinding {
                    severity: ConflictSeverity::HardConflict,
                    category: "Broken Pattern Scan / Suppressed Hook".into(),
                    modules: involved.clone(),
                    target: Some(missing_rvas[0].0.clone()),
                    rva: Some(missing_rvas[0].1),
                    summary: format!(
                        "{} failed to apply {} hook(s) when combined with other modules",
                        mod_name,
                        missing_rvas.len()
                    ),
                    detail: format!(
                        "Patched in isolation, missing in combined run: {}. Usually caused by an earlier module modifying bytes inside {}'s signature scan.",
                        details.join(", "),
                        mod_name
                    ),
                    suggest_disable: Some(mod_name.clone()),
                });
            }
        }
    }

    // Sort findings: worst severity first
    res.findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    res
}

fn analyze_patch_overlaps(
    patches: &[PatchRecord],
    findings: &mut Vec<ConflictFinding>,
    module_status: &mut BTreeMap<String, ConflictSeverity>,
) {
    let mut bump = |name: &str, sev: ConflictSeverity| {
        if let Some(k) = module_status
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned()
        {
            let e = module_status.get_mut(&k).unwrap();
            if sev > *e {
                *e = sev;
            }
        } else {
            module_status.insert(name.to_string(), sev);
        }
    };

    // Case A: Monitor directly observed prev_owner being overwritten
    // Track reported (pair_a, pair_b, rva_start, rva_end) so Case B doesn't duplicate Case A.
    let mut reported_ranges: Vec<(String, String, u32, u32)> = Vec::new();
    let already_reported = |ranges: &[(String, String, u32, u32)], a: &str, b: &str, rva: u32, len: u32| -> bool {
        let mut pair = [a.to_ascii_lowercase(), b.to_ascii_lowercase()];
        pair.sort();
        ranges.iter().any(|(pa, pb, rs, rl)| {
            *pa == pair[0] && *pb == pair[1] && ranges_overlap(*rs, *rl, rva, len)
        })
    };

    for p in patches {
        if let Some(prev) = &p.prev_owner {
            if !prev.eq_ignore_ascii_case(&p.owner_module) {
                if already_reported(&reported_ranges, prev, &p.owner_module, p.rva, p.length) {
                    continue;
                }
                let mut pair = [prev.to_ascii_lowercase(), p.owner_module.to_ascii_lowercase()];
                pair.sort();
                reported_ranges.push((pair[0].clone(), pair[1].clone(), p.rva, p.length));
                let is_clean_chain = p.kind == PatchKind::DetourJumpOrCall
                    && p.prev_hex
                        .as_deref()
                        .map(|h| h.starts_with("e9") || h.starts_with("E9"))
                        .unwrap_or(false)
                    && p.length == 5;
                let sev = if is_clean_chain {
                    ConflictSeverity::Warning
                } else {
                    ConflictSeverity::HardConflict
                };
                bump(prev, sev);
                bump(&p.owner_module, sev);
                findings.push(ConflictFinding {
                    severity: sev,
                    category: if is_clean_chain {
                        "Chained Detour Overlap".into()
                    } else {
                        "Destructive Byte Overlap".into()
                    },
                    modules: vec![prev.clone(), p.owner_module.clone()],
                    target: Some(p.target_module.clone()),
                    rva: Some(p.rva),
                    summary: format!(
                        "{} overwrote {}'s patch at {}+0x{:X} ({} bytes)",
                        p.owner_module, prev, p.target_module, p.rva, p.length
                    ),
                    detail: format!(
                        "Original: {} | {}: {} | {}: {}",
                        p.orig_hex,
                        prev,
                        p.prev_hex.as_deref().unwrap_or("?"),
                        p.owner_module,
                        p.new_hex
                    ),
                    suggest_disable: if sev == ConflictSeverity::HardConflict {
                        Some(p.owner_module.clone())
                    } else {
                        None
                    },
                });
            }
        }
    }

    // Case B: Pairwise byte-range overlap across different owners in the patch list
    for i in 0..patches.len() {
        for j in (i + 1)..patches.len() {
            let a = &patches[i];
            let b = &patches[j];
            if a.owner_module.eq_ignore_ascii_case(&b.owner_module) {
                continue;
            }
            if !a.target_module.eq_ignore_ascii_case(&b.target_module) {
                continue;
            }
            if !ranges_overlap(a.rva, a.length, b.rva, b.length) {
                continue;
            }
            let min_rva = a.rva.min(b.rva);
            let max_end = a.rva.saturating_add(a.length).max(b.rva.saturating_add(b.length));
            let span = max_end.saturating_sub(min_rva).max(1);
            if already_reported(&reported_ranges, &a.owner_module, &b.owner_module, min_rva, span) {
                continue;
            }
            let mut pair = [
                a.owner_module.to_ascii_lowercase(),
                b.owner_module.to_ascii_lowercase(),
            ];
            pair.sort();
            reported_ranges.push((pair[0].clone(), pair[1].clone(), min_rva, span));

            let same_entry_detour = a.rva == b.rva
                && a.kind == PatchKind::DetourJumpOrCall
                && b.kind == PatchKind::DetourJumpOrCall;
            let sev = if same_entry_detour {
                ConflictSeverity::Warning
            } else {
                ConflictSeverity::HardConflict
            };
            bump(&a.owner_module, sev);
            bump(&b.owner_module, sev);

            findings.push(ConflictFinding {
                severity: sev,
                category: if same_entry_detour {
                    "Shared Function Entry Hook".into()
                } else {
                    "Overlapping Code Patch".into()
                },
                modules: vec![a.owner_module.clone(), b.owner_module.clone()],
                target: Some(a.target_module.clone()),
                rva: Some(min_rva),
                summary: format!(
                    "{} and {} overlap at {}+0x{:X}",
                    a.owner_module, b.owner_module, a.target_module, min_rva
                ),
                detail: format!(
                    "{} patched +0x{:X}..+0x{:X} ({}); {} patched +0x{:X}..+0x{:X} ({}).",
                    a.owner_module,
                    a.rva,
                    a.rva + a.length,
                    a.new_hex,
                    b.owner_module,
                    b.rva,
                    b.rva + b.length,
                    b.new_hex
                ),
                suggest_disable: if sev == ConflictSeverity::HardConflict {
                    Some(b.owner_module.clone())
                } else {
                    None
                },
            });
        }
    }
}

pub fn ranges_overlap(a_start: u32, a_len: u32, b_start: u32, b_len: u32) -> bool {
    let a_end = a_start.saturating_add(a_len.max(1));
    let b_end = b_start.saturating_add(b_len.max(1));
    a_start < b_end && b_start < a_end
}

pub fn format_markdown_report(analysis: &AnalysisResult) -> String {
    let mut md = String::new();
    md.push_str("# WormKit Conflict & Hook Diagnostic Report\n\n");

    if let Some(rep) = &analysis.combined_report {
        md.push_str(&format!("- **Target:** `{}` (base `0x{:08X}`)\n", rep.wa_path, rep.wa_base));
        md.push_str(&format!(
            "- **Frontend Override:** {} ({})\n",
            if rep.frontend_overridden { "Active" } else { "Not triggered" },
            rep.frontend_trigger.as_deref().unwrap_or("none")
        ));
        md.push_str(&format!("- **Probe Duration:** {} ms\n", rep.duration_ms));
        md.push_str(&format!("- **Loaded Modules:** {}\n", rep.loaded_modules.len()));
        md.push_str(&format!(
            "- **Captured Hooks:** {} code/data patches, {} IAT, {} WndProc, {} WinHooks\n\n",
            rep.patches.len(),
            rep.iat_hooks.len(),
            rep.wndproc_hooks.len(),
            rep.win_hooks.len()
        ));
    }

    md.push_str("## Findings\n\n");
    if analysis.findings.is_empty() {
        md.push_str("No conflicts or warnings detected.\n\n");
    } else {
        for f in &analysis.findings {
            let tag = match f.severity {
                ConflictSeverity::Crash => "CRASH",
                ConflictSeverity::HardConflict => "CONFLICT",
                ConflictSeverity::Warning => "WARNING",
                ConflictSeverity::Clean => "OK",
            };
            md.push_str(&format!("- **[{}] {}** - {}\n  - {}\n", tag, f.category, f.summary, f.detail));
        }
        md.push('\n');
    }

    if let Some(rep) = &analysis.combined_report {
        if !rep.patches.is_empty() {
            md.push_str("## Captured Patches\n\n");
            md.push_str("| Module | Target+RVA | Len | Kind | Original | Patched |\n");
            md.push_str("| :--- | :--- | ---: | :--- | :--- | :--- |\n");
            for p in &rep.patches {
                md.push_str(&format!(
                    "| `{}` | `{}+0x{:X}` | {} | {:?} | `{}` | `{}` |\n",
                    p.owner_module, p.target_module, p.rva, p.length, p.kind, p.orig_hex, p.new_hex
                ));
            }
            md.push('\n');
        }
    }

    md
}

/// Appends a Warning finding if the legacy WormKitDS (`dsound.dll`) proxy loader is detected
/// in the WA directory. Idempotent (never duplicates an existing WormKitDS finding).
pub fn append_wormkitds_finding(
    res: &mut AnalysisResult,
    status: WormKitDsStatus,
    wa_version: Option<WaVersion>,
) {
    const CATEGORY: &str = "Legacy Loader (WormKitDS)";
    if status != WormKitDsStatus::WormKitDs {
        return;
    }
    if res.findings.iter().any(|f| f.category == CATEGORY) {
        return;
    }
    let is_native_wk_wa = wa_version
        .map(|v| (v.major, v.minor) >= (3, 8))
        .unwrap_or(false);
    let recommendation = if is_native_wk_wa {
        "WA 3.8+ has built-in WormKit loading (LoadWormKitModules=1). Probes automatically pass /nowk to suppress dsound.dll, but you should remove or rename dsound.dll (e.g. to dsound.dll.disabled) to avoid double-loading, DllMain loader-lock issues, and modal error dialogs."
    } else {
        "WormKitDS loads wk*.dll inside DllMain (OS loader lock) and can pop modal error dialogs. It is required on WA < 3.8 (which lacks native LoadWormKitModules), so probes keep it active on older WA; if you upgrade to WA 3.8+, remove or rename dsound.dll."
    };
    res.findings.push(ConflictFinding {
        severity: ConflictSeverity::Warning,
        category: CATEGORY.into(),
        modules: vec!["dsound.dll".into()],
        target: Some("dsound.dll".into()),
        rva: None,
        summary: "Legacy WormKitDS (dsound.dll) detected in WA folder".into(),
        detail: recommendation.into(),
        suggest_disable: None,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conflicts_db::builtin_rules;

    #[test]
    fn detects_known_wormbench_conflict() {
        for bad in [
            "wkRealTime.dll",
            "wkJellyWorm.dll",
            "wkZoom.dll",
            "wkFow.dll",
            "wkFKeyRearrange.dll",
            "wkHostingBuddyController.dll",
        ] {
            let mods = vec!["wkLua.dll".into(), bad.into()];
            let res = analyze(&mods, &builtin_rules(), None, &[]);
            assert_eq!(res.worst_severity(), ConflictSeverity::HardConflict, "expected conflict for {}", bad);
            assert_eq!(res.status_for(bad), ConflictSeverity::HardConflict);
        }

        // Verified WormBench-safe modules should stay Clean (wkZRealTime tested separately below
        // because wkZRealTime + wkWormNAT2 has a curated Warning rule).
        let safe_mods = vec![
            "wkLua.dll".into(),
            "wkWormNAT2.dll".into(),
            "wkTerrainSync.dll".into(),
            "wkRemapKeys.dll".into(),
            "wkSuperFrontend.dll".into(),
            "wkKick38.dll".into(),
            "wkMapGEN.dll".into(),
            "wkTrackMeBetter381.dll".into(),
            "wkPin.dll".into(),
            "wkWormOrder.dll".into(),
        ];
        let safe_res = analyze_with_version(
            &safe_mods,
            Some(WaVersion::new(3, 8, 1, 0)),
            &builtin_rules(),
            None,
            &[],
        );
        assert_eq!(safe_res.worst_severity(), ConflictSeverity::Clean);

        // wkZRealTime is Clean with wkLua on WA 3.8.1.0, but warns alongside wkWormNAT2.
        let zrt_lua = analyze_with_version(
            &["wkLua.dll".into(), "wkZRealTime.dll".into()],
            Some(WaVersion::new(3, 8, 1, 0)),
            &builtin_rules(),
            None,
            &[],
        );
        assert_eq!(zrt_lua.worst_severity(), ConflictSeverity::Clean);

        let zrt_nat = analyze_with_version(
            &["wkZRealTime.dll".into(), "wkWormNAT2.dll".into()],
            Some(WaVersion::new(3, 8, 1, 0)),
            &builtin_rules(),
            None,
            &[],
        );
        assert_eq!(zrt_nat.worst_severity(), ConflictSeverity::Warning);
        assert_eq!(zrt_nat.status_for("wkZRealTime.dll"), ConflictSeverity::Warning);
        assert_eq!(zrt_nat.status_for("wkWormNAT2.dll"), ConflictSeverity::Warning);

        // Outdated pre-3.8 modules must be flagged against WA 3.8.1.0
        let old_res = analyze_with_version(
            &["wkKawooshKick.dll".into(), "wkRubberWorm.dll".into()],
            Some(WaVersion::new(3, 8, 1, 0)),
            &builtin_rules(),
            None,
            &[],
        );
        assert_eq!(old_res.status_for("wkKawooshKick.dll"), ConflictSeverity::HardConflict);
        assert_eq!(old_res.status_for("wkRubberWorm.dll"), ConflictSeverity::HardConflict);

        // On WA 3.7.2.1, wkKawooshKick is valid while WA 3.8.1-only wkPin is flagged!
        let old_wa = analyze_with_version(
            &["wkKawooshKick.dll".into(), "wkPin.dll".into()],
            Some(WaVersion::new(3, 7, 2, 1)),
            &builtin_rules(),
            None,
            &[],
        );
        assert_eq!(old_wa.status_for("wkKawooshKick.dll"), ConflictSeverity::Clean);
        assert_eq!(old_wa.status_for("wkPin.dll"), ConflictSeverity::HardConflict);
    }

    #[test]
    fn detects_broken_pattern_scan_from_isolated_vs_combined() {
        let iso_b = ProbeReport {
            isolated_module: Some("wkB.dll".into()),
            patches: vec![PatchRecord {
                owner_module: "wkB.dll".into(),
                target_module: "WA.exe".into(),
                rva: 0x12340,
                address: 0x00412340,
                length: 5,
                orig_hex: "558bec83ec".into(),
                new_hex: "e911223344".into(),
                prev_hex: None,
                prev_owner: None,
                kind: PatchKind::DetourJumpOrCall,
                jump_target_module: Some("wkB.dll".into()),
                timestamp_ms: 50,
            }],
            ..Default::default()
        };
        let combined = ProbeReport {
            patches: vec![PatchRecord {
                owner_module: "wkA.dll".into(),
                target_module: "WA.exe".into(),
                rva: 0x12345,
                address: 0x00412345,
                length: 5,
                orig_hex: "5356578b75".into(),
                new_hex: "9090909090".into(),
                prev_hex: None,
                prev_owner: None,
                kind: PatchKind::InlineCodePatch,
                jump_target_module: None,
                timestamp_ms: 20,
            }],
            ..Default::default()
        };
        let mods = vec!["wkA.dll".into(), "wkB.dll".into()];
        let res = analyze(&mods, &[], Some(&combined), &[iso_b]);
        assert!(res
            .findings
            .iter()
            .any(|f| f.category.contains("Broken Pattern Scan")));
    }

    #[test]
    fn chained_detour_does_not_trigger_false_broken_pattern_scan() {
        let iso_ts = ProbeReport {
            isolated_module: Some("wkTerrainSync.dll".into()),
            patches: vec![PatchRecord {
                owner_module: "wkTerrainSync.dll".into(),
                target_module: "WA.exe".into(),
                rva: 0x9C420,
                address: 0x0049C420,
                length: 5,
                orig_hex: "6aff68975d".into(),
                new_hex: "e98bf28f71".into(),
                prev_hex: None,
                prev_owner: None,
                kind: PatchKind::DetourJumpOrCall,
                jump_target_module: None,
                timestamp_ms: 10,
            }],
            ..Default::default()
        };
        let combined = ProbeReport {
            patches: vec![PatchRecord {
                owner_module: "wkLua.dll".into(),
                target_module: "WA.exe".into(),
                rva: 0x9C420,
                address: 0x0049C420,
                length: 5,
                orig_hex: "6aff68975d".into(),
                new_hex: "e9db76ce71".into(),
                prev_hex: Some("e98bf28f71".into()),
                prev_owner: Some("wkTerrainSync.dll".into()),
                kind: PatchKind::DetourJumpOrCall,
                jump_target_module: None,
                timestamp_ms: 100,
            }],
            ..Default::default()
        };
        let mods = vec!["wkLua.dll".into(), "wkTerrainSync.dll".into()];
        let res = analyze(&mods, &[], Some(&combined), &[iso_ts]);
        assert!(!res
            .findings
            .iter()
            .any(|f| f.category.contains("Broken Pattern Scan")));
        assert_eq!(res.worst_severity(), ConflictSeverity::Warning);
    }

    #[test]
    fn crash_prefers_faulting_wk_module_over_last_loading() {
        let combined = ProbeReport {
            crash: Some(crate::protocol::CrashRecord {
                exception_code: 0xC0000005,
                exception_addr: 0x70001234,
                faulting_module: "wkAsync.dll".into(),
                faulting_rva: 0x1234,
                last_loading_module: Some("wkInnocent.dll".into()),
                stack_modules: vec!["wkAsync.dll".into()],
            }),
            ..Default::default()
        };
        let mods = vec!["wkAsync.dll".into(), "wkInnocent.dll".into()];
        let res = analyze(&mods, &[], Some(&combined), &[]);
        assert_eq!(res.status_for("wkAsync.dll"), ConflictSeverity::Crash);
        assert_eq!(res.status_for("wkInnocent.dll"), ConflictSeverity::Clean);
    }

    #[test]
    fn wormkitds_finding_added_once_only_when_detected() {
        let mut res = analyze(&["wkLua.dll".into()], &[], None, &[]);
        append_wormkitds_finding(&mut res, WormKitDsStatus::NotPresent, Some(WaVersion::new(3, 8, 1, 0)));
        append_wormkitds_finding(&mut res, WormKitDsStatus::OtherProxy, Some(WaVersion::new(3, 8, 1, 0)));
        assert_eq!(res.worst_severity(), ConflictSeverity::Clean);

        append_wormkitds_finding(&mut res, WormKitDsStatus::WormKitDs, Some(WaVersion::new(3, 8, 1, 0)));
        append_wormkitds_finding(&mut res, WormKitDsStatus::WormKitDs, Some(WaVersion::new(3, 8, 1, 0)));
        assert_eq!(res.worst_severity(), ConflictSeverity::Warning);
        assert_eq!(
            res.findings
                .iter()
                .filter(|f| f.category == "Legacy Loader (WormKitDS)")
                .count(),
            1
        );
    }
}
