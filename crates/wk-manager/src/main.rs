//! WormKit Extreme — Native Win32 WormKit Module Manager & Hook Conflict Analyzer.
//!
//! Double-click (no arguments) opens the Win32 GUI.
//! Optional CLI flags for scripting / developer diagnostics:
//!   --wa-dir <dir>   Target WA folder (default: auto-detect)
//!   --exe <name>     Target exe filename (default: WA.exe)
//!   --analyze        Run silent Frontend-Override Diagnosis probe and exit
//!   --deep           Include isolated per-DLL probes (detects broken pattern scans)
//!   --json           Output JSON instead of Markdown
//!   --allow <a;b>    Explicit semicolon-separated wk*.dll allow-list
//!   --quiesce <ms>   Async hook quiescence wait in ms (default: 1100)
//!   --max-wait <ms>  Max probe wait in ms (default: 8000)

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod embedded;
mod gui;
mod gui_simple;
mod probe_runner;
mod registry;

use gui::AdvGuiExit;
use gui_simple::SimpleGuiExit;
use probe_runner::{run_full_diagnosis, run_replay_probe};
use registry::detect_wa_dir;
use std::path::PathBuf;
use wk_common::analyzer::format_markdown_report;
use wk_common::profiles::{discover_wk_modules, ManagerConfig, UiMode};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|a| a == "--analyze" || a == "--replay" || a == "--help" || a == "-h")
    {
        unsafe {
            extern "system" {
                fn AttachConsole(pid: u32) -> i32;
            }
            AttachConsole(0xFFFF_FFFF);
        }
        std::process::exit(run_cli(&args));
    }

    let mut initial_dir = None;
    let mut forced_mode: Option<UiMode> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wa-dir" if i + 1 < args.len() => {
                initial_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--simple" => {
                forced_mode = Some(UiMode::Simple);
                i += 1;
            }
            "--advanced" => {
                forced_mode = Some(UiMode::Advanced);
                i += 1;
            }
            _ => i += 1,
        }
    }

    let resolved_dir = initial_dir
        .clone()
        .or_else(detect_wa_dir)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let mut mode = forced_mode.unwrap_or_else(|| ManagerConfig::load(&resolved_dir).ui_mode);
    let mut cur_dir = initial_dir;

    loop {
        match mode {
            UiMode::Simple => match gui_simple::run_simple_gui(cur_dir.take(), true) {
                SimpleGuiExit::SwitchToAdvanced(dir) => {
                    cur_dir = Some(dir);
                    mode = UiMode::Advanced;
                }
                SimpleGuiExit::Closed => break,
            },
            UiMode::Advanced => match gui::run_gui(cur_dir.take()) {
                AdvGuiExit::SwitchToSimple(dir) => {
                    cur_dir = Some(dir);
                    mode = UiMode::Simple;
                }
                AdvGuiExit::Closed => break,
            },
        }
    }
}

fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "WormKitExtreme — WormKit Manager & Hook Conflict Analyzer\n\
             Usage:\n  \
               WormKitExtreme.exe [--wa-dir <dir>]        Launch Win32 GUI\n  \
               WormKitExtreme.exe --analyze [options]     Run headless Frontend-Override Diagnosis\n  \
               WormKitExtreme.exe --replay <file.WAgame>  Run in-game replay hook probe (/playat 999)\n\
             Options:\n  \
               --wa-dir <path>    WA directory (default: auto-detect)\n  \
               --exe <name>       Target executable name (default: WA.exe)\n  \
               --getlog           Use headless /getlog instead of fast-forward /playat 999\n  \
               --deep             Run isolated per-DLL probes + combined diff\n  \
               --json             Output full JSON report\n  \
               --allow <a;b>      Explicit wk*.dll list (in load order)\n  \
               --quiesce <ms>     Async quiescence window (default: 1100)\n  \
               --max-wait <ms>    Max probe timeout (default: 8000 / 15000 for replay)"
        );
        return 0;
    }

    let mut wa_dir: Option<PathBuf> = None;
    let mut exe_name = "WA.exe".to_string();
    let mut replay_path: Option<PathBuf> = None;
    let mut replay_getlog = false;
    let mut deep = false;
    let mut as_json = false;
    let mut allow_override: Option<Vec<String>> = None;
    let mut quiesce_ms: Option<u64> = None;
    let mut max_wait_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wa-dir" if i + 1 < args.len() => {
                wa_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--exe" if i + 1 < args.len() => {
                exe_name = args[i + 1].clone();
                i += 2;
            }
            "--replay" if i + 1 < args.len() => {
                replay_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--allow" if i + 1 < args.len() => {
                allow_override = Some(
                    args[i + 1]
                        .split(';')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
                i += 2;
            }
            "--quiesce" if i + 1 < args.len() => {
                quiesce_ms = args[i + 1].parse().ok();
                i += 2;
            }
            "--max-wait" if i + 1 < args.len() => {
                max_wait_ms = args[i + 1].parse().ok();
                i += 2;
            }
            "--getlog" => {
                replay_getlog = true;
                i += 1;
            }
            "--deep" => {
                deep = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let dir = wa_dir
        .or_else(detect_wa_dir)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let exe = dir.join(&exe_name);
    let mut cfg = ManagerConfig::load(&dir);
    if let Some(q) = quiesce_ms {
        cfg.probe_quiescence_ms = q;
    }
    if let Some(m) = max_wait_ms {
        cfg.probe_max_wait_ms = m;
    }

    let enabled = allow_override.unwrap_or_else(|| {
        let mut names: Vec<String> = discover_wk_modules(&dir)
            .into_iter()
            .filter(|m| !m.in_disabled_folder && cfg.is_module_enabled(&m.name))
            .map(|m| m.name)
            .collect();
        cfg.sort_names_by_load_order(&mut names);
        names
    });

    let res = if let Some(replay) = replay_path {
        let wait = max_wait_ms.unwrap_or(cfg.replay_max_wait_ms.max(15_000));
        let fast_forward = !replay_getlog;
        run_replay_probe(&exe, &dir, &replay, &enabled, fast_forward, wait, |msg| {
            if !as_json {
                eprintln!("[replay-probe] {}", msg);
            }
        })
    } else {
        run_full_diagnosis(&exe, &dir, &enabled, &cfg, deep, |msg| {
            if !as_json {
                eprintln!("[probe] {}", msg);
            }
        })
    };

    match res {
        Ok(analysis) => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&analysis).unwrap_or_default()
                );
            } else {
                println!("{}", format_markdown_report(&analysis));
            }
            0
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            1
        }
    }
}
