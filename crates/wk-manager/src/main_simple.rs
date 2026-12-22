//! WormKitSimple — Standalone "Noob / Player" Win32 edition.
//! Shares 100% of the backend with WormKitExtreme, showing only the Simple Conflict Checker GUI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod embedded;
mod gui_simple;
mod probe_runner;
mod registry;

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut initial_dir = None;
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == "--wa-dir" {
            initial_dir = Some(PathBuf::from(&args[i + 1]));
            break;
        }
        i += 1;
    }
    let _ = gui_simple::run_simple_gui(initial_dir, false);
}
