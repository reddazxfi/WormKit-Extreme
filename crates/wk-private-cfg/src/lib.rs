//! `wkExPrivateCfg.dll` — Safe in-process WormKit Registry virtualizer.
//!
//! Patches only `WA.exe`'s own Import Address Table (IAT) for `ADVAPI32.dll`
//! Registry functions, redirecting `HKCU\Software\Team17SoftwareLTD\WormsArmageddon`
//! directly to `<WA_DIR>\WA.ini` without touching `kernelbase.dll` or the real
//! Windows Registry.
//!
//! Safety invariants:
//! - Zero `thread_local!` usage.
//! - Zero file I/O, `LoadLibrary`, or thread creation inside `DllMain`.
//! - Minimal import table (`kernel32.dll` only on `i686-win7-windows-msvc`).

#![allow(non_snake_case)]

mod dsound_proxy;
mod handles;
mod hook_x86;
mod hooks;
mod iat;
mod store;

/// Signature embedded in the binary so WormKit Extreme can distinguish its own
/// `dsound.dll` proxy from third-party `dsound.dll` wrappers (e.g. DSOAL, WormKitDS).
#[no_mangle]
pub static WK_EX_PRIVATE_CFG_MARKER: [u8; 34] = *b"WK_EX_PRIVATE_CFG_DSOUND_PROXY_V1\0";

use core::ffi::c_void;
use core::ptr;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{BOOL, HINSTANCE, TRUE};
use windows_sys::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows_sys::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};

fn resolve_wa_ini_path() -> PathBuf {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if len > 0 && (len as usize) < buf.len() {
        let exe_path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        if let Some(dir) = exe_path.parent() {
            return dir.join("WA.ini");
        }
    }
    PathBuf::from("WA.ini")
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst: HINSTANCE,
    reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    match reason {
        DLL_PROCESS_ATTACH => {
            // Volatile read prevents MSVC /OPT:REF from stripping WK_EX_PRIVATE_CFG_MARKER.
            let _ = ptr::read_volatile(WK_EX_PRIVATE_CFG_MARKER.as_ptr());
            DisableThreadLibraryCalls(hinst);
            store::set_wa_ini_path(resolve_wa_ini_path());
            if hooks::install_advapi32_inline_hooks() == 0 {
                let adv_specs = hooks::hook_specs();
                iat::patch_main_module_iat(b"advapi32.dll", &adv_specs);
            }
        }
        DLL_PROCESS_DETACH => {
            store::flush_on_detach();
        }
        _ => {}
    }
    TRUE
}
