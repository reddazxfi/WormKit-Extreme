//! Safe 32-bit PE Import Address Table (IAT) patcher targeting `WA.exe` and
//! WormKit `wk*.dll` modules loaded by `WA.exe`.
//!
//! Does not touch `kernelbase.dll`, does not decode x86 instructions, and does
//! not modify `.text` code pages.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

pub struct IatHookSpec {
    pub fn_name: &'static str,
    pub detour: usize,
    pub orig_slot: &'static AtomicUsize,
}

#[repr(C)]
struct ImageImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
}

/// Patches matching imports from `target_dll_lower` (e.g. `b"advapi32.dll"` or
/// `b"kernel32.dll"`) in `WA.exe`'s IAT.
pub unsafe fn patch_main_module_iat(target_dll_lower: &[u8], specs: &[IatHookSpec]) -> usize {
    let base = GetModuleHandleW(ptr::null()) as *const u8;
    patch_module_iat(base, target_dll_lower, specs)
}

/// Walks a 32-bit PE module's import directory and patches matching IAT entries
/// for `target_dll_lower`, storing each original function pointer in `orig_slot`
/// (first writer wins so `WA.exe`'s original pointers stay intact).
pub unsafe fn patch_module_iat(
    base: *const u8,
    target_dll_lower: &[u8],
    specs: &[IatHookSpec],
) -> usize {
    if base.is_null() {
        return 0;
    }

    // Verify DOS header ("MZ").
    if ptr::read_unaligned(base as *const u16) != 0x5A4D {
        return 0;
    }
    let e_lfanew = ptr::read_unaligned(base.add(0x3C) as *const i32);
    if e_lfanew <= 0 || e_lfanew > 0x10_0000 {
        return 0;
    }
    let nt = base.add(e_lfanew as usize);

    // Verify PE signature ("PE\0\0") and PE32 OptionalHeader magic (0x010B).
    if ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
        return 0;
    }
    let opt = nt.add(0x18);
    if ptr::read_unaligned(opt as *const u16) != 0x010B {
        return 0;
    }

    // PE32 DataDirectory[1] (Import Table) is at OptionalHeader + 0x68.
    let num_rvas = ptr::read_unaligned(opt.add(0x5C) as *const u32);
    if num_rvas < 2 {
        return 0;
    }
    let import_rva = ptr::read_unaligned(opt.add(0x68) as *const u32);
    let import_size = ptr::read_unaligned(opt.add(0x6C) as *const u32);
    if import_rva == 0 || import_size == 0 {
        return 0;
    }

    let mut desc = base.add(import_rva as usize) as *const ImageImportDescriptor;
    let mut patched = 0usize;

    loop {
        let d = ptr::read_unaligned(desc);
        if d.name == 0 && d.first_thunk == 0 {
            break;
        }
        let dll_name_ptr = base.add(d.name as usize);
        if cstr_eq_ascii_ci(dll_name_ptr, target_dll_lower) && d.first_thunk != 0 {
            let ilt_rva = if d.original_first_thunk != 0 {
                d.original_first_thunk
            } else {
                d.first_thunk
            };
            let ilt = base.add(ilt_rva as usize) as *const u32;
            let iat = base.add(d.first_thunk as usize) as *mut usize;

            let mut idx = 0usize;
            loop {
                let thunk = ptr::read_unaligned(ilt.add(idx));
                if thunk == 0 {
                    break;
                }
                // Skip imports by ordinal (high bit set on 32-bit PE).
                if (thunk & 0x8000_0000) == 0 {
                    let name_ptr = base.add((thunk as usize) + 2);
                    for spec in specs {
                        if cstr_eq_exact(name_ptr, spec.fn_name.as_bytes()) {
                            let iat_entry = iat.add(idx);
                            let orig = ptr::read_volatile(iat_entry);
                            if orig != 0 && orig != spec.detour {
                                let _ = spec.orig_slot.compare_exchange(
                                    0,
                                    orig,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                );
                                let mut old_prot: u32 = 0;
                                if VirtualProtect(
                                    iat_entry as *const c_void,
                                    core::mem::size_of::<usize>(),
                                    PAGE_READWRITE,
                                    &mut old_prot,
                                ) != 0
                                {
                                    ptr::write_volatile(iat_entry, spec.detour);
                                    let mut dummy: u32 = 0;
                                    VirtualProtect(
                                        iat_entry as *const c_void,
                                        core::mem::size_of::<usize>(),
                                        old_prot,
                                        &mut dummy,
                                    );
                                    FlushInstructionCache(
                                        GetCurrentProcess(),
                                        iat_entry as *const c_void,
                                        core::mem::size_of::<usize>(),
                                    );
                                    patched += 1;
                                }
                            }
                            break;
                        }
                    }
                }
                idx += 1;
            }
        }
        desc = desc.add(1);
    }

    patched
}

unsafe fn cstr_eq_ascii_ci(ptr: *const u8, expected_lower: &[u8]) -> bool {
    for (i, &exp) in expected_lower.iter().enumerate() {
        let b = *ptr.add(i);
        if b == 0 || b.to_ascii_lowercase() != exp {
            return false;
        }
    }
    *ptr.add(expected_lower.len()) == 0
}

unsafe fn cstr_eq_exact(ptr: *const u8, expected: &[u8]) -> bool {
    for (i, &exp) in expected.iter().enumerate() {
        let b = *ptr.add(i);
        if b != exp {
            return false;
        }
    }
    *ptr.add(expected.len()) == 0
}
