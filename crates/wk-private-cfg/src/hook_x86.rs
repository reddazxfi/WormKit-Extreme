//! Minimal, self-contained 32-bit x86 inline detour & trampoline engine.
//! Handles standard Win32/ntdll prologues on Windows 7..11 & Wine, including
//! CET `ENDBR32` (`F3 0F 1E FB`), hot-patch stubs (`8B FF` / `EB F9`), syscall stubs (`B8 ..`),
//! and `FF 25` indirect jumps.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualProtect, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

pub type NtProtectVirtualMemoryFn = unsafe extern "system" fn(
    process_handle: *mut c_void,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32;

/// Installs an inline 5-byte E9 detour at `target` redirecting to `detour`.
/// Writes the trampoline pointer into `out_slot` *before* patching `target` so the
/// detour can safely call the trampoline even during the protection-restore step.
pub unsafe fn install_detour<T: Copy>(
    target: *mut u8,
    detour: *const u8,
    out_slot: *mut Option<T>,
    raw_nt_protect: Option<NtProtectVirtualMemoryFn>,
) -> bool {
    if target.is_null() || detour.is_null() {
        return false;
    }

    // Handle already-hotpatched Win32 stub: `EB F9` (short jmp -7 to the 5-byte NOP patch area at target-5).
    // Follow the jump target at `target - 5` if it contains an E9/FF25 detour, or skip cleanly.
    let mut actual_target = target;
    if *target == 0xEB && *target.add(1) == 0xF9 {
        let patch_area = target.sub(5);
        if *patch_area == 0xE9 {
            let rel = ptr::read_unaligned(patch_area.add(1) as *const i32);
            actual_target = (patch_area as usize)
                .wrapping_add(5)
                .wrapping_add(rel as usize) as *mut u8;
        } else {
            return false;
        }
    }

    // Decode enough complete instructions to cover at least 5 bytes.
    let mut copy_len = 0usize;
    while copy_len < 5 {
        let Some(insn_len) = decode_x86_len(actual_target.add(copy_len)) else {
            return false;
        };
        copy_len += insn_len;
        if copy_len > 24 {
            return false;
        }
    }

    // Allocate executable trampoline: copied instructions + 5-byte JMP back.
    let tramp = VirtualAlloc(
        ptr::null(),
        64,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE,
    ) as *mut u8;
    if tramp.is_null() {
        return false;
    }

    // Copy instructions while relocating relative E8/E9 and 0F 80..8F if present.
    let mut off = 0usize;
    while off < copy_len {
        let Some(len) = decode_x86_len(actual_target.add(off)) else {
            return false;
        };
        let src = actual_target.add(off);
        let dst = tramp.add(off);
        ptr::copy_nonoverlapping(src, dst, len);

        let op = *src;
        if (op == 0xE8 || op == 0xE9) && len == 5 {
            let old_rel = ptr::read_unaligned(src.add(1) as *const i32);
            let abs_target = (src as usize).wrapping_add(5).wrapping_add(old_rel as usize);
            let new_rel = abs_target.wrapping_sub((dst as usize).wrapping_add(5)) as i32;
            ptr::write_unaligned(dst.add(1) as *mut i32, new_rel);
        } else if op == 0x0F && len == 6 {
            let op2 = *src.add(1);
            if (0x80..=0x8F).contains(&op2) {
                let old_rel = ptr::read_unaligned(src.add(2) as *const i32);
                let abs_target = (src as usize).wrapping_add(6).wrapping_add(old_rel as usize);
                let new_rel = abs_target.wrapping_sub((dst as usize).wrapping_add(6)) as i32;
                ptr::write_unaligned(dst.add(2) as *mut i32, new_rel);
            }
        }
        off += len;
    }

    // Append JMP back to actual_target + copy_len
    let jmp_back_at = tramp.add(copy_len);
    *jmp_back_at = 0xE9;
    let back_target = (actual_target as usize).wrapping_add(copy_len);
    let back_rel = back_target.wrapping_sub((jmp_back_at as usize).wrapping_add(5)) as i32;
    ptr::write_unaligned(jmp_back_at.add(1) as *mut i32, back_rel);

    FlushInstructionCache(GetCurrentProcess(), tramp as *const c_void, copy_len + 5);

    // Publish trampoline BEFORE patching `actual_target` so immediate calls never see None!
    let tramp_fn: T = core::mem::transmute_copy(&(tramp as *const u8));
    ptr::write_volatile(out_slot, Some(tramp_fn));

    // Unprotect target using raw_nt_protect if available (to avoid re-entering our hook!)
    let mut old_prot: u32 = 0;
    if !protect_rw(
        actual_target,
        copy_len,
        PAGE_EXECUTE_READWRITE,
        &mut old_prot,
        raw_nt_protect,
    ) {
        ptr::write_volatile(out_slot, None);
        return false;
    }

    // Build the 8-byte aligned patch buffer when possible and write via atomic u64
    // (lock-free 8-byte write on x86 via cmpxchg8b / AtomicU64) so concurrent threads
    // never execute a torn half-written E9 jump!
    let rel = (detour as usize).wrapping_sub((actual_target as usize).wrapping_add(5)) as i32;
    let mut patch_bytes = [0u8; 8];
    ptr::copy_nonoverlapping(actual_target, patch_bytes.as_mut_ptr(), 8);
    patch_bytes[0] = 0xE9;
    patch_bytes[1..5].copy_from_slice(&rel.to_le_bytes());
    for b in patch_bytes.iter_mut().take(copy_len.min(8)).skip(5) {
        *b = 0x90;
    }

    // Write first 8 bytes atomically using AtomicU64::store (uses cmpxchg8b on i686)
    let target_u64 = actual_target as *const core::sync::atomic::AtomicU64;
    let new_u64 = u64::from_le_bytes(patch_bytes);
    (*target_u64).store(new_u64, core::sync::atomic::Ordering::SeqCst);
    for i in 8..copy_len {
        *actual_target.add(i) = 0x90;
    }

    let mut tmp = 0u32;
    let _ = protect_rw(actual_target, copy_len, old_prot, &mut tmp, raw_nt_protect);
    FlushInstructionCache(GetCurrentProcess(), actual_target as *const c_void, copy_len);

    true
}

unsafe fn protect_rw(
    addr: *mut u8,
    size: usize,
    new_prot: u32,
    old_prot: &mut u32,
    raw_nt_protect: Option<NtProtectVirtualMemoryFn>,
) -> bool {
    if let Some(nt) = raw_nt_protect {
        let mut base = addr as *mut c_void;
        let mut sz = size;
        nt(GetCurrentProcess(), &mut base, &mut sz, new_prot, old_prot) >= 0
    } else {
        VirtualProtect(addr as *const c_void, size, new_prot, old_prot) != 0
    }
}

/// 32-bit x86 instruction length decoder covering standard function prologues.
pub unsafe fn decode_x86_len(p: *const u8) -> Option<usize> {
    let mut i = 0usize;
    let mut op_size_16 = false;
    let mut addr_size_16 = false;

    // Legacy prefixes
    loop {
        if i >= 8 {
            return None;
        }
        match *p.add(i) {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0xF0 | 0xF2 | 0xF3 => i += 1,
            0x66 => {
                op_size_16 = true;
                i += 1;
            }
            0x67 => {
                addr_size_16 = true;
                i += 1;
            }
            _ => break,
        }
    }

    let op = *p.add(i);
    i += 1;

    let imm_op = if op_size_16 { 2 } else { 4 };
    let moffs_sz = if addr_size_16 { 2 } else { 4 };

    match op {
        // 1-byte no-operand ops (push/pop reg, nop, ret, leave, etc.)
        0x40..=0x5F
        | 0x90..=0x97
        | 0x98
        | 0x99
        | 0x9C..=0x9F
        | 0xC3
        | 0xC9
        | 0xCC
        | 0xF4
        | 0xF8..=0xFD => Some(i),

        // 1-byte + imm8
        0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0x6A | 0xA8 | 0xB0..=0xB7
        | 0xCD => Some(i + 1),

        // Short jumps: only allow explicit 2-byte NOP `EB 00`; refuse other short branches in prologue.
        0x70..=0x7F | 0xEB => {
            if op == 0xEB && *p.add(i) == 0x00 {
                Some(i + 1)
            } else {
                None
            }
        }

        // 1-byte + imm16 (ret imm16)
        0xC2 => Some(i + 2),

        // moffs8/moffs32 depend on address-size override (0x67), NOT operand-size override (0x66)!
        0xA0..=0xA3 => Some(i + moffs_sz),

        // CALL/JMP rel32: refuse obscure 16-bit rel16 (`66 E8`/`66 E9`) in 32-bit mode.
        0xE8 | 0xE9 => {
            if op_size_16 {
                None
            } else {
                Some(i + 4)
            }
        }

        // 1-byte + imm16/32 (operand-size dependent)
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0x68 | 0xA9 | 0xB8..=0xBF => {
            Some(i + imm_op)
        }

        // ModR/M without immediate
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x84..=0x8E
        | 0x8F
        | 0xD1
        | 0xD3
        | 0xFE
        | 0xFF => {
            if addr_size_16 {
                return None;
            }
            Some(i + modrm_len(p.add(i)))
        }

        // ModR/M + imm8
        0x6B | 0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 => {
            if addr_size_16 {
                return None;
            }
            Some(i + modrm_len(p.add(i)) + 1)
        }

        // ModR/M + imm16/32
        0x69 | 0x81 | 0xC7 => {
            if addr_size_16 {
                return None;
            }
            Some(i + modrm_len(p.add(i)) + imm_op)
        }

        // F6/F7: test r/m, imm has immediate when reg==0 or 1
        0xF6 => {
            if addr_size_16 {
                return None;
            }
            let modrm = *p.add(i);
            let reg = (modrm >> 3) & 7;
            Some(i + modrm_len(p.add(i)) + if reg <= 1 { 1 } else { 0 })
        }
        0xF7 => {
            if addr_size_16 {
                return None;
            }
            let modrm = *p.add(i);
            let reg = (modrm >> 3) & 7;
            Some(i + modrm_len(p.add(i)) + if reg <= 1 { imm_op } else { 0 })
        }

        // Two-byte 0F opcodes (including CET ENDBR32 `F3 0F 1E FB` and multi-byte NOP `0F 1F ...`)
        0x0F => {
            let op2 = *p.add(i);
            i += 1;
            match op2 {
                0x80..=0x8F => {
                    if op_size_16 {
                        None
                    } else {
                        Some(i + 4)
                    }
                }
                0x1E | 0x1F | 0x40..=0x4F | 0x90..=0x9F | 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF => {
                    if addr_size_16 {
                        return None;
                    }
                    Some(i + modrm_len(p.add(i)))
                }
                _ => None,
            }
        }

        _ => None,
    }
}

unsafe fn modrm_len(p: *const u8) -> usize {
    let modrm = *p;
    let md = (modrm >> 6) & 3;
    let rm = modrm & 7;
    let mut len = 1usize;
    if md != 3 && rm == 4 {
        // SIB byte follows
        let sib = *p.add(1);
        len += 1;
        if md == 0 && (sib & 7) == 5 {
            return len + 4;
        }
    }
    match md {
        0 => {
            if rm == 5 {
                len + 4
            } else {
                len
            }
        }
        1 => len + 1,
        2 => len + 4,
        _ => len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_endbr32_and_moffs_correctly() {
        unsafe {
            // F3 0F 1E FB = ENDBR32 (4 bytes)
            let endbr = [0xF3u8, 0x0F, 0x1E, 0xFB];
            assert_eq!(decode_x86_len(endbr.as_ptr()), Some(4));

            // 66 A1 11 22 33 44 = mov ax, [0x44332211] (6 bytes: 66 + A1 + 4-byte moffs!)
            let moffs_op16 = [0x66u8, 0xA1, 0x11, 0x22, 0x33, 0x44];
            assert_eq!(decode_x86_len(moffs_op16.as_ptr()), Some(6));

            // 67 A1 11 22 = mov eax, [0x2211] (4 bytes: 67 + A1 + 2-byte moffs!)
            let moffs_addr16 = [0x67u8, 0xA1, 0x11, 0x22];
            assert_eq!(decode_x86_len(moffs_addr16.as_ptr()), Some(4));
        }
    }
}
