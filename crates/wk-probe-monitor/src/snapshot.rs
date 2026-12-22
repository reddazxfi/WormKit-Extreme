//! Snapshot and diff helpers for WA.exe's `.text` / `.rdata` sections and Import Address Table.

use std::ptr;

#[derive(Debug, Clone)]
pub struct SectionSnapshot {
    #[allow(dead_code)]
    pub name: String,
    pub rva: u32,
    #[allow(dead_code)]
    pub size: u32,
    pub is_exec: bool,
    pub orig_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct IatEntrySnapshot {
    pub import_dll: String,
    pub import_name: String,
    pub iat_rva: u32,
    pub orig_addr: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ImageSnapshot {
    pub module_name: String,
    pub base: u32,
    pub image_size: u32,
    pub sections: Vec<SectionSnapshot>,
    pub iat_entries: Vec<IatEntrySnapshot>,
}

pub unsafe fn snapshot_module(base: *const u8, module_name: &str) -> Option<ImageSnapshot> {
    if base.is_null() {
        return None;
    }
    if *base != b'M' || *base.add(1) != b'Z' {
        return None;
    }
    let pe_off = ptr::read_unaligned(base.add(0x3C) as *const u32) as usize;
    let pe = base.add(pe_off);
    if *pe != b'P' || *pe.add(1) != b'E' {
        return None;
    }

    let num_sections = ptr::read_unaligned(pe.add(6) as *const u16) as usize;
    let opt_size = ptr::read_unaligned(pe.add(20) as *const u16) as usize;
    let opt = pe.add(24);
    let image_size = ptr::read_unaligned(opt.add(56) as *const u32);
    let import_rva = ptr::read_unaligned(opt.add(104) as *const u32);

    let mut snap = ImageSnapshot {
        module_name: module_name.to_string(),
        base: base as u32,
        image_size,
        sections: Vec::new(),
        iat_entries: Vec::new(),
    };

    // Snapshot executable and read-only sections (`.text`, `.rdata`, `CODE`, etc.)
    let sec_hdrs = opt.add(opt_size);
    for i in 0..num_sections {
        let s = sec_hdrs.add(i * 40);
        let mut raw_name = [0u8; 8];
        ptr::copy_nonoverlapping(s, raw_name.as_mut_ptr(), 8);
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).to_string();
        let virt_size = ptr::read_unaligned(s.add(8) as *const u32);
        let virt_addr = ptr::read_unaligned(s.add(12) as *const u32);
        let raw_size = ptr::read_unaligned(s.add(16) as *const u32);
        let chars = ptr::read_unaligned(s.add(36) as *const u32);

        let is_exec = (chars & 0x2000_0000) != 0;
        let is_read = (chars & 0x4000_0000) != 0;
        let is_write = (chars & 0x8000_0000) != 0;
        let size = virt_size.max(raw_size).min(image_size.saturating_sub(virt_addr));

        // Snapshot executable sections and non-writable read-only sections (up to 32 MB cap).
        if (is_exec || (is_read && !is_write && name.eq_ignore_ascii_case(".rdata")))
            && size > 0
            && size <= 32 * 1024 * 1024
        {
            let mut orig_bytes = vec![0u8; size as usize];
            ptr::copy_nonoverlapping(base.add(virt_addr as usize), orig_bytes.as_mut_ptr(), size as usize);
            snap.sections.push(SectionSnapshot {
                name,
                rva: virt_addr,
                size,
                is_exec,
                orig_bytes,
            });
        }
    }

    // Snapshot IAT entries
    if import_rva != 0 && import_rva < image_size {
        let mut desc = base.add(import_rva as usize);
        for _ in 0..256 {
            let orig_first_thunk = ptr::read_unaligned(desc as *const u32);
            let name_rva = ptr::read_unaligned(desc.add(12) as *const u32);
            let first_thunk = ptr::read_unaligned(desc.add(16) as *const u32);
            if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            if name_rva == 0 || name_rva >= image_size || first_thunk == 0 || first_thunk >= image_size {
                desc = desc.add(20);
                continue;
            }
            let dll_name = read_cstr_mem(base.add(name_rva as usize), 128);
            let lookup_rva = if orig_first_thunk != 0 && orig_first_thunk < image_size {
                orig_first_thunk
            } else {
                first_thunk
            };

            let mut idx = 0u32;
            while idx < 4096 {
                let iat_rva = first_thunk + idx * 4;
                let lkp_rva = lookup_rva + idx * 4;
                if iat_rva + 4 > image_size || lkp_rva + 4 > image_size {
                    break;
                }
                let thunk_val = ptr::read_unaligned(base.add(lkp_rva as usize) as *const u32);
                let cur_addr = ptr::read_unaligned(base.add(iat_rva as usize) as *const u32);
                if thunk_val == 0 && cur_addr == 0 {
                    break;
                }
                let import_name = if (thunk_val & 0x8000_0000) != 0 {
                    format!("#{}", thunk_val & 0xFFFF)
                } else if thunk_val > 0 && thunk_val + 2 < image_size {
                    read_cstr_mem(base.add(thunk_val as usize + 2), 128)
                } else {
                    format!("slot_{}", idx)
                };
                snap.iat_entries.push(IatEntrySnapshot {
                    import_dll: dll_name.clone(),
                    import_name,
                    iat_rva,
                    orig_addr: cur_addr,
                });
                idx += 1;
            }
            desc = desc.add(20);
        }
    }

    Some(snap)
}

unsafe fn read_cstr_mem(p: *const u8, max: usize) -> String {
    let mut bytes = Vec::new();
    for i in 0..max {
        let b = *p.add(i);
        if b == 0 {
            break;
        }
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
