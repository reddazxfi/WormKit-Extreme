use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Builds a minimal, deterministic Win32 `.res` file embedding one or more PNG-compressed icons.
/// Windows Vista/7/8/10/11 natively support PNG payloads inside `RT_ICON` / `RT_GROUP_ICON`,
/// and MSVC `link.exe` accepts `.res` files directly via `/link` / `cargo:rustc-link-arg-bin`.
fn write_icon_res(out_path: &Path, icons: &[(u16, &[u8])]) {
    let mut out: Vec<u8> = Vec::new();

    // 1. Standard 32-byte empty resource header required at the start of every Win32 .res file.
    out.extend_from_slice(&0u32.to_le_bytes()); // DataSize = 0
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize = 32
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&0u16.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&0u16.to_le_bytes()); // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics

    let push_res = |buf: &mut Vec<u8>, res_type: u16, res_id: u16, mem_flags: u16, data: &[u8]| {
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&32u32.to_le_bytes());
        buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
        buf.extend_from_slice(&res_type.to_le_bytes());
        buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
        buf.extend_from_slice(&res_id.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
        buf.extend_from_slice(&mem_flags.to_le_bytes());
        buf.extend_from_slice(&0x0409u16.to_le_bytes()); // en-US
        buf.extend_from_slice(&0u32.to_le_bytes()); // Version
        buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
        buf.extend_from_slice(data);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    };

    for &(id, png) in icons {
        // Parse width/height from PNG IHDR (bytes 16..24); 256 encodes as 0 in ICO/GRPICONDIRENTRY.
        let (w_byte, h_byte) = if png.len() >= 24 && &png[0..8] == b"\x89PNG\r\n\x1a\n" {
            let w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
            let h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
            (if w >= 256 { 0 } else { w as u8 }, if h >= 256 { 0 } else { h as u8 })
        } else {
            (0, 0)
        };

        // RT_ICON = 3
        push_res(&mut out, 3, id, 0x1010, png);

        // RT_GROUP_ICON = 14 (GRPICONDIR + 1 GRPICONDIRENTRY = 20 bytes)
        let mut grp = Vec::with_capacity(20);
        grp.extend_from_slice(&0u16.to_le_bytes()); // idReserved
        grp.extend_from_slice(&1u16.to_le_bytes()); // idType (1 = icon)
        grp.extend_from_slice(&1u16.to_le_bytes()); // idCount
        grp.push(w_byte);
        grp.push(h_byte);
        grp.push(0); // bColorCount
        grp.push(0); // bReserved
        grp.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        grp.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        grp.extend_from_slice(&(png.len() as u32).to_le_bytes()); // dwBytesInRes
        grp.extend_from_slice(&id.to_le_bytes()); // nID
        push_res(&mut out, 14, id, 0x1030, &grp);
    }

    fs::write(out_path, &out).expect("failed to write Win32 .res icon resource");
}

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_probe_dll)");
    println!("cargo::rustc-check-cfg=cfg(has_embedded_private_cfg_dll)");
    println!("cargo:rerun-if-env-changed=WK_EMBED_PROBE_DLL");
    println!("cargo:rerun-if-env-changed=WK_EMBED_PRIVATE_CFG_DLL");
    println!("cargo:rerun-if-changed=app.manifest");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let assets_dir = manifest_dir.join("..").join("wk-common").join("assets");
    let extreme_png_path = assets_dir.join("extreme.png");
    let simple_png_path = assets_dir.join("simple.png");
    println!("cargo:rerun-if-changed={}", extreme_png_path.display());
    println!("cargo:rerun-if-changed={}", simple_png_path.display());

    // Embed the ComCtl32 v6 + Win7..11 compatibility manifest and per-binary icons via MSVC linker flags.
    let manifest_path = manifest_dir.join("app.manifest");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg=/MANIFESTINPUT:{}",
            manifest_path.display()
        );

        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let extreme_png = fs::read(&extreme_png_path).ok();
        let simple_png = fs::read(&simple_png_path).ok();

        if let Some(ext) = extreme_png.as_deref() {
            let ext_res = out_dir.join("extreme.res");
            let mut entries: Vec<(u16, &[u8])> = vec![(1, ext)];
            if let Some(smp) = simple_png.as_deref() {
                entries.push((2, smp));
            }
            write_icon_res(&ext_res, &entries);
            println!(
                "cargo:rustc-link-arg-bin=WormKitExtreme={}",
                ext_res.display()
            );
        }

        if let Some(smp) = simple_png.as_deref() {
            let smp_res = out_dir.join("simple.res");
            write_icon_res(&smp_res, &[(1, smp)]);
            println!(
                "cargo:rustc-link-arg-bin=WormKitSimple={}",
                smp_res.display()
            );
        }
    }

    if let Ok(dll_path) = env::var("WK_EMBED_PROBE_DLL") {
        if std::path::Path::new(&dll_path).is_file() {
            println!("cargo:rerun-if-changed={}", dll_path);
            println!("cargo:rustc-cfg=has_embedded_probe_dll");
        }
    }

    if let Ok(dll_path) = env::var("WK_EMBED_PRIVATE_CFG_DLL") {
        if std::path::Path::new(&dll_path).is_file() {
            println!("cargo:rerun-if-changed={}", dll_path);
            println!("cargo:rustc-cfg=has_embedded_private_cfg_dll");
        }
    }
}
