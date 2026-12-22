#!/usr/bin/env pwsh
# End-to-end 32-bit integration test for WormKitExtreme + wkProbeMonitor.dll:
#   1. Builds a mock 32-bit WA.exe that scans wk*.dll and attempts to create a frontend window.
#   2. Builds 5 mock wk*.dll modules: wkClean, wkClashA, wkClashB, wkAsync, wkCrash.
#   3. Runs `WormKitExtreme.exe --analyze --deep --json` and verifies:
#      - Frontend override intercepts CreateWindowExA cleanly (no window created)
#      - Clean patch + runtime INI discovery attributed to wkClean.dll
#      - Async background-thread patch attributed to wkAsync.dll
#      - Overlapping patch detected between wkClashA.dll and wkClashB.dll
#      - Broken pattern scan detected via isolated-vs-combined diff
#      - Crash in wkCrash.dll blamed accurately via VEH without killing the Manager

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$synth = Join-Path $repo "test_fixtures\synth"
$srcDir = Join-Path $synth "src"
New-Item -ItemType Directory -Force -Path $srcDir | Out-Null

Write-Host "[1/4] Compiling mock 32-bit WA.exe and wk*.dll modules..." -ForegroundColor Cyan

# Mock WA.exe: exports 4 dummy executable functions, scans wk*.dll via FindFirstFileA/FindNextFileA + LoadLibraryA,
# then calls CreateWindowExA (which MUST be overridden by wkProbeMonitor.dll!).
@'
#![allow(non_snake_case)]
use std::ffi::c_void;
use std::ptr;

#[repr(C)]
struct WIN32_FIND_DATAA {
    dwFileAttributes: u32,
    ftCreationTime: [u32; 2],
    ftLastAccessTime: [u32; 2],
    ftLastWriteTime: [u32; 2],
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
    dwReserved0: u32,
    dwReserved1: u32,
    cFileName: [u8; 260],
    cAlternateFileName: [u8; 14],
}

#[link(name = "kernel32")]
extern "system" {
    fn FindFirstFileA(lpFileName: *const u8, lpFindFileData: *mut WIN32_FIND_DATAA) -> isize;
    fn FindNextFileA(hFindFile: isize, lpFindFileData: *mut WIN32_FIND_DATAA) -> i32;
    fn FindClose(hFindFile: isize) -> i32;
    fn LoadLibraryA(lpLibFileName: *const u8) -> isize;
}

#[link(name = "user32")]
extern "system" {
    fn CreateWindowExA(
        ex: u32, cls: *const u8, title: *const u8, style: u32,
        x: i32, y: i32, w: i32, h: i32,
        parent: isize, menu: isize, inst: isize, param: *const c_void,
    ) -> isize;
}

// Exported dummy functions in WA.exe's .text section with ample distinct bytes for patching
#[no_mangle]
#[inline(never)]
pub extern "C" fn wa_fn_clean(x: u32) -> u32 {
    x.wrapping_mul(3).wrapping_add(0x1111_2222)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn wa_fn_overlap(x: u32) -> u32 {
    x.wrapping_mul(5).wrapping_add(0x3333_4444)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn wa_fn_pattern(x: u32) -> u32 {
    // Distinct constant 0x77665544 used as a "pattern signature" by wkClashB
    x.wrapping_mul(7).wrapping_add(0x7766_5544)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn wa_fn_async(x: u32) -> u32 {
    x.wrapping_mul(11).wrapping_add(0x5555_6666)
}

fn main() {
    // Keep functions alive
    let _ = std::hint::black_box(wa_fn_clean(1) ^ wa_fn_overlap(2) ^ wa_fn_pattern(3) ^ wa_fn_async(4));

    // Scan wk*.dll just like real WA.exe!
    unsafe {
        let mut fd: WIN32_FIND_DATAA = core::mem::zeroed();
        let h = FindFirstFileA(b"wk*.dll\0".as_ptr(), &mut fd);
        if h != -1 {
            loop {
                LoadLibraryA(fd.cFileName.as_ptr());
                if FindNextFileA(h, &mut fd) == 0 {
                    break;
                }
            }
            FindClose(h);
        }

        // Now attempt to open WA's frontend window — wkProbeMonitor MUST override this!
        let hwnd = CreateWindowExA(
            0,
            b"STATIC\0".as_ptr(),
            b"MockWA Frontend\0".as_ptr(),
            0x10000000, // WS_VISIBLE
            0, 0, 640, 480,
            0, 0, 0, ptr::null(),
        );
        // If frontend was NOT overridden, write a sentinel file so our test fails!
        if hwnd != 0 {
            let _ = std::fs::write("FRONTEND_NOT_OVERRIDDEN.txt", "BUG");
        }
    }
}
'@ | Set-Content -Encoding UTF8 (Join-Path $srcDir "wa_mock.rs")

# Shared helper snippet for mock wk*.dlls
$dllCommon = @'
#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleA(name: *const u8) -> isize;
    fn GetProcAddress(hmod: isize, name: *const u8) -> *mut u8;
    fn VirtualProtect(addr: *const u8, sz: usize, new_prot: u32, old_prot: *mut u32) -> i32;
    fn GetPrivateProfileIntA(app: *const u8, key: *const u8, def: i32, file: *const u8) -> u32;
    fn Sleep(ms: u32);
}

unsafe fn patch_bytes(addr: *mut u8, bytes: &[u8]) {
    let mut old: u32 = 0;
    if VirtualProtect(addr, bytes.len(), 0x40, &mut old) != 0 {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr, bytes.len());
        let mut tmp: u32 = 0;
        VirtualProtect(addr, bytes.len(), old, &mut tmp);
    }
}
'@

# 1. wkClean.dll: patches wa_fn_clean with a JMP and reads wkClean.ini
@"
#![allow(non_snake_case, dead_code)]
$dllCommon
extern "C" fn my_detour() -> u32 { 42 }
#[no_mangle]
pub unsafe extern "system" fn DllMain(_h: isize, reason: u32, _r: *mut u8) -> i32 {
    if reason == 1 {
        let _ = GetPrivateProfileIntA(b"General\0".as_ptr(), b"Enable\0".as_ptr(), 1, b".\\wkClean.ini\0".as_ptr());
        let exe = GetModuleHandleA(core::ptr::null());
        let p = GetProcAddress(exe, b"wa_fn_clean\0".as_ptr());
        if !p.is_null() {
            let rel = (my_detour as *const () as usize).wrapping_sub((p as usize).wrapping_add(5)) as i32;
            let mut jmp = [0xE9u8, 0, 0, 0, 0];
            jmp[1..5].copy_from_slice(&rel.to_le_bytes());
            patch_bytes(p, &jmp);
        }
    }
    1
}
"@ | Set-Content -Encoding UTF8 (Join-Path $srcDir "wkClean.rs")

# 2. wkClashA.dll: patches wa_fn_overlap (bytes 0..6) AND mutates wa_fn_pattern's signature bytes!
@"
#![allow(non_snake_case, dead_code)]
$dllCommon
#[no_mangle]
pub unsafe extern "system" fn DllMain(_h: isize, reason: u32, _r: *mut u8) -> i32 {
    if reason == 1 {
        let exe = GetModuleHandleA(core::ptr::null());
        let p1 = GetProcAddress(exe, b"wa_fn_overlap\0".as_ptr());
        if !p1.is_null() {
            patch_bytes(p1, &[0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
        }
        // Mutate 1 byte inside wa_fn_pattern's constant 0x77665544 so wkClashB's pattern scan fails!
        let p2 = GetProcAddress(exe, b"wa_fn_pattern\0".as_ptr());
        if !p2.is_null() {
            let slice = core::slice::from_raw_parts(p2, 64);
            if let Some(pos) = slice.windows(4).position(|w| w == [0x44, 0x55, 0x66, 0x77]) {
                patch_bytes(p2.add(pos), &[0x45]);
            }
        }
    }
    1
}
"@ | Set-Content -Encoding UTF8 (Join-Path $srcDir "wkClashA.rs")

# 3. wkClashB.dll: overwrites wa_fn_overlap (bytes 2..7 -> destructive overlap with wkClashA!)
#    AND pattern-scans for [0x44, 0x55, 0x66, 0x77] inside wa_fn_pattern (only succeeds if wkClashA is absent!)
@"
#![allow(non_snake_case, dead_code)]
$dllCommon
#[no_mangle]
pub unsafe extern "system" fn DllMain(_h: isize, reason: u32, _r: *mut u8) -> i32 {
    if reason == 1 {
        let exe = GetModuleHandleA(core::ptr::null());
        let p1 = GetProcAddress(exe, b"wa_fn_overlap\0".as_ptr());
        if !p1.is_null() {
            patch_bytes(p1.add(2), &[0xB8, 0x01, 0x00, 0x00, 0x00]);
        }
        let p2 = GetProcAddress(exe, b"wa_fn_pattern\0".as_ptr());
        if !p2.is_null() {
            let slice = core::slice::from_raw_parts(p2, 64);
            if slice.windows(4).any(|w| w == [0x44, 0x55, 0x66, 0x77]) {
                patch_bytes(p2, &[0xB8, 0x99, 0x00, 0x00, 0x00]);
            }
        }
    }
    1
}
"@ | Set-Content -Encoding UTF8 (Join-Path $srcDir "wkClashB.rs")

# 4. wkAsync.dll: spawns a background thread, sleeps 350ms, then patches wa_fn_async (like wkLua.dll!)
@"
#![allow(non_snake_case, dead_code)]
$dllCommon
#[no_mangle]
pub unsafe extern "system" fn DllMain(_h: isize, reason: u32, _r: *mut u8) -> i32 {
    if reason == 1 {
        std::thread::spawn(|| {
            unsafe {
                Sleep(350);
                let exe = GetModuleHandleA(core::ptr::null());
                let p = GetProcAddress(exe, b"wa_fn_async\0".as_ptr());
                if !p.is_null() {
                    patch_bytes(p, &[0xB8, 0x77, 0x00, 0x00, 0x00]);
                }
            }
        });
    }
    1
}
"@ | Set-Content -Encoding UTF8 (Join-Path $srcDir "wkAsync.rs")

# 5. wkCrash.dll: dereferences null in DllMain to test VEH crash attribution
@"
#![allow(non_snake_case)]
#[no_mangle]
pub unsafe extern "system" fn DllMain(_h: isize, reason: u32, _r: *mut u8) -> i32 {
    if reason == 1 {
        let bad: *mut u32 = core::ptr::null_mut();
        core::ptr::write_volatile(bad, 0xDEAD);
    }
    1
}
"@ | Set-Content -Encoding UTF8 (Join-Path $srcDir "wkCrash.rs")

Set-Content -Encoding UTF8 (Join-Path $synth "wkClean.ini") "[General]`r`nEnable=1`r`n"
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $synth "FRONTEND_NOT_OVERRIDDEN.txt")

rustc --target i686-pc-windows-msvc -C target-feature=+crt-static `
    -C link-arg=/EXPORT:wa_fn_clean `
    -C link-arg=/EXPORT:wa_fn_overlap `
    -C link-arg=/EXPORT:wa_fn_pattern `
    -C link-arg=/EXPORT:wa_fn_async `
    (Join-Path $srcDir "wa_mock.rs") -o (Join-Path $synth "WA.exe")
if ($LASTEXITCODE -ne 0) { throw "Failed to compile mock WA.exe" }

foreach ($name in @("wkClean", "wkClashA", "wkClashB", "wkAsync", "wkCrash")) {
    rustc --target i686-pc-windows-msvc --crate-type cdylib -C target-feature=+crt-static (Join-Path $srcDir "$name.rs") -o (Join-Path $synth "$name.dll")
    if ($LASTEXITCODE -ne 0) { throw "Failed to compile $name.dll" }
}

Write-Host "[2/4] Building WormKitExtreme + wkProbeMonitor (dev)..." -ForegroundColor Cyan
Set-Location $repo
cargo build --workspace
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$mgr = Join-Path $repo "target\i686-pc-windows-msvc\debug\WormKitExtreme.exe"

Write-Host "[3/4] Running Deep Frontend-Override Probe on wkClean + wkClashA + wkClashB + wkAsync..." -ForegroundColor Cyan
$jsonOut = & $mgr --wa-dir $synth --analyze --deep --json --allow "wkClean.dll;wkClashA.dll;wkClashB.dll;wkAsync.dll" --quiesce 700 --max-wait 4000
if ($LASTEXITCODE -ne 0) { throw "Deep probe CLI failed" }

if (Test-Path (Join-Path $synth "FRONTEND_NOT_OVERRIDDEN.txt")) {
    throw "FAIL: WA frontend window was NOT overridden!"
}

$report = $jsonOut | ConvertFrom-Json
$comb = $report.combined_report

Write-Host "  Frontend overridden: $($comb.frontend_overridden) ($($comb.frontend_trigger))" -ForegroundColor Green
Write-Host "  Loaded modules: $($comb.loaded_modules.Count), Patches: $($comb.patches.Count), Config accesses: $($comb.config_accesses.Count)" -ForegroundColor Green
Write-Host "  Findings:" -ForegroundColor Yellow
foreach ($f in $report.findings) {
    Write-Host "    [$($f.severity)] $($f.category): $($f.summary)"
}

if (-not $comb.frontend_overridden) { throw "FAIL: frontend_overridden was false" }
if (-not ($comb.patches | Where-Object { $_.owner_module -ieq "wkClean.dll" })) { throw "FAIL: wkClean.dll patch not attributed!" }
if (-not ($comb.patches | Where-Object { $_.owner_module -ieq "wkAsync.dll" })) { throw "FAIL: wkAsync.dll async thread patch missed!" }
if (-not ($comb.config_accesses | Where-Object { $_.owner_module -ieq "wkClean.dll" -and $_.target -match "wkClean\.ini" })) { throw "FAIL: wkClean.ini runtime access missed!" }
if (-not ($report.findings | Where-Object { $_.severity -eq "HardConflict" -and $_.summary -match "wkClash" })) { throw "FAIL: wkClashA/wkClashB overlap conflict not detected!" }
if (-not ($report.findings | Where-Object { $_.category -match "Broken Pattern Scan" })) { throw "FAIL: Broken pattern scan in wkClashB not detected!" }

Write-Host "[4/4] Running Crash Attribution Probe on wkCrash.dll..." -ForegroundColor Cyan
$crashJson = & $mgr --wa-dir $synth --analyze --json --allow "wkClean.dll;wkCrash.dll" --quiesce 500 --max-wait 3000
$crashRep = $crashJson | ConvertFrom-Json
$crashFinding = $crashRep.findings | Where-Object { $_.severity -eq "Crash" }
if (-not $crashFinding) { throw "FAIL: Crash in wkCrash.dll was not caught/attributed!" }
Write-Host "  Caught crash: $($crashFinding[0].summary)" -ForegroundColor Green

Write-Host "`nALL E2E INTEGRATION TESTS PASSED!" -ForegroundColor Green
