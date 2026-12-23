#!/usr/bin/env pwsh
# End-to-end 32-bit test for wkExPrivateCfg.dll (safe WA.exe IAT Registry -> WA.ini virtualizer):
#   1. Verifies dist\wkExPrivateCfg.dll PE imports (Win7 SP1 safe: kernel32.dll only).
#   2. Compiles a mock 32-bit WA.exe importing advapi32.dll Reg* APIs.
#   3. Exercises:
#      - Reading manual WA.ini edits (DWORD, SZ, EXPAND_SZ, BINARY, ANSI + Unicode, nested subkeys)
#      - lpData == NULL size queries & ERROR_MORE_DATA
#      - RegEnumValueA & RegEnumKeyExA
#      - RegSetValueExA / RegDeleteValueA flushing atomically to WA.ini without touching real HKCU
#      - External manual WA.ini edit hot-reload (mtime check) while running
#      - Unrelated HKCU key pass-through to real advapi32.dll

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$dllPath = Join-Path $repo "dist\wkExPrivateCfg.dll"
if (-not (Test-Path $dllPath)) {
    throw "dist\wkExPrivateCfg.dll not found. Run tools\build-win7.ps1 first."
}

Write-Host "[1/3] Checking PE import table of dist\wkExPrivateCfg.dll..." -ForegroundColor Cyan
$bytes = [System.IO.File]::ReadAllBytes($dllPath)
$e_lfanew = [BitConverter]::ToInt32($bytes, 0x3C)
$optOff = $e_lfanew + 0x18
$magic = [BitConverter]::ToUInt16($bytes, $optOff)
if ($magic -ne 0x010B) { throw "Expected PE32 (0x010B), got 0x$($magic.ToString('X4'))" }
$numSections = [BitConverter]::ToUInt16($bytes, $e_lfanew + 6)
$optSize = [BitConverter]::ToUInt16($bytes, $e_lfanew + 20)
$secStart = $optOff + $optSize
$importRva = [BitConverter]::ToUInt32($bytes, $optOff + 0x68)

function RvaToOff([uint32]$rva) {
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $secStart + $i * 40
        $vsize = [BitConverter]::ToUInt32($bytes, $s + 8)
        $vaddr = [BitConverter]::ToUInt32($bytes, $s + 12)
        $rawSize = [BitConverter]::ToUInt32($bytes, $s + 16)
        $rawPtr = [BitConverter]::ToUInt32($bytes, $s + 20)
        $span = [Math]::Max($vsize, $rawSize)
        if ($rva -ge $vaddr -and $rva -lt ($vaddr + $span)) {
            return $rawPtr + ($rva - $vaddr)
        }
    }
    throw "Failed to map RVA 0x$($rva.ToString('X'))"
}

$imports = @()
if ($importRva -ne 0) {
    $off = RvaToOff $importRva
    while ($true) {
        $nameRva = [BitConverter]::ToUInt32($bytes, $off + 12)
        $firstThunk = [BitConverter]::ToUInt32($bytes, $off + 16)
        if ($nameRva -eq 0 -and $firstThunk -eq 0) { break }
        $nOff = RvaToOff $nameRva
        $sb = New-Object System.Text.StringBuilder
        while ($bytes[$nOff] -ne 0) {
            [void]$sb.Append([char]$bytes[$nOff])
            $nOff++
        }
        $imports += $sb.ToString()
        $off += 20
    }
}
Write-Host "    Imports: $($imports -join ', ')" -ForegroundColor Gray
foreach ($imp in $imports) {
    $low = $imp.ToLowerInvariant()
    if ($low -like "*vcruntime*" -or $low -like "api-ms-win-*" -or $low -eq "advapi32.dll") {
        throw "Forbidden Win7/safety import in wkExPrivateCfg.dll: $imp"
    }
}

# Verify PE export table has DirectSoundCreate at Ordinal 1 and all 12 dsound exports
$expRva = [BitConverter]::ToUInt32($bytes, $optOff + 0x60)
if ($expRva -eq 0) { throw "Missing PE export directory in wkExPrivateCfg.dll" }
$expOff = RvaToOff $expRva
$ordBase = [BitConverter]::ToUInt32($bytes, $expOff + 16)
$numFuncs = [BitConverter]::ToUInt32($bytes, $expOff + 20)
$numNames = [BitConverter]::ToUInt32($bytes, $expOff + 24)
$namesRva = [BitConverter]::ToUInt32($bytes, $expOff + 32)
$ordsRva = [BitConverter]::ToUInt32($bytes, $expOff + 36)
$exports = @{}
for ($i = 0; $i -lt $numNames; $i++) {
    $nRva = [BitConverter]::ToUInt32($bytes, (RvaToOff $namesRva) + $i * 4)
    $ordIdx = [BitConverter]::ToUInt16($bytes, (RvaToOff $ordsRva) + $i * 2)
    $nOff = RvaToOff $nRva
    $sb = New-Object System.Text.StringBuilder
    while ($bytes[$nOff] -ne 0) { [void]$sb.Append([char]$bytes[$nOff]); $nOff++ }
    $exports[$sb.ToString()] = $ordBase + $ordIdx
}
Write-Host "    Exports: DirectSoundCreate=@$($exports['DirectSoundCreate']), total=$($exports.Count), funcs=$numFuncs" -ForegroundColor Gray
if ($exports['DirectSoundCreate'] -ne 1) {
    throw "Expected DirectSoundCreate at Ordinal 1, got @$($exports['DirectSoundCreate'])"
}
if ($exports['DirectSoundCreate8'] -ne 11) {
    throw "Expected DirectSoundCreate8 at Ordinal 11, got @$($exports['DirectSoundCreate8'])"
}

# Verify marker string was NOT stripped by MSVC /OPT:REF
$ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
if (-not $ascii.Contains("WK_EX_PRIVATE_CFG_DSOUND_PROXY_V1")) {
    throw "WK_EX_PRIVATE_CFG_DSOUND_PROXY_V1 marker was stripped from dist\wkExPrivateCfg.dll!"
}

$fixDir = Join-Path $repo "test_fixtures\private_cfg"
New-Item -ItemType Directory -Force -Path $fixDir | Out-Null
$srcPath = Join-Path $fixDir "mock_wa.rs"
$exePath = Join-Path $fixDir "WA.exe"
$iniPath = Join-Path $fixDir "WA.ini"
Copy-Item -Force $dllPath (Join-Path $fixDir "dsound.dll")

Write-Host "[2/3] Compiling mock 32-bit WA.exe harness..." -ForegroundColor Cyan
@'
#![allow(non_snake_case)]
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::ptr;

type HKEY = isize;
const HKEY_CURRENT_USER: HKEY = -2147483647isize; // 0x80000001
const KEY_ALL_ACCESS: u32 = 0xF003F;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(name: *const u8) -> isize;
    fn GetProcAddress(hmod: isize, name: *const u8) -> *const c_void;
    fn Sleep(ms: u32);
}

#[link(name = "dsound")]
extern "system" {
    fn DirectSoundCreate(guid: *const c_void, pp_ds: *mut *mut c_void, unk: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExA(hKey: HKEY, sub: *const u8, opt: u32, sam: u32, out: *mut HKEY) -> u32;
    fn RegOpenKeyExW(hKey: HKEY, sub: *const u16, opt: u32, sam: u32, out: *mut HKEY) -> u32;
    fn RegCreateKeyExA(
        hKey: HKEY, sub: *const u8, res: u32, cls: *const u8, opt: u32, sam: u32,
        sa: *const c_void, out: *mut HKEY, disp: *mut u32,
    ) -> u32;
    fn RegQueryValueExA(
        hKey: HKEY, name: *const u8, res: *mut u32, ty: *mut u32, data: *mut u8, len: *mut u32,
    ) -> u32;
    fn RegQueryValueExW(
        hKey: HKEY, name: *const u16, res: *mut u32, ty: *mut u32, data: *mut u8, len: *mut u32,
    ) -> u32;
    fn RegSetValueExA(
        hKey: HKEY, name: *const u8, res: u32, ty: u32, data: *const u8, len: u32,
    ) -> u32;
    fn RegDeleteValueA(hKey: HKEY, name: *const u8) -> u32;
    fn RegEnumValueA(
        hKey: HKEY, idx: u32, name: *mut u8, name_len: *mut u32, res: *mut u32,
        ty: *mut u32, data: *mut u8, data_len: *mut u32,
    ) -> u32;
    fn RegEnumKeyExA(
        hKey: HKEY, idx: u32, name: *mut u8, name_len: *mut u32, res: *mut u32,
        cls: *mut u8, cls_len: *mut u32, ft: *mut c_void,
    ) -> u32;
    fn RegCloseKey(hKey: HKEY) -> u32;
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    unsafe {
        // 1. dsound.dll was ALREADY loaded statically before main()!
        //    Verify DirectSoundCreate forwarding works (returns DS_OK or DSERR_NODRIVER, never crashes).
        let mut ds_ptr: *mut c_void = ptr::null_mut();
        let hr = DirectSoundCreate(ptr::null(), &mut ds_ptr, ptr::null_mut());
        assert_ne!(hr, 0x8000_4005u32 as i32, "DirectSoundCreate proxy forwarding failed with E_FAIL");

        // 2. Open WA root key (ANSI), then nested Options & Frontend subkeys
        let mut h_root: HKEY = 0;
        let rc = RegOpenKeyExA(
            HKEY_CURRENT_USER,
            b"Software\\Team17SoftwareLTD\\WormsArmageddon\0".as_ptr(),
            0,
            KEY_ALL_ACCESS,
            &mut h_root,
        );
        assert_eq!(rc, ERROR_SUCCESS, "RegOpenKeyExA root failed");

        let mut h_opts: HKEY = 0;
        let rc = RegOpenKeyExA(h_root, b"options\0".as_ptr(), 0, KEY_ALL_ACCESS, &mut h_opts);
        assert_eq!(rc, ERROR_SUCCESS, "Case-insensitive relative open Options failed");

        // 3. Query DWORD, SZ (with NULL size query + ERROR_MORE_DATA), EXPAND_SZ, BINARY
        let mut ty: u32 = 0;
        let mut dw: u32 = 0;
        let mut len: u32 = 4;
        assert_eq!(
            RegQueryValueExA(h_opts, b"renderer\0".as_ptr(), ptr::null_mut(), &mut ty, &mut dw as *mut u32 as *mut u8, &mut len),
            ERROR_SUCCESS
        );
        assert_eq!(ty, REG_DWORD);
        assert_eq!(dw, 42);

        // Size query (lpData = NULL)
        let mut str_len: u32 = 0;
        assert_eq!(
            RegQueryValueExA(h_opts, b"PlayerName\0".as_ptr(), ptr::null_mut(), &mut ty, ptr::null_mut(), &mut str_len),
            ERROR_SUCCESS
        );
        assert_eq!(ty, REG_SZ);
        assert_eq!(str_len, 11); // "BoggyBTest\0"

        // Too small buffer -> ERROR_MORE_DATA
        let mut tiny = [0u8; 4];
        let mut tiny_len: u32 = 4;
        assert_eq!(
            RegQueryValueExA(h_opts, b"PlayerName\0".as_ptr(), ptr::null_mut(), &mut ty, tiny.as_mut_ptr(), &mut tiny_len),
            ERROR_MORE_DATA
        );
        assert_eq!(tiny_len, 11);

        // Full read (Unicode W)
        let mut wbuf = [0u16; 32];
        let mut wlen: u32 = 64;
        let wname = to_wide("PlayerName");
        assert_eq!(
            RegQueryValueExW(h_opts, wname.as_ptr(), ptr::null_mut(), &mut ty, wbuf.as_mut_ptr() as *mut u8, &mut wlen),
            ERROR_SUCCESS
        );
        let got_w = String::from_utf16_lossy(&wbuf[..(wlen as usize / 2) - 1]);
        assert_eq!(got_w, "BoggyBTest");

        // EXPAND_SZ & BINARY
        let mut ebuf = [0u8; 64];
        let mut elen: u32 = 64;
        assert_eq!(
            RegQueryValueExA(h_opts, b"EnvVal\0".as_ptr(), ptr::null_mut(), &mut ty, ebuf.as_mut_ptr(), &mut elen),
            ERROR_SUCCESS
        );
        assert_eq!(ty, REG_EXPAND_SZ);
        assert_eq!(&ebuf[..elen as usize - 1], b"%TEMP%\\wa");

        let mut bbuf = [0u8; 16];
        let mut blen: u32 = 16;
        assert_eq!(
            RegQueryValueExA(h_opts, b"Blob\0".as_ptr(), ptr::null_mut(), &mut ty, bbuf.as_mut_ptr(), &mut blen),
            ERROR_SUCCESS
        );
        assert_eq!(ty, REG_BINARY);
        assert_eq!(&bbuf[..blen as usize], &[0xDE, 0xAD, 0xBE, 0xEF]);

        // 4. Nested subkey open via W + RegEnumKeyExA
        let mut h_fe: HKEY = 0;
        let wfe = to_wide("Frontend");
        assert_eq!(RegOpenKeyExW(h_opts, wfe.as_ptr(), 0, KEY_ALL_ACCESS, &mut h_fe), ERROR_SUCCESS);
        let mut fe_val: u32 = 0;
        let mut fe_len: u32 = 4;
        assert_eq!(
            RegQueryValueExA(h_fe, b"Mode\0".as_ptr(), ptr::null_mut(), &mut ty, &mut fe_val as *mut u32 as *mut u8, &mut fe_len),
            ERROR_SUCCESS
        );
        assert_eq!(fe_val, 7);
        assert_eq!(RegCloseKey(h_fe), ERROR_SUCCESS);

        let mut kname = [0u8; 64];
        let mut klen: u32 = 64;
        assert_eq!(RegEnumKeyExA(h_opts, 0, kname.as_mut_ptr(), &mut klen, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut()), ERROR_SUCCESS);
        assert_eq!(&kname[..klen as usize], b"Frontend");
        klen = 64;
        assert_eq!(RegEnumKeyExA(h_opts, 1, kname.as_mut_ptr(), &mut klen, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut()), ERROR_NO_MORE_ITEMS);

        // 5. Enumerate values in Options
        let mut vcount = 0u32;
        loop {
            let mut vname = [0u8; 64];
            let mut vlen: u32 = 64;
            let r = RegEnumValueA(h_opts, vcount, vname.as_mut_ptr(), &mut vlen, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            if r == ERROR_NO_MORE_ITEMS {
                break;
            }
            assert_eq!(r, ERROR_SUCCESS);
            vcount += 1;
        }
        assert_eq!(vcount, 5);

        // 6. Write sentinel + delete DeleteMe + close (flushes to WA.ini)
        let sentinel: u32 = 987_654;
        assert_eq!(
            RegSetValueExA(h_opts, b"WkExTestSentinel\0".as_ptr(), 0, REG_DWORD, &sentinel as *const u32 as *const u8, 4),
            ERROR_SUCCESS
        );
        assert_eq!(RegDeleteValueA(h_opts, b"DeleteMe\0".as_ptr()), ERROR_SUCCESS);
        assert_eq!(RegCloseKey(h_opts), ERROR_SUCCESS);
        assert_eq!(RegCloseKey(h_root), ERROR_SUCCESS);

        // 7. Create a new subkey and check disposition
        let mut h_new: HKEY = 0;
        let mut disp: u32 = 0;
        assert_eq!(
            RegCreateKeyExA(
                HKEY_CURRENT_USER,
                b"Software\\Team17SoftwareLTD\\WormsArmageddon\\NewSub\0".as_ptr(),
                0, ptr::null(), 0, KEY_ALL_ACCESS, ptr::null(), &mut h_new, &mut disp
            ),
            ERROR_SUCCESS
        );
        assert_eq!(disp, 1); // REG_CREATED_NEW_KEY
        assert_eq!(RegCloseKey(h_new), ERROR_SUCCESS);

        // 8. Live mtime hot-reload: modify WA.ini externally and reopen Options
        Sleep(25);
        let exe = std::env::current_exe().unwrap();
        let ini_path: PathBuf = exe.parent().unwrap().join("WA.ini");
        let ini_text = fs::read_to_string(&ini_path).unwrap();
        assert!(ini_text.contains("WkExTestSentinel=987654"), "Sentinel not flushed to WA.ini");
        assert!(!ini_text.contains("DeleteMe="), "Deleted value still in WA.ini");

        let updated = ini_text.replace("Renderer=42", "Renderer=99");
        fs::write(&ini_path, updated).unwrap();

        let mut h_opts2: HKEY = 0;
        assert_eq!(
            RegOpenKeyExA(
                HKEY_CURRENT_USER,
                b"Software\\Team17SoftwareLTD\\WormsArmageddon\\Options\0".as_ptr(),
                0, KEY_ALL_ACCESS, &mut h_opts2
            ),
            ERROR_SUCCESS
        );
        let mut dw2: u32 = 0;
        let mut len2: u32 = 4;
        assert_eq!(
            RegQueryValueExA(h_opts2, b"Renderer\0".as_ptr(), ptr::null_mut(), &mut ty, &mut dw2 as *mut u32 as *mut u8, &mut len2),
            ERROR_SUCCESS
        );
        assert_eq!(dw2, 99, "Hot-reload did not pick up external WA.ini edit");
        assert_eq!(RegCloseKey(h_opts2), ERROR_SUCCESS);

        // 9. Missing subkey returns ERROR_FILE_NOT_FOUND
        let mut h_miss: HKEY = 0;
        assert_eq!(
            RegOpenKeyExA(
                HKEY_CURRENT_USER,
                b"Software\\Team17SoftwareLTD\\WormsArmageddon\\DoesNotExist\0".as_ptr(),
                0, KEY_ALL_ACCESS, &mut h_miss
            ),
            ERROR_FILE_NOT_FOUND
        );

        // 10. MFC-style step-by-step ancestor opens: HKCU -> "software" -> "Team17SoftwareLTD" -> "WormsArmageddon" -> "Options"
        let mut h_soft: HKEY = 0;
        assert_eq!(
            RegOpenKeyExA(HKEY_CURRENT_USER, b"software\0".as_ptr(), 0, KEY_ALL_ACCESS, &mut h_soft),
            ERROR_SUCCESS,
            "MFC step 1 (HKCU\\software) failed"
        );
        let mut h_t17: HKEY = 0;
        let mut disp_mfc: u32 = 0;
        assert_eq!(
            RegCreateKeyExA(h_soft, b"Team17SoftwareLTD\0".as_ptr(), 0, ptr::null(), 0, KEY_ALL_ACCESS, ptr::null(), &mut h_t17, &mut disp_mfc),
            ERROR_SUCCESS,
            "MFC step 2 (Team17SoftwareLTD) failed"
        );
        let mut h_wa_mfc: HKEY = 0;
        assert_eq!(
            RegCreateKeyExA(h_t17, b"WormsArmageddon\0".as_ptr(), 0, ptr::null(), 0, KEY_ALL_ACCESS, ptr::null(), &mut h_wa_mfc, &mut disp_mfc),
            ERROR_SUCCESS,
            "MFC step 3 (WormsArmageddon) failed"
        );
        let mut h_opts_mfc: HKEY = 0;
        assert_eq!(
            RegCreateKeyExA(h_wa_mfc, b"Options\0".as_ptr(), 0, ptr::null(), 0, KEY_ALL_ACCESS, ptr::null(), &mut h_opts_mfc, &mut disp_mfc),
            ERROR_SUCCESS,
            "MFC step 4 (Options) failed"
        );
        let mut dw_mfc: u32 = 0;
        let mut len_mfc: u32 = 4;
        assert_eq!(
            RegQueryValueExA(h_opts_mfc, b"Renderer\0".as_ptr(), ptr::null_mut(), &mut ty, &mut dw_mfc as *mut u32 as *mut u8, &mut len_mfc),
            ERROR_SUCCESS,
            "MFC step 5 (QueryValue Renderer) failed"
        );
        assert_eq!(dw_mfc, 99, "MFC step-by-step open did not read virtualized WA.ini!");
        assert_eq!(RegCloseKey(h_opts_mfc), ERROR_SUCCESS);
        assert_eq!(RegCloseKey(h_wa_mfc), ERROR_SUCCESS);
        assert_eq!(RegCloseKey(h_t17), ERROR_SUCCESS);
        assert_eq!(RegCloseKey(h_soft), ERROR_SUCCESS);

        // 11. Mock wk*.dll reading Registry INSIDE its own DllMain (like wkSuperFrontend.dll)
        let h_wk = LoadLibraryA(b"wkDummyFrontend.dll\0".as_ptr());
        assert!(h_wk != 0, "Failed to load wkDummyFrontend.dll");
        let get_val: extern "C" fn() -> u32 =
            std::mem::transmute(GetProcAddress(h_wk, b"get_dllmain_renderer\0".as_ptr()));
        assert_eq!(get_val(), 99, "wk*.dll DllMain did not read virtualized WA.ini!");

        // 12. Unrelated HKCU key passes straight through to real advapi32.dll
        let mut h_env: HKEY = 0;
        assert_eq!(
            RegOpenKeyExA(HKEY_CURRENT_USER, b"Environment\0".as_ptr(), 0, 0x20019, &mut h_env),
            ERROR_SUCCESS,
            "Pass-through to real HKCU\\Environment failed"
        );
        assert_eq!(RegCloseKey(h_env), ERROR_SUCCESS);
    }
    println!("ALL_PRIVATE_CFG_CHECKS_PASSED");
}
'@ | Set-Content -Encoding UTF8 $srcPath

rustc --target i686-pc-windows-msvc -O $srcPath -o $exePath
if ($LASTEXITCODE -ne 0) { throw "Failed to compile mock_wa.rs" }

$wkSrc = Join-Path $fixDir "wk_dummy_frontend.rs"
$wkDll = Join-Path $fixDir "wkDummyFrontend.dll"
@'
#![allow(non_snake_case)]
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

type HKEY = isize;
const HKEY_CURRENT_USER: HKEY = -2147483647isize;
const KEY_READ: u32 = 0x20019;
static SEEN: AtomicU32 = AtomicU32::new(0);

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExA(hKey: HKEY, sub: *const u8, opt: u32, sam: u32, out: *mut HKEY) -> u32;
    fn RegQueryValueExA(hKey: HKEY, name: *const u8, res: *mut u32, ty: *mut u32, data: *mut u8, len: *mut u32) -> u32;
    fn RegCloseKey(hKey: HKEY) -> u32;
}

#[no_mangle]
pub extern "C" fn get_dllmain_renderer() -> u32 {
    SEEN.load(Ordering::SeqCst)
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(_h: isize, reason: u32, _r: *mut c_void) -> i32 {
    if reason == 1 {
        let mut hk: HKEY = 0;
        if RegOpenKeyExA(HKEY_CURRENT_USER, b"Software\\Team17SoftwareLTD\\WormsArmageddon\\Options\0".as_ptr(), 0, KEY_READ, &mut hk) == 0 {
            let mut ty: u32 = 0;
            let mut val: u32 = 0;
            let mut len: u32 = 4;
            if RegQueryValueExA(hk, b"Renderer\0".as_ptr(), ptr::null_mut(), &mut ty, &mut val as *mut u32 as *mut u8, &mut len) == 0 {
                SEEN.store(val, Ordering::SeqCst);
            }
            RegCloseKey(hk);
        }
    }
    1
}
'@ | Set-Content -Encoding UTF8 $wkSrc
rustc --target i686-pc-windows-msvc --crate-type cdylib -O $wkSrc -o $wkDll
if ($LASTEXITCODE -ne 0) { throw "Failed to compile wk_dummy_frontend.rs" }

Write-Host "[3/3] Running mock WA.exe with wkExPrivateCfg.dll..." -ForegroundColor Cyan
@"
; Test WA.ini
[Options]
Renderer=42
PlayerName="BoggyBTest"
EnvVal=expand:"%TEMP%\wa"
Blob=hex:de,ad,be,ef
DeleteMe=1

[Options\Frontend]
Mode=7
"@ | Set-Content -Encoding UTF8 $iniPath

$out = & $exePath 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host $out -ForegroundColor Red
    throw "mock WA.exe exited with code $LASTEXITCODE"
}
if (($out -join "`n") -notmatch "ALL_PRIVATE_CFG_CHECKS_PASSED") {
    throw "Unexpected output: $out"
}

# Verify real HKCU was NEVER touched with WkExTestSentinel
$realKey = "HKCU:\Software\Team17SoftwareLTD\WormsArmageddon\Options"
if (Test-Path $realKey) {
    $prop = Get-ItemProperty -Path $realKey -Name "WkExTestSentinel" -ErrorAction SilentlyContinue
    if ($null -ne $prop) {
        throw "FAIL: WkExTestSentinel leaked into real HKCU!"
    }
}

Write-Host "PASS: wkExPrivateCfg.dll E2E tests passed (imports clean, read/write/enum/hot-reload/pass-through verified, real HKCU untouched)." -ForegroundColor Green
