//! Safe `dsound.dll` proxy exports (`@1..@12`) forwarding lazily to the real
//! `<SystemDirectory>\dsound.dll` (works on any Windows drive letter and Wine/Proton).
//!
//! Never calls `LoadLibraryW` inside `DllMain` — the real system `dsound.dll` is
//! loaded lazily on the first `DirectSound*` call from `WA.exe`.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const E_FAIL: i32 = 0x8000_4005u32 as i32;

static REAL_DSOUND: AtomicUsize = AtomicUsize::new(0);

unsafe fn load_real_dsound() -> HMODULE {
    let cached = REAL_DSOUND.load(Ordering::Acquire);
    if cached != 0 {
        return cached as HMODULE;
    }
    let mut sys_dir = [0u16; 512];
    let len = GetSystemDirectoryW(sys_dir.as_mut_ptr(), (sys_dir.len() - 16) as u32) as usize;
    if len == 0 || len >= sys_dir.len() - 16 {
        return ptr::null_mut();
    }
    let suffix: [u16; 12] = [
        b'\\' as u16,
        b'd' as u16,
        b's' as u16,
        b'o' as u16,
        b'u' as u16,
        b'n' as u16,
        b'd' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    for (i, &c) in suffix.iter().enumerate() {
        sys_dir[len + i] = c;
    }
    let h = LoadLibraryW(sys_dir.as_ptr());
    if !h.is_null() {
        let _ = REAL_DSOUND.compare_exchange(
            0,
            h as usize,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    REAL_DSOUND.load(Ordering::Acquire) as HMODULE
}

unsafe fn resolve_proc(slot: &AtomicUsize, name_nul: &'static [u8]) -> Option<usize> {
    let p = slot.load(Ordering::Acquire);
    if p != 0 {
        return Some(p);
    }
    let h = load_real_dsound();
    if h.is_null() {
        return None;
    }
    let proc = GetProcAddress(h, name_nul.as_ptr())? as usize;
    slot.store(proc, Ordering::Release);
    Some(proc)
}

static P_DS_CREATE: AtomicUsize = AtomicUsize::new(0);
static P_DS_ENUM_A: AtomicUsize = AtomicUsize::new(0);
static P_DS_ENUM_W: AtomicUsize = AtomicUsize::new(0);
static P_CAN_UNLOAD: AtomicUsize = AtomicUsize::new(0);
static P_GET_CLASS_OBJ: AtomicUsize = AtomicUsize::new(0);
static P_DSC_CREATE: AtomicUsize = AtomicUsize::new(0);
static P_DSC_ENUM_A: AtomicUsize = AtomicUsize::new(0);
static P_DSC_ENUM_W: AtomicUsize = AtomicUsize::new(0);
static P_GET_DEV_ID: AtomicUsize = AtomicUsize::new(0);
static P_DS_FULL_DUPLEX: AtomicUsize = AtomicUsize::new(0);
static P_DS_CREATE8: AtomicUsize = AtomicUsize::new(0);
static P_DSC_CREATE8: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub unsafe extern "system" fn DirectSoundCreate(
    pcGuidDevice: *const c_void,
    ppDS: *mut *mut c_void,
    pUnkOuter: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DS_CREATE, b"DirectSoundCreate\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut *mut c_void, *mut c_void) -> i32 =
        core::mem::transmute(p);
    f(pcGuidDevice, ppDS, pUnkOuter)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundEnumerateA(
    pDSEnumCallback: *const c_void,
    pContext: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DS_ENUM_A, b"DirectSoundEnumerateA\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut c_void) -> i32 = core::mem::transmute(p);
    f(pDSEnumCallback, pContext)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundEnumerateW(
    pDSEnumCallback: *const c_void,
    pContext: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DS_ENUM_W, b"DirectSoundEnumerateW\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut c_void) -> i32 = core::mem::transmute(p);
    f(pDSEnumCallback, pContext)
}

#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> i32 {
    let Some(p) = resolve_proc(&P_CAN_UNLOAD, b"DllCanUnloadNow\0") else {
        return 1; // S_FALSE
    };
    let f: unsafe extern "system" fn() -> i32 = core::mem::transmute(p);
    f()
}

#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const c_void,
    riid: *const c_void,
    ppv: *mut *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_GET_CLASS_OBJ, b"DllGetClassObject\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *const c_void, *mut *mut c_void) -> i32 =
        core::mem::transmute(p);
    f(rclsid, riid, ppv)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundCaptureCreate(
    pcGuidDevice: *const c_void,
    ppDSC: *mut *mut c_void,
    pUnkOuter: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DSC_CREATE, b"DirectSoundCaptureCreate\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut *mut c_void, *mut c_void) -> i32 =
        core::mem::transmute(p);
    f(pcGuidDevice, ppDSC, pUnkOuter)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundCaptureEnumerateA(
    pDSEnumCallback: *const c_void,
    pContext: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DSC_ENUM_A, b"DirectSoundCaptureEnumerateA\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut c_void) -> i32 = core::mem::transmute(p);
    f(pDSEnumCallback, pContext)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundCaptureEnumerateW(
    pDSEnumCallback: *const c_void,
    pContext: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DSC_ENUM_W, b"DirectSoundCaptureEnumerateW\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut c_void) -> i32 = core::mem::transmute(p);
    f(pDSEnumCallback, pContext)
}

#[no_mangle]
pub unsafe extern "system" fn GetDeviceID(
    pGuidSrc: *const c_void,
    pGuidDest: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_GET_DEV_ID, b"GetDeviceID\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut c_void) -> i32 = core::mem::transmute(p);
    f(pGuidSrc, pGuidDest)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundFullDuplexCreate(
    pcGuidCaptureDevice: *const c_void,
    pcGuidRenderDevice: *const c_void,
    pcDSCBufferDesc: *const c_void,
    pcDSBufferDesc: *const c_void,
    hWnd: isize,
    dwLevel: u32,
    ppDSFD: *mut *mut c_void,
    ppDSCBuffer8: *mut *mut c_void,
    ppDSBuffer8: *mut *mut c_void,
    pUnkOuter: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DS_FULL_DUPLEX, b"DirectSoundFullDuplexCreate\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(
        *const c_void,
        *const c_void,
        *const c_void,
        *const c_void,
        isize,
        u32,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut c_void,
    ) -> i32 = core::mem::transmute(p);
    f(
        pcGuidCaptureDevice,
        pcGuidRenderDevice,
        pcDSCBufferDesc,
        pcDSBufferDesc,
        hWnd,
        dwLevel,
        ppDSFD,
        ppDSCBuffer8,
        ppDSBuffer8,
        pUnkOuter,
    )
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundCreate8(
    pcGuidDevice: *const c_void,
    ppDS8: *mut *mut c_void,
    pUnkOuter: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DS_CREATE8, b"DirectSoundCreate8\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut *mut c_void, *mut c_void) -> i32 =
        core::mem::transmute(p);
    f(pcGuidDevice, ppDS8, pUnkOuter)
}

#[no_mangle]
pub unsafe extern "system" fn DirectSoundCaptureCreate8(
    pcGuidDevice: *const c_void,
    ppDSC8: *mut *mut c_void,
    pUnkOuter: *mut c_void,
) -> i32 {
    let Some(p) = resolve_proc(&P_DSC_CREATE8, b"DirectSoundCaptureCreate8\0") else {
        return E_FAIL;
    };
    let f: unsafe extern "system" fn(*const c_void, *mut *mut c_void, *mut c_void) -> i32 =
        core::mem::transmute(p);
    f(pcGuidDevice, ppDSC8, pUnkOuter)
}
