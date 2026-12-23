//! Simple ("Noob / Player") Win32 GUI for WormKit Extreme.
//!
//! Shares 100% of the same backend (`wk-common`, `wkProbeMonitor.dll`, `probe_runner`, `registry`)
//! as the full Advanced/Developer GUI (`gui.rs`), presenting only:
//! - A clear, plain-English verdict banner ("No conflicts found!" vs "Conflicts detected!"),
//! - A clean profile picker (WormBench / Standard WA / All Enabled),
//! - A simple module checklist showing only plain-English status ("OK", "Conflicts!", "Disabled"),
//! - Three obvious buttons: Check for Conflicts, Fix Conflicts, and Play WA,
//! - Plus an optional "Advanced View" button when launched from the combined `WormKitExtreme.exe`.

#![allow(non_snake_case)]

use crate::probe_runner::{
    append_nowk_arg, find_sample_replay, launch_wa_standard, launch_wa_with_monitor,
    run_full_diagnosis, run_replay_probe,
};
use crate::registry::{
    detect_wa_dir, disable_private_cfg, enable_private_cfg, enforce_wormbench_dx9_shader,
    import_registry_to_wa_ini, switch_private_cfg_profile, write_hkcu_load_wormkit,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use wk_common::analyzer::{analyze_with_version, append_wormkitds_finding, AnalysisResult, ConflictSeverity};
use wk_common::cache::{compute_fingerprint, load_cached, save_cached};
use wk_common::conflicts_db::{is_verified_wormbench_safe, load_rules};
use wk_common::ini::{ensure_wa_ini_load_wormkit, save_wa_ini_to_profile, IniDocument};
use wk_common::pe_scan::{detect_wa_version, detect_wormkitds, discover_module_configs, inspect_pe_file, PeStaticInfo};
use wk_common::profiles::{
    apply_staging_on_disk, discover_wk_modules, is_builtin_private_cfg, DiscoveredModule,
    LaunchBackend, ManagerConfig, UiMode, BUILTIN_PRIVATE_CFG_DLL,
};
use wk_common::protocol::ProbeMode;
use wk_common::schemas::find_schema;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, CreateSolidBrush, DeleteObject, GetDC, GetDeviceCaps, GetStockObject,
    InvalidateRect, RedrawWindow, ReleaseDC, SetBkColor, SetTextColor, COLOR_BTNFACE,
    DEFAULT_GUI_FONT, HBRUSH, HDC, HFONT, LOGFONTW, LOGPIXELSY, RDW_ALLCHILDREN, RDW_ERASE,
    RDW_INVALIDATE, RDW_UPDATENOW,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
    LVCF_FMT, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT, LVCOLUMNW, LVIF_STATE, LVIF_TEXT,
    LVIS_FOCUSED, LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS, LVM_ENSUREVISIBLE, LVM_GETITEMSTATE,
    LVM_GETNEXTITEM, LVM_GETTOPINDEX, LVM_INSERTCOLUMNW, LVM_INSERTITEMW,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE, LVM_SETITEMTEXTW, LVNI_SELECTED,
    LVN_ITEMCHANGED, LVS_EX_CHECKBOXES, LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT,
    LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMHDR, NMLISTVIEW, NM_DBLCLK, SB_SETTEXTW, STATUSCLASSNAMEW,
    WC_LISTVIEWW,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowTextLengthW, GetWindowTextW, IsWindow, LoadCursorW, LoadImageW,
    MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetForegroundWindow, SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage,
    BM_GETCHECK, BM_SETCHECK, CBN_SELCHANGE, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT,
    CB_SETCURSEL, HICON, ICON_BIG, ICON_SMALL, IDC_ARROW, IDNO, IDYES, IMAGE_ICON, LR_DEFAULTSIZE,
    LR_SHARED, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK, MB_YESNO,
    MB_YESNOCANCEL, MSG, NONCLIENTMETRICSW, SM_CXSMICON, SM_CYSMICON, SPI_GETNONCLIENTMETRICS,
    SW_SHOW, WA_INACTIVE, WM_ACTIVATE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_NOTIFY, WM_SETFONT, WM_SETICON, WM_SETREDRAW, WM_SIZE, WNDCLASSW, WS_BORDER,
    WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const BS_PUSHBUTTON: u32 = windows_sys::Win32::UI::WindowsAndMessaging::BS_PUSHBUTTON as u32;
const BS_DEFPUSHBUTTON: u32 = windows_sys::Win32::UI::WindowsAndMessaging::BS_DEFPUSHBUTTON as u32;
const BS_AUTOCHECKBOX: u32 = windows_sys::Win32::UI::WindowsAndMessaging::BS_AUTOCHECKBOX as u32;
const CBS_DROPDOWNLIST: u32 = windows_sys::Win32::UI::WindowsAndMessaging::CBS_DROPDOWNLIST as u32;
const ES_AUTOHSCROLL: u32 = windows_sys::Win32::UI::WindowsAndMessaging::ES_AUTOHSCROLL as u32;
const SS_CENTERIMAGE: u32 = 0x0000_0200;

const WM_APP_SIMPLE_STATUS: u32 = WM_APP + 21;
const WM_APP_SIMPLE_DONE: u32 = WM_APP + 22;

// Exported control IDs for automated GUI testing
pub const SID_COMBO_PROFILE: isize = 701;
pub const SID_BTN_BROWSE: isize = 702;
pub const SID_LBL_BANNER: isize = 703;
pub const SID_LV_MODULES: isize = 704;
pub const SID_BTN_CHECK: isize = 705;
pub const SID_BTN_REPLAY: isize = 706;
pub const SID_BTN_PLAY: isize = 707;
pub const SID_BTN_ADVANCED: isize = 708;
pub const SID_BTN_CONFIG: isize = 709;
pub const SID_BTN_MOVE_UP: isize = 710;
pub const SID_BTN_MOVE_DOWN: isize = 711;
pub const SID_BTN_RESET_ORDER: isize = 712;
const SID_LBL_ORDER: isize = 713;
pub const SID_CHK_WORMKIT: isize = 714;

/// Result returned when the Simple GUI closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimpleGuiExit {
    Closed,
    SwitchToAdvanced(PathBuf),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BannerTone {
    Neutral,
    Ok,
    Warning,
    Conflict,
}

#[derive(Clone, Copy)]
struct SimpleUi {
    hwnd: HWND,
    dpi: u32,
    font: HFONT,
    font_banner: HFONT,
    br_neutral: HBRUSH,
    br_ok: HBRUSH,
    br_warn: HBRUSH,
    br_conflict: HBRUSH,
    allow_switch_advanced: bool,

    h_lbl_prof: HWND,
    h_combo_prof: HWND,
    h_btn_browse: HWND,
    h_lbl_banner: HWND,
    h_lv_mods: HWND,
    h_lbl_order: HWND,
    h_btn_up: HWND,
    h_btn_down: HWND,
    h_btn_reset_order: HWND,
    h_chk_wormkit: HWND,
    h_btn_check: HWND,
    h_btn_replay: HWND,
    h_btn_config: HWND,
    h_btn_play: HWND,
    h_btn_advanced: HWND,
    h_status: HWND,
}

struct SimpleModRow {
    disc: DiscoveredModule,
    valid_32: bool,
    pe: PeStaticInfo,
    configs: Vec<PathBuf>,
}

struct SimpleState {
    wa_dir: PathBuf,
    cfg: ManagerConfig,
    modules: Vec<SimpleModRow>,
    analysis: AnalysisResult,
    banner_tone: BannerTone,
    probe_running: bool,
    switch_to_advanced: bool,
}

enum SimpleModal {
    None,
    Message { title: String, body: String, flags: u32 },
    BrowseFolder,
    PickReplayFile { initial_dir: PathBuf, default_file: Option<PathBuf> },
    ConfirmPlay { prompt: String },
    ConfigureModule { dll_name: String, configs: Vec<PathBuf> },
}

static SIMPLE_INIT_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static SIMPLE_ALLOW_ADV: AtomicBool = AtomicBool::new(true);
static SIMPLE_SUPPRESS_LV: AtomicBool = AtomicBool::new(false);
static SIMPLE_STATUS_SLOT: Mutex<Option<String>> = Mutex::new(None);
static SIMPLE_DONE_SLOT: Mutex<Option<Result<AnalysisResult, String>>> = Mutex::new(None);

thread_local! {
    static S_UI: Cell<Option<SimpleUi>> = const { Cell::new(None) };
    static S_APP: RefCell<Option<SimpleState>> = const { RefCell::new(None) };
    static S_TONE: Cell<BannerTone> = const { Cell::new(BannerTone::Neutral) };
    static S_EXIT: RefCell<SimpleGuiExit> = const { RefCell::new(SimpleGuiExit::Closed) };
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe fn set_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    SetWindowTextW(hwnd, w.as_ptr());
}

unsafe fn get_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) as usize;
    String::from_utf16_lossy(&buf[..n])
}

unsafe fn load_simple_icons(allow_switch_advanced: bool) -> (HICON, HICON) {
    let hinst = GetModuleHandleW(ptr::null());
    let mut res_id: usize = if allow_switch_advanced { 2 } else { 1 };
    let mut big = LoadImageW(
        hinst,
        res_id as *const u16,
        IMAGE_ICON,
        0,
        0,
        LR_DEFAULTSIZE | LR_SHARED,
    ) as HICON;
    if big.is_null() && res_id != 1 {
        res_id = 1;
        big = LoadImageW(
            hinst,
            res_id as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        ) as HICON;
    }
    let small = LoadImageW(
        hinst,
        res_id as *const u16,
        IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON),
        GetSystemMetrics(SM_CYSMICON),
        LR_SHARED,
    ) as HICON;
    (big, small)
}

unsafe fn set_status(ui: &SimpleUi, text: &str) {
    let w = to_wide(text);
    SendMessageW(ui.h_status, SB_SETTEXTW, 0, w.as_ptr() as LPARAM);
}

unsafe fn show_msg(hwnd: HWND, title: &str, body: &str, flags: u32) -> i32 {
    let t = to_wide(title);
    let b = to_wide(body);
    MessageBoxW(hwnd, b.as_ptr(), t.as_ptr(), flags)
}

unsafe fn create_fonts() -> (HFONT, HFONT) {
    let mut ncm: NONCLIENTMETRICSW = core::mem::zeroed();
    ncm.cbSize = core::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(
        SPI_GETNONCLIENTMETRICS,
        ncm.cbSize,
        &mut ncm as *mut _ as *mut _,
        0,
    ) != 0
    {
        let normal = CreateFontIndirectW(&ncm.lfMessageFont as *const LOGFONTW);
        let mut bold_lf = ncm.lfMessageFont;
        bold_lf.lfWeight = 700;
        bold_lf.lfHeight = (bold_lf.lfHeight * 12) / 10;
        let bold = CreateFontIndirectW(&bold_lf as *const LOGFONTW);
        if !normal.is_null() && !bold.is_null() {
            return (normal, bold);
        }
    }
    let f = GetStockObject(DEFAULT_GUI_FONT) as HFONT;
    (f, f)
}

unsafe fn create_ctrl(
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    parent: HWND,
    id: isize,
    font: HFONT,
) -> HWND {
    let cls_w = to_wide(class);
    let txt_w = to_wide(text);
    let hwnd = CreateWindowExW(
        ex_style,
        cls_w.as_ptr(),
        txt_w.as_ptr(),
        style | WS_CLIPSIBLINGS,
        0,
        0,
        100,
        24,
        parent,
        id as _,
        GetModuleHandleW(ptr::null()),
        ptr::null(),
    );
    if !hwnd.is_null() && !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
    hwnd
}

unsafe fn query_system_dpi(hwnd: HWND) -> u32 {
    let hdc = GetDC(hwnd);
    if hdc.is_null() {
        return 96;
    }
    let dpi = GetDeviceCaps(hdc, LOGPIXELSY as i32);
    ReleaseDC(hwnd, hdc);
    if dpi > 0 { dpi as u32 } else { 96 }
}

#[inline]
fn scale_px(dpi: u32, px: i32) -> i32 {
    ((px as i64 * dpi as i64 + 48) / 96) as i32
}

unsafe fn lv_add_col(lv: HWND, idx: i32, title: &str, width: i32) {
    let mut w = to_wide(title);
    let col = LVCOLUMNW {
        mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT | LVCF_SUBITEM,
        fmt: LVCFMT_LEFT,
        cx: width,
        pszText: w.as_mut_ptr(),
        cchTextMax: 0,
        iSubItem: idx,
        iImage: 0,
        iOrder: 0,
        cxMin: 0,
        cxDefault: 0,
        cxIdeal: 0,
    };
    SendMessageW(lv, LVM_INSERTCOLUMNW, idx as WPARAM, &col as *const _ as LPARAM);
}

unsafe fn lv_add_row(lv: HWND, row: i32, cols: &[&str], checked: bool) {
    let mut c0 = to_wide(cols.first().copied().unwrap_or(""));
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: 0,
        state: 0,
        stateMask: 0,
        pszText: c0.as_mut_ptr(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: ptr::null_mut(),
        piColFmt: ptr::null_mut(),
        iGroup: 0,
    };
    SendMessageW(lv, LVM_INSERTITEMW, 0, &item as *const _ as LPARAM);

    for (sub_i, txt) in cols.iter().enumerate().skip(1) {
        let mut cw = to_wide(txt);
        let sub = LVITEMW {
            mask: LVIF_TEXT,
            iItem: row,
            iSubItem: sub_i as i32,
            state: 0,
            stateMask: 0,
            pszText: cw.as_mut_ptr(),
            cchTextMax: 0,
            iImage: 0,
            lParam: 0,
            iIndent: 0,
            iGroupId: 0,
            cColumns: 0,
            puColumns: ptr::null_mut(),
            piColFmt: ptr::null_mut(),
            iGroup: 0,
        };
        SendMessageW(lv, LVM_SETITEMTEXTW, row as WPARAM, &sub as *const _ as LPARAM);
    }

    let state = if checked { 2u32 << 12 } else { 1u32 << 12 };
    let st_item = LVITEMW {
        mask: LVIF_STATE,
        iItem: row,
        iSubItem: 0,
        state,
        stateMask: 0xF000,
        pszText: ptr::null_mut(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: ptr::null_mut(),
        piColFmt: ptr::null_mut(),
        iGroup: 0,
    };
    SendMessageW(lv, LVM_SETITEMSTATE, row as WPARAM, &st_item as *const _ as LPARAM);
}

unsafe fn lv_select_row(lv: HWND, row: i32) {
    let st_item = LVITEMW {
        mask: LVIF_STATE,
        iItem: row,
        iSubItem: 0,
        state: LVIS_SELECTED | LVIS_FOCUSED,
        stateMask: LVIS_SELECTED | LVIS_FOCUSED,
        pszText: ptr::null_mut(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: ptr::null_mut(),
        piColFmt: ptr::null_mut(),
        iGroup: 0,
    };
    SendMessageW(lv, LVM_SETITEMSTATE, row as WPARAM, &st_item as *const _ as LPARAM);
}

unsafe fn lv_is_checked(lv: HWND, row: i32) -> bool {
    let state = SendMessageW(lv, LVM_GETITEMSTATE, row as WPARAM, 0xF000) as u32;
    (state >> 12) == 2
}

unsafe fn lv_selected(lv: HWND) -> Option<usize> {
    let idx = SendMessageW(lv, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM) as isize;
    if idx >= 0 {
        Some(idx as usize)
    } else {
        None
    }
}

unsafe fn lv_add_row_plain(lv: HWND, row: i32, cols: &[&str]) {
    let mut c0 = to_wide(cols.first().copied().unwrap_or(""));
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: 0,
        state: 0,
        stateMask: 0,
        pszText: c0.as_mut_ptr(),
        cchTextMax: 0,
        iImage: 0,
        lParam: 0,
        iIndent: 0,
        iGroupId: 0,
        cColumns: 0,
        puColumns: ptr::null_mut(),
        piColFmt: ptr::null_mut(),
        iGroup: 0,
    };
    SendMessageW(lv, LVM_INSERTITEMW, 0, &item as *const _ as LPARAM);
    for (sub_i, txt) in cols.iter().enumerate().skip(1) {
        let mut cw = to_wide(txt);
        let sub = LVITEMW {
            mask: LVIF_TEXT,
            iItem: row,
            iSubItem: sub_i as i32,
            state: 0,
            stateMask: 0,
            pszText: cw.as_mut_ptr(),
            cchTextMax: 0,
            iImage: 0,
            lParam: 0,
            iIndent: 0,
            iGroupId: 0,
            cColumns: 0,
            puColumns: ptr::null_mut(),
            piColFmt: ptr::null_mut(),
            iGroup: 0,
        };
        SendMessageW(lv, LVM_SETITEMTEXTW, row as WPARAM, &sub as *const _ as LPARAM);
    }
}

unsafe fn browse_for_folder(hwnd: HWND) -> Option<PathBuf> {
    let title = to_wide("Select your Worms Armageddon folder (containing WA.exe)");
    let mut bi: BROWSEINFOW = core::mem::zeroed();
    bi.hwndOwner = hwnd;
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    let pidl = SHBrowseForFolderW(&mut bi);
    if pidl.is_null() {
        return None;
    }
    let mut buf = [0u16; 520];
    let ok = SHGetPathFromIDListW(pidl, buf.as_mut_ptr());
    CoTaskMemFree(pidl as *const _);
    if ok != 0 {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(PathBuf::from(OsString::from_wide(&buf[..end])))
    } else {
        None
    }
}

unsafe fn pick_replay_file(
    hwnd: HWND,
    initial_dir: &Path,
    default_file: Option<&Path>,
) -> Option<PathBuf> {
    let mut file_buf = vec![0u16; 520];
    if let Some(def) = default_file {
        let w: Vec<u16> = def.as_os_str().encode_wide().collect();
        let copy_len = w.len().min(file_buf.len() - 1);
        file_buf[..copy_len].copy_from_slice(&w[..copy_len]);
    }
    let init_w = to_wide(&initial_dir.to_string_lossy());
    let title_w = to_wide("Select a .WAgame replay to check in-game hooks");
    let filter_w: Vec<u16> =
        "Worms Armageddon Replays (*.WAgame)\0*.WAgame\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();

    let mut ofn: OPENFILENAMEW = core::mem::zeroed();
    ofn.lStructSize = core::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = filter_w.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrInitialDir = init_w.as_ptr();
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetOpenFileNameW(&mut ofn) != 0 {
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        Some(PathBuf::from(OsString::from_wide(&file_buf[..end])))
    } else {
        None
    }
}

impl SimpleUi {
    unsafe fn layout(&self) {
        let s = |px: i32| scale_px(self.dpi, px);
        let mut rc: RECT = core::mem::zeroed();
        GetClientRect(self.hwnd, &mut rc);
        let w = (rc.right - rc.left).max(s(520));
        let h = (rc.bottom - rc.top).max(s(400));
        let pad = s(12);

        // Top row: Profile label + combo + WA Folder button (+ Advanced View button if enabled)
        MoveWindow(self.h_lbl_prof, pad, pad + s(3), s(52), s(20), 0);
        MoveWindow(self.h_combo_prof, pad + s(56), pad, s(170), s(200), 0);
        if self.allow_switch_advanced {
            MoveWindow(self.h_btn_advanced, w - s(126), pad, s(114), s(24), 0);
            MoveWindow(self.h_btn_browse, w - s(236), pad, s(102), s(24), 0);
        } else {
            MoveWindow(self.h_btn_browse, w - s(114), pad, s(102), s(24), 0);
        }

        // Plain-English Verdict Banner
        let by = pad + s(34);
        MoveWindow(self.h_lbl_banner, pad, by, w - pad * 2, s(46), 0);

        // Simple Modules Checklist
        let status_h = s(22);
        let order_h = s(24);
        let btn_h = s(34);
        let ly = by + s(56);
        let lh = (h - ly - order_h - btn_h - status_h - s(32)).max(s(110));
        MoveWindow(self.h_lv_mods, pad, ly, w - pad * 2, lh, 0);

        // Load Order row + Enable WormKit toggle aligned above Launch WA
        let oy = ly + lh + s(7);
        MoveWindow(self.h_lbl_order, pad, oy + s(4), s(72), s(18), 0);
        MoveWindow(self.h_btn_up, pad + s(76), oy, s(82), order_h, 0);
        MoveWindow(self.h_btn_down, pad + s(164), oy, s(92), order_h, 0);
        MoveWindow(self.h_btn_reset_order, pad + s(262), oy, s(96), order_h, 0);
        MoveWindow(self.h_chk_wormkit, w - pad - s(116), oy + s(2), s(116), s(20), 0);

        // Bottom action buttons
        let ay = oy + order_h + s(9);
        MoveWindow(self.h_btn_check, pad, ay, s(128), btn_h, 0);
        MoveWindow(self.h_btn_replay, pad + s(136), ay, s(136), btn_h, 0);
        MoveWindow(self.h_btn_config, pad + s(280), ay, s(92), btn_h, 0);
        MoveWindow(self.h_btn_play, w - pad - s(116), ay, s(116), btn_h, 0);

        SendMessageW(self.h_status, WM_SIZE, 0, 0);
        RedrawWindow(
            self.hwnd,
            ptr::null(),
            ptr::null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
    }
}

impl SimpleState {
    unsafe fn reload_dir(&mut self, ui: &SimpleUi, dir: PathBuf) {
        self.wa_dir = dir;
        self.cfg = ManagerConfig::load(&self.wa_dir);
        SendMessageW(ui.h_chk_wormkit, BM_SETCHECK, self.cfg.wormkit_enabled as WPARAM, 0);
        self.populate_profiles(ui);
        self.rescan(ui);
    }

    unsafe fn populate_profiles(&self, ui: &SimpleUi) {
        SendMessageW(ui.h_combo_prof, CB_RESETCONTENT, 0, 0);
        let mut sel = 0usize;
        for (i, p) in self.cfg.profiles.iter().enumerate() {
            let w = to_wide(&p.name);
            SendMessageW(ui.h_combo_prof, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
            if p.name.eq_ignore_ascii_case(&self.cfg.active_profile) {
                sel = i;
            }
        }
        SendMessageW(ui.h_combo_prof, CB_SETCURSEL, sel as WPARAM, 0);
    }

    fn refresh_module_configs(&mut self) {
        let mut runtime_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rep) = &self.analysis.combined_report {
            for c in &rep.config_accesses {
                runtime_map
                    .entry(c.owner_module.to_ascii_lowercase())
                    .or_default()
                    .push(c.target.clone());
            }
        }
        for m in &mut self.modules {
            if is_builtin_private_cfg(&m.disc.name) {
                m.configs = vec![self.wa_dir.join("WA.ini")];
                continue;
            }
            let rt = runtime_map
                .get(&m.disc.name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default();
            m.configs = discover_module_configs(&self.wa_dir, &m.disc.name, &m.pe, &rt);
        }
    }

    unsafe fn rescan(&mut self, ui: &SimpleUi) {
        let mut discovered = discover_wk_modules(&self.wa_dir);
        self.cfg.sort_discovered_by_load_order(&mut discovered);
        self.modules = discovered
            .into_iter()
            .map(|disc| {
                let pe = inspect_pe_file(&disc.path);
                let valid_32 = pe.is_valid_pe && pe.is_x86_32;
                SimpleModRow {
                    disc,
                    valid_32,
                    pe,
                    configs: Vec::new(),
                }
            })
            .collect();

        // Insert built-in virtual wkExPrivateCfg.dll in alphabetical position
        let builtin_row = SimpleModRow {
            disc: DiscoveredModule {
                name: BUILTIN_PRIVATE_CFG_DLL.to_string(),
                path: self.wa_dir.join(BUILTIN_PRIVATE_CFG_DLL),
                in_disabled_folder: false,
                file_size: 0,
            },
            valid_32: true,
            pe: PeStaticInfo::default(),
            configs: vec![self.wa_dir.join("WA.ini")],
        };
        let insert_pos = self
            .modules
            .iter()
            .position(|m| {
                m.disc
                    .name
                    .to_ascii_lowercase()
                    .cmp(&BUILTIN_PRIVATE_CFG_DLL.to_ascii_lowercase())
                    == std::cmp::Ordering::Greater
            })
            .unwrap_or(self.modules.len());
        self.modules.insert(insert_pos, builtin_row);

        let enabled_pairs: Vec<(String, PathBuf)> = self
            .modules
            .iter()
            .filter(|m| !is_builtin_private_cfg(&m.disc.name) && self.cfg.is_module_enabled(&m.disc.name))
            .map(|m| (m.disc.name.clone(), m.disc.path.clone()))
            .collect();
        let enabled_names: Vec<String> = enabled_pairs.iter().map(|(n, _)| n.clone()).collect();

        let mut from_cache = false;
        if let Ok(fp) = compute_fingerprint(&self.wa_dir, &enabled_pairs, self.cfg.launch_backend, false) {
            if let Some(c) = load_cached(&self.wa_dir, &fp) {
                self.analysis = c;
                from_cache = true;
            }
        }
        if !from_cache {
            if let Ok(fp_d) = compute_fingerprint(&self.wa_dir, &enabled_pairs, self.cfg.launch_backend, true) {
                if let Some(c) = load_cached(&self.wa_dir, &fp_d) {
                    self.analysis = c;
                    from_cache = true;
                }
            }
        }
        let wa_ver = detect_wa_version(&self.wa_dir);
        if !from_cache {
            let rules = load_rules(&self.wa_dir);
            self.analysis = analyze_with_version(&enabled_names, wa_ver, &rules, None, &[]);
        }
        append_wormkitds_finding(&mut self.analysis, detect_wormkitds(&self.wa_dir), wa_ver);

        self.refresh_module_configs();
        self.refresh_ui(ui, from_cache);
    }

    unsafe fn refresh_ui(&mut self, ui: &SimpleUi, from_cache: bool) {
        let wa_ok = self.wa_dir.join("WA.exe").is_file();
        let crashes = self
            .analysis
            .findings
            .iter()
            .filter(|f| f.severity == ConflictSeverity::Crash)
            .count();
        let hard = self
            .analysis
            .findings
            .iter()
            .filter(|f| f.severity >= ConflictSeverity::HardConflict)
            .count();
        let warns = self
            .analysis
            .findings
            .iter()
            .filter(|f| f.severity == ConflictSeverity::Warning)
            .count();
        let has_probe = self.analysis.combined_report.is_some();

        let (tone, banner_text) = if !wa_ok {
            (
                BannerTone::Warning,
                "  WA.exe not found here - click 'WA Folder...' to pick your Worms Armageddon folder.".to_string(),
            )
        } else if crashes > 0 {
            (
                BannerTone::Conflict,
                format!(
                    "  CRASH DETECTED during test ({}) - disable the crashing module(s) below!",
                    crashes
                ),
            )
        } else if hard > 0 {
            (
                BannerTone::Conflict,
                format!("  Conflict Detected ({})", hard),
            )
        } else if has_probe && warns > 0 {
            (
                BannerTone::Ok,
                "  NO CONFLICTS - All enabled modules look compatible and ready to play!".to_string(),
            )
        } else if has_probe {
            (
                BannerTone::Ok,
                "  NO CONFLICTS - All enabled modules checked out clean and ready to play!".to_string(),
            )
        } else {
            (
                BannerTone::Neutral,
                "  No known conflicts - click 'Check for Conflicts' to test, or hit Launch WA.".to_string(),
            )
        };

        self.banner_tone = tone;
        S_TONE.set(tone);
        set_text(ui.h_lbl_banner, &banner_text);

        SIMPLE_SUPPRESS_LV.store(true, Ordering::SeqCst);
        let scroll = lv_capture_scroll(ui.h_lv_mods);
        SendMessageW(ui.h_lv_mods, WM_SETREDRAW, 0, 0);
        SendMessageW(ui.h_lv_mods, LVM_DELETEALLITEMS, 0, 0);
        let mut real_order = 0usize;
        for (i, row) in self.modules.iter().enumerate() {
            if is_builtin_private_cfg(&row.disc.name) {
                let enabled = self.cfg.private_cfg_enabled;
                let status_txt = if enabled {
                    "OK (Built-in WA.ini swapper)"
                } else {
                    "Off (Built-in WA.ini swapper)"
                };
                lv_add_row(
                    ui.h_lv_mods,
                    i as i32,
                    &[&row.disc.name, "-", status_txt],
                    enabled,
                );
                continue;
            }
            real_order += 1;
            let enabled = self.cfg.is_module_enabled(&row.disc.name);
            let status_txt = if !row.valid_32 {
                "Invalid DLL (not 32-bit)".to_string()
            } else if !enabled {
                "Off".to_string()
            } else {
                match self.analysis.status_for(&row.disc.name) {
                    ConflictSeverity::Crash => "CRASHED on load!".into(),
                    ConflictSeverity::HardConflict => {
                        let matching_finding = self.analysis.findings.iter().find(|f| {
                            f.severity >= ConflictSeverity::HardConflict
                                && f.modules
                                    .iter()
                                    .any(|m| m.eq_ignore_ascii_case(&row.disc.name))
                        });
                        if let Some(f) = matching_finding {
                            if f.category == "Incompatible WA Version" {
                                format!("OUTDATED: {}", f.summary)
                            } else if let Some(p) = f
                                .modules
                                .iter()
                                .find(|m| !m.eq_ignore_ascii_case(&row.disc.name))
                            {
                                format!("CONFLICTS with {}", p)
                            } else {
                                "CONFLICT!".into()
                            }
                        } else {
                            "CONFLICT!".into()
                        }
                    }
                    ConflictSeverity::Warning => {
                        let wb_enabled = self.cfg.is_module_enabled("wkLua.dll");
                        if wb_enabled && is_verified_wormbench_safe(&row.disc.name) {
                            "OK (verified with WormBench)".into()
                        } else {
                            "OK (shares hook)".into()
                        }
                    }
                    ConflictSeverity::Clean => {
                        let wb_enabled = self.cfg.is_module_enabled("wkLua.dll");
                        if wb_enabled && is_verified_wormbench_safe(&row.disc.name) {
                            if has_probe {
                                "OK (checked, WormBench-verified)".into()
                            } else {
                                "OK (WormBench-verified)".into()
                            }
                        } else if has_probe {
                            "OK (checked)".into()
                        } else {
                            "OK".into()
                        }
                    }
                }
            };
            let order_txt = format!("{}", real_order);
            lv_add_row(
                ui.h_lv_mods,
                i as i32,
                &[&row.disc.name, &order_txt, &status_txt],
                enabled,
            );
        }
        lv_restore_scroll(ui.h_lv_mods, scroll, self.modules.len() as i32);
        SendMessageW(ui.h_lv_mods, WM_SETREDRAW, 1, 0);
        InvalidateRect(ui.h_lv_mods, ptr::null(), 1);
        SIMPLE_SUPPRESS_LV.store(false, Ordering::SeqCst);
        self.update_selection_buttons(ui);

        let wa_ver_tag = detect_wa_version(&self.wa_dir)
            .map(|v| format!("WA {} | ", v))
            .unwrap_or_default();
        let enabled_names: Vec<String> = self
            .modules
            .iter()
            .filter(|m| !is_builtin_private_cfg(&m.disc.name) && self.cfg.is_module_enabled(&m.disc.name))
            .map(|m| m.disc.name.clone())
            .collect();
        let order_tag = if self.cfg.is_custom_load_order(&enabled_names) {
            " | custom load order"
        } else {
            ""
        };
        set_status(
            ui,
            &format!(
                "{}{} | {} module(s){}{}",
                wa_ver_tag,
                self.wa_dir.display(),
                self.modules.len(),
                order_tag,
                if from_cache { " (cached check)" } else { "" }
            ),
        );
        RedrawWindow(
            ui.h_lbl_banner,
            ptr::null(),
            ptr::null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_UPDATENOW,
        );
    }

    unsafe fn start_check(&mut self, ui: &SimpleUi) -> SimpleModal {
        if self.probe_running {
            return SimpleModal::None;
        }
        let wa_exe = self.wa_dir.join("WA.exe");
        if !wa_exe.is_file() {
            return SimpleModal::Message {
                title: "WA.exe Not Found".into(),
                body: "Click 'WA Folder...' and pick your Worms Armageddon folder first.".into(),
                flags: MB_OK | MB_ICONWARNING,
            };
        }

        if self.cfg.launch_backend == LaunchBackend::StandardStaging {
            let _ = apply_staging_on_disk(&self.wa_dir, &self.cfg);
        }
        let restore_wk_off = self.cfg.auto_fix_load_wormkit && !self.cfg.wormkit_enabled;
        if self.cfg.auto_fix_load_wormkit {
            let _ = write_hkcu_load_wormkit(true);
            let _ = ensure_wa_ini_load_wormkit(&self.wa_dir, true);
        }

        let mut discovered = discover_wk_modules(&self.wa_dir);
        self.cfg.sort_discovered_by_load_order(&mut discovered);
        let enabled_pairs: Vec<(String, PathBuf)> = discovered
            .into_iter()
            .filter(|m| !m.in_disabled_folder && self.cfg.is_module_enabled(&m.name))
            .map(|m| (m.name, m.path))
            .collect();
        let enabled_names: Vec<String> = enabled_pairs.iter().map(|(n, _)| n.clone()).collect();
        let cfg = self.cfg.clone();

        self.probe_running = true;
        EnableWindow(ui.h_btn_check, 0);
        EnableWindow(ui.h_btn_replay, 0);
        EnableWindow(ui.h_btn_config, 0);
        EnableWindow(ui.h_btn_up, 0);
        EnableWindow(ui.h_btn_down, 0);
        EnableWindow(ui.h_btn_reset_order, 0);
        EnableWindow(ui.h_btn_play, 0);
        S_TONE.set(BannerTone::Neutral);
        set_text(
            ui.h_lbl_banner,
            "  Checking your WormKit modules for conflicts... (takes a few seconds)",
        );
        RedrawWindow(
            ui.h_lbl_banner,
            ptr::null(),
            ptr::null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_UPDATENOW,
        );

        let hwnd_raw = ui.hwnd as usize;
        let wa_dir = self.wa_dir.clone();

        std::thread::spawn(move || {
            let res = run_full_diagnosis(
                &wa_exe,
                &wa_dir,
                &enabled_names,
                &cfg,
                false,
                |msg| {
                    if let Ok(mut s) = SIMPLE_STATUS_SLOT.lock() {
                        *s = Some(msg.to_string());
                    }
                    unsafe {
                        PostMessageW(hwnd_raw as HWND, WM_APP_SIMPLE_STATUS, 0, 0);
                    }
                },
            );
            if restore_wk_off {
                let _ = write_hkcu_load_wormkit(false);
                let _ = ensure_wa_ini_load_wormkit(&wa_dir, false);
            }
            let final_res = res.map(|analysis| {
                if let Ok(fp) =
                    compute_fingerprint(&wa_dir, &enabled_pairs, cfg.launch_backend, false)
                {
                    let _ = save_cached(&wa_dir, fp, &analysis);
                }
                analysis
            });
            if let Ok(mut s) = SIMPLE_DONE_SLOT.lock() {
                *s = Some(final_res);
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_SIMPLE_DONE, 0, 0);
            }
        });
        SimpleModal::None
    }

    unsafe fn request_replay_probe(&mut self) -> SimpleModal {
        if self.probe_running {
            return SimpleModal::None;
        }
        let wa_exe = self.wa_dir.join("WA.exe");
        if !wa_exe.is_file() {
            return SimpleModal::Message {
                title: "WA.exe Not Found".into(),
                body: "Click 'WA Folder...' and pick your Worms Armageddon folder first.".into(),
                flags: MB_OK | MB_ICONWARNING,
            };
        }
        let games_dir = self.wa_dir.join("User").join("Games");
        let initial_dir = if games_dir.is_dir() {
            games_dir
        } else {
            self.wa_dir.clone()
        };
        let default_file = find_sample_replay(&self.wa_dir);
        SimpleModal::PickReplayFile {
            initial_dir,
            default_file,
        }
    }

    unsafe fn start_replay_probe_with_file(&mut self, ui: &SimpleUi, replay: PathBuf) {
        if self.probe_running {
            return;
        }
        let wa_exe = self.wa_dir.join("WA.exe");
        if self.cfg.launch_backend == LaunchBackend::StandardStaging {
            let _ = apply_staging_on_disk(&self.wa_dir, &self.cfg);
        }
        let restore_wk_off = self.cfg.auto_fix_load_wormkit && !self.cfg.wormkit_enabled;
        if self.cfg.auto_fix_load_wormkit {
            let _ = write_hkcu_load_wormkit(true);
            let _ = ensure_wa_ini_load_wormkit(&self.wa_dir, true);
        }
        let mut discovered = discover_wk_modules(&self.wa_dir);
        self.cfg.sort_discovered_by_load_order(&mut discovered);
        let enabled_names: Vec<String> = discovered
            .into_iter()
            .filter(|m| !m.in_disabled_folder && self.cfg.is_module_enabled(&m.name))
            .map(|m| m.name)
            .collect();

        let fast_forward = self.cfg.replay_fast_forward;
        let max_wait_ms = self.cfg.replay_max_wait_ms.max(15_000);

        self.probe_running = true;
        EnableWindow(ui.h_btn_check, 0);
        EnableWindow(ui.h_btn_replay, 0);
        EnableWindow(ui.h_btn_config, 0);
        EnableWindow(ui.h_btn_up, 0);
        EnableWindow(ui.h_btn_down, 0);
        EnableWindow(ui.h_btn_reset_order, 0);
        EnableWindow(ui.h_btn_play, 0);
        S_TONE.set(BannerTone::Neutral);
        set_text(
            ui.h_lbl_banner,
            "  Checking in-game replay hooks... (WA will play the replay briefly)",
        );
        RedrawWindow(
            ui.h_lbl_banner,
            ptr::null(),
            ptr::null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_UPDATENOW,
        );

        let hwnd_raw = ui.hwnd as usize;
        let wa_dir = self.wa_dir.clone();

        std::thread::spawn(move || {
            let res = run_replay_probe(
                &wa_exe,
                &wa_dir,
                &replay,
                &enabled_names,
                fast_forward,
                max_wait_ms,
                |msg| {
                    if let Ok(mut s) = SIMPLE_STATUS_SLOT.lock() {
                        *s = Some(msg.to_string());
                    }
                    unsafe {
                        PostMessageW(hwnd_raw as HWND, WM_APP_SIMPLE_STATUS, 0, 0);
                    }
                },
            );
            if restore_wk_off {
                let _ = write_hkcu_load_wormkit(false);
                let _ = ensure_wa_ini_load_wormkit(&wa_dir, false);
            }
            if let Ok(mut s) = SIMPLE_DONE_SLOT.lock() {
                *s = Some(res);
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_SIMPLE_DONE, 0, 0);
            }
        });
    }

    unsafe fn update_selection_buttons(&self, ui: &SimpleUi) {
        let sel = lv_selected(ui.h_lv_mods);
        let active = !self.probe_running;
        EnableWindow(ui.h_btn_config, (active && sel.is_some()) as i32);
        let sel_real_pos = sel.and_then(|idx| {
            let row = self.modules.get(idx)?;
            if is_builtin_private_cfg(&row.disc.name) {
                return None;
            }
            self.modules
                .iter()
                .filter(|m| !is_builtin_private_cfg(&m.disc.name))
                .position(|m| m.disc.name.eq_ignore_ascii_case(&row.disc.name))
        });
        let real_count = self
            .modules
            .iter()
            .filter(|m| !is_builtin_private_cfg(&m.disc.name))
            .count();
        EnableWindow(
            ui.h_btn_up,
            (active && sel_real_pos.map(|i| i > 0).unwrap_or(false)) as i32,
        );
        EnableWindow(
            ui.h_btn_down,
            (active && sel_real_pos.map(|i| i + 1 < real_count).unwrap_or(false)) as i32,
        );
        EnableWindow(
            ui.h_btn_reset_order,
            (active && !self.cfg.current_profile().load_order.is_empty()) as i32,
        );
    }

    unsafe fn move_selected_module(&mut self, ui: &SimpleUi, delta: isize) {
        let Some(idx) = lv_selected(ui.h_lv_mods) else {
            return;
        };
        let Some(name) = self.modules.get(idx).map(|m| m.disc.name.clone()) else {
            return;
        };
        if is_builtin_private_cfg(&name) {
            return;
        }
        let real_names: Vec<String> = self
            .modules
            .iter()
            .filter(|m| !is_builtin_private_cfg(&m.disc.name))
            .map(|m| m.disc.name.clone())
            .collect();
        if self.cfg.move_module_in_order(&real_names, &name, delta) {
            let _ = self.cfg.save(&self.wa_dir);
            self.rescan(ui);
            if let Some(new_idx) = self
                .modules
                .iter()
                .position(|m| m.disc.name.eq_ignore_ascii_case(&name))
            {
                SIMPLE_SUPPRESS_LV.store(true, Ordering::SeqCst);
                lv_select_row(ui.h_lv_mods, new_idx as i32);
                SIMPLE_SUPPRESS_LV.store(false, Ordering::SeqCst);
                self.update_selection_buttons(ui);
                let real_pos = self
                    .modules
                    .iter()
                    .filter(|m| !is_builtin_private_cfg(&m.disc.name))
                    .position(|m| m.disc.name.eq_ignore_ascii_case(&name))
                    .unwrap_or(0);
                set_status(
                    ui,
                    &format!(
                        "Moved {} to position #{} - Launch WA will load modules in this order.",
                        name,
                        real_pos + 1
                    ),
                );
            }
        }
    }

    unsafe fn reset_order(&mut self, ui: &SimpleUi) {
        if self.cfg.reset_load_order() {
            let _ = self.cfg.save(&self.wa_dir);
            self.rescan(ui);
            set_status(ui, "Reset module load order to default (alphabetical).");
        }
    }

    unsafe fn play(&mut self, ui: &SimpleUi, skip_confirm: bool) -> SimpleModal {
        let wa_exe = self.wa_dir.join("WA.exe");
        if !wa_exe.is_file() {
            return SimpleModal::Message {
                title: "WA.exe Not Found".into(),
                body: "Click 'WA Folder...' and pick your Worms Armageddon folder first.".into(),
                flags: MB_OK | MB_ICONWARNING,
            };
        }

        if !self.cfg.wormkit_enabled {
            let _ = write_hkcu_load_wormkit(false);
            let _ = ensure_wa_ini_load_wormkit(&self.wa_dir, false);
            let _ = self.cfg.save(&self.wa_dir);
            let args = append_nowk_arg(&self.cfg.current_profile().extra_args);
            return match launch_wa_standard(&self.wa_dir, &args) {
                Ok(pid) => {
                    set_status(
                        ui,
                        &format!("Worms Armageddon launched with WormKit OFF (/nowk, PID {})", pid),
                    );
                    SimpleModal::None
                }
                Err(e) => SimpleModal::Message {
                    title: "Launch Failed".into(),
                    body: e,
                    flags: MB_OK | MB_ICONERROR,
                },
            };
        }

        if !skip_confirm {
            let hard: Vec<&str> = self
                .analysis
                .findings
                .iter()
                .filter(|f| f.severity >= ConflictSeverity::HardConflict)
                .map(|f| f.summary.as_str())
                .collect();
            if !hard.is_empty() {
                return SimpleModal::ConfirmPlay {
                    prompt: format!(
                        "Some enabled modules conflict:\n\n- {}\n\nClick No to fix them first, or Yes to launch anyway.",
                        hard.join("\n- ")
                    ),
                };
            }
        }

        if self.cfg.auto_fix_load_wormkit {
            let _ = write_hkcu_load_wormkit(true);
            let _ = ensure_wa_ini_load_wormkit(&self.wa_dir, true);
        }
        let _ = self.cfg.save(&self.wa_dir);

        let args = self.cfg.current_profile().extra_args.clone();
        let enabled_names: Vec<String> = self
            .modules
            .iter()
            .filter(|m| {
                if is_builtin_private_cfg(&m.disc.name) {
                    return false;
                }
                let on_disk = self.cfg.launch_backend == LaunchBackend::StandardStaging
                    || !m.disc.in_disabled_folder;
                on_disk && self.cfg.is_module_enabled(&m.disc.name)
            })
            .map(|m| m.disc.name.clone())
            .collect();
        let has_custom_order = self.cfg.is_custom_load_order(&enabled_names);
        if self.cfg.enforce_wormbench_dx9_shader
            && enabled_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case("wkLua.dll"))
        {
            enforce_wormbench_dx9_shader(
                &self.wa_dir,
                self.cfg.private_cfg_enabled,
                &self.cfg.active_profile,
            );
        }
        if self.cfg.private_cfg_enabled {
            let _ = crate::embedded::deploy_private_cfg_dll(&self.wa_dir);
        }
        let order_arg = if has_custom_order {
            Some(enabled_names.as_slice())
        } else {
            None
        };

        let res = match self.cfg.launch_backend {
            LaunchBackend::StandardStaging if !has_custom_order => {
                let _ = apply_staging_on_disk(&self.wa_dir, &self.cfg);
                launch_wa_standard(&self.wa_dir, &args)
            }
            LaunchBackend::StandardStaging => {
                let _ = apply_staging_on_disk(&self.wa_dir, &self.cfg);
                launch_wa_with_monitor(
                    &self.wa_dir,
                    &args,
                    ProbeMode::Filter,
                    Some(&enabled_names),
                    order_arg,
                    None,
                )
            }
            LaunchBackend::InMemoryFilter => launch_wa_with_monitor(
                &self.wa_dir,
                &args,
                ProbeMode::Filter,
                Some(&enabled_names),
                order_arg,
                None,
            ),
        };

        match res {
            Ok(pid) => {
                if has_custom_order {
                    set_status(
                        ui,
                        &format!(
                            "Worms Armageddon launched (PID {}) with custom load order!",
                            pid
                        ),
                    );
                } else {
                    set_status(ui, &format!("Worms Armageddon launched (PID {})!", pid));
                }
                SimpleModal::None
            }
            Err(e) => SimpleModal::Message {
                title: "Launch Failed".into(),
                body: e,
                flags: MB_OK | MB_ICONERROR,
            },
        }
    }
}

const SCFG_COMBO_FILE: isize = 801;
const SCFG_BTN_NOTEPAD: isize = 802;
const SCFG_LV_INI: isize = 803;
const SCFG_EDIT_SEC: isize = 804;
const SCFG_EDIT_KEY: isize = 805;
const SCFG_EDIT_VAL: isize = 806;
const SCFG_BTN_APPLY: isize = 807;
const SCFG_BTN_SAVE: isize = 808;
const SCFG_BTN_CLOSE: isize = 809;
const SCFG_LBL_HINT: isize = 810;
const SCFG_LBL_STATUS: isize = 811;
const SCFG_BTN_IMPORT_REG: isize = 812;

struct SimpleCfgDlg {
    owner: HWND,
    wa_dir: PathBuf,
    dll_name: String,
    active_profile: String,
    private_cfg_enabled: bool,
    files: Vec<PathBuf>,
    active_idx: usize,
    doc: IniDocument,
    is_ini: bool,
    dirty: bool,
    disk_snapshot: Option<Vec<u8>>,
    external_prompted_snapshot: Option<Option<Vec<u8>>>,
    h_combo_file: HWND,
    h_lbl_hint: HWND,
    h_lv_ini: HWND,
    h_edit_sec: HWND,
    h_edit_key: HWND,
    h_edit_val: HWND,
    h_btn_apply: HWND,
    h_btn_save: HWND,
    h_lbl_status: HWND,
}

struct LvScrollState {
    top_index: i32,
    selected: Option<i32>,
}

unsafe fn lv_capture_scroll(lv: HWND) -> LvScrollState {
    let top_index = (SendMessageW(lv, LVM_GETTOPINDEX, 0, 0) as i32).max(0);
    let sel = SendMessageW(lv, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM) as i32;
    LvScrollState {
        top_index,
        selected: if sel >= 0 { Some(sel) } else { None },
    }
}

unsafe fn lv_restore_scroll(lv: HWND, state: LvScrollState, new_count: i32) {
    if new_count <= 0 {
        return;
    }
    if let Some(sel) = state.selected {
        lv_select_row(lv, sel.min(new_count - 1));
    }
    let target_top = state.top_index.min(new_count - 1);
    if target_top > 0 {
        SendMessageW(lv, LVM_ENSUREVISIBLE, (new_count - 1) as WPARAM, 0);
        SendMessageW(lv, LVM_ENSUREVISIBLE, target_top as WPARAM, 0);
    }
}

fn read_disk_snapshot(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

thread_local! {
    static S_CFG_DLG: RefCell<Option<SimpleCfgDlg>> = const { RefCell::new(None) };
    static S_CFG_SAVED: Cell<bool> = const { Cell::new(false) };
    static S_CFG_IMPORTED: Cell<bool> = const { Cell::new(false) };
}

fn is_ini_like(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => ext.eq_ignore_ascii_case("ini") || ext.eq_ignore_ascii_case("cfg"),
        None => true,
    }
}

impl SimpleCfgDlg {
    unsafe fn populate_file_combo(&self) {
        SendMessageW(self.h_combo_file, CB_RESETCONTENT, 0, 0);
        for p in &self.files {
            let disp = p
                .strip_prefix(&self.wa_dir)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned();
            let label = if p.is_file() {
                disp
            } else {
                format!("{} (will be created on Save)", disp)
            };
            let w = to_wide(&label);
            SendMessageW(self.h_combo_file, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
        }
        SendMessageW(self.h_combo_file, CB_SETCURSEL, self.active_idx as WPARAM, 0);
    }

    unsafe fn load_active_file(&mut self) {
        self.load_active_file_ex(false);
    }

    unsafe fn load_active_file_ex(&mut self, preserve_scroll: bool) {
        let Some(path) = self.files.get(self.active_idx).cloned() else {
            return;
        };
        self.dirty = false;
        self.disk_snapshot = read_disk_snapshot(&path);
        self.external_prompted_snapshot = None;
        self.is_ini = is_ini_like(&path);
        if !preserve_scroll {
            set_text(self.h_edit_sec, "");
            set_text(self.h_edit_key, "");
            set_text(self.h_edit_val, "");
        }

        if self.is_ini {
            self.doc = if path.is_file() {
                IniDocument::load(&path).unwrap_or_else(|_| IniDocument::new())
            } else {
                let mut doc = IniDocument::new();
                if let Some(schema) = find_schema(&self.dll_name) {
                    for k in schema.keys {
                        doc.set(k.section, k.key, k.default_val);
                    }
                }
                doc
            };
            let hint = find_schema(&self.dll_name)
                .map(|s| s.summary.to_string())
                .unwrap_or_else(|| {
                    "Click a row to edit its value, or enter a Section / Setting / Value and click Apply."
                        .to_string()
                });
            set_text(self.h_lbl_hint, &hint);
            EnableWindow(self.h_edit_sec, 1);
            EnableWindow(self.h_edit_key, 1);
            EnableWindow(self.h_edit_val, 1);
            EnableWindow(self.h_btn_apply, 1);
            EnableWindow(self.h_btn_save, 1);
            self.refresh_lv(preserve_scroll);
            let disp = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config");
            if path.is_file() {
                set_text(self.h_lbl_status, &format!("Loaded {}", disp));
            } else {
                set_text(
                    self.h_lbl_status,
                    &format!("{} does not exist yet - click Save to create it.", disp),
                );
            }
        } else {
            self.doc = IniDocument::new();
            SendMessageW(self.h_lv_ini, LVM_DELETEALLITEMS, 0, 0);
            set_text(
                self.h_lbl_hint,
                "Non-INI config file - click 'Open in Notepad' to edit it safely.",
            );
            EnableWindow(self.h_edit_sec, 0);
            EnableWindow(self.h_edit_key, 0);
            EnableWindow(self.h_edit_val, 0);
            EnableWindow(self.h_btn_apply, 0);
            EnableWindow(self.h_btn_save, 0);
            set_text(self.h_lbl_status, "External editor required for this file type.");
        }
    }

    unsafe fn save_active_file_now(&mut self) -> Option<String> {
        if !self.is_ini {
            return None;
        }
        let Some(path) = self.files.get(self.active_idx).cloned() else {
            return None;
        };
        match self.doc.save(&path) {
            Ok(()) => {
                self.disk_snapshot = read_disk_snapshot(&path);
                self.dirty = false;
                self.external_prompted_snapshot = None;
                if is_builtin_private_cfg(&self.dll_name) {
                    let _ = save_wa_ini_to_profile(&self.wa_dir, &self.active_profile);
                }
                S_CFG_SAVED.set(true);
                self.populate_file_combo();
                let disp = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("config");
                set_text(self.h_lbl_status, &format!("Saved {}!", disp));
                None
            }
            Err(e) => Some(e.to_string()),
        }
    }

    unsafe fn sync_private_cfg_after_reload(&self) -> Option<String> {
        if is_builtin_private_cfg(&self.dll_name) {
            let _ = save_wa_ini_to_profile(&self.wa_dir, &self.active_profile);
        }
        None
    }

    unsafe fn refresh_lv(&self, preserve_scroll: bool) {
        let scroll = if preserve_scroll {
            Some(lv_capture_scroll(self.h_lv_ini))
        } else {
            None
        };
        SendMessageW(self.h_lv_ini, WM_SETREDRAW, 0, 0);
        SendMessageW(self.h_lv_ini, LVM_DELETEALLITEMS, 0, 0);
        let schema = find_schema(&self.dll_name);
        let entries = self.doc.entries();
        for (i, (sec, key, val)) in entries.iter().enumerate() {
            let desc = schema
                .and_then(|s| {
                    s.keys.iter().find(|k| {
                        k.section.eq_ignore_ascii_case(sec) && k.key.eq_ignore_ascii_case(key)
                    })
                })
                .map(|k| k.description)
                .unwrap_or("");
            lv_add_row_plain(self.h_lv_ini, i as i32, &[sec, key, val, desc]);
        }
        if let Some(s) = scroll {
            lv_restore_scroll(self.h_lv_ini, s, entries.len() as i32);
        }
        SendMessageW(self.h_lv_ini, WM_SETREDRAW, 1, 0);
        InvalidateRect(self.h_lv_ini, ptr::null(), 1);
    }
}

unsafe extern "system" fn cfg_dlg_wndproc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    match msg {
        WM_NOTIFY => {
            let hdr = &*(lp as *const NMHDR);
            if hdr.idFrom == SCFG_LV_INI as usize && hdr.code == LVN_ITEMCHANGED {
                let nmlv = &*(lp as *const NMLISTVIEW);
                if (nmlv.uChanged & LVIF_STATE) != 0
                    && (nmlv.uNewState & LVIS_SELECTED) != 0
                    && nmlv.iItem >= 0
                {
                    S_CFG_DLG.with(|cell| {
                        if let Ok(b) = cell.try_borrow() {
                            if let Some(d) = b.as_ref() {
                                let entries = d.doc.entries();
                                if let Some((sec, key, val)) = entries.get(nmlv.iItem as usize) {
                                    set_text(d.h_edit_sec, sec);
                                    set_text(d.h_edit_key, key);
                                    set_text(d.h_edit_val, val);
                                }
                            }
                        }
                    });
                }
            }
            0
        }

        WM_COMMAND => {
            let id = (wp & 0xFFFF) as isize;
            let code = ((wp >> 16) & 0xFFFF) as u32;
            match id {
                SCFG_COMBO_FILE if code == CBN_SELCHANGE => {
                    S_CFG_DLG.with(|cell| {
                        if let Ok(mut b) = cell.try_borrow_mut() {
                            if let Some(d) = b.as_mut() {
                                let sel = SendMessageW(d.h_combo_file, CB_GETCURSEL, 0, 0) as usize;
                                if sel < d.files.len() && sel != d.active_idx {
                                    d.active_idx = sel;
                                    d.load_active_file();
                                }
                            }
                        }
                    });
                }
                SCFG_BTN_NOTEPAD => {
                    let target = S_CFG_DLG.with(|cell| {
                        cell.try_borrow_mut().ok().and_then(|mut b| {
                            b.as_mut().and_then(|d| {
                                let p = d.files.get(d.active_idx)?.clone();
                                if d.is_ini && !p.is_file() && d.doc.save(&p).is_ok() {
                                    d.disk_snapshot = read_disk_snapshot(&p);
                                    d.dirty = false;
                                    d.external_prompted_snapshot = None;
                                    S_CFG_SAVED.set(true);
                                }
                                Some(p)
                            })
                        })
                    });
                    if let Some(path) = target {
                        let verb = to_wide("open");
                        let exe = to_wide("notepad.exe");
                        let arg = to_wide(&format!("\"{}\"", path.display()));
                        ShellExecuteW(
                            hwnd,
                            verb.as_ptr(),
                            exe.as_ptr(),
                            arg.as_ptr(),
                            ptr::null(),
                            SW_SHOW,
                        );
                    }
                }
                SCFG_BTN_APPLY => {
                    let mut warn_empty = false;
                    S_CFG_DLG.with(|cell| {
                        if let Ok(mut b) = cell.try_borrow_mut() {
                            if let Some(d) = b.as_mut() {
                                if !d.is_ini {
                                    return;
                                }
                                let sec = get_text(d.h_edit_sec).trim().to_string();
                                let key = get_text(d.h_edit_key).trim().to_string();
                                let val = get_text(d.h_edit_val);
                                if key.is_empty() {
                                    warn_empty = true;
                                    return;
                                }
                                d.doc.set(&sec, &key, &val);
                                d.dirty = true;
                                d.refresh_lv(true);
                                set_text(
                                    d.h_lbl_status,
                                    "Updated - click Save to write changes to disk.",
                                );
                            }
                        }
                    });
                    if warn_empty {
                        show_msg(
                            hwnd,
                            "Missing Setting Name",
                            "Enter a Setting (Key) name before clicking Apply.",
                            MB_OK | MB_ICONWARNING,
                        );
                    }
                }
                SCFG_BTN_IMPORT_REG => {
                    let info = S_CFG_DLG.with(|cell| {
                        cell.try_borrow().ok().and_then(|b| {
                            b.as_ref().map(|d| {
                                (
                                    d.wa_dir.clone(),
                                    d.active_profile.clone(),
                                    d.wa_dir.join("WA.ini").is_file(),
                                )
                            })
                        })
                    });
                    if let Some((wa_dir, prof, exists)) = info {
                        let prompt = "WA.ini already exists. Overwrite it with your Worms Armageddon Registry settings?";
                        let ok = if exists {
                            show_msg(hwnd, "Overwrite WA.ini?", prompt, MB_YESNO | MB_ICONQUESTION)
                                == IDYES
                        } else {
                            true
                        };
                        if ok {
                            match import_registry_to_wa_ini(&wa_dir, &prof) {
                                Ok(msg) => {
                                    S_CFG_SAVED.set(true);
                                    S_CFG_IMPORTED.set(true);
                                    S_CFG_DLG.with(|cell| {
                                        if let Ok(mut b) = cell.try_borrow_mut() {
                                            if let Some(d) = b.as_mut() {
                                                d.private_cfg_enabled = true;
                                                d.populate_file_combo();
                                                d.load_active_file();
                                                set_text(d.h_lbl_status, &msg);
                                            }
                                        }
                                    });
                                }
                                Err(e) => {
                                    show_msg(hwnd, "Import Failed", &e, MB_OK | MB_ICONERROR);
                                }
                            }
                        }
                    }
                }
                SCFG_BTN_SAVE => {
                    let conflict_disp = S_CFG_DLG.with(|cell| {
                        if let Ok(mut b) = cell.try_borrow_mut() {
                            if let Some(d) = b.as_mut() {
                                if !d.is_ini {
                                    return None;
                                }
                                if let Some(path) = d.files.get(d.active_idx).cloned() {
                                    let current_disk = read_disk_snapshot(&path);
                                    if current_disk != d.disk_snapshot {
                                        d.external_prompted_snapshot = Some(current_disk);
                                        let disp = path
                                            .file_name()
                                            .and_then(|s| s.to_str())
                                            .unwrap_or("config file")
                                            .to_string();
                                        return Some(disp);
                                    }
                                }
                            }
                        }
                        None
                    });
                    if let Some(disp) = conflict_disp {
                        let body = format!(
                            "{} was modified externally on disk since it was loaded.\n\nYes = Keep your editor changes (overwrite disk)\nNo = Reload from disk (discard editor changes)\nCancel = Keep editing without saving",
                            disp
                        );
                        let ans = show_msg(
                            hwnd,
                            "File Changed on Disk",
                            &body,
                            MB_YESNOCANCEL | MB_ICONWARNING,
                        );
                        if ans == IDYES {
                            let err = S_CFG_DLG.with(|cell| {
                                cell.try_borrow_mut()
                                    .ok()
                                    .and_then(|mut b| b.as_mut().and_then(|d| d.save_active_file_now()))
                            });
                            if let Some(e) = err {
                                show_msg(hwnd, "Save Failed", &e, MB_OK | MB_ICONERROR);
                            }
                        } else if ans == IDNO {
                            let err = S_CFG_DLG.with(|cell| {
                                if let Ok(mut b) = cell.try_borrow_mut() {
                                    if let Some(d) = b.as_mut() {
                                        d.load_active_file_ex(true);
                                        let err = d.sync_private_cfg_after_reload();
                                        set_text(
                                            d.h_lbl_status,
                                            &format!("Reloaded {} from disk.", disp),
                                        );
                                        return err;
                                    }
                                }
                                None
                            });
                            if let Some(e) = err {
                                show_msg(hwnd, "wkExPrivateCfg Error", &e, MB_OK | MB_ICONERROR);
                            }
                        }
                    } else {
                        let err = S_CFG_DLG.with(|cell| {
                            cell.try_borrow_mut()
                                .ok()
                                .and_then(|mut b| b.as_mut().and_then(|d| d.save_active_file_now()))
                        });
                        if let Some(e) = err {
                            show_msg(hwnd, "Save Failed", &e, MB_OK | MB_ICONERROR);
                        }
                    }
                }
                SCFG_BTN_CLOSE => {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                _ => {}
            }
            0
        }

        WM_ACTIVATE => {
            if (wp & 0xFFFF) as u32 != WA_INACTIVE {
                enum FocusAction {
                    None,
                    AutoReloadErr(String),
                    PromptConflict(String),
                }
                let action = S_CFG_DLG.with(|cell| {
                    let Ok(mut b) = cell.try_borrow_mut() else {
                        return FocusAction::None;
                    };
                    let Some(d) = b.as_mut() else {
                        return FocusAction::None;
                    };
                    if !d.is_ini {
                        return FocusAction::None;
                    }
                    let Some(path) = d.files.get(d.active_idx).cloned() else {
                        return FocusAction::None;
                    };
                    let current_disk = read_disk_snapshot(&path);
                    if current_disk == d.disk_snapshot
                        || d.external_prompted_snapshot.as_ref() == Some(&current_disk)
                    {
                        return FocusAction::None;
                    }
                    d.external_prompted_snapshot = Some(current_disk);
                    let disp = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("config file")
                        .to_string();
                    if !d.dirty {
                        d.load_active_file_ex(true);
                        let err = d.sync_private_cfg_after_reload();
                        set_text(
                            d.h_lbl_status,
                            &format!("Reloaded {} from disk (modified externally).", disp),
                        );
                        if let Some(e) = err {
                            FocusAction::AutoReloadErr(e)
                        } else {
                            FocusAction::None
                        }
                    } else {
                        FocusAction::PromptConflict(disp)
                    }
                });
                match action {
                    FocusAction::None => {}
                    FocusAction::AutoReloadErr(e) => {
                        show_msg(hwnd, "wkExPrivateCfg Error", &e, MB_OK | MB_ICONERROR);
                    }
                    FocusAction::PromptConflict(disp) => {
                        let body = format!(
                            "{} was modified externally on disk, and you have unsaved edits in the editor.\n\nYes = Keep your editor changes (overwrite disk now)\nNo = Reload from disk (discard editor changes)\nCancel = Decide later",
                            disp
                        );
                        let ans = show_msg(
                            hwnd,
                            "File Changed on Disk",
                            &body,
                            MB_YESNOCANCEL | MB_ICONWARNING,
                        );
                        if ans == IDYES {
                            let err = S_CFG_DLG.with(|cell| {
                                cell.try_borrow_mut()
                                    .ok()
                                    .and_then(|mut b| b.as_mut().and_then(|d| d.save_active_file_now()))
                            });
                            if let Some(e) = err {
                                show_msg(hwnd, "Save Failed", &e, MB_OK | MB_ICONERROR);
                            }
                        } else if ans == IDNO {
                            let err = S_CFG_DLG.with(|cell| {
                                if let Ok(mut b) = cell.try_borrow_mut() {
                                    if let Some(d) = b.as_mut() {
                                        d.load_active_file_ex(true);
                                        let err = d.sync_private_cfg_after_reload();
                                        set_text(
                                            d.h_lbl_status,
                                            &format!("Reloaded {} from disk.", disp),
                                        );
                                        return err;
                                    }
                                }
                                None
                            });
                            if let Some(e) = err {
                                show_msg(hwnd, "wkExPrivateCfg Error", &e, MB_OK | MB_ICONERROR);
                            }
                        }
                    }
                }
            }
            0
        }

        WM_CLOSE => {
            let (is_dirty, owner) = S_CFG_DLG.with(|cell| {
                cell.try_borrow()
                    .ok()
                    .and_then(|b| b.as_ref().map(|d| (d.dirty, d.owner)))
                    .unwrap_or((false, ptr::null_mut()))
            });
            if is_dirty {
                let ans = show_msg(
                    hwnd,
                    "Unsaved Changes",
                    "You have unsaved changes. Close without saving?",
                    MB_YESNO | MB_ICONWARNING,
                );
                if ans != IDYES {
                    return 0;
                }
            }
            // Re-enable owner BEFORE destroying the modal dialog so Windows activates
            // the owner instead of dropping the app behind other windows.
            if !owner.is_null() {
                EnableWindow(owner, 1);
                SetForegroundWindow(owner);
            }
            DestroyWindow(hwnd);
            0
        }

        WM_DESTROY => {
            S_CFG_DLG.with(|cell| {
                if let Ok(mut b) = cell.try_borrow_mut() {
                    *b = None;
                }
            });
            0
        }

        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

unsafe fn open_module_config_modal(
    ui: &SimpleUi,
    wa_dir: &Path,
    dll_name: &str,
    active_profile: &str,
    private_cfg_enabled: bool,
    mut files: Vec<PathBuf>,
) -> (bool, bool) {
    if let Some(schema) = find_schema(dll_name) {
        if !schema.default_ini.is_empty() {
            let preferred = wa_dir.join(schema.default_ini);
            if !files
                .iter()
                .any(|p| p.to_string_lossy().eq_ignore_ascii_case(&preferred.to_string_lossy()))
            {
                files.insert(0, preferred);
            }
        }
    }
    if files.is_empty() {
        let stem = dll_name.strip_suffix(".dll").unwrap_or(dll_name);
        files.push(wa_dir.join(format!("{}.ini", stem)));
    }

    S_CFG_SAVED.set(false);
    S_CFG_IMPORTED.set(false);
    let is_private_cfg = is_builtin_private_cfg(dll_name);
    let hinst = GetModuleHandleW(ptr::null());
    let (icon_big, icon_small) = load_simple_icons(ui.allow_switch_advanced);

    let cls = to_wide("WormKitSimpleConfigDlg");
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(cfg_dlg_wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: icon_big,
        hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
        hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
        lpszMenuName: ptr::null(),
        lpszClassName: cls.as_ptr(),
    };
    RegisterClassW(&wc);

    let s = |px: i32| scale_px(ui.dpi, px);
    let title = to_wide(&format!("Configure {}", dll_name));
    let dlg = CreateWindowExW(
        0,
        cls.as_ptr(),
        title.as_ptr(),
        WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
        s(210),
        s(160),
        s(650),
        s(470),
        ui.hwnd,
        ptr::null_mut(),
        hinst,
        ptr::null(),
    );
    if dlg.is_null() {
        return (false, false);
    }
    if !icon_big.is_null() {
        SendMessageW(dlg, WM_SETICON, ICON_BIG as WPARAM, icon_big as LPARAM);
    }
    if !icon_small.is_null() {
        SendMessageW(dlg, WM_SETICON, ICON_SMALL as WPARAM, icon_small as LPARAM);
    }

    let font = ui.font;
    let h_lbl_file = create_ctrl("STATIC", "Config file:", WS_CHILD | WS_VISIBLE, 0, dlg, 890, font);
    let h_combo_file = create_ctrl(
        "COMBOBOX",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        0,
        dlg,
        SCFG_COMBO_FILE,
        font,
    );
    let h_btn_import_reg = if is_private_cfg {
        create_ctrl(
            "BUTTON",
            "Import Registry...",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0,
            dlg,
            SCFG_BTN_IMPORT_REG,
            font,
        )
    } else {
        ptr::null_mut()
    };
    let h_btn_notepad = create_ctrl(
        "BUTTON",
        "Open in Notepad",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0,
        dlg,
        SCFG_BTN_NOTEPAD,
        font,
    );
    let h_lbl_hint = create_ctrl("STATIC", "", WS_CHILD | WS_VISIBLE, 0, dlg, SCFG_LBL_HINT, font);

    let h_lv_ini = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        WC_LISTVIEWW,
        ptr::null(),
        WS_CHILD
            | WS_VISIBLE
            | WS_CLIPSIBLINGS
            | WS_TABSTOP
            | LVS_REPORT
            | LVS_SHOWSELALWAYS
            | LVS_SINGLESEL,
        0,
        0,
        100,
        100,
        dlg,
        SCFG_LV_INI as _,
        hinst,
        ptr::null(),
    );
    let ex = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES;
    SendMessageW(h_lv_ini, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
    SendMessageW(h_lv_ini, WM_SETFONT, font as WPARAM, 1);
    lv_add_col(h_lv_ini, 0, "Section", s(110));
    lv_add_col(h_lv_ini, 1, "Setting", s(145));
    lv_add_col(h_lv_ini, 2, "Value", s(125));
    lv_add_col(h_lv_ini, 3, "Description", s(215));

    let h_lbl_sec = create_ctrl("STATIC", "Section:", WS_CHILD | WS_VISIBLE, 0, dlg, 891, font);
    let h_edit_sec = create_ctrl(
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        dlg,
        SCFG_EDIT_SEC,
        font,
    );
    let h_lbl_key = create_ctrl("STATIC", "Setting:", WS_CHILD | WS_VISIBLE, 0, dlg, 892, font);
    let h_edit_key = create_ctrl(
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        dlg,
        SCFG_EDIT_KEY,
        font,
    );
    let h_lbl_val = create_ctrl("STATIC", "Value:", WS_CHILD | WS_VISIBLE, 0, dlg, 893, font);
    let h_edit_val = create_ctrl(
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        dlg,
        SCFG_EDIT_VAL,
        font,
    );
    let h_btn_apply = create_ctrl(
        "BUTTON",
        "Apply",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0,
        dlg,
        SCFG_BTN_APPLY,
        font,
    );
    let h_lbl_status = create_ctrl("STATIC", "", WS_CHILD | WS_VISIBLE, 0, dlg, SCFG_LBL_STATUS, font);
    let h_btn_save = create_ctrl(
        "BUTTON",
        "Save",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0,
        dlg,
        SCFG_BTN_SAVE,
        font,
    );
    let h_btn_close = create_ctrl(
        "BUTTON",
        "Close",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0,
        dlg,
        SCFG_BTN_CLOSE,
        font,
    );

    let mut rc: RECT = core::mem::zeroed();
    GetClientRect(dlg, &mut rc);
    let w = (rc.right - rc.left).max(s(600));
    let h = (rc.bottom - rc.top).max(s(400));
    let pad = s(12);

    MoveWindow(h_lbl_file, pad, pad + s(3), s(66), s(20), 1);
    if is_private_cfg {
        MoveWindow(h_combo_file, pad + s(70), pad, w - pad * 2 - s(334), s(220), 1);
        MoveWindow(h_btn_import_reg, w - pad - s(256), pad, s(126), s(24), 1);
        MoveWindow(h_btn_notepad, w - pad - s(124), pad, s(124), s(24), 1);
    } else {
        MoveWindow(h_combo_file, pad + s(70), pad, w - pad * 2 - s(202), s(220), 1);
        MoveWindow(h_btn_notepad, w - pad - s(124), pad, s(124), s(24), 1);
    }
    MoveWindow(h_lbl_hint, pad, pad + s(30), w - pad * 2, s(18), 1);

    let lv_y = pad + s(54);
    let lv_h = (h - lv_y - s(94)).max(s(140));
    MoveWindow(h_lv_ini, pad, lv_y, w - pad * 2, lv_h, 1);

    let ey = lv_y + lv_h + s(10);
    MoveWindow(h_lbl_sec, pad, ey + s(3), s(48), s(20), 1);
    MoveWindow(h_edit_sec, pad + s(50), ey, s(110), s(23), 1);
    MoveWindow(h_lbl_key, pad + s(168), ey + s(3), s(46), s(20), 1);
    MoveWindow(h_edit_key, pad + s(216), ey, s(125), s(23), 1);
    MoveWindow(h_lbl_val, pad + s(349), ey + s(3), s(38), s(20), 1);
    MoveWindow(h_edit_val, pad + s(390), ey, w - pad * 2 - s(472), s(23), 1);
    MoveWindow(h_btn_apply, w - pad - s(74), ey, s(74), s(23), 1);

    let by = ey + s(34);
    MoveWindow(h_lbl_status, pad, by + s(5), w - pad * 2 - s(196), s(20), 1);
    MoveWindow(h_btn_save, w - pad - s(186), by, s(90), s(28), 1);
    MoveWindow(h_btn_close, w - pad - s(88), by, s(88), s(28), 1);

    let mut state = SimpleCfgDlg {
        owner: ui.hwnd,
        wa_dir: wa_dir.to_path_buf(),
        dll_name: dll_name.to_string(),
        active_profile: active_profile.to_string(),
        private_cfg_enabled,
        files,
        active_idx: 0,
        doc: IniDocument::new(),
        is_ini: true,
        dirty: false,
        disk_snapshot: None,
        external_prompted_snapshot: None,
        h_combo_file,
        h_lbl_hint,
        h_lv_ini,
        h_edit_sec,
        h_edit_key,
        h_edit_val,
        h_btn_apply,
        h_btn_save,
        h_lbl_status,
    };
    state.populate_file_combo();
    state.load_active_file();
    S_CFG_DLG.with(|cell| *cell.borrow_mut() = Some(state));

    EnableWindow(ui.hwnd, 0);
    ShowWindow(dlg, SW_SHOW);
    RedrawWindow(
        dlg,
        ptr::null(),
        ptr::null_mut(),
        RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
    );

    let mut msg: MSG = core::mem::zeroed();
    while IsWindow(dlg) != 0 {
        let ret = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
        if ret <= 0 {
            if ret == 0 {
                PostQuitMessage(msg.wParam as i32);
            }
            break;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    EnableWindow(ui.hwnd, 1);
    (S_CFG_SAVED.get(), S_CFG_IMPORTED.get())
}

unsafe fn run_simple_modal(ui: &SimpleUi, modal: SimpleModal) {
    match modal {
        SimpleModal::None => {}
        SimpleModal::Message { title, body, flags } => {
            show_msg(ui.hwnd, &title, &body, flags);
        }
        SimpleModal::BrowseFolder => {
            if let Some(dir) = browse_for_folder(ui.hwnd) {
                S_APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.reload_dir(ui, dir);
                        }
                    }
                });
            }
        }
        SimpleModal::PickReplayFile {
            initial_dir,
            default_file,
        } => {
            if let Some(replay) = pick_replay_file(ui.hwnd, &initial_dir, default_file.as_deref()) {
                S_APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.start_replay_probe_with_file(ui, replay);
                        }
                    }
                });
            }
        }
        SimpleModal::ConfirmPlay { prompt } => {
            if show_msg(ui.hwnd, "Conflicting Modules", &prompt, MB_YESNO | MB_ICONWARNING) == IDYES
            {
                let next = S_APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            return st.play(ui, true);
                        }
                    }
                    SimpleModal::None
                });
                run_simple_modal(ui, next);
            }
        }
        SimpleModal::ConfigureModule { dll_name, configs } => {
            let ctx = S_APP.with(|cell| {
                cell.try_borrow().ok().and_then(|b| {
                    b.as_ref().map(|st| {
                        (
                            st.wa_dir.clone(),
                            st.cfg.active_profile.clone(),
                            st.cfg.private_cfg_enabled,
                        )
                    })
                })
            });
            if let Some((wa_dir, prof, pcfg_on)) = ctx {
                let (saved, imported) =
                    open_module_config_modal(ui, &wa_dir, &dll_name, &prof, pcfg_on, configs);
                if saved || imported {
                    S_APP.with(|cell| {
                        if let Ok(mut b) = cell.try_borrow_mut() {
                            if let Some(st) = b.as_mut() {
                                if imported {
                                    st.cfg.private_cfg_enabled = true;
                                    let _ = st.cfg.save(&st.wa_dir);
                                }
                                st.rescan(ui);
                            }
                        }
                    });
                }
            }
        }
    }
}

unsafe extern "system" fn simple_wndproc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let (font, font_banner) = create_fonts();
            let allow_adv = SIMPLE_ALLOW_ADV.load(Ordering::SeqCst);
            let wa_dir = SIMPLE_INIT_DIR
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .or_else(detect_wa_dir)
                .unwrap_or_else(|| {
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                });

            // Subtle tinted banner brushes (COLORREF = 0x00BBGGRR)
            let br_neutral = CreateSolidBrush(0x00F4EFEA);
            let br_ok = CreateSolidBrush(0x00DFF6DD);      // soft green
            let br_warn = CreateSolidBrush(0x00CEFAFF);    // soft amber
            let br_conflict = CreateSolidBrush(0x00E1DDFD); // soft red

            let h_lbl_prof = create_ctrl("STATIC", "Profile:", WS_CHILD | WS_VISIBLE, 0, hwnd, 790, font);
            let h_combo_prof = create_ctrl(
                "COMBOBOX",
                "",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                0,
                hwnd,
                SID_COMBO_PROFILE,
                font,
            );
            let h_btn_browse = create_ctrl(
                "BUTTON",
                "WA Folder...",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_BROWSE,
                font,
            );
            let h_btn_advanced = create_ctrl(
                "BUTTON",
                "Advanced View >>",
                WS_CHILD | (if allow_adv { WS_VISIBLE } else { 0 }) | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_ADVANCED,
                font,
            );

            let h_lbl_banner = create_ctrl(
                "STATIC",
                "  Ready - click 'Check for Conflicts' to verify your modules.",
                WS_CHILD | WS_VISIBLE | WS_BORDER | SS_CENTERIMAGE,
                0,
                hwnd,
                SID_LBL_BANNER,
                font_banner,
            );

            let h_lv_mods = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_LISTVIEWW,
                ptr::null(),
                WS_CHILD
                    | WS_VISIBLE
                    | WS_CLIPSIBLINGS
                    | WS_TABSTOP
                    | LVS_REPORT
                    | LVS_SHOWSELALWAYS
                    | LVS_SINGLESEL,
                0,
                0,
                100,
                100,
                hwnd,
                SID_LV_MODULES as _,
                GetModuleHandleW(ptr::null()),
                ptr::null(),
            );
            let ex = LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES;
            SendMessageW(h_lv_mods, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
            SendMessageW(h_lv_mods, WM_SETFONT, font as WPARAM, 1);
            let dpi = query_system_dpi(hwnd);
            let s = |px: i32| scale_px(dpi, px);
            lv_add_col(h_lv_mods, 0, "WormKit Module", s(200));
            lv_add_col(h_lv_mods, 1, "#", s(34));
            lv_add_col(h_lv_mods, 2, "Compatibility Status", s(316));

            let h_lbl_order = create_ctrl(
                "STATIC",
                "Load Order:",
                WS_CHILD | WS_VISIBLE,
                0,
                hwnd,
                SID_LBL_ORDER,
                font,
            );
            let h_btn_up = create_ctrl(
                "BUTTON",
                "Move Up",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_MOVE_UP,
                font,
            );
            let h_btn_down = create_ctrl(
                "BUTTON",
                "Move Down",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_MOVE_DOWN,
                font,
            );
            let h_btn_reset_order = create_ctrl(
                "BUTTON",
                "Reset Order",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_RESET_ORDER,
                font,
            );
            EnableWindow(h_btn_up, 0);
            EnableWindow(h_btn_down, 0);
            EnableWindow(h_btn_reset_order, 0);

            let h_chk_wormkit = create_ctrl(
                "BUTTON",
                "Enable WormKit",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                hwnd,
                SID_CHK_WORMKIT,
                font,
            );
            SendMessageW(h_chk_wormkit, BM_SETCHECK, 1, 0);

            let h_btn_check = create_ctrl(
                "BUTTON",
                "Check for Conflicts",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_CHECK,
                font,
            );
            let h_btn_replay = create_ctrl(
                "BUTTON",
                "Check Replay Hooks",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_REPLAY,
                font,
            );
            let h_btn_config = create_ctrl(
                "BUTTON",
                "Configure...",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                hwnd,
                SID_BTN_CONFIG,
                font,
            );
            EnableWindow(h_btn_config, 0);
            let h_btn_play = create_ctrl(
                "BUTTON",
                "Launch WA",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                0,
                hwnd,
                SID_BTN_PLAY,
                font_banner,
            );

            let h_status = CreateWindowExW(
                0,
                STATUSCLASSNAMEW,
                ptr::null(),
                WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                0,
                0,
                0,
                0,
                hwnd,
                799 as _,
                GetModuleHandleW(ptr::null()),
                ptr::null(),
            );
            SendMessageW(h_status, WM_SETFONT, font as WPARAM, 1);

            let ui = SimpleUi {
                hwnd,
                dpi,
                font,
                font_banner,
                br_neutral,
                br_ok,
                br_warn,
                br_conflict,
                allow_switch_advanced: allow_adv,
                h_lbl_prof,
                h_combo_prof,
                h_btn_browse,
                h_lbl_banner,
                h_lv_mods,
                h_lbl_order,
                h_btn_up,
                h_btn_down,
                h_btn_reset_order,
                h_chk_wormkit,
                h_btn_check,
                h_btn_replay,
                h_btn_config,
                h_btn_play,
                h_btn_advanced,
                h_status,
            };

            let mut state = SimpleState {
                wa_dir: wa_dir.clone(),
                cfg: ManagerConfig::default(),
                modules: Vec::new(),
                analysis: AnalysisResult::default(),
                banner_tone: BannerTone::Neutral,
                probe_running: false,
                switch_to_advanced: false,
            };

            S_UI.set(Some(ui));
            state.reload_dir(&ui, wa_dir);
            ui.layout();
            S_APP.with(|cell| *cell.borrow_mut() = Some(state));
            0
        }

        WM_CTLCOLORSTATIC => {
            if let Some(ui) = S_UI.get() {
                let ctrl = lp as HWND;
                if ctrl == ui.h_lbl_banner {
                    let hdc = wp as HDC;
                    let (bg, fg, br) = match S_TONE.get() {
                        BannerTone::Neutral => (0x00F4EFEA, 0x00222222, ui.br_neutral),
                        BannerTone::Ok => (0x00DFF6DD, 0x00105C10, ui.br_ok),
                        BannerTone::Warning => (0x00CEFAFF, 0x00005A8A, ui.br_warn),
                        BannerTone::Conflict => (0x00E1DDFD, 0x001111A8, ui.br_conflict),
                    };
                    SetBkColor(hdc, bg);
                    SetTextColor(hdc, fg);
                    return br as LRESULT;
                }
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }

        WM_SIZE => {
            if let Some(ui) = S_UI.get() {
                ui.layout();
            }
            0
        }

        WM_APP_SIMPLE_STATUS => {
            if let Some(ui) = S_UI.get() {
                if let Ok(mut s) = SIMPLE_STATUS_SLOT.lock() {
                    if let Some(msg) = s.take() {
                        set_status(&ui, &msg);
                    }
                }
            }
            0
        }

        WM_APP_SIMPLE_DONE => {
            let Some(ui) = S_UI.get() else {
                return 0;
            };
            let can_borrow = S_APP.with(|c| c.try_borrow_mut().is_ok());
            if !can_borrow {
                PostMessageW(ui.hwnd, WM_APP_SIMPLE_DONE, 0, 0);
                return 0;
            }
            let modal = if let Ok(mut slot) = SIMPLE_DONE_SLOT.lock() {
                if let Some(res) = slot.take() {
                    S_APP.with(|cell| {
                        let Ok(mut b) = cell.try_borrow_mut() else {
                            return SimpleModal::None;
                        };
                        let Some(st) = b.as_mut() else {
                            return SimpleModal::None;
                        };
                        st.probe_running = false;
                        EnableWindow(ui.h_btn_check, 1);
                        EnableWindow(ui.h_btn_replay, 1);
                        EnableWindow(ui.h_btn_play, 1);
                        match res {
                            Ok(analysis) => {
                                st.analysis = analysis;
                                st.refresh_module_configs();
                                st.refresh_ui(&ui, false);
                                SimpleModal::None
                            }
                            Err(e) => {
                                st.refresh_ui(&ui, false);
                                SimpleModal::Message {
                                    title: "Check Failed".into(),
                                    body: e,
                                    flags: MB_OK | MB_ICONERROR,
                                }
                            }
                        }
                    })
                } else {
                    SimpleModal::None
                }
            } else {
                SimpleModal::None
            };
            run_simple_modal(&ui, modal);
            0
        }

        WM_NOTIFY => {
            let Some(ui) = S_UI.get() else {
                return 0;
            };
            let hdr = &*(lp as *const NMHDR);
            if hdr.idFrom == SID_LV_MODULES as usize && hdr.code == LVN_ITEMCHANGED {
                if SIMPLE_SUPPRESS_LV.load(Ordering::SeqCst) {
                    return 0;
                }
                let nmlv = &*(lp as *const NMLISTVIEW);
                if ((nmlv.uChanged & LVIF_STATE) != 0)
                    && ((nmlv.uNewState ^ nmlv.uOldState) & 0xF000) != 0
                    && nmlv.iItem >= 0
                {
                    let modal = S_APP.with(|cell| {
                        let Ok(mut b) = cell.try_borrow_mut() else {
                            return SimpleModal::None;
                        };
                        let Some(st) = b.as_mut() else {
                            return SimpleModal::None;
                        };
                        if let Some(row) = st.modules.get(nmlv.iItem as usize) {
                            let checked = lv_is_checked(ui.h_lv_mods, nmlv.iItem);
                            let name = row.disc.name.clone();
                            if is_builtin_private_cfg(&name) {
                                let prof = st.cfg.active_profile.clone();
                                let wk = st.cfg.wormkit_enabled;
                                let res = if checked {
                                    enable_private_cfg(&st.wa_dir, &prof, wk)
                                } else {
                                    disable_private_cfg(&st.wa_dir, &prof)
                                };
                                match res {
                                    Ok(msg) => {
                                        st.cfg.private_cfg_enabled = checked;
                                        let _ = st.cfg.save(&st.wa_dir);
                                        st.rescan(&ui);
                                        set_status(&ui, &msg);
                                        return SimpleModal::None;
                                    }
                                    Err(e) => {
                                        st.rescan(&ui);
                                        return SimpleModal::Message {
                                            title: "wkExPrivateCfg Error".into(),
                                            body: e,
                                            flags: MB_OK | MB_ICONERROR,
                                        };
                                    }
                                }
                            }
                            st.cfg.set_module_enabled(&name, checked);
                            let _ = st.cfg.save(&st.wa_dir);
                            st.rescan(&ui);
                        }
                        SimpleModal::None
                    });
                    run_simple_modal(&ui, modal);
                } else if (nmlv.uChanged & LVIF_STATE) != 0
                    && ((nmlv.uNewState ^ nmlv.uOldState) & LVIS_SELECTED) != 0
                {
                    S_APP.with(|cell| {
                        if let Ok(b) = cell.try_borrow() {
                            if let Some(st) = b.as_ref() {
                                st.update_selection_buttons(&ui);
                            }
                        }
                    });
                }
            } else if hdr.idFrom == SID_LV_MODULES as usize && hdr.code == NM_DBLCLK {
                let modal = S_APP.with(|cell| {
                    let Ok(b) = cell.try_borrow() else {
                        return SimpleModal::None;
                    };
                    let Some(st) = b.as_ref() else {
                        return SimpleModal::None;
                    };
                    if st.probe_running {
                        return SimpleModal::None;
                    }
                    if let Some(idx) = lv_selected(ui.h_lv_mods) {
                        if let Some(row) = st.modules.get(idx) {
                            return SimpleModal::ConfigureModule {
                                dll_name: row.disc.name.clone(),
                                configs: row.configs.clone(),
                            };
                        }
                    }
                    SimpleModal::None
                });
                run_simple_modal(&ui, modal);
            }
            0
        }

        WM_COMMAND => {
            let Some(ui) = S_UI.get() else {
                return 0;
            };
            let id = (wp & 0xFFFF) as isize;
            let code = ((wp >> 16) & 0xFFFF) as u32;

            let mut switch_dir: Option<PathBuf> = None;
            let modal = S_APP.with(|cell| {
                let Ok(mut b) = cell.try_borrow_mut() else {
                    return SimpleModal::None;
                };
                let Some(st) = b.as_mut() else {
                    return SimpleModal::None;
                };
                match id {
                    SID_BTN_BROWSE => SimpleModal::BrowseFolder,
                    SID_COMBO_PROFILE if code == CBN_SELCHANGE => {
                        let sel = SendMessageW(ui.h_combo_prof, CB_GETCURSEL, 0, 0) as usize;
                        if let Some(p) = st.cfg.profiles.get(sel) {
                            let old_prof = st.cfg.active_profile.clone();
                            let new_prof = p.name.clone();
                            if st.cfg.private_cfg_enabled && !old_prof.eq_ignore_ascii_case(&new_prof) {
                                if let Err(e) = switch_private_cfg_profile(
                                    &st.wa_dir,
                                    &old_prof,
                                    &new_prof,
                                    st.cfg.wormkit_enabled,
                                ) {
                                    set_status(&ui, &format!("WA.ini profile switch failed: {}", e));
                                }
                            }
                            st.cfg.active_profile = new_prof;
                            let _ = st.cfg.save(&st.wa_dir);
                            st.rescan(&ui);
                        }
                        SimpleModal::None
                    }
                    SID_BTN_CHECK => st.start_check(&ui),
                    SID_BTN_REPLAY => st.request_replay_probe(),
                    SID_BTN_CONFIG => {
                        if let Some(idx) = lv_selected(ui.h_lv_mods) {
                            if let Some(row) = st.modules.get(idx) {
                                SimpleModal::ConfigureModule {
                                    dll_name: row.disc.name.clone(),
                                    configs: row.configs.clone(),
                                }
                            } else {
                                SimpleModal::None
                            }
                        } else {
                            SimpleModal::Message {
                                title: "Select a Module".into(),
                                body: "Click a module in the list first (or double-click it) to configure its settings.".into(),
                                flags: MB_OK | MB_ICONINFORMATION,
                            }
                        }
                    }
                    SID_BTN_MOVE_UP => {
                        st.move_selected_module(&ui, -1);
                        SimpleModal::None
                    }
                    SID_BTN_MOVE_DOWN => {
                        st.move_selected_module(&ui, 1);
                        SimpleModal::None
                    }
                    SID_BTN_RESET_ORDER => {
                        st.reset_order(&ui);
                        SimpleModal::None
                    }
                    SID_CHK_WORMKIT => {
                        let enabled = SendMessageW(ui.h_chk_wormkit, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.wormkit_enabled = enabled;
                        let _ = st.cfg.save(&st.wa_dir);
                        let _ = write_hkcu_load_wormkit(enabled);
                        let _ = ensure_wa_ini_load_wormkit(&st.wa_dir, enabled);
                        if enabled {
                            set_status(&ui, "WormKit ENABLED (LoadWormKitModules=1 in Registry & WA.ini)");
                        } else {
                            set_status(&ui, "WormKit DISABLED (LoadWormKitModules=0; WA will launch with /nowk)");
                        }
                        SimpleModal::None
                    }
                    SID_BTN_PLAY => st.play(&ui, false),
                    SID_BTN_ADVANCED if ui.allow_switch_advanced => {
                        st.cfg.ui_mode = UiMode::Advanced;
                        let _ = st.cfg.save(&st.wa_dir);
                        st.switch_to_advanced = true;
                        switch_dir = Some(st.wa_dir.clone());
                        SimpleModal::None
                    }
                    _ => SimpleModal::None,
                }
            });

            if let Some(dir) = switch_dir {
                S_EXIT.with(|e| *e.borrow_mut() = SimpleGuiExit::SwitchToAdvanced(dir));
                DestroyWindow(hwnd);
                return 0;
            }
            run_simple_modal(&ui, modal);
            0
        }

        WM_DESTROY => {
            if let Some(ui) = S_UI.take() {
                DeleteObject(ui.font as _);
                DeleteObject(ui.font_banner as _);
                DeleteObject(ui.br_neutral as _);
                DeleteObject(ui.br_ok as _);
                DeleteObject(ui.br_warn as _);
                DeleteObject(ui.br_conflict as _);
            }
            S_APP.with(|cell| {
                let _ = cell.try_borrow_mut().map(|mut b| b.take());
            });
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

pub fn run_simple_gui(initial_dir: Option<PathBuf>, allow_switch_advanced: bool) -> SimpleGuiExit {
    S_EXIT.with(|e| *e.borrow_mut() = SimpleGuiExit::Closed);
    SIMPLE_ALLOW_ADV.store(allow_switch_advanced, Ordering::SeqCst);
    if let Ok(mut s) = SIMPLE_INIT_DIR.lock() {
        *s = initial_dir;
    }

    unsafe {
        let _ = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: core::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(ptr::null());
        let (icon_big, icon_small) = load_simple_icons(allow_switch_advanced);

        let cls = to_wide("WormKitSimpleMainWnd");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(simple_wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon_big,
            hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
            lpszMenuName: ptr::null(),
            lpszClassName: cls.as_ptr(),
        };
        RegisterClassW(&wc);

        let dpi = query_system_dpi(ptr::null_mut());
        let title = to_wide("WormKit Conflict Checker");
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN | WS_BORDER,
            scale_px(dpi, 180),
            scale_px(dpi, 140),
            scale_px(dpi, 600),
            scale_px(dpi, 600),
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null(),
        );
        if hwnd.is_null() {
            return SimpleGuiExit::Closed;
        }
        if !icon_big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, icon_big as LPARAM);
        }
        if !icon_small.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, icon_small as LPARAM);
        }

        let mut msg: MSG = core::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    S_EXIT.with(|e| e.borrow().clone())
}
