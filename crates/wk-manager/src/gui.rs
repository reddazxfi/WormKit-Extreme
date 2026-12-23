//! Pure Win32 (`comctl32` v6) GUI for WormKit Extreme, compatible with Windows 7 SP1+ & Wine.
//!
//! Architecture notes for Win32 re-entrancy safety & flicker-free repainting:
//! - All HWNDs live in a `Copy` struct (`UI_HANDLES`), so `WM_SIZE` / `layout()` never borrow `APP`.
//! - `SUPPRESS_LV_NOTIFY` is an `AtomicBool` checked before borrowing `APP` on `LVN_ITEMCHANGED`.
//! - No `APP` borrow is ever held across `MessageBoxW`, `SHBrowseForFolderW`, or modal dialogs.
//! - Every child control uses `WS_CLIPSIBLINGS`, `h_tab` is pinned to `HWND_BOTTOM`, and `layout()` /
//!   `switch_tab()` call `RedrawWindow(..., RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW)`
//!   so resizing never paints a white tab backdrop over controls.

#![allow(non_snake_case)]

use crate::probe_runner::{
    append_nowk_arg, default_watchdog_log_path, find_sample_replay, launch_wa_standard,
    launch_wa_with_monitor, run_full_diagnosis, run_replay_probe,
};
use crate::registry::{
    detect_wa_dir, disable_private_cfg, enable_private_cfg, enforce_wormbench_dx9_shader,
    import_registry_to_wa_ini, read_hkcu_load_wormkit, switch_private_cfg_profile,
    write_hkcu_load_wormkit,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use wk_common::analyzer::{analyze_with_version, append_wormkitds_finding, format_markdown_report, AnalysisResult, ConflictSeverity};
use wk_common::cache::{clear_cache, compute_fingerprint, load_cached, save_cached};
use wk_common::conflicts_db::load_rules;
use wk_common::ini::{ensure_wa_ini_load_wormkit, read_wa_ini_load_wormkit, save_wa_ini_to_profile, IniDocument};
use wk_common::pe_scan::{detect_wa_version, detect_wormkitds, discover_module_configs, inspect_pe_file, PeStaticInfo, WormKitDsStatus};
use wk_common::profiles::{
    apply_staging_on_disk, discover_wk_modules, is_builtin_private_cfg, DiscoveredModule,
    LaunchBackend, ManagerConfig, Profile, UiMode, BUILTIN_PRIVATE_CFG_DLL,
};
use wk_common::protocol::ProbeMode;
use wk_common::schemas::{
    find_schema, parse_remap_bindings, remove_remap_binding, vk_name, write_remap_binding,
    EditorKind, RemapBinding,
};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetDC, GetDeviceCaps, GetStockObject, GetSysColor,
    GetSysColorBrush, InvalidateRect, RedrawWindow, ReleaseDC, SetBkColor, COLOR_BTNFACE,
    COLOR_WINDOW, DEFAULT_GUI_FONT, HBRUSH, HDC, HFONT, LOGFONTW, LOGPIXELSY, RDW_ALLCHILDREN,
    RDW_ERASE, RDW_INVALIDATE, RDW_UPDATENOW,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, ICC_TAB_CLASSES,
    INITCOMMONCONTROLSEX, LVCF_FMT, LVCF_SUBITEM, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT, LVCOLUMNW,
    LVIF_STATE, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS,
    LVM_ENSUREVISIBLE, LVM_GETITEMSTATE, LVM_GETNEXTITEM, LVM_GETTOPINDEX, LVM_INSERTCOLUMNW,
    LVM_INSERTITEMW, LVM_SETCOLUMNW, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE,
    LVM_SETITEMTEXTW, LVNI_SELECTED, LVN_COLUMNCLICK, LVN_ITEMCHANGED, LVS_EX_CHECKBOXES,
    LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMHDR,
    NMLISTVIEW, SB_SETTEXTW, STATUSCLASSNAMEW, TCIF_TEXT, TCITEMW, TCM_GETCURSEL, TCM_INSERTITEMW,
    TCM_SETCURSEL, TCN_SELCHANGE, WC_LISTVIEWW, WC_TABCONTROLW,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowTextLengthW, GetWindowTextW, IsWindow, LoadCursorW, LoadImageW,
    MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetWindowPos, SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage,
    BM_GETCHECK, BM_SETCHECK, CBN_SELCHANGE, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT,
    CB_SETCURSEL, HICON, HWND_BOTTOM, ICON_BIG, ICON_SMALL, IDC_ARROW, IDNO, IDYES, IMAGE_ICON,
    LR_DEFAULTSIZE, LR_SHARED, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING,
    MB_OK, MB_YESNO, MB_YESNOCANCEL, MSG, NONCLIENTMETRICSW, SM_CXSMICON, SM_CYSMICON,
    SPI_GETNONCLIENTMETRICS, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SW_HIDE, SW_SHOW,
    WA_INACTIVE, WM_ACTIVATE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORBTN,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_KEYDOWN, WM_NOTIFY, WM_SETFONT, WM_SETICON, WM_SETREDRAW,
    WM_SIZE, WM_SYSKEYDOWN, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN,
    WS_CLIPSIBLINGS, WS_EX_CLIENTEDGE, WS_GROUP, WS_OVERLAPPEDWINDOW, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE, WS_VSCROLL,
};

// Control style constants cast to u32 (windows-sys 0.59 defines several as i32)
const BS_PUSHBUTTON: u32 = windows_sys::Win32::UI::WindowsAndMessaging::BS_PUSHBUTTON as u32;
const BS_DEFPUSHBUTTON: u32 = windows_sys::Win32::UI::WindowsAndMessaging::BS_DEFPUSHBUTTON as u32;
const BS_AUTOCHECKBOX: u32 = windows_sys::Win32::UI::WindowsAndMessaging::BS_AUTOCHECKBOX as u32;
const BS_AUTORADIOBUTTON: u32 =
    windows_sys::Win32::UI::WindowsAndMessaging::BS_AUTORADIOBUTTON as u32;
const SS_ETCHEDHORZ: u32 = 0x0000_0010;
const CBS_DROPDOWNLIST: u32 = windows_sys::Win32::UI::WindowsAndMessaging::CBS_DROPDOWNLIST as u32;
const ES_AUTOHSCROLL: u32 = windows_sys::Win32::UI::WindowsAndMessaging::ES_AUTOHSCROLL as u32;
const ES_READONLY: u32 = windows_sys::Win32::UI::WindowsAndMessaging::ES_READONLY as u32;

// Custom async messages from probe worker thread
const WM_APP_PROBE_STATUS: u32 = WM_APP + 1;
const WM_APP_PROBE_DONE: u32 = WM_APP + 2;

// Control IDs (exported constants so automated GUI tests can target exact controls)
pub const ID_EDIT_WA_DIR: isize = 101;
pub const ID_BTN_BROWSE: isize = 102;
pub const ID_COMBO_PROFILE: isize = 103;
pub const ID_BTN_NEW_PROFILE: isize = 104;
pub const ID_BTN_PLAY: isize = 105;
pub const ID_BTN_ANALYZE: isize = 106;
pub const ID_BTN_DEEP_SCAN: isize = 107;
pub const ID_TAB_MAIN: isize = 108;
pub const ID_BTN_SIMPLE_VIEW: isize = 109;
pub const ID_CHK_WORMKIT: isize = 110;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvGuiExit {
    Closed,
    SwitchToSimple(PathBuf),
}

// Tab 0 (Modules)
pub const ID_LV_MODULES: isize = 201;
pub const ID_BTN_ENABLE_ALL: isize = 202;
pub const ID_BTN_DISABLE_CONFLICTS: isize = 203;
pub const ID_BTN_CONFIG_SELECTED: isize = 204;
pub const ID_BTN_REFRESH: isize = 205;
pub const ID_BTN_MOVE_UP: isize = 206;
pub const ID_BTN_MOVE_DOWN: isize = 207;
pub const ID_BTN_RESET_ORDER: isize = 208;

// Tab 1 (Conflicts & Hooks)
pub const ID_LV_FINDINGS: isize = 301;
pub const ID_LV_HOOKS: isize = 302;
pub const ID_BTN_AUTOFIX: isize = 303;
pub const ID_BTN_COPY_MD: isize = 304;
pub const ID_BTN_EXPORT_JSON: isize = 305;
pub const ID_BTN_REPLAY_TEST: isize = 306;

// Tab 2 (Module Settings / INI & RemapKeys)
pub const ID_COMBO_CFG_MOD: isize = 401;
pub const ID_COMBO_CFG_FILE: isize = 402;
pub const ID_BTN_OPEN_NOTEPAD: isize = 403;
pub const ID_BTN_SAVE_INI: isize = 404;
pub const ID_BTN_TOGGLE_RAW: isize = 405;
pub const ID_LV_INI: isize = 406;
pub const ID_EDIT_INI_SEC: isize = 407;
pub const ID_EDIT_INI_KEY: isize = 408;
pub const ID_EDIT_INI_VAL: isize = 409;
pub const ID_BTN_INI_TOGGLE_BOOL: isize = 410;
pub const ID_BTN_INI_APPLY: isize = 411;
pub const ID_BTN_INI_DELETE: isize = 412;
pub const ID_LBL_SCHEMA_HINT: isize = 413;
// RemapKeys rich controls
pub const ID_LV_REMAP: isize = 420;
pub const ID_BTN_CAP_SRC: isize = 421;
pub const ID_BTN_CAP_DST: isize = 422;
pub const ID_BTN_REMAP_ADD: isize = 423;
pub const ID_BTN_REMAP_DEL: isize = 424;

// Tab 3 (WA Setup & Options)
pub const ID_LBL_WK_STATUS: isize = 501;
pub const ID_BTN_FIX_WK: isize = 502;
pub const ID_RADIO_STAGING: isize = 503;
pub const ID_RADIO_FILTER: isize = 504;
pub const ID_CHK_AUTO_WK: isize = 505;
pub const ID_CHK_WB_DX9: isize = 514;
pub const ID_CHK_STALE_WB: isize = 506;
pub const ID_CHK_WATCHDOG: isize = 507;
pub const ID_CHK_REPLAY_FF: isize = 511;
pub const ID_EDIT_EXTRA_ARGS: isize = 508;
pub const ID_BTN_CLEAR_CACHE: isize = 509;
pub const ID_BTN_SAVE_OPTS: isize = 510;
pub const ID_BTN_IMPORT_REG: isize = 513;

// Shared result channel for worker thread -> UI thread
static PROBE_STATUS_MSG: Mutex<Option<String>> = Mutex::new(None);
static PROBE_DONE_RESULT: Mutex<Option<Result<(AnalysisResult, String), String>>> = Mutex::new(None);
static SUPPRESS_LV_NOTIFY: AtomicBool = AtomicBool::new(false);
static INITIAL_WA_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Copyable collection of all Win32 handles so `WM_SIZE` / `layout()` never borrow `APP`.
#[derive(Clone, Copy)]
struct UiHandles {
    hwnd: HWND,
    dpi: u32,
    font: HFONT,
    // Top bar
    h_edit_dir: HWND,
    h_chk_wormkit: HWND,
    h_btn_browse: HWND,
    h_combo_prof: HWND,
    h_btn_new_prof: HWND,
    h_btn_play: HWND,
    h_btn_analyze: HWND,
    h_btn_deep: HWND,
    h_btn_simple: HWND,
    h_tab: HWND,
    h_status: HWND,
    // Tab 0
    h_lv_mods: HWND,
    h_btn_en_all: HWND,
    h_btn_dis_conf: HWND,
    h_btn_cfg_sel: HWND,
    h_btn_move_up: HWND,
    h_btn_move_down: HWND,
    h_btn_reset_order: HWND,
    h_btn_refresh: HWND,
    // Tab 1
    h_lv_findings: HWND,
    h_lv_hooks: HWND,
    h_btn_autofix: HWND,
    h_btn_copy_md: HWND,
    h_btn_export_json: HWND,
    h_btn_replay_test: HWND,
    // Tab 2
    h_combo_cfg_mod: HWND,
    h_combo_cfg_file: HWND,
    h_btn_notepad: HWND,
    h_btn_save_ini: HWND,
    h_btn_toggle_raw: HWND,
    h_lbl_hint: HWND,
    h_lv_ini: HWND,
    h_edit_sec: HWND,
    h_edit_key: HWND,
    h_edit_val: HWND,
    h_btn_toggle_bool: HWND,
    h_btn_ini_apply: HWND,
    h_btn_ini_del: HWND,
    h_lv_remap: HWND,
    h_btn_cap_src: HWND,
    h_btn_cap_dst: HWND,
    h_btn_remap_add: HWND,
    h_btn_remap_del: HWND,
    // Tab 3
    h_lbl_wk_status: HWND,
    h_btn_fix_wk: HWND,
    h_lbl_backend_hdr: HWND,
    h_sep_backend: HWND,
    h_radio_staging: HWND,
    h_radio_filter: HWND,
    h_chk_auto_wk: HWND,
    h_chk_wb_dx9: HWND,
    h_chk_stale_wb: HWND,
    h_chk_watchdog: HWND,
    h_chk_replay_ff: HWND,
    h_btn_import_reg: HWND,
    h_lbl_args: HWND,
    h_edit_args: HWND,
    h_btn_clear_cache: HWND,
    h_btn_save_opts: HWND,
}

struct ModuleUiRow {
    disc: DiscoveredModule,
    pe: PeStaticInfo,
    configs: Vec<PathBuf>,
}

struct AppData {
    wa_dir: PathBuf,
    cfg: ManagerConfig,
    modules: Vec<ModuleUiRow>,
    analysis: AnalysisResult,
    /// `(column_index, ascending)` for Tab 1 Findings ListView. Default `(0, false)` = Severity desc.
    findings_sort: (usize, bool),
    /// Optional `(column_index, ascending)` for Tab 1 Hooks ListView (`None` = capture order).
    hooks_sort: Option<(usize, bool)>,
    probe_running: bool,
    active_tab: usize,
    cfg_selected_mod: Option<String>,
    cfg_files_for_mod: Vec<PathBuf>,
    cfg_active_file: Option<PathBuf>,
    cfg_doc: IniDocument,
    cfg_dirty: bool,
    cfg_disk_snapshot: Option<Vec<u8>>,
    cfg_external_prompted_snapshot: Option<Option<Vec<u8>>>,
    cfg_force_raw: bool,
    remap_src_vk: u16,
    remap_dst_vk: u16,
    remap_bindings: Vec<RemapBinding>,
}

/// Deferred modal action returned from a `WM_COMMAND` handler so `APP` is NEVER borrowed
/// while a nested Win32 modal loop (`MessageBoxW`, `SHBrowseForFolderW`, key capture) runs!
enum DeferredModal {
    None,
    Message { title: String, body: String, flags: u32 },
    BrowseFolder,
    PickReplayFile { initial_dir: PathBuf, default_file: Option<PathBuf> },
    ConfirmPlayWithConflicts { prompt: String },
    ConfirmImportRegistry,
    ConfirmExternalIniConflict { from_save: bool },
    CaptureRemapKey { is_source: bool },
}

thread_local! {
    static UI: Cell<Option<UiHandles>> = const { Cell::new(None) };
    static APP: RefCell<Option<AppData>> = const { RefCell::new(None) };
    static CAPTURED_VK: Cell<u16> = const { Cell::new(0) };
    static KEY_CAPTURE_DONE: Cell<bool> = const { Cell::new(false) };
    static ADV_EXIT: RefCell<AdvGuiExit> = const { RefCell::new(AdvGuiExit::Closed) };
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe fn get_window_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) as usize;
    OsString::from_wide(&buf[..n]).to_string_lossy().into_owned()
}

unsafe fn set_window_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    SetWindowTextW(hwnd, w.as_ptr());
}

unsafe fn create_ui_font() -> HFONT {
    let mut ncm: NONCLIENTMETRICSW = core::mem::zeroed();
    ncm.cbSize = core::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(
        SPI_GETNONCLIENTMETRICS,
        ncm.cbSize,
        &mut ncm as *mut _ as *mut _,
        0,
    ) != 0
    {
        let f = CreateFontIndirectW(&ncm.lfMessageFont as *const LOGFONTW);
        if !f.is_null() {
            return f;
        }
    }
    GetStockObject(DEFAULT_GUI_FONT) as HFONT
}

unsafe fn set_font(hwnd: HWND, font: HFONT) {
    SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
}

unsafe fn create_ctrl(
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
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
        x,
        y,
        w,
        h,
        parent,
        id as _,
        GetModuleHandleW(ptr::null()),
        ptr::null(),
    );
    if !hwnd.is_null() && !font.is_null() {
        set_font(hwnd, font);
    }
    hwnd
}

unsafe fn create_listview(parent: HWND, id: isize, checkboxes: bool, font: HFONT) -> HWND {
    let hwnd = CreateWindowExW(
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
        parent,
        id as _,
        GetModuleHandleW(ptr::null()),
        ptr::null(),
    );
    let mut ex = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES;
    if checkboxes {
        ex |= LVS_EX_CHECKBOXES;
    }
    SendMessageW(hwnd, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
    set_font(hwnd, font);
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

unsafe fn lv_update_sort_headers(lv: HWND, labels: &[&str], active: Option<(usize, bool)>) {
    for (idx, &label) in labels.iter().enumerate() {
        let text = match active {
            Some((col, true)) if col == idx => format!("{} \u{25B2}", label),
            Some((col, false)) if col == idx => format!("{} \u{25BC}", label),
            _ => label.to_string(),
        };
        let mut w = to_wide(&text);
        let col = LVCOLUMNW {
            mask: LVCF_TEXT,
            fmt: 0,
            cx: 0,
            pszText: w.as_mut_ptr(),
            cchTextMax: 0,
            iSubItem: idx as i32,
            iImage: 0,
            iOrder: 0,
            cxMin: 0,
            cxDefault: 0,
            cxIdeal: 0,
        };
        SendMessageW(lv, LVM_SETCOLUMNW, idx as WPARAM, &col as *const _ as LPARAM);
    }
}

unsafe fn lv_add_row(lv: HWND, row: i32, cols: &[&str], checked: Option<bool>) {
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

    if let Some(is_chk) = checked {
        let state = if is_chk { 2u32 << 12 } else { 1u32 << 12 };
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
}

unsafe fn lv_is_checked(lv: HWND, row: i32) -> bool {
    let state = SendMessageW(lv, LVM_GETITEMSTATE, row as WPARAM, 0xF000) as u32;
    (state >> 12) == 2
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

unsafe fn lv_selected_row(lv: HWND) -> Option<usize> {
    let idx = SendMessageW(lv, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM) as isize;
    if idx >= 0 {
        Some(idx as usize)
    } else {
        None
    }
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

unsafe fn set_status(ui: &UiHandles, msg: &str) {
    let w = to_wide(msg);
    SendMessageW(ui.h_status, SB_SETTEXTW, 0, w.as_ptr() as LPARAM);
}

unsafe fn show_msg(hwnd: HWND, title: &str, body: &str, flags: u32) -> i32 {
    let t = to_wide(title);
    let b = to_wide(body);
    MessageBoxW(hwnd, b.as_ptr(), t.as_ptr(), flags)
}

unsafe fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let wide = to_wide(text);
    let byte_len = wide.len() * 2;
    if OpenClipboard(hwnd) == 0 {
        return false;
    }
    EmptyClipboard();
    let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
    if hmem.is_null() {
        CloseClipboard();
        return false;
    }
    let ptr = GlobalLock(hmem);
    if !ptr.is_null() {
        ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, byte_len);
        GlobalUnlock(hmem);
        SetClipboardData(13, hmem as _); // CF_UNICODETEXT
    }
    CloseClipboard();
    true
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
    let title_w = to_wide("Select a .WAgame replay for In-Game Hook Probe");
    let filter_w: Vec<u16> = "Worms Armageddon Replays (*.WAgame)\0*.WAgame\0All Files (*.*)\0*.*\0\0"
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

/// Modal Win32 Key-Capture dialog for `wkRemapKeys` (press any key, Escape or close cancels).
/// Never posts WM_QUIT and never borrows APP.
unsafe fn capture_key_modal(parent: HWND, prompt: &str) -> Option<u16> {
    CAPTURED_VK.set(0);
    KEY_CAPTURE_DONE.set(false);

    let cls = to_wide("WKEX_KeyCapture");
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(key_capture_wndproc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: GetModuleHandleW(ptr::null()),
        hIcon: ptr::null_mut(),
        hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
        hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
        lpszMenuName: ptr::null(),
        lpszClassName: cls.as_ptr(),
    };
    RegisterClassW(&wc);

    let dpi = query_system_dpi(parent);
    let s = |px: i32| scale_px(dpi, px);
    let title = to_wide("Press a Key");
    let hwnd = CreateWindowExW(
        0,
        cls.as_ptr(),
        title.as_ptr(),
        WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        s(360),
        s(280),
        s(340),
        s(120),
        parent,
        ptr::null_mut(),
        GetModuleHandleW(ptr::null()),
        ptr::null(),
    );
    if hwnd.is_null() {
        return None;
    }

    let font = create_ui_font();
    create_ctrl(
        "STATIC",
        prompt,
        WS_CHILD | WS_VISIBLE,
        0,
        s(16),
        s(24),
        s(300),
        s(48),
        hwnd,
        1,
        font,
    );
    EnableWindow(parent, 0);
    SetFocus(hwnd);

    let mut msg: MSG = core::mem::zeroed();
    while !KEY_CAPTURE_DONE.get() && IsWindow(hwnd) != 0 {
        let gm = GetMessageW(&mut msg, ptr::null_mut(), 0, 0);
        if gm <= 0 {
            if gm == 0 {
                PostQuitMessage(msg.wParam as i32);
            }
            break;
        }
        if msg.hwnd == hwnd && (msg.message == WM_KEYDOWN || msg.message == WM_SYSKEYDOWN) {
            let vk = msg.wParam as u16;
            if vk != 0x1B {
                CAPTURED_VK.set(vk);
            }
            KEY_CAPTURE_DONE.set(true);
            DestroyWindow(hwnd);
            break;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    EnableWindow(parent, 1);
    SetFocus(parent);
    DeleteObject(font as _);

    let vk = CAPTURED_VK.get();
    if vk == 0 {
        None
    } else {
        Some(vk)
    }
}

unsafe extern "system" fn key_capture_wndproc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    match msg {
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            let vk = wp as u16;
            if vk != 0x1B {
                CAPTURED_VK.set(vk);
            }
            KEY_CAPTURE_DONE.set(true);
            DestroyWindow(hwnd);
            0
        }
        WM_CLOSE => {
            KEY_CAPTURE_DONE.set(true);
            DestroyWindow(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

// ---------- Layout (Pure UiHandles, ZERO APP borrow!) ----------

impl UiHandles {
    unsafe fn layout(&self) {
        let s = |px: i32| scale_px(self.dpi, px);
        let mut rc: RECT = core::mem::zeroed();
        GetClientRect(self.hwnd, &mut rc);
        let w = (rc.right - rc.left).max(s(760));
        let h = (rc.bottom - rc.top).max(s(520));
        let pad = s(10);

        // Top Row 1: WA Folder + Enable WormKit + Browse
        MoveWindow(self.h_edit_dir, pad, pad, w - s(230), s(24), 0);
        MoveWindow(self.h_chk_wormkit, w - s(212), pad + s(2), s(112), s(20), 0);
        MoveWindow(self.h_btn_browse, w - s(94), pad, s(84), s(24), 0);

        // Top Row 2: Profile combo + Duplicate + Simple View + Play / Analyze / Deep Scan
        let y2 = pad + s(32);
        MoveWindow(self.h_combo_prof, pad, y2, s(175), s(200), 0);
        MoveWindow(self.h_btn_new_prof, pad + s(181), y2, s(86), s(24), 0);
        MoveWindow(self.h_btn_simple, pad + s(273), y2, s(92), s(24), 0);

        MoveWindow(self.h_btn_deep, w - s(122), y2, s(112), s(26), 0);
        MoveWindow(self.h_btn_analyze, w - s(252), y2, s(124), s(26), 0);
        MoveWindow(self.h_btn_play, w - s(362), y2, s(104), s(26), 0);

        // Main Tab Control — pinned to HWND_BOTTOM so sibling page controls ALWAYS paint above it!
        let status_h = s(22);
        let tab_y = y2 + s(34);
        let tab_h = h - tab_y - status_h - s(6);
        MoveWindow(self.h_tab, pad, tab_y, w - pad * 2, tab_h, 0);
        SetWindowPos(
            self.h_tab,
            HWND_BOTTOM,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );

        let ix = pad + s(10);
        let iy = tab_y + s(30);
        let iw = w - (pad + s(10)) * 2;
        let ih = tab_h - s(40);

        // Tab 0 — Modules
        MoveWindow(self.h_lv_mods, ix, iy, iw, ih - s(34), 0);
        let by0 = iy + ih - s(28);
        MoveWindow(self.h_btn_en_all, ix, by0, s(96), s(26), 0);
        MoveWindow(self.h_btn_dis_conf, ix + s(102), by0, s(134), s(26), 0);
        MoveWindow(self.h_btn_cfg_sel, ix + s(242), by0, s(120), s(26), 0);
        MoveWindow(self.h_btn_move_up, ix + s(372), by0, s(74), s(26), 0);
        MoveWindow(self.h_btn_move_down, ix + s(452), by0, s(86), s(26), 0);
        MoveWindow(self.h_btn_reset_order, ix + s(544), by0, s(90), s(26), 0);
        MoveWindow(self.h_btn_refresh, ix + iw - s(90), by0, s(90), s(26), 0);

        // Tab 1 — Conflicts & Hooks
        let top_h = (ih - s(38)) / 2;
        MoveWindow(self.h_lv_findings, ix, iy, iw, top_h, 0);
        let mid_y = iy + top_h + s(6);
        MoveWindow(self.h_btn_autofix, ix, mid_y, s(138), s(26), 0);
        MoveWindow(self.h_btn_replay_test, ix + s(144), mid_y, s(148), s(26), 0);
        MoveWindow(self.h_btn_copy_md, ix + s(298), mid_y, s(152), s(26), 0);
        MoveWindow(self.h_btn_export_json, ix + s(456), mid_y, s(125), s(26), 0);
        MoveWindow(self.h_lv_hooks, ix, mid_y + s(32), iw, ih - top_h - s(38), 0);

        // Tab 2 — Settings (.ini & RemapKeys)
        MoveWindow(self.h_combo_cfg_mod, ix, iy, s(200), s(200), 0);
        MoveWindow(self.h_combo_cfg_file, ix + s(208), iy, (iw - s(512)).max(s(120)), s(200), 0);
        MoveWindow(self.h_btn_toggle_raw, ix + iw - s(282), iy, s(90), s(24), 0);
        MoveWindow(self.h_btn_import_reg, ix + iw - s(296), iy, s(104), s(24), 0);
        MoveWindow(self.h_btn_notepad, ix + iw - s(186), iy, s(96), s(24), 0);
        MoveWindow(self.h_btn_save_ini, ix + iw - s(84), iy, s(84), s(24), 0);

        MoveWindow(self.h_lbl_hint, ix, iy + s(30), iw, s(20), 0);
        let ed_y = iy + s(54);
        let ed_h = (ih - s(90)).max(s(80));
        MoveWindow(self.h_lv_ini, ix, ed_y, iw, ed_h, 0);
        let edit_bar_y = ed_y + ed_h + s(6);
        let field_w = ((iw - s(250)) / 3).max(s(80));
        MoveWindow(self.h_edit_sec, ix, edit_bar_y, field_w, s(24), 0);
        MoveWindow(self.h_edit_key, ix + field_w + s(6), edit_bar_y, field_w, s(24), 0);
        MoveWindow(self.h_edit_val, ix + (field_w + s(6)) * 2, edit_bar_y, field_w, s(24), 0);
        MoveWindow(self.h_btn_toggle_bool, ix + iw - s(230), edit_bar_y, s(76), s(24), 0);
        MoveWindow(self.h_btn_ini_apply, ix + iw - s(148), edit_bar_y, s(70), s(24), 0);
        MoveWindow(self.h_btn_ini_del, ix + iw - s(72), edit_bar_y, s(72), s(24), 0);

        MoveWindow(self.h_lv_remap, ix, ed_y, iw, ed_h, 0);
        let cap_w = ((iw - s(230)) / 2).max(s(160));
        MoveWindow(self.h_btn_cap_src, ix, edit_bar_y, cap_w, s(26), 0);
        MoveWindow(self.h_btn_cap_dst, ix + cap_w + s(8), edit_bar_y, cap_w, s(26), 0);
        MoveWindow(self.h_btn_remap_add, ix + iw - s(210), edit_bar_y, s(110), s(26), 0);
        MoveWindow(self.h_btn_remap_del, ix + iw - s(94), edit_bar_y, s(94), s(26), 0);

        // Tab 3 — WA Setup & Options
        MoveWindow(self.h_lbl_wk_status, ix, iy + s(6), iw - s(190), s(24), 0);
        MoveWindow(self.h_btn_fix_wk, ix + iw - s(180), iy + s(2), s(180), s(26), 0);
        MoveWindow(self.h_lbl_backend_hdr, ix, iy + s(40), iw, s(20), 0);
        MoveWindow(self.h_sep_backend, ix, iy + s(60), iw, s(2).max(1), 0);
        MoveWindow(self.h_radio_staging, ix + s(10), iy + s(68), iw - s(20), s(22), 0);
        MoveWindow(self.h_radio_filter, ix + s(10), iy + s(94), iw - s(20), s(22), 0);
        MoveWindow(self.h_chk_auto_wk, ix, iy + s(130), iw, s(22), 0);
        MoveWindow(self.h_chk_wb_dx9, ix, iy + s(156), iw, s(22), 0);
        MoveWindow(self.h_chk_stale_wb, ix, iy + s(182), iw, s(22), 0);
        MoveWindow(self.h_chk_watchdog, ix, iy + s(208), iw, s(22), 0);
        MoveWindow(self.h_chk_replay_ff, ix, iy + s(234), iw, s(22), 0);
        MoveWindow(self.h_lbl_args, ix, iy + s(268), s(170), s(22), 0);
        MoveWindow(self.h_edit_args, ix + s(174), iy + s(266), iw - s(174), s(24), 0);
        MoveWindow(self.h_btn_clear_cache, ix, iy + s(304), s(160), s(28), 0);
        MoveWindow(self.h_btn_save_opts, ix + s(170), iy + s(304), s(130), s(28), 0);

        // Status bar
        SendMessageW(self.h_status, WM_SIZE, 0, 0);

        // Force clean full repaint of parent + all children so resize NEVER shows white voids!
        RedrawWindow(
            self.hwnd,
            ptr::null(),
            ptr::null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
    }
}

// ---------- AppData Operations ----------

impl AppData {
    unsafe fn reload_wa_dir(&mut self, ui: &UiHandles, new_dir: PathBuf) {
        self.wa_dir = new_dir;
        set_window_text(ui.h_edit_dir, &self.wa_dir.to_string_lossy());
        self.cfg = ManagerConfig::load(&self.wa_dir);
        self.populate_profiles_combo(ui);
        self.sync_options_tab(ui);
        self.rescan_modules_and_cache(ui);
    }

    unsafe fn populate_profiles_combo(&self, ui: &UiHandles) {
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

    unsafe fn rescan_modules_and_cache(&mut self, ui: &UiHandles) {
        let mut discovered = discover_wk_modules(&self.wa_dir);
        self.cfg.sort_discovered_by_load_order(&mut discovered);
        let mut runtime_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rep) = &self.analysis.combined_report {
            for c in &rep.config_accesses {
                runtime_map
                    .entry(c.owner_module.to_ascii_lowercase())
                    .or_default()
                    .push(c.target.clone());
            }
        }

        self.modules = discovered
            .into_iter()
            .map(|disc| {
                let pe = inspect_pe_file(&disc.path);
                let rt = runtime_map
                    .get(&disc.name.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                let configs = discover_module_configs(&self.wa_dir, &disc.name, &pe, &rt);
                ModuleUiRow { disc, pe, configs }
            })
            .collect();

        // Insert built-in virtual wkExPrivateCfg.dll in alphabetical position
        let builtin_row = ModuleUiRow {
            disc: DiscoveredModule {
                name: BUILTIN_PRIVATE_CFG_DLL.to_string(),
                path: self.wa_dir.join(BUILTIN_PRIVATE_CFG_DLL),
                in_disabled_folder: false,
                file_size: 0,
            },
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

        let mut loaded_from_cache = false;
        if let Ok(fp_deep) =
            compute_fingerprint(&self.wa_dir, &enabled_pairs, self.cfg.launch_backend, true)
        {
            if let Some(cached) = load_cached(&self.wa_dir, &fp_deep) {
                self.analysis = cached;
                loaded_from_cache = true;
            }
        }
        if !loaded_from_cache {
            if let Ok(fp) =
                compute_fingerprint(&self.wa_dir, &enabled_pairs, self.cfg.launch_backend, false)
            {
                if let Some(cached) = load_cached(&self.wa_dir, &fp) {
                    self.analysis = cached;
                    loaded_from_cache = true;
                }
            }
        }
        let wa_ver = detect_wa_version(&self.wa_dir);
        if !loaded_from_cache {
            let rules = load_rules(&self.wa_dir);
            self.analysis = analyze_with_version(&enabled_names, wa_ver, &rules, None, &[]);
        }
        append_wormkitds_finding(&mut self.analysis, detect_wormkitds(&self.wa_dir), wa_ver);

        self.refresh_modules_listview(ui);
        self.refresh_conflicts_tab(ui);
        self.refresh_settings_module_combo(ui);
        self.refresh_wk_status_label(ui);

        let wa_ok = self.wa_dir.join("WA.exe").is_file();
        let wa_ver_str = detect_wa_version(&self.wa_dir)
            .map(|v| format!("WA {}", v))
            .unwrap_or_else(|| "WA (unknown ver)".into());
        let msg = if !wa_ok {
            format!(
                "WA.exe not found in {} - click Browse to select your Worms Armageddon folder.",
                self.wa_dir.display()
            )
        } else {
            let conflicts = self
                .analysis
                .findings
                .iter()
                .filter(|f| f.severity >= ConflictSeverity::HardConflict)
                .count();
            format!(
                "Ready - {} | {} WormKit module(s) | Profile: {} | {}{}",
                wa_ver_str,
                self.modules.len(),
                self.cfg.active_profile,
                if conflicts > 0 {
                    format!("{} conflict(s) detected!", conflicts)
                } else {
                    "No conflicts detected".into()
                },
                if loaded_from_cache { " (cached scan)" } else { "" }
            )
        };
        set_status(ui, &msg);
    }

    unsafe fn refresh_modules_listview(&self, ui: &UiHandles) {
        SUPPRESS_LV_NOTIFY.store(true, Ordering::SeqCst);
        let scroll = lv_capture_scroll(ui.h_lv_mods);
        SendMessageW(ui.h_lv_mods, WM_SETREDRAW, 0, 0);
        SendMessageW(ui.h_lv_mods, LVM_DELETEALLITEMS, 0, 0);

        let mut real_order = 0usize;
        for (i, row) in self.modules.iter().enumerate() {
            if is_builtin_private_cfg(&row.disc.name) {
                let enabled = self.cfg.private_cfg_enabled;
                let status_str = if enabled { "Enabled (Built-in)" } else { "Disabled" };
                let cfg_str = if self.wa_dir.join("WA.ini").is_file() {
                    "WA.ini"
                } else {
                    "(new WA.ini)"
                };
                lv_add_row(
                    ui.h_lv_mods,
                    i as i32,
                    &[
                        &row.disc.name,
                        "-",
                        status_str,
                        "-",
                        cfg_str,
                        "Built-in",
                        "Per-profile WA.ini <-> Registry swapper (replaces wkPrivateCfg.dll; zero DLL injection)",
                    ],
                    Some(enabled),
                );
                continue;
            }
            real_order += 1;
            let enabled = self.cfg.is_module_enabled(&row.disc.name);
            let status_str = if !row.pe.is_valid_pe || !row.pe.is_x86_32 {
                "INVALID (not 32-bit DLL)"
            } else if !enabled {
                "Disabled"
            } else {
                match self.analysis.status_for(&row.disc.name) {
                    ConflictSeverity::Crash => "CRASH",
                    ConflictSeverity::HardConflict => "CONFLICT",
                    ConflictSeverity::Warning => "Warning",
                    ConflictSeverity::Clean => {
                        if self.analysis.combined_report.is_some() {
                            "Clean"
                        } else {
                            "OK (unscanned)"
                        }
                    }
                }
            };

            let hook_count = self
                .analysis
                .combined_report
                .as_ref()
                .map(|r| {
                    let p = r
                        .patches
                        .iter()
                        .filter(|x| x.owner_module.eq_ignore_ascii_case(&row.disc.name))
                        .count();
                    let iat = r
                        .iat_hooks
                        .iter()
                        .filter(|x| x.owner_module.eq_ignore_ascii_case(&row.disc.name))
                        .count();
                    let wp = r
                        .wndproc_hooks
                        .iter()
                        .filter(|x| x.owner_module.eq_ignore_ascii_case(&row.disc.name))
                        .count();
                    p + iat + wp
                })
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into());

            let cfg_str = if let Some(first) = row.configs.first() {
                first
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("found")
                    .to_string()
            } else if let Some(s) = find_schema(&row.disc.name) {
                format!("(new {})", s.default_ini)
            } else {
                "-".into()
            };

            let size_kb = format!("{} KB", (row.disc.file_size + 1023) / 1024);
            let info = find_schema(&row.disc.name)
                .map(|s| s.summary.to_string())
                .unwrap_or_else(|| {
                    if !row.pe.imported_dlls.is_empty() {
                        format!(
                            "Imports: {}",
                            row.pe
                                .imported_dlls
                                .iter()
                                .take(4)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    } else {
                        String::new()
                    }
                });

            let order_str = format!("{}", real_order);
            lv_add_row(
                ui.h_lv_mods,
                i as i32,
                &[
                    &row.disc.name,
                    &order_str,
                    status_str,
                    &hook_count,
                    &cfg_str,
                    &size_kb,
                    &info,
                ],
                Some(enabled),
            );
        }

        lv_restore_scroll(ui.h_lv_mods, scroll, self.modules.len() as i32);
        SendMessageW(ui.h_lv_mods, WM_SETREDRAW, 1, 0);
        InvalidateRect(ui.h_lv_mods, ptr::null(), 1);
        SUPPRESS_LV_NOTIFY.store(false, Ordering::SeqCst);
        self.update_order_buttons(ui);
    }

    unsafe fn update_order_buttons(&self, ui: &UiHandles) {
        let sel = lv_selected_row(ui.h_lv_mods);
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
            ui.h_btn_move_up,
            sel_real_pos.map(|i| i > 0).unwrap_or(false) as i32,
        );
        EnableWindow(
            ui.h_btn_move_down,
            sel_real_pos.map(|i| i + 1 < real_count).unwrap_or(false) as i32,
        );
        EnableWindow(
            ui.h_btn_reset_order,
            (!self.cfg.current_profile().load_order.is_empty()) as i32,
        );
    }

    unsafe fn move_selected_module(&mut self, ui: &UiHandles, delta: isize) {
        let Some(idx) = lv_selected_row(ui.h_lv_mods) else {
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
            self.rescan_modules_and_cache(ui);
            if let Some(new_idx) = self
                .modules
                .iter()
                .position(|m| m.disc.name.eq_ignore_ascii_case(&name))
            {
                SUPPRESS_LV_NOTIFY.store(true, Ordering::SeqCst);
                lv_select_row(ui.h_lv_mods, new_idx as i32);
                SUPPRESS_LV_NOTIFY.store(false, Ordering::SeqCst);
                self.update_order_buttons(ui);
                let real_pos = self
                    .modules
                    .iter()
                    .filter(|m| !is_builtin_private_cfg(&m.disc.name))
                    .position(|m| m.disc.name.eq_ignore_ascii_case(&name))
                    .unwrap_or(0);
                set_status(
                    ui,
                    &format!(
                        "Moved {} to load order #{} - Play WA & Analyze will use this order (no files renamed).",
                        name,
                        real_pos + 1
                    ),
                );
            }
        }
    }

    unsafe fn reset_order(&mut self, ui: &UiHandles) {
        if self.cfg.reset_load_order() {
            let _ = self.cfg.save(&self.wa_dir);
            self.rescan_modules_and_cache(ui);
            set_status(ui, "Reset module load order to default (alphabetical).");
        }
    }

    unsafe fn refresh_conflicts_tab(&self, ui: &UiHandles) {
        const FINDING_COLS: &[&str] = &["Severity", "Category", "Modules", "Summary", "Details"];
        const HOOK_COLS: &[&str] = &[
            "Module",
            "Target + RVA",
            "Len",
            "Kind",
            "Original -> Patched",
            "Notes",
        ];

        SUPPRESS_LV_NOTIFY.store(true, Ordering::SeqCst);
        lv_update_sort_headers(ui.h_lv_findings, FINDING_COLS, Some(self.findings_sort));
        SendMessageW(ui.h_lv_findings, LVM_DELETEALLITEMS, 0, 0);

        let (f_col, f_asc) = self.findings_sort;
        let mut sorted_findings: Vec<&wk_common::analyzer::ConflictFinding> =
            self.analysis.findings.iter().collect();
        sorted_findings.sort_by(|a, b| {
            let ord = match f_col {
                0 => a.severity.cmp(&b.severity),
                1 => a
                    .category
                    .to_ascii_lowercase()
                    .cmp(&b.category.to_ascii_lowercase()),
                2 => a
                    .modules
                    .join(", ")
                    .to_ascii_lowercase()
                    .cmp(&b.modules.join(", ").to_ascii_lowercase()),
                3 => a
                    .summary
                    .to_ascii_lowercase()
                    .cmp(&b.summary.to_ascii_lowercase()),
                4 => a
                    .detail
                    .to_ascii_lowercase()
                    .cmp(&b.detail.to_ascii_lowercase()),
                _ => a.severity.cmp(&b.severity),
            };
            let primary = if f_asc { ord } else { ord.reverse() };
            primary
                .then_with(|| b.severity.cmp(&a.severity))
                .then_with(|| {
                    a.category
                        .to_ascii_lowercase()
                        .cmp(&b.category.to_ascii_lowercase())
                })
                .then_with(|| {
                    a.modules
                        .join(", ")
                        .to_ascii_lowercase()
                        .cmp(&b.modules.join(", ").to_ascii_lowercase())
                })
        });

        for (i, f) in sorted_findings.iter().enumerate() {
            let sev = match f.severity {
                ConflictSeverity::Crash => "CRASH",
                ConflictSeverity::HardConflict => "CONFLICT",
                ConflictSeverity::Warning => "WARNING",
                ConflictSeverity::Clean => "OK",
            };
            let mods = f.modules.join(", ");
            lv_add_row(
                ui.h_lv_findings,
                i as i32,
                &[sev, &f.category, &mods, &f.summary, &f.detail],
                None,
            );
        }

        lv_update_sort_headers(ui.h_lv_hooks, HOOK_COLS, self.hooks_sort);
        SendMessageW(ui.h_lv_hooks, LVM_DELETEALLITEMS, 0, 0);
        if let Some(rep) = &self.analysis.combined_report {
            // (owner, target_sort_mod, target_sort_rva, tgt_display, len, kind, bytes, note)
            let mut hook_rows: Vec<(String, String, u32, String, u32, String, String, String)> =
                Vec::new();
            for p in &rep.patches {
                let tgt = format!("{}+0x{:X}", p.target_module, p.rva);
                let kind = format!("{:?}", p.kind);
                let bytes = format!("{} -> {}", p.orig_hex, p.new_hex);
                let note = match (&p.prev_owner, &p.jump_target_module) {
                    (Some(prev), _) => format!("OVERWROTE {}", prev),
                    (None, Some(jm)) => format!("-> {}", jm),
                    _ => String::new(),
                };
                hook_rows.push((
                    p.owner_module.clone(),
                    p.target_module.to_ascii_lowercase(),
                    p.rva,
                    tgt,
                    p.length,
                    kind,
                    bytes,
                    note,
                ));
            }
            for h in &rep.iat_hooks {
                let tgt = format!("{}+0x{:X}", h.target_module, h.iat_rva);
                let bytes = format!("0x{:08X} -> 0x{:08X}", h.orig_addr, h.new_addr);
                let note = format!("{}!{} -> {}", h.import_dll, h.import_name, h.hook_module);
                hook_rows.push((
                    h.owner_module.clone(),
                    h.target_module.to_ascii_lowercase(),
                    h.iat_rva,
                    tgt,
                    4,
                    "IAT".into(),
                    bytes,
                    note,
                ));
            }
            for w in &rep.wndproc_hooks {
                let bytes = format!("0x{:08X} -> 0x{:08X}", w.prev_proc, w.new_proc);
                hook_rows.push((
                    w.owner_module.clone(),
                    "user32!gwl_wndproc".into(),
                    0,
                    "user32!GWL_WNDPROC".into(),
                    4,
                    "WndProc".into(),
                    bytes,
                    String::new(),
                ));
            }
            if let Some((h_col, h_asc)) = self.hooks_sort {
                hook_rows.sort_by(|a, b| {
                    let ord = match h_col {
                        0 => a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()),
                        1 => a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)),
                        2 => a.4.cmp(&b.4),
                        3 => a.5.to_ascii_lowercase().cmp(&b.5.to_ascii_lowercase()),
                        4 => a.6.to_ascii_lowercase().cmp(&b.6.to_ascii_lowercase()),
                        5 => a.7.to_ascii_lowercase().cmp(&b.7.to_ascii_lowercase()),
                        _ => std::cmp::Ordering::Equal,
                    };
                    if h_asc { ord } else { ord.reverse() }
                });
            }
            for (row, r) in hook_rows.iter().enumerate() {
                let len = r.4.to_string();
                lv_add_row(
                    ui.h_lv_hooks,
                    row as i32,
                    &[&r.0, &r.3, &len, &r.5, &r.6, &r.7],
                    None,
                );
            }
        }
        SUPPRESS_LV_NOTIFY.store(false, Ordering::SeqCst);
    }

    unsafe fn refresh_settings_module_combo(&mut self, ui: &UiHandles) {
        SendMessageW(ui.h_combo_cfg_mod, CB_RESETCONTENT, 0, 0);
        let mut sel = 0usize;
        for (i, m) in self.modules.iter().enumerate() {
            let w = to_wide(&m.disc.name);
            SendMessageW(ui.h_combo_cfg_mod, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
            if self
                .cfg_selected_mod
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case(&m.disc.name))
                .unwrap_or(false)
            {
                sel = i;
            }
        }
        if !self.modules.is_empty() {
            SendMessageW(ui.h_combo_cfg_mod, CB_SETCURSEL, sel as WPARAM, 0);
            let chosen = self.modules[sel].disc.name.clone();
            self.load_config_for_module(ui, &chosen);
        }
    }

    unsafe fn load_config_for_module(&mut self, ui: &UiHandles, dll_name: &str) {
        self.cfg_selected_mod = Some(dll_name.to_string());
        self.cfg_force_raw = false;
        self.cfg_files_for_mod.clear();

        if let Some(m) = self
            .modules
            .iter()
            .find(|x| x.disc.name.eq_ignore_ascii_case(dll_name))
        {
            self.cfg_files_for_mod = m.configs.clone();
        }
        if let Some(schema) = find_schema(dll_name) {
            if !schema.default_ini.is_empty() {
                let preferred = self.wa_dir.join(schema.default_ini);
                if !self
                    .cfg_files_for_mod
                    .iter()
                    .any(|p| p.to_string_lossy().eq_ignore_ascii_case(&preferred.to_string_lossy()))
                {
                    self.cfg_files_for_mod.insert(0, preferred);
                }
            }
        }
        if self.cfg_files_for_mod.is_empty() {
            let stem = dll_name.strip_suffix(".dll").unwrap_or(dll_name);
            self.cfg_files_for_mod
                .push(self.wa_dir.join(format!("{}.ini", stem)));
        }

        SendMessageW(ui.h_combo_cfg_file, CB_RESETCONTENT, 0, 0);
        for p in &self.cfg_files_for_mod {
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
            SendMessageW(ui.h_combo_cfg_file, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
        }
        SendMessageW(ui.h_combo_cfg_file, CB_SETCURSEL, 0, 0);

        if let Some(first) = self.cfg_files_for_mod.first().cloned() {
            self.load_ini_file(ui, first);
        }
        self.update_settings_editor_visibility(ui);
    }

    unsafe fn load_ini_file(&mut self, ui: &UiHandles, path: PathBuf) {
        self.load_ini_file_ex(ui, path, false);
    }

    unsafe fn load_ini_file_ex(&mut self, ui: &UiHandles, path: PathBuf, preserve_scroll: bool) {
        self.cfg_active_file = Some(path.clone());
        self.cfg_disk_snapshot = read_disk_snapshot(&path);
        self.cfg_dirty = false;
        self.cfg_external_prompted_snapshot = None;
        self.cfg_doc = if path.is_file() {
            IniDocument::load(&path).unwrap_or_else(|_| IniDocument::new())
        } else {
            let mut doc = IniDocument::new();
            if let Some(mod_name) = &self.cfg_selected_mod {
                if let Some(schema) = find_schema(mod_name) {
                    for k in schema.keys {
                        doc.set(k.section, k.key, k.default_val);
                    }
                }
            }
            doc
        };
        self.refresh_ini_listview(ui, preserve_scroll);
        self.refresh_remap_listview(ui, preserve_scroll);
    }

    unsafe fn save_active_ini_now(&mut self, ui: &UiHandles) -> DeferredModal {
        let Some(path) = self.cfg_active_file.clone() else {
            return DeferredModal::None;
        };
        match self.cfg_doc.save(&path) {
            Ok(()) => {
                self.cfg_disk_snapshot = read_disk_snapshot(&path);
                self.cfg_dirty = false;
                self.cfg_external_prompted_snapshot = None;
                if self
                    .cfg_selected_mod
                    .as_deref()
                    .map(is_builtin_private_cfg)
                    .unwrap_or(false)
                {
                    let _ = save_wa_ini_to_profile(&self.wa_dir, &self.cfg.active_profile);
                    self.refresh_wk_status_label(ui);
                }
                set_status(ui, &format!("Saved {}", path.display()));
                DeferredModal::None
            }
            Err(e) => DeferredModal::Message {
                title: "Save Failed".into(),
                body: e.to_string(),
                flags: MB_OK | MB_ICONERROR,
            },
        }
    }

    unsafe fn sync_private_cfg_after_reload(&mut self, ui: &UiHandles) -> Option<String> {
        if self
            .cfg_selected_mod
            .as_deref()
            .map(is_builtin_private_cfg)
            .unwrap_or(false)
        {
            let _ = save_wa_ini_to_profile(&self.wa_dir, &self.cfg.active_profile);
            self.refresh_wk_status_label(ui);
        }
        None
    }

    unsafe fn refresh_ini_listview(&self, ui: &UiHandles, preserve_scroll: bool) {
        SUPPRESS_LV_NOTIFY.store(true, Ordering::SeqCst);
        let scroll = if preserve_scroll {
            Some(lv_capture_scroll(ui.h_lv_ini))
        } else {
            None
        };
        SendMessageW(ui.h_lv_ini, WM_SETREDRAW, 0, 0);
        SendMessageW(ui.h_lv_ini, LVM_DELETEALLITEMS, 0, 0);
        let schema = self.cfg_selected_mod.as_deref().and_then(find_schema);
        let entries = self.cfg_doc.entries();

        for (i, (sec, key, val)) in entries.iter().enumerate() {
            let hint = schema
                .and_then(|s| {
                    s.keys.iter().find(|k| {
                        k.section.eq_ignore_ascii_case(sec) && k.key.eq_ignore_ascii_case(key)
                    })
                })
                .map(|k| k.description)
                .unwrap_or("");
            lv_add_row(ui.h_lv_ini, i as i32, &[sec, key, val, hint], None);
        }
        if let Some(s) = scroll {
            lv_restore_scroll(ui.h_lv_ini, s, entries.len() as i32);
        }
        SendMessageW(ui.h_lv_ini, WM_SETREDRAW, 1, 0);
        InvalidateRect(ui.h_lv_ini, ptr::null(), 1);
        SUPPRESS_LV_NOTIFY.store(false, Ordering::SeqCst);
    }

    unsafe fn refresh_remap_listview(&mut self, ui: &UiHandles, preserve_scroll: bool) {
        SUPPRESS_LV_NOTIFY.store(true, Ordering::SeqCst);
        let scroll = if preserve_scroll {
            Some(lv_capture_scroll(ui.h_lv_remap))
        } else {
            None
        };
        SendMessageW(ui.h_lv_remap, WM_SETREDRAW, 0, 0);
        SendMessageW(ui.h_lv_remap, LVM_DELETEALLITEMS, 0, 0);
        self.remap_bindings = parse_remap_bindings(&self.cfg_doc);
        for (i, b) in self.remap_bindings.iter().enumerate() {
            let src = format!(
                "{} (VK {} / 0x{:02X})",
                vk_name(b.source_vk),
                b.source_vk,
                b.source_vk
            );
            let dst = format!(
                "{} (VK {} / 0x{:02X})",
                vk_name(b.target_vk),
                b.target_vk,
                b.target_vk
            );
            lv_add_row(ui.h_lv_remap, i as i32, &[&b.section, &src, &dst], None);
        }
        if let Some(s) = scroll {
            lv_restore_scroll(ui.h_lv_remap, s, self.remap_bindings.len() as i32);
        }
        SendMessageW(ui.h_lv_remap, WM_SETREDRAW, 1, 0);
        InvalidateRect(ui.h_lv_remap, ptr::null(), 1);
        set_window_text(
            ui.h_btn_cap_src,
            &format!("Source: {} (Click to Capture)", vk_name(self.remap_src_vk)),
        );
        set_window_text(
            ui.h_btn_cap_dst,
            &format!("Target: {} (Click to Capture)", vk_name(self.remap_dst_vk)),
        );
        SUPPRESS_LV_NOTIFY.store(false, Ordering::SeqCst);
    }

    fn is_remap_mode(&self) -> bool {
        !self.cfg_force_raw
            && self
                .cfg_selected_mod
                .as_deref()
                .and_then(find_schema)
                .map(|s| s.editor_kind == EditorKind::RemapKeys)
                .unwrap_or(false)
    }

    unsafe fn update_settings_editor_visibility(&self, ui: &UiHandles) {
        let on_tab2 = self.active_tab == 2;
        let show_remap = on_tab2 && self.is_remap_mode();
        let show_ini = on_tab2 && !self.is_remap_mode();

        let sw = |h: HWND, vis: bool| {
            ShowWindow(h, if vis { SW_SHOW } else { SW_HIDE });
        };

        let is_private_cfg = self
            .cfg_selected_mod
            .as_deref()
            .map(is_builtin_private_cfg)
            .unwrap_or(false);

        for h in [
            ui.h_combo_cfg_mod,
            ui.h_combo_cfg_file,
            ui.h_btn_notepad,
            ui.h_btn_save_ini,
            ui.h_lbl_hint,
        ] {
            sw(h, on_tab2);
        }
        sw(ui.h_btn_toggle_raw, on_tab2 && !is_private_cfg);
        sw(ui.h_btn_import_reg, on_tab2 && is_private_cfg);

        if let Some(m) = &self.cfg_selected_mod {
            let hint = find_schema(m)
                .map(|s| format!("{}: {}", s.display_name, s.summary))
                .unwrap_or_else(|| format!("Generic comment-preserving INI editor for {}", m));
            set_window_text(ui.h_lbl_hint, &hint);
        }
        set_window_text(
            ui.h_btn_toggle_raw,
            if self.cfg_force_raw {
                "Rich View"
            } else {
                "Raw INI View"
            },
        );

        for h in [
            ui.h_lv_ini,
            ui.h_edit_sec,
            ui.h_edit_key,
            ui.h_edit_val,
            ui.h_btn_toggle_bool,
            ui.h_btn_ini_apply,
            ui.h_btn_ini_del,
        ] {
            sw(h, show_ini);
        }

        for h in [
            ui.h_lv_remap,
            ui.h_btn_cap_src,
            ui.h_btn_cap_dst,
            ui.h_btn_remap_add,
            ui.h_btn_remap_del,
        ] {
            sw(h, show_remap);
        }
    }

    unsafe fn refresh_wk_status_label(&self, ui: &UiHandles) {
        let reg = match read_hkcu_load_wormkit() {
            Some(true) => "Enabled (1)",
            Some(false) => "DISABLED (0)",
            None => "Not Set",
        };
        let ini = match read_wa_ini_load_wormkit(&self.wa_dir) {
            Some(true) => "Enabled (1)",
            Some(false) => "DISABLED (0)",
            None => {
                if self.wa_dir.join("WA.ini").is_file() {
                    "WA.ini present (key missing)"
                } else {
                    "No portable WA.ini"
                }
            }
        };
        let wkds_suffix = if detect_wormkitds(&self.wa_dir) == WormKitDsStatus::WormKitDs {
            "   |   WARNING: WormKitDS (dsound.dll) present!"
        } else {
            ""
        };
        set_window_text(
            ui.h_lbl_wk_status,
            &format!(
                "LoadWormKitModules Status: Registry (HKCU): {}   |   Portable WA.ini: {}{}",
                reg, ini, wkds_suffix
            ),
        );
    }

    unsafe fn sync_options_tab(&self, ui: &UiHandles) {
        SendMessageW(ui.h_chk_wormkit, BM_SETCHECK, self.cfg.wormkit_enabled as WPARAM, 0);
        let is_staging = self.cfg.launch_backend == LaunchBackend::StandardStaging;
        SendMessageW(ui.h_radio_staging, BM_SETCHECK, is_staging as WPARAM, 0);
        SendMessageW(ui.h_radio_filter, BM_SETCHECK, (!is_staging) as WPARAM, 0);
        SendMessageW(
            ui.h_chk_auto_wk,
            BM_SETCHECK,
            self.cfg.auto_fix_load_wormkit as WPARAM,
            0,
        );
        SendMessageW(
            ui.h_chk_wb_dx9,
            BM_SETCHECK,
            self.cfg.enforce_wormbench_dx9_shader as WPARAM,
            0,
        );
        SendMessageW(
            ui.h_chk_stale_wb,
            BM_SETCHECK,
            self.cfg.disable_stale_wormbench_100 as WPARAM,
            0,
        );
        SendMessageW(
            ui.h_chk_watchdog,
            BM_SETCHECK,
            self.cfg.enable_watchdog as WPARAM,
            0,
        );
        SendMessageW(
            ui.h_chk_replay_ff,
            BM_SETCHECK,
            self.cfg.replay_fast_forward as WPARAM,
            0,
        );
        set_window_text(ui.h_edit_args, &self.cfg.current_profile().extra_args);
        self.refresh_wk_status_label(ui);
    }

    unsafe fn switch_tab(&mut self, ui: &UiHandles, tab: usize) {
        self.active_tab = tab;
        let sw = |h: HWND, vis: bool| {
            ShowWindow(h, if vis { SW_SHOW } else { SW_HIDE });
        };

        for h in [
            ui.h_lv_mods,
            ui.h_btn_en_all,
            ui.h_btn_dis_conf,
            ui.h_btn_cfg_sel,
            ui.h_btn_move_up,
            ui.h_btn_move_down,
            ui.h_btn_reset_order,
            ui.h_btn_refresh,
        ] {
            sw(h, tab == 0);
        }

        for h in [
            ui.h_lv_findings,
            ui.h_lv_hooks,
            ui.h_btn_autofix,
            ui.h_btn_replay_test,
            ui.h_btn_copy_md,
            ui.h_btn_export_json,
        ] {
            sw(h, tab == 1);
        }

        self.update_settings_editor_visibility(ui);

        for h in [
            ui.h_lbl_wk_status,
            ui.h_btn_fix_wk,
            ui.h_lbl_backend_hdr,
            ui.h_sep_backend,
            ui.h_radio_staging,
            ui.h_radio_filter,
            ui.h_chk_auto_wk,
            ui.h_chk_wb_dx9,
            ui.h_chk_stale_wb,
            ui.h_chk_watchdog,
            ui.h_chk_replay_ff,
            ui.h_lbl_args,
            ui.h_edit_args,
            ui.h_btn_clear_cache,
            ui.h_btn_save_opts,
        ] {
            sw(h, tab == 3);
        }

        RedrawWindow(
            ui.hwnd,
            ptr::null(),
            ptr::null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
    }

    unsafe fn start_probe_async(&mut self, ui: &UiHandles, deep_scan: bool) -> DeferredModal {
        if self.probe_running {
            return DeferredModal::None;
        }
        let wa_exe = self.wa_dir.join("WA.exe");
        if !wa_exe.is_file() {
            return DeferredModal::Message {
                title: "WA.exe Not Found".into(),
                body: "Select a valid Worms Armageddon folder containing WA.exe first.".into(),
                flags: MB_OK | MB_ICONWARNING,
            };
        }

        // Respect InMemoryFilter: never move/rename files on disk unless StandardStaging is active!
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
        EnableWindow(ui.h_btn_analyze, 0);
        EnableWindow(ui.h_btn_deep, 0);
        EnableWindow(ui.h_btn_replay_test, 0);
        EnableWindow(ui.h_btn_play, 0);
        set_status(
            ui,
            if deep_scan {
                "Running Deep Dev Scan (frontend-overridden combined + isolated probes)..."
            } else {
                "Running silent frontend-override diagnosis probe..."
            },
        );

        let hwnd_raw = ui.hwnd as usize;
        let wa_dir = self.wa_dir.clone();

        std::thread::spawn(move || {
            let res = run_full_diagnosis(
                &wa_exe,
                &wa_dir,
                &enabled_names,
                &cfg,
                deep_scan,
                |msg| {
                    if let Ok(mut slot) = PROBE_STATUS_MSG.lock() {
                        *slot = Some(msg.to_string());
                    }
                    unsafe {
                        PostMessageW(hwnd_raw as HWND, WM_APP_PROBE_STATUS, 0, 0);
                    }
                },
            );

            let label = if deep_scan {
                "Deep Dev Scan".to_string()
            } else {
                "Diagnosis".to_string()
            };
            if restore_wk_off {
                let _ = write_hkcu_load_wormkit(false);
                let _ = ensure_wa_ini_load_wormkit(&wa_dir, false);
            }
            let final_res = res.map(|analysis| {
                if let Ok(fp) =
                    compute_fingerprint(&wa_dir, &enabled_pairs, cfg.launch_backend, deep_scan)
                {
                    let _ = save_cached(&wa_dir, fp, &analysis);
                }
                (analysis, label)
            });

            if let Ok(mut slot) = PROBE_DONE_RESULT.lock() {
                *slot = Some(final_res);
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_PROBE_DONE, 0, 0);
            }
        });
        DeferredModal::None
    }

    unsafe fn request_replay_probe(&mut self) -> DeferredModal {
        if self.probe_running {
            return DeferredModal::None;
        }
        let wa_exe = self.wa_dir.join("WA.exe");
        if !wa_exe.is_file() {
            return DeferredModal::Message {
                title: "WA.exe Not Found".into(),
                body: "Select a valid Worms Armageddon folder containing WA.exe first.".into(),
                flags: MB_OK | MB_ICONWARNING,
            };
        }
        let default_file = find_sample_replay(&self.wa_dir);
        let initial_dir = default_file
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| {
                let ug = self.wa_dir.join("User").join("Games");
                if ug.is_dir() {
                    ug
                } else {
                    self.wa_dir.clone()
                }
            });
        DeferredModal::PickReplayFile {
            initial_dir,
            default_file,
        }
    }

    unsafe fn start_replay_probe_with_file(&mut self, ui: &UiHandles, replay: PathBuf) {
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

        let replay_name = replay
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("replay")
            .to_string();

        self.probe_running = true;
        EnableWindow(ui.h_btn_analyze, 0);
        EnableWindow(ui.h_btn_deep, 0);
        EnableWindow(ui.h_btn_replay_test, 0);
        EnableWindow(ui.h_btn_play, 0);
        let fast_forward = self.cfg.replay_fast_forward;
        let max_wait_ms = self.cfg.replay_max_wait_ms.max(15_000);
        set_status(
            ui,
            &if fast_forward {
                format!(
                    "Running fast-forward replay hook test (/playat {} 999, up to {}s)...",
                    replay_name,
                    max_wait_ms / 1000
                )
            } else {
                format!(
                    "Running headless replay hook test (/getlog {}, up to {}s)...",
                    replay_name,
                    max_wait_ms / 1000
                )
            },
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
                    if let Ok(mut slot) = PROBE_STATUS_MSG.lock() {
                        *slot = Some(msg.to_string());
                    }
                    unsafe {
                        PostMessageW(hwnd_raw as HWND, WM_APP_PROBE_STATUS, 0, 0);
                    }
                },
            );
            if restore_wk_off {
                let _ = write_hkcu_load_wormkit(false);
                let _ = ensure_wa_ini_load_wormkit(&wa_dir, false);
            }
            let final_res = res.map(|analysis| {
                (
                    analysis,
                    format!("In-Game Replay Test ({})", replay_name),
                )
            });
            if let Ok(mut slot) = PROBE_DONE_RESULT.lock() {
                *slot = Some(final_res);
            }
            unsafe {
                PostMessageW(hwnd_raw as HWND, WM_APP_PROBE_DONE, 0, 0);
            }
        });
    }

    unsafe fn prepare_play_wa(&mut self, ui: &UiHandles, skip_conflict_confirm: bool) -> DeferredModal {
        let wa_exe = self.wa_dir.join("WA.exe");
        if !wa_exe.is_file() {
            return DeferredModal::Message {
                title: "WA.exe Not Found".into(),
                body: "Please select your Worms Armageddon folder first.".into(),
                flags: MB_OK | MB_ICONWARNING,
            };
        }

        if !self.cfg.wormkit_enabled {
            let _ = write_hkcu_load_wormkit(false);
            let _ = ensure_wa_ini_load_wormkit(&self.wa_dir, false);
            self.refresh_wk_status_label(ui);
            let _ = self.cfg.save(&self.wa_dir);
            let args = append_nowk_arg(&self.cfg.current_profile().extra_args);
            return match launch_wa_standard(&self.wa_dir, &args) {
                Ok(pid) => {
                    set_status(
                        ui,
                        &format!("Launched WA.exe with WormKit OFF (/nowk, PID {})", pid),
                    );
                    DeferredModal::None
                }
                Err(e) => DeferredModal::Message {
                    title: "Launch Failed".into(),
                    body: e,
                    flags: MB_OK | MB_ICONERROR,
                },
            };
        }

        if !skip_conflict_confirm {
            let hard_conflicts: Vec<&str> = self
                .analysis
                .findings
                .iter()
                .filter(|f| f.severity >= ConflictSeverity::HardConflict)
                .map(|f| f.summary.as_str())
                .collect();
            if !hard_conflicts.is_empty() {
                return DeferredModal::ConfirmPlayWithConflicts {
                    prompt: format!(
                        "There are {} active conflict(s):\n\n- {}\n\nLaunch Worms Armageddon anyway?",
                        hard_conflicts.len(),
                        hard_conflicts.join("\n- ")
                    ),
                };
            }
        }

        if self.cfg.auto_fix_load_wormkit {
            let _ = write_hkcu_load_wormkit(true);
            let _ = ensure_wa_ini_load_wormkit(&self.wa_dir, true);
            self.refresh_wk_status_label(ui);
        }
        let _ = self.cfg.save(&self.wa_dir);

        let extra_args = self.cfg.current_profile().extra_args.clone();
        let enabled_names: Vec<String> = self
            .modules
            .iter()
            .filter(|m| !is_builtin_private_cfg(&m.disc.name) && self.cfg.is_module_enabled(&m.disc.name))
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

        let mut staging_warn = None;
        let launch_res = match self.cfg.launch_backend {
            LaunchBackend::StandardStaging if !self.cfg.enable_watchdog && !has_custom_order => {
                let warnings = apply_staging_on_disk(&self.wa_dir, &self.cfg);
                if !warnings.is_empty() {
                    staging_warn = Some(warnings.join("\n"));
                }
                launch_wa_standard(&self.wa_dir, &extra_args)
            }
            LaunchBackend::StandardStaging => {
                let warnings = apply_staging_on_disk(&self.wa_dir, &self.cfg);
                if !warnings.is_empty() {
                    staging_warn = Some(warnings.join("\n"));
                }
                let log = if self.cfg.enable_watchdog {
                    Some(default_watchdog_log_path(&self.wa_dir))
                } else {
                    None
                };
                launch_wa_with_monitor(
                    &self.wa_dir,
                    &extra_args,
                    if self.cfg.enable_watchdog {
                        ProbeMode::Watchdog
                    } else {
                        ProbeMode::Filter
                    },
                    Some(&enabled_names),
                    order_arg,
                    log.as_deref(),
                )
            }
            LaunchBackend::InMemoryFilter => {
                let log = if self.cfg.enable_watchdog {
                    Some(default_watchdog_log_path(&self.wa_dir))
                } else {
                    None
                };
                launch_wa_with_monitor(
                    &self.wa_dir,
                    &extra_args,
                    if self.cfg.enable_watchdog {
                        ProbeMode::Watchdog
                    } else {
                        ProbeMode::Filter
                    },
                    Some(&enabled_names),
                    order_arg,
                    log.as_deref(),
                )
            }
        };

        match launch_res {
            Ok(pid) => {
                if has_custom_order {
                    set_status(
                        ui,
                        &format!("Launched WA.exe (PID {}) with custom load order", pid),
                    );
                } else {
                    set_status(ui, &format!("Launched WA.exe (PID {})", pid));
                }
                if let Some(w) = staging_warn {
                    DeferredModal::Message {
                        title: "Staging Warning".into(),
                        body: w,
                        flags: MB_OK | MB_ICONWARNING,
                    }
                } else {
                    DeferredModal::None
                }
            }
            Err(e) => DeferredModal::Message {
                title: "Launch Failed".into(),
                body: e,
                flags: MB_OK | MB_ICONERROR,
            },
        }
    }

    unsafe fn auto_disable_conflicts(&mut self, ui: &UiHandles) -> DeferredModal {
        let mut disabled_any = Vec::new();
        for f in &self.analysis.findings {
            if f.severity >= ConflictSeverity::HardConflict {
                if let Some(target) = &f.suggest_disable {
                    if self.cfg.is_module_enabled(target) {
                        self.cfg.set_module_enabled(target, false);
                        disabled_any.push(target.clone());
                    }
                }
            }
        }
        if disabled_any.is_empty() {
            return DeferredModal::Message {
                title: "Auto-Fix".into(),
                body: "No auto-disableable hard conflicts are currently enabled.".into(),
                flags: MB_OK | MB_ICONINFORMATION,
            };
        }
        let _ = self.cfg.save(&self.wa_dir);
        self.rescan_modules_and_cache(ui);
        set_status(
            ui,
            &format!(
                "Auto-disabled conflicting module(s): {}",
                disabled_any.join(", ")
            ),
        );
        DeferredModal::None
    }
}

unsafe fn run_deferred_modal(ui: &UiHandles, modal: DeferredModal) {
    match modal {
        DeferredModal::None => {}
        DeferredModal::Message { title, body, flags } => {
            show_msg(ui.hwnd, &title, &body, flags);
        }
        DeferredModal::BrowseFolder => {
            if let Some(dir) = browse_for_folder(ui.hwnd) {
                APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.reload_wa_dir(ui, dir);
                        }
                    }
                });
            }
        }
        DeferredModal::PickReplayFile {
            initial_dir,
            default_file,
        } => {
            if let Some(replay) = pick_replay_file(ui.hwnd, &initial_dir, default_file.as_deref()) {
                APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.start_replay_probe_with_file(ui, replay);
                        }
                    }
                });
            }
        }
        DeferredModal::ConfirmPlayWithConflicts { prompt } => {
            if show_msg(ui.hwnd, "Active WormKit Conflicts", &prompt, MB_YESNO | MB_ICONWARNING)
                == IDYES
            {
                let next = APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            return st.prepare_play_wa(ui, true);
                        }
                    }
                    DeferredModal::None
                });
                run_deferred_modal(ui, next);
            }
        }
        DeferredModal::ConfirmImportRegistry => {
            let exists = APP.with(|cell| {
                cell.try_borrow()
                    .ok()
                    .and_then(|b| b.as_ref().map(|st| st.wa_dir.join("WA.ini").is_file()))
                    .unwrap_or(false)
            });
            let prompt = "WA.ini already exists. Overwrite it with your Worms Armageddon Registry settings?";
            let ok = if exists {
                show_msg(ui.hwnd, "Overwrite WA.ini?", prompt, MB_YESNO | MB_ICONQUESTION) == IDYES
            } else {
                true
            };
            if ok {
                let res = APP.with(|cell| {
                    let Ok(mut b) = cell.try_borrow_mut() else {
                        return Err("UI busy".to_string());
                    };
                    let Some(st) = b.as_mut() else {
                        return Err("App state unavailable".to_string());
                    };
                    let prof = st.cfg.active_profile.clone();
                    let msg = import_registry_to_wa_ini(&st.wa_dir, &prof)?;
                    st.cfg.private_cfg_enabled = true;
                    let _ = st.cfg.save(&st.wa_dir);
                    st.refresh_modules_listview(ui);
                    if st
                        .cfg_selected_mod
                        .as_deref()
                        .map(is_builtin_private_cfg)
                        .unwrap_or(false)
                    {
                        st.load_config_for_module(ui, BUILTIN_PRIVATE_CFG_DLL);
                    }
                    st.refresh_wk_status_label(ui);
                    set_status(ui, &msg);
                    Ok(msg)
                });
                if let Err(e) = res {
                    show_msg(ui.hwnd, "Import Failed", &e, MB_OK | MB_ICONERROR);
                }
            }
        }
        DeferredModal::ConfirmExternalIniConflict { from_save } => {
            let active_path = APP.with(|cell| {
                cell.try_borrow()
                    .ok()
                    .and_then(|b| b.as_ref().and_then(|st| st.cfg_active_file.clone()))
            });
            let Some(path) = active_path else {
                return;
            };
            let disp = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config file");
            let body = if from_save {
                format!(
                    "{} was modified externally on disk since it was loaded.\n\nYes = Keep your editor changes (overwrite disk)\nNo = Reload from disk (discard editor changes)\nCancel = Keep editing without saving",
                    disp
                )
            } else {
                format!(
                    "{} was modified externally on disk, and you have unsaved edits in the editor.\n\nYes = Keep your editor changes (overwrite disk now)\nNo = Reload from disk (discard editor changes)\nCancel = Decide later",
                    disp
                )
            };
            let ans = show_msg(
                ui.hwnd,
                "File Changed on Disk",
                &body,
                MB_YESNOCANCEL | MB_ICONWARNING,
            );
            if ans == IDYES {
                let follow = APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            return st.save_active_ini_now(ui);
                        }
                    }
                    DeferredModal::None
                });
                run_deferred_modal(ui, follow);
            } else if ans == IDNO {
                let err = APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.load_ini_file_ex(ui, path.clone(), true);
                            let err = st.sync_private_cfg_after_reload(ui);
                            set_status(ui, &format!("Reloaded {} from disk.", disp));
                            return err;
                        }
                    }
                    None
                });
                if let Some(e) = err {
                    show_msg(ui.hwnd, "wkExPrivateCfg Error", &e, MB_OK | MB_ICONERROR);
                }
            }
        }
        DeferredModal::CaptureRemapKey { is_source } => {
            let prompt = if is_source {
                "Press the PHYSICAL key you want to remap...\n(Press Escape to cancel)"
            } else {
                "Press the TARGET key WA should receive...\n(Press Escape to cancel)"
            };
            if let Some(vk) = capture_key_modal(ui.hwnd, prompt) {
                APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            if is_source {
                                st.remap_src_vk = vk;
                            } else {
                                st.remap_dst_vk = vk;
                            }
                            st.refresh_remap_listview(ui, true);
                        }
                    }
                });
            }
        }
    }
}

// ---------- Main Window Proc ----------

unsafe extern "system" fn main_wndproc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let dpi = query_system_dpi(hwnd);
            let s = |px: i32| scale_px(dpi, px);
            let font = create_ui_font();
            let wa_dir = INITIAL_WA_DIR
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .or_else(detect_wa_dir)
                .unwrap_or_else(|| {
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                });

            let h_edit_dir = create_ctrl(
                "EDIT",
                &wa_dir.to_string_lossy(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_READONLY,
                WS_EX_CLIENTEDGE,
                0,
                0,
                100,
                24,
                hwnd,
                ID_EDIT_WA_DIR,
                font,
            );
            let h_chk_wormkit = create_ctrl(
                "BUTTON",
                "Enable WormKit",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                0,
                0,
                112,
                20,
                hwnd,
                ID_CHK_WORMKIT,
                font,
            );
            SendMessageW(h_chk_wormkit, BM_SETCHECK, 1, 0);
            let h_btn_browse = create_ctrl(
                "BUTTON",
                "Browse...",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                84,
                24,
                hwnd,
                ID_BTN_BROWSE,
                font,
            );
            let h_combo_prof = create_ctrl(
                "COMBOBOX",
                "",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                0,
                0,
                0,
                180,
                200,
                hwnd,
                ID_COMBO_PROFILE,
                font,
            );
            let h_btn_new_prof = create_ctrl(
                "BUTTON",
                "+ Duplicate",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                92,
                24,
                hwnd,
                ID_BTN_NEW_PROFILE,
                font,
            );
            let h_btn_play = create_ctrl(
                "BUTTON",
                "Play WA",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                0,
                0,
                0,
                104,
                26,
                hwnd,
                ID_BTN_PLAY,
                font,
            );
            let h_btn_analyze = create_ctrl(
                "BUTTON",
                "Analyze Conflicts",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                124,
                26,
                hwnd,
                ID_BTN_ANALYZE,
                font,
            );
            let h_btn_deep = create_ctrl(
                "BUTTON",
                "Deep Dev Scan",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                112,
                26,
                hwnd,
                ID_BTN_DEEP_SCAN,
                font,
            );
            let h_btn_simple = create_ctrl(
                "BUTTON",
                "<< Simple View",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                92,
                24,
                hwnd,
                ID_BTN_SIMPLE_VIEW,
                font,
            );

            let h_tab = CreateWindowExW(
                0,
                WC_TABCONTROLW,
                ptr::null(),
                WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_TABSTOP,
                0,
                0,
                100,
                100,
                hwnd,
                ID_TAB_MAIN as _,
                GetModuleHandleW(ptr::null()),
                ptr::null(),
            );
            set_font(h_tab, font);
            for (idx, title) in [
                "Modules",
                "Conflicts & Hooks",
                "Module Settings (.ini)",
                "WA Setup & Options",
            ]
            .iter()
            .enumerate()
            {
                let mut w = to_wide(title);
                let ti = TCITEMW {
                    mask: TCIF_TEXT,
                    dwState: 0,
                    dwStateMask: 0,
                    pszText: w.as_mut_ptr(),
                    cchTextMax: 0,
                    iImage: -1,
                    lParam: 0,
                };
                SendMessageW(h_tab, TCM_INSERTITEMW, idx as WPARAM, &ti as *const _ as LPARAM);
            }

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
                999 as _,
                GetModuleHandleW(ptr::null()),
                ptr::null(),
            );
            set_font(h_status, font);

            // Tab 0 — Modules
            let h_lv_mods = create_listview(hwnd, ID_LV_MODULES, true, font);
            lv_add_col(h_lv_mods, 0, "Module", s(180));
            lv_add_col(h_lv_mods, 1, "#", s(34));
            lv_add_col(h_lv_mods, 2, "Status", s(95));
            lv_add_col(h_lv_mods, 3, "Hooks", s(56));
            lv_add_col(h_lv_mods, 4, "Config (.ini)", s(140));
            lv_add_col(h_lv_mods, 5, "Size", s(64));
            lv_add_col(h_lv_mods, 6, "Info", s(270));

            let h_btn_en_all = create_ctrl(
                "BUTTON",
                "Enable All",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                96,
                26,
                hwnd,
                ID_BTN_ENABLE_ALL,
                font,
            );
            let h_btn_dis_conf = create_ctrl(
                "BUTTON",
                "Disable Conflicting",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                134,
                26,
                hwnd,
                ID_BTN_DISABLE_CONFLICTS,
                font,
            );
            let h_btn_cfg_sel = create_ctrl(
                "BUTTON",
                "Configure Selected",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                120,
                26,
                hwnd,
                ID_BTN_CONFIG_SELECTED,
                font,
            );
            let h_btn_move_up = create_ctrl(
                "BUTTON",
                "Move Up",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                74,
                26,
                hwnd,
                ID_BTN_MOVE_UP,
                font,
            );
            let h_btn_move_down = create_ctrl(
                "BUTTON",
                "Move Down",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                86,
                26,
                hwnd,
                ID_BTN_MOVE_DOWN,
                font,
            );
            let h_btn_reset_order = create_ctrl(
                "BUTTON",
                "Reset Order",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                90,
                26,
                hwnd,
                ID_BTN_RESET_ORDER,
                font,
            );
            EnableWindow(h_btn_move_up, 0);
            EnableWindow(h_btn_move_down, 0);
            EnableWindow(h_btn_reset_order, 0);
            let h_btn_refresh = create_ctrl(
                "BUTTON",
                "Refresh",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                90,
                26,
                hwnd,
                ID_BTN_REFRESH,
                font,
            );

            // Tab 1 — Conflicts & Hooks
            let h_lv_findings = create_listview(hwnd, ID_LV_FINDINGS, false, font);
            lv_add_col(h_lv_findings, 0, "Severity", s(85));
            lv_add_col(h_lv_findings, 1, "Category", s(160));
            lv_add_col(h_lv_findings, 2, "Modules", s(180));
            lv_add_col(h_lv_findings, 3, "Summary", s(230));
            lv_add_col(h_lv_findings, 4, "Details", s(320));

            let h_btn_autofix = create_ctrl(
                "BUTTON",
                "Auto-Fix Conflicts",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                138,
                26,
                hwnd,
                ID_BTN_AUTOFIX,
                font,
            );
            let h_btn_replay_test = create_ctrl(
                "BUTTON",
                "Test Replay Hooks",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                148,
                26,
                hwnd,
                ID_BTN_REPLAY_TEST,
                font,
            );
            let h_btn_copy_md = create_ctrl(
                "BUTTON",
                "Copy Markdown Report",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                152,
                26,
                hwnd,
                ID_BTN_COPY_MD,
                font,
            );
            let h_btn_export_json = create_ctrl(
                "BUTTON",
                "Save JSON Report",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                125,
                26,
                hwnd,
                ID_BTN_EXPORT_JSON,
                font,
            );

            let h_lv_hooks = create_listview(hwnd, ID_LV_HOOKS, false, font);
            lv_add_col(h_lv_hooks, 0, "Module", s(150));
            lv_add_col(h_lv_hooks, 1, "Target + RVA", s(155));
            lv_add_col(h_lv_hooks, 2, "Len", s(45));
            lv_add_col(h_lv_hooks, 3, "Kind", s(120));
            lv_add_col(h_lv_hooks, 4, "Original -> Patched", s(220));
            lv_add_col(h_lv_hooks, 5, "Notes", s(180));

            // Tab 2 — Module Settings (.ini & RemapKeys)
            let h_combo_cfg_mod = create_ctrl(
                "COMBOBOX",
                "",
                WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                0,
                0,
                0,
                200,
                200,
                hwnd,
                ID_COMBO_CFG_MOD,
                font,
            );
            let h_combo_cfg_file = create_ctrl(
                "COMBOBOX",
                "",
                WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
                0,
                0,
                0,
                240,
                200,
                hwnd,
                ID_COMBO_CFG_FILE,
                font,
            );
            let h_btn_toggle_raw = create_ctrl(
                "BUTTON",
                "Raw INI View",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                90,
                24,
                hwnd,
                ID_BTN_TOGGLE_RAW,
                font,
            );
            let h_btn_notepad = create_ctrl(
                "BUTTON",
                "Open Notepad",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                96,
                24,
                hwnd,
                ID_BTN_OPEN_NOTEPAD,
                font,
            );
            let h_btn_save_ini = create_ctrl(
                "BUTTON",
                "Save File",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                84,
                24,
                hwnd,
                ID_BTN_SAVE_INI,
                font,
            );
            let h_lbl_hint = create_ctrl(
                "STATIC",
                "",
                WS_CHILD,
                0,
                0,
                0,
                400,
                20,
                hwnd,
                ID_LBL_SCHEMA_HINT,
                font,
            );

            let h_lv_ini = create_listview(hwnd, ID_LV_INI, false, font);
            lv_add_col(h_lv_ini, 0, "Section", s(130));
            lv_add_col(h_lv_ini, 1, "Key", s(180));
            lv_add_col(h_lv_ini, 2, "Value", s(160));
            lv_add_col(h_lv_ini, 3, "Description", s(340));

            let h_edit_sec = create_ctrl(
                "EDIT",
                "Settings",
                WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL,
                WS_EX_CLIENTEDGE,
                0,
                0,
                120,
                24,
                hwnd,
                ID_EDIT_INI_SEC,
                font,
            );
            let h_edit_key = create_ctrl(
                "EDIT",
                "",
                WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL,
                WS_EX_CLIENTEDGE,
                0,
                0,
                120,
                24,
                hwnd,
                ID_EDIT_INI_KEY,
                font,
            );
            let h_edit_val = create_ctrl(
                "EDIT",
                "",
                WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL,
                WS_EX_CLIENTEDGE,
                0,
                0,
                120,
                24,
                hwnd,
                ID_EDIT_INI_VAL,
                font,
            );
            let h_btn_toggle_bool = create_ctrl(
                "BUTTON",
                "Toggle 0/1",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                76,
                24,
                hwnd,
                ID_BTN_INI_TOGGLE_BOOL,
                font,
            );
            let h_btn_ini_apply = create_ctrl(
                "BUTTON",
                "Apply",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                70,
                24,
                hwnd,
                ID_BTN_INI_APPLY,
                font,
            );
            let h_btn_ini_del = create_ctrl(
                "BUTTON",
                "Delete",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                72,
                24,
                hwnd,
                ID_BTN_INI_DELETE,
                font,
            );

            // RemapKeys rich controls
            let h_lv_remap = create_listview(hwnd, ID_LV_REMAP, false, font);
            lv_add_col(h_lv_remap, 0, "Section", s(120));
            lv_add_col(h_lv_remap, 1, "Physical Key Pressed (Source)", s(320));
            lv_add_col(h_lv_remap, 2, "Remapped Key Sent to WA (Target)", s(320));
            let h_btn_cap_src = create_ctrl(
                "BUTTON",
                "Source: A (Click to Capture)",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                200,
                26,
                hwnd,
                ID_BTN_CAP_SRC,
                font,
            );
            let h_btn_cap_dst = create_ctrl(
                "BUTTON",
                "Target: Space (Click to Capture)",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                200,
                26,
                hwnd,
                ID_BTN_CAP_DST,
                font,
            );
            let h_btn_remap_add = create_ctrl(
                "BUTTON",
                "Add / Update",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                110,
                26,
                hwnd,
                ID_BTN_REMAP_ADD,
                font,
            );
            let h_btn_remap_del = create_ctrl(
                "BUTTON",
                "Remove",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                94,
                26,
                hwnd,
                ID_BTN_REMAP_DEL,
                font,
            );

            // Tab 3 — WA Setup & Options
            let h_lbl_wk_status = create_ctrl(
                "STATIC",
                "",
                WS_CHILD,
                0,
                0,
                0,
                400,
                24,
                hwnd,
                ID_LBL_WK_STATUS,
                font,
            );
            let h_btn_fix_wk = create_ctrl(
                "BUTTON",
                "Fix LoadWormKitModules=1",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                180,
                26,
                hwnd,
                ID_BTN_FIX_WK,
                font,
            );
            let h_lbl_backend_hdr = create_ctrl(
                "STATIC",
                "Launch Backend:",
                WS_CHILD,
                0,
                0,
                0,
                400,
                20,
                hwnd,
                599,
                font,
            );
            let h_sep_backend = create_ctrl(
                "STATIC",
                "",
                WS_CHILD | SS_ETCHEDHORZ,
                0,
                0,
                0,
                400,
                2,
                hwnd,
                597,
                font,
            );
            let h_radio_staging = create_ctrl(
                "BUTTON",
                "Standard Safe Staging (Moves disabled DLLs to WormKit_Disabled\\ - Zero Injection, AV-Friendly)",
                WS_CHILD | WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_RADIO_STAGING,
                font,
            );
            let h_radio_filter = create_ctrl(
                "BUTTON",
                "In-Memory Filter (Hides disabled DLLs in memory - No disk moves, works in read-only Program Files)",
                WS_CHILD | WS_TABSTOP | BS_AUTORADIOBUTTON,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_RADIO_FILTER,
                font,
            );
            let h_chk_auto_wk = create_ctrl(
                "BUTTON",
                "Automatically ensure LoadWormKitModules=1 in Registry & WA.ini before launching WA",
                WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_CHK_AUTO_WK,
                font,
            );
            let h_chk_wb_dx9 = create_ctrl(
                "BUTTON",
                "Enforce Direct3D 9 (Shader) renderer (Renderer=4) when launching WormBench (wkLua.dll)",
                WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_CHK_WB_DX9,
                font,
            );
            let h_chk_stale_wb = create_ctrl(
                "BUTTON",
                "Automatically move aside stale WormBench\\bin\\20261127-v1.0.0\\wkLua.dll (hotfix compatibility)",
                WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_CHK_STALE_WB,
                font,
            );
            let h_chk_watchdog = create_ctrl(
                "BUTTON",
                "Enable passive live-session Watchdog log (captures late/in-match hooks to .wkmanager\\last_session.jsonl)",
                WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_CHK_WATCHDOG,
                font,
            );
            let h_chk_replay_ff = create_ctrl(
                "BUTTON",
                "Fast-Forward Replay Hook Test (/playat ... 999 with 15s window; uncheck for headless /getlog)",
                WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
                0,
                0,
                0,
                400,
                22,
                hwnd,
                ID_CHK_REPLAY_FF,
                font,
            );
            let h_btn_import_reg = create_ctrl(
                "BUTTON",
                "Import Reg...",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                104,
                24,
                hwnd,
                ID_BTN_IMPORT_REG,
                font,
            );
            let h_lbl_args = create_ctrl(
                "STATIC",
                "Extra WA.exe Arguments:",
                WS_CHILD,
                0,
                0,
                0,
                170,
                22,
                hwnd,
                598,
                font,
            );
            let h_edit_args = create_ctrl(
                "EDIT",
                "",
                WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL,
                WS_EX_CLIENTEDGE,
                0,
                0,
                300,
                24,
                hwnd,
                ID_EDIT_EXTRA_ARGS,
                font,
            );
            let h_btn_clear_cache = create_ctrl(
                "BUTTON",
                "Clear Diagnosis Cache",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                160,
                28,
                hwnd,
                ID_BTN_CLEAR_CACHE,
                font,
            );
            let h_btn_save_opts = create_ctrl(
                "BUTTON",
                "Save Options",
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                0,
                0,
                0,
                130,
                28,
                hwnd,
                ID_BTN_SAVE_OPTS,
                font,
            );

            let ui = UiHandles {
                hwnd,
                dpi,
                font,
                h_edit_dir,
                h_chk_wormkit,
                h_btn_browse,
                h_combo_prof,
                h_btn_new_prof,
                h_btn_play,
                h_btn_analyze,
                h_btn_deep,
                h_btn_simple,
                h_tab,
                h_status,
                h_lv_mods,
                h_btn_en_all,
                h_btn_dis_conf,
                h_btn_cfg_sel,
                h_btn_move_up,
                h_btn_move_down,
                h_btn_reset_order,
                h_btn_refresh,
                h_lv_findings,
                h_lv_hooks,
                h_btn_autofix,
                h_btn_copy_md,
                h_btn_export_json,
                h_btn_replay_test,
                h_combo_cfg_mod,
                h_combo_cfg_file,
                h_btn_notepad,
                h_btn_save_ini,
                h_btn_toggle_raw,
                h_lbl_hint,
                h_lv_ini,
                h_edit_sec,
                h_edit_key,
                h_edit_val,
                h_btn_toggle_bool,
                h_btn_ini_apply,
                h_btn_ini_del,
                h_lv_remap,
                h_btn_cap_src,
                h_btn_cap_dst,
                h_btn_remap_add,
                h_btn_remap_del,
                h_lbl_wk_status,
                h_btn_fix_wk,
                h_lbl_backend_hdr,
                h_sep_backend,
                h_radio_staging,
                h_radio_filter,
                h_chk_auto_wk,
                h_chk_wb_dx9,
                h_chk_stale_wb,
                h_chk_watchdog,
                h_chk_replay_ff,
                h_btn_import_reg,
                h_lbl_args,
                h_edit_args,
                h_btn_clear_cache,
                h_btn_save_opts,
            };

            let mut data = AppData {
                wa_dir: wa_dir.clone(),
                cfg: ManagerConfig::default(),
                modules: Vec::new(),
                analysis: AnalysisResult::default(),
                findings_sort: (0, false),
                hooks_sort: None,
                probe_running: false,
                active_tab: 0,
                cfg_selected_mod: None,
                cfg_files_for_mod: Vec::new(),
                cfg_active_file: None,
                cfg_doc: IniDocument::new(),
                cfg_dirty: false,
                cfg_disk_snapshot: None,
                cfg_external_prompted_snapshot: None,
                cfg_force_raw: false,
                remap_src_vk: b'A' as u16,
                remap_dst_vk: 0x20,
                remap_bindings: Vec::new(),
            };

            UI.set(Some(ui));
            data.reload_wa_dir(&ui, wa_dir);
            data.switch_tab(&ui, 0);
            ui.layout();
            APP.with(|cell| *cell.borrow_mut() = Some(data));
            0
        }

        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            // Paint tab-page labels, checkboxes, and radio buttons with an opaque background
            // matching the comctl32 v6 TabControl interior so previous windows never bleed through!
            let hdc = wp as HDC;
            SetBkColor(hdc, GetSysColor(COLOR_WINDOW));
            GetSysColorBrush(COLOR_WINDOW) as LRESULT
        }

        WM_SIZE => {
            if let Some(ui) = UI.get() {
                ui.layout();
            }
            0
        }

        WM_APP_PROBE_STATUS => {
            if let Some(ui) = UI.get() {
                if let Ok(mut slot) = PROBE_STATUS_MSG.lock() {
                    if let Some(msg) = slot.take() {
                        set_status(&ui, &msg);
                    }
                }
            }
            0
        }

        WM_APP_PROBE_DONE => {
            let Some(ui) = UI.get() else {
                return 0;
            };
            // Check if APP is currently borrowed BEFORE taking the result from PROBE_DONE_RESULT;
            // if busy (e.g. inside a modal loop), re-post WM_APP_PROBE_DONE so we never lose it!
            let can_borrow = APP.with(|cell| cell.try_borrow_mut().is_ok());
            if !can_borrow {
                PostMessageW(ui.hwnd, WM_APP_PROBE_DONE, 0, 0);
                return 0;
            }
            let modal = if let Ok(mut slot) = PROBE_DONE_RESULT.lock() {
                if let Some(res) = slot.take() {
                    APP.with(|cell| {
                        let Ok(mut b) = cell.try_borrow_mut() else {
                            return DeferredModal::None;
                        };
                        let Some(st) = b.as_mut() else {
                            return DeferredModal::None;
                        };
                        st.probe_running = false;
                        EnableWindow(ui.h_btn_analyze, 1);
                        EnableWindow(ui.h_btn_deep, 1);
                        EnableWindow(ui.h_btn_replay_test, 1);
                        EnableWindow(ui.h_btn_play, 1);
                        match res {
                            Ok((analysis, label)) => {
                                let conflicts = analysis
                                    .findings
                                    .iter()
                                    .filter(|f| f.severity >= ConflictSeverity::HardConflict)
                                    .count();
                                let warnings = analysis
                                    .findings
                                    .iter()
                                    .filter(|f| f.severity == ConflictSeverity::Warning)
                                    .count();
                                let (mods_loaded, patches_n, iat_n, wnd_n, end_reason, dur_ms) =
                                    analysis
                                        .combined_report
                                        .as_ref()
                                        .map(|r| {
                                            (
                                                r.loaded_modules.len(),
                                                r.patches.len(),
                                                r.iat_hooks.len(),
                                                r.wndproc_hooks.len(),
                                                r.frontend_trigger
                                                    .clone()
                                                    .unwrap_or_else(|| "Completed".into()),
                                                r.duration_ms,
                                            )
                                        })
                                        .unwrap_or((0, 0, 0, 0, "None".into(), 0));
                                let hooks = patches_n + iat_n + wnd_n;
                                let is_replay = label.starts_with("In-Game Replay Test");
                                st.analysis = analysis;
                                let mut rt_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
                                if let Some(rep) = &st.analysis.combined_report {
                                    for c in &rep.config_accesses {
                                        rt_map
                                            .entry(c.owner_module.to_ascii_lowercase())
                                            .or_default()
                                            .push(c.target.clone());
                                    }
                                }
                                for m in &mut st.modules {
                                    if let Some(rt) = rt_map.get(&m.disc.name.to_ascii_lowercase())
                                    {
                                        m.configs = discover_module_configs(
                                            &st.wa_dir,
                                            &m.disc.name,
                                            &m.pe,
                                            rt,
                                        );
                                    }
                                }
                                st.refresh_modules_listview(&ui);
                                st.refresh_conflicts_tab(&ui);
                                set_status(
                                    &ui,
                                    &format!(
                                        "{} complete ({:.1}s, {}) - {} module(s), {} hook(s), {} conflict(s), {} warning(s).",
                                        label,
                                        dur_ms as f64 / 1000.0,
                                        end_reason,
                                        mods_loaded,
                                        hooks,
                                        conflicts,
                                        warnings
                                    ),
                                );
                                if conflicts > 0 || warnings > 0 || is_replay {
                                    SendMessageW(ui.h_tab, TCM_SETCURSEL, 1, 0);
                                    st.switch_tab(&ui, 1);
                                }
                                if is_replay {
                                    DeferredModal::Message {
                                        title: "In-Game Replay Hook Test Complete".into(),
                                        body: format!(
                                            "{}\nStop reason: {} ({:.1}s)\n\n\
                                             Modules loaded: {}\n\
                                             Captured hooks: {} code/data patches, {} IAT, {} WndProc\n\
                                             Hard conflicts: {}\n\
                                             Shared-hook warnings: {}\n\n\
                                             Full hook details are now shown in the Conflicts & Hooks tab.",
                                            label,
                                            end_reason,
                                            dur_ms as f64 / 1000.0,
                                            mods_loaded,
                                            patches_n,
                                            iat_n,
                                            wnd_n,
                                            conflicts,
                                            warnings
                                        ),
                                        flags: MB_OK
                                            | if conflicts > 0 {
                                                MB_ICONWARNING
                                            } else {
                                                MB_ICONINFORMATION
                                            },
                                    }
                                } else {
                                    DeferredModal::None
                                }
                            }
                            Err(e) => {
                                set_status(&ui, &format!("Probe failed: {}", e));
                                DeferredModal::Message {
                                    title: "Probe Error".into(),
                                    body: e,
                                    flags: MB_OK | MB_ICONERROR,
                                }
                            }
                        }
                    })
                } else {
                    DeferredModal::None
                }
            } else {
                DeferredModal::None
            };
            run_deferred_modal(&ui, modal);
            0
        }

        WM_NOTIFY => {
            let Some(ui) = UI.get() else {
                return 0;
            };
            let hdr = &*(lp as *const NMHDR);
            if hdr.idFrom == ID_TAB_MAIN as usize && hdr.code == TCN_SELCHANGE {
                let sel = SendMessageW(ui.h_tab, TCM_GETCURSEL, 0, 0) as usize;
                APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.switch_tab(&ui, sel);
                        }
                    }
                });
            } else if hdr.idFrom == ID_LV_MODULES as usize && hdr.code == LVN_ITEMCHANGED {
                // Fast atomic check BEFORE touching APP — prevents any re-entrant borrow during refresh!
                if SUPPRESS_LV_NOTIFY.load(Ordering::SeqCst) {
                    return 0;
                }
                let nmlv = &*(lp as *const NMLISTVIEW);
                if ((nmlv.uChanged & LVIF_STATE) != 0)
                    && ((nmlv.uNewState ^ nmlv.uOldState) & 0xF000) != 0
                    && nmlv.iItem >= 0
                {
                    let modal = APP.with(|cell| {
                        let Ok(mut b) = cell.try_borrow_mut() else {
                            return DeferredModal::None;
                        };
                        let Some(st) = b.as_mut() else {
                            return DeferredModal::None;
                        };
                        let idx = nmlv.iItem as usize;
                        if let Some(row) = st.modules.get(idx) {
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
                                        st.refresh_modules_listview(&ui);
                                        st.refresh_wk_status_label(&ui);
                                        set_status(&ui, &msg);
                                        return DeferredModal::None;
                                    }
                                    Err(e) => {
                                        st.refresh_modules_listview(&ui);
                                        return DeferredModal::Message {
                                            title: "wkExPrivateCfg Error".into(),
                                            body: e,
                                            flags: MB_OK | MB_ICONERROR,
                                        };
                                    }
                                }
                            }
                            st.cfg.set_module_enabled(&name, checked);
                            let _ = st.cfg.save(&st.wa_dir);
                            let enabled: Vec<String> = st
                                .modules
                                .iter()
                                .filter(|m| {
                                    !is_builtin_private_cfg(&m.disc.name)
                                        && st.cfg.is_module_enabled(&m.disc.name)
                                })
                                .map(|m| m.disc.name.clone())
                                .collect();
                            let rules = load_rules(&st.wa_dir);
                            let wa_ver = detect_wa_version(&st.wa_dir);
                            st.analysis = analyze_with_version(&enabled, wa_ver, &rules, None, &[]);
                            append_wormkitds_finding(&mut st.analysis, detect_wormkitds(&st.wa_dir), wa_ver);
                            st.refresh_conflicts_tab(&ui);
                            set_status(
                                &ui,
                                &format!(
                                    "{} {} (click Analyze Conflicts to re-probe)",
                                    if checked { "Enabled" } else { "Disabled" },
                                    name
                                ),
                            );
                        }
                        DeferredModal::None
                    });
                    run_deferred_modal(&ui, modal);
                } else if (nmlv.uChanged & LVIF_STATE) != 0
                    && ((nmlv.uNewState ^ nmlv.uOldState) & LVIS_SELECTED) != 0
                {
                    APP.with(|cell| {
                        if let Ok(b) = cell.try_borrow() {
                            if let Some(st) = b.as_ref() {
                                st.update_order_buttons(&ui);
                            }
                        }
                    });
                }
            } else if hdr.idFrom == ID_LV_INI as usize && hdr.code == LVN_ITEMCHANGED {
                if SUPPRESS_LV_NOTIFY.load(Ordering::SeqCst) {
                    return 0;
                }
                let nmlv = &*(lp as *const NMLISTVIEW);
                if (nmlv.uNewState & 0x0002) != 0 && nmlv.iItem >= 0 {
                    APP.with(|cell| {
                        if let Ok(b) = cell.try_borrow() {
                            if let Some(st) = b.as_ref() {
                                let entries = st.cfg_doc.entries();
                                if let Some((sec, key, val)) = entries.get(nmlv.iItem as usize) {
                                    set_window_text(ui.h_edit_sec, sec);
                                    set_window_text(ui.h_edit_key, key);
                                    set_window_text(ui.h_edit_val, val);
                                }
                            }
                        }
                    });
                }
            } else if hdr.idFrom == ID_LV_FINDINGS as usize && hdr.code == LVN_COLUMNCLICK {
                let col = (&*(lp as *const NMLISTVIEW)).iSubItem.max(0) as usize;
                APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            if st.findings_sort.0 == col {
                                st.findings_sort.1 = !st.findings_sort.1;
                            } else {
                                // Severity defaults to worst-first (desc); text columns default A->Z (asc)
                                st.findings_sort = (col, col != 0);
                            }
                            st.refresh_conflicts_tab(&ui);
                        }
                    }
                });
            } else if hdr.idFrom == ID_LV_HOOKS as usize && hdr.code == LVN_COLUMNCLICK {
                let col = (&*(lp as *const NMLISTVIEW)).iSubItem.max(0) as usize;
                APP.with(|cell| {
                    if let Ok(mut b) = cell.try_borrow_mut() {
                        if let Some(st) = b.as_mut() {
                            st.hooks_sort = match st.hooks_sort {
                                Some((c, asc)) if c == col => Some((col, !asc)),
                                _ => Some((col, true)),
                            };
                            st.refresh_conflicts_tab(&ui);
                        }
                    }
                });
            }
            0
        }

        WM_COMMAND => {
            let Some(ui) = UI.get() else {
                return 0;
            };
            let id = (wp & 0xFFFF) as isize;
            let code = ((wp >> 16) & 0xFFFF) as u32;

            let mut switch_simple_dir: Option<PathBuf> = None;
            let modal = APP.with(|cell| {
                let Ok(mut borrow) = cell.try_borrow_mut() else {
                    return DeferredModal::None;
                };
                let Some(st) = borrow.as_mut() else {
                    return DeferredModal::None;
                };
                match id {
                    ID_BTN_SIMPLE_VIEW => {
                        st.cfg.ui_mode = UiMode::Simple;
                        let _ = st.cfg.save(&st.wa_dir);
                        switch_simple_dir = Some(st.wa_dir.clone());
                        DeferredModal::None
                    }
                    ID_BTN_BROWSE => DeferredModal::BrowseFolder,
                    ID_CHK_WORMKIT => {
                        let enabled = SendMessageW(ui.h_chk_wormkit, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.wormkit_enabled = enabled;
                        let _ = st.cfg.save(&st.wa_dir);
                        let _ = write_hkcu_load_wormkit(enabled);
                        let _ = ensure_wa_ini_load_wormkit(&st.wa_dir, enabled);
                        st.refresh_wk_status_label(&ui);
                        if enabled {
                            set_status(&ui, "WormKit ENABLED (LoadWormKitModules=1 in Registry & WA.ini)");
                        } else {
                            set_status(&ui, "WormKit DISABLED (LoadWormKitModules=0; WA will launch with /nowk)");
                        }
                        DeferredModal::None
                    }
                    ID_BTN_IMPORT_REG => DeferredModal::ConfirmImportRegistry,
                    ID_COMBO_PROFILE if code == CBN_SELCHANGE => {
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
                            st.sync_options_tab(&ui);
                            st.rescan_modules_and_cache(&ui);
                        }
                        DeferredModal::None
                    }
                    ID_BTN_NEW_PROFILE => {
                        let n = st.cfg.profiles.len() + 1;
                        let name = format!("Custom {}", n);
                        let old_prof = st.cfg.active_profile.clone();
                        let cur = st.cfg.current_profile().clone();
                        if st.cfg.private_cfg_enabled {
                            if let Err(e) = switch_private_cfg_profile(
                                &st.wa_dir,
                                &old_prof,
                                &name,
                                st.cfg.wormkit_enabled,
                            ) {
                                set_status(&ui, &format!("WA.ini profile copy failed: {}", e));
                            }
                        }
                        st.cfg.profiles.push(Profile {
                            name: name.clone(),
                            disabled_modules: cur.disabled_modules,
                            load_order: cur.load_order,
                            extra_args: cur.extra_args,
                        });
                        st.cfg.active_profile = name;
                        let _ = st.cfg.save(&st.wa_dir);
                        st.populate_profiles_combo(&ui);
                        st.rescan_modules_and_cache(&ui);
                        DeferredModal::None
                    }
                    ID_BTN_PLAY => st.prepare_play_wa(&ui, false),
                    ID_BTN_ANALYZE => st.start_probe_async(&ui, false),
                    ID_BTN_DEEP_SCAN => st.start_probe_async(&ui, true),
                    ID_BTN_REPLAY_TEST => st.request_replay_probe(),

                    // Tab 0
                    ID_BTN_ENABLE_ALL => {
                        st.cfg.current_profile_mut().disabled_modules.clear();
                        let _ = st.cfg.save(&st.wa_dir);
                        st.rescan_modules_and_cache(&ui);
                        DeferredModal::None
                    }
                    ID_BTN_DISABLE_CONFLICTS | ID_BTN_AUTOFIX => st.auto_disable_conflicts(&ui),
                    ID_BTN_CONFIG_SELECTED => {
                        if let Some(idx) = lv_selected_row(ui.h_lv_mods) {
                            if let Some(m) = st.modules.get(idx) {
                                let name = m.disc.name.clone();
                                st.load_config_for_module(&ui, &name);
                                SendMessageW(ui.h_tab, TCM_SETCURSEL, 2, 0);
                                st.switch_tab(&ui, 2);
                            }
                        }
                        DeferredModal::None
                    }
                    ID_BTN_MOVE_UP => {
                        st.move_selected_module(&ui, -1);
                        DeferredModal::None
                    }
                    ID_BTN_MOVE_DOWN => {
                        st.move_selected_module(&ui, 1);
                        DeferredModal::None
                    }
                    ID_BTN_RESET_ORDER => {
                        st.reset_order(&ui);
                        DeferredModal::None
                    }
                    ID_BTN_REFRESH => {
                        st.rescan_modules_and_cache(&ui);
                        DeferredModal::None
                    }

                    // Tab 1
                    ID_BTN_COPY_MD => {
                        let md = format_markdown_report(&st.analysis);
                        if copy_text_to_clipboard(ui.hwnd, &md) {
                            set_status(&ui, "Copied Markdown conflict report to clipboard.");
                        }
                        DeferredModal::None
                    }
                    ID_BTN_EXPORT_JSON => {
                        let out = st
                            .wa_dir
                            .join(".wkmanager")
                            .join("conflict_report.json");
                        if let Some(p) = out.parent() {
                            let _ = std::fs::create_dir_all(p);
                        }
                        if let Ok(json) = serde_json::to_string_pretty(&st.analysis) {
                            if std::fs::write(&out, json).is_ok() {
                                set_status(
                                    &ui,
                                    &format!("Saved JSON report to {}", out.display()),
                                );
                                return DeferredModal::Message {
                                    title: "Report Exported".into(),
                                    body: format!("Saved developer report to:\n{}", out.display()),
                                    flags: MB_OK | MB_ICONINFORMATION,
                                };
                            }
                        }
                        DeferredModal::None
                    }

                    // Tab 2
                    ID_COMBO_CFG_MOD if code == CBN_SELCHANGE => {
                        let sel = SendMessageW(ui.h_combo_cfg_mod, CB_GETCURSEL, 0, 0) as usize;
                        if let Some(m) = st.modules.get(sel) {
                            let name = m.disc.name.clone();
                            st.load_config_for_module(&ui, &name);
                        }
                        DeferredModal::None
                    }
                    ID_COMBO_CFG_FILE if code == CBN_SELCHANGE => {
                        let sel = SendMessageW(ui.h_combo_cfg_file, CB_GETCURSEL, 0, 0) as usize;
                        if let Some(p) = st.cfg_files_for_mod.get(sel).cloned() {
                            st.load_ini_file(&ui, p);
                        }
                        DeferredModal::None
                    }
                    ID_BTN_TOGGLE_RAW => {
                        st.cfg_force_raw = !st.cfg_force_raw;
                        st.update_settings_editor_visibility(&ui);
                        DeferredModal::None
                    }
                    ID_BTN_OPEN_NOTEPAD => {
                        if let Some(path) = st.cfg_active_file.clone() {
                            if !path.is_file() && st.cfg_doc.save(&path).is_ok() {
                                st.cfg_disk_snapshot = read_disk_snapshot(&path);
                                st.cfg_dirty = false;
                                st.cfg_external_prompted_snapshot = None;
                            }
                            let verb = to_wide("open");
                            let exe = to_wide("notepad.exe");
                            let arg = to_wide(&format!("\"{}\"", path.display()));
                            ShellExecuteW(
                                ui.hwnd,
                                verb.as_ptr(),
                                exe.as_ptr(),
                                arg.as_ptr(),
                                ptr::null(),
                                SW_SHOW,
                            );
                        }
                        DeferredModal::None
                    }
                    ID_BTN_SAVE_INI => {
                        if let Some(path) = st.cfg_active_file.clone() {
                            let current_disk = read_disk_snapshot(&path);
                            if current_disk != st.cfg_disk_snapshot {
                                st.cfg_external_prompted_snapshot = Some(current_disk);
                                DeferredModal::ConfirmExternalIniConflict { from_save: true }
                            } else {
                                st.save_active_ini_now(&ui)
                            }
                        } else {
                            DeferredModal::None
                        }
                    }
                    ID_BTN_INI_TOGGLE_BOOL => {
                        let cur = get_window_text(ui.h_edit_val);
                        let next = match cur.trim().to_ascii_lowercase().as_str() {
                            "1" | "true" | "yes" => "0",
                            _ => "1",
                        };
                        set_window_text(ui.h_edit_val, next);
                        DeferredModal::None
                    }
                    ID_BTN_INI_APPLY => {
                        let sec = get_window_text(ui.h_edit_sec);
                        let key = get_window_text(ui.h_edit_key);
                        let val = get_window_text(ui.h_edit_val);
                        if !key.trim().is_empty() {
                            st.cfg_doc.set(sec.trim(), key.trim(), val.trim());
                            st.cfg_dirty = true;
                            st.refresh_ini_listview(&ui, true);
                            st.refresh_remap_listview(&ui, true);
                            set_status(&ui, "Updated entry (click Save File to write to disk).");
                        }
                        DeferredModal::None
                    }
                    ID_BTN_INI_DELETE => {
                        let sec = get_window_text(ui.h_edit_sec);
                        let key = get_window_text(ui.h_edit_key);
                        if !key.trim().is_empty() && st.cfg_doc.remove(sec.trim(), key.trim()) {
                            st.cfg_dirty = true;
                            st.refresh_ini_listview(&ui, true);
                            st.refresh_remap_listview(&ui, true);
                            set_status(&ui, "Removed entry (click Save File to write to disk).");
                        }
                        DeferredModal::None
                    }
                    ID_BTN_CAP_SRC => DeferredModal::CaptureRemapKey { is_source: true },
                    ID_BTN_CAP_DST => DeferredModal::CaptureRemapKey { is_source: false },
                    ID_BTN_REMAP_ADD => {
                        let binding = RemapBinding {
                            section: "Remap".into(),
                            source_vk: st.remap_src_vk,
                            target_vk: st.remap_dst_vk,
                        };
                        write_remap_binding(&mut st.cfg_doc, &binding);
                        st.cfg_dirty = true;
                        st.refresh_remap_listview(&ui, true);
                        st.refresh_ini_listview(&ui, true);
                        set_status(
                            &ui,
                            &format!(
                                "Mapped {} -> {} (click Save File to write wkRemapKeys.ini)",
                                vk_name(binding.source_vk),
                                vk_name(binding.target_vk)
                            ),
                        );
                        DeferredModal::None
                    }
                    ID_BTN_REMAP_DEL => {
                        if let Some(idx) = lv_selected_row(ui.h_lv_remap) {
                            if let Some(b) = st.remap_bindings.get(idx).cloned() {
                                remove_remap_binding(&mut st.cfg_doc, &b);
                                st.cfg_dirty = true;
                                st.refresh_remap_listview(&ui, true);
                                st.refresh_ini_listview(&ui, true);
                                set_status(&ui, "Removed key mapping (click Save File to apply).");
                            }
                        }
                        DeferredModal::None
                    }

                    // Tab 3
                    ID_BTN_FIX_WK => {
                        let r1 = write_hkcu_load_wormkit(true);
                        let r2 = ensure_wa_ini_load_wormkit(&st.wa_dir, true);
                        st.cfg.wormkit_enabled = true;
                        let _ = st.cfg.save(&st.wa_dir);
                        SendMessageW(ui.h_chk_wormkit, BM_SETCHECK, 1, 0);
                        st.refresh_wk_status_label(&ui);
                        match (r1, r2) {
                            (Ok(()), Ok(_)) => {
                                set_status(&ui, "LoadWormKitModules=1 enabled in Registry & WA.ini.");
                                DeferredModal::None
                            }
                            (Err(e), _) => DeferredModal::Message {
                                title: "Registry Error".into(),
                                body: e,
                                flags: MB_OK | MB_ICONERROR,
                            },
                            (_, Err(e)) => DeferredModal::Message {
                                title: "WA.ini Error".into(),
                                body: e.to_string(),
                                flags: MB_OK | MB_ICONERROR,
                            },
                        }
                    }
                    ID_BTN_CLEAR_CACHE => {
                        let _ = clear_cache(&st.wa_dir);
                        st.rescan_modules_and_cache(&ui);
                        set_status(&ui, "Cleared diagnosis cache.");
                        DeferredModal::None
                    }
                    ID_BTN_SAVE_OPTS => {
                        let staging = SendMessageW(ui.h_radio_staging, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.launch_backend = if staging {
                            LaunchBackend::StandardStaging
                        } else {
                            LaunchBackend::InMemoryFilter
                        };
                        st.cfg.auto_fix_load_wormkit =
                            SendMessageW(ui.h_chk_auto_wk, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.enforce_wormbench_dx9_shader =
                            SendMessageW(ui.h_chk_wb_dx9, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.disable_stale_wormbench_100 =
                            SendMessageW(ui.h_chk_stale_wb, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.enable_watchdog =
                            SendMessageW(ui.h_chk_watchdog, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.replay_fast_forward =
                            SendMessageW(ui.h_chk_replay_ff, BM_GETCHECK, 0, 0) != 0;
                        st.cfg.current_profile_mut().extra_args =
                            get_window_text(ui.h_edit_args);
                        match st.cfg.save(&st.wa_dir) {
                            Ok(()) => {
                                set_status(&ui, "Saved manager options.");
                                DeferredModal::None
                            }
                            Err(e) => DeferredModal::Message {
                                title: "Save Failed".into(),
                                body: e.to_string(),
                                flags: MB_OK | MB_ICONERROR,
                            },
                        }
                    }
                    _ => DeferredModal::None,
                }
            });

            if let Some(dir) = switch_simple_dir {
                ADV_EXIT.with(|e| *e.borrow_mut() = AdvGuiExit::SwitchToSimple(dir));
                DestroyWindow(hwnd);
                return 0;
            }
            run_deferred_modal(&ui, modal);
            0
        }

        WM_ACTIVATE => {
            if (wp & 0xFFFF) as u32 != WA_INACTIVE {
                if let Some(ui) = UI.get() {
                    let modal = APP.with(|cell| {
                        let Ok(mut b) = cell.try_borrow_mut() else {
                            return DeferredModal::None;
                        };
                        let Some(st) = b.as_mut() else {
                            return DeferredModal::None;
                        };
                        if st.active_tab != 2 {
                            return DeferredModal::None;
                        }
                        let Some(path) = st.cfg_active_file.clone() else {
                            return DeferredModal::None;
                        };
                        let current_disk = read_disk_snapshot(&path);
                        if current_disk == st.cfg_disk_snapshot
                            || st.cfg_external_prompted_snapshot.as_ref() == Some(&current_disk)
                        {
                            return DeferredModal::None;
                        }
                        st.cfg_external_prompted_snapshot = Some(current_disk);
                        if !st.cfg_dirty {
                            let disp = path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("config")
                                .to_string();
                            st.load_ini_file_ex(&ui, path, true);
                            let err = st.sync_private_cfg_after_reload(&ui);
                            set_status(
                                &ui,
                                &format!("Reloaded {} from disk (modified externally).", disp),
                            );
                            if let Some(e) = err {
                                return DeferredModal::Message {
                                    title: "wkExPrivateCfg Error".into(),
                                    body: e,
                                    flags: MB_OK | MB_ICONERROR,
                                };
                            }
                            DeferredModal::None
                        } else {
                            DeferredModal::ConfirmExternalIniConflict { from_save: false }
                        }
                    });
                    run_deferred_modal(&ui, modal);
                }
            }
            0
        }

        WM_DESTROY => {
            if let Some(ui) = UI.take() {
                DeleteObject(ui.font as _);
            }
            APP.with(|cell| {
                let _ = cell.try_borrow_mut().map(|mut b| b.take());
            });
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

pub fn run_gui(initial_dir: Option<PathBuf>) -> AdvGuiExit {
    ADV_EXIT.with(|e| *e.borrow_mut() = AdvGuiExit::Closed);
    // Log unexpected panics instead of silently vanishing
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("WormKit Extreme encountered an internal error:\n{}", info);
        let log_path = std::env::temp_dir().join("WormKitExtreme_crash.log");
        let _ = std::fs::write(&log_path, &msg);
        unsafe {
            show_msg(ptr::null_mut(), "WormKit Extreme Error", &msg, MB_OK | MB_ICONERROR);
        }
    }));

    if let Ok(mut slot) = INITIAL_WA_DIR.lock() {
        *slot = initial_dir;
    }

    unsafe {
        let _ = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: core::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(ptr::null());
        let icon_big = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        ) as HICON;
        let icon_small = LoadImageW(
            hinst,
            1usize as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_SHARED,
        ) as HICON;

        let cls = to_wide("WormKitExtremeMainWnd");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(main_wndproc),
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
        let title = to_wide("WormKit Extreme - Module Manager & Hook Conflict Analyzer");
        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN | WS_BORDER,
            scale_px(dpi, 120),
            scale_px(dpi, 80),
            scale_px(dpi, 960),
            scale_px(dpi, 640),
            ptr::null_mut(),
            ptr::null_mut(),
            hinst,
            ptr::null(),
        );
        if hwnd.is_null() {
            return AdvGuiExit::Closed;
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
    ADV_EXIT.with(|e| e.borrow().clone())
}
