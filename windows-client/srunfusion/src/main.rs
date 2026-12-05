#![deny(unreachable_patterns)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::c_void;

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_WINDOW_CORNER_PREFERENCE,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, GetStockObject, InvalidateRect,
    ScreenToClient, SelectObject, SetBkMode, SetTextColor, UpdateWindow, DT_LEFT, DT_RIGHT,
    DT_SINGLELINE, DT_VCENTER, HDC, PAINTSTRUCT, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::HiDpi::{GetDpiForWindow, SetProcessDpiAwarenessContext};
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, EM_GETPASSWORDCHAR, EM_SETPASSWORDCHAR, ODS_DISABLED, WM_MOUSELEAVE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::Win32::Graphics::Gdi::{GetTextExtentPoint32W, GetDC, ReleaseDC};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateCaret, DestroyCaret, HideCaret, SetCaretPos, ShowCaret,
};
use windows_sys::Win32::Foundation::SIZE;

mod cfg;
mod asset_copies;
mod draw;
mod gfx;
mod render_login;
mod render_surface;
mod fusion_view;
mod viewport;
mod hourly;
mod chart_view;
mod fusion_actions;
mod proxy_lease;
mod vpn_client;
mod vpn_isolation;
mod confirm_view;
mod vpn_check;
mod curl_check;
mod fusion_test;
mod connectivity;
mod event_log;
mod render_panel;
mod login;
mod panel_view;
mod netstat;
mod wifi_diag;
mod wlan_iface;
mod icon_patch;
mod clipboard;
mod nettest;
mod campus_env;
mod portal;
mod time_sync;
mod tray;
mod ras;
mod ras_entry;
mod session;
use session::{Mode,SessionState};
mod reconnect;
mod system_settings;
mod text_edit;
mod traffic;
mod proxy;
mod ui_self_test;
mod ui_control_test;
use cfg::{load_cfg, Config};
use draw::Rect as DRect;

fn d_text(hdc: *mut c_void, r: &login::R, s: &str, c: u32, f: *mut c_void) {
    unsafe {
        use windows_sys::Win32::Graphics::Gdi::{
            DrawTextW, SelectObject, SetBkMode, SetTextColor, DT_LEFT, DT_SINGLELINE, DT_VCENTER,
            TRANSPARENT,
        };
        SelectObject(hdc, f);
        SetBkMode(hdc, TRANSPARENT as i32);
        SetTextColor(hdc, c);
        let mut rc = windows_sys::Win32::Foundation::RECT {
            left: r.x,
            top: r.y,
            right: r.x + r.w,
            bottom: r.y + r.h,
        };
        let t: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        DrawTextW(hdc, t.as_ptr(), -1, &mut rc, DT_LEFT | DT_SINGLELINE | DT_VCENTER);
    }
}

fn d_fill(hdc: *mut c_void, r: &login::R, c: u32) {
    unsafe {
        let b = windows_sys::Win32::Graphics::Gdi::CreateSolidBrush(c);
        let mut rc = windows_sys::Win32::Foundation::RECT {
            left: r.x,
            top: r.y,
            right: r.x + r.w,
            bottom: r.y + r.h,
        };
        windows_sys::Win32::Graphics::Gdi::FillRect(hdc, &mut rc, b);
        windows_sys::Win32::Graphics::Gdi::DeleteObject(b);
    }
}
use login::{Login, Focus, Hit};
use panel_view as pv;
use time_sync::{fmt_beijing, sync as time_sync_do, TimeCfgRef};
use tray::{Tray, WM_TRAY};

const ID_ACCOUNT: i32 = 1001;
const ID_PASSWORD: i32 = 1002;
const ID_ROLE: i32 = 1003;
const ID_REMEMBER: i32 = 1010;
const ID_AUTO: i32 = 1011;
const ID_BOOT: i32 = 1012;
const ID_SILENT: i32 = 1013;
const ID_LOGIN: i32 = 1020;
const ID_EYE: i32 = 1021;
const ID_MIN: i32 = 1030;
const ID_MAX: i32 = 1031;
const ID_CLOSE: i32 = 1032;
const ID_ADV: i32 = 1040;
const ID_LOG: i32 = 1041;

// ⚠️ 必须避开 WM_APP_DUMP(0x8001) 与 WM_APP_RECONNECT(0x8002)，否则被抢先匹配
const WM_APP_STATUS: u32 = WM_APP + 3;
/// 后台任务只投递结果；App 的所有字段仍由 UI 线程独占修改。
#[derive(Debug)]
enum PendingEvent {
    Network { mode: Mode, event: Box<PendingEvent> },
    Connect { seq: u64, ok: bool, msg: String },
    ConnectProgress { seq:u64, message:String },
    SessionLink { seq: u64, iface: String, ip: String },
    SessionRas { seq: u64, entry: String },
    Disconnect { seq: u64, ok: bool, auth_ok: bool, wifi_ok: bool, msg: String },
    UnmanagedWifiDisconnect { seq: u64, msg: String },
    Time { seq: u64, ok: bool, interactive: bool, msg: String },
    Notice { msg: String },
    ProxyRecovery {result:Result<bool,String>},
    SettingsApplied {seq:u64,pending:crate::cfg::SystemPending,errors:Vec<String>},
}

fn pending_events() -> &'static std::sync::Mutex<Vec<PendingEvent>> {
    static EVENTS: std::sync::OnceLock<std::sync::Mutex<Vec<PendingEvent>>> =
        std::sync::OnceLock::new();
    EVENTS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn post_event(hwnd: HWND, event: PendingEvent) {
    if let Ok(mut events) = pending_events().lock() {
        events.push(event);
    }
    unsafe { let _ = PostMessageW(hwnd, WM_APP_STATUS, 0, 0); }
}

const CLS: &str = "SrunFusionWnd";
fn post_network_event(hwnd: HWND, mode: Mode, event: PendingEvent) {
    post_event(hwnd,PendingEvent::Network{mode,event:Box::new(event)});
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 自检用：延迟渲染一张当前画面（不退出），用于验证"点击后"的状态
const WM_APP_DUMP: u32 = 0x8001;

/// 自绘光标的闪烁定时器
const TIMER_CARET: usize = 1;
/// 网络状态采样定时器（1 秒）
const TIMER_STAT: usize = 2;
/// 自动重连消息
const WM_APP_RECONNECT: u32 = 0x8000 + 2;
const WM_APP_CONNECT: u32 = 0x8004;
const WM_APP_DISCONNECT: u32 = 0x8005;
const CARET_BLINK_MS: u32 = 530;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (b as u32) << 16 | (g as u32) << 8 | r as u32
}

#[derive(Clone, Copy)]
enum SettingsLeave { Return, Navigate(fusion_view::Page), Close, Exit(bool) }

#[derive(Clone,Copy)]
enum Confirmation { Settings(SettingsLeave), CampusFromVpn(Mode), CampusReachable }
impl Confirmation {
    fn content(self)->confirm_view::Content{match self{
        Self::Settings(target)=>confirm_view::Content{title:"设置尚未保存",message:"保存并应用这些更改，或放弃后继续。",note:match target{SettingsLeave::Return=>"将要返回；继续编辑会保留当前输入。",SettingsLeave::Navigate(_)=>"将要切换页面；继续编辑会保留当前输入。",SettingsLeave::Close=>"将要关闭窗口；继续编辑会保留当前输入。",SettingsLeave::Exit(_)=>"将要退出软件；继续编辑会保留当前输入。"},buttons:&["继续编辑","放弃更改","保存并应用"]},
        Self::CampusFromVpn(_)=>confirm_view::Content{title:"切换到校园网",message:"当前校外 VPN 尚未结束。继续连接校园网前，需要先断开校外 VPN。",note:"断开并恢复本机网络后，将继续校园网连接。",buttons:&["取消","断开 VPN 并继续"]},
        Self::CampusReachable=>confirm_view::Content{title:"校园内网可直接访问",message:"当前可直接访问校园内网，无需连接 VPN。",note:"已通过本机直连检查确认。",buttons:&["知道了"]},
    }}
}

struct App {
    sessions: [SessionState;2],
    active_mode: Mode,
    exit_all: bool,
    login: Login,
    pstate: pv::Panel,
    in_panel: bool,
    tray: Option<Tray>,
    fonts: login::Fonts,
    cfg: Config,
    saved_cfg: Config,
    asset_copies: asset_copies::Copies,
    custom_icon: Option<isize>,
    hwnd: HWND,
    dark: bool,
    dpi: f32,
    gfx: Option<crate::gfx::Gfx>,
    time_seq: u64,
    time_busy: bool,
    last_time_sync: std::time::Instant,
    char_decoder: crate::text_edit::Utf16Input,
    ime_composing: bool,
    dns_dirty: bool,
    proxy: Option<crate::proxy::Handle>,
    fusion: fusion_view::FusionUi,
    hourly_path:PathBuf,
    panel_original: Option<Config>,
    saving_panel: bool,
    settings_seq: u64,
    settings_job: Option<std::thread::JoinHandle<()>>,
    settings_leave: Option<SettingsLeave>,
    settings_confirm: Option<(Confirmation,usize)>,
    campus_after_vpn:Option<Mode>,
    vpn_preflight:Option<(bool,String,std::sync::mpsc::Receiver<crate::campus_env::Snapshot>)>,
    vpn_client: Option<crate::vpn_client::Client>,
    vpn_recovery_pending: bool,
    vpn_stop_after_disconnect: bool,
    vpn_retry:crate::reconnect::Retry,vpn_retry_ready:bool,vpn_auto_pending:bool,
    vpn_notified_operation:u64,
}

impl std::ops::Deref for App {
    type Target=SessionState;
    fn deref(&self)->&SessionState {&self.sessions[self.active_mode.index()]}
}
impl std::ops::DerefMut for App {
    fn deref_mut(&mut self)->&mut SessionState {&mut self.sessions[self.active_mode.index()]}
}

static RUNNING: AtomicBool = AtomicBool::new(true);
static VPN_RUNNING:AtomicBool=AtomicBool::new(false);

fn data_dir() -> PathBuf {
    crate::cfg::data_dir()
}

fn log_path() -> PathBuf {
    let base = std::env::var("TEMP").unwrap_or_else(|_| ".".into());
    Path::new(&base).join("srun_fusion.log")
}

pub fn log(msg: &str) { crate::event_log::record_legacy(msg); }

/// 窗口隐藏或最小化后，把当前未使用的工作集页交还给系统。
/// 这只降低 Working Set，不释放 D2D/DComp 设备或配置状态；窗口恢复时由系统按需重新调页。
fn trim_hidden_working_set() {
    unsafe {
        let _ = windows_sys::Win32::System::ProcessStatus::EmptyWorkingSet(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
        );
    }
}

unsafe fn suspend_hidden_background(hwnd: HWND) {
    let app = state(hwnd);
    if let Some(g) = app.gfx.as_mut() {
        g.suspend_background();
    }
    trim_hidden_working_set();
}

unsafe fn resume_visible_background(hwnd: HWND) {
    let app = state(hwnd);
    let path = app.cfg.appearance.bg_image.clone();
    if app.cfg.appearance.bg_mode == "full" && !path.is_empty() {
        let (bg_blur, sheet_blur) = (app.cfg.appearance.blur, app.cfg.appearance.sheet_blur);
        if let Some(g) = app.gfx.as_mut() {
            if !g.background_loaded() {
                let _ = g.resume_background(&path, bg_blur, sheet_blur);
            }
        }
    }
}

unsafe fn state(hwnd: HWND) -> &'static mut App {
    &mut *(GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App)
}

fn px(v: i32, scale: f32) -> i32 {
    (v as f32 * scale).round() as i32
}

unsafe fn create_child(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: i32,
) -> HWND {
    let hinst = GetModuleHandleW(std::ptr::null());
    CreateWindowExW(
        0,
        wide(class).as_ptr(),
        wide(text).as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        x,
        y,
        w,
        h,
        parent,
        id as *mut c_void,
        hinst,
        std::ptr::null_mut(),
    )
}

fn font(h: i32, weight: i32) -> *mut c_void {
    unsafe {
        let face = wide("Microsoft YaHei UI");
        CreateFontW(
            -h,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            5, // CLEARTYPE_QUALITY
            0,
            face.as_ptr(),
        ) as *mut c_void
    }
}

fn layout(app: &App) {
    unsafe {
        let dpi = app.dpi;
        let w = {
            let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(app.hwnd, &mut r);
            r.right
        };
        let h = {
            let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(app.hwnd, &mut r);
            r.bottom
        };
        let _ = h;

        // 标题栏按钮
        let bw = px(44, dpi);
        let bh = px(30, dpi);
        MoveWindow(GetDlgItem(app.hwnd, ID_MIN), w - bw * 3 - px(8, dpi), px(4, dpi), bw, bh, 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_MAX), w - bw * 2 - px(8, dpi), px(4, dpi), bw, bh, 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_CLOSE), w - bw - px(8, dpi), px(4, dpi), bw, bh, 1);

        // 表单容器（居中 660 宽）
        let cw = px(660, dpi).min(w - px(80, dpi));
        let left = (w - cw) / 2;
        let top = px(120, dpi);

        let fh = px(40, dpi);
        let half = (cw - px(44, dpi)) / 2;

        MoveWindow(GetDlgItem(app.hwnd, ID_ACCOUNT), left, top + px(24, dpi), half, fh, 1);
        MoveWindow(
            GetDlgItem(app.hwnd, ID_ROLE),
            left + half + px(44, dpi),
            top + px(24, dpi),
            half,
            fh * 6,
            1,
        );
        MoveWindow(GetDlgItem(app.hwnd, ID_PASSWORD), left, top + px(96, dpi), half, fh, 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_EYE), left + half - px(26, dpi), top + px(98, dpi), px(24, dpi), px(24, dpi), 1);

        let cy = top + px(160, dpi);
        MoveWindow(GetDlgItem(app.hwnd, ID_REMEMBER), left, cy, half, px(24, dpi), 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_AUTO), left + half + px(44, dpi), cy, half, px(24, dpi), 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_BOOT), left, cy + px(34, dpi), half, px(24, dpi), 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_SILENT), left + half + px(44, dpi), cy + px(34, dpi), half, px(24, dpi), 1);

        MoveWindow(
            GetDlgItem(app.hwnd, ID_LOGIN),
            left,
            top + px(240, dpi),
            cw,
            px(52, dpi),
            1,
        );

        MoveWindow(GetDlgItem(app.hwnd, ID_ADV), px(20, dpi), px(10000, dpi), 1, 1, 1);
        MoveWindow(GetDlgItem(app.hwnd, ID_LOG), px(20, dpi), px(10000, dpi), 1, 1, 1);
    }
}

/// PPPoE 使用明确电话簿条目，命令成功后确认真实 RAS 会话。
pub fn ras_dial(entry: &str, user: &str, pwd: &str) -> Result<String,String> {
    crate::ras::dial(entry,user,pwd)
}
fn ras_disconnect(entry: &str) -> Result<String,String> {crate::ras::disconnect(entry)}

/// 打开文件选择框；返回完整路径。filter 形如 "图片\0*.ico;*.png\0"（双 \0 结尾）
unsafe fn pick_file(hwnd: HWND, title: &str, filter: &str) -> Option<String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return std::env::var("SRUN_TEST_PICK").ok().filter(|p|Path::new(p).is_file());
    }
    use windows_sys::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OPENFILENAMEW};
    let mut buf = [0u16; 1024];
    let mut t: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let mut f: Vec<u16> = filter.encode_utf16().collect();
    f.push(0);
    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = f.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = t.as_ptr();
    // FILEMUSTEXIST | EXPLORER | NOCHANGEDIR
    ofn.Flags = 0x0000_1000 | 0x0008_0000 | 0x0000_0008;
    if GetOpenFileNameW(&mut ofn) != 0 {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&buf[..len]))
    } else {
        None
    }
}

/// 从磁盘载入图标并立即应用（标题栏 + 任务栏 + 托盘）
unsafe fn apply_icon_from_file(hwnd: HWND, app: &mut App, path: &str) -> bool {
    let is_ico = path.to_lowercase().ends_with(".ico");
    let mut pix: Option<(Vec<u8>, u32, u32)> = None;

    let hi: *mut core::ffi::c_void = if is_ico {
        let p: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        LoadImageW(std::ptr::null_mut(), p.as_ptr(), 1, 64, 64, 0x0000_0010)
    } else {
        // png/jpg：LoadImageW 只认 .ico，走 WIC 解码 + CreateIconIndirect
        match crate::gfx::Gfx::icon_from_image(path, 64) {
            Some((hicon, px, w, h)) => {
                pix = Some((px, w, h));
                hicon as *mut core::ffi::c_void
            }
            None => std::ptr::null_mut(),
        }
    };

    if hi.is_null() {
        app.pstate.toast = "图标加载失败（格式不支持或文件损坏）".into();
        app.pstate.toast_error = true;
        app.pstate.toast_tick = 4;
        return false;
    }
    // 有像素就直连 D2D（DrawIconEx 会丢 alpha，边缘发黑）
    if let (Some((px, w, h)), Some(g)) = (pix.as_ref(), app.gfx.as_mut()) {
        g.load_logo_pixels(px, *w, *h);
    } else if let Some(g) = app.gfx.as_mut() {
        g.load_logo(windows::Win32::UI::WindowsAndMessaging::HICON(hi), 64);
    }
    SendMessageW(hwnd, WM_SETICON, 1, hi as isize);
    SendMessageW(hwnd, WM_SETICON, 0, hi as isize);
    if let Some(t) = app.tray.as_mut() {
        t.set_icon(hi as isize);
    }
    if let Some(old)=app.custom_icon.replace(hi as isize) { DestroyIcon(old as _); }
    app.pstate.toast = "图标已更新".into();
    app.pstate.toast_error = false;
    app.pstate.toast_tick = 4;
    true
}

unsafe fn reset_icon(hwnd: HWND,app:&mut App) {
    app.cfg.appearance.icon.clear();
    let icon=LoadIconW(GetModuleHandleW(std::ptr::null()),1 as *const u16);
    if !icon.is_null() {
        if let Some(g)=app.gfx.as_mut() {g.load_logo(windows::Win32::UI::WindowsAndMessaging::HICON(icon),64);}
        SendMessageW(hwnd,WM_SETICON,1,icon as isize); SendMessageW(hwnd,WM_SETICON,0,icon as isize);
        if let Some(tray)=app.tray.as_mut(){tray.set_icon(icon as isize);}
    }
    if let Some(old)=app.custom_icon.take(){DestroyIcon(old as _);}
}

fn copy_asset(app:&mut App,path:&str,kind:&str)->Result<String,String> {
    app.asset_copies.copy(Path::new(path),&crate::cfg::data_dir().join(kind))
}

fn cleanup_assets(app:&mut App,saved_only:bool){
    let mut keep=vec![app.saved_cfg.appearance.icon.as_str(),app.saved_cfg.appearance.bg_image.as_str()];
    if !saved_only{
        keep.extend([app.cfg.appearance.icon.as_str(),app.cfg.appearance.bg_image.as_str()]);
        if let Some(original)=&app.panel_original{keep.extend([original.appearance.icon.as_str(),original.appearance.bg_image.as_str()]);}
    }
    let failed=app.asset_copies.cleanup(&keep);
    if failed!=0{
        let warning=app.asset_copies.error().map(|error|format!("图片归属记录无法读取，已暂停清理：{error}"))
            .unwrap_or_else(||format!("{failed}个图片副本暂未清理，后续操作或退出时重试"));
        app.pstate.toast.push_str(&format!("；{warning}"));app.pstate.toast_error=true;app.pstate.toast_tick=10;
        crate::event_log::record(crate::event_log::Source::App,crate::event_log::Level::Warning,&warning);
    }
}

/// 读注册表里 http 的默认 ProgId（判断默认浏览器是否"正常"）
fn http_progid() -> String {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
    let sub: Vec<u16> = "Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\http\\UserChoice"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val: Vec<u16> = "ProgId".encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = [0u16; 512];
    let mut cb: u32 = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut cb,
        )
    };
    if rc != 0 {
        return String::new();
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
    String::from_utf16_lossy(&buf[..n])
}

fn spawn_detached(exe: &str, arg: &str) -> bool {
    use std::os::windows::process::CommandExt;
    let mut c = std::process::Command::new(exe);
    c.arg(arg);
    c.creation_flags(0x0800_0000);
    c.spawn().is_ok()
}

/// 后台网络线程只发布快照，不持有或修改 App。
pub struct Snap {
    pub sample: crate::netstat::Sample,
    pub adapters: Vec<crate::netstat::Adapter>,
    pub online: Option<bool>,
    pub probe_error: Option<String>,
    pub probe_id: u64,
    pub sample_id: u64,
    pub wifi_associated: Option<bool>,
    pub epoch: u64,
}
fn probe_on(mode:Mode)->&'static AtomicBool {
    static FLAGS:[AtomicBool;2]=[AtomicBool::new(false),AtomicBool::new(false)];
    &FLAGS[mode.index()]
}
fn snap_for(mode:Mode)->&'static std::sync::Mutex<Snap> {
    static SNAP:std::sync::OnceLock<[std::sync::Mutex<Snap>;2]>=std::sync::OnceLock::new();
    &SNAP.get_or_init(||std::array::from_fn(|_|std::sync::Mutex::new(Snap{
        sample:crate::netstat::Sample::default(),adapters:Vec::new(),online:None,probe_error:None,probe_id:0,sample_id:0,epoch:0,wifi_associated:None,
    })))[mode.index()]
}
fn worker_config_for(mode:Mode)->&'static std::sync::Mutex<(Config,u64)> {
    static CFG:std::sync::OnceLock<[std::sync::Mutex<(Config,u64)>;2]>=std::sync::OnceLock::new();
    &CFG.get_or_init(||std::array::from_fn(|i|{
        let mut cfg=Config::default();cfg.app.mode=if i==0 {"pppoe"}else{"dhcp"}.into();
        std::sync::Mutex::new((cfg,0))
    }))[mode.index()]
}
fn publish_network_config(cfg:&Config)->u64 {
    let mut value=worker_config_for(Mode::from_str(&cfg.app.mode)).lock().unwrap();
    value.0=cfg.clone();value.1=value.1.wrapping_add(1);value.1
}
fn config_for_session(app:&App)->Config {
    let mut cfg=app.active_cfg.as_ref().unwrap_or_else(||committed_config(app)).clone();
    cfg.app.mode=app.active_mode.as_str().into();cfg
}
fn publish_session(app:&mut App) {
    app.network_epoch=publish_network_config(&config_for_session(app));
}
fn ras_connected(entry:&str)->Result<bool,String> {crate::ras::connected(entry)}
fn spawn_net_worker() {
    if std::env::var_os("SRUN_TEST_MODE").is_some()&&std::env::var_os("SRUN_FUSION_TEST").is_some(){return;}
    for mode in [Mode::Pppoe,Mode::Dhcp] {
        std::thread::spawn(move||{
            let mut checked: Option<std::time::Instant> = None;
            let mut probe:Option<std::sync::mpsc::Receiver<(u64,Result<bool,String>)>>=None;
            let mut environment=crate::campus_env::Detector::default();
            loop {
                if !RUNNING.load(Ordering::SeqCst){break;}
                let (cfg,epoch)=worker_config_for(mode).lock().unwrap().clone();
                let sample=crate::netstat::sample_for_config(&cfg);
                let adapters=crate::netstat::list_adapters();
                if mode==Mode::Dhcp {
                    let ethernet=crate::netstat::physical_ethernet(&adapters);
                    {let mut snapshot=fusion_actions::wired_snapshot().lock().unwrap();snapshot.sample_id=snapshot.sample_id.wrapping_add(1);snapshot.sample=ethernet.map(|a|crate::netstat::sample_for_iface(None,Some(&a.guid))).unwrap_or_default();snapshot.ssid=ethernet.map(|a|a.name.clone()).unwrap_or_default();}
                    let key=crate::campus_env::network_key(&adapters);
                    if !VPN_RUNNING.load(Ordering::Acquire){environment.poll(key);}
                    let chosen=adapters.iter().find(|a|a.is_wlan&&a.ssid.is_some()&&!a.ipv4.is_empty());
                    let mut physical=fusion_actions::physical_snapshot().lock().unwrap();
                    if let Some(chosen)=chosen {
                        let measured=crate::netstat::sample_for_iface(None,Some(&chosen.guid));
                        if !measured.iface_id.is_empty()&&!measured.ipv4.is_empty(){physical.sample_id=physical.sample_id.wrapping_add(1);physical.sample=measured;physical.ssid=chosen.ssid.clone().unwrap_or_default();}
                    }else if !physical.sample.iface_id.is_empty()&&crate::wlan_iface::association_state(Some(&physical.sample.iface_id),&physical.ssid)==Ok(false){
                        physical.sample_id=physical.sample_id.wrapping_add(1);physical.sample=Default::default();physical.ssid.clear();
                    }
                }
                let wifi_associated=if mode==Mode::Dhcp {
                    crate::wlan_iface::association_state(Some(&cfg.network.iface),&cfg.wifi.ssid).ok()
                }else{None};
                let result=probe.as_ref().and_then(|receive|match receive.try_recv(){Ok((sample_epoch,result))=>Some((sample_epoch,result)),Err(std::sync::mpsc::TryRecvError::Disconnected)=>Some((u64::MAX,Err("认证状态检测任务已结束".into()))),_=>None});
                if result.is_some(){probe=None;}
                if probe.is_none()&&probe_on(mode).load(Ordering::SeqCst)&&checked.map_or(true,|t|t.elapsed().as_secs()>=5) {
                    checked=Some(std::time::Instant::now());
                    let (send,receive)=std::sync::mpsc::sync_channel(1);let request=cfg.clone();let ip=sample.ipv4.clone();
                    if std::thread::Builder::new().name("campus-status-probe".into()).spawn(move||{
                        let result=if mode==Mode::Dhcp{if wifi_associated==Some(false)||ip.is_empty(){Ok(false)}else{crate::portal::online(&crate::portal::LoginParams{host:&request.auth.server,user:&request.auth.username,pwd:"",local_ip:Some(&ip),ac_id:"1",n:"200",type_field:"1"})}}else{ras_connected(&request.pppoe.connection_name)};
                        let _=send.send((epoch,result));
                    }).is_ok(){probe=Some(receive);}
                }
                if worker_config_for(mode).lock().unwrap().1==epoch {
                    let mut value=snap_for(mode).lock().unwrap();
                    if value.epoch!=epoch {
                        value.online=None;
                        value.probe_error=None;
                        value.probe_id=value.probe_id.wrapping_add(1);
                    }
                    value.epoch=epoch;value.sample=sample;value.adapters=adapters;value.sample_id=value.sample_id.wrapping_add(1);value.wifi_associated=wifi_associated;
                    if let Some((_,result))=result.filter(|(sample_epoch,_)|*sample_epoch==epoch) {
                        match result {
                            Ok(online) => { value.online=Some(online); value.probe_error=None; }
                            Err(error) => { value.online=None; value.probe_error=Some(error); }
                        }
                        value.probe_id=value.probe_id.wrapping_add(1);
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        });
    }
}

/// 调试：把当前页面所有控件矩形写进日志（DIP 坐标）。
/// 外部探测脚本据此得到**精确**点击位置，而不是靠猜坐标 —— 猜测是假失败的最大来源。
fn dump_ui(hwnd: HWND) {
    if std::env::var("SRUN_UI_DUMP").is_err() {
        return;
    }
    unsafe {
        let app = state(hwnd);
        let s = app.dpi;
        if app.in_panel {
            let g = pv::geom_for_panel(hwnd, s, &app.pstate);
            log(&format!("[ui] page={}", app.pstate.page));
            for (i, r) in g.tabs.iter().enumerate() {
                log(&format!("[ui] tab{} {} {} {} {}", i, r.x, r.y, r.w, r.h));
            }
            for (i, (label, _, kind)) in pv::rows(app.pstate.page).iter().enumerate() {
                let r = pv::ctl_rect(&g, s, i);
                log(&format!(
                    "[ui] row{} label={} {} {} {} {}",
                    i, label, r.x, r.y, r.w, r.h
                ));
            }
            for (i, r) in g.foot.iter().enumerate() {
                log(&format!("[ui] foot{} {} {} {} {}", i, r.x, r.y, r.w, r.h));
            }
            log(&format!("[ui] card {} {} {} {}", g.card.x, g.card.y, g.card.w, g.card.h));
            for (n, r) in [("tb_min", g.tb_min), ("tb_max", g.tb_max), ("tb_close", g.tb_close), ("tb_title", g.tb_title)] {
                log(&format!("[ui] {} {} {} {} {}", n, r.x, r.y, r.w, r.h));
            }
        } else {
            let l = login::layout(hwnd, s);
            let items: [(&str, login::R); 19] = [
                ("mode_pppoe", l.mode_pppoe),
                ("mode_dhcp", l.mode_dhcp),
                ("account", l.account),
                ("role", l.role),
                ("password", l.password),
                ("eye", l.eye),
                ("remember", l.remember),
                ("auto", l.auto),
                ("boot", l.boot),
                ("silent", l.silent),
                ("keep", l.keep),
                ("exit_after_connect", l.exit_after_connect),
                ("reconnect", l.reconnect),
                ("login", l.login),
                ("status", l.status),
                ("tb_min", l.tb_min),
                ("tb_max", l.tb_max),
                ("tb_close", l.tb_close),
                ("foot_adv", l.foot_adv),
            ];
            log("[ui] page=login");
            for (n, r) in items {
                log(&format!("[ui] c_{} {} {} {} {}", n, r.x, r.y, r.w, r.h));
            }
            log(&format!("[ui] c_foot_log {} {} {} {}", l.foot_log.x, l.foot_log.y, l.foot_log.w, l.foot_log.h));
        }
    }
}



/// 登录输入框可见文字；隐藏密码以等长圆点参与定位。
fn login_display_text(app: &App) -> String {
    if app.login.focus == Focus::Password && !app.login.pwd_shown {
        "●".repeat(app.login.password.chars().count())
    } else {
        app.login.text_for(app.login.focus).to_string()
    }
}

fn refresh_login_scroll(app: &mut App) {
    fusion_actions::reveal_current(app);
    let Some(editor) = app.login.editor() else { return };
    let caret = editor.caret;
    let previous = editor.scroll_x;
    let text = login_display_text(app);
    let l = login::layout(app.hwnd, app.dpi);
    let r = if app.login.focus == Focus::Password { l.password } else { l.account };
    let right = if app.login.focus == Focus::Password { 40 } else { 12 };
    let width = (r.w - 12 - right).max(2) as f32;
    let pre: String = text.chars().take(caret).collect();
    if let Some(g) = app.gfx.as_mut() {
        let caret_px = g.measure("Segoe UI Variable Text", &pre, 14.0, 400);
        let full_width = g.measure("Segoe UI Variable Text", &text, 14.0, 400);
        let scroll = text_edit::visible_scroll(previous, caret_px, full_width, width);
        if let Some(e) = app.login.editor_mut() { e.scroll_x = scroll; }
    }
}

/// lp 携带客户区物理坐标，避免读取鼠标当前位置造成事件定位漂移。
fn caret_from_click(hwnd: HWND, app: &mut App, lp: LPARAM) -> usize {
    const UI: &str = "Segoe UI Variable Text";
    refresh_login_scroll(app);
    let text = login_display_text(app);
    let l = login::layout(hwnd, app.dpi);
    let r = if app.login.focus == Focus::Password { l.password } else { l.account };
    let px = (lp & 0xFFFF) as i16 as i32;
    let scroll = app.login.editor().map(|e| e.scroll_x).unwrap_or(0.0);
    let x_rel = px as f32 / app.dpi - r.x as f32 - 12.0 + scroll;
    match app.gfx.as_mut() {
        Some(g) => pv::index_at(g, UI, &text, x_rel.max(0.0), 14.0),
        None => text.chars().count(),
    }
}

fn set_login_focus(app: &mut App, focus: Focus) {
    app.char_decoder.clear();
    app.login.account_edit.end_drag();
    app.login.password_edit.end_drag();
    app.login.focus = focus;
    app.login.caret_on = true;
}

fn edit_login(app: &mut App, edit: impl FnOnce(&mut text_edit::TextEdit, &mut String)) {
    if let Some((text, editor)) = app.login.edit_mut() {
        edit(editor, text);
        editor.clamp_chars(text, 4096);
    }
    refresh_login_scroll(app);
    app.login.caret_on = true;
}

fn panel_display_text(app: &App) -> String {
    if matches!(app.pstate.focus,pv::Field::WifiPwd|pv::Field::VpnPassword) { "●".repeat(app.pstate.buf.chars().count()) }
    else { app.pstate.buf.clone() }
}

fn panel_input_rect(app: &App) -> Option<login::R> {
    let g = pv::geom_for_panel(app.hwnd, app.dpi, &app.pstate);
    let i = pv::rows(app.pstate.page).iter().position(|(_, field, kind)| {
        *field == app.pstate.focus && matches!(kind, pv::Kind::Text)
    })?;
    Some(pv::ctl_rect(&g, app.dpi, i))
}

fn refresh_panel_scroll(app: &mut App) {
    pv::reveal_focus(app.hwnd,app.dpi,&mut app.pstate);
    let Some(r) = panel_input_rect(app) else { return };
    let text = panel_display_text(app);
    let pre: String = text.chars().take(app.pstate.editor.caret).collect();
    if let Some(g) = app.gfx.as_mut() {
        let caret_px = g.measure("Segoe UI Variable Text", &pre, 14.0, 400);
        let full_width = g.measure("Segoe UI Variable Text", &text, 14.0, 400);
        app.pstate.editor.scroll_x = text_edit::visible_scroll(app.pstate.editor.scroll_x, caret_px, full_width, (r.w - 24).max(2) as f32);
        app.pstate.sync_editor();
    }
}

fn panel_caret_from_click(app: &mut App, lp: LPARAM) -> usize {
    refresh_panel_scroll(app);
    let text = panel_display_text(app);
    let Some(r) = panel_input_rect(app) else { return text.chars().count() };
    let x = (lp & 0xFFFF) as i16 as i32;
    let relative = x as f32 / app.dpi - r.x as f32 - 12.0 + app.pstate.editor.scroll_x;
    match app.gfx.as_mut() {
        Some(g) => pv::index_at(g, "Segoe UI Variable Text", &text, relative.max(0.0), 14.0),
        None => text.chars().count(),
    }
}

fn edit_panel(app: &mut App, change: impl FnOnce(&mut text_edit::TextEdit, &mut String)) {
    app.pstate.edit(|e, t| {
        change(e, t);
        e.clamp_chars(t, 4096);
    });
    refresh_panel_scroll(app);
}
fn open_adapter_choices(app:&mut App,field:pv::Field){
    if !commit_edit(app){return;}app.pstate.focus=field;pv::reveal_focus(app.hwnd,app.dpi,&mut app.pstate);app.pstate.pick_open=!app.pstate.pick_open;
    let current=if field==pv::Field::VpnSource{&app.cfg.vpn.source_iface}else{&app.cfg.network.iface};
    app.pstate.pick_index=app.pstate.adapters.iter().take(7).position(|adapter|&adapter.guid==current).map_or(0,|index|index+1);
}
fn choose_adapter(app:&mut App,index:usize){
    let value=if index==0{Some("auto".to_string())}else{app.pstate.adapters.get(index-1).map(|adapter|adapter.guid.clone())};
    if let Some(value)=value {
        if app.pstate.focus==pv::Field::VpnSource{app.cfg.vpn.source_iface=value;}
        else{app.cfg.network.iface=value;}
        app.pstate.toast="网卡选择已修改，保存后生效".into();app.pstate.toast_error=false;app.pstate.toast_tick=4;
    }
    app.pstate.pick_open=false;
}

unsafe fn cancel_ime(hwnd: HWND) {
    use windows_sys::Win32::UI::Input::Ime::{ImmGetContext,ImmNotifyIME,ImmReleaseContext,NI_COMPOSITIONSTR,CPS_CANCEL};
    if !state(hwnd).ime_composing { return; }
    state(hwnd).ime_composing=false;
    state(hwnd).char_decoder.clear();
    let context=ImmGetContext(hwnd);
    if !context.is_null() {
        let _=ImmNotifyIME(context,NI_COMPOSITIONSTR,CPS_CANCEL,0);
        let _=ImmReleaseContext(hwnd,context);
    }
}

/// IME 组合窗和候选窗跟随当前文本插入点；不自行读取结果，避免重复上屏。
unsafe fn update_ime_position(app: &mut App) {
    use windows_sys::Win32::UI::Input::Ime::{
        ImmGetContext, ImmReleaseContext, ImmSetCandidateWindow, ImmSetCompositionWindow,
        CANDIDATEFORM, COMPOSITIONFORM, CFS_CANDIDATEPOS, CFS_POINT,
    };
    let (r, text, caret, scroll) = if app.in_panel && app.pstate.editing {
        refresh_panel_scroll(app);
        let Some(r) = panel_input_rect(app) else { return };
        (r, panel_display_text(app), app.pstate.caret, app.pstate.scroll_x)
    } else if !app.in_panel&&app.fusion.page!=fusion_view::Page::Campus&&app.fusion.focus!=fusion_view::Input::None {
        fusion_actions::refresh_scroll(app);let Some(r)=fusion_actions::input_rect(app)else{return};let text=app.fusion.display_text();let Some((_,editor))=app.fusion.input()else{return};(r,text,editor.caret,editor.scroll_x)
    } else if !app.in_panel && app.login.focus != Focus::None {
        refresh_login_scroll(app);
        let l = login::layout(app.hwnd, app.dpi);
        let r = fusion_actions::view_for_app(app).project(if app.login.focus == Focus::Password { l.password } else { l.account });
        let Some(editor) = app.login.editor() else { return };
        (r, login_display_text(app), editor.caret, editor.scroll_x)
    } else { return };
    let prefix: String = text.chars().take(caret).collect();
    let advance = app.gfx.as_mut().map(|g| g.measure("Segoe UI Variable Text", &prefix, 14.0, 400)).unwrap_or(0.0);
    let caret_x = if !app.in_panel&&app.fusion.focus==fusion_view::Input::Code {
        fusion_view::code_caret_x(r,caret)
    }else{(r.x as f32 + 12.0 + advance - scroll).clamp((r.x + 12) as f32, (r.x + r.w - 12) as f32)};
    let point = POINT { x: (caret_x * app.dpi).round() as i32, y: ((r.y + 5) as f32 * app.dpi).round() as i32 };
    let candidate = POINT { x: point.x, y: ((r.y + r.h) as f32 * app.dpi).round() as i32 };
    let ctx = ImmGetContext(app.hwnd);
    if ctx.is_null() { return; }
    let composition = COMPOSITIONFORM { dwStyle: CFS_POINT, ptCurrentPos: point, rcArea: RECT { left: 0, top: 0, right: 0, bottom: 0 } };
    let candidates = CANDIDATEFORM { dwIndex: 0, dwStyle: CFS_CANDIDATEPOS, ptCurrentPos: candidate, rcArea: RECT { left: 0, top: 0, right: 0, bottom: 0 } };
    let _ = ImmSetCompositionWindow(ctx, &composition);
    let _ = ImmSetCandidateWindow(ctx, &candidates);
    let _ = ImmReleaseContext(app.hwnd, ctx);
}

/// 认证要用的本机 IP：优先用户手动指定的网卡，其次按 SSID 自动匹配。
fn cert_ip(cfg: &crate::cfg::Config) -> String {
    crate::netstat::sample_for_config(cfg).ipv4
}

/// 退出应用。
/// 「退出后台保持连接」开启时**不主动断开**拨号会话——rasdial 建立的会话独立于本进程，
/// 进程退出后连接仍然保留；关闭时则同步断开，避免留下孤儿连接。
unsafe fn destroy_app(hwnd: HWND) {
    if state(hwnd).settings_job.is_some() {
        let app=state(hwnd);app.exit_all=false;
        app.status="正在应用系统设置，请完成后再退出".into();
        app.pstate.toast=app.status.clone();app.pstate.toast_tick=10;
        return;
    }
    if std::env::var_os("SRUN_TEST_MODE").is_some() && std::env::var_os("SRUN_UI_TEST").is_some() {
        TEST_EXIT_DESTROY_REQUESTED.store(true,Ordering::SeqCst);
        return;
    }
    log("[退出] 开始销毁客户端窗口");
    let app=state(hwnd);
    if let Some(mut tray)=app.tray.take() { tray.remove(); }
    DestroyWindow(hwnd);
    log("[退出] 客户端窗口销毁完成");
}
unsafe fn request_exit(hwnd: HWND, keep: bool) {
    let app=state(hwnd);
    if app.settings_job.is_some() {
        app.status="正在应用系统设置，请完成后再退出".into();
        app.pstate.toast=app.status.clone();app.pstate.toast_tick=10;
        InvalidateRect(hwnd,std::ptr::null(),0);return;
    }
    if app.sessions.iter().any(|s|s.busy) {
        app.status="正在处理连接，请完成后再退出".into();
        InvalidateRect(hwnd,std::ptr::null(),0);return;
    }
    if keep&&fusion_actions::vpn_needs_local_cleanup(app){app.fusion.message="VPN 需要后台进程；请隐藏到托盘或断开后退出".into();app.status=app.fusion.message.clone();InvalidateRect(hwnd,std::ptr::null(),0);return;}
    app.campus_after_vpn=None;fusion_actions::cancel_vpn_preflight(app);
    for session in &mut app.sessions {session.retry.stop();}
    if keep {
        if std::env::var_os("SRUN_TEST_MODE").is_some()&&std::env::var_os("SRUN_UI_TEST").is_some(){
            TEST_EXIT_KEEP_REQUESTED.store(true,Ordering::SeqCst);return;
        }
        destroy_app(hwnd);return;
    }
    app.exit_all=true;
    continue_exit(hwnd);
}
unsafe fn continue_exit(hwnd:HWND) {
    if fusion_actions::vpn_needs_local_cleanup(state(hwnd)){state(hwnd).vpn_stop_after_disconnect=true;fusion_actions::disconnect_vpn(hwnd);return;}
    if fusion_actions::vpn_active(state(hwnd)){log("[退出] 本机网络与隧道已恢复，远端注销未确认不再阻止退出");}
    let visible=state(hwnd).active_mode;
    for mode in [Mode::Pppoe,Mode::Dhcp] {
        select_session(hwnd,mode);
        let app=state(hwnd);
        if app.busy {select_session(hwnd,visible);return;}
        if mode==Mode::Dhcp&&wifi_session_link_down(app) {
            release_local_session(app);
            log("[退出] 目标 Wi-Fi 已断开，清理本地状态后退出；未确认服务器会话状态");
        }
        if can_disconnect(app) {
            app.exit_after_disconnect=true;
            disconnect(hwnd);select_session(hwnd,visible);return;
        }
    }
    select_session(hwnd,visible);state(hwnd).exit_all=false;destroy_app(hwnd);
}
fn committed_config(app:&App)->&Config {
    app.panel_original.as_ref().filter(|_|app.in_panel).unwrap_or(&app.cfg)
}
unsafe fn exit_app(hwnd: HWND) {
    if !prepare_settings_leave(hwnd,SettingsLeave::Close){return;}
    let app=state(hwnd);
    let config=committed_config(app);
    if config.app.close_to_tray {
        ShowWindow(hwnd,SW_HIDE); return;
    }
    request_exit(hwnd,config.app.keep_alive);
}

/// 用浏览器打开 URL。
/// 🔴 不能只靠 ShellExecuteW：本机默认关联是第三方壳（ProgId 非标准浏览器），
///    ShellExecuteW 会返回成功码(>32) 但**什么都不启动** —— 用户看到的就是"点了没反应"。
/// 因此顺序改为：按 ProgId 映射到具体浏览器 → 常见安装路径直启 → ShellExecute → cmd start → rundll32。
fn open_url(url: &str) {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        *TEST_OPENED_URL.lock().unwrap()=Some(url.to_string()); return;
    }
    let prog = http_progid();
    crate::gfx::diag(&format!("[portal] progid={:?}", prog));

    let mut candidates: Vec<String> = Vec::new();
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".into());
    let pf86 =
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| "C:\\Program Files (x86)".into());
    let la = std::env::var("LOCALAPPDATA").unwrap_or_default();

    let p_lower = prog.to_lowercase();
    if p_lower.contains("chrome") {
        candidates.push(format!("{pf}\\Google\\Chrome\\Application\\chrome.exe"));
        candidates.push(format!("{pf86}\\Google\\Chrome\\Application\\chrome.exe"));
        candidates.push(format!("{la}\\Google\\Chrome\\Application\\chrome.exe"));
    } else if p_lower.contains("edge") || p_lower.contains("msedge") {
        candidates.push(format!("{pf86}\\Microsoft\\Edge\\Application\\msedge.exe"));
        candidates.push(format!("{pf}\\Microsoft\\Edge\\Application\\msedge.exe"));
    } else if p_lower.contains("firefox") {
        candidates.push(format!("{pf}\\Mozilla Firefox\\firefox.exe"));
        candidates.push(format!("{pf86}\\Mozilla Firefox\\firefox.exe"));
    }
    // 兜底：常见浏览器都试一遍
    candidates.push(format!("{pf}\\Google\\Chrome\\Application\\chrome.exe"));
    candidates.push(format!("{pf86}\\Microsoft\\Edge\\Application\\msedge.exe"));
    candidates.push(format!("{pf}\\Mozilla Firefox\\firefox.exe"));

    for exe in &candidates {
        if std::path::Path::new(exe).exists() && spawn_detached(exe, url) {
            crate::gfx::diag(&format!("[portal] 已直启浏览器 {}", exe));
            return;
        }
    }

    // 退回系统关联
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let u: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            u.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    crate::gfx::diag(&format!("[portal] ShellExecuteW ret={}", r as isize));

    if (r as isize) > 32 {
        return;
    }
    if spawn_detached("cmd", &format!("/c start \"\" \"{}\"", url)) {
        crate::gfx::diag("[portal] 已退回 cmd start");
        return;
    }
    let _ = spawn_detached("rundll32", &format!("url.dll,FileProtocolHandler {}", url));
}

static TEST_OPENED_URL: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static TEST_EXIT_KEEP_REQUESTED: AtomicBool = AtomicBool::new(false);
static TEST_EXIT_DESTROY_REQUESTED: AtomicBool = AtomicBool::new(false);
static TEST_NOTICE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static TEST_SETTINGS_CHOICE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static TEST_SETTINGS_PROMPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn request_notice(hwnd: HWND, message: &str) {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        *TEST_NOTICE.lock().unwrap()=Some(message.to_string());
    } else {
        post_event(hwnd,PendingEvent::Notice{msg:message.to_string()});
    }
}

unsafe fn operation_failed(hwnd: HWND, message: &str, interactive: bool) {
    let app=state(hwnd);
    if !app.busy { app.status=message.to_string(); }
    app.pstate.toast=if crate::time_sync::is_admin_required(message) { "请使用管理员权限运行".into() } else {message.to_string()};
    app.pstate.toast_error=true;
    app.pstate.toast_tick=10;
    if interactive {request_notice(hwnd,message);}
}

unsafe fn choose_time_hook(hwnd: HWND, kind: &str) {
    match crate::system_settings::apply_time_hook(kind) {
        Ok(message)=>{
            let app=state(hwnd);
            app.cfg.time.apply=kind.into();
            app.status=message.clone(); app.pstate.toast=message;
            app.pstate.toast_error=false; app.pstate.toast_tick=8;
            save_app(app);
        },
        Err(message)=>operation_failed(hwnd,&message,true),
    }
}
pub fn take_test_opened_url() -> Option<String> { TEST_OPENED_URL.lock().unwrap().take() }

/// 主题 → 是否深色。system 时读注册表 AppsUseLightTheme（0=深色）。
/// 历史 BUG：`dark` 从初始化起就是 false，从未按主题计算 ⇒ 深色/跟随完全失效。
fn is_dark(theme: &str) -> bool {
    match theme {
        "dark" => true,
        "light" => false,
        _ => {
            use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
            let sub: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let val: Vec<u16> = "AppsUseLightTheme".encode_utf16().chain(std::iter::once(0)).collect();
            let mut data: u32 = 1;
            let mut cb: u32 = 4;
            let rc = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    sub.as_ptr(),
                    val.as_ptr(),
                    RRF_RT_REG_DWORD,
                    std::ptr::null_mut(),
                    &mut data as *mut u32 as *mut core::ffi::c_void,
                    &mut cb,
                )
            };
            if rc == 0 {
                data == 0
            } else {
                false
            }
        }
    }
}

/// 把正在编辑的缓冲区写回配置。
/// 历史 BUG：只有回车/失焦才提交，而"再次点击同一格"会用 cfg 里的旧值重置 buf
/// ⇒ 刚输入的内容被清空（用户看到的"多点击一次就清空"）。
fn commit_edit(app: &mut App)->bool {
    if app.pstate.editing {
        if let Some(f) = Some(app.pstate.focus) {
            if !matches!(f, pv::Field::None) {
                let buf = app.pstate.buf.clone();
                let dns_changed=matches!(f,pv::Field::Dns1|pv::Field::Dns2)&&pv::field_text(&app.cfg,f,"",false)!=buf;
                if let Err(error)=pv::set_field(&mut app.cfg,f,&buf){app.pstate.toast=error;app.pstate.toast_error=true;app.pstate.toast_tick=10;return false;}
                if dns_changed{app.dns_dirty=true;}
            }
        }
    }
    true
}

fn save_app(app: &mut App) -> bool {
    if app.in_panel && !app.saving_panel { return true; }
    if app.cfg==app.saved_cfg { return true; }
    UI_CONFIG_WRITES.fetch_add(1,Ordering::Relaxed);
    if let Err(e)=crate::cfg::save_cfg(&app.cfg) {
        app.status="保存失败，输入已保留。详情见日志".into();
        app.pstate.toast=app.status.clone(); app.pstate.toast_tick=10;
        app.pstate.toast_error=true;
        crate::event_log::record(crate::event_log::Source::App,crate::event_log::Level::Error,
            &format!("保存配置失败：{e}。请检查目录权限或文件占用后重试"));
        false
    } else {
        if app.cfg.app.title!=app.saved_cfg.app.title {
            unsafe { SetWindowTextW(app.hwnd,wide(&app.cfg.app.title).as_ptr()); }
        }
        app.saved_cfg=app.cfg.clone();
        if app.status.starts_with("保存失败") { app.status="配置已保存".into(); }
        if app.pstate.toast.starts_with("保存失败") {
            app.pstate.toast.clear();
            app.pstate.toast_error=false;
        }
        true
    }
}

static UI_CONFIG_WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn username_for(account: &str, role: usize, custom_domain: &str) -> String {
    let account=account.trim();
    let domain=custom_domain.trim().trim_start_matches('@');
    if !domain.is_empty() {
        return format!("{}@{}",account.split('@').next().unwrap_or(""),domain);
    }
    let domain=match role {0=>"stu.nchu.edu.cn",1=>"nchu.edu.cn",2=>"kjxy.nchu.edu.cn",_=>""};
    if account.is_empty() || domain.is_empty() { account.into() }
    else { format!("{}@{}",account.split('@').next().unwrap_or(""),domain) }
}

unsafe fn start_connect(hwnd: HWND) {
    let app=state(hwnd);
    if app.busy || primary_disconnect(app) { return; }
    if app.campus_after_vpn.is_some(){return;}
    if app.vpn_recovery_pending{
        app.campus_after_vpn=Some(app.active_mode);app.status="正在恢复上次 VPN 网络，恢复后继续连接校园网".into();return;
    }
    if fusion_actions::vpn_needs_local_cleanup(app){
        cancel_ime(hwnd);windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
        app.settings_confirm=Some((Confirmation::CampusFromVpn(app.active_mode),0));InvalidateRect(hwnd,std::ptr::null(),0);return;
    }
    fusion_actions::cancel_vpn_preflight(app);
    app.vpn_auto_pending=false;app.vpn_retry.stop();app.vpn_retry_ready=false;
    app.manual_off=false; app.retry.start();
    app.link_paused=false;
    if !app.session_active {
        app.active_cfg=None; app.authenticated_ip.clear();
        app.active_password=app.login.password.clone();
    }
    do_connect(hwnd);
}

fn clear_link_display(app: &mut App) {
    app.stats.ipv4.clear(); app.stats.ipv6.clear();
    app.stats.rx_bps=0.0; app.stats.tx_bps=0.0;
    app.stats.used_rx=0; app.stats.used_tx=0; app.stats.up_secs=0;
}

fn can_disconnect(app: &App) -> bool {
    app.connected || app.session_active || app.wifi_cleanup_pending
}

fn primary_disconnect(app: &App) -> bool {
    app.connected || app.wifi_cleanup_pending
}

fn wifi_session_link_down(app: &App) -> bool {
    if app.active_mode!=Mode::Dhcp {return false;}
    let snapshot=snap_for(app.active_mode).lock().unwrap();
    snapshot.epoch==app.network_epoch && snapshot.wifi_associated==Some(false)
}

/// 用户离开已失去物理链路的旧会话时，解除本地保护；不宣称服务器已收到下线。
fn release_local_session(app: &mut App) {
    app.op_seq=app.op_seq.wrapping_add(1);
    connect_operation(app.active_mode).store(app.op_seq,Ordering::Release);
    app.retry.stop(); app.manual_off=true;
    app.connected=false; app.connected_at=None; app.session_active=false;
    app.active_cfg=None; app.active_password.clear(); app.authenticated_ip.clear();
    app.wifi_cleanup_pending=false; app.link_paused=false;
    app.exit_after_disconnect=false;
    app.meter.reset(); clear_link_display(app);
    probe_on(app.active_mode).store(false,Ordering::SeqCst);
    publish_session(app);
}

fn sync_login_stats(app:&mut App) {
    let stats=app.stats.clone();
    app.login.ipv4=stats.ipv4;app.login.ipv6=stats.ipv6;
    app.login.rx_bps=stats.rx_bps;app.login.tx_bps=stats.tx_bps;
    app.login.used_rx=stats.used_rx;app.login.used_tx=stats.used_tx;app.login.up_secs=stats.up_secs;
}

fn connected_probe_error_status(connected: bool, error: Option<&str>) -> Option<String> {
    if !connected { return None; }
    let detail=error?.chars().take(80).collect::<String>();
    Some(format!("已连接，认证探测暂不可用：{}",detail))
}

unsafe fn select_session(hwnd:HWND, mode:Mode) {
    let app=state(hwnd);app.active_mode=mode;sync_login_stats(app);
}
unsafe fn switch_mode(hwnd: HWND, mode: &str) -> bool {
    let app=state(hwnd);let previous=app.cfg.app.mode.clone();
    app.cfg.app.mode=Mode::from_str(mode).as_str().into();
    if !save_app(app){app.cfg.app.mode=previous;return false;}
    select_session(hwnd,Mode::from_str(mode));
    InvalidateRect(hwnd,std::ptr::null(),0);true
}

fn wifi_target<'a>(app: &App, adapters: &'a [crate::netstat::Adapter]) -> Option<&'a crate::netstat::Adapter> {
    let session=app.sessions[Mode::Dhcp.index()].active_cfg.as_ref().unwrap_or_else(||committed_config(app));
    let iface=session.network.iface.trim();
    let ssid=if session.wifi.ssid.trim().is_empty(){"NCHU_Wireless"}else{session.wifi.ssid.trim()};
    let explicit=!iface.is_empty() && !iface.eq_ignore_ascii_case("auto");
    let mut targets=adapters.iter().filter(|a|a.is_wlan && if explicit {
        a.guid.trim_matches(['{','}']).eq_ignore_ascii_case(iface.trim_matches(['{','}']))
    } else {a.ssid.as_deref()==Some(ssid)});
    let target=targets.next()?;
    if targets.next().is_some(){None}else{Some(target)}
}

fn reconcile_wifi_link(app: &mut App, associated: Option<bool>, now: std::time::Instant) {
    let session=app.active_cfg.as_ref().unwrap_or_else(||committed_config(app));
    if session.app.mode!="dhcp" || app.busy { return; }
    if associated==Some(false) && (app.session_active || !app.authenticated_ip.is_empty()) {
        let first_loss=!app.link_paused;
        app.link_paused=true;
        app.connected=false; app.connected_at=None;
        app.retry.success(); // 保留在线意愿，但 Wi-Fi 未关联期间不重试、不主动打开无线。
        probe_on(app.active_mode).store(false,Ordering::SeqCst);
        clear_link_display(app);
        // 失联清理发生在定时器外的状态回调中，立即刷新主页面镜像，避免旧 IP/流量在下一次采样前继续展示。
        sync_login_stats(app);
        if first_loss && !app.manual_off {
            app.status="Wi-Fi 未连接，已暂停自动重连".into();
        }
    } else if associated==Some(true) && app.link_paused {
        app.link_paused=false;
        if !app.manual_off && app.retry.desired && committed_config(app).app.auto_reconnect {
            app.retry.schedule(now);
            app.status="Wi-Fi 已恢复，等待重新认证".into();
        }
    }
}

fn connect_operation(mode:Mode)->&'static std::sync::atomic::AtomicU64{
    static OPERATIONS:[std::sync::atomic::AtomicU64;2]=[std::sync::atomic::AtomicU64::new(0),std::sync::atomic::AtomicU64::new(0)];&OPERATIONS[mode.index()]
}
unsafe fn do_connect(hwnd: HWND) {
    let app = state(hwnd);
    if app.busy {
        return;
    }
    if fusion_actions::vpn_needs_local_cleanup(app)||app.vpn_preflight.is_some()||app.campus_after_vpn.is_some(){
        app.retry.due=None;app.status="校外 VPN 使用中，校园网自动认证已暂停".into();return;
    }
    app.op_seq = app.op_seq.wrapping_add(1);
    let seq = app.op_seq;
    connect_operation(app.active_mode).store(seq,Ordering::Release);
    // 🔴 登录页的输入在 app.login 里，配置里是"完整 username"。
    //    不写回就会出现"明明填了却说请先填写账号"，甚至拿旧账号去拨号。
    if !app.in_panel {
    app.cfg.auth.username=username_for(&app.login.account,app.login.role,&app.cfg.app.domain);
    app.cfg.app.identity=["student","staff","college","other"][app.login.role.min(3)].into();
    // 密码：勾了"记住密码"才落盘（DPAPI 加密），否则只在本次运行内使用
    app.cfg.auth.password_enc = if app.login.remember && !app.login.password.is_empty() {
            crate::cfg::protect(&app.login.password)
        } else {
            String::new()
        };
    if !save_app(app) {
        app.busy = false;
        app.retry.stop();
        InvalidateRect(hwnd, std::ptr::null(), 0);
        return;
    }
    }
    let pwd = app.active_password.clone();
    let session=config_for_session(app);
    app.active_cfg=Some(session.clone());
    app.network_epoch=publish_network_config(&session);
    let entry = session.pppoe.connection_name.clone();
    let user = session.auth.username.clone();
    let server = session.auth.server.clone();
    let mode = session.app.mode.clone();
    let ssid = session.wifi.ssid.clone();
    let wifi_pwd = session.wifi.password.clone();
    let pwd = pwd;
    app.busy = true;
    probe_on(app.active_mode).store(false,Ordering::SeqCst);
    app.status = if app.active_mode == Mode::Dhcp {
        "正在启用无线网卡，尝试连接 Wi-Fi…".into()
    } else {
        "正在连接…".into()
    };
    log(&format!("[连接] 开始 mode={} 有密码={}", app.cfg.app.mode, !pwd.is_empty()));
    InvalidateRect(hwnd, std::ptr::null(), 0);
    let hw = hwnd as isize;
    let origin_mode=app.active_mode;

    std::thread::spawn(move || {
        let mut ok = false;
        let mut msg = String::new();
        if user.trim().is_empty() {
            msg = "请先填写账号".into();
        } else {
            if mode == "dhcp" {
                match crate::portal::wifi_connect_on(&ssid, &wifi_pwd,Some(&session.network.iface)) {
                    Ok(_) => {
                        // 🔴 认证密码必须是**账号密码**，不是 Wi-Fi 密码。
                        //    之前传 &wifi_pwd，而 NCHU_Wireless 是开放网络（密码为空），
                        //    portal 收到空密码 ⇒ 直接 login_error。
                        // 取「连到目标 SSID 的无线网卡」的地址作为认证 IP
                        if connect_operation(origin_mode).load(Ordering::Acquire)!=seq{return;}
                        post_network_event(hw as HWND,origin_mode,PendingEvent::ConnectProgress{seq,message:"Wi-Fi 已连接，正在获取 IPv4…".into()});
                        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(3);
                        let mut link=crate::netstat::sample_for_config(&session);
                        while link.ipv4.is_empty()&&std::time::Instant::now()<deadline{
                            if connect_operation(origin_mode).load(Ordering::Acquire)!=seq{return;}
                            std::thread::sleep(std::time::Duration::from_millis(100));link=crate::netstat::sample_for_config(&session);
                        }
                        if connect_operation(origin_mode).load(Ordering::Acquire)!=seq{return;}
                        let wifi_ip=link.ipv4;
                        if wifi_ip.is_empty(){
                            post_network_event(hw as HWND,origin_mode,PendingEvent::Connect{seq,ok:false,msg:"Wi-Fi 已连接，仍在等待分配 IPv4".into()});return;
                        }
                        post_network_event(hw as HWND,origin_mode,PendingEvent::SessionLink{seq,iface:link.iface_id,ip:wifi_ip.clone()});
                        if !session.network.dns1.trim().is_empty() || !session.network.dns2.trim().is_empty() {
                            if let Err(e)=crate::system_settings::apply_dns(&session) {
                                post_network_event(hw as HWND,origin_mode,PendingEvent::Connect{seq,ok:false,msg:format!("DNS 未应用：{}",e)});
                                return;
                            }
                        }
                        if connect_operation(origin_mode).load(Ordering::Acquire)!=seq{return;}
                        post_network_event(hw as HWND,origin_mode,PendingEvent::ConnectProgress{seq,message:"正在尝试校园网认证…".into()});
                        let p = crate::portal::LoginParams {
                            host: &server,
                            user: &user,
                            pwd: &pwd,
                            local_ip: Some(&wifi_ip),
                            ac_id: "auto",
                            n: "200",
                            type_field: "1",
                        };
                        match crate::portal::login(&p) {
                            Ok(m) => { ok = true; msg = m; }
                            Err(e) => msg = e,
                        }
                    }
                    Err(e) => msg = e,
                }
            } else {
                let resolved=crate::ras::resolve_entry(&entry);
                match resolved.and_then(|entry| {
                    post_network_event(hw as HWND,origin_mode,PendingEvent::SessionRas{seq,entry:entry.clone()});
                    ras_dial(&entry,&user,&pwd)
                }) {
                    Ok(m) => {
                        if !session.network.dns1.trim().is_empty() || !session.network.dns2.trim().is_empty() {
                            match crate::system_settings::apply_dns(&session) {
                                Ok(_) => { ok=true; msg=m; }
                                Err(e) => {
                                    // 拨号已经成功，DNS失败不能伪报整个会话未连接。
                                    ok=true; msg=format!("{}；DNS 未应用：{}",m,e);
                                }
                            }
                        } else { ok = true; msg = m; }
                    }
                    Err(e) => msg = e,
                }
            }
        }
        post_network_event(hw as HWND,origin_mode, PendingEvent::Connect { seq, ok, msg });
    });
}

unsafe fn disconnect(hwnd: HWND) {
    let app = state(hwnd);
    if app.busy { return; }
    app.op_seq = app.op_seq.wrapping_add(1);
    let seq = app.op_seq;
    connect_operation(app.active_mode).store(seq,Ordering::Release);
    app.busy = true;
    let session=config_for_session(app);
    let entry = session.pppoe.connection_name.clone();
    // 🔴 两种模式断开方式不同：PPPoE 断拨号，DHCP 必须走 portal 下线。
    //    旧实现一律 rasdial /disconnect ⇒ DHCP 模式下"断不开"。
    let mode = session.app.mode.clone();
    let server = session.auth.server.clone();
    let user = session.auth.username.clone();
    let logout_already_done=mode=="dhcp" && app.wifi_cleanup_pending && !app.session_active;
    let previous_ip = if !app.authenticated_ip.is_empty(){app.authenticated_ip.clone()}else{app.stats.ipv4.clone()};
    app.retry.stop();
    app.manual_off = true;   // 手动断开：禁止自动重连接管
    app.link_paused=false;
    if mode=="dhcp" && previous_ip.trim().is_empty() { clear_link_display(app); }
    probe_on(app.active_mode).store(false, Ordering::SeqCst);
    app.status = if logout_already_done { "正在断开 Wi-Fi…".into() }
        else if mode == "dhcp" { "正在断开认证…".into() } else { "正在断开…".into() };
    InvalidateRect(hwnd, std::ptr::null(), 0);
    let hw = hwnd as isize;
    let origin_mode=app.active_mode;
    std::thread::spawn(move || {
        let mut msg = String::new();
        let mut auth_ok = false;
        let mut wifi_ok = mode != "dhcp";
        if mode == "dhcp" {
            let link = crate::netstat::sample_for_config(&session);
            let wifi_iface = if !session.network.iface.trim().is_empty() && session.network.iface!="auto" {
                session.network.iface.clone()
            } else { link.iface_id };
            let last_ip = if !link.ipv4.is_empty() { Some(link.ipv4) }
                else if !previous_ip.trim().is_empty() { Some(previous_ip) }
                else { None };
            if logout_already_done {
                auth_ok=true;
                match crate::portal::wifi_disconnect_on(Some(&wifi_iface)) {
                    Ok(wifi)=>{wifi_ok=true;msg=format!("已断开；{}",wifi);},
                    Err(error)=>msg=format!("认证已下线；{}",error),
                }
            } else if let Some(ip) = last_ip.as_deref() {
                let p = crate::portal::LoginParams {
                    host: &server,
                    local_ip: Some(ip),
                    user: &user,
                    pwd: "",
                    ac_id: "auto",
                    n: "200",
                    type_field: "1",
                };
                match crate::portal::logout(&p) {
                    Ok(m) => {
                        auth_ok = true;
                        match crate::portal::wifi_disconnect_on(Some(&wifi_iface)) {
                            Ok(wifi) => { wifi_ok = true; msg = format!("{}；{}", m, wifi); }
                            Err(e) => msg = format!("{}；{}", m, e),
                        }
                    }
                    Err(e) => msg = e,
                }
            } else {
                msg = "未取得认证地址，未确认下线；未请求断开 Wi-Fi".into();
            }
        } else {
            match ras_disconnect(&entry) {
                Ok(m) => { auth_ok = true; msg = m; }
                Err(e) => msg = e,
            }
        }
        crate::log(&format!("[断开] mode={} -> {}", mode, msg));
        let done_ok = auth_ok && wifi_ok;
        post_network_event(hw as HWND,origin_mode, PendingEvent::Disconnect { seq, ok: done_ok, auth_ok, wifi_ok, msg });
    });
}

/// 外部保留的无线会话也先请求 portal 下线；不清除不相关的 PPPoE 状态。
unsafe fn disconnect_unmanaged_wifi(hwnd:HWND,iface:String,ip:String) {
    let visible=state(hwnd).active_mode;select_session(hwnd,Mode::Dhcp);
    start_unmanaged_wifi(hwnd,iface,ip);select_session(hwnd,visible);
}
unsafe fn start_unmanaged_wifi(hwnd: HWND, iface: String, ip: String) {
    let app=state(hwnd);
    if app.busy {return;}
    app.op_seq=app.op_seq.wrapping_add(1);
    let seq=app.op_seq;
    connect_operation(app.active_mode).store(seq,Ordering::Release);
    app.busy=true; app.status="正在断开无线认证…".into();
    let cfg=app.cfg.clone();
    if !app.session_active {
        app.retry.stop(); app.manual_off=true; app.link_paused=false;
        probe_on(app.active_mode).store(false,Ordering::SeqCst);
        clear_link_display(app);
    }
    let hw=hwnd as isize;
    let origin_mode=Mode::Dhcp;
    std::thread::spawn(move||{
        let outcome=if ip.is_empty() {Err("未取得目标无线认证地址，未请求断开 Wi-Fi".into())} else {
            let params=crate::portal::LoginParams{host:&cfg.auth.server,user:&cfg.auth.username,pwd:"",local_ip:Some(&ip),ac_id:"auto",n:"200",type_field:"1"};
            crate::portal::logout(&params).and_then(|_|crate::portal::wifi_disconnect_on(Some(&iface)))
        };
        let msg=match outcome {Ok(msg)=>msg,Err(msg)=>msg};
        crate::log(&format!("[断开 Wi-Fi] {}",msg));
        post_network_event(hw as HWND,origin_mode,PendingEvent::UnmanagedWifiDisconnect{seq,msg});
    });
    InvalidateRect(hwnd,std::ptr::null(),0);
}

/// 打开日志：确保文件存在（没有就先写一行），再用资源管理器定位到该文件。
/// 旧实现只 ShellExecute 打开 %TEMP% 目录，而 `log()` 从未被调用过 ⇒ 日志文件根本不存在，
/// 用户点「查看日志」当然什么都看不到。
fn open_log() {
    let p = log_path();
    if !p.exists() {
        log("（此前无日志，此行由「查看日志」创建）");
    }
    let path = p.to_string_lossy().to_string();
    crate::gfx::diag(&format!("[log] 打开 {}", path));
    use std::os::windows::process::CommandExt;
    let mut c = std::process::Command::new("explorer.exe");
    c.arg(format!("/select,{}", path));
    c.creation_flags(0x0800_0000);
    if c.spawn().is_ok() {
        return;
    }
    if let Some(dir) = p.parent() {
        let mut c2 = std::process::Command::new("explorer.exe");
        c2.arg(dir.to_string_lossy().to_string());
        c2.creation_flags(0x0800_0000);
        let _ = c2.spawn();
    }
}

unsafe fn enter_panel(hwnd: HWND) {
    if state(hwnd).in_panel{return;}
    cancel_ime(hwnd);
    let app = state(hwnd);
    app.panel_original=Some(app.cfg.clone());
    app.in_panel = true;
    app.pstate = pv::Panel::default();
    if app.settings_job.is_some() {
        app.pstate.toast="配置已保存，正在应用系统设置…".into();app.pstate.toast_tick=10;
    } else if app.saved_cfg.system_pending.any() {
        app.pstate.toast="系统设置尚未应用，请保存重试".into();
        app.pstate.toast_error=true;app.pstate.toast_tick=10;
    }
    app.pstate.adapters=snap_for(app.active_mode).lock().unwrap().adapters.clone();
    app.login.hover = Hit::None;
    app.fusion.chrome_hover = None;
    app.char_decoder.clear();
    dump_ui(hwnd);
    InvalidateRect(hwnd, std::ptr::null(), 0);
}

unsafe fn exit_panel(hwnd: HWND) {
    cancel_ime(hwnd);
    let app=state(hwnd);
    if let Some(original)=app.panel_original.take(){app.cfg=original;}
    app.pstate.cancel_edit();app.pstate.hover=pv::Field::None;app.login.hover=Hit::None;app.fusion.chrome_hover=None;app.in_panel=false;app.dns_dirty=false;app.char_decoder.clear();app.settings_leave=None;app.settings_confirm=None;
    app.dark=is_dark(&app.cfg.app.theme);apply_backdrop(hwnd,&app.cfg.appearance.style);
    if app.cfg.appearance.icon.is_empty(){reset_icon(hwnd,app);}else{let path=app.cfg.appearance.icon.clone();apply_icon_from_file(hwnd,app,&path);}
    if let Some(g)=app.gfx.as_mut(){g.clear_bg();if app.cfg.appearance.bg_mode=="full"&&!app.cfg.appearance.bg_image.is_empty(){g.resume_background(&app.cfg.appearance.bg_image,app.cfg.appearance.blur,app.cfg.appearance.sheet_blur);}}
    cleanup_assets(app,false);
    dump_ui(hwnd);InvalidateRect(hwnd,std::ptr::null(),0);
}

fn settings_dirty(app:&App)->bool {
    app.in_panel&&(app.panel_original.as_ref().is_some_and(|original|original!=&app.cfg)
        ||(app.pstate.editing&&app.pstate.buf!=app.pstate.edit_original))
}


unsafe fn prepare_settings_leave(hwnd:HWND,target:SettingsLeave)->bool {
    if !settings_dirty(state(hwnd)){return true;}
    if std::env::var_os("SRUN_TEST_MODE").is_some(){TEST_SETTINGS_PROMPTS.fetch_add(1,Ordering::Relaxed);return apply_settings_leave(hwnd,target,TEST_SETTINGS_CHOICE.swap(0,Ordering::Relaxed));}
    cancel_ime(hwnd);windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
    let app = state(hwnd);
    app.login.hover = Hit::None;
    app.pstate.hover = pv::Field::None;
    app.fusion.chrome_hover = None;
    app.settings_confirm=Some((Confirmation::Settings(target),0));InvalidateRect(hwnd,std::ptr::null(),0);false
}
unsafe fn finish_settings_confirm(hwnd:HWND,index:usize){
    let Some((target,_))=state(hwnd).settings_confirm.take()else{return;};
    match target{
        Confirmation::Settings(target)=>if apply_settings_leave(hwnd,target,match index{1=>2,2=>1,_=>0}){complete_settings_leave(hwnd,target);},
        Confirmation::CampusFromVpn(mode)=>if index==1{state(hwnd).campus_after_vpn=Some(mode);fusion_actions::disconnect_vpn(hwnd);},
        Confirmation::CampusReachable=>{},
    }
    InvalidateRect(hwnd,std::ptr::null(),0);
}
unsafe fn apply_settings_leave(hwnd:HWND,target:SettingsLeave,choice:usize)->bool {
    match choice{
        1=>{
            if !save_settings(hwnd){InvalidateRect(hwnd,std::ptr::null(),0);return false;}
            let app=state(hwnd);
            if app.settings_job.is_some(){app.settings_leave=Some(target);app.pstate.toast="正在应用系统设置，完成后继续…".into();InvalidateRect(hwnd,std::ptr::null(),0);return false;}
            if app.pstate.toast_error||app.saved_cfg.system_pending.any(){return false;}
            exit_panel(hwnd);true
        },
        2=>{exit_panel(hwnd);true},
        _=>{InvalidateRect(hwnd,std::ptr::null(),0);false},
    }
}

unsafe fn cancel_panel(hwnd:HWND){if prepare_settings_leave(hwnd,SettingsLeave::Return)&&state(hwnd).in_panel{exit_panel(hwnd);}}

unsafe fn complete_settings_leave(hwnd:HWND,target:SettingsLeave){
    if state(hwnd).in_panel{exit_panel(hwnd);}
    match target{SettingsLeave::Return=>{},SettingsLeave::Navigate(page)=>fusion_actions::navigate(hwnd,page),SettingsLeave::Close=>exit_app(hwnd),SettingsLeave::Exit(keep)=>request_exit(hwnd,keep)}
}

unsafe fn save_settings(hwnd:HWND)->bool {
    let app=state(hwnd);
    if app.settings_job.is_some() {
        app.pstate.toast="系统设置正在应用，请稍候再保存".into();app.pstate.toast_tick=10;return false;
    }
    if !commit_edit(app){return false;}
    let before=app.saved_cfg.clone();
    app.cfg.system_pending=crate::system_settings::pending_changes(&before,&app.cfg);
    app.saving_panel=true;let saved=save_app(app);app.saving_panel=false;
    if !saved{app.cfg.system_pending=before.system_pending;return false;}
    app.panel_original=Some(app.cfg.clone());app.dns_dirty=false;
    app.login.boot=app.cfg.app.boot;app.login.silent=app.cfg.app.silent_start;app.login.auto=app.cfg.app.auto_connect;app.login.auto_reconnect=app.cfg.app.auto_reconnect;
    app.login.keep_alive=app.cfg.app.keep_alive;app.login.tray=app.cfg.app.close_to_tray;app.login.exit_after_connect=app.cfg.app.exit_after_connect;
    if before.vpn.username!=app.cfg.vpn.username{app.fusion.username=app.cfg.vpn.username.clone();app.fusion.username_edit=crate::text_edit::TextEdit::default();}
    if before.vpn.password_enc!=app.cfg.vpn.password_enc&&app.cfg.vpn.remember_password{app.fusion.password=crate::cfg::unprotect(&app.cfg.vpn.password_enc);app.fusion.password_edit=crate::text_edit::TextEdit::default();}
    app.fusion.remember=app.cfg.vpn.remember_password;app.fusion.auto=app.cfg.vpn.auto_connect;
    if !app.fusion.vpn.active(){app.fusion.internet_only_campus=app.cfg.vpn.internet_only_campus;}
    app.pstate.editing=false;app.pstate.toast_tick=10;app.pstate.toast_error=false;
    app.pstate.toast="设置已保存".into();
    if app.saved_cfg.system_pending.any() {
        let snapshot=app.saved_cfg.clone();let owner=hwnd as isize;
        app.settings_seq=app.settings_seq.wrapping_add(1);let seq=app.settings_seq;
        match std::thread::Builder::new().name("apply-settings".into()).spawn(move|| {
            let (pending,errors)=std::panic::catch_unwind(||crate::system_settings::apply_pending(&snapshot))
                .unwrap_or_else(|_|(snapshot.system_pending,vec!["系统设置任务异常，请保存重试".into()]));
            post_event(owner as HWND,PendingEvent::SettingsApplied{seq,pending,errors});
        }) {
            Ok(job)=>{app.settings_job=Some(job);app.pstate.toast="配置已保存，正在应用系统设置…".into();},
            Err(error)=>{app.pstate.toast_error=true;app.pstate.toast=format!("配置已保存，任务启动失败：{error}；请保存重试");},
        }
    }
    cleanup_assets(app,false);
    app.status=app.pstate.toast.clone();
    select_session(hwnd,Mode::from_str(&app.cfg.app.mode));true
}

unsafe fn finish_settings(hwnd:HWND,pending:crate::cfg::SystemPending,mut errors:Vec<String>) {
    let app=state(hwnd);
    if let Some(job)=app.settings_job.take(){let _=job.join();}
    // Acknowledgements update saved metadata only; edits made while applying remain drafts.
    let mut committed=app.saved_cfg.clone();committed.system_pending=pending;
    if committed!=app.saved_cfg {
        UI_CONFIG_WRITES.fetch_add(1,Ordering::Relaxed);
        match crate::cfg::save_cfg(&committed) {
            Ok(())=>{
                app.saved_cfg=committed;app.cfg.system_pending=pending;
                if let Some(original)=app.panel_original.as_mut(){original.system_pending=pending;}
            },
            Err(error)=>errors.push(format!("应用结果未保存：{error}；请保存重试")),
        }
    }
    app.pstate.toast_error=!errors.is_empty();app.pstate.toast_tick=10;
    app.pstate.toast=if errors.is_empty(){"设置已保存并应用".into()}
        else{format!("配置已保存，系统未全部应用：{}；保存可重试",errors.join("；"))};
    app.status=app.pstate.toast.clone();
    crate::event_log::record(crate::event_log::Source::App,
        if errors.is_empty(){crate::event_log::Level::Success}else{crate::event_log::Level::Warning},&app.status);
    if let Some(target)=app.settings_leave.take(){
        if errors.is_empty()&&!pending.any(){
            if settings_dirty(app){app.pstate.toast="系统设置已应用，但有新的更改，请重新确认后离开".into();app.pstate.toast_tick=10;}
            else{complete_settings_leave(hwnd,target);}
        }
    }
}

/// 按 DIP 指定宽高调整窗口（物理尺寸 = DIP × scale）
fn fit_window_origin(x:i32,y:i32,width:i32,height:i32,work:&RECT)->(i32,i32){
    (x.clamp(work.left,(work.right-width).max(work.left)),y.clamp(work.top,(work.bottom-height).max(work.top)))
}

unsafe fn current_work_area(hwnd:HWND)->Option<RECT>{
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW,MonitorFromWindow,MONITORINFO,MONITOR_DEFAULTTONEAREST};
    let mut monitor=MONITORINFO::default();monitor.cbSize=std::mem::size_of::<MONITORINFO>()as u32;
    (GetMonitorInfoW(MonitorFromWindow(hwnd,MONITOR_DEFAULTTONEAREST),&mut monitor)!=0).then_some(monitor.rcWork)
}
unsafe fn panel_height(hwnd:HWND,requested:f32,scale:f32,page:usize)->f32{
    current_work_area(hwnd).map_or(requested,|work|requested.min((work.bottom-work.top)as f32/scale)).max(pv::page_min_height(page)as f32)
}
unsafe fn resize_dip(hwnd: HWND, w_dip: f32, h_dip: f32, scale: f32) {
    let work=current_work_area(hwnd);
    let width=work.map_or(w_dip,|area|crate::viewport::fit_width(w_dip,area.right-area.left,scale));
    let w = (width * scale).round() as i32;
    let h = (h_dip * scale).round() as i32;
    let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    GetWindowRect(hwnd, &mut r);
    let (x,y)=work.map_or((r.left,r.top),|work|fit_window_origin(r.left,r.top,w,h,&work));
    // SWP_FRAMECHANGED：否则首次调整后 GetClientRect 仍是未重算的旧值
    SetWindowPos(hwnd, std::ptr::null_mut(), x, y, w, h, 0x0004 | 0x0010 | 0x0020);
}

/// 按内容高度（DIP）调整窗口，宽度保持不变
unsafe fn resize_to(hwnd: HWND, height_dip: f32, scale: f32) {
    let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    GetWindowRect(hwnd, &mut r);
    let w = r.right - r.left;
    let h = (height_dip * scale).round() as i32;
    // SWP_FRAMECHANGED(0x0020) 必须带：否则首次调整后 GetClientRect 仍是未重算的旧值
    // （实测缺它会得到 800-16 × 625-16，布局按错误尺寸排一次）
    SetWindowPos(hwnd, std::ptr::null_mut(), r.left, r.top, w, h, 0x0004 | 0x0010 | 0x0020);
}

unsafe fn do_sync(hwnd: HWND) {
    do_sync_mode(hwnd,true);
}

unsafe fn do_sync_mode(hwnd: HWND, manual_action: bool) {
    let app = state(hwnd);
    if app.time_busy { return; }
    app.time_seq = app.time_seq.wrapping_add(1);
    let seq = app.time_seq;
    app.time_busy = true;
    let config=if manual_action{&app.cfg}else{committed_config(app)};
    let m = config.time.method.clone();
    let n = config.time.ntp.clone();
    let hu = config.time.http_url.clone();
    let man = if manual_action { config.time.manual.clone() } else { String::new() };
    let h = config.auth.server.clone();
    let en = manual_action || config.time.enabled;
    app.status = "正在校时…".into();
    InvalidateRect(hwnd, std::ptr::null(), 0);
    let hw = hwnd as isize;
    std::thread::spawn(move || {
        let c = TimeCfgRef {
            enabled: en,
            method: &m,
            ntp: &n,
            http_url: &hu,
            manual: &man,
            host: &h,
        };
        let r = time_sync_do(&c);
        let ok=r.is_ok();
        let msg = r.unwrap_or_else(|e| e);
        post_event(hw as HWND, PendingEvent::Time { seq, ok, interactive:manual_action, msg });
    });
}

unsafe fn clear_hook(hwnd: HWND) {
    if state(hwnd).in_panel {
        let app=state(hwnd);if !commit_edit(app){return;}app.cfg.time.apply="none".into();
        app.pstate.toast="保存后移除开机校时".into();app.pstate.toast_error=false;app.pstate.toast_tick=10;return;
    }
    choose_time_hook(hwnd,"none");
    InvalidateRect(hwnd, std::ptr::null(), 0);
}


/// 文本显示宽度（用于 caret 定位）
unsafe fn text_width(hdc: *mut c_void, f: *mut c_void, s: &str) -> i32 {
    SelectObject(hdc, f);
    let u: Vec<u16> = s.encode_utf16().collect();
    let mut sz: SIZE = std::mem::zeroed();
    GetTextExtentPoint32W(hdc, u.as_ptr(), u.len() as i32, &mut sz);
    sz.cx
}


/// 只重绘某一个命中目标对应的矩形（用于 hover 局部刷新）
unsafe fn invalidate_hit(hwnd: HWND, l: &login::Layout, h: login::Hit, scale: f32) {
    let s = |v: i32| (v as f32 * scale).round() as i32;
    let r = match h {
        login::Hit::Account => l.account,
        login::Hit::Password => l.password,
        login::Hit::Role => l.role,
        login::Hit::Eye => l.eye,
        login::Hit::Remember => login::R { x: l.remember.x, y: l.remember.y, w: l.remember.w + s(140), h: l.remember.h },
        login::Hit::Auto => login::R { x: l.auto.x, y: l.auto.y, w: l.auto.w + s(140), h: l.auto.h },
        login::Hit::Boot => login::R { x: l.boot.x, y: l.boot.y, w: l.boot.w + s(140), h: l.boot.h },
        login::Hit::Silent => login::R { x: l.silent.x, y: l.silent.y, w: l.silent.w + s(140), h: l.silent.h },
        login::Hit::Login => l.login,
        login::Hit::Adv => l.foot_adv,
        login::Hit::Log => l.foot_log,
        login::Hit::Min => l.tb_min,
        login::Hit::Max => l.tb_max,
        login::Hit::Close => l.tb_close,
        _ => return,
    };
    let pad = s(4);
    let big = login::R { x: r.x - pad, y: r.y - pad, w: r.w + pad * 2, h: r.h + pad * 2 };
    let mut rc = windows_sys::Win32::Foundation::RECT {
        left: big.x,
        top: big.y,
        right: big.x + big.w,
        bottom: big.y + big.h,
    };
    InvalidateRect(hwnd, &mut rc, 0);
}


/// 调整外观页数值字段（i: 0=登录区模糊 1=登录区遮罩 2=背景模糊 3=背景蒙层）
fn adjust_num(cfg: &mut crate::cfg::Config, i: usize, delta: f32) {
    let clamp = |v: f32, lo: f32, hi: f32| v.max(lo).min(hi);
    match i {
        0 => cfg.appearance.sheet_blur = clamp(cfg.appearance.sheet_blur + delta, 0.0, 48.0),
        1 => cfg.appearance.sheet_alpha = clamp(cfg.appearance.sheet_alpha + delta / 100.0, 0.0, 1.0),
        2 => cfg.appearance.blur = clamp(cfg.appearance.blur + delta, 0.0, 48.0),
        3 => cfg.appearance.veil = clamp(cfg.appearance.veil + delta / 100.0, 0.0, 1.0),
        _ => {}
    }
}

/// 显示 caret 并定位到当前字段文本末尾
/// 点亮光标相位。
/// 位置不在这里算：由 render_login / render_panel 用**当前文本**实时量宽后绘制，
/// 这样光标永远紧跟最后一个字符（此前用状态缓存，编辑后位置会滞后一格）。
/// 也不能用系统 CreateCaret：本窗口是 WS_EX_NOREDIRECTIONBITMAP + DComp，无重定向表面。
unsafe fn show_caret(hwnd: HWND) {
    let app = state(hwnd);
    if app.in_panel {
        app.pstate.caret_on = true;
    } else {
        app.login.caret_on = true;
    }
}

unsafe fn hide_caret(hwnd: HWND) {
    let app = state(hwnd);
    app.login.caret_on = false;
    app.pstate.caret_on = false;
}


/// 按样式设置 DWM 系统背景材质：0=无 2=Mica 3=Acrylic 4=Mica Alt
fn apply_backdrop(hwnd: HWND, style: &str) {
    let mat: i32 = match style {
        "mica" => 2,
        "acrylic" => 3,
        "mica_alt" => 4,
        _ => 0,
    };
    unsafe {
        let dark=state(hwnd).dark as i32;
        let _=DwmSetWindowAttribute(hwnd,20,&dark as *const i32 as *const c_void,std::mem::size_of::<i32>() as u32);
        let hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE as u32,
            &mat as *const i32 as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );
        crate::gfx::diag(&format!(
            "[backdrop] style={} mat={} hr=0x{:08X}",
            style, mat, hr as u32
        ));
    }
}

unsafe fn init_gfx(hwnd: HWND, app: &mut App, report_error: bool) {
    let mut rc0 = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    GetClientRect(hwnd, &mut rc0);
    match crate::gfx::Gfx::new(
        windows::Win32::Foundation::HWND(hwnd),
        rc0.right as u32,
        rc0.bottom as u32,
        app.dpi * 96.0,
    ) {
        Ok(mut g) => {
            let hi = LoadIconW(GetModuleHandleW(std::ptr::null()), 1 as *const u16);
            if !hi.is_null() {
                g.load_logo(windows::Win32::UI::WindowsAndMessaging::HICON(hi), 64);
            }
            if app.cfg.appearance.bg_mode == "full"
                && !app.cfg.appearance.bg_image.is_empty()
            {
                let p = app.cfg.appearance.bg_image.clone();
                if g.load_bg(&p) {
                    let (b1, b2) = (app.cfg.appearance.blur, app.cfg.appearance.sheet_blur);
                    g.refresh_blurs(b1, b2);
                }
            }
            app.gfx = Some(g);
            if !app.cfg.appearance.icon.is_empty() {
                let icon_path = app.cfg.appearance.icon.clone();
                let _ = apply_icon_from_file(hwnd, app, &icon_path);
            }
        }
        Err(e) => {
            app.gfx = None;
            if report_error {
                if let Ok(p) = std::env::current_exe() {
                    if let Some(d) = p.parent() {
                        let _ = fs::write(d.join("gfx_err.txt"), format!("{:?}", e));
                    }
                }
            }
        }
    }
}

unsafe fn create_ui(hwnd: HWND) {
    let app = state(hwnd);
    let dpi = GetDpiForWindow(hwnd).max(96) as f32 / 96.0;
    app.dpi = dpi;

    // 全自绘：系统 EDIT/CHECKBOX 已废弃，改为 login::paint 绘制
    let account: HWND = std::ptr::null_mut();
    let pwd: HWND = std::ptr::null_mut();
    let role: HWND = std::ptr::null_mut();

    app.fusion.username=app.cfg.vpn.username.clone();app.fusion.remember=app.cfg.vpn.remember_password;app.fusion.auto=app.cfg.vpn.auto_connect;app.fusion.internet_only_campus=app.cfg.vpn.internet_only_campus;
    app.fusion.password=if app.cfg.vpn.remember_password{crate::cfg::unprotect(&app.cfg.vpn.password_enc)}else{String::new()};
    // 初始值
    let u = app.cfg.auth.username.clone();
    let (acct, dom) = match u.split_once('@') {
        Some((a, d)) => (a.to_string(), d.to_string()),
        None => (u.clone(), String::new()),
    };
    app.login.account = acct;
    app.login.role = match dom.as_str() {
        "stu.nchu.edu.cn" => 0,
        "nchu.edu.cn" => 1,
        "kjxy.nchu.edu.cn" => 2,
        "" => 0,
        _ => 3,
    };
    app.login.role=match app.cfg.app.identity.as_str() {"student"=>0,"staff"=>1,"college"=>2,"other"=>3,_=>app.login.role};
    if app.login.role==3 { app.login.account=u; }
    app.login.remember = app.cfg.app.remember_password;
    // 勾了「记住密码」就把上次的密码解密回填（旧实现只存不读 ⇒ 用户以为"记不住"）
    if app.cfg.app.remember_password && !app.cfg.auth.password_enc.is_empty() {
        let pw = crate::cfg::unprotect(&app.cfg.auth.password_enc);
        if !pw.is_empty() {
            app.login.password = pw;
        }
    }
    app.login.auto = app.cfg.app.auto_connect;
    app.login.boot = app.cfg.app.boot;
    app.login.silent = app.cfg.app.silent_start;
    app.login.keep_alive = app.cfg.app.keep_alive;
    app.login.exit_after_connect = app.cfg.app.exit_after_connect;
    app.login.tray = app.cfg.app.close_to_tray;
    app.login.auto_reconnect = app.cfg.app.auto_reconnect;
    let _ = pwd;

    layout(app);
    dump_ui(hwnd);
}

/// 圆角偏好（材质由 apply_backdrop 按配置设置，此处不再重复设，避免两处口径打架）
unsafe fn enable_mica(hwnd: HWND) {
    let round: i32 = 2; // DWMWCP_ROUND
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE as u32,
        &round as *const i32 as *const c_void,
        std::mem::size_of::<i32>() as u32,
    );
}

/// 离屏自检：`SRUN_DUMP=<目录>` 时把登录页与设置面板各渲染一张 BMP 后退出。
///
/// 存在的理由：DComp 窗口被其它全屏窗口遮挡时截图拿不到内容，
/// 但**绘制代码本身对不对**必须能被机器验证 —— 走同一套 render_* 函数，
/// 只把 D2D target 换成离屏可读纹理，因此结果等价于屏幕上的像素。
fn snapshot_background(path: &Path) -> Result<(),String> {
    // 仅用于隔离验收的高对比测试纹理，不读取用户的图片。
    let (w,h)=(128u32,96u32);
    let bytes=54+(w*h*3) as usize;
    let mut bmp=vec![0u8;bytes]; bmp[..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&(bytes as u32).to_le_bytes()); bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); bmp[18..22].copy_from_slice(&w.to_le_bytes());
    bmp[22..26].copy_from_slice(&h.to_le_bytes()); bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    for y in 0..h { for x in 0..w {
        let color=if (x/8+y/8)%2==0 {[218,170,110]} else {[80,110,162]};
        let offset=54+((y*w+x)*3) as usize; bmp[offset..offset+3].copy_from_slice(&color);
    }}
    if let Some(parent)=path.parent() { fs::create_dir_all(parent).map_err(|e|e.to_string())?; }
    fs::write(path,bmp).map_err(|e|e.to_string())
}

unsafe fn self_test(hwnd: HWND) -> std::result::Result<(), String> {
    let dir = std::env::var("SRUN_DUMP").map_err(|_| "无 SRUN_DUMP".to_string())?;
    // 默认只跑当前 DPI；SRUN_DUMP_SCALES=1.0,1.25,1.5,2.0 可批量出图
    let scales: Vec<f32> = std::env::var("SRUN_DUMP_SCALES")
        .unwrap_or_else(|_| "1.25".to_string())
        .split(',')
        .filter_map(|x| x.trim().parse::<f32>().ok())
        .collect();
    let scales = if scales.is_empty() { vec![1.25] } else { scales };

    let app = state(hwnd);
    let mut g = app.gfx.take().ok_or("gfx 未创建（D2D 初始化失败？）".to_string())?;
    let saved_dpi = app.dpi;
    let ver = format!("v{}", VERSION);
    let status = app.status.clone();
    let background=Path::new(&dir).join("fixtures/synthetic-background.bmp");
    if std::env::var_os("SRUN_TEST_MODE").is_some() { snapshot_background(&background)?; }

    let size = || {
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut rc);
        (rc.right.max(1) as u32, rc.bottom.max(1) as u32)
    };

    for sc in &scales {
        let tag = format!("{:.0}", sc * 100.0);
        app.dpi = *sc;

        // ── 登录页 640×500 DIP ──
        resize_dip(hwnd, 640.0, 620.0, *sc);
        let (w, h) = size();
        g.set_dpi(sc * 96.0);
        g.begin_offscreen(w, h)?;
        render_login::paint(
            &mut g, hwnd, &app.login, &app.cfg, &status, app.connected, app.dark, *sc, &ver, app.busy, primary_disconnect(app),
        );
        g.end_offscreen(&format!("{dir}\\login@{tag}.bmp"))?;
        if std::env::var_os("SRUN_TEST_MODE").is_some() {
            let mut fixture=Login::new();
            fixture.ipv4="192.0.2.10".into(); fixture.ipv6="2001:db8::10".into();
            fixture.up_secs=3725; fixture.used_rx=128_000_000; fixture.used_tx=12_400_000;
            fixture.rx_bps=3_400_000.0; fixture.tx_bps=210_000.0;
            g.begin_offscreen(w,h)?;
            render_login::paint(&mut g,hwnd,&fixture,&app.cfg,"已连接",true,app.dark,*sc,&ver,false,true);
            g.end_offscreen(&format!("{dir}\\connected@{tag}.bmp"))?;
            if tag=="125" {
                let mut cfg=app.cfg.clone(); cfg.app.mode="dhcp".into();
                let fixture=Login::new();
                for (scene,status,pending) in [
                    ("wifi-paused","Wi-Fi 未连接，已暂停自动重连",false),
                    ("wifi-cleanup","认证已下线；Wi-Fi 断开失败，请重试",true),
                ] {
                    g.begin_offscreen(w,h)?;
                    render_login::paint(&mut g,hwnd,&fixture,&cfg,status,false,app.dark,*sc,&ver,false,pending);
                    g.end_offscreen(&format!("{dir}\\{scene}@{tag}.bmp"))?;
                }
                for scene in ["role","log","long-input","error"] {
                    let mut fixture=Login::new(); fixture.account="synthetic-user".into();
                    let status=if scene=="error" { "认证失败：合成错误示例，请检查账号或网络" } else { "未连接" };
                    match scene {
                        "role"=>fixture.role_open=true,
                        "log"=>{fixture.show_log=true;fixture.log_lines=vec!["[合成日志] 此图用于检查日志浮层".into(),"[合成日志] 连接失败后保留输入并允许重试".into(),"[合成日志] 不包含真实账号或密码".into()];},
                        "long-input"=>{
                            fixture.account="SYNTHETIC-LONG-ACCOUNT-用于检查长文本与光标边界-".repeat(3);
                            fixture.account_edit.select_all(&fixture.account); fixture.focus=Focus::Account; fixture.caret_on=true;
                            fixture.password="Synthetic secret for layout only".into();
                        },
                        _=>{}
                    }
                    g.begin_offscreen(w,h)?;
                    render_login::paint(&mut g,hwnd,&fixture,&app.cfg,status,false,app.dark,*sc,&ver,false,false);
                    g.end_offscreen(&format!("{dir}\\{scene}@{tag}.bmp"))?;
                }
            }
            let mut log_fixture=Login::new(); log_fixture.account="synthetic-user".into();
            log_fixture.show_log=true; log_fixture.log_scroll=35;
            log_fixture.log_lines=(1..=120).map(|n|format!("[合成日志 {:03}] 历史滚动与标题检查，不含真实凭据",n)).collect();
            g.begin_offscreen(w,h)?;
            render_login::paint(&mut g,hwnd,&log_fixture,&app.cfg,"未连接",false,app.dark,*sc,&ver,false,false);
            g.end_offscreen(&format!("{dir}\\log-scrolled@{tag}.bmp"))?;

            let mut fixture=Login::new(); fixture.account="synthetic-user".into(); fixture.exit_after_connect=true;
            let mut config=app.cfg.clone(); config.appearance.bg_mode="full".into();
            config.appearance.bg_image=background.to_string_lossy().into_owned();
            config.appearance.style="plain".into(); config.appearance.pierce=true;
            config.appearance.veil=0.0; config.appearance.blur=0.0; config.appearance.sheet_blur=24.0;
            if !g.load_bg(&config.appearance.bg_image) { return Err("合成背景加载失败".into()); }
            g.refresh_blurs(0.0,24.0);
            for (scene,alpha) in [("card-blur-low",0.25),("card-blur-high",0.85)] {
                config.appearance.sheet_alpha=alpha;
                g.begin_offscreen(w,h)?;
                render_login::paint(&mut g,hwnd,&fixture,&config,"未连接",false,app.dark,*sc,&ver,false,false);
                g.end_offscreen(&format!("{dir}\\{scene}@{tag}.bmp"))?;
            }
            g.clear_bg();
            if app.cfg.appearance.bg_mode=="full" && !app.cfg.appearance.bg_image.is_empty() {
                g.load_bg(&app.cfg.appearance.bg_image);
                g.refresh_blurs(app.cfg.appearance.blur,app.cfg.appearance.sheet_blur);
            }
            resize_dip(hwnd,crate::viewport::MIN_WIDTH as f32,620.0,*sc);
            let (min_w,min_h)=size(); g.begin_offscreen(min_w,min_h)?;
            render_login::paint(&mut g,hwnd,&fixture,&app.cfg,"未连接",false,app.dark,*sc,&ver,false,false);
            g.end_offscreen(&format!("{dir}\\login-min@{tag}.bmp"))?;
        }

        // ── 设置面板 640×660 DIP，三页签 ──
        resize_dip(hwnd, 720.0, pv::page_ideal_height(0) as f32, *sc);
        app.in_panel = true;
        for page in 0..6usize {
            app.pstate.page = page;
            let (w, h) = size();
            g.set_dpi(sc * 96.0);
            g.begin_offscreen(w, h)?;
            render_panel::paint(&mut g, hwnd, &app.cfg, &app.pstate, app.dark, *sc,fusion_actions::vpn_active(app));
            g.end_offscreen(&format!("{dir}\\panel{page}@{tag}.bmp"))?;
        }
        if tag=="125" && std::env::var_os("SRUN_TEST_MODE").is_some() {
            app.pstate.page=0;
            let mut panel=pv::Panel::default();
            panel.adapters=vec![crate::netstat::Adapter{name:"合成无线网卡 A".into(),guid:"synthetic-a".into(),is_wlan:true,ssid:Some("Srun-Test".into()),ipv4:"192.0.2.10".into()},crate::netstat::Adapter{name:"合成网卡 B".into(),guid:"synthetic-b".into(),is_wlan:false,ssid:None,ipv4:"198.51.100.20".into()}];
            panel.pick_open=true;
            let (w,h)=size(); g.begin_offscreen(w,h)?;
            render_panel::paint(&mut g,hwnd,&app.cfg,&panel,app.dark,*sc,fusion_actions::vpn_active(app));
            g.end_offscreen(&format!("{dir}\\interfaces@{tag}.bmp"))?;
            let mut panel=pv::Panel::default(); panel.page=1;
            panel.toast="请使用管理员权限运行".into(); panel.toast_error=true; panel.toast_tick=8;
            g.begin_offscreen(w,h)?;
            render_panel::paint(&mut g,hwnd,&app.cfg,&panel,app.dark,*sc,fusion_actions::vpn_active(app));
            g.end_offscreen(&format!("{dir}\\time-permission@{tag}.bmp"))?;
        }
        app.in_panel = false;
        app.pstate.page = 0;
    }

    app.dpi = saved_dpi;
    resize_dip(hwnd, 640.0, 620.0, saved_dpi);
    app.gfx = Some(g);
    Ok(())
}

unsafe fn tick_session(hwnd:HWND,now:std::time::Instant) {
    let app=state(hwnd);
                let (sample,online,probe_error,probe_id,sample_id,epoch,wifi_associated)={
                    let sn=snap_for(app.active_mode).lock().unwrap();
                    (sn.sample.clone(),sn.online,sn.probe_error.clone(),sn.probe_id,sn.sample_id,sn.epoch,sn.wifi_associated)
                };
                if epoch==app.network_epoch { reconcile_wifi_link(app,wifi_associated,now); }
                if epoch==app.network_epoch && (app.connected || app.session_active) && !app.manual_off && !app.link_paused {
                    if app.connected && app.last_sample!=sample_id&&!sample.iface_id.is_empty()&&!sample.ipv4.is_empty() {
                        app.last_sample=sample_id;
                        let (rx,tx)=app.meter.sample(&sample.iface_id,sample.rx,sample.tx,now);
                        app.stats.rx_bps=rx; app.stats.tx_bps=tx;
                        app.stats.used_rx=app.meter.received; app.stats.used_tx=app.meter.sent;
                        app.stats.ipv4=sample.ipv4; app.stats.ipv6=sample.ipv6;
                    }
                    if app.last_probe!=probe_id {
                        app.last_probe=probe_id;
                        match online {
                            None if !app.busy && app.connected => {
                                if let Some(status)=connected_probe_error_status(app.connected,probe_error.as_deref()) {
                                    app.status=status;
                                }
                            },
                            Some(false) if !app.busy => {
                                app.connected=false;app.connected_at=None;clear_link_display(app);
                                app.status=if committed_config(app).app.auto_reconnect {"会话已断开，正在检测并等待重连"} else {"会话已断开；开启断线自动重连可自动恢复"}.into();
                            },
                            Some(true) if !app.busy => {
                                if !app.connected {app.connected=true;app.connected_at=Some(now);app.meter.reset();}
                                if app.status.starts_with("连接状态未知")||app.status.starts_with("已连接，认证探测暂不可用")||app.status.starts_with("会话已断开")||app.status.starts_with("连接中断"){app.status="已连接".into();}
                            },
                            _=>{}
                        }
                        if committed_config(app).app.auto_reconnect && !app.manual_off {
                            app.retry.observe(online,now);
                        }
                    }
                    if let Some(t0)=app.connected_at { app.stats.up_secs=now.duration_since(t0).as_secs(); }
                }
                if !committed_config(app).app.auto_reconnect { app.retry.due=None; }
                if app.manual_off || app.link_paused { app.retry.due=None; }
                if let Some(due)=app.retry.due {
                    let remaining=due.saturating_duration_since(now).as_millis().div_ceil(1000)as u64;
                    if app.session_active{app.status=format!("连接中断，{} 秒后重连",remaining);}
                    else{let reason=app.status.split('；').next().unwrap_or("连接未完成").to_string();app.status=format!("{}；{} 秒后重试",reason,remaining);}
                }
                if !app.busy && committed_config(app).app.auto_reconnect && !app.manual_off && !app.link_paused && app.retry.take_due(now) {
                    do_connect(hwnd);
                }
    sync_login_stats(state(hwnd));
}

unsafe fn apply_pending_event(hwnd:HWND,event:PendingEvent)->bool {
    if let PendingEvent::Network{mode,event}=event {
        let visible=state(hwnd).active_mode;
        select_session(hwnd,mode);
        let finished=apply_pending_event(hwnd,*event);
        if IsWindow(hwnd)!=0 {select_session(hwnd,visible);}
        return finished;
    }
    let app=state(hwnd);
                match event {
                    PendingEvent::SettingsApplied{seq,pending,errors} if seq==app.settings_seq&&app.settings_job.is_some()=>{
                        finish_settings(hwnd,pending,errors);
                    }
                    PendingEvent::ConnectProgress{seq,message} if seq==app.op_seq&&app.busy=>{app.status=message;}
                    PendingEvent::SessionLink{seq,iface,ip} if seq==app.op_seq => {
                        if let Some(session)=app.active_cfg.as_mut(){session.network.iface=iface;}
                        app.authenticated_ip=ip;
                        if let Some(session)=app.active_cfg.as_ref(){app.network_epoch=publish_network_config(session);}
                    }
                    PendingEvent::SessionRas{seq,entry} if seq==app.op_seq => {
                        if let Some(session)=app.active_cfg.as_mut(){session.pppoe.connection_name=entry;}
                        if let Some(session)=app.active_cfg.as_ref(){app.network_epoch=publish_network_config(session);}
                    }
                    PendingEvent::Connect { seq,ok,msg } if seq==app.op_seq => {
                        app.busy=false; app.connected=ok; app.status=msg;
                        probe_on(app.active_mode).store(ok,Ordering::SeqCst);
                        if ok {
                            // Invalidate probes started before this authentication completed.
                            publish_session(app);
                            app.session_active=true;
                            app.retry.success(); app.meter.reset();
                            app.connected_at=Some(std::time::Instant::now());
                            app.stats.used_rx=0; app.stats.used_tx=0;
                            app.stats.up_secs=0;
                            if committed_config(app).app.exit_after_connect&&!fusion_actions::vpn_active(app) {
                                log("[连接后退出] 认证成功，保持连接并退出应用");
                                request_exit(hwnd,true);
                                return true;
                            }
                        } else {
                            app.connected_at=None;
                            let credentials_invalid=app.status.contains("密码错误")||app.status.contains("账号不存在")||app.status.contains("账号或密码");
                            if credentials_invalid{app.status="认证失败，请检查账号和密码后重新连接".into();app.retry.stop();}
                            else if app.retry.desired && committed_config(app).app.auto_reconnect && !app.manual_off {
                                app.retry.schedule(std::time::Instant::now());
                                let retry_seconds = crate::reconnect::delay(app.retry.attempt).as_secs();
                                app.status.push_str(&format!("；{} 秒后重试", retry_seconds));
                            }
                        }
                    }
                    PendingEvent::Disconnect {seq,ok,auth_ok,wifi_ok,msg} if seq==app.op_seq => {
                        app.busy=false; app.status=msg;
                        if auth_ok {
                            app.connected=false; app.connected_at=None;
                            app.session_active=false;
                            app.wifi_cleanup_pending=!wifi_ok;
                            if wifi_ok {app.active_cfg=None;}
                            app.active_password.clear(); app.retry.stop();
                            app.authenticated_ip.clear();
                            clear_link_display(app);
                            probe_on(app.active_mode).store(false,Ordering::SeqCst);
                            publish_session(app);
                            if ok && app.exit_after_disconnect {app.exit_after_disconnect=false;continue_exit(hwnd);return true;}
                        }
                        if !ok || !wifi_ok {app.exit_after_disconnect=false;app.exit_all=false;}
                    }
                    PendingEvent::UnmanagedWifiDisconnect {seq,msg} if seq==app.op_seq => {
                        app.busy=false; app.status=msg;
                    }
                    PendingEvent::Time {seq,ok,interactive,msg} if seq==app.time_seq => {
                        app.time_busy=false; app.last_time_sync=std::time::Instant::now();
                        if ok {
                            if app.in_panel { app.pstate.toast=msg.clone(); app.pstate.toast_tick=8; app.pstate.toast_error=false; }
                            if !app.busy { app.status=msg; }
                        } else { operation_failed(hwnd,&msg,interactive); }
                    }
                    PendingEvent::Notice {msg} => { MessageBoxW(hwnd,wide(&msg).as_ptr(),wide("操作未完成").as_ptr(),MB_OK|MB_ICONWARNING); }
                    PendingEvent::ProxyRecovery {result}=>{
                        app.vpn_recovery_pending=false;
                        match result{Ok(true)=>{app.fusion.message="已恢复上次 VPN 的网络配置".into();log("[VPN] 已恢复上次代理设置");},Ok(false)=>{},Err(error)=>{app.fusion.message=error.clone();app.status=error.clone();crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Warning,&error);}}
                    }
                    _ => {} // 旧任务结果不覆盖新状态。
                }
    if IsWindow(hwnd)!=0 {
        sync_login_stats(state(hwnd));
        crate::proxy::update_from_sessions(&state(hwnd).sessions);
    }
    false
}

fn tray_snapshot(app:&App)->(crate::tray::MenuState,Option<crate::netstat::Adapter>){
    let adapters = snap_for(app.active_mode).lock().unwrap().adapters.clone();
    let wired_up = adapters
        .iter()
        .any(|a| !a.is_wlan && !a.ipv4.is_empty());
    let wifi_link=wifi_target(app,&adapters).filter(|a|a.ssid.is_some()).cloned();
    let wifi_up = wifi_link.is_some();
    let ppp=&app.sessions[Mode::Pppoe.index()];let wifi=&app.sessions[Mode::Dhcp.index()];
    let st=crate::tray::MenuState{
        title:app.cfg.app.title.clone(),
        wifi_name:if app.fusion.wifi.ssid.is_empty(){wifi_link.as_ref().and_then(|link|link.ssid.clone()).unwrap_or_default()}else{app.fusion.wifi.ssid.clone()},
        vpn:crate::tray::VpnMenuState{
            busy:matches!(app.fusion.vpn,fusion_view::VpnState::Connecting(_)|fusion_view::VpnState::Disconnecting),
            connected:app.fusion.vpn.connected(),
            waiting_code:matches!(app.fusion.vpn,fusion_view::VpnState::WaitingCode{..}),
            cleanup_pending:matches!(app.fusion.vpn,fusion_view::VpnState::Failed{cleanup_pending:true,..}),
            disconnecting:matches!(app.fusion.vpn,fusion_view::VpnState::Disconnecting),reconnect_secs:app.fusion.reconnect_secs,waiting_network:app.vpn_auto_pending,
            server:committed_config(app).vpn.server.clone(),
            ipv4:match &app.fusion.vpn{fusion_view::VpnState::Connected{address,..}=>address.clone(),_=>String::new()},
            up_secs:app.fusion.connected_at.map(|at|at.elapsed().as_secs()).unwrap_or(0),
            status:if app.vpn_auto_pending{"等待网络".into()}else{app.fusion.vpn_short_status().into()},
        },
        busy:false,pppoe_busy:ppp.busy,wifi_busy:wifi.busy,
        pppoe_port_up:wired_up,pppoe_connected:ppp.connected,pppoe_session_active:ppp.session_active,
        wifi_port_up:wifi_up,wifi_cleanup_pending:wifi.wifi_cleanup_pending,
        dhcp_connected:wifi.connected,dhcp_session_active:wifi.session_active,
        wired_traffic:if ppp.connected{format!("下载 {} / 上传 {}",crate::netstat::human(ppp.stats.used_rx as f64),crate::netstat::human(ppp.stats.used_tx as f64))}else{String::new()},
        wifi_traffic:if wifi.connected{format!("下载 {} / 上传 {}",crate::netstat::human(wifi.stats.used_rx as f64),crate::netstat::human(wifi.stats.used_tx as f64))}else{String::new()},
        ipv4_pppoe:ppp.stats.ipv4.clone(),ipv4_dhcp:if wifi.connected{wifi.stats.ipv4.clone()}else{app.fusion.wifi.sample.ipv4.clone()},
        ipv6_pppoe:ppp.stats.ipv6.clone(),ipv6_dhcp:wifi.stats.ipv6.clone(),
    };
    (st,wifi_link)
}

unsafe fn show_from_tray(hwnd:HWND){
    if std::env::var_os("SRUN_TEST_MODE").is_some(){return;}
    ShowWindow(hwnd,SW_RESTORE);ShowWindow(hwnd,SW_SHOW);SetForegroundWindow(hwnd);
}

unsafe fn tray_navigate(hwnd:HWND,page:fusion_view::Page)->bool{
    let app=state(hwnd);
    if app.in_panel{
        if !prepare_settings_leave(hwnd,SettingsLeave::Navigate(page)){show_from_tray(hwnd);return false;}
        if state(hwnd).in_panel{exit_panel(hwnd);}
    }
    let app=state(hwnd);if page==fusion_view::Page::Logs&&app.fusion.page!=fusion_view::Page::Logs{app.fusion.return_page=app.fusion.page;}
    fusion_actions::refresh(app);fusion_actions::navigate(hwnd,page);true
}
unsafe fn tray_command(hwnd:HWND,cmd:i32,wifi_link:Option<crate::netstat::Adapter>){
    use crate::tray::*;
    if state(hwnd).settings_confirm.is_some() { show_from_tray(hwnd); return; }
    match cmd{
        M_SHOW=>show_from_tray(hwnd),
        M_MONITOR|M_LOGS|M_VPN_DETAILS=>{let page=match cmd{M_MONITOR=>fusion_view::Page::Monitor,M_LOGS=>fusion_view::Page::Logs,_=>fusion_view::Page::Vpn};if tray_navigate(hwnd,page){show_from_tray(hwnd);}},
        M_SETTINGS=>{enter_panel(hwnd);show_from_tray(hwnd);},
        M_JWC=>open_url("http://jwc-publish2.jwc.nchu.edu.cn/"),
        M_RESOURCES=>{let url=state(hwnd).cfg.app.portal_url.clone();open_url(if url.is_empty(){"https://web.nchu.edu.cn/"}else{&url});},
        M_HIDE=>{ShowWindow(hwnd,SW_HIDE);suspend_hidden_background(hwnd);},
        M_CONN_VPN=>{if tray_navigate(hwnd,fusion_view::Page::Vpn){show_from_tray(hwnd);fusion_actions::start_vpn(hwnd);}},
        M_DISC_VPN=>{fusion_actions::disconnect_vpn(hwnd);InvalidateRect(hwnd,std::ptr::null(),0);},
        M_CONN_PPPOE|M_CONN_WIFI=>{if tray_navigate(hwnd,fusion_view::Page::Campus)&&switch_mode(hwnd,if cmd==M_CONN_PPPOE{"pppoe"}else{"dhcp"}){show_from_tray(hwnd);start_connect(hwnd);}},
        M_DISC_PPPOE=>{let visible=state(hwnd).active_mode;select_session(hwnd,Mode::Pppoe);if can_disconnect(state(hwnd)){disconnect(hwnd);}select_session(hwnd,visible);},
        M_DISC_WIFI=>{let visible=state(hwnd).active_mode;select_session(hwnd,Mode::Dhcp);if can_disconnect(state(hwnd)){disconnect(hwnd);}else if let Some(link)=wifi_link{disconnect_unmanaged_wifi(hwnd,link.guid,link.ipv4);}select_session(hwnd,visible);},
        M_EXIT_KEEP|M_EXIT_DISC=>{let keep=cmd==M_EXIT_KEEP;if prepare_settings_leave(hwnd,SettingsLeave::Exit(keep)){request_exit(hwnd,keep);}else{show_from_tray(hwnd);}},_=>{},
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if matches!(msg,WM_CLOSE|WM_DESTROY|WM_NCDESTROY) {
        log(&format!("[退出] 收到窗口消息 {} state={}",msg,GetWindowLongPtrW(hwnd,GWLP_USERDATA)!=0));
    }
    if msg==WM_NCCALCSIZE { return 0; }
    if msg!=WM_CREATE && GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0 { return DefWindowProcW(hwnd,msg,wp,lp); }
    let confirmation=if GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0{None}else{state(hwnd).settings_confirm};
    if let Some((target,focused))=confirmation{
        match msg{
            WM_LBUTTONDOWN|WM_LBUTTONDBLCLK=>{
                let app=state(hwnd);let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);
                let l=confirm_view::layout((rc.right as f32/app.dpi).round()as i32,(rc.bottom as f32/app.dpi).round()as i32,target.content().buttons.len());
                let x=((lp&0xffff)as i16 as f32/app.dpi).round()as i32;let y=(((lp>>16)&0xffff)as i16 as f32/app.dpi).round()as i32;
                if let Some(index)=confirm_view::hit(&l,x,y){finish_settings_confirm(hwnd,index);}return 0;
            },
            WM_KEYDOWN=>{
                match wp{0x1b=>finish_settings_confirm(hwnd,0),0x0d|0x20=>finish_settings_confirm(hwnd,focused),0x09|0x25|0x27=>{
                    let reverse=wp==0x25||(wp==0x09&&windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10)<0);
                    let count=target.content().buttons.len();if let Some((_,index))=state(hwnd).settings_confirm.as_mut(){*index=if reverse{(*index+count-1)%count}else{(*index+1)%count};}InvalidateRect(hwnd,std::ptr::null(),0);
                },_=>{}}return 0;
            },
            WM_CLOSE=>{finish_settings_confirm(hwnd,0);return 0;},
            WM_MOUSEMOVE|WM_MOUSEWHEEL|WM_LBUTTONUP|WM_RBUTTONDOWN|WM_RBUTTONUP|WM_CHAR|WM_IME_STARTCOMPOSITION|WM_IME_COMPOSITION|WM_IME_ENDCOMPOSITION=>return 0,
            _=>{},
        }
    }
    static TASKBAR_CREATED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    if msg==*TASKBAR_CREATED.get_or_init(crate::tray::taskbar_created_message) {
        if let Some(t)=state(hwnd).tray.as_mut() { t.restore(); }
        return 0;
    }
    match msg {
        WM_CREATE => {
            let loaded=crate::cfg::load_cfg_result();
            let config_error=loaded.as_ref().err().cloned();
            let cfg = loaded.unwrap_or_default();
            let saved_cfg=cfg.clone();
            let dark0 = is_dark(&cfg.app.theme);
            crate::gfx::diag(&format!(
                "[cfg] title={:?} style={:?} mode={:?} theme={:?} dark={} bg_mode={:?} pierce={}",
                cfg.app.title, cfg.appearance.style, cfg.app.mode, cfg.app.theme, dark0, cfg.appearance.bg_mode, cfg.appearance.pierce
            ));
            let dpi0 = GetDpiForWindow(hwnd).max(96) as f32 / 96.0;
            let selected_mode=Mode::from_str(&cfg.app.mode);
            let app = Box::new(App {
                sessions:[SessionState::new(),SessionState::new()],
                active_mode:selected_mode,
                exit_all:false,
                login: Login::new(),
                pstate: pv::Panel::default(),
                in_panel: false,
                tray: None,
                fonts: login::build_fonts(dpi0),
                cfg,
                saved_cfg,
                asset_copies: asset_copies::Copies::load(&crate::cfg::data_dir()),
                custom_icon: None,
                hwnd,
                dark: dark0,
                dpi: 1.0,
                gfx: None,
                time_seq: 0,
                time_busy: false,
                last_time_sync: std::time::Instant::now(),
                char_decoder: crate::text_edit::Utf16Input::default(),
                ime_composing: false,
                dns_dirty: false,
                proxy: None,
                fusion: fusion_view::FusionUi::default(),
                hourly_path:crate::cfg::data_dir().join(crate::hourly::FILE_NAME),
                panel_original: None,
                saving_panel: false,
                settings_seq:0,
                settings_job:None,
                settings_leave:None,
                settings_confirm:None,
                campus_after_vpn:None,
                vpn_preflight:None,
                vpn_client: None,
                vpn_recovery_pending: false,
                vpn_stop_after_disconnect: false,
                vpn_retry:crate::reconnect::Retry::default(),vpn_retry_ready:false,vpn_auto_pending:false,
                vpn_notified_operation:0,
            });
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(app) as isize);
            {let app=state(hwnd);app.fusion.chart=app.cfg.chart;app.fusion.chart.hourly=false;app.fusion.chart.minutes=false;match crate::hourly::Ledger::load(&app.hourly_path){Ok(history)=>app.fusion.hourly=history,Err(error)=>{app.fusion.hourly.retry_startup_read();crate::event_log::record(crate::event_log::Source::App,crate::event_log::Level::Error,&error);app.fusion.history_error=error;}}}
            if let Some(error)=config_error {state(hwnd).status=error;}
            create_ui(hwnd);
            cleanup_assets(state(hwnd),true);
            state(hwnd).vpn_auto_pending=state(hwnd).cfg.vpn.auto_connect;
            enable_mica(hwnd);
            if std::env::var_os("SRUN_TEST_MODE").is_none(){
                state(hwnd).vpn_recovery_pending=true;let owner=hwnd as isize;
                if let Err(error)=std::thread::Builder::new().name("vpn-network-recover".into()).spawn(move||{
                    post_event(owner as HWND,PendingEvent::ProxyRecovery{result:crate::proxy_lease::recover()});
                }){state(hwnd).vpn_recovery_pending=false;state(hwnd).fusion.message=format!("无法核对网络恢复记录：{error}");}
            }

            // D2D/DXGI 绘制层（失败则回退纯色）
            init_gfx(hwnd, state(hwnd), true);
            apply_backdrop(hwnd, &state(hwnd).cfg.appearance.style);

            SetTimer(hwnd, TIMER_CARET, CARET_BLINK_MS, None);
            SetTimer(hwnd, TIMER_STAT, 1000, None);
            for mode in [Mode::Pppoe,Mode::Dhcp] {
                let a=state(hwnd);let mut cfg=a.cfg.clone();cfg.app.mode=mode.as_str().into();
                a.sessions[mode.index()].network_epoch=publish_network_config(&cfg);
            }
            spawn_net_worker();
            if let Ok(value) = std::env::var("SRUN_PROXY_LISTEN") {
                let chain = std::env::var("SRUN_PROXY_CHAIN").ok();
                match crate::proxy::start_with_chain(&value, chain.as_deref()) {
                    Ok(handle) => {
                        state(hwnd).proxy = Some(handle);
                        state(hwnd).status = if let Some(chain) = chain {
                            format!("本地分流代理已监听 {}，链式上游 {}", value, chain)
                        } else {
                            format!("本地分流代理已监听 {}", value)
                        };
                    }
                    Err(error) => {
                        state(hwnd).status = format!("本地分流代理启动失败：{}", error);
                    }
                }
            }

            // 预览钩子：SRUN_PREVIEW_LOG=1 直接展示内置日志浮层（供出图核对）
            if std::env::var("SRUN_PREVIEW_LOG").is_ok() {
                let a = state(hwnd);
                let txt = fs::read_to_string(log_path()).unwrap_or_default();
                a.login.log_lines = txt.lines().rev().take(200).map(|s| s.to_string()).collect::<Vec<_>>().into_iter().rev().collect();
                if a.login.log_lines.is_empty() {
                    a.login.log_lines = vec!["(日志为空)".to_string()];
                }
                a.login.show_log = true;
            }

            // 预览钩子：SRUN_PREVIEW_CONNECTED=1 渲染已连接的监控面板（供出图核对）
            if std::env::var("SRUN_PREVIEW_CONNECTED").is_ok() {
                let a = state(hwnd);
                a.connected = true;
                a.status = "已连接".into();
                let sn = crate::netstat::sample_with_ssid(Some(&a.cfg.wifi.ssid));
                a.stats.ipv4 = sn.ipv4;
                a.stats.ipv6 = sn.ipv6;
                a.stats.up_secs = 3725;
                a.stats.used_rx = 128_000_000;
                a.stats.used_tx = 12_400_000;
                a.stats.rx_bps = 3_400_000.0;
                a.stats.tx_bps = 210_000.0;
            }

            // 命令行动作：启动完成后自动连/断
            if std::env::var("SRUN_CLI_CONNECT").is_ok() {
                crate::gfx::diag("[cli] --connect");
                start_connect(hwnd);
            }
            if std::env::var("SRUN_CLI_DISCONNECT").is_ok() {
                crate::gfx::diag("[cli] --disconnect");
                disconnect(hwnd);
            }

            // 自动化测试钩子：SRUN_SET_BG / SRUN_SET_ICON 直接走同一条应用路径
            if let Ok(p) = std::env::var("SRUN_SET_BG") {
                let a = state(hwnd);
                a.cfg.appearance.bg_image = p.clone();
                a.cfg.appearance.bg_mode = "full".into();
                let (b1, b2) = (a.cfg.appearance.blur, a.cfg.appearance.sheet_blur);
                if let Some(g) = a.gfx.as_mut() {
                    if g.load_bg(&p) {
                        g.refresh_blurs(b1, b2);
                    }
                }
                let _ = crate::cfg::save_cfg(&a.cfg);
                crate::gfx::diag(&format!("[test] SRUN_SET_BG={}", p));
            }
            if let Ok(p) = std::env::var("SRUN_SET_ICON") {
                let a = state(hwnd);
                a.cfg.appearance.icon = p.clone();
                apply_icon_from_file(hwnd, a, &p);
                let _ = crate::cfg::save_cfg(&a.cfg);
                crate::gfx::diag(&format!("[test] SRUN_SET_ICON={}", p));
            }

            let app = state(hwnd);
            let mut t = Tray::new(hwnd, &app.cfg.app.title);
            t.add();
            app.tray = Some(t);
            if !app.cfg.appearance.icon.is_empty() {
                let icon=app.cfg.appearance.icon.clone(); apply_icon_from_file(hwnd,app,&icon);
            }


            // 延迟快照：SRUN_DUMP_AFTER=<毫秒>，用于验证交互后的画面（如点击登录之后的状态）
            if let Ok(ms) = std::env::var("SRUN_DUMP_AFTER") {
                if let Ok(ms) = ms.parse::<u64>() {
                    let h = hwnd as isize;
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                        unsafe {
                            PostMessageW(h as HWND, WM_APP_DUMP, 0, 0);
                        }
                    });
                }
            }

            // 离屏自检通道：渲染两张图 → 写结果文件 → 直接退出，不进消息循环
            if let Ok(dir) = std::env::var("SRUN_DUMP") {
                if std::env::var_os("SRUN_FUSION_TEST").is_some(){
                    let result=if std::env::var_os("SRUN_RESOURCE_BACKGROUND").is_some(){crate::fusion_test::run_resources(hwnd,&dir)}else{crate::fusion_test::run(hwnd,&dir)};
                    let _=fs::write(format!("{dir}/result.txt"),match &result{Ok(())=>"OK".into(),Err(e)=>format!("FAIL {e}")});
                    std::process::exit(if result.is_ok(){0}else{5});
                }
                if std::env::var_os("SRUN_UI_TEST").is_some() {
                    if let Err(error)=crate::ui_self_test::run(hwnd,&dir) {
                        let _=fs::write(Path::new(&dir).join("ui_test.txt"),format!("FAIL {}",error));
                        std::process::exit(4);
                    }
                }
                let r = self_test(hwnd);
                let msg = match &r {
                    Ok(()) => "OK".to_string(),
                    Err(e) => format!("ERR {e}"),
                };
                let _ = fs::write(format!("{dir}\\dump_result.txt"), msg);
                std::process::exit(if r.is_ok() { 0 } else { 2 });
            }
            0
        }
        WM_SIZE => {
            if wp == SIZE_MINIMIZED as usize {
                suspend_hidden_background(hwnd);
            } else if (wp==SIZE_RESTORED as usize||wp==SIZE_MAXIMIZED as usize)&&IsWindowVisible(hwnd)!=0&&IsIconic(hwnd)==0 {
                resume_visible_background(hwnd);
            }
            // 尺寸变了 ⇒ 所有控件坐标都变，调试模式下重新输出（外部探测/验收脚本依赖）
            dump_ui(hwnd);
            let a = state(hwnd);
            {
                let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                GetClientRect(hwnd, &mut rc);
                if let Some(g) = a.gfx.as_mut() {
                    let _ = g.resize(rc.right as u32, rc.bottom as u32);
                }
            }
            layout(a);
            if a.in_panel{pv::reveal_focus(hwnd,a.dpi,&mut a.pstate);}else{fusion_actions::reveal_current(a);}
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_SHOWWINDOW => {
            if wp == 0 {
                suspend_hidden_background(hwnd);
            } else {
                resume_visible_background(hwnd);
            }
            0
        }
        WM_PAINT => {
            let app = state(hwnd);
            sync_login_stats(app);
            let _ = HideCaret(hwnd);
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            // Windows may invalidate an iconic window using its tiny client rect.
            if IsIconic(hwnd)!=0{EndPaint(hwnd,&ps);return 0;}

            {
                static ONCE: std::sync::Once = std::sync::Once::new();
                ONCE.call_once(|| {
                    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    GetClientRect(hwnd, &mut rc);
                    crate::gfx::diag(&format!(
                        "[paint] 首帧 client={}x{} gfx={} dpi={} panel={}",
                        rc.right,
                        rc.bottom,
                        app.gfx.is_some(),
                        app.dpi,
                        app.in_panel
                    ));
                });
            }

            // 取出 gfx（避免与 app 其他字段同时可变借用）
            if let Some(mut g) = app.gfx.take() {
                g.set_dpi(app.dpi * 96.0);
                g.begin();
                fusion_actions::paint(&mut g,hwnd,app);
                if g.end() {
                    drop(g);
                    init_gfx(hwnd, app, false);
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                } else {
                    app.gfx = Some(g);
                }
            } else {
                // 三档回退的最后一档：没有 D3D 设备（WARP 与硬件都失败）时用 GDI 双缓冲绘制。
                // 登录页有完整 GDI 版（login::paint）；设置面板没有 GDI 版，退回纯色底。
                let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                GetClientRect(hwnd, &mut rc);
                let (w, h) = (rc.right.max(1), rc.bottom.max(1));

                let mem = CreateCompatibleDC(hdc);
                let bmp = CreateCompatibleBitmap(hdc, w, h);
                let old_obj = SelectObject(mem, bmp);

                if app.in_panel {
                    let base = if app.dark { rgb(32, 32, 32) } else { rgb(243, 243, 243) };
                    let mut full = RECT { left: 0, top: 0, right: w, bottom: h };
                    let b = CreateSolidBrush(base);
                    FillRect(mem, &mut full, b);
                    DeleteObject(b);
                } else {
                    let status = app.status.clone();
                    let ver = format!("v{}", VERSION);
                    login::paint(
                        hwnd, mem, &app.login, &app.cfg, &status, app.connected, app.dark,
                        app.dpi, &app.fonts, &ver, app.busy, primary_disconnect(app),
                    );
                }

                // 客户区坐标 → 客户区坐标，一次 BitBlt（缓冲区尺寸固定为整块客户区）
                BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
                SelectObject(mem, old_obj);
                DeleteObject(bmp);
                DeleteDC(mem);
            }

            EndPaint(hwnd, &ps);
            // 注意：这里**不能**再调 show_caret —— 它会把相位重置为"亮"，
            // 导致光标永远不闪（每次重绘都被点亮）。相位只由定时器翻转。
            0
        }
        WM_APP_DUMP => {
            let app = state(hwnd);
            sync_login_stats(app);
            // 延迟快照用 SRUN_SHOT（不退出）；SRUN_DUMP 是"出图即退出"的自检通道
            if let Ok(dir) = std::env::var("SRUN_SHOT") {
                if let Some(mut g) = app.gfx.take() {
                    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    GetClientRect(hwnd, &mut rc);
                    let (w, h) = (rc.right.max(1) as u32, rc.bottom.max(1) as u32);
                    let status = app.status.clone();
                    let ver = format!("v{}", VERSION);
                    let busy = app.busy;
                    let connected = app.connected;
                    let _ = g.begin_offscreen(w, h);
                    g.set_dpi(app.dpi * 96.0);
                    fusion_actions::paint(&mut g,hwnd,app);
                    let _ = g.end_offscreen(&format!("{dir}\\after.bmp"));
                    app.gfx = Some(g);
                }
                // 状态文本同时落到文件，便于脚本断言（不依赖看图）
                let _ = std::fs::write(
                    format!("{dir}\\after_state.txt"),
                    format!("connected={}\nbusy={}\nvisible={}\nminimized={}\nstatus={}\n", app.connected, app.busy,IsWindowVisible(hwnd)!=0,IsIconic(hwnd)!=0, app.status),
                );
            }
            0
        }
        WM_APP_RECONNECT => {
            do_connect(hwnd);
            0
        }
        WM_APP_CONNECT => { start_connect(hwnd); 0 }
        WM_APP_DISCONNECT => { disconnect(hwnd); 0 }
        WM_APP_STATUS => {
            let events=std::mem::take(&mut *pending_events().lock().unwrap());
            for event in events {
                apply_pending_event(hwnd,event);
                if IsWindow(hwnd)==0 || GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0 { break; }
            }
            if IsWindow(hwnd)!=0 && GetWindowLongPtrW(hwnd,GWLP_USERDATA)!=0 {
                fusion_actions::refresh(state(hwnd));
                InvalidateRect(hwnd,std::ptr::null(),0);
            }
            0
        }


        WM_CLOSE => {
            exit_app(hwnd);
            0
        }
        WM_TIMER => {
            if wp == TIMER_STAT {
                let app=state(hwnd);
                let now=std::time::Instant::now();
                if app.in_panel && !app.pstate.pick_open { app.pstate.adapters=snap_for(app.active_mode).lock().unwrap().adapters.clone(); }
                fusion_actions::poll_vpn(hwnd);
                if state(hwnd).vpn_stop_after_disconnect&&!fusion_actions::vpn_needs_local_cleanup(state(hwnd)){
                    state(hwnd).vpn_stop_after_disconnect=false;continue_exit(hwnd);return 0;
                }
                if state(hwnd).vpn_stop_after_disconnect&&matches!(state(hwnd).fusion.vpn,fusion_view::VpnState::Failed{cleanup_pending:true,..}){
                    state(hwnd).vpn_stop_after_disconnect=false;state(hwnd).exit_all=false;
                }
                if state(hwnd).campus_after_vpn.is_some(){
                    if !fusion_actions::vpn_needs_local_cleanup(state(hwnd)){
                        let mode=state(hwnd).campus_after_vpn.take().unwrap();let visible=state(hwnd).active_mode;
                        select_session(hwnd,mode);start_connect(hwnd);select_session(hwnd,visible);
                    }else if matches!(state(hwnd).fusion.vpn,fusion_view::VpnState::Failed{cleanup_pending:true,..}){
                        state(hwnd).campus_after_vpn=None;state(hwnd).status="VPN 本机网络尚未恢复，请先重试断开".into();
                    }
                }
                let visible=app.active_mode;
                for mode in [Mode::Pppoe,Mode::Dhcp] {
                    select_session(hwnd,mode);tick_session(hwnd,now);
                }
                select_session(hwnd,visible);
                crate::proxy::update_from_sessions(&state(hwnd).sessions);
                let app=state(hwnd);fusion_actions::refresh(app);fusion_actions::flush_hourly(app,false);
                let time=&committed_config(app).time;
                if time.enabled && !app.time_busy && time.interval>0 &&
                    app.last_time_sync.elapsed().as_secs()>=time.interval.saturating_mul(3600) {
                    do_sync_mode(hwnd,false);
                }
                let app=state(hwnd);
                let title = if app.cfg.app.title.trim().is_empty() { "深澜校园网" } else { app.cfg.app.title.trim() };
                if let Some(tray)=app.tray.as_mut() {
                    if !tray.is_added() { tray.add(); }
                    let mut tip: String = match (app.sessions[0].connected,app.sessions[1].connected) {
                        (true,true)=>format!("{title} · 有线与无线均已认证"),
                        (true,false)=>format!("{title} · 有线已认证"),
                        (false,true)=>format!("{title} · 无线已认证"),
                        _ if app.sessions.iter().any(|s|s.busy)=>format!("{title} · 正在处理连接"),
                        _=>format!("{title} · 未连接"),
                    };
                    tip.push_str(" · VPN ");tip.push_str(app.fusion.vpn.status());tray.set_tip(&tip);
                }
                if IsWindowVisible(hwnd)!=0 { InvalidateRect(hwnd,std::ptr::null(),0); }
                return 0;
            }


            if wp == TIMER_CARET {
                let app = state(hwnd);
                if !app.in_panel&&app.fusion.page!=fusion_view::Page::Campus&&app.fusion.focus!=fusion_view::Input::None {app.fusion.caret_on=!app.fusion.caret_on;InvalidateRect(hwnd,std::ptr::null(),0);}
                let blink_login = !app.in_panel && app.fusion.page==fusion_view::Page::Campus && app.login.focus != Focus::None;
                let blink_panel = app.in_panel && app.pstate.editing;
                if blink_login {
                    app.login.caret_on = !app.login.caret_on;
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                } else if blink_panel {
                    app.pstate.caret_on = !app.pstate.caret_on;
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                // 面板操作反馈倒计时
                if app.in_panel && app.pstate.toast_tick > 0 {
                    app.pstate.toast_tick -= 1;
                    if app.pstate.toast_tick == 0 && !app.cfg.system_pending.any() {
                        app.pstate.toast.clear();
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_ERASEBKGND => 1,
        // 无边框：客户区 = 整窗。必须无条件返回 0。
        // 历史 BUG：只在 wp==1 时返回 0，wParam=0 那次走 DefWindowProc 加上了 8px 边框，
        // 实测窗口 800x625 而客户区只有 784x609 ⇒ 内容按偏小的面积排版，四周多出一圈。
        WM_NCCALCSIZE => 0,
        WM_NCHITTEST => {
            let mut pt = POINT {
                x: (lp & 0xFFFF) as i16 as i32,
                y: ((lp >> 16) & 0xFFFF) as i16 as i32,
            };
            ScreenToClient(hwnd, &mut pt);
            let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(hwnd, &mut rc);
            // 🔴 三键区域必须返回 HTCLIENT，否则会被下面的标题栏判定吃掉：
            //    系统把点击当成"拖窗口"，客户区永远收不到 WM_LBUTTONDOWN ——
            //    表现就是"三键点了没反应"（PostMessage 直投能测通，真实鼠标却不行）。
            {
                let app = state(hwnd);
                let (mn, mx, cl) = if app.in_panel {
                    let g = pv::geom_for_panel(hwnd, app.dpi, &app.pstate);
                    (g.tb_min, g.tb_max, g.tb_close)
                } else if app.fusion.page == fusion_view::Page::Campus {
                    let l = login::layout(hwnd, app.dpi);
                    (l.tb_min, l.tb_max, l.tb_close)
                } else {
                    let mut client = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    GetClientRect(hwnd, &mut client);
                    let w = (client.right as f32 / app.dpi).round() as i32;
                    let chrome = login::chrome_layout(w);
                    (chrome.min, chrome.max, chrome.close)
                };
                // ⚠️ pt 是物理像素，而 layout/geom 返回 DIP ⇒ 必须换算后再比。
                //    不换算在 125% 缩放下偏差 25%，豁免永远不命中（真实鼠标点三键就无效）。
                let dpi = app.dpi;
                let px = (pt.x as f32 / dpi).round() as i32;
                let py = (pt.y as f32 / dpi).round() as i32;
                let inside = |x0: i32, y0: i32, w0: i32, h0: i32| {
                    px >= x0 && px <= x0 + w0 && py >= y0 && py <= y0 + h0
                };
                if inside(mn.x, mn.y, mn.w, mn.h)
                    || inside(mx.x, mx.y, mx.w, mx.h)
                    || inside(cl.x, cl.y, cl.w, cl.h)
                {
                    return HTCLIENT as LRESULT;
                }
            }
            if IsZoomed(hwnd) == 0 {
                let b = 6;
                if pt.x < b && pt.y < b { return HTTOPLEFT as LRESULT; }
                if pt.x > rc.right - b && pt.y < b { return HTTOPRIGHT as LRESULT; }
                if pt.x < b && pt.y > rc.bottom - b { return HTBOTTOMLEFT as LRESULT; }
                if pt.x > rc.right - b && pt.y > rc.bottom - b { return HTBOTTOMRIGHT as LRESULT; }
                if pt.x < b { return HTLEFT as LRESULT; }
                if pt.x > rc.right - b { return HTRIGHT as LRESULT; }
                if pt.y > rc.bottom - b { return HTBOTTOM as LRESULT; }
                if pt.y < b { return HTTOP as LRESULT; }
            }
            let chrome_h = (login::CHROME_HEIGHT as f32 * state(hwnd).dpi).round() as i32;
            if pt.y < chrome_h { return HTCAPTION as LRESULT; }
            HTCLIENT as LRESULT
        }
        WM_GETMINMAXINFO => {
            let mmi = lp as *mut windows_sys::Win32::UI::WindowsAndMessaging::MINMAXINFO;
            if !mmi.is_null() {
                // 离屏多DPI与真实WM_DPICHANGED都以当前布局DPI为准。
                let sc = state(hwnd).dpi;
                (*mmi).ptMinTrackSize.x = (crate::viewport::MIN_WIDTH as f32 * sc).round() as i32;
                (*mmi).ptMinTrackSize.y = (480.0 * sc) as i32;
            }
            0
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => {
            let hdc = wp as HDC;
            let app = state(hwnd);
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, if app.dark { rgb(242, 242, 247) } else { rgb(26, 26, 26) });
            GetStockObject(windows_sys::Win32::Graphics::Gdi::NULL_BRUSH) as LRESULT
        }
        WM_DRAWITEM => {
            let dis = &*(lp as *const DRAWITEMSTRUCT);
            let app = state(hwnd);
            if dis.CtlID == ID_LOGIN as u32 {
                let bg = if dis.itemState & ODS_DISABLED != 0 {
                    rgb(168, 201, 245)
                } else {
                    rgb(22, 119, 255)
                };
                let brush = CreateSolidBrush(bg);
                FillRect(dis.hDC, &dis.rcItem, brush);
                DeleteObject(brush);
                SetBkMode(dis.hDC, TRANSPARENT as i32);
                SetTextColor(dis.hDC, rgb(255, 255, 255));
                SelectObject(dis.hDC, app.fonts.label);
                let mut r = dis.rcItem;
                let t = wide(if primary_disconnect(app) { "断 开" } else { "登 录" });
                DrawTextW(dis.hDC, t.as_ptr(), -1, &mut r, DT_SINGLELINE | DT_VCENTER | 0x0001);
                return 1;
            }
            0
        }
        WM_TRAY => {
            // 🔴 托盘回调的 lParam 是鼠标消息号，常量必须对：
            //    WM_LBUTTONUP=0x0202  WM_RBUTTONUP=0x0205  WM_MBUTTONUP=0x0207
            //    之前把 0x0205 当左键、0x0207 当右键 ⇒ 左键无反应、右键只显示窗口。
            const WM_LBUTTONUP_: u32 = 0x0202;
            const WM_RBUTTONUP_: u32 = 0x0205;
            const NIN_SELECT_: u32 = 0x0400; // 键盘/辅助选择也当左键
            let app = state(hwnd);
            let msg = lp as u32;
            if msg == WM_LBUTTONUP_ || msg == NIN_SELECT_ {
                // 左键：把窗口恢复出来并前置（隐藏状态下 SW_SHOW 不够，需要 RESTORE）
                if app.cfg.app.close_to_tray {
                    crate::log("[托盘] 左键 -> 恢复窗口");
                }
                show_from_tray(hwnd);
            } else if msg == WM_RBUTTONUP_ {
                // 右键：按当前状态构建菜单（子菜单 / 灰化 / 只读信息）
                let(st,wifi_link)={let app=state(hwnd);tray_snapshot(app)};
                let cmd = crate::tray::popup_menu(hwnd, &st);
                if IsWindow(hwnd)==0 || GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0 { return 0; }
                tray_command(hwnd,cmd,wifi_link);
            }
            0
        }
        WM_LBUTTONUP => {
            let app = state(hwnd);
            app.pstate.editor.end_drag();
            app.login.account_edit.end_drag();
            app.login.password_edit.end_drag();
            app.login.pressed = Hit::None;
            app.fusion.end_drag();
            app.pstate.editor.end_drag();
            if let Some(f) = app.pstate.drag {
                app.pstate.drag = None;
                if matches!(f, pv::Field::BgBlur | pv::Field::SheetBlur) {
                    let (b1, b2) = (app.cfg.appearance.blur, app.cfg.appearance.sheet_blur);
                    if let Some(g) = app.gfx.as_mut() {
                        g.refresh_blurs(b1, b2);
                    }
                }
                save_app(app);
                windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
            0
        }
        WM_MOUSEWHEEL => {
            let app = state(hwnd);
            if fusion_actions::wheel(hwnd,wp,lp){return 0;}
            if app.in_panel{
                let delta=((wp>>16)&0xffff)as i16 as i32;
                let mut point=POINT{x:(lp&0xffff)as i16 as i32,y:((lp>>16)&0xffff)as i16 as i32};ScreenToClient(hwnd,&mut point);
                let geo=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);
                if app.pstate.pick_open{let count=app.pstate.adapters.len().min(7)+1;app.pstate.pick_index=(app.pstate.pick_index as i32-delta/120).clamp(0,count as i32-1)as usize;}
                else if geo.card.has((point.x as f32/app.dpi)as i32,(point.y as f32/app.dpi)as i32){pv::scroll_by(&geo,&mut app.pstate,-delta*pv::ROW_H/120);}
                InvalidateRect(hwnd,std::ptr::null(),0);return 0;
            }
            // 日志浮层：滚轮向上回看历史，向下回到最新
            if app.login.show_log {
                let delta = ((wp >> 16) & 0xFFFF) as i16 as i32;
                let total = app.login.log_lines.len();
                let step = 3usize;
                if delta > 0 {
                    let max_off = total.saturating_sub(1);
                    app.login.log_scroll = (app.login.log_scroll + step).min(max_off);
                } else {
                    app.login.log_scroll = app.login.log_scroll.saturating_sub(step);
                }
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            return 0;
        }
        WM_MOUSEMOVE => {
            let app = state(hwnd);
            if fusion_actions::drag_page(hwnd,lp){return 0;}
            if !app.in_panel&&app.fusion.page!=fusion_view::Page::Campus {
                fusion_actions::chrome_hover(hwnd,Some(lp));
                fusion_actions::chart_hover(hwnd,Some(lp));
                if app.fusion.input().map(|(_,e)|e.dragging).unwrap_or(false){let position=fusion_actions::caret(app,lp);app.fusion.edit(|e,t|e.drag_to(position,t.chars().count()));fusion_actions::refresh_scroll(app);InvalidateRect(hwnd,std::ptr::null(),0);}
                return 0;
            }
            if app.in_panel && app.pstate.editing && app.pstate.editor.dragging {
                let pos = panel_caret_from_click(app, lp);
                app.pstate.editor.drag_to(pos, app.pstate.buf.chars().count());
                app.pstate.sync_editor();
                refresh_panel_scroll(app);
                InvalidateRect(hwnd, std::ptr::null(), 0);
                return 0;
            }

            if !app.in_panel && app.login.editor().map(|e| e.dragging).unwrap_or(false) {
                let pos = caret_from_click(hwnd, app, lp);
                let len = app.login.text_for(app.login.focus).chars().count();
                if let Some(editor) = app.login.editor_mut() { editor.drag_to(pos, len); }
                refresh_login_scroll(app);
                InvalidateRect(hwnd, std::ptr::null(), 0);
                return 0;
            }

            if app.in_panel {
                if app.pstate.drag==Some(pv::Field::ScrollBar){let geo=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);let y=((lp>>16)&0xffff)as i16 as f32/app.dpi;pv::drag_scroll(&geo,&mut app.pstate,y as i32);InvalidateRect(hwnd,std::ptr::null(),0);return 0;}
                // 滑条拖拽
                if let Some(f) = app.pstate.drag {
                    let x = (lp & 0xFFFF) as i16 as i32;
                    let g = pv::geom_for_panel(hwnd, app.dpi, &app.pstate);
                    if let Some(i) = pv::rows(app.pstate.page).iter().position(|(_, ff, _)| *ff == f) {
                        let r = pv::ctl_rect(&g, app.dpi, i);
                        let xd = x as f32 / app.dpi;
                        let t0 = r.x as f32 + 10.0;
                        let tw = pv::slider_track_width(&r);
                        let v = ((xd - t0) / tw * 100.0).clamp(0.0, 100.0);
                        pv::set_slider(&mut app.cfg, f, v);
                        // 拖动中按每 5 级节流重建模糊：逐帧重建会卡死，完全不重建则"拖了没反应"
                        if matches!(f, pv::Field::BgBlur | pv::Field::SheetBlur)
                            && (v.round() as i32) % 5 == 0
                        {
                            let (b1, b2) =
                                (app.cfg.appearance.blur, app.cfg.appearance.sheet_blur);
                            if let Some(g) = app.gfx.as_mut() {
                                g.refresh_blurs(b1, b2);
                            }
                        }
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                }
                // 🔴 面板必须更新 hover：旧代码只处理滑条拖拽就 return，
                //    导致面板内所有控件（三键、行、按钮）都没有悬停反馈。
                {
                    let x = (lp & 0xFFFF) as i16 as i32;
                    let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
                    let g = pv::geom_for_panel(hwnd, app.dpi, &app.pstate);
                    let hv = pv::hit(hwnd, &g, app.dpi, &app.pstate, x, y);
                    if hv != app.pstate.hover {
                        app.pstate.hover = hv;
                        if hv != pv::Field::None {
                            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent, TRACKMOUSEEVENT, TME_LEAVE};
                            let mut track = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: hwnd, dwHoverTime: 0 };
                            TrackMouseEvent(&mut track);
                        }
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                }
                return 0;
            }
            if !app.in_panel {
                let l = login::layout(hwnd, app.dpi);
                let x = (lp & 0xFFFF) as i16 as i32;
                let y = fusion_actions::campus_y(app,((lp >> 16) & 0xFFFF) as i16 as i32);
                let h = login::hit_at(&l, app.dpi, x, y, app.login.show_log, app.login.role_open, app.connected);
                if h != app.login.hover {
                    app.login.hover = h;
                    if h != Hit::None {
                        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent, TRACKMOUSEEVENT, TME_LEAVE};
                        let mut track = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: hwnd, dwHoverTime: 0 };
                        TrackMouseEvent(&mut track);
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_MOUSELEAVE => {
            let app = state(hwnd);
            let mut changed = false;
            if app.login.hover != Hit::None { app.login.hover = Hit::None; changed = true; }
            if app.pstate.hover != pv::Field::None { app.pstate.hover = pv::Field::None; changed = true; }
            if app.fusion.chrome_hover.is_some() { app.fusion.chrome_hover = None; changed = true; }
            fusion_actions::chart_hover(hwnd, None);
            if changed { InvalidateRect(hwnd, std::ptr::null(), 0); }
            0
        }
        WM_LBUTTONDBLCLK => {
            if fusion_actions::double_click_word(hwnd,lp){return 0;}
            let app=state(hwnd);let x=(lp&0xffff)as i16 as i32;let y=((lp>>16)&0xffff)as i16 as i32;
            if app.in_panel{
                let g=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);let field=pv::hit(hwnd,&g,app.dpi,&app.pstate,x,y);
                if pv::rows(app.pstate.page).iter().any(|(_,f,kind)|*f==field&&*kind==pv::Kind::Text){
                    wndproc(hwnd,WM_LBUTTONDOWN,wp,lp);let app=state(hwnd);
                    if app.pstate.editing&&app.pstate.focus==field{let pos=panel_caret_from_click(app,lp);let secret=matches!(field,pv::Field::WifiPwd|pv::Field::VpnPassword);
                        edit_panel(app,|e,t|{if secret{e.select_all(t);e.end_drag();}else{e.select_word(t,pos);}});
                    }
                    windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();InvalidateRect(hwnd,std::ptr::null(),0);return 0;
                }
            }else if app.fusion.page==fusion_view::Page::Campus{
                let l=login::layout(hwnd,app.dpi);let hit=login::hit_at(&l,app.dpi,x,fusion_actions::campus_y(app,y),app.login.show_log,app.login.role_open,app.connected);
                if matches!(hit,Hit::Account|Hit::Password){
                    wndproc(hwnd,WM_LBUTTONDOWN,wp,lp);let app=state(hwnd);let pos=caret_from_click(hwnd,app,lp);let secret=app.login.focus==Focus::Password&&!app.login.pwd_shown;
                    edit_login(app,|e,t|{if secret{e.select_all(t);e.end_drag();}else{e.select_word(t,pos);}});
                    windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();InvalidateRect(hwnd,std::ptr::null(),0);return 0;
                }
            }
            // CS_DBLCLKS replaces every second DOWN with DBLCLK. Non-text
            // controls must receive that press too; text keeps word selection.
            wndproc(hwnd,WM_LBUTTONDOWN,wp,lp)
        }
        WM_LBUTTONDOWN => {
            cancel_ime(hwnd);
            let app = state(hwnd);
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            if fusion_actions::click(hwnd,x,y,lp){return 0;}
            if app.in_panel {
                // ── 设置面板分发 ──
                let old_theme=app.cfg.app.theme.clone();
                let old_style=app.cfg.appearance.style.clone();
                let g = pv::geom_for_panel(hwnd, app.dpi, &app.pstate);
                let f = pv::hit(hwnd, &g, app.dpi, &app.pstate, x, y);
                use pv::Field;
                if f==Field::ScrollBar{
                    let y=(y as f32/app.dpi)as i32;if let Some((_,thumb))=pv::scroll_bar(&g){app.pstate.scroll_grab=if y>=thumb.y&&y<thumb.y+thumb.h{y-thumb.y}else{thumb.h/2};pv::drag_scroll(&g,&mut app.pstate,y);app.pstate.drag=Some(f);windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);}
                    InvalidateRect(hwnd,std::ptr::null(),0);return 0;
                }
                if f==Field::Back{cancel_panel(hwnd);return 0;}
                if f==Field::PanelMin{ShowWindow(hwnd, SW_MINIMIZE);return 0;}
                if f==Field::PanelMax{let m=IsZoomed(hwnd)!=0;ShowWindow(hwnd, if m{SW_RESTORE}else{SW_MAXIMIZE});return 0;}
                if f==Field::PanelClose{exit_app(hwnd);return 0;}
                // 切换字段才提交，字段内部定位和拖选不提交草稿。
                if app.pstate.editing && f != app.pstate.focus {
                    if !commit_edit(app){InvalidateRect(hwnd,std::ptr::null(),0);return 0;}
                    if !save_app(app) { InvalidateRect(hwnd,std::ptr::null(),0); return 0; }
                    app.pstate.editing=false;
                }
                if app.pstate.pick_open
                    && !matches!(
                        f,
                        Field::Iface
                            | Field::VpnSource
                            | Field::Iface0
                            | Field::Iface1
                            | Field::Iface2
                            | Field::Iface3
                            | Field::Iface4
                            | Field::Iface5
                            | Field::Iface6
                            | Field::Iface7
                    )
                {
                    app.pstate.pick_open = false;
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                    return 0;
                }
                app.pstate.keyboard_focus=false;
                if !app.pstate.pick_open{app.pstate.focus=pv::focus_field(app.pstate.page,f);}

                // 滑条：按下即按位置取值，并进入拖拽（松手前移动会持续更新）
                if pv::is_slider(f) {
                    if let Some(i) = pv::rows(app.pstate.page).iter().position(|(_, ff, _)| *ff == f) {
                        let r = pv::ctl_rect(&g, app.dpi, i);
                        let xd = x as f32 / app.dpi;
                        let t0 = r.x as f32 + 10.0;
                        let tw = pv::slider_track_width(&r);
                        let v = ((xd - t0) / tw * 100.0).clamp(0.0, 100.0);
                        pv::set_slider(&mut app.cfg, f, v);
                        if matches!(f, Field::BgBlur | Field::SheetBlur) {
                            let (b1, b2) =
                                (app.cfg.appearance.blur, app.cfg.appearance.sheet_blur);
                            if let Some(g) = app.gfx.as_mut() {
                                g.refresh_blurs(b1, b2);
                            }
                        }
                        app.pstate.drag = Some(f);
                        windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);
                        save_app(app);
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                    return 0;
                }
                match f {
                    Field::TabNet => {
                        commit_edit(app);
                        app.pstate.page = 0;
                        app.pstate.pick_open=false;
                        app.pstate.editing = false;
                        dump_ui(hwnd);
                    }
                    Field::TabTime => {
                        commit_edit(app);
                        app.pstate.page = 1;
                        app.pstate.pick_open=false;
                        app.pstate.editing = false;
                        dump_ui(hwnd);
                    }
                    Field::TabVpn=>{commit_edit(app);app.pstate.page=3;app.pstate.editing=false;app.pstate.pick_open=false;},
                    Field::TabStartup=>{commit_edit(app);app.pstate.page=4;app.pstate.editing=false;app.pstate.pick_open=false;},
                    Field::TabAbout=>{commit_edit(app);app.pstate.page=5;app.pstate.editing=false;app.pstate.pick_open=false;},
                    Field::AboutRepo=>{open_url(crate::panel_view::ABOUT_REPOSITORY);},
                    Field::VpnRemember=>{app.cfg.vpn.remember_password=!app.cfg.vpn.remember_password;if !app.cfg.vpn.remember_password{app.cfg.vpn.password_enc.clear();}},
                    Field::VpnReconnect=>app.cfg.vpn.auto_reconnect=!app.cfg.vpn.auto_reconnect,
                    Field::VpnPreserveProxy=>app.cfg.vpn.preserve_proxy=!app.cfg.vpn.preserve_proxy,
                    Field::Boot=>app.cfg.app.boot=!app.cfg.app.boot,
                    Field::Silent=>app.cfg.app.silent_start=!app.cfg.app.silent_start,
                    Field::AutoConnect=>app.cfg.app.auto_connect=!app.cfg.app.auto_connect,
                    Field::StartupConnections=>{let i=pv::rows(4).iter().position(|(_,field,_)|*field==Field::StartupConnections).unwrap();let r=pv::ctl_rect(&g,app.dpi,i);let index=((x as f32/app.dpi-r.x as f32)/(r.w as f32/4.0)).floor().clamp(0.0,3.0)as usize;pv::set_startup_connections(&mut app.cfg,index);},
                    Field::VpnReconnectSettings=>{app.pstate.page=3;app.pstate.editing=false;app.pstate.pick_open=false;app.pstate.focus=Field::None;},
                    Field::AutoReconnect=>app.cfg.app.auto_reconnect=!app.cfg.app.auto_reconnect,
                    Field::CloseToTray=>{app.cfg.app.close_to_tray=true;app.cfg.app.keep_alive=false;},
                    Field::DisconnectOnClose=>{app.cfg.app.close_to_tray=false;app.cfg.app.keep_alive=false;},
                    Field::KeepAlive=>{if !fusion_actions::vpn_active(app){app.cfg.app.close_to_tray=false;app.cfg.app.keep_alive=true;}else{app.pstate.toast="VPN 尚未断开或清理，请隐藏到托盘保持连接".into();app.pstate.toast_error=true;app.pstate.toast_tick=10;}},
                    Field::ExitAfterConnect=>{if !fusion_actions::vpn_active(app){app.cfg.app.exit_after_connect=!app.cfg.app.exit_after_connect;}else{app.pstate.toast="VPN 活跃时不能认证成功后退出".into();app.pstate.toast_error=true;app.pstate.toast_tick=10;}},
                    Field::TabLook => {
                        commit_edit(app);
                        app.pstate.page = 2;
                        app.pstate.pick_open=false;
                        app.pstate.editing = false;
                        dump_ui(hwnd);
                    }
                    Field::Back => {
                        cancel_panel(hwnd);
                        return 0;
                    }
                    Field::Save => {
                        save_settings(hwnd);InvalidateRect(hwnd,std::ptr::null(),0);return 0;
                        /*commit_edit(app);
                        if !save_app(app) { InvalidateRect(hwnd,std::ptr::null(),0); return 0; }
                        if app.pstate.page==0 && app.dns_dirty {
                            match crate::system_settings::apply_dns(&app.cfg) {
                                Ok(msg)=>{ app.dns_dirty=false; app.pstate.toast=msg; },
                                Err(e)=>{ app.pstate.toast=format!("配置已保存，DNS未应用：{}",e); app.pstate.toast_tick=10; InvalidateRect(hwnd,std::ptr::null(),0); return 0; }
                            }
                        } else { app.pstate.toast="已保存".into(); }
                        app.status = "设置已保存".into();
                        app.pstate.toast_tick = 4;
                        let _ = HideCaret(hwnd);*/
                    }
                    Field::Reset => {
                        let def = crate::cfg::Config::default();
                        match app.pstate.page {
                            0 => {
                                app.dns_dirty= !app.cfg.network.dns1.is_empty() || !app.cfg.network.dns2.is_empty();
                                app.cfg.wifi = def.wifi;
                                app.cfg.network = def.network;
                                app.cfg.auth.server = def.auth.server;
                                app.cfg.pppoe = def.pppoe;
                                app.cfg.app.domain=def.app.domain;
                                app.cfg.app.portal_name=def.app.portal_name;
                                app.cfg.app.portal_url=def.app.portal_url;
                                if !can_disconnect(app) && !app.busy && app.retry.due.is_none() { app.cfg.app.mode = def.app.mode; }
                            }
                            1 => {
                                app.cfg.time = def.time;
                            }
                            3=>{app.cfg.vpn=def.vpn;},
                            4=>{app.cfg.app.boot=def.app.boot;app.cfg.app.silent_start=def.app.silent_start;app.cfg.app.auto_connect=def.app.auto_connect;app.cfg.vpn.auto_connect=def.vpn.auto_connect;app.cfg.app.auto_reconnect=def.app.auto_reconnect;app.cfg.app.close_to_tray=def.app.close_to_tray;app.cfg.app.keep_alive=def.app.keep_alive;app.cfg.app.exit_after_connect=def.app.exit_after_connect;},
                            5 => {
                                app.pstate.toast = "关于页面没有可恢复的设置".into();
                                app.pstate.toast_error = false;
                                app.pstate.toast_tick = 4;
                            }
                            _ => {
                                app.cfg.appearance = def.appearance;
                                app.cfg.app.theme=def.app.theme;
                                app.cfg.app.title=def.app.title;
                                if let Some(g)=app.gfx.as_mut(){g.clear_bg();}
                                reset_icon(hwnd,app);
                            }
                        }
                        if app.pstate.page != 5 {
                            app.pstate.toast = "已恢复本页默认".into();
                        }
                        app.pstate.toast_error = false;
                        app.pstate.toast_tick = 4;
                    }
                    Field::ModePppoe => { app.cfg.app.mode="pppoe".into(); },
                    Field::ModeDhcp => { app.cfg.app.mode="dhcp".into(); },
                    Field::TimeEnable => app.cfg.time.enabled = !app.cfg.time.enabled,
                    Field::TimeHttp => app.cfg.time.method = "http".into(),
                    Field::TimeNtp => app.cfg.time.method = "ntp".into(),
                    Field::TimeApplyNone => {
                        app.cfg.time.apply="none".into();
                    },
                    Field::TimeApplyReg => {
                        app.cfg.time.apply="registry".into();
                    },
                    Field::TimeApplyTask => {
                        app.cfg.time.apply="task".into();
                    },
                    Field::TimeInterval => {
                        let i=pv::rows(app.pstate.page).iter().position(|(_,field,_)|*field==Field::TimeInterval).unwrap();
                        let rect=pv::ctl_rect(&g,app.dpi,i);
                        let index=((x as f32/app.dpi-rect.x as f32)/(rect.w as f32/4.0)).floor().clamp(0.0,3.0) as usize;
                        app.cfg.time.interval=[1,6,24,168][index];
                    }
                    Field::ThemeLight => app.cfg.app.theme = "light".into(),
                    Field::ThemeDark => app.cfg.app.theme = "dark".into(),
                    Field::ThemeSystem => app.cfg.app.theme = "system".into(),
                    Field::WallpaperTextBlack => app.cfg.appearance.wallpaper_text = crate::cfg::WallpaperText::Black,
                    Field::WallpaperTextWhite => app.cfg.appearance.wallpaper_text = crate::cfg::WallpaperText::White,
                    Field::StyleP => app.cfg.appearance.style = "plain".into(),
                    Field::StyleA => app.cfg.appearance.style = "acrylic".into(),
                    Field::StyleM => app.cfg.appearance.style = "mica".into(),
                    Field::StyleMA => app.cfg.appearance.style = "mica_alt".into(),
                    // 说明：(风格四段在上面分别赋值，这里统一给反馈)

                    Field::Pierce => app.cfg.appearance.pierce = !app.cfg.appearance.pierce,
                    Field::BgOn => app.cfg.appearance.bg_mode = if app.cfg.appearance.bg_mode == "full" { "none".into() } else { "full".into() },
                    Field::TimeSync => do_sync(hwnd),
                    Field::TimeClear => clear_hook(hwnd),
                    pv::Field::PanelMin => {
                        ShowWindow(hwnd, SW_MINIMIZE);
                    }
                    pv::Field::PanelMax => {
                        let m = IsZoomed(hwnd) != 0;
                        ShowWindow(hwnd, if m { SW_RESTORE } else { SW_MAXIMIZE });
                    }
                    pv::Field::PanelClose => {
                        exit_app(hwnd);
                    }
                    pv::Field::Iface | pv::Field::VpnSource => {
                        open_adapter_choices(app,f);
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                    pv::Field::Iface0
                    | pv::Field::Iface1
                    | pv::Field::Iface2
                    | pv::Field::Iface3
                    | pv::Field::Iface4
                    | pv::Field::Iface5
                    | pv::Field::Iface6
                    | pv::Field::Iface7 => {
                        let idx = match f {
                            pv::Field::Iface0 => 0usize,
                            pv::Field::Iface1 => 1,
                            pv::Field::Iface2 => 2,
                            pv::Field::Iface3 => 3,
                            pv::Field::Iface4 => 4,
                            pv::Field::Iface5 => 5,
                            pv::Field::Iface6 => 6,
                            _ => 7,
                        };
                        choose_adapter(app,idx);
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                    Field::IconReset => {
                        reset_icon(hwnd,app);
                        app.pstate.toast="图标已重置".into(); app.pstate.toast_tick=4;
                        app.pstate.toast_error=false;
                    }
                    Field::BgReset => {
                        // 重置背景：清空路径并关掉背景
                        app.cfg.appearance.bg_image.clear();
                        app.cfg.appearance.bg_mode = "none".into();
                        if let Some(g) = app.gfx.as_mut() {
                            g.clear_bg();
                        }
                        save_app(app);
                        app.pstate.toast = "背景已重置".into();
                        app.pstate.toast_error=false;
                        app.pstate.toast_tick = 4;
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                    Field::IconBtn => {
                        let picked = pick_file(hwnd,"选择图标","图标 / 图片\0*.ico;*.png;*.jpg;*.jpeg\0");
                        if IsWindow(hwnd)==0 || GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0 { return 0; }
                        if let Some(path)=picked {
                            let app = state(hwnd);
                            match copy_asset(app,&path,"icon") {
                                Ok(saved)=>{
                                    if apply_icon_from_file(hwnd,app,&saved) { app.cfg.appearance.icon=saved; }
                                },
                                Err(error)=>{app.pstate.toast=error;app.pstate.toast_error=true;app.pstate.toast_tick=8;}
                            }
                        }
                    }
                    Field::BgBtn => {
                        let picked = pick_file(hwnd,"选择背景图片","图片\0*.jpg;*.jpeg;*.png;*.bmp\0");
                        if IsWindow(hwnd)==0 || GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0 { return 0; }
                        if let Some(path)=picked {
                            let app = state(hwnd);
                            match copy_asset(app,&path,"bg") {
                                Ok(saved)=>{
                                    if app.gfx.as_mut().is_some_and(|g|g.load_bg(&saved)) {
                                        app.cfg.appearance.bg_image=saved;
                                        app.cfg.appearance.bg_mode="full".into();
                                        if let Some(g)=app.gfx.as_mut(){g.refresh_blurs(app.cfg.appearance.blur,app.cfg.appearance.sheet_blur);}
                                        app.pstate.toast="背景已更新".into(); app.pstate.toast_tick=4;
                                        app.pstate.toast_error=false;
                                    } else {
                                        app.pstate.toast="背景加载失败，原设置已保留".into();app.pstate.toast_error=true;app.pstate.toast_tick=8;
                                    }
                                },
                                Err(error)=>{app.pstate.toast=error;app.pstate.toast_error=true;app.pstate.toast_tick=8;}
                            }
                        }
                    }
                    Field::NumDec(i) => adjust_num(&mut app.cfg, i, -5.0),
                    Field::NumInc(i) => adjust_num(&mut app.cfg, i, 5.0),
                    _ => {
                        if pv::rows(app.pstate.page).iter().any(|(_, field, kind)| *field == f && matches!(kind, pv::Kind::Text)) {
                            if !app.pstate.editing || app.pstate.focus != f {
                                let value = if f == Field::WifiPwd { app.cfg.wifi.password.clone() } else if f==Field::VpnPassword{crate::cfg::unprotect(&app.cfg.vpn.password_enc)}
                                    else { pv::field_text(&app.cfg, f, "", false) };
                                app.pstate.begin_edit(f, value);
                            }
                            app.char_decoder.clear();
                            let pos = panel_caret_from_click(app, lp);
                            let len = app.pstate.buf.chars().count();
                            let extend = windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10) < 0;
                            app.pstate.editor.begin_drag(pos, len, extend);
                            app.pstate.sync_editor();
                            windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);
                        }
                    }
                }
                if IsWindow(hwnd)==0 || GetWindowLongPtrW(hwnd,GWLP_USERDATA)==0 { return 0; }
                let app = state(hwnd);
                // 主题可能刚被改过：立即重算深浅色并重绘
                app.dark = is_dark(&app.cfg.app.theme);
                save_app(app);
                cleanup_assets(app,false);
                if app.cfg.app.theme!=old_theme || app.cfg.appearance.style!=old_style {
                    apply_backdrop(hwnd, &app.cfg.appearance.style);
                }
                InvalidateRect(hwnd, std::ptr::null(), 0);
                return 0;
            }

            // ── 登录页分发 ──
            let l = login::layout(hwnd, app.dpi);
            let y=fusion_actions::campus_y(app,y);
            let h = login::hit_at(&l, app.dpi, x, y, app.login.show_log, app.login.role_open, app.connected);
            app.login.pressed = h;
            app.fusion.tab_focus=Some(fusion_view::Action::Campus(h));app.fusion.keyboard_focus=false;
            if !matches!(h,Hit::Account|Hit::Password|Hit::Eye){set_login_focus(app,Focus::None);}
            // 点空白处收起身份下拉
            if app.login.role_open
                && !matches!(
                    h,
                    Hit::Role | Hit::Role0 | Hit::Role1 | Hit::Role2 | Hit::Role3
                )
            {
                app.login.role_open = false;
            }
            match h {
                Hit::Account | Hit::Password => {
                    let focus = if h == Hit::Account { Focus::Account } else { Focus::Password };
                    set_login_focus(app, focus);
                    let pos = caret_from_click(hwnd, app, lp);
                    let len = app.login.text_for(focus).chars().count();
                    let extend = windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10) < 0;
                    if let Some(editor) = app.login.editor_mut() { editor.begin_drag(pos, len, extend); }
                    windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);
                    show_caret(hwnd);
                }
                Hit::Role => {
                    // 点击展开/收起列表，不再循环切换
                    app.login.role_choice=app.login.role;
                    app.login.role_open = !app.login.role_open;
                }
                Hit::Role0 | Hit::Role1 | Hit::Role2 | Hit::Role3 => {
                    let idx = match h {
                        Hit::Role0 => 0,
                        Hit::Role1 => 1,
                        Hit::Role2 => 2,
                        _ => 3,
                    };
                    app.login.role = idx;app.login.role_choice=idx;
                    app.login.role_open = false;
                    app.cfg.app.identity=["student","staff","college","other"][idx].into();
                    app.cfg.auth.username=username_for(&app.login.account,idx,&app.cfg.app.domain);
                    if idx!=3 {app.login.account=app.login.account.split('@').next().unwrap_or("").into();}
                    app.login.account_edit.clamp_chars(&mut app.login.account, 4096);
                    save_app(app);
                }
                Hit::Reconnect => {
                    app.login.auto_reconnect = !app.login.auto_reconnect;
                    app.cfg.app.auto_reconnect = app.login.auto_reconnect;
                    save_app(app);
                    app.status = if app.login.auto_reconnect {
                        "已开启断线自动重连".into()
                    } else {
                        "已关闭断线自动重连".into()
                    };
                }
                Hit::ExitAfterConnect => {
                    app.login.exit_after_connect=!app.login.exit_after_connect;
                    app.cfg.app.exit_after_connect=app.login.exit_after_connect;
                    if save_app(app) {
                        app.status=if app.login.exit_after_connect {"已开启连接后退出"} else {"已关闭连接后退出"}.into();
                    }
                }
                Hit::Keep => {
                    app.login.keep_alive = !app.login.keep_alive;
                    app.cfg.app.keep_alive = app.login.keep_alive;
                    save_app(app);
                    app.status = if app.login.keep_alive {
                        "关闭窗口后连接保持".into()
                    } else {
                        "关闭窗口会断开连接".into()
                    };
                }
                Hit::Remember => {
                    app.login.remember = !app.login.remember;
                    app.cfg.app.remember_password = app.login.remember;
                    if !app.login.remember {
                        app.cfg.auth.password_enc.clear();
                    } else if !app.login.password.is_empty() {
                        app.cfg.auth.password_enc = crate::cfg::protect(&app.login.password);
                    }
                    save_app(app);
                }
                Hit::Auto => {
                    app.login.auto = !app.login.auto;
                    app.cfg.app.auto_connect = app.login.auto;
                    save_app(app);
                }
                Hit::Boot => {
                    let requested=!app.login.boot;
                    match crate::system_settings::set_autostart(requested) {
                        Ok(msg)=>{ app.login.boot=requested; app.cfg.app.boot=requested; app.status=msg; save_app(app); }
                        Err(e)=>app.status=e,
                    }
                }
                Hit::Tray => {
                    app.login.tray = !app.login.tray;
                    app.cfg.app.close_to_tray = app.login.tray;
                    save_app(app);
                }
                Hit::Silent => {
                    app.login.silent = !app.login.silent;
                    app.cfg.app.silent_start = app.login.silent;
                    save_app(app);
                }
                Hit::ModePppoe => {
                    switch_mode(hwnd,"pppoe");
                }
                Hit::ModeDhcp => {
                    switch_mode(hwnd,"dhcp");
                }
                Hit::Portal => {
                    let url = if app.cfg.app.portal_url.trim().is_empty() {
                        "https://web.nchu.edu.cn/".to_string()
                    } else {
                        app.cfg.app.portal_url.clone()
                    };
                    crate::gfx::diag(&format!("[portal] 点击，url={}", url));
                    log(&format!("[导航] 打开 {}", url));
                    open_url(&url);
                }
                Hit::Eye => { app.login.pwd_shown = !app.login.pwd_shown; }
                Hit::Login => {
                    if primary_disconnect(app) {
                        disconnect(hwnd);
                    } else {
                        start_connect(hwnd);
                    }
                }
                Hit::Min => { ShowWindow(hwnd, SW_MINIMIZE); }
                Hit::Max => {
                    let m = IsZoomed(hwnd) != 0;
                    ShowWindow(hwnd, if m { SW_RESTORE } else { SW_MAXIMIZE });
                }
                Hit::Close => { exit_app(hwnd); }
                Hit::Adv => { enter_panel(hwnd); }
                Hit::Log => {
                    app.fusion.return_page=app.fusion.page;fusion_actions::refresh(app);fusion_actions::navigate(hwnd,fusion_view::Page::Logs);return 0;
                    // 内置查看：读日志尾部若干行，不再调用外部程序
                    let p = log_path();
                    let txt = fs::read_to_string(&p).unwrap_or_default();
                    let lines: Vec<String> = txt
                        .lines()
                        .rev()
                        .take(200)
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    app.login.log_lines = if lines.is_empty() {
                        vec!["(日志为空)".to_string()]
                    } else {
                        lines
                    };
                    app.login.show_log = true;
                }
                Hit::LogClose => { app.login.show_log = false; }
                _ => { app.login.focus = Focus::None; hide_caret(hwnd); }
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_IME_STARTCOMPOSITION | WM_IME_COMPOSITION => {
            let app = state(hwnd);
            if msg==WM_IME_STARTCOMPOSITION { app.ime_composing=true; }
            else if lp==0 { app.ime_composing=false; }
            update_ime_position(app);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_IME_ENDCOMPOSITION => {
            state(hwnd).ime_composing=false;
            DefWindowProcW(hwnd,msg,wp,lp)
        }
        WM_CHAR => {
            let app = state(hwnd);
            if let Some(ch) = app.char_decoder.feed(wp as u16) {
                if !ch.is_control() {
                    let mut tmp = [0u8; 4];
                    let piece: &str = ch.encode_utf8(&mut tmp);
                    if app.in_panel {
                        if app.pstate.editing {
                            edit_panel(app, |e, t| e.insert(t, piece));
                        }
                    } else if app.fusion.page!=fusion_view::Page::Campus {
                        fusion_actions::insert(app,piece);
                    } else if !app.connected {
                        edit_login(app, |editor, text| editor.insert(text, piece));
                    }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            }
            0
        }
        WM_KEYDOWN => {
            let app = state(hwnd);
            if app.ime_composing || wp==0xe5 { return DefWindowProcW(hwnd,msg,wp,lp); }

            // Ctrl+, 切换设置面板
            let ctrl = unsafe { windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x11) } < 0;
            if ctrl&&(0x31..=0x35).contains(&wp){fusion_actions::top_action(hwnd,wp-0x31);return 0;}
            if ctrl && wp == 0xBC {
                if app.in_panel { cancel_panel(hwnd); } else { enter_panel(hwnd); }
                return 0;
            }
            if fusion_actions::key(hwnd,wp,ctrl){return 0;}
            if fusion_actions::panel_key(hwnd,wp,ctrl){return 0;}
            if app.in_panel {
                let shift = windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10) < 0;
                if app.pstate.pick_open {
                    let count=app.pstate.adapters.len().min(7)+1;
                    match wp {
                        0x26=>app.pstate.pick_index=(app.pstate.pick_index+count-1)%count,
                        0x28=>app.pstate.pick_index=(app.pstate.pick_index+1)%count,
                        0x24=>app.pstate.pick_index=0,0x23=>app.pstate.pick_index=count-1,
                        0x0d|0x20=>choose_adapter(app,app.pstate.pick_index),
                        0x1b|0x09=>app.pstate.pick_open=false,_=>{},
                    }
                    InvalidateRect(hwnd,std::ptr::null(),0);return 0;
                }
                if wp==0x75 {
                    if let Some((_,field,_))=pv::rows(app.pstate.page).iter().find(|(_,_,kind)|*kind==pv::Kind::Pick) {
                        open_adapter_choices(app,*field);InvalidateRect(hwnd,std::ptr::null(),0);return 0;
                    }
                }
                if app.pstate.editing {
                    if ctrl {
                        let mut handled = true;
                        match wp {
                            0x41 => edit_panel(app, |e, t| e.select_all(t)),
                            0x43 | 0x58 => {
                                if matches!(app.pstate.focus,pv::Field::WifiPwd|pv::Field::VpnPassword) {
                                    app.pstate.toast = "为保护密码，密码框不复制或剪切".into();
                                    app.pstate.toast_tick = 4;
                                } else {
                                    let value = app.pstate.editor.selected(&app.pstate.buf);
                                    if !value.is_empty() {
                                        match crate::clipboard::set_text(hwnd, &value) {
                                            Ok(()) if wp == 0x58 => edit_panel(app, |e, t| { e.delete_selection(t); }),
                                            Ok(()) => {}
                                            Err(e) => { app.pstate.toast = e; app.pstate.toast_tick = 4; }
                                        }
                                    }
                                }
                            }
                            0x56 => {
                                let value: String = crate::clipboard::get_text().chars().filter(|c| !c.is_control()).collect();
                                if !value.is_empty() { edit_panel(app, |e, t| e.insert(t, &value)); }
                            }
                            0x5A => edit_panel(app, |e, t| if shift { e.redo(t) } else { e.undo(t) }),
                            0x59 => edit_panel(app, |e, t| e.redo(t)),
                            _ => handled = false,
                        }
                        if handled {
                            InvalidateRect(hwnd, std::ptr::null(), 0);
                            return 0;
                        }
                    }
                    let mut handled = true;
                    match wp {
                        0x08 => edit_panel(app, |e, t| e.backspace(t)),
                        0x2E => edit_panel(app, |e, t| e.delete(t)),
                        0x25 => edit_panel(app, |e, t| e.move_left(t, shift)),
                        0x27 => edit_panel(app, |e, t| e.move_right(t, shift)),
                        0x24 => edit_panel(app, |e, t| e.home(t, shift)),
                        0x23 => edit_panel(app, |e, t| e.end(t, shift)),
                        0x0D => {
                            if commit_edit(app)&&save_app(app) {
                                app.pstate.editing = false;
                                app.char_decoder.clear();
                            }
                        }
                        0x1B => {
                            // 原稿仍在 cfg，取消只丢当前缓冲，不写盘。
                            app.pstate.cancel_edit();
                            app.char_decoder.clear();
                        }
                        _ => handled = false,
                    }
                    if handled {
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                        return 0;
                    }
                } else if wp == 0x1B {
                    if app.pstate.pick_open { app.pstate.pick_open = false; }
                    else { cancel_panel(hwnd); }
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                return 0;
            }

            // 登录页：每个字段的编辑、撤销与选区独立。
            let shift = windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10) < 0;
            let editing = app.login.focus != Focus::None;
            if ctrl && editing {
                let mut handled = true;
                match wp {
                    0x41 => edit_login(app, |e, t| e.select_all(t)),
                    0x43 | 0x58 => {
                        if app.login.focus == Focus::Password {
                            app.status = "为保护密码，密码框不复制或剪切".into();
                        } else {
                            let value = app.login.editor().map(|e| e.selected(&app.login.account)).unwrap_or_default();
                            if !value.is_empty() {
                                match crate::clipboard::set_text(hwnd, &value) {
                                    Ok(()) if wp == 0x58 => edit_login(app, |e, t| { e.delete_selection(t); }),
                                    Ok(()) => {}
                                    Err(e) => app.status = e,
                                }
                            }
                        }
                    }
                    0x56 => {
                        let value: String = crate::clipboard::get_text().chars().filter(|c| !c.is_control()).collect();
                        if !value.is_empty() { edit_login(app, |e, t| e.insert(t, &value)); }
                    }
                    0x5A => edit_login(app, |e, t| if shift { e.redo(t) } else { e.undo(t) }),
                    0x59 => edit_login(app, |e, t| e.redo(t)),
                    _ => handled = false,
                }
                if handled {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                    return 0;
                }
            }
            if editing {
                let mut handled = true;
                match wp {
                    0x08 => edit_login(app, |e, t| e.backspace(t)),
                    0x2E => edit_login(app, |e, t| e.delete(t)),
                    0x25 => edit_login(app, |e, t| e.move_left(t, shift)),
                    0x27 => edit_login(app, |e, t| e.move_right(t, shift)),
                    0x24 => edit_login(app, |e, t| e.home(t, shift)),
                    0x23 => edit_login(app, |e, t| e.end(t, shift)),
                    _ => handled = false,
                }
                if handled {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                    return 0;
                }
            }
            if wp == 0x0D {
                if !app.connected && editing {
                    start_connect(hwnd);
                }
            } else if wp == 0x1B {
                if app.login.role_open { app.login.role_open = false; }
                else if app.login.show_log { app.login.show_log = false; }
                else if app.login.focus != Focus::None { set_login_focus(app, Focus::None); hide_caret(hwnd); }
                else if app.cfg.app.close_to_tray && app.tray.as_ref().is_some_and(|t| t.is_added()) {
                    ShowWindow(hwnd, SW_HIDE);
                    suspend_hidden_background(hwnd);
                }
            }
            // 空格按普通字符经 WM_CHAR 插入，不切换“记住密码”。
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_DPICHANGED => {
            let panel_page = {
                let app = state(hwnd);
                let new_dpi = ((wp & 0xFFFF) as u32).max(96) as f32 / 96.0;
                app.dpi = new_dpi;
                app.fonts = login::build_fonts(new_dpi);
                app.pstate.page
            };
            let new_dpi = state(hwnd).dpi;
            // lp 指向建议的窗口矩形
            let pr = &*(lp as *const RECT);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                pr.left,
                pr.top,
                pr.right - pr.left,
                pr.bottom - pr.top,
                0x0004 | 0x0010 | 0x0020,
            );
            let height=panel_height(hwnd,(pr.bottom-pr.top)as f32/new_dpi,new_dpi,panel_page);resize_dip(hwnd,((pr.right-pr.left)as f32/new_dpi).max(crate::viewport::MIN_WIDTH as f32),height,new_dpi);
            InvalidateRect(hwnd, std::ptr::null(), 0);
            0
        }
        WM_SETFOCUS => {
            show_caret(hwnd);
            0
        }
        WM_KILLFOCUS => {
            cancel_ime(hwnd);
            hide_caret(hwnd);
            let app=state(hwnd);
            app.char_decoder.clear();
            app.login.account_edit.end_drag(); app.login.password_edit.end_drag();
            app.pstate.editor.end_drag(); app.pstate.drag=None;
            app.fusion.end_drag();
            windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();
            0
        }
        WM_CAPTURECHANGED => {
            let app=state(hwnd);
            app.login.account_edit.end_drag(); app.login.password_edit.end_drag();
            app.pstate.editor.end_drag(); app.pstate.drag=None;
            app.fusion.end_drag();
            0
        }
        WM_SETTINGCHANGE | WM_THEMECHANGED => {
            let app=state(hwnd);
            app.dark=is_dark(&app.cfg.app.theme);
            apply_backdrop(hwnd,&app.cfg.appearance.style);
            InvalidateRect(hwnd,std::ptr::null(),0);
            0
        }
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            match id {
                ID_LOGIN => {
                    start_connect(hwnd);
                    0
                }
                ID_MIN => {
                    ShowWindow(hwnd, SW_MINIMIZE);
                    0
                }
                ID_MAX => {
                    let maxed = IsZoomed(hwnd) != 0;
                    ShowWindow(hwnd, if maxed { SW_RESTORE } else { SW_MAXIMIZE });
                    0
                }
                ID_CLOSE => {
                    ShowWindow(hwnd, SW_HIDE);
                    0
                }
                ID_ADV => { enter_panel(hwnd); 0 }
                _ => 0,
            }
        }
        WM_ENDSESSION => {
            if wp != 0 {
                let app = state(hwnd);
                fusion_actions::flush_hourly(app, true);
                if let Some(mut client) = app.vpn_client.take() {
                    let _ = client.disconnect();
                }
                let _ = crate::proxy_lease::recover_current();
            }
            0
        }
        WM_DESTROY => {
            log("[退出] WM_DESTROY 停止后台采样");
            {
                let app = state(hwnd);
                fusion_actions::flush_hourly(app,true);
                app.tray = None;
            }
            RUNNING.store(false, Ordering::SeqCst);
            for mode in [Mode::Pppoe,Mode::Dhcp]{probe_on(mode).store(false,Ordering::SeqCst);}
            PostQuitMessage(0);
            0
        }
        WM_NCDESTROY => {
            let ptr=GetWindowLongPtrW(hwnd,GWLP_USERDATA) as *mut App;
            SetWindowLongPtrW(hwnd,GWLP_USERDATA,0);
            if !ptr.is_null() {
                if let Some(icon)=(*ptr).custom_icon.take(){DestroyIcon(icon as _);}
                // WIC/Direct2D may still hold the active draft file until graphics teardown.
                (*ptr).gfx=None;
                cleanup_assets(&mut *ptr,true);
                log("[退出] 释放窗口状态与绘制资源");
                drop(Box::from_raw(ptr));
                log("[退出] 窗口资源已释放");
            }
            DefWindowProcW(hwnd,msg,wp,lp)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn main() {
    // 崩溃原因写进日志，避免"闪退无痕"
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        log(&format!("[PANIC] {} @ {}", info, loc));
    }));
    log(&format!("=== 启动 v{} ===", VERSION));

    // ── 命令行：--status 直接查状态退出；--connect/--disconnect 启动后自动执行 ──
    let cli: Vec<String> = std::env::args().skip(1).collect();
    if let Some(index)=cli.iter().position(|arg|arg=="--vpn-isolation-scoped-probe"){
        let result=cli.get(index+1).ok_or_else(||"缺少隔离探针报告路径".to_string()).and_then(|path|crate::vpn_isolation::scoped_probe_report(std::path::Path::new(path)));
        std::process::exit(if result.is_ok(){0}else{1});
    }
    if let Some(index)=cli.iter().position(|arg|arg=="--vpn-isolation-permission"){
        let result=cli.get(index+1).ok_or_else(||"缺少权限报告路径".to_string()).and_then(|path|crate::vpn_isolation::permission_report(std::path::Path::new(path)));
        std::process::exit(if result.is_ok(){0}else{1});
    }
    if let Some(index)=cli.iter().position(|arg|arg=="--vpn-check-report"){
        let result=(||{
            let report=cli.get(index+1).ok_or("缺少 --vpn-check-report 路径")?;
            if cli.iter().any(|arg|arg=="--vpn-check-proxy-only"){return crate::vpn_check::proxy_only(Path::new(report));}
            let source=cli.iter().position(|arg|arg=="--vpn-source")
                .and_then(|index|cli.get(index+1)).ok_or("诊断必须显式指定 --vpn-source IPv4")?
                .parse().map_err(|_|"诊断源 IPv4 无效")?;
            crate::vpn_check::run(Path::new(report),source,cli.iter().any(|arg|arg=="--vpn-check-plan"))
        })();
        if let Err(error)=&result{eprintln!("{error}");}
        std::process::exit(if result.is_ok(){0}else{2});
    }
    if let Some(index)=cli.iter().position(|arg|arg=="--campus-environment"){
        let Some(path)=cli.get(index+1)else{std::process::exit(2);};
        let(status,source)=crate::campus_env::discover();let adapters=crate::netstat::list_adapters();let ethernet=crate::netstat::physical_ethernet(&adapters);
        let data=serde_json::json!({"mode":"direct-campus-environment","confirmed":status==crate::connectivity::Status::Reachable,"status":format!("{status:?}"),"source":source.map(|ip|ip.to_string()),"physicalEthernet":ethernet.map(|a|&a.name),"networkSettingsWritten":false});
        let saved=fs::write(path,serde_json::to_vec_pretty(&data).unwrap()).is_ok();std::process::exit(if saved{0}else{2});
    }
    if let Some(index)=cli.iter().position(|arg|arg=="--check-connectivity"){
        let Some(path)=cli.get(index+1)else{std::process::exit(2);};
        let report=crate::connectivity::check(crate::connectivity::CampusRoute::System);
        let data=serde_json::json!({"mode":"read-only-connectivity-with-system-proxy","completedAt":report.completed_at,
            "campus":{"target":"http://jwc-publish2.jwc.nchu.edu.cn/","result":report.campus.label(),"reachable":report.campus.status==crate::connectivity::Status::Reachable,"elapsedMs":report.campus.elapsed_ms},
            "internet":{"target":"https://www.bilibili.com/favicon.ico","result":report.internet.label(),"reachable":report.internet.status==crate::connectivity::Status::Reachable,"elapsedMs":report.internet.elapsed_ms},"networkSettingsWritten":false});
        let saved=fs::write(path,serde_json::to_vec_pretty(&data).unwrap()).is_ok();
        std::process::exit(if saved{0}else{2});
    }
    if cli.iter().any(|a| a == "--portal-try") {
        // 诊断认证结构：--portal-try <user> <pwd> [server]
        let user = cli.get(1).cloned().unwrap_or_default();
        let pwd = cli.get(2).cloned().unwrap_or_default();
        let server = cli
            .get(3)
            .cloned()
            .unwrap_or_else(|| crate::cfg::load_cfg().auth.server);
        let ac0 = crate::cfg::load_cfg();
        let want = ac0.wifi.ssid.clone();
        let wifi_ip = cert_ip(&ac0);
        log(&format!("[portal-try] 认证 IP={}", wifi_ip));
        let p = crate::portal::LoginParams {
            host: &server,
            user: &user,
            pwd: &pwd,
            local_ip: Some(&wifi_ip),
            ac_id: "auto",
            n: "200",
            type_field: "1",
        };
        // 与原版一致：不预请求首页（避免干扰 challenge 会话），直接 ac_id=1，失败重试
        let ac = cli.get(4).cloned().unwrap_or_else(|| "1".to_string());
        let p = crate::portal::LoginParams {
            ac_id: &ac,
            ..p
        };
        let mut r = crate::portal::login(&p);
        for i in 1..3 {
            if r.is_ok() {
                break;
            }
            log(&format!("[portal-try] 第 {} 次失败: {:?}，1s 后重试", i, r));
            std::thread::sleep(std::time::Duration::from_millis(1000));
            r = crate::portal::login(&p);
        }
        log(&format!("[portal-try] server={} user={} ac_id={} -> {:?}", server, user, ac, r));
        std::process::exit(0);
    }
    if cli.iter().any(|a| a == "--wifi-radio-on") {
        // 用 WinRT Radio Manager 真正打开 Wi-Fi 射频开关
        let r = crate::wifi_diag::radio_set_winrt(true);
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let rep = crate::wifi_diag::run_to_file();
        log(&format!("[wifi-radio-on] result={:?}", r));
        for l in rep.lines() {
            log(l);
        }
        std::process::exit(0);
    }
    if cli.iter().any(|a| a == "--wifi-diag") {
        // GUI 子系统没有控制台，结果写文件（边测边写，卡住也有部分结果）
        let rep = crate::wifi_diag::run_to_file();
        log("[wifi-diag] 开始");
        for l in rep.lines() {
            log(l);
        }
        std::process::exit(0);
    }
    if cli.iter().any(|a| a == "--status") {
        let cfg = crate::cfg::load_cfg();
        let result=if cfg.app.mode=="dhcp" {
            let ip=cert_ip(&cfg);
            if ip.is_empty() { Ok(false) } else {
                crate::portal::online(&crate::portal::LoginParams { host:&cfg.auth.server,user:&cfg.auth.username,
                    pwd:"",local_ip:Some(&ip),ac_id:"1",n:"200",type_field:"1" })
            }
        } else { ras_connected(&cfg.pppoe.connection_name) };
        let up=match result { Ok(up)=>up,Err(e)=>{ log(&e); println!("unknown"); std::process::exit(2); } };
        println!("{}", if up { "connected" } else { "disconnected" });
        std::process::exit(if up { 0 } else { 1 });
    }
    if cli.iter().any(|a| a == "--connect") {
        std::env::set_var("SRUN_CLI_CONNECT", "1");
    }
    if cli.iter().any(|a| a == "--disconnect") {
        std::env::set_var("SRUN_CLI_DISCONNECT", "1");
    }
    if let Some(i) = cli.iter().position(|a| a == "--proxy") {
        let listen = cli.get(i + 1).filter(|v| !v.starts_with('-')).cloned()
            .unwrap_or_else(|| "127.0.0.1:10800".into());
        std::env::set_var("SRUN_PROXY_LISTEN", listen);
    }
    if let Some(i) = cli.iter().position(|a| a == "--proxy-chain") {
        let chain = cli.get(i + 1).filter(|v| !v.starts_with('-')).cloned()
            .unwrap_or_else(|| "system".into());
        std::env::set_var("SRUN_PROXY_CHAIN", chain);
    }

    if cli.iter().any(|a| a == "--sync-time") {
        let c=load_cfg();
        let result=time_sync_do(&TimeCfgRef { enabled:c.time.enabled,method:&c.time.method,
            ntp:&c.time.ntp,http_url:&c.time.http_url,manual:"",host:&c.auth.server });
        let ok=result.is_ok(); log(&result.unwrap_or_else(|e|e));
        std::process::exit(if ok {0} else {1});
    }
    if let Some(i)=cli.iter().position(|a|a=="--export-icon") {
        let result=if let (Some(icon),Some(output))=(cli.get(i+1),cli.get(i+2)) {
            unsafe { let _=windows::Win32::System::Com::CoInitializeEx(None,windows::Win32::System::Com::COINIT_APARTMENTTHREADED); }
            crate::icon_patch::export_custom_copy(icon,Path::new(output))
        } else { Err("用法：--export-icon <icon.ico> <新文件.exe>".into()) };
        let ok=result.is_ok(); log(&result.unwrap_or_else(|e|e));
        std::process::exit(if ok {0} else {1});
    }
    // 🔴 单实例：只靠窗口类名判重不够（两个进程都能跑起来，互相抢前台/配置）
    let mtx = {
        let instance_name=if std::env::var_os("SRUN_TEST_MODE").is_some() {
            format!("Local\\SrunFusion_Test_{}",std::process::id())
        } else { "Local\\SrunFusion_SingleInstance".into() };
        let name: Vec<u16> = instance_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let h = windows_sys::Win32::System::Threading::CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            let err = windows_sys::Win32::Foundation::GetLastError();
            (h, err)
        }
    };
    if mtx.1 == 183u32 {
        // ERROR_ALREADY_EXISTS：把已有窗口叫到前台后静默退出
        unsafe {
            let cls = wide(CLS);
            let hw = windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW(cls.as_ptr(), std::ptr::null());
            if !hw.is_null() {
                if cli.iter().any(|a|a=="--connect") { PostMessageW(hw,WM_APP_CONNECT,0,0); }
                if cli.iter().any(|a|a=="--disconnect") { PostMessageW(hw,WM_APP_DISCONNECT,0,0); }
                windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(hw, 9);
                windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow(hw);
            }
        }
        log("[启动] 已有实例，退出");
        return;
    }
    // 联网链路模拟自检：不需要真实校园网，起本地服务端跑完整协议代码后退出。
    if let Ok(dir) = std::env::var("SRUN_NETTEST") {
        let (ok, report) = nettest::run(&dir);
        println!("{}", report);
        std::process::exit(if ok { 0 } else { 3 });
    }
    unsafe {
        let _ = SetProcessDpiAwarenessContext(-4isize as _);
        // WIC（背景图解码）依赖 COM，必须先初始化
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
        );
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls_name_for_reg = wide(CLS);
        let cls = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_DBLCLKS,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            // 资源里的图标（app.rc → ICON 1），不再用系统默认空白图标
            hIcon: LoadIconW(hinst, 1 as *const u16),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_name_for_reg.as_ptr(),
            hIconSm: LoadIconW(hinst, 1 as *const u16),
        };
        RegisterClassExW(&cls);

        // 主显示器 DPI（此时已 SetProcessDpiAwarenessContext，读数才准）
        let sys_dpi = windows_sys::Win32::UI::HiDpi::GetDpiForSystem() as f32;
        let scale = if sys_dpi > 0.0 { sys_dpi / 96.0 } else { 1.0 };

        // 必须绑定到变量：临时 Vec 在语句结束即释放，as_ptr() 会变成悬垂指针
        let cls_name = wide(CLS);
        let win_title = wide("深澜校园网");
        let hwnd = CreateWindowExW(
            // 关键：不创建重定向位图，DirectComposition 才能直接合成（材质透出前提）
            WS_EX_NOREDIRECTIONBITMAP,
            cls_name.as_ptr(),
            win_title.as_ptr(),
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_CLIPCHILDREN
                | WS_CLIPSIBLINGS,
            200,
            160,
            (640.0 * scale) as i32,
            (620.0 * scale) as i32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() { log("窗口创建失败"); return; }
        SetWindowTextW(hwnd,wide(&state(hwnd).cfg.app.title).as_ptr());
        // 任务栏 / Alt+Tab 图标
        let hi = LoadIconW(hinst, 1 as *const u16);
        if !hi.is_null() && state(hwnd).cfg.appearance.icon.is_empty() {
            SendMessageW(hwnd, WM_SETICON, 1, hi as isize); // ICON_BIG
            SendMessageW(hwnd, WM_SETICON, 0, hi as isize); // ICON_SMALL
        }

        let (can_hide, silent_start, start_minimized, auto_connect) = {
            let app=state(hwnd);
            (app.tray.as_ref().is_some_and(|t|t.is_added()), app.cfg.app.silent_start,
                app.cfg.app.start_minimized, app.cfg.app.auto_connect)
        };
        if silent_start && can_hide {
            ShowWindow(hwnd,SW_HIDE);
            suspend_hidden_background(hwnd);
        } else if start_minimized {
            ShowWindow(hwnd,if std::env::var_os("SRUN_TEST_MODE").is_some(){SW_SHOWMINNOACTIVE}else{SW_SHOWMINIMIZED});
        } else if std::env::var_os("SRUN_TEST_MODE").is_some() {
            ShowWindow(hwnd,SW_SHOWNOACTIVATE); UpdateWindow(hwnd);
        } else { ShowWindow(hwnd,SW_SHOW); UpdateWindow(hwnd); }
        if auto_connect && !state(hwnd).busy && !state(hwnd).connected &&
            !cli.iter().any(|a|a=="--disconnect" || a=="--connect") {
            start_connect(hwnd);
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        log("[退出] 消息循环结束");
    }
}

#[cfg(test)]
mod status_tests {
    use super::connected_probe_error_status;

    #[test]
    fn transient_probe_error_keeps_connected_state_readable() {
        assert_eq!(
            connected_probe_error_status(true, Some("解析失败")),
            Some("已连接，认证探测暂不可用：解析失败".into())
        );
        assert!(connected_probe_error_status(false, Some("解析失败")).is_none());
        assert!(connected_probe_error_status(true, None).is_none());
    }
}

#[cfg(test)]
mod window_geometry_tests {
    use super::*;
    #[test]
    fn expanding_settings_keeps_a_fitting_window_inside_the_work_area(){
        let work=RECT{left:0,top:0,right:1920,bottom:1040};
        assert_eq!(fit_window_origin(200,160,900,990,&work),(200,50));
    }
    #[test]
    fn fitting_origin_preserves_valid_positions_and_handles_negative_monitors(){
        let work=RECT{left:-1920,top:0,right:0,bottom:1040};
        assert_eq!(fit_window_origin(-1500,100,900,900,&work),(-1500,100));
        assert_eq!(fit_window_origin(-200,900,900,900,&work),(-900,140));
        assert_eq!(fit_window_origin(-100,100,2200,1200,&work),(-1920,0));
    }
}
