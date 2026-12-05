// 设置面板：全自绘（不使用系统子控件），与登录页同一套 Fluent 规格
//
// 设计：
// - 三个页签（分段控件）网络 / 时间 / 外观
// - 内容卡片，每行「标签 + 值控件」
// - 值控件同样自绘：文本输入框、开关、分段、滑块（用 ←/→ 调整）
// - 底部「恢复默认」「返回」
// - 状态放在 Login 的 panel_state 里，与配置双向同步

use windows_sys::Win32::Foundation::{HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, DrawTextW, FillRect, RoundRect, SelectObject,
    SetBkMode, SetTextColor, DT_CENTER, DT_LEFT, DT_SINGLELINE, DT_VCENTER, TRANSPARENT,
};

use windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect;

use crate::draw::rgb;
use crate::login::{palette, Fonts, R};

pub const PAGES: [&str; 6] = ["校园网络", "时间设置", "外观设置", "VPN 与分流", "启动与退出", "关于"];
pub const ABOUT_VERSION: &str = concat!("SrunFusion v", env!("CARGO_PKG_VERSION"));
pub const ABOUT_AUTHOR: &str = "shiran";
pub const ABOUT_STACK: &str = "Rust / Win32 / Direct2D";
pub const ABOUT_REPOSITORY: &str = "https://github.com/shiranzby/SrunFusion";
pub const ABOUT_LICENSE: &str = "CC BY-NC-SA 4.0（非商用 · 须署名）";

#[derive(Clone, Copy, PartialEq, Default)]
pub enum Field {
    #[default]
    None,
    ModePppoe,
    ModeDhcp,
    Ssid,
    WifiPwd,
    Server,
    Conn,
    Dns1,
    Dns2,
    Domain,
    PortalName,
    PortalUrl,
    TimeEnable,
    TimeHttp,
    TimeNtp,
    TimeUrl,
    TimeNtpSrv,
    TimeManual,
    TimeInterval,
    TimeApplyNone,
    TimeApplyReg,
    TimeApplyTask,
    TimeSync,
    TimeClear,
    ThemeLight,
    ThemeDark,
    ThemeSystem,
    Title,
    Iface,
    Iface0,
    Iface1,
    Iface2,
    Iface3,
    Iface4,
    Iface5,
    Iface6,
    Iface7,
    /// 面板右上角三键
    PanelMin,
    PanelMax,
    PanelClose,
    ScrollBar,
    IconBtn,
    BgBtn,
    IconReset,
    BgReset,
    WallpaperTextBlack,
    WallpaperTextWhite,
    BgOn,
    Pierce,
    StyleP,
    StyleA,
    StyleM,
    StyleMA,
    SheetBlur,
    SheetAlpha,
    BgBlur,
    BgVeil,
    NumDec(usize),
    NumInc(usize),
    TabNet,
    TabTime,
    TabLook,
    TabVpn,
    TabStartup,
    TabAbout,
    AboutRepo,
    VpnServer, VpnSource, VpnProxyPort, VpnUsername, VpnPassword, VpnRemember, VpnReconnect, VpnPreserveProxy,
    Boot, Silent, AutoConnect, StartupConnections, VpnReconnectSettings, AutoReconnect, CloseToTray, DisconnectOnClose, KeepAlive, ExitAfterConnect,
    Save,
    Back,
    Reset,
}

pub struct Panel {
    pub page: usize,
    pub focus: Field,
    pub keyboard_focus:bool,
    pub hover: Field,
    pub editing: bool,
    pub buf: String,
    pub edit_original:String,
    /// 操作反馈（"已保存"等）。面板里不显示任何提示 ⇒ 用户以为按钮没生效。
    pub toast: String,
    pub toast_error: bool,
    pub dirty:bool,
    /// 剩余显示时长（按定时器 tick 递减）
    pub toast_tick: u8,
    /// 编辑光标相位（渲染端按当前文本实时量宽定位）
    pub caret_on: bool,
    /// 正在拖动的滑条字段（None = 没在拖）
    pub drag: Option<Field>,
    /// 「网卡」下拉是否展开
    pub pick_open: bool,
    pub pick_index: usize,
    /// 后台采样同步的网卡快照；绘制和命中不得同步访问系统网络服务。
    pub adapters: Vec<crate::netstat::Adapter>,
    /// 文本编辑的选区（字符索引，可反序）
    pub sel: Option<(usize, usize)>,
    /// 编辑光标位置（字符索引）
    pub caret: usize,
    /// 当前文本视口的水平滚动量（DIP），供绘制与点击定位共用。
    pub scroll_x: f32,
    pub scroll_y: [i32;6],
    pub scroll_grab: i32,
    /// 仅属于当前字段，切换字段时重建，撤销不会串值。
    pub editor: crate::text_edit::TextEdit,
}

impl Default for Panel {
    fn default() -> Self {
        Panel {
            page: 0,
            focus: Field::None,
            keyboard_focus:false,
            hover: Field::None,
            editing: false,
            buf: String::new(),
            edit_original:String::new(),
            toast: String::new(),
            toast_error: false,
            dirty:false,
            toast_tick: 0,
            caret_on: false,
            drag: None,
            pick_open: false,
            pick_index: 0,
            adapters: Vec::new(),
            sel: None,
            caret: 0,
            scroll_x: 0.0,
            scroll_y: [0;6],
            scroll_grab: 0,
            editor: crate::text_edit::TextEdit::default(),
        }
    }
}

impl Panel {
    pub fn sync_editor(&mut self) {
        self.caret = self.editor.caret;
        self.sel = self.editor.selection();
        self.scroll_x = self.editor.scroll_x;
        self.caret_on = true;
    }

    pub fn begin_edit(&mut self, field: Field, value: String) {
        self.focus = field;
        self.editing = true;
        self.edit_original=value.clone();self.buf = value;
        self.editor = crate::text_edit::TextEdit::default();
        self.editor.end(&self.buf, false);
        self.sync_editor();
    }

    pub fn edit(&mut self, change: impl FnOnce(&mut crate::text_edit::TextEdit, &mut String)) {
        change(&mut self.editor, &mut self.buf);
        self.sync_editor();
    }

    pub fn cancel_edit(&mut self) {
        self.editing = false;
        self.buf.clear();
        self.edit_original.clear();
        self.editor = crate::text_edit::TextEdit::default();
        self.sync_editor();
    }
}

#[cfg(test)]
mod edit_tests {
    use super::*;
    #[test]fn both_password_fields_stay_masked_while_editing(){
        let cfg=crate::cfg::Config::default();for field in [Field::WifiPwd,Field::VpnPassword]{assert_eq!(field_text(&cfg,field,"中文Secret!",true),"●".repeat(9));}
        assert_eq!(field_text(&cfg,Field::VpnUsername,"synthetic-user",true),"synthetic-user");
    }
    #[test]fn invalid_port_and_unchanged_password_do_not_modify_the_saved_value(){
        let mut cfg=crate::cfg::Config::default();let port=cfg.vpn.proxy_port;
        for text in ["0","65536","abc","-1",""]{assert!(set_field(&mut cfg,Field::VpnProxyPort,text).is_err());assert_eq!(cfg.vpn.proxy_port,port);}
        set_field(&mut cfg,Field::VpnPassword,"synthetic-existing-password").unwrap();let before=cfg.vpn.password_enc.clone();set_field(&mut cfg,Field::VpnPassword,"synthetic-existing-password").unwrap();assert!(cfg.vpn.password_enc==before);
    }
    #[test]fn all_startup_scopes_round_trip_without_new_config_keys(){
        let mut cfg=crate::cfg::Config::default();for index in 0..4{set_startup_connections(&mut cfg,index);assert_eq!(seg_sel(&cfg,Field::StartupConnections),index);let saved=serde_json::to_string(&cfg).unwrap();let restored:crate::cfg::Config=serde_json::from_str(&saved).unwrap();assert_eq!(seg_sel(&restored,Field::StartupConnections),index);}let before=cfg.clone();set_startup_connections(&mut cfg,4);assert!(cfg==before);
    }

    #[test]fn legacy_close_flags_keep_the_existing_exit_priority_without_rewriting(){
        for tray in [false,true]{for keep in [false,true]{
            let raw=format!("{{\"app\":{{\"close_to_tray\":{tray},\"keep_alive\":{keep}}}}}");
            let cfg:crate::cfg::Config=serde_json::from_str(&raw).unwrap();let before=cfg.clone();
            let selected=[Field::CloseToTray,Field::DisconnectOnClose,Field::KeepAlive].into_iter().filter(|f|checked(&cfg,*f)).collect::<Vec<_>>();
            assert_eq!(selected.len(),1);assert!(selected[0]==if tray{Field::CloseToTray}else if keep{Field::KeepAlive}else{Field::DisconnectOnClose});
            assert!(cfg==before);let restored:crate::cfg::Config=serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
            assert_eq!((restored.app.close_to_tray,restored.app.keep_alive),(tray,keep));
        }}
    }

    #[test]
    fn changing_field_starts_an_independent_history() {
        let mut panel = Panel::default();
        panel.begin_edit(Field::WifiPwd, "SyntheticWifiSecret".into());
        panel.edit(|e, t| e.insert(t, "x"));
        panel.begin_edit(Field::Ssid, "SyntheticSSID".into());
        panel.edit(|e, t| e.undo(t));
        assert_eq!(panel.buf, "SyntheticSSID");
        assert_eq!(panel.sel, None);
    }

    #[test]
    fn escape_discards_buffer_and_history() {
        let mut panel = Panel::default();
        panel.begin_edit(Field::Server, "127.0.0.1".into());
        panel.edit(|e, t| e.insert(t, ":1234"));
        panel.cancel_edit();
        assert!(!panel.editing);
        assert!(panel.buf.is_empty());
        panel.begin_edit(Field::Server, "127.0.0.1".into());
        panel.edit(|e, t| e.undo(t));
        assert_eq!(panel.buf, "127.0.0.1");
    }
}

pub struct G {
    pub page:usize,
    pub scroll_y:i32,
    pub tabs: [R; 6],
    pub back: R,
    pub card: R,
    pub foot: [R; 3],
    pub notice: R,
    pub status: R,
    pub tb_icon: R,
    pub tb_title: R,
    pub tb_min: R,
    pub tb_max: R,
    pub tb_close: R,
}

/// 保留页脚和卡片内边距，窗口过程进入设置页时采用同一最小高度。
pub const STATUS_STRIP_H:i32=30;
pub fn page_min_height(_page: usize) -> i32 {
    480
}
pub fn page_ideal_height(_page: usize) -> i32 {
    816
}

pub fn geom(hwnd: HWND, scale: f32, page: usize) -> G {
    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    unsafe { GetClientRect(hwnd, &mut rc) };
    // ⚠ 口径：返回 DIP（逻辑像素）。物理缩放由绘制端负责。
    let mut geometry=geom_from_pixels(rc.right, rc.bottom, scale);geometry.page=page;geometry
}

pub fn geom_for_panel(hwnd:HWND,scale:f32,panel:&Panel)->G{
    panel_geometry(geom(hwnd,scale,panel.page),panel)
}
fn panel_geometry(mut g:G,panel:&Panel)->G{
    if !panel.toast.is_empty(){g.card.h-=40;g.notice.y-=40;g.notice.h=40;}
    g.scroll_y=panel.scroll_y[panel.page].clamp(0,max_scroll(&g));g
}
pub fn max_scroll(g:&G)->i32{
    if g.page==5 {
        let repo=about_repo_rect(g);
        return (repo.y+repo.h+g.scroll_y-g.card.y+12-g.card.h).max(0);
    }
    if rows(g.page).is_empty(){return 0;}
    let last=ctl_rect(g,1.0,rows(g.page).len()-1);let tail=match g.page{3=>70,4=>38,_=>12};
    (last.y+last.h+g.scroll_y-g.card.y+tail-g.card.h).max(0)
}
pub fn content_bottom(g:&G)->i32{g.card.y+g.card.h+max_scroll(g)-g.scroll_y}
pub fn scroll_by(g:&G,panel:&mut Panel,delta:i32){panel.scroll_y[panel.page]=(g.scroll_y+delta).clamp(0,max_scroll(g));panel.pick_open=false;}
pub fn scroll_bar(g:&G)->Option<(R,R)>{
    let limit=max_scroll(g);if limit==0{return None;}
    let track=R{x:g.card.x+g.card.w-10,y:g.card.y+4,w:9,h:g.card.h-8};
    let height=(track.h*g.card.h/(g.card.h+limit)).max(24).min(track.h);
    let thumb=R{x:track.x,y:track.y+(track.h-height)*g.scroll_y/limit,w:track.w,h:height};Some((track,thumb))
}
pub fn drag_scroll(g:&G,panel:&mut Panel,y:i32){if let Some((track,thumb))=scroll_bar(g){let position=(y-track.y-panel.scroll_grab).clamp(0,track.h-thumb.h);panel.scroll_y[panel.page]=position*max_scroll(g)/(track.h-thumb.h).max(1);}}
pub fn reveal_focus(hwnd:HWND,scale:f32,panel:&mut Panel){
    let g=geom_for_panel(hwnd,scale,panel);
    panel.scroll_y[panel.page]=g.scroll_y;
    if !body_field(panel.page,panel.focus){return;}
    if let Some((_,r))=focus_targets(&g).into_iter().find(|(field,_)|*field==panel.focus){
        let change=if r.y<g.card.y+4{r.y-g.card.y-4}else{(r.y+r.h-g.card.y-g.card.h+4).max(0)};
        if change!=0{scroll_by(&g,panel,change);}
    }
}

fn geom_from_pixels(width: i32, height: i32, scale: f32) -> G {
    let w = (width as f32 / scale).round() as i32;
    let h = (height as f32 / scale).round() as i32;
    geom_for_size(w, h)
}

fn geom_for_size(w: i32, h: i32) -> G {
    let sidebar=148;
    let left=sidebar+24;
    let cw=w-left-24;
    let chrome = crate::login::chrome_layout(w);
    G {
        page:0,
        scroll_y:0,
        tabs: [
            R{x:12,y:120,w:sidebar-20,h:36},
            R{x:12,y:264,w:sidebar-20,h:36},
            R{x:12,y:312,w:sidebar-20,h:36},
            R{x:12,y:168,w:sidebar-20,h:36},
            R{x:12,y:216,w:sidebar-20,h:36},
            R{x:12,y:360,w:sidebar-20,h:36},
        ],
        back:R{x:0,y:0,w:0,h:0},
        card:R{x:left,y:108,w:cw,h:h-108-76-STATUS_STRIP_H},
        foot:[R{x:left,y:h-56-STATUS_STRIP_H,w:128,h:44},R{x:left+cw-100,y:h-56-STATUS_STRIP_H,w:100,h:44},R{x:left+cw-188,y:h-56-STATUS_STRIP_H,w:80,h:44}],
        notice:R{x:left,y:h-60-STATUS_STRIP_H,w:cw,h:0},
        status:R{x:20,y:h-STATUS_STRIP_H,w:w-40,h:24},
        tb_icon:chrome.icon,tb_title:chrome.title,
        tb_min:chrome.min,tb_max:chrome.max,tb_close:chrome.close,
    }
}

/// 每页的行定义：(标签, 字段, 控件类型)
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Seg2,
    Seg3,
    Seg4,
    Text,
    Check,
    Radio,
    Btn,
    Num,
    /// 点击展开列表（网卡选择）
    Pick,
    Link,
}

pub fn rows(page: usize) -> &'static [(&'static str, Field, Kind)] {
    match page {
        0 => &[
            ("默认认证", Field::ModePppoe, Kind::Seg2),
            ("Wi-Fi 名称", Field::Ssid, Kind::Text),
            ("Wi-Fi 密码", Field::WifiPwd, Kind::Text),
            ("认证服务器", Field::Server, Kind::Text),
            ("宽带连接名", Field::Conn, Kind::Text),
            ("DNS1", Field::Dns1, Kind::Text),
            ("DNS2", Field::Dns2, Kind::Text),
            ("用户域名", Field::Domain, Kind::Text),
            ("导航名称", Field::PortalName, Kind::Text),
            ("导航链接", Field::PortalUrl, Kind::Text),
            ("无线网卡", Field::Iface, Kind::Pick),
        ],
        1 => &[
            ("启用自动校时", Field::TimeEnable, Kind::Check),
            ("取时方式", Field::TimeHttp, Kind::Seg2),
            ("取时地址", Field::TimeUrl, Kind::Text),
            ("NTP 服务器", Field::TimeNtpSrv, Kind::Text),
            ("手动时间", Field::TimeManual, Kind::Text),
            ("自动周期", Field::TimeInterval, Kind::Seg4),
            ("开机校时", Field::TimeApplyNone, Kind::Seg3),
            ("操作", Field::TimeSync, Kind::Btn),
        ],
        3 => &[
            ("服务器地址",Field::VpnServer,Kind::Text),
            ("连接出口",Field::VpnSource,Kind::Pick),
            ("本机代理端口",Field::VpnProxyPort,Kind::Text),
            ("保留已有代理",Field::VpnPreserveProxy,Kind::Check),
            ("VPN 登录账号",Field::VpnUsername,Kind::Text),
            ("VPN 密码",Field::VpnPassword,Kind::Text),
            ("记住 VPN 密码",Field::VpnRemember,Kind::Check),
            ("断线自动重连",Field::VpnReconnect,Kind::Check),
        ],
        4 => &[
            ("开机启动",Field::Boot,Kind::Check),
            ("静默启动",Field::Silent,Kind::Check),
            ("启动后自动连接",Field::StartupConnections,Kind::Seg4),
            ("校园网断线重连",Field::AutoReconnect,Kind::Check),
            ("VPN 断线重连",Field::VpnReconnectSettings,Kind::Link),
            ("隐藏到托盘并保持连接",Field::CloseToTray,Kind::Radio),
            ("断开全部连接并退出",Field::DisconnectOnClose,Kind::Radio),
            ("保持校园认证并退出",Field::KeepAlive,Kind::Radio),
            ("认证成功后退出",Field::ExitAfterConnect,Kind::Check),
        ],
        5 => &[],
        _ => &[
            // 风格与主题置顶：这两项是决定整体观感的主开关
            ("风格", Field::StyleP, Kind::Seg4),
            ("主题", Field::ThemeLight, Kind::Seg3),
            ("软件名称", Field::Title, Kind::Text),
            ("图标", Field::IconBtn, Kind::Btn),
            ("背景", Field::BgBtn, Kind::Btn),
            ("文字颜色", Field::WallpaperTextBlack, Kind::Seg2),
            ("背景穿透", Field::Pierce, Kind::Check),
            ("登录区模糊", Field::SheetBlur, Kind::Num),
            ("登录区遮罩", Field::SheetAlpha, Kind::Num),
            ("背景模糊", Field::BgBlur, Kind::Num),
            ("背景蒙层", Field::BgVeil, Kind::Num),
        ],
    }
}

// ---- 基元 ----

unsafe fn rr(hdc: *mut std::ffi::c_void, r: &R, c: u32, rad: i32) {
    use windows_sys::Win32::Graphics::Gdi::{GetStockObject, NULL_PEN};
    let b = CreateSolidBrush(c);
    let rc = windows_sys::Win32::Foundation::RECT {
        left: r.x,
        top: r.y,
        right: r.x + r.w,
        bottom: r.y + r.h,
    };
    let ob = SelectObject(hdc, b);
    // 关键：不选 NULL_PEN 会由默认黑笔画 1px 黑边
    let op = SelectObject(hdc, GetStockObject(NULL_PEN));
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, rad * 2, rad * 2);
    SelectObject(hdc, op);
    SelectObject(hdc, ob);
    DeleteObject(b);
}

unsafe fn ff(hdc: *mut std::ffi::c_void, r: &R, c: u32) {
    let b = CreateSolidBrush(c);
    let mut rc = windows_sys::Win32::Foundation::RECT {
        left: r.x,
        top: r.y,
        right: r.x + r.w,
        bottom: r.y + r.h,
    };
    FillRect(hdc, &mut rc, b);
    DeleteObject(b);
}

unsafe fn card(hdc: *mut std::ffi::c_void, r: &R, fill_c: u32, edge_c: u32, rad: i32) {
    rr(hdc, r, edge_c, rad);
    rr(
        hdc,
        &R { x: r.x + 1, y: r.y + 1, w: r.w - 2, h: r.h - 2 },
        fill_c,
        rad - 1,
    );
}

unsafe fn t(
    hdc: *mut std::ffi::c_void,
    r: &R,
    s: &str,
    c: u32,
    f: *mut std::ffi::c_void,
    center: bool,
) {
    SelectObject(hdc, f);
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, c);
    let mut rc = windows_sys::Win32::Foundation::RECT {
        left: r.x,
        top: r.y,
        right: r.x + r.w,
        bottom: r.y + r.h,
    };
    let u: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let flags = if center { DT_CENTER } else { DT_LEFT };
    DrawTextW(hdc, u.as_ptr(), -1, &mut rc, flags | DT_SINGLELINE | DT_VCENTER);
}

/// 值格式化
pub struct Val<'a> {
    pub cfg: &'a crate::cfg::Config,
    pub buf: &'a str,
    pub edition: bool,
}

fn seg_labels(f: Field) -> &'static [&'static str] {
    match f {
        Field::ModePppoe => &["有线 PPPoE", "无线 DHCP"],
        Field::TimeHttp => &["HTTP 取时", "NTP"],
        Field::TimeInterval => &["1 时", "6 时", "1 天", "7 天"],
        Field::TimeApplyNone => &["关闭", "注册表", "计划任务"],
        Field::ThemeLight => &["浅色", "深色", "跟随"],
        Field::WallpaperTextBlack => &["黑色", "白色"],
        Field::StyleP => &["纯色", "亚克力", "云母", "云母 Alt"],
        Field::StartupConnections=>&["不连接","仅校园网","仅 VPN","两者"],
        _ => &[],
    }
}

pub fn seg_sel(cfg: &crate::cfg::Config, f: Field) -> usize {
    match f {
        Field::ModePppoe => if cfg.app.mode == "dhcp" { 1 } else { 0 },
        Field::WallpaperTextBlack => usize::from(cfg.appearance.wallpaper_text == crate::cfg::WallpaperText::White),
        Field::StartupConnections=>cfg.app.auto_connect as usize+2*cfg.vpn.auto_connect as usize,
        Field::TimeHttp => if cfg.time.method == "ntp" { 1 } else { 0 },
        Field::TimeInterval => match cfg.time.interval {
            1 => 0,
            6 => 1,
            24 => 2,
            168 => 3,
            _ => 2,
        },
        Field::TimeApplyNone => match cfg.time.apply.as_str() {
            "registry" => 1,
            "task" => 2,
            _ => 0,
        },
        Field::ThemeLight => match cfg.app.theme.as_str() {
            "dark" => 1,
            "system" => 2,
            _ => 0,
        },
        Field::StyleP => match cfg.appearance.style.as_str() {
            "plain" => 0,
            "mica" => 2,
            "mica_alt" => 3,
            _ => 1,
        },
        _ => 0,
    }
}
pub fn checked(cfg:&crate::cfg::Config,field:Field)->bool{match field{
    Field::TimeEnable=>cfg.time.enabled,Field::Pierce=>cfg.appearance.pierce,Field::BgOn=>cfg.appearance.bg_mode=="full",
    Field::VpnRemember=>cfg.vpn.remember_password,Field::VpnReconnect=>cfg.vpn.auto_reconnect,Field::VpnPreserveProxy=>cfg.vpn.preserve_proxy,
    Field::Boot=>cfg.app.boot,Field::Silent=>cfg.app.silent_start,Field::AutoConnect=>cfg.app.auto_connect,Field::AutoReconnect=>cfg.app.auto_reconnect,
    Field::CloseToTray=>cfg.app.close_to_tray,Field::DisconnectOnClose=>!cfg.app.close_to_tray&&!cfg.app.keep_alive,
    Field::KeepAlive=>!cfg.app.close_to_tray&&cfg.app.keep_alive,Field::ExitAfterConnect=>cfg.app.exit_after_connect,_=>false,
}}

pub fn close_option_note(field:Field,vpn_active:bool)->&'static str{match field{
    Field::CloseToTray=>"应用继续在后台运行，保留 VPN 连接。",
    Field::DisconnectOnClose=>"断开校园认证和 VPN 后关闭应用。",
    Field::KeepAlive if vpn_active=>"VPN 尚未断开或清理，暂不可选。",
    Field::KeepAlive=>"退出后停止监控和重连；VPN 活跃时不可选。",
    _=>"",
}}

/// 某字段当前的文本值
pub fn field_text(cfg: &crate::cfg::Config, f: Field, buf: &str, editing: bool) -> String {
    if editing {
        return if matches!(f,Field::WifiPwd|Field::VpnPassword){"●".repeat(buf.chars().count())}else{buf.to_string()};
    }
    match f {
        Field::VpnServer=>cfg.vpn.server.clone(),
        Field::VpnSource=>cfg.vpn.source_iface.clone(),
        Field::VpnProxyPort=>cfg.vpn.proxy_port.to_string(),
        Field::VpnUsername=>cfg.vpn.username.clone(),
        Field::VpnPassword=>"●".repeat(crate::cfg::unprotect(&cfg.vpn.password_enc).chars().count()),
        Field::Ssid => cfg.wifi.ssid.clone(),
        Field::WifiPwd => "●".repeat(cfg.wifi.password.chars().count()),
        Field::Server => cfg.auth.server.clone(),
        Field::Conn => cfg.pppoe.connection_name.clone(),
        Field::Dns1 => cfg.network.dns1.clone(),
        Field::Dns2 => cfg.network.dns2.clone(),
        Field::Domain => cfg.app.domain.clone(),
        Field::PortalName => cfg.app.portal_name.clone(),
        Field::PortalUrl => cfg.app.portal_url.clone(),
        Field::TimeUrl => cfg.time.http_url.clone(),
        Field::TimeNtpSrv => cfg.time.ntp.clone(),
        Field::TimeManual => cfg.time.manual.clone(),
        Field::Title => cfg.app.title.clone(),
        Field::SheetBlur => format!("{}", cfg.appearance.sheet_blur as i32),
        Field::SheetAlpha => format!("{}", (cfg.appearance.sheet_alpha * 100.0) as i32),
        Field::BgBlur => format!("{}", cfg.appearance.blur as i32),
        Field::BgVeil => format!("{}", (cfg.appearance.veil * 100.0) as i32),
        _ => String::new(),
    }
}

/// 是否"0..100 滑条"类字段
pub fn is_slider(f: Field) -> bool {
    matches!(
        f,
        Field::SheetBlur | Field::SheetAlpha | Field::BgBlur | Field::BgVeil
    )
}

/// 读成 0..100（滑条位置）
pub fn slider_val(cfg: &crate::cfg::Config, f: Field) -> f32 {
    match f {
        Field::SheetBlur => cfg.appearance.sheet_blur,
        Field::SheetAlpha => cfg.appearance.sheet_alpha * 100.0,
        Field::BgBlur => cfg.appearance.blur,
        Field::BgVeil => cfg.appearance.veil * 100.0,
        _ => 0.0,
    }
}

/// 写回 0..100
pub fn set_slider(cfg: &mut crate::cfg::Config, f: Field, v: f32) {
    let v = v.clamp(0.0, 100.0);
    match f {
        Field::SheetBlur => cfg.appearance.sheet_blur = v,
        Field::SheetAlpha => cfg.appearance.sheet_alpha = v / 100.0,
        Field::BgBlur => cfg.appearance.blur = v,
        Field::BgVeil => cfg.appearance.veil = v / 100.0,
        _ => {}
    }
}

/// 空值时显示的灰色占位提示（对齐原版：DNS 显示「自动」、取时地址提示留空含义等）
pub fn placeholder(f: Field) -> &'static str {
    match f {
        Field::VpnServer=>"vpn.nchu.edu.cn",
        Field::VpnSource=>"auto / 指定网卡 GUID",
        Field::VpnUsername=>"学号@stu.nchu.edu.cn",
        Field::VpnPassword=>"独立于校园网密码保存",
        Field::Ssid => "留空默认 NCHU_Wireless",
        Field::WifiPwd => "开放网络留空",
        Field::Server => "10.1.88.4",
        Field::Conn => "srun-pppoe",
        Field::Dns1 | Field::Dns2 => "自动",
        Field::Domain => "留空用当前身份域名",
        Field::PortalName => "数字资源导航",
        Field::PortalUrl => "https://web.nchu.edu.cn/",
        Field::TimeUrl => "留空用认证服务器",
        Field::TimeNtpSrv => "留空使用认证服务器（默认 10.1.88.4）",
        Field::TimeManual => "如 20261030183000",
        Field::Title => "深澜校园网",
        _ => "",
    }
}

/// 写回某字段
pub fn set_field(cfg: &mut crate::cfg::Config, f: Field, v: &str)->Result<(),String> {
    let n = |d: f32| v.trim().parse::<f32>().unwrap_or(d);
    match f {
        Field::VpnServer=>cfg.vpn.server=v.trim().into(),
        Field::VpnSource=>cfg.vpn.source_iface=v.trim().into(),
        Field::VpnProxyPort=>{cfg.vpn.proxy_port=v.trim().parse::<u16>().ok().filter(|port|*port>0).ok_or("VPN 本机代理端口应为 1–65535 的整数，原输入已保留")?;},
        Field::VpnUsername=>cfg.vpn.username=v.trim().into(),
        Field::VpnPassword=>cfg.vpn.set_password(v)?,
        Field::Ssid => cfg.wifi.ssid = v.into(),
        Field::WifiPwd => cfg.wifi.password = v.into(),
        Field::Server => cfg.auth.server = v.into(),
        Field::Conn => cfg.pppoe.connection_name = v.into(),
        Field::Dns1 => cfg.network.dns1 = v.into(),
        Field::Dns2 => cfg.network.dns2 = v.into(),
        Field::Domain => cfg.app.domain = v.into(),
        Field::PortalName => cfg.app.portal_name = v.into(),
        Field::PortalUrl => cfg.app.portal_url = v.into(),
        Field::TimeUrl => cfg.time.http_url = v.into(),
        Field::TimeNtpSrv => cfg.time.ntp = v.into(),
        Field::TimeManual => cfg.time.manual = v.into(),
        Field::Title => cfg.app.title = v.into(),
        Field::SheetBlur => cfg.appearance.sheet_blur = n(30.0),
        Field::SheetAlpha => cfg.appearance.sheet_alpha = n(55.0) / 100.0,
        Field::BgBlur => cfg.appearance.blur = n(24.0),
        Field::BgVeil => cfg.appearance.veil = n(50.0) / 100.0,
        _ => {}
    }
    Ok(())
}

/// 行内控件矩形
/// 行高（DIP）—— 必须与 render_panel 里标签的 ly 计算保持一致，否则逐行错位
pub const ROW_H: i32 = 44;
pub fn section_heading(page:usize,row:usize)->Option<&'static str>{match (page,row){
    (3,0)=>Some("服务器"),(3,1)=>Some("连接与分流"),(3,4)=>Some("身份与安全"),(3,7)=>Some("断线处理"),
    (4,0)=>Some("启动"),(4,2)=>Some("连接"),(4,5)=>Some("关闭窗口"),(4,8)=>Some("校园网认证成功后"),_=>None,
}}
pub fn row_y(g:&G,index:usize)->i32{g.card.y+12+index as i32*ROW_H+(0..=index).filter(|row|section_heading(g.page,*row).is_some()).count()as i32*24-g.scroll_y}
pub fn about_repo_rect(g:&G)->R{R{x:g.card.x+20,y:g.card.y+180-g.scroll_y,w:g.card.w-40,h:54}}
pub fn set_startup_connections(cfg:&mut crate::cfg::Config,index:usize){if index<4{cfg.app.auto_connect=index&1!=0;cfg.vpn.auto_connect=index&2!=0;}}

/// 留足提示/数值区域，绘制和鼠标映射必须使用相同轨道宽度。
pub fn slider_track_width(r: &R) -> f32 { (r.w as f32 - 112.0).max(1.0) }

pub fn ctl_rect(g: &G, _scale: f32, i: usize) -> R {
    if rows(g.page)[i].2==Kind::Radio{return R{x:g.card.x+20,y:row_y(g,i),w:g.card.w-40,h:ROW_H};}
    // g.card 已是 DIP，这里全部按 DIP 相加
    let s = |v: i32| v;
    let x = g.card.x + s(136);
    // 控件 32 高，在 44 行内垂直居中 ⇒ 行距与标签一致（历史 BUG：曾用 40，导致每行漂移 4 DIP）
    let y = row_y(g,i) + (s(ROW_H) - s(32)) / 2;
    R { x, y, w: g.card.w - s(136) - s(16), h: s(32) }
}
pub fn segment_count(kind:Kind)->usize{match kind{Kind::Seg2=>2,Kind::Seg3=>3,Kind::Seg4=>4,_=>0}}
fn second_button(field:Field)->Field{match field{Field::TimeSync=>Field::TimeClear,Field::IconBtn=>Field::IconReset,Field::BgBtn=>Field::BgReset,_=>Field::None}}
pub fn body_field(page:usize,field:Field)->bool{field!=Field::None&&(page==5&&field==Field::AboutRepo||rows(page).iter().any(|(_,first,kind)|*first==field||*kind==Kind::Btn&&second_button(*first)==field))}
pub fn focus_field(page:usize,hit:Field)->Field{
    rows(page).iter().find(|(_,field,kind)|(0..segment_count(*kind)).any(|index|nth_field(*field,index)==hit)).map_or(hit,|(_,field,_)|*field)
}
/// 每个分段组占一个 Tab 位置，组内用方向键；几何与鼠标使用同一行。
pub fn focus_targets(g:&G)->Vec<(Field,R)>{
    let mut result=Vec::new();
    if g.page==5{result.push((Field::AboutRepo,about_repo_rect(g)));}
    for(index,(_,field,kind))in rows(g.page).iter().enumerate(){
        let r=ctl_rect(g,1.0,index);
        if *kind==Kind::Btn{let half=r.w/2;result.push((*field,R{w:half-4,..r}));result.push((second_button(*field),R{x:r.x+half+4,w:half-4,..r}));}
        else{result.push((*field,r));}
    }
    result.extend([(Field::Save,g.foot[1]),(Field::Back,g.foot[2]),(Field::Reset,g.foot[0])]);
    for index in [0,3,4,1,2,5]{result.push(([Field::TabNet,Field::TabTime,Field::TabLook,Field::TabVpn,Field::TabStartup,Field::TabAbout][index],g.tabs[index]));}
    result
}

pub fn pick_rect(g:&G,scale:f32,panel:&Panel)->Option<R>{
    let index=rows(panel.page).iter().position(|(_,_,kind)|*kind==Kind::Pick)?;
    let r=ctl_rect(g,scale,index);let height=((panel.adapters.len().min(7)as i32+1)*44).min(g.card.h/44*44).max(44);
    let below=r.y+r.h+2+height<=g.card.y+g.card.h;
    Some(R{x:r.x,y:(if below{r.y+r.h+2}else{r.y-height-2}).clamp(g.card.y,g.card.y+g.card.h-height),w:r.w,h:height})
}
pub fn pick_first(g:&G,scale:f32,panel:&Panel)->usize{let visible=pick_rect(g,scale,panel).map_or(1,|r|(r.h/44)as usize);panel.pick_index.saturating_add(1).saturating_sub(visible)}
pub unsafe fn hit(hwnd: HWND, g: &G, scale: f32, panel: &Panel, px: i32, py: i32) -> Field {
    // 入参是物理像素（鼠标 lParam），换算到 geom 的 DIP 口径
    let px = (px as f32 / scale).round() as i32;
    let py = (py as f32 / scale).round() as i32;
    let p = |r: &R| px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h;
    if p(&g.tb_close) { return Field::PanelClose; }
    if p(&g.tb_min) { return Field::PanelMin; }
    if p(&g.tb_max) { return Field::PanelMax; }
    // 「网卡」下拉是覆盖层：必须先于行判定，否则点在列表上会被上面被遮住的行抢走
    if panel.pick_open {
        if let Some(lr)=pick_rect(g,scale,panel) {
            if p(&lr) {
                let idx = ((py - lr.y) / 44).max(0) as usize+pick_first(g,scale,panel);
                return match idx {
                    0 => Field::Iface0,
                    1 => Field::Iface1,
                    2 => Field::Iface2,
                    3 => Field::Iface3,
                    4 => Field::Iface4,
                    5 => Field::Iface5,
                    6 => Field::Iface6,
                    _ => Field::Iface7,
                };
            }
        }
    }
    for (i, r) in g.tabs.iter().enumerate() {
        if p(r) {
            return [Field::TabNet, Field::TabTime, Field::TabLook, Field::TabVpn, Field::TabStartup, Field::TabAbout][i];
        }
    }
    if p(&g.foot[1]) { return Field::Save; }
    if p(&g.foot[2]) { return Field::Back; }
    if p(&g.foot[0]) { return Field::Reset; }
    if let Some((track,_))=scroll_bar(g){if p(&track){return Field::ScrollBar;}}
    if !p(&g.card){return Field::None;}
    if panel.page==5&&p(&about_repo_rect(g)){return Field::AboutRepo;}

    for (i, (_, f, kind)) in rows(panel.page).iter().enumerate() {
        let r = ctl_rect(g, scale, i);
        match kind {
            Kind::Seg2 | Kind::Seg3 | Kind::Seg4 => {
                let n = match kind {
                    Kind::Seg2 => 2,
                    Kind::Seg3 => 3,
                    _ => 4,
                };
                for k in 0..n {
                    let x0 = r.x + k as i32 * r.w / n as i32;
                    let x1 = r.x + (k as i32 + 1) * r.w / n as i32;
                    let seg = R { x: x0, y: r.y, w: x1 - x0, h: r.h };
                    if p(&seg) {
                        return nth_field(*f, k as usize);
                    }
                }
            }
            Kind::Pick => {
                if p(&r) {
                    return *f;
                }
            }
            Kind::Btn => {
                let half = r.w / 2;
                let a = R { x: r.x, y: r.y, w: half - 4, h: r.h };
                let b = R { x: r.x + half + 4, y: r.y, w: half - 4, h: r.h };
                if p(&a) { return *f; }
                if p(&b) {
                    return second_button(*f);
                }
            }
            Kind::Num => {
                // 滑条：整行都是热区，按下即按位置取值，可按住拖动
                if p(&r) {
                    return *f;
                }
                let sc = |v: i32| v;
                let bw = sc(28);
                let minus = R { x: r.x, y: r.y, w: bw, h: r.h };
                let plus = R { x: r.x + r.w - bw, y: r.y, w: bw, h: r.h };
                let idx = match *f {
                    Field::SheetBlur => 0,
                    Field::SheetAlpha => 1,
                    Field::BgBlur => 2,
                    Field::BgVeil => 3,
                    _ => 0,
                };
                if p(&minus) { return Field::NumDec(idx); }
                if p(&plus) { return Field::NumInc(idx); }
                if p(&r) { return *f; }
            }
            _ => {
                if p(&r) { return *f; }
            }
        }
    }
    let _ = hwnd;
    Field::None
}

fn nth_field(f: Field, k: usize) -> Field {
    match (f, k) {
        (Field::ModePppoe, 0) => Field::ModePppoe,
        (Field::ModePppoe, _) => Field::ModeDhcp,
        (Field::TimeHttp, 0) => Field::TimeHttp,
        (Field::TimeHttp, _) => Field::TimeNtp,
        (Field::TimeInterval, 0) => Field::TimeInterval,
        (Field::TimeInterval, 1) => Field::TimeInterval,
        (Field::TimeInterval, 2) => Field::TimeInterval,
        (Field::TimeInterval, _) => Field::TimeInterval,
        (Field::TimeApplyNone, 0) => Field::TimeApplyNone,
        (Field::TimeApplyNone, 1) => Field::TimeApplyReg,
        (Field::TimeApplyNone, _) => Field::TimeApplyTask,
        (Field::ThemeLight, 0) => Field::ThemeLight,
        (Field::ThemeLight, 1) => Field::ThemeDark,
        (Field::ThemeLight, _) => Field::ThemeSystem,
        (Field::WallpaperTextBlack, 0) => Field::WallpaperTextBlack,
        (Field::WallpaperTextBlack, _) => Field::WallpaperTextWhite,
        (Field::StyleP, 0) => Field::StyleP,
        (Field::StyleP, 1) => Field::StyleA,
        (Field::StyleP, 2) => Field::StyleM,
        (Field::StyleP, _) => Field::StyleMA,
        _ => f,
    }
}

/// 点击分段后的值
pub fn seg_index(f: Field, hitf: Field) -> usize {
    match (f, hitf) {
        (Field::ModePppoe, Field::ModeDhcp) => 1,
        (Field::TimeHttp, Field::TimeNtp) => 1,
        (Field::TimeApplyNone, Field::TimeApplyReg) => 1,
        (Field::TimeApplyNone, Field::TimeApplyTask) => 2,
        (Field::ThemeLight, Field::ThemeDark) => 1,
        (Field::ThemeLight, Field::ThemeSystem) => 2,
        (Field::WallpaperTextBlack, Field::WallpaperTextWhite) => 1,
        (Field::StyleP, Field::StyleA) => 1,
        (Field::StyleP, Field::StyleM) => 2,
        (Field::StyleP, Field::StyleMA) => 3,
        _ => 0,
    }
}

pub unsafe fn paint(
    hwnd: HWND,
    hdc: *mut std::ffi::c_void,
    scale: f32,
    dark: bool,
    panel: &Panel,
    cfg: &crate::cfg::Config,
    fonts: &Fonts,
) {
    let c = palette(dark);
    let g = geom_for_panel(hwnd, scale, panel);
    let s = |v: i32| (v as f32 * scale).round() as i32;
    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    GetClientRect(hwnd, &mut rc);
    ff(hdc, &R { x: 0, y: 0, w: rc.right, h: rc.bottom }, c.window);

    // 标题栏
    ff(hdc, &g.tb_icon, c.accent);
    t(hdc, &g.tb_title, &cfg.app.title, c.text3, fonts.caption, false);
    for (r, glyph) in [(&g.tb_min, "\u{E921}"), (&g.tb_max, "\u{E922}"), (&g.tb_close, "\u{E8BB}")] {
        t(hdc, r, glyph, c.text2, fonts.icon_small, true);
    }

    // 页签
    for (i, r) in g.tabs.iter().enumerate() {
        let sel = i == panel.page;
        if sel {
            rr(hdc, r, c.accent, 4);
            t(hdc, r, PAGES[i], 0x00FF_FFFF, fonts.label, true);
        } else {
            card(hdc, r, c.card, rgb(200, 200, 200), 4);
            t(hdc, r, PAGES[i], c.text1, fonts.body, true);
        }
    }

    // 卡片
    card(hdc, &g.card, c.card, c.card_edge, 8);

    let saved_dc=windows_sys::Win32::Graphics::Gdi::SaveDC(hdc);
    windows_sys::Win32::Graphics::Gdi::IntersectClipRect(hdc,g.card.x+1,g.card.y+1,g.card.x+g.card.w-1,g.card.y+g.card.h-1);
    if panel.page==5 {
        t(hdc,&R{x:g.card.x+s(24),y:g.card.y+s(28),w:g.card.w-s(48),h:s(36)},ABOUT_VERSION,c.text1,fonts.title,false);
        t(hdc,&R{x:g.card.x+s(24),y:g.card.y+s(88),w:s(120),h:s(24)},"作者",c.text2,fonts.caption,false);
        t(hdc,&R{x:g.card.x+s(160),y:g.card.y+s(84),w:g.card.w-s(184),h:s(32)},ABOUT_AUTHOR,c.text1,fonts.label,false);
        t(hdc,&R{x:g.card.x+s(24),y:g.card.y+s(128),w:s(120),h:s(24)},"技术栈",c.text2,fonts.caption,false);
        t(hdc,&R{x:g.card.x+s(160),y:g.card.y+s(124),w:g.card.w-s(184),h:s(32)},ABOUT_STACK,c.text1,fonts.label,false);
        let link=about_repo_rect(&g);
        card(hdc,&link,c.card,c.field_edge,4);
        t(hdc,&R{x:link.x+s(12),y:link.y,w:s(108),h:link.h},"项目仓库",c.text2,fonts.caption,false);
        t(hdc,&R{x:link.x+s(120),y:link.y,w:link.w-s(132),h:link.h},ABOUT_REPOSITORY,c.accent,fonts.caption,false);
        t(hdc,&R{x:g.card.x+s(24),y:link.y+link.h+s(20),w:s(120),h:s(24)},"开源协议",c.text2,fonts.caption,false);
        t(hdc,&R{x:g.card.x+s(160),y:link.y+link.h+s(16),w:g.card.w-s(184),h:s(32)},ABOUT_LICENSE,c.text1,fonts.body,false);
    }
    // 行
    for (i, (label, f, kind)) in rows(panel.page).iter().enumerate() {
        let ly = row_y(&g,i);
        if *kind!=Kind::Radio{t(hdc, &R { x: g.card.x + s(20), y: ly, w: s(116), h: s(30) }, label, c.text2, fonts.body, false);}

        let r = ctl_rect(&g, scale, i);
        match kind {
            Kind::Pick => {
                card(hdc, &r, c.card, rgb(200, 200, 200), 4);
                let cur = cfg.network.iface.trim();
                let label = if cur.is_empty() || cur == "auto" {
                    "自动（按 SSID 匹配）".to_string()
                } else {
                    cur.to_string()
                };
                t(hdc, &r, &label, c.text1, fonts.body, false);
            }
            Kind::Seg2 | Kind::Seg3 | Kind::Seg4 => {
                let labels = seg_labels(*f);
                let n = labels.len().max(1);
                let sel = seg_sel(cfg, *f);
                // 外框
                card(hdc, &r, c.card, rgb(200, 200, 200), 4);
                for k in 0..n {
                    let x0 = r.x + k as i32 * r.w / n as i32;
                    let x1 = r.x + (k as i32 + 1) * r.w / n as i32;
                    let seg = R { x: x0 + 1, y: r.y + 1, w: (x1 - x0 - 2).max(1), h: r.h - 2 };
                    if k == sel {
                        rr(hdc, &R { x: seg.x + 2, y: seg.y + 2, w: seg.w - 4, h: seg.h - 4 }, c.accent, 3);
                        t(hdc, &seg, labels[k], 0x00FF_FFFF, fonts.caption, true);
                    } else {
                        t(hdc, &seg, labels[k], c.text2, fonts.caption, true);
                    }
                }
            }
            Kind::Link=>t(hdc,&r,if *f==Field::AboutRepo{ABOUT_REPOSITORY}else{"VPN 重连设置"},c.accent,fonts.body,false),
            Kind::Radio=>{
                let on=checked(cfg,*f);let circle=R{x:r.x,y:r.y+3,w:20,h:20};
                card(hdc,&circle,c.card,if on{c.accent}else{c.field_edge},10);
                if on{rr(hdc,&R{x:circle.x+5,y:circle.y+5,w:10,h:10},c.accent,5);}
                t(hdc,&R{x:r.x+32,y:r.y,w:r.w-32,h:24},label,c.text1,fonts.body,false);
                t(hdc,&R{x:r.x+32,y:r.y+24,w:r.w-32,h:20},close_option_note(*f,false),c.text3,fonts.caption,false);
            }
            Kind::Check => {
                let on = checked(cfg,*f);
                let box_r = R { x: r.x, y: r.y + s(6), w: s(20), h: s(20) };
                if on {
                    rr(hdc, &box_r, c.accent, 4);
                    t(hdc, &box_r, "\u{E73E}", 0x00FF_FFFF, fonts.icon_small, true);
                } else {
                    card(hdc, &box_r, c.card, rgb(200, 200, 200), 4);
                }
                let txt = if on { "已启用" } else { "已关闭" };
                t(hdc, &R { x: r.x + s(28), y: r.y, w: s(120), h: r.h }, txt, c.text1, fonts.body, false);
            }
            Kind::Text | Kind::Num => {
                let editing = panel.editing && panel.focus == *f;
                card(hdc, &r, c.field_bg, if editing { c.accent } else { rgb(200, 200, 200) }, 4);
                let v = field_text(cfg, *f, &panel.buf, editing);
                t(hdc, &R { x: r.x + s(11), y: r.y, w: r.w - s(22), h: r.h }, &v, c.text1, fonts.body, false);
            }
            Kind::Btn => {
                let half = r.w / 2;
                let a = R { x: r.x, y: r.y, w: half - 4, h: r.h };
                let b = R { x: r.x + half + 4, y: r.y, w: half - 4, h: r.h };
                let (la, lb) = match f {
                    Field::TimeSync => ("立即校时", "移除开机项"),
                    _ => ("选择图标", "选择背景"),
                };
                card(hdc, &a, c.card, rgb(200, 200, 200), 4);
                t(hdc, &a, la, c.text1, fonts.body, true);
                card(hdc, &b, c.card, rgb(200, 200, 200), 4);
                t(hdc, &b, lb, c.text1, fonts.body, true);
            }
        }
    }

    windows_sys::Win32::Graphics::Gdi::RestoreDC(hdc,saved_dc);
    // 底部
    card(hdc, &g.foot[0], c.card, rgb(200, 200, 200), 4);
    t(hdc, &g.foot[0], "恢复本页默认", c.text2, fonts.body, true);
    card(hdc, &g.foot[1], c.accent, c.accent, 4);
    t(hdc, &g.foot[1], "保存", 0x00FF_FFFF, fonts.label, true);
    card(hdc, &g.foot[2], c.card, rgb(200, 200, 200), 4);
    t(hdc, &g.foot[2], "返回", c.text1, fonts.body, true);
}

/// 规整选区：反序自动交换，空选区返回 None
pub fn sel_range(sel: Option<(usize, usize)>) -> Option<(usize, usize)> {
    let (a, b) = sel?;
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if a == b {
        None
    } else {
        Some((a, b))
    }
}

/// 取选中的文本
pub fn sel_text(text: &str, sel: Option<(usize, usize)>) -> String {
    let Some((a, b)) = sel_range(sel) else {
        return String::new();
    };
    text.chars().skip(a).take(b - a).collect()
}

/// 用 `ins` 替换选区（无选区则追加到末尾），返回新文本
pub fn replace_sel(text: &str, sel: Option<(usize, usize)>, ins: &str) -> String {
    let cs: Vec<char> = text.chars().collect();
    match sel_range(sel) {
        Some((a, b)) => {
            let mut out: String = cs[..a.min(cs.len())].iter().collect();
            out.push_str(ins);
            out.extend(cs.get(b.min(cs.len())..).unwrap_or(&[]).iter());
            out
        }
        None => format!("{}{}", text, ins),
    }
}

/// 删除选区，返回新文本
pub fn del_sel(text: &str, sel: Option<(usize, usize)>) -> String {
    replace_sel(text, sel, "")
}

/// 把输入框内的相对 x 坐标换算成字符索引（供拖动选择用）
pub fn index_at(
    g: &mut crate::gfx::Gfx,
    face: &str,
    text: &str,
    x_rel: f32,
    size: f32,
) -> usize {
    let mut acc = 0.0f32;
    for (i, ch) in text.chars().enumerate() {
        let mut buf = [0u8; 4];
        let w = g.measure(face, ch.encode_utf8(&mut buf), size, 400);
        if x_rel < acc + w * 0.5 {
            return i;
        }
        acc += w;
    }
    text.chars().count()
}

/// 在 caret 处插入（有选区先替换选区），返回 (新文本, 新 caret)
pub fn insert_at(text: &str, sel: Option<(usize, usize)>, caret: usize, ins: &str) -> (String, usize) {
    if let Some((a, b)) = sel_range(sel) {
        let out = replace_sel(text, Some((a, b)), ins);
        return (out, a + ins.chars().count());
    }
    let cs: Vec<char> = text.chars().collect();
    let at = caret.min(cs.len());
    let mut out: String = cs[..at].iter().collect();
    out.push_str(ins);
    out.extend(cs[at..].iter());
    (out, at + ins.chars().count())
}

/// 删除 caret 前一个字符（有选区则删选区），返回 (新文本, 新 caret)
pub fn backspace_at(text: &str, sel: Option<(usize, usize)>, caret: usize) -> (String, usize) {
    if let Some((a, b)) = sel_range(sel) {
        return (replace_sel(text, Some((a, b)), ""), a);
    }
    let cs: Vec<char> = text.chars().collect();
    let at = caret.min(cs.len());
    if at == 0 {
        return (text.to_string(), 0);
    }
    let mut out: String = cs[..at - 1].iter().collect();
    out.extend(cs[at..].iter());
    (out, at - 1)
}

/// 删除 caret 处字符
pub fn delete_at(text: &str, sel: Option<(usize, usize)>, caret: usize) -> (String, usize) {
    if let Some((a, b)) = sel_range(sel) {
        return (replace_sel(text, Some((a, b)), ""), a);
    }
    let cs: Vec<char> = text.chars().collect();
    let at = caret.min(cs.len());
    if at >= cs.len() {
        return (text.to_string(), at);
    }
    let mut out: String = cs[..at].iter().collect();
    out.extend(cs[at + 1..].iter());
    (out, at)
}

#[cfg(test)]
mod geometry_tests {
    use super::*;

    #[test]
    fn feedback_and_actions_use_the_compact_shell_footer_instead_of_an_old_status_gap(){
        for width in [560,640,840,960]{for height in [480,620,816]{
            let g=geom_for_size(width,height);let footer=crate::fusion_view::layout(width,height).footer;
            assert_eq!(g.notice.h,0,"empty feedback must not reserve content space");
            assert_eq!(footer.y-g.foot[0].y-g.foot[0].h,8,"unused gap at {width}x{height}");
            assert_eq!(g.card.h,height-214);
        }}
    }

    #[test]
    fn save_feedback_and_connection_status_have_separate_space() {
        for page in 0..6 {for width in [720,840,1024] {for scale in [1.0f32,1.25,1.5,2.0] {
            let height=page_min_height(page);let mut panel=Panel::default();panel.page=page;panel.toast="合成设置反馈".into();
            let plain=geom_from_pixels((width as f32*scale).round()as i32,(height as f32*scale).round()as i32,scale);
            let footer_y=plain.foot[0].y;let card_height=plain.card.h;
            let g=panel_geometry(plain,&panel);
            assert_eq!(g.foot[0].y,footer_y,"feedback must not move the actions");
            assert_eq!(g.card.h,card_height-40);
            assert!(g.card.y+g.card.h+12<=g.notice.y);
            assert!(g.foot.iter().all(|r|g.notice.y+g.notice.h+4<=r.y));
            assert!(g.foot.iter().all(|r|r.y+r.h+12<=g.status.y));
            let footer=crate::fusion_view::layout(width,height).footer;
            assert!(g.status.y+g.status.h<=footer.y+footer.h);
            assert!(g.status.x>=0&&g.status.x+g.status.w<=width);
        }}}
    }

    #[test]
    fn every_setting_fits_without_scrolling_at_preferred_size() {
        for page in 0..6 {
            for width in [720, 840, 1024] {
                let mut g = geom_for_size(width, page_ideal_height(page));g.page=page;
                assert!(g.card.y + g.card.h < g.foot[0].y);
                for i in 0..rows(page).len() {
                    let ctl = ctl_rect(&g, 1.0, i);
                    assert!(ctl.x >= g.card.x && ctl.x + ctl.w <= g.card.x + g.card.w);
                    assert!(ctl.y >= g.card.y && ctl.y + ctl.h + 12 <= g.card.y + g.card.h,
                        "page={page} row={i} width={width}");
                }
                if matches!(page,3|4){let last=ctl_rect(&g,1.0,rows(page).len()-1);assert!(last.y+last.h+6<=g.card.y+g.card.h-if page==3{64}else{32},"settings note overlaps the last control on page {page}");}
            }
        }
    }

    #[test]fn small_settings_keep_footer_fixed_and_can_reveal_every_row(){
        for page in 0..6{for height in [480,560,640,792]{for scale in [1.0f32,1.25,1.5,2.0]{for feedback in [false,true]{
            let mut panel=Panel::default();panel.page=page;if feedback{panel.toast="反馈".into();}
            let mut base=geom_from_pixels((720.0*scale)as i32,(height as f32*scale)as i32,scale);base.page=page;
            let mut g=panel_geometry(base,&panel);
            let footer=g.foot[1];let limit=max_scroll(&g);
            for index in 0..rows(page).len(){g.scroll_y=0;let r=ctl_rect(&g,scale,index);g.scroll_y=(r.y+r.h-g.card.y-g.card.h+4).clamp(0,limit);let visible=ctl_rect(&g,scale,index);assert!(visible.y>=g.card.y&&visible.y+visible.h<=g.card.y+g.card.h);assert_eq!(g.foot[1].y,footer.y);assert_eq!(g.foot[1].h,44);}
            g.scroll_y=limit;if let Some((track,thumb))=scroll_bar(&g){assert!(thumb.y>=track.y&&thumb.y+thumb.h<=track.y+track.h);assert_eq!(thumb.y+thumb.h,track.y+track.h);}
        }}}}
    }

    #[test]fn short_views_stop_after_the_last_control_and_its_note(){
        for page in 0..6{
            let mut g=geom_for_size(720,480);g.page=page;g.scroll_y=max_scroll(&g);
            if rows(page).is_empty(){assert_eq!(max_scroll(&g),0,"page {page} has no scrollable content");continue;}
            let last=ctl_rect(&g,1.0,rows(page).len()-1);let tail=match page{3=>70,4=>38,_=>12};assert_eq!(last.y+last.h+tail,g.card.y+g.card.h,"page {page} scrolls past its content");
        }
    }

    #[test]
    fn footer_follows_card_edges_and_keeps_actions_separate() {
        for page in 0..6 {
            for width in [720, 840] {
                for scale in [1.0f32, 1.25, 1.5, 2.0] {
                    let physical_width = (width as f32 * scale).round() as i32;
                    let physical_height = (page_min_height(page) as f32 * scale).round() as i32;
                    let g = geom_from_pixels(physical_width, physical_height, scale);
                    let [reset, save, back] = g.foot;
                    assert_eq!(reset.x, g.card.x, "page={page} width={width} scale={scale}");
                    assert_eq!(save.x + save.w, g.card.x + g.card.w,
                        "page={page} width={width} scale={scale}");
                    assert_eq!(save.x - (back.x + back.w), 8);
                    assert!(reset.x + reset.w < save.x);
                    assert_eq!([reset.w, save.w, back.w], [128, 100, 80]);
                    assert_eq!(reset.y, save.y);
                    assert_eq!(save.y, back.y);
                    assert!(g.card.y + g.card.h < reset.y);
                    assert!(back.y + back.h <= page_min_height(page));
                }
            }
        }
    }

    #[test]
    fn about_page_has_no_scroll_gap_and_exposes_repository_link() {
        let mut g=geom_for_size(720,480);g.page=5;
        assert_eq!(PAGES.len(),6);
        assert_eq!(rows(5).len(),0);
        assert_eq!(max_scroll(&g),0);
        let link=about_repo_rect(&g);
        assert!(link.x>=g.card.x&&link.x+link.w<=g.card.x+g.card.w);
        assert!(link.y>=g.card.y&&link.y+link.h<=g.card.y+g.card.h);
        assert_eq!(focus_targets(&g).iter().filter(|(field,_)|*field==Field::AboutRepo).count(),1);
        assert!(body_field(5,Field::AboutRepo));
        assert_eq!(ABOUT_REPOSITORY, "https://github.com/shiranzby/SrunFusion");
        assert!(!ABOUT_LICENSE.is_empty());
    }
}
