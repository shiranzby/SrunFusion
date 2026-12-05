// 登录页：全自绘，遵循 docs/视觉规格.md（Fluent / WinUI 3）
//
// 相对上一版的关键改动：
// - 页面标题 20/28 Semibold（此前 30px 过重）
// - 输入框改填充式（浅灰底 + 圆角 4 + 1px 边），不再用下划线
// - 分区用卡片容器（白底 + 1px 描边 + 圆角 8）
// - 标题栏/页脚图标使用 Segoe Fluent Icons 字形
// - 全部间距落在 4px 栅格

use windows_sys::Win32::Foundation::{HWND, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, RoundRect,
    ScreenToClient, SelectObject, SetBkMode, SetTextColor, DT_CENTER, DT_LEFT, DT_SINGLELINE,
    DT_VCENTER, TRANSPARENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetClientRect, GetCursorPos};

use crate::draw::rgb;

/// Shared page geometry used by the campus login and fusion pages.
pub const PAGE_HEADING_Y: i32 = 104;
pub const CAMPUS_CARD_TOP: i32 = 88;
pub const CHROME_HEIGHT: i32 = 32;

pub struct Login {
    pub account: String,
    pub password: String,
    pub role: usize,
    pub remember: bool,
    pub auto: bool,
    pub boot: bool,
    pub silent: bool,
    pub pwd_shown: bool,
    pub focus: Focus,
    pub hover: Hit,
    pub pressed: Hit,
    /// 身份下拉是否展开
    pub role_open: bool,
    pub role_choice:usize,
    /// 退出后台保持连接
    pub keep_alive: bool,
    pub exit_after_connect: bool,
    /// 退出隐藏到托盘
    pub tray: bool,
    /// 日志浮层的滚动偏移（0 = 停在最新一行）
    pub log_scroll: usize,
    /// 断线自动重连
    pub auto_reconnect: bool,
    /// 自绘光标是否处于亮相位
    pub caret_on: bool,
    /// 监控数据（连接后主页面变成状态面板）
    pub ipv4: String,
    pub ipv6: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub used_rx: u64,
    pub used_tx: u64,
    pub up_secs: u64,
    /// 是否显示内置日志浮层 + 日志内容（尾部若干行）
    pub show_log: bool,
    pub log_lines: Vec<String>,
    /// 账号与密码分别维护编辑历史，避免撤销跨字段泄露敏感内容。
    pub account_edit: crate::text_edit::TextEdit,
    pub password_edit: crate::text_edit::TextEdit,
}

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum Focus {
    None,
    Account,
    Password,
}

impl Default for Focus {
    fn default() -> Self {
        Focus::None
    }
}

#[derive(PartialEq, Eq, Debug, Clone, Copy, Default)]
pub enum Hit {
    #[default]
    None,
    Adv,
    Log,
    Account,
    Password,
    Role,
    Remember,
    Auto,
    Boot,
    Silent,
    Login,
    Eye,
    Min,
    Max,
    Close,
    ModePppoe,
    ModeDhcp,
    Portal,
    LogClose,
    /// 退出隐藏到托盘
    Tray,
    Keep,
    ExitAfterConnect,
    Reconnect,
    Role0,
    Role1,
    Role2,
    Role3,
}

impl Login {
    pub fn new() -> Self {
        Login {
            account: String::new(),
            password: String::new(),
            role: 0,
            remember: true,
            auto: false,
            boot: false,
            silent: false,
            pwd_shown: false,
            focus: Focus::None,
            hover: Hit::None,
            pressed: Hit::None,
            role_open: false,
            role_choice:0,
            keep_alive: false,
            exit_after_connect: false,
            tray: false,
            log_scroll: 0,
            auto_reconnect: false,
            caret_on: false,
            ipv4: String::new(),
            ipv6: String::new(),
            rx_bps: 0.0,
            tx_bps: 0.0,
            used_rx: 0,
            used_tx: 0,
            up_secs: 0,
            show_log: false,
            log_lines: Vec::new(),
            account_edit: crate::text_edit::TextEdit::default(),
            password_edit: crate::text_edit::TextEdit::default(),
        }
    }

    pub fn editor(&self) -> Option<&crate::text_edit::TextEdit> {
        match self.focus {
            Focus::Account => Some(&self.account_edit),
            Focus::Password => Some(&self.password_edit),
            Focus::None => None,
        }
    }

    pub fn editor_mut(&mut self) -> Option<&mut crate::text_edit::TextEdit> {
        match self.focus {
            Focus::Account => Some(&mut self.account_edit),
            Focus::Password => Some(&mut self.password_edit),
            Focus::None => None,
        }
    }

    pub fn editor_for(&self, focus: Focus) -> Option<&crate::text_edit::TextEdit> {
        match focus {
            Focus::Account => Some(&self.account_edit),
            Focus::Password => Some(&self.password_edit),
            Focus::None => None,
        }
    }

    pub fn editor_for_mut(&mut self, focus: Focus) -> Option<&mut crate::text_edit::TextEdit> {
        match focus {
            Focus::Account => Some(&mut self.account_edit),
            Focus::Password => Some(&mut self.password_edit),
            Focus::None => None,
        }
    }

    pub fn text_for(&self, focus: Focus) -> &str {
        match focus {
            Focus::Account => &self.account,
            Focus::Password => &self.password,
            Focus::None => "",
        }
    }

    pub fn text_for_mut(&mut self, focus: Focus) -> Option<&mut String> {
        match focus {
            Focus::Account => Some(&mut self.account),
            Focus::Password => Some(&mut self.password),
            Focus::None => None,
        }
    }

    pub fn edit_mut(&mut self) -> Option<(&mut String, &mut crate::text_edit::TextEdit)> {
        match self.focus {
            Focus::Account => Some((&mut self.account, &mut self.account_edit)),
            Focus::Password => Some((&mut self.password, &mut self.password_edit)),
            Focus::None => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct R {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl R {
    pub fn scaled(&self, s: f32) -> R {
        R {
            x: (self.x as f32 * s).round() as i32,
            y: (self.y as f32 * s).round() as i32,
            w: (self.w as f32 * s).round() as i32,
            h: (self.h as f32 * s).round() as i32,
        }
    }

    pub fn has(&self, x: i32, y: i32) -> bool {
        x >= self.x && x <= self.x + self.w && y >= self.y && y <= self.y + self.h
    }
    fn win(&self) -> RECT {
        RECT { left: self.x, top: self.y, right: self.x + self.w, bottom: self.y + self.h }
    }
}

#[derive(Clone, Copy)]
pub struct ChromeLayout {
    pub icon: R,
    pub title: R,
    pub min: R,
    pub max: R,
    pub close: R,
}

/// Shared title-bar geometry for every top-level page.
pub fn chrome_layout(w: i32) -> ChromeLayout {
    ChromeLayout {
        icon: R { x: 16, y: 8, w: 18, h: 18 },
        title: R { x: 42, y: 6, w: 240, h: 24 },
        min: R { x: w - 144, y: 0, w: 46, h: CHROME_HEIGHT },
        max: R { x: w - 98, y: 0, w: 46, h: CHROME_HEIGHT },
        close: R { x: w - 52, y: 0, w: 52, h: CHROME_HEIGHT },
    }
}

pub struct Layout {
    pub card: R,
    pub title: R,
    pub mode_pppoe: R,
    pub mode_dhcp: R,
    pub account: R,
    pub role: R,
    pub password: R,
    pub eye: R,
    pub remember: R,
    pub auto: R,
    pub boot: R,
    pub silent: R,
    /// 第 5 个复选框：退出后台保持连接
    pub keep: R,
    /// 第 7 个复选框：退出隐藏到托盘
    pub tray: R,
    pub exit_after_connect: R,
    /// 第 6 个：断线自动重连
    pub reconnect: R,
    /// 身份下拉列表（展开时显示）
    pub role_list: [R; 4],
    pub login: R,
    pub status: R,
    /// 状态行右侧的「数字资源导航」——常驻，不依赖连接状态
    pub portal: R,
    /// 内置日志浮层：面板 + 关闭按钮
    pub log_panel: R,
    pub log_close: R,
    pub foot_adv: R,
    pub foot_log: R,
    pub ver: R,
    pub tb_icon: R,
    pub tb_title: R,
    pub tb_min: R,
    pub tb_max: R,
    pub tb_close: R,
}

impl Layout {
    /// DIP → 物理像素。仅 GDI 回退路径需要（D2D 走 target dpi 自动缩放）。
    pub fn scaled(&self, s: f32) -> Layout {
        Layout {
            card: self.card.scaled(s),
            title: self.title.scaled(s),
            mode_pppoe: self.mode_pppoe.scaled(s),
            mode_dhcp: self.mode_dhcp.scaled(s),
            account: self.account.scaled(s),
            role: self.role.scaled(s),
            password: self.password.scaled(s),
            eye: self.eye.scaled(s),
            remember: self.remember.scaled(s),
            auto: self.auto.scaled(s),
            boot: self.boot.scaled(s),
            silent: self.silent.scaled(s),
            keep: self.keep.scaled(s),
            tray: self.tray.scaled(s),
            exit_after_connect: self.exit_after_connect.scaled(s),
            reconnect: self.reconnect.scaled(s),
            role_list: [
                self.role_list[0].scaled(s),
                self.role_list[1].scaled(s),
                self.role_list[2].scaled(s),
                self.role_list[3].scaled(s),
            ],
            login: self.login.scaled(s),
            status: self.status.scaled(s),
            portal: self.portal.scaled(s),
            log_panel: self.log_panel.scaled(s),
            log_close: self.log_close.scaled(s),
            foot_adv: self.foot_adv.scaled(s),
            foot_log: self.foot_log.scaled(s),
            ver: self.ver.scaled(s),
            tb_icon: self.tb_icon.scaled(s),
            tb_title: self.tb_title.scaled(s),
            tb_min: self.tb_min.scaled(s),
            tb_max: self.tb_max.scaled(s),
            tb_close: self.tb_close.scaled(s),
        }
    }
}

/// 逻辑坐标（DIP）。scale = DPI / 96。
pub fn layout(hwnd: HWND, scale: f32) -> Layout {
    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
    unsafe { GetClientRect(hwnd, &mut rc) };
    // ⚠ 口径：本函数返回 **DIP**（逻辑像素），不是物理像素。
    // 缩放由绘制端负责（D2D 直接把 target dpi 设为 96*scale）。
    // 历史 BUG：这里曾返回物理像素，而 render_* 又乘了一次 scale ⇒ 内容放大 1.5625 倍、右侧与底部溢出。
    let w = (rc.right as f32 / scale).round() as i32;
    let h = (rc.bottom as f32 / scale).round() as i32;
    layout_dip(w, h)
}

/// Campus login geometry in logical DIP coordinates.
///
/// Keeping this calculation independent from HWND makes the shared geometry
/// testable without creating a native window.
pub fn layout_dip(w: i32, height: i32) -> Layout {
    let h = height.max(620);
    let _ = h;
    let s = |v: i32| v;

    let cw = s(560).min(w - s(48));
    let left = (w - cw) / 2;
    // 自绘标题栏占 0..32；认证页标题与融合页标题共用同一纵坐标。
    // 认证方式分段位于「连接校园网」标题下方的卡片内部。
    let card_top = s(CAMPUS_CARD_TOP);
    let pad = s(24);
    let inner = cw - pad * 2;
    let col_gap = s(24);
    let half = (inner - col_gap) / 2;
    let fld = s(44);

    // Keep the existing form baseline while reserving the new title and mode
    // rows above it inside the card.
    let y_row1 = s(128);
    let y_row2 = y_row1 + fld + s(32);
    let y_chk = y_row2 + fld + s(28);
    // 第 5 行复选框之后再给 36 DIP 间距，按钮才不会贴着它
    let y_btn = y_chk + s(48);
    let card_h = (h-card_top-76).max(y_btn+84);
    let foot_y = h-52;

    let seg_w = (inner - s(8)) / 2;
    let chrome = chrome_layout(w);
    let seg_h = s(28);
    Layout {
        card: R { x: left, y: card_top, w: cw, h: card_h },
        title: R { x: left, y: s(PAGE_HEADING_Y), w: cw, h: s(28) },
        mode_pppoe: R { x: left + pad, y: s(PAGE_HEADING_Y + 48), w: seg_w, h: seg_h },
        mode_dhcp: R { x: left + pad + seg_w + s(8), y: s(PAGE_HEADING_Y + 48), w: seg_w, h: seg_h },
        account: R { x: left + pad, y: card_top + y_row1, w: half, h: fld },
        role: R { x: left + pad + half + col_gap, y: card_top + y_row1, w: half, h: fld },
        password: R { x: left + pad, y: card_top + y_row2, w: inner, h: fld },
        eye: R { x: left + pad + inner - s(30), y: card_top + y_row2 + (fld-s(24))/2, w: s(24), h: s(24) },
        remember: R { x: left + pad, y: card_top + y_chk, w: s(20), h: s(20) },
        auto: R { x: left + pad + half + col_gap, y: card_top + y_chk, w: s(20), h: s(20) },
        boot: R { x: left + pad, y: card_top + y_chk + s(28), w: s(20), h: s(20) },
        silent: R { x: left + pad + half + col_gap, y: card_top + y_chk + s(28), w: s(20), h: s(20) },
        keep: R { x: left + pad, y: card_top + y_chk + s(56), w: s(20), h: s(20) },
        tray: R { x: left + pad, y: card_top + y_chk + s(84), w: s(20), h: s(20) },
        exit_after_connect: R { x: left + pad + half + col_gap, y: card_top + y_chk + s(84), w: s(20), h: s(20) },
        reconnect: R { x: left + pad + half + col_gap, y: card_top + y_chk + s(56), w: s(20), h: s(20) },
        role_list: [
            R { x: left + pad + half + col_gap, y: card_top + y_row1 + fld + (0.0 as i32), w: half, h: s(28) },
            R { x: left + pad + half + col_gap, y: card_top + y_row1 + fld + s(28), w: half, h: s(28) },
            R { x: left + pad + half + col_gap, y: card_top + y_row1 + fld + s(56), w: half, h: s(28) },
            R { x: left + pad + half + col_gap, y: card_top + y_row1 + fld + s(84), w: half, h: s(28) },
        ],
        login: R { x: left + pad, y: card_top + y_btn, w: inner, h: s(44) },
        status: R { x: left + pad, y: card_top + y_btn + s(44) + s(12), w: inner, h: s(20) },
        // 右边缘与登录按钮/输入框的右边缘严格对齐
        // 内置日志浮层：占据卡片区域，底部右侧「关闭」
        log_panel: R {
            x: left + s(8),
            y: card_top + s(8),
            w: cw - s(16),
            h: card_h - s(16),
        },
        log_close: R {
            x: left + cw - s(16) - s(24) - s(72),
            y: card_top + card_h - s(16) - s(24) - s(30),
            w: s(72),
            h: s(30),
        },
        portal: R {
            x: left + pad + inner - s(150),
            y: card_top + y_btn + s(44) + s(10),
            w: s(150),
            h: s(24),
        },
        foot_adv: R { x: left, y: foot_y, w: s(96), h: s(32) },
        foot_log: R { x: left + s(100), y: foot_y, w: s(96), h: s(32) },
        ver: R { x: left + cw - s(72), y: foot_y, w: s(72), h: s(32) },
        tb_icon: chrome.icon,
        tb_title: chrome.title,
        tb_min: chrome.min,
        tb_max: chrome.max,
        tb_close: chrome.close,
    }
}

#[cfg(test)]
mod geometry_tests {
    use super::*;

    #[test]
    fn campus_modes_live_under_the_shared_heading_inside_the_card() {
        let l = layout_dip(640, 620);
        assert_eq!(PAGE_HEADING_Y, l.card.y + 16);
        assert_eq!(l.title.y, PAGE_HEADING_Y);
        assert_eq!(l.mode_pppoe.y, PAGE_HEADING_Y + 48);
        assert_eq!(l.mode_dhcp.y, l.mode_pppoe.y);
        assert_eq!(l.mode_pppoe.w, l.mode_dhcp.w);
        assert_eq!(l.mode_pppoe.x, l.card.x + 24);
        assert_eq!(l.mode_dhcp.x, l.mode_pppoe.x + l.mode_pppoe.w + 8);
        for mode in [l.mode_pppoe, l.mode_dhcp] {
            assert!(mode.x >= l.card.x);
            assert!(mode.x + mode.w <= l.card.x + l.card.w);
            assert!(mode.y >= l.card.y);
            assert!(mode.y + mode.h <= l.card.y + l.card.h);
        }
        assert!(l.account.y > l.mode_pppoe.y + l.mode_pppoe.h);
    }

    #[test]
    fn titlebar_controls_share_one_baseline_and_right_edge() {
        let l = layout_dip(640, 620);
        assert_eq!(l.tb_min.y, l.tb_max.y);
        assert_eq!(l.tb_max.y, l.tb_close.y);
        assert_eq!(l.tb_min.h, l.tb_max.h);
        assert_eq!(l.tb_max.h, l.tb_close.h);
        assert_eq!(l.tb_min.x + l.tb_min.w, l.tb_max.x);
        assert_eq!(l.tb_max.x + l.tb_max.w, l.tb_close.x);
        assert_eq!(l.tb_close.x + l.tb_close.w, 640);
    }
}

pub fn hit_test(hwnd: HWND, l: &Layout, scale: f32, log_open: bool, panel_role_open: bool, connected: bool) -> Hit {
    let mut pt = POINT { x: 0, y: 0 };
    unsafe {
        GetCursorPos(&mut pt);
        ScreenToClient(hwnd, &mut pt);
    }
    hit_at(l, scale, pt.x, pt.y, log_open, panel_role_open, connected)
}

/// 命中测试。传入的是**物理像素**（鼠标消息 lParam），内部换算到 layout 的 DIP 口径。
pub fn hit_at(l: &Layout, scale: f32, pt_x: i32, pt_y: i32, log_open: bool, panel_role_open: bool, connected: bool) -> Hit {
    let pt_x = (pt_x as f32 / scale).round() as i32;
    let pt_y = (pt_y as f32 / scale).round() as i32;
    let pt = POINT { x: pt_x, y: pt_y };
    let (pt_x, pt_y) = (pt.x, pt.y);
    let p = |r: &R| r.has(pt.x, pt.y);
    // 日志浮层是覆盖层：必须先判它，否则弹层里的关闭按钮会被下层控件抢先命中
    if log_open {
        let fh = |r: &R| {
            let big = R { x: r.x - 8, y: r.y - 6, w: r.w + 8, h: r.h + 12 };
            big.has(pt.x, pt.y)
        };
        // 用大一点的命中区（视觉上是小 ×，手指/鼠标不好点）
        let bigclose = R {
            x: l.log_close.x - 10,
            y: l.log_close.y - 10,
            w: l.log_close.w + 20,
            h: l.log_close.h + 20,
        };
        if bigclose.has(pt.x, pt.y) {
            return Hit::LogClose;
        }
        if !fh(&l.log_panel) {
            return Hit::LogClose; // 点浮层外也关闭
        }
        return Hit::None; // 点浮层内部其余位置：不穿透到下层控件
    }
    if p(&l.tb_close) { return Hit::Close; }
    if p(&l.tb_min) { return Hit::Min; }
    if p(&l.tb_max) { return Hit::Max; }
    if p(&l.mode_pppoe) { return Hit::ModePppoe; }
    if p(&l.mode_dhcp) { return Hit::ModeDhcp; }
    if !connected {
        if p(&l.eye) { return Hit::Eye; }
        if p(&l.account) { return Hit::Account; }
        // 身份下拉：展开时先判列表项
        if panel_role_open {
            for (i, r) in l.role_list.iter().enumerate() {
                if p(r) {
                    return match i {
                        0 => Hit::Role0,
                        1 => Hit::Role1,
                        2 => Hit::Role2,
                        _ => Hit::Role3,
                    };
                }
            }
        }
        if p(&l.role) { return Hit::Role; }
        if p(&l.password) { return Hit::Password; }
        let wide = |r: &R| {
            let w = R { x: r.x, y: r.y - 4, w: r.w + 140, h: r.h + 8 };
            w.has(pt_x, pt_y)
        };
        if wide(&l.remember) { return Hit::Remember; }
        if wide(&l.auto) { return Hit::Auto; }
    }
    if p(&l.login) { return Hit::Login; }
    let fh = |r: &R| {
        let big = R { x: r.x - 8, y: r.y - 6, w: r.w + 8, h: r.h + 12 };
        big.has(pt.x, pt.y)
    };

    if fh(&l.portal) { return Hit::Portal; }
    Hit::None
}

// ---------- 绘制基元 ----------

unsafe fn rect_fill(hdc: *mut std::ffi::c_void, r: &R, c: u32) {
    let b = CreateSolidBrush(c);
    let mut rc = r.win();
    FillRect(hdc, &mut rc, b);
    DeleteObject(b);
}

unsafe fn rrect(hdc: *mut std::ffi::c_void, r: &R, c: u32, radius: i32) {
    use windows_sys::Win32::Graphics::Gdi::{GetStockObject, NULL_PEN};
    let b = CreateSolidBrush(c);
    let rc = r.win();
    let ob = SelectObject(hdc, b);
    let op = SelectObject(hdc, GetStockObject(NULL_PEN));
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius * 2, radius * 2);
    SelectObject(hdc, op);
    SelectObject(hdc, ob);
    DeleteObject(b);
}

/// 圆角卡片 + 1px 描边：先画描边色的圆角矩形，再内缩 1px 画填充色
unsafe fn rcard(hdc: *mut std::ffi::c_void, r: &R, fill_c: u32, edge_c: u32, radius: i32) {
    use windows_sys::Win32::Graphics::Gdi::{
        CombineRgn, CreateRoundRectRgn, DeleteObject as Del, FillRgn, SelectObject as Sel,
        RGN_DIFF,
    };
    // 内层填充（圆角略小，保证同心）
    let inner = R { x: r.x + 1, y: r.y + 1, w: r.w - 2, h: r.h - 2 };
    rrect(hdc, &inner, fill_c, (radius - 1).max(1));
    // 1px 环：外 Rgn - 内 Rgn
    let ro = CreateRoundRectRgn(r.x, r.y, r.x + r.w + 1, r.y + r.h + 1, radius * 2, radius * 2);
    let ri = CreateRoundRectRgn(
        inner.x,
        inner.y,
        inner.x + inner.w + 1,
        inner.y + inner.h + 1,
        (radius - 1).max(1) * 2,
        (radius - 1).max(1) * 2,
    );
    CombineRgn(ro, ro, ri, RGN_DIFF as i32);
    let br = CreateSolidBrush(edge_c);
    let ob = Sel(hdc, br);
    FillRgn(hdc, ro, br);
    Sel(hdc, ob);
    Del(br);
    Del(ro);
    Del(ri);
}

unsafe fn stroke(hdc: *mut std::ffi::c_void, r: &R, c: u32) {
    rect_fill(hdc, &R { x: r.x, y: r.y, w: r.w, h: 1 }, c);
    rect_fill(hdc, &R { x: r.x, y: r.y + r.h - 1, w: r.w, h: 1 }, c);
    rect_fill(hdc, &R { x: r.x, y: r.y, w: 1, h: r.h }, c);
    rect_fill(hdc, &R { x: r.x + r.w - 1, y: r.y, w: 1, h: r.h }, c);
}

pub struct Fonts {
    pub title: *mut std::ffi::c_void,
    pub body: *mut std::ffi::c_void,
    pub label: *mut std::ffi::c_void,
    pub caption: *mut std::ffi::c_void,
    pub icon: *mut std::ffi::c_void,
    pub icon_small: *mut std::ffi::c_void,
}

impl Drop for Fonts {
    fn drop(&mut self) {
        unsafe {
            for f in [self.title, self.body, self.label, self.caption, self.icon, self.icon_small] {
                if !f.is_null() {
                    let _ = DeleteObject(f);
                }
            }
        }
    }
}

fn mkfont(size: i32, weight: i32, face: &str) -> *mut std::ffi::c_void {
    unsafe {
        let f: Vec<u16> = face.encode_utf16().chain(std::iter::once(0)).collect();
        CreateFontW(-size, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, f.as_ptr()) as *mut std::ffi::c_void
    }
}

pub unsafe fn build_fonts(scale: f32) -> Fonts {
    let s = |v: i32| (v as f32 * scale).round() as i32;
    let ui = "Segoe UI Variable Text";
    Fonts {
        title: mkfont(s(20), 600, ui),
        body: mkfont(s(14), 400, ui),
        label: mkfont(s(14), 600, ui),
        caption: mkfont(s(12), 400, ui),
        icon: mkfont(s(14), 400, "Segoe Fluent Icons"),
        icon_small: mkfont(s(10), 400, "Segoe Fluent Icons"),
    }
}

unsafe fn txt(
    hdc: *mut std::ffi::c_void,
    r: &R,
    s: &str,
    c: u32,
    f: *mut std::ffi::c_void,
    center: bool,
) {
    let previous_font = SelectObject(hdc, f);
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, c);
    let mut rc = r.win();
    let t: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let flags = if center { DT_CENTER } else { DT_LEFT };
    DrawTextW(hdc, t.as_ptr(), -1, &mut rc, flags | DT_SINGLELINE | DT_VCENTER);
    SelectObject(hdc, previous_font);
}

unsafe fn field(
    hdc: *mut std::ffi::c_void,
    r: &R,
    text: &str,
    focused: bool,
    fnt: *mut std::ffi::c_void,
    c: &Palette,
    placeholder: &str,
) {
    rcard(hdc, r, c.field_bg, if focused { c.accent } else { c.field_edge }, 4);
    let inner = R { x: r.x + 12, y: r.y, w: r.w - 24, h: r.h };
    if text.is_empty() {
        txt(hdc, &inner, placeholder, c.text3, fnt, false);
    } else {
        txt(hdc, &inner, text, c.text1, fnt, false);
    }
}

unsafe fn checkbox(
    hdc: *mut std::ffi::c_void,
    r: &R,
    checked: bool,
    hover: bool,
    pressed: bool,
    c: &Palette,
    icons: *mut std::ffi::c_void,
) {
    if checked {
        // 选中：accent 填充（hover 提亮，press 压暗）
        let bg = if pressed {
            c.accent_press
        } else if hover {
            c.accent_hover
        } else {
            c.accent
        };
        rrect(hdc, r, bg, 4);
        txt(hdc, r, "\u{E73E}", rgb(255, 255, 255), icons, true);
    } else {
        // 未选中：WinUI CheckBoxCheckBackgroundStrokeUnchecked = #8A8A8A
        let (edge, fill) = if pressed {
            (rgb(90, 90, 90), rgb(240, 240, 240))
        } else if hover {
            (rgb(118, 118, 118), rgb(245, 245, 245))
        } else {
            (rgb(138, 138, 138), c.card)
        };
        rcard(hdc, r, fill, edge, 4);
    }
}

pub struct Palette {
    pub window: u32,
    pub card: u32,
    pub card_edge: u32,
    pub text1: u32,
    pub text2: u32,
    pub text3: u32,
    pub field_bg: u32,
    pub field_edge: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_press: u32,
    pub divider: u32,
    pub ok: u32,
    pub danger: u32,
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            window: rgb(32, 32, 32),
            card: rgb(43, 43, 43),
            card_edge: rgb(58, 58, 58),
            text1: rgb(255, 255, 255),
            text2: rgb(200, 200, 200),
            text3: rgb(150, 150, 150),
            field_bg: rgb(50, 50, 50),
            field_edge: rgb(70, 70, 70),
            accent: rgb(96, 165, 250),
            accent_hover: rgb(130, 185, 255),
            accent_press: rgb(60, 130, 220),
            divider: rgb(58, 58, 58),
            ok: rgb(108, 203, 95),
            danger: rgb(255, 99, 71),
        }
    } else {
        Palette {
            window: rgb(243, 243, 243),
            card: rgb(255, 255, 255),
            card_edge: rgb(229, 229, 229),
            text1: rgb(26, 26, 26),
            text2: rgb(92, 92, 92),
            text3: rgb(138, 138, 138),
            field_bg: rgb(251, 251, 251),
            field_edge: rgb(214, 214, 214),
            accent: rgb(0, 95, 184),
            accent_hover: rgb(26, 111, 196),
            accent_press: rgb(11, 79, 148),
            divider: rgb(235, 235, 235),
            ok: rgb(15, 123, 15),
            danger: rgb(196, 43, 28),
        }
    }
}

pub unsafe fn paint(
    hwnd: HWND,
    hdc: *mut std::ffi::c_void,
    st: &Login,
    cfg: &crate::cfg::Config,
    status: &str,
    connected: bool,
    dark: bool,
    scale: f32,
    fonts: &Fonts,
    version: &str,
    busy: bool,
    disconnect_available: bool,
) {
    // layout 返回 DIP；GDI 需要物理像素，所以这里转一次
    let l = layout(hwnd, scale).scaled(scale);
    let c = palette(dark);
    let s = |v: i32| (v as f32 * scale).round() as i32;

    {
        let mut cr = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut cr);
        rect_fill(hdc, &R { x: 0, y: 0, w: cr.right, h: cr.bottom }, c.window);
    }

    rect_fill(hdc, &l.tb_icon, c.accent);
    txt(hdc, &l.tb_title, &cfg.app.title, c.text3, fonts.caption, false);
    // 标题栏三键：矢量自绘（不依赖图标字体）
    {
        use windows_sys::Win32::Graphics::Gdi::{CreatePen, LineTo, MoveToEx, SelectObject as Sel};
        let hover_bg = |r: &R, is_close: bool| {
            let c = if is_close { rgb(196, 43, 28) } else if dark { rgb(58, 58, 58) } else { rgb(232, 232, 232) };
            rect_fill(hdc, r, c);
        };
        let fg = |hov: bool, close: bool| {
            if hov && close { rgb(255, 255, 255) } else { c.text2 }
        };

        // 最小化：一条横线
        if st.hover == Hit::Min { hover_bg(&l.tb_min, false); }
        {
            let col = fg(st.hover == Hit::Min, false);
            let pen = CreatePen(0, 1, col);
            let op = Sel(hdc, pen);
            let cx = l.tb_min.x + l.tb_min.w / 2;
            let cy = l.tb_min.y + l.tb_min.h / 2;
            MoveToEx(hdc, cx - s(6), cy, std::ptr::null_mut());
            LineTo(hdc, cx + s(6) + 1, cy);
            Sel(hdc, op);
            DeleteObject(pen);
        }

        // 最大化：方框
        if st.hover == Hit::Max { hover_bg(&l.tb_max, false); }
        {
            let col = fg(st.hover == Hit::Max, false);
            let pen = CreatePen(0, 1, col);
            let op = Sel(hdc, pen);
            let o = 6;
            let cx = l.tb_max.x + l.tb_max.w / 2;
            let cy = l.tb_max.y + l.tb_max.h / 2;
            let r2 = R { x: cx - s(o), y: cy - s(o), w: s(o * 2), h: s(o * 2) };
            // 四边
            MoveToEx(hdc, r2.x, r2.y, std::ptr::null_mut());
            LineTo(hdc, r2.x + r2.w, r2.y);
            LineTo(hdc, r2.x + r2.w, r2.y + r2.h);
            LineTo(hdc, r2.x, r2.y + r2.h);
            LineTo(hdc, r2.x, r2.y);
            Sel(hdc, op);
            DeleteObject(pen);
        }

        // 关闭：叉
        if st.hover == Hit::Close { hover_bg(&l.tb_close, true); }
        {
            let col = fg(st.hover == Hit::Close, true);
            let pen = CreatePen(0, 1, col);
            let op = Sel(hdc, pen);
            let cx = l.tb_close.x + l.tb_close.w / 2;
            let cy = l.tb_close.y + l.tb_close.h / 2;
            let d = s(6);
            MoveToEx(hdc, cx - d, cy - d, std::ptr::null_mut());
            LineTo(hdc, cx + d, cy + d);
            MoveToEx(hdc, cx + d, cy - d, std::ptr::null_mut());
            LineTo(hdc, cx - d, cy + d);
            Sel(hdc, op);
            DeleteObject(pen);
        }
    }

    // 柔和投影：两层逐渐变淡的圆角矩形
    if !dark {
        let sh1 = R { x: l.card.x + 1, y: l.card.y + 2, w: l.card.w - 2, h: l.card.h };
        rrect(hdc, &sh1, rgb(238, 238, 240), 9);
        let sh2 = R { x: l.card.x + 2, y: l.card.y + 4, w: l.card.w - 4, h: l.card.h };
        rrect(hdc, &sh2, rgb(244, 244, 246), 10);
    }
    rcard(hdc, &l.card, c.card, c.card_edge, 8);

    txt(hdc, &l.title, "连接校园网", c.text1, fonts.title, false);
    let dhcp = cfg.app.mode == "dhcp";
    for (r, label, on) in [
        (&l.mode_pppoe, "PPPoE 有线", !dhcp),
        (&l.mode_dhcp, "DHCP 无线", dhcp),
    ] {
        if on {
            rrect(hdc, r, c.accent, 4);
        } else {
            rcard(hdc, r, c.card, c.field_edge, 4);
        }
        txt(hdc, r, label, if on { rgb(255, 255, 255) } else { c.text1 }, fonts.body, true);
    }

    let lab = |r: &R, t: &str| {
        let lr = R { x: r.x, y: r.y - s(18), w: r.w, h: s(14) };
        txt(hdc, &lr, t, c.text2, fonts.caption, false);
    };
    lab(&l.account, "账号");
    lab(&l.role, "身份");
    lab(&l.password, "密码");

    field(hdc, &l.account, &st.account, st.focus == Focus::Account, fonts.body, &c, "学号 / 工号");
    let masked = if st.pwd_shown {
        st.password.clone()
    } else {
        "●".repeat(st.password.chars().count())
    };
    field(hdc, &l.password, &masked, st.focus == Focus::Password, fonts.body, &c, "密码");

    let roles = ["学生", "教职工", "科院学生", "其他用户"];
    field(hdc, &l.role, roles[st.role.min(3)], false, fonts.body, &c, "");
    txt(
        hdc,
        &R { x: l.role.x + l.role.w - s(30), y: l.role.y, w: s(22), h: l.role.h },
        "\u{E70D}",
        c.text3,
        fonts.icon_small,
        true,
    );

    let eye_glyph = if st.pwd_shown { "\u{ED1A}" } else { "\u{E7B3}" };
    txt(
        hdc,
        &l.eye,
        eye_glyph,
        if st.hover == Hit::Eye { c.accent } else { c.text3 },
        fonts.icon,
        true,
    );

    let cb = |r: &R, label: &str, on: bool, h: Hit| {
        checkbox(
            hdc,
            r,
            on,
            st.hover == h,
            st.pressed == h,
            &c,
            fonts.icon_small,
        );
        let end = if r.x < l.auto.x { l.auto.x - s(24) } else { l.password.x + l.password.w };
        let lr = R { x: r.x + s(32), y: r.y - s(2), w: (end-r.x-s(32)).max(0), h: r.h + s(4) };
        txt(hdc, &lr, label, c.text1, fonts.body, false);
    };
    cb(&l.remember, "记住密码", st.remember, Hit::Remember);
    cb(&l.auto, "自动登录", st.auto, Hit::Auto);
    cb(&l.boot, "开机自启动", st.boot, Hit::Boot);
    cb(&l.silent, "静默启动", st.silent, Hit::Silent);
    cb(&l.keep, "退出后台保持连接", st.keep_alive, Hit::Keep);
    cb(&l.reconnect, "断线自动重连", st.auto_reconnect, Hit::Reconnect);
    cb(&l.tray, "退出隐藏到托盘", st.tray, Hit::Tray);
    cb(&l.exit_after_connect, "连接后退出应用并保持连接", st.exit_after_connect, Hit::ExitAfterConnect);

    let disabled = busy;
    let bcol = if disabled {
        if dark { rgb(70, 70, 74) } else { rgb(199, 199, 199) }
    } else if st.pressed == Hit::Login {
        c.accent_press
    } else if st.hover == Hit::Login {
        c.accent_hover
    } else {
        c.accent
    };
    rrect(hdc, &l.login, bcol, 4);
    let down = if st.pressed == Hit::Login { s(1) } else { 0 };
    let lt = R { x: l.login.x, y: l.login.y + down, w: l.login.w, h: l.login.h };
    txt(hdc, &lt, if disconnect_available { "断开" } else { "登录" }, rgb(255, 255, 255), fonts.label, true);

    let dot = R { x: l.status.x, y: l.status.y + s(7), w: s(6), h: s(6) };
    let save_failed = status.starts_with("保存失败");
    let dot_c = if save_failed {
        c.danger
    } else if busy {
        c.accent
    } else if connected {
        c.ok
    } else {
        rgb(160, 160, 160)
    };
    rrect(hdc, &dot, dot_c, 3);
    txt(
        hdc,
        &R { x: l.status.x + s(16), y: l.status.y, w: l.status.w - s(16), h: l.status.h },
        status,
        if save_failed { c.danger } else if connected { c.ok } else { c.text2 },
        fonts.caption,
        false,
    );

    let foot_btn = |r: &R, glyph: &str, label: &str, hov: bool| {
        if hov {
            rrect(hdc, r, if dark { rgb(50, 50, 50) } else { rgb(237, 237, 237) }, 4);
        }
        txt(hdc, &R { x: r.x + s(10), y: r.y, w: s(16), h: r.h }, glyph, c.text2, fonts.icon_small, true);
        txt(hdc, &R { x: r.x + s(30), y: r.y, w: r.w - s(32), h: r.h }, label, c.text2, fonts.caption, false);
    };
    foot_btn(&l.foot_adv, "\u{E713}", "高级设置", st.hover == Hit::Adv);
    foot_btn(&l.foot_log, "\u{E9D9}", "查看日志", st.hover == Hit::Log);
    txt(hdc, &l.ver, version, c.text3, fonts.caption, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_hit_at_skips_hidden_login_inputs_while_keeping_mode_tabs() {
        let l = layout_dip(560, 620);
        for r in [l.account, l.role, l.password, l.eye, l.remember, l.auto] {
            let x = r.x + r.w / 2;
            let y = r.y + r.h / 2;
            assert_eq!(hit_at(&l, 1.0, x, y, false, true, true), Hit::None);
        }
        assert_eq!(hit_at(&l, 1.0, l.mode_pppoe.x + l.mode_pppoe.w / 2, l.mode_pppoe.y + l.mode_pppoe.h / 2, false, false, true), Hit::ModePppoe);
        assert_eq!(hit_at(&l, 1.0, l.mode_dhcp.x + l.mode_dhcp.w / 2, l.mode_dhcp.y + l.mode_dhcp.h / 2, false, false, true), Hit::ModeDhcp);
        assert_eq!(hit_at(&l, 1.0, l.login.x + l.login.w / 2, l.login.y + l.login.h / 2, false, false, true), Hit::Login);
        assert_eq!(hit_at(&l, 1.0, l.portal.x + l.portal.w / 2, l.portal.y + l.portal.h / 2, false, false, true), Hit::Portal);
    }
}
