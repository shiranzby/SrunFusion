// 登录页 D2D 渲染（方案 B）：复用 login::{layout, palette, Login, Hit, Focus}
//
// 与 GDI 版输出对齐；坐标仍用逻辑像素，绘制前乘 scale 得到物理像素。

use crate::gfx::Gfx;
use crate::login::{self, Focus, Hit, Login, R};

const UI: &str = "Segoe UI Variable Text";
const ICON: &str = "Segoe Fluent Icons";
pub(crate) const CONNECTED_ROW_HEIGHT: i32 = 62;

pub(crate) fn connected_columns(l: &login::Layout, right_width: f32) -> (R, R) {
    let edge = l.password.x + l.password.w;
    let x = (edge - right_width.ceil() as i32 - 2).min(l.role.x - 20).max(l.account.x + 6);
    (R { x: l.account.x, y: l.account.y + 17, w: x - l.account.x - 6, h: 24 },
     R { x, y: l.account.y + 17, w: edge - x, h: 24 })
}

/// 几何已是 DIP 口径（layout/geom 返回 DIP），缩放交给 D2D 的 target dpi。
/// 历史 BUG：此处曾再乘一次 scale，导致内容被放大 1.5625 倍、右/下溢出。
fn sc(v: i32, _scale: f32) -> f32 {
    v as f32
}

/// 日志头只使用一个状态区域；空间不足时先收敛说明，再保留行范围。
fn log_status_text(
    total: usize,
    start: usize,
    end: usize,
    scroll: usize,
    width: f32,
    mut measure: impl FnMut(&str) -> f32,
) -> String {
    let first = if total == 0 { 0 } else { start + 1 };
    let candidates = if scroll > 0 {
        vec![
            format!("最近 {total} 行 · 显示 {first}–{end} · 回看 {scroll} 行（滚轮回到最新）"),
            format!("{first}–{end} / {total} 行 · 回看 {scroll} 行"),
            format!("{first}–{end} / {total} 行"),
        ]
    } else {
        vec![format!("最近 {total} 行"), format!("{total} 行")]
    };
    for candidate in &candidates {
        if measure(candidate) <= width.max(0.0) {
            return candidate.clone();
        }
    }
    let mut text = candidates.last().cloned().unwrap_or_default();
    while !text.is_empty() && measure(&format!("{text}…")) > width.max(0.0) {
        text.pop();
    }
    if text.is_empty() { String::new() } else { format!("{text}…") }
}

#[cfg(test)]
mod log_header_tests {
    use super::log_status_text;

    #[test]
    fn scrolled_status_retains_total_and_position_in_one_text() {
        let text = log_status_text(200, 120, 140, 60, 500.0, |s| s.chars().count() as f32 * 7.0);
        assert!(text.contains("200"));
        assert!(text.contains("121–140"));
        assert!(text.contains("回看 60 行"));
    }

    #[test]
    fn narrow_header_fits_without_overlapping_title() {
        for width in [0.0f32, 20.0, 80.0, 160.0, 300.0] {
            let text = log_status_text(usize::MAX, 100, 120, 70, width, |s| s.chars().count() as f32 * 7.0);
            assert!(text.chars().count() as f32 * 7.0 <= width);
        }
        assert_eq!(log_status_text(0, 0, 0, 0, 200.0, |s| s.chars().count() as f32 * 7.0), "最近 0 行");
    }
}

/// 圆角卡片 + 1px 描边
fn card(g: &Gfx, r: &R, fill: u32, edge: u32, rad: i32, scale: f32, alpha: f32) {
    g.fill_round(
        sc(r.x, scale),
        sc(r.y, scale),
        sc(r.w, scale),
        sc(r.h, scale),
        sc(rad, scale),
        fill,
        alpha,
    );
    g.stroke_round(
        sc(r.x, scale),
        sc(r.y, scale),
        sc(r.w, scale),
        sc(r.h, scale),
        sc(rad, scale),
        edge,
        1.0,
        1.0,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn paint(
    g: &mut Gfx,
    hwnd: windows_sys::Win32::Foundation::HWND,
    st: &Login,
    cfg: &crate::cfg::Config,
    status: &str,
    connected: bool,
    dark: bool,
    scale: f32,
    _version: &str,
    busy: bool,
    disconnect_available: bool,
) {
    paint_scrolled(g,hwnd,st,cfg,status,connected,dark,scale,_version,busy,disconnect_available,0);
}

#[allow(clippy::too_many_arguments)]
pub fn paint_scrolled(g:&mut Gfx,hwnd:windows_sys::Win32::Foundation::HWND,st:&Login,cfg:&crate::cfg::Config,status:&str,connected:bool,dark:bool,scale:f32,_version:&str,busy:bool,disconnect_available:bool,scroll:i32){
    let l = login::layout(hwnd, scale);
    let mut viewport_rc=windows_sys::Win32::Foundation::RECT::default();unsafe{windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd,&mut viewport_rc)};
    let view=crate::viewport::Viewport::new((viewport_rc.right as f32/scale).round()as i32,(viewport_rc.bottom as f32/scale).round()as i32,crate::fusion_view::Page::Campus,scroll);
    let geo = |r: &R| (sc(r.x, scale), sc(r.y, scale), sc(r.w, scale), sc(r.h, scale));

    // 客户区尺寸（DIP）
    let (win_w, win_h) = {
        let mut r: windows_sys::Win32::Foundation::RECT = unsafe { std::mem::zeroed() };
        unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut r) };
        (r.right as f32 / scale, r.bottom as f32 / scale)
    };
    crate::render_surface::background(g,win_w,win_h,l.card,&cfg.appearance,dark);
    let c = crate::render_surface::control_palette(g,dark);
    let card_alpha=crate::render_surface::opacity(&cfg.appearance);
    let field_alpha=crate::render_surface::field_opacity(g,&cfg.appearance);
    let shell = crate::render_surface::text_palette(g,dark);
    let panel = crate::render_surface::panel_text_palette(g,&cfg.appearance,dark);

    // 标题栏与右上角三键（统一与高级设置一致）
    let chrome = crate::login::ChromeLayout {
        icon: l.tb_icon,
        title: l.tb_title,
        min: l.tb_min,
        max: l.tb_max,
        close: l.tb_close,
    };
    let cap_hover = match st.hover {
        Hit::Min => Some(0),
        Hit::Max => Some(1),
        Hit::Close => Some(2),
        _ => None,
    };
    crate::render_surface::paint_chrome(g, &chrome, &cfg.app.title, cap_hover, dark);

    if view.limit()>0{let body=view.body();g.push_clip(body.x as f32,body.y as f32,body.w as f32,body.h as f32);g.translate_y(-view.scroll as f32);}
    crate::render_surface::card(g,l.card,&cfg.appearance,dark);

    g.text(UI,"连接校园网",(l.card.x+24)as f32,login::PAGE_HEADING_Y as f32,(l.card.w-48)as f32,34.0,22.0,600,panel.text1,1.0,false);
    // Keep the connection method selector in the card, directly below the
    // shared page heading. Its hit rectangles come from login::layout.
    let dhcp = cfg.app.mode == "dhcp";
    for (r, label, on) in [
        (&l.mode_pppoe, "PPPoE 有线", !dhcp),
        (&l.mode_dhcp, "DHCP 无线", dhcp),
    ] {
        let (x, y, w, h) = geo(r);
        if on {
            g.fill_round(x, y, w, h, sc(4, scale), c.accent, 1.0);
        } else {
            card(g, r, c.card, c.field_edge, 4, scale, 1.0);
        }
        let col = if on { 0x00FF_FFFF } else { c.text1 };
        g.text(UI, label, x, y, w, h, 12.0, 400, col, 1.0, true);
    }
    // 标签
    let label = |g: &mut Gfx, r: &R, t: &str| {
        let lr = R { x: r.x, y: r.y - 18, w: r.w, h: 14 };
        let (x, y, w, h) = geo(&lr);
        g.text(UI, t, x, y, w, h, 12.0, 400, panel.text2, 1.0, false);
    };
    if !connected {
        label(g, &l.account, "账号");
        label(g, &l.role, "身份");
        label(g, &l.password, "密码");
    }

    // 输入框
    let field = |g: &mut Gfx, r: &R, text: &str, focused: bool, placeholder: &str| {
        let edge = if focused { c.accent } else { c.field_edge };
        card(g, r, c.field_bg, edge, 4, scale, field_alpha);
        let inner = R { x: r.x + 12, y: r.y, w: r.w - 24, h: r.h };
        let (x, y, w, h) = geo(&inner);
        let (t, col) = if text.is_empty() {
            (placeholder, c.text3)
        } else {
            (text, c.text1)
        };
        g.text(UI, t, x, y, w, h, 14.0, 400, col, 1.0, false);
    };
    if !connected {
    let masked = if st.pwd_shown {
        st.password.clone()
    } else {
        "●".repeat(st.password.chars().count())
    };
    // 固定 viewport 内绘制文字和选区；横移后仍在同一矩形裁剪。
    for (r, focus, text, placeholder) in [
        (&l.account, Focus::Account, st.account.as_str(), "学号 / 工号"),
        (&l.password, Focus::Password, masked.as_str(), "密码"),
    ] {
        let focused = st.focus == focus;
        card(g, r, c.field_bg, if focused { c.accent } else { c.field_edge }, 4, scale, field_alpha);
        let right_pad = if focus == Focus::Password { 40 } else { 12 };
        let view_w = (r.w - 12 - right_pad).max(2) as f32;
        let editor = st.editor_for(focus).expect("input editor");
        let caret_prefix: String = text.chars().take(editor.caret).collect();
        let caret_px = g.measure(UI, &caret_prefix, 14.0, 400);
        let full_width = g.measure(UI, text, 14.0, 400);
        let scroll_x = crate::text_edit::visible_scroll(editor.scroll_x, caret_px, full_width, view_w);
        let x = r.x as f32 + 12.0;
        g.push_clip(x, r.y as f32 + 2.0, view_w, (r.h - 4) as f32);
        if focused {
            if let Some((a, b)) = editor.selection() {
                let before: String = text.chars().take(a).collect();
                let selected: String = text.chars().skip(a).take(b - a).collect();
                let sx = x + g.measure(UI, &before, 14.0, 400) - scroll_x;
                let sw = g.measure(UI, &selected, 14.0, 400);
                g.fill_rect(sx, r.y as f32 + 5.0, sw, (r.h - 10) as f32, 0x00D5D5D5, if dark { 0.30 } else { 0.65 });
            }
        }
        let (shown, col) = if text.is_empty() { (placeholder, c.text3) } else { (text, c.text1) };
        g.text(UI, shown, x - scroll_x, r.y as f32, view_w + scroll_x, r.h as f32, 14.0, 400, col, 1.0, false);
        if focused && st.caret_on {
            g.fill_rect(x + caret_px - scroll_x, r.y as f32 + 7.0, 1.2, (r.h - 14) as f32, c.text1, 1.0);
        }
        g.pop_clip();
    }

    let roles = ["学生", "教职工", "科院学生", "其他用户"];
    field(g, &l.role, roles[st.role.min(3)], false, "");
    let (x, y, w, h) = geo(&R { x: l.role.x + l.role.w - 30, y: l.role.y, w: 22, h: l.role.h });
    g.text_face(ICON, "\u{E70D}", x, y, w, h, 10.0, 400, c.text3, 1.0, true);

    // 眼睛
    let (x, y, w, h) = geo(&l.eye);
    // 图标反映**当前状态**（而不是"点击后会发生什么"）：
    //   密码隐藏 → 斜杠眼；密码明文 → 眼睛。用户明确要求这个语义。
    let glyph = if st.pwd_shown { "\u{E7B3}" } else { "\u{ED1A}" };
    let col = if st.hover == Hit::Eye { c.accent } else { c.text3 };
    g.text_face(ICON, glyph, x, y, w, h, 14.0, 400, col, 1.0, true);

    // 复选框
    let cb = |g: &mut Gfx, r: &R, label: &str, on: bool, hit: Hit| {
        let hov = st.hover == hit;
        let pre = st.pressed == hit;
        if on {
            let bg = if pre {
                c.accent_press
            } else if hov {
                c.accent_hover
            } else {
                c.accent
            };
            g.fill_round(sc(r.x, scale), sc(r.y, scale), sc(r.w, scale), sc(r.h, scale), sc(4, scale), bg, 1.0);
            g.text_face(
                ICON,
                "\u{E73E}",
                sc(r.x, scale),
                sc(r.y, scale),
                sc(r.w, scale),
                sc(r.h, scale),
                10.0,
                400,
                0x00FF_FFFF,
                1.0,
                true,
            );
        } else {
            let (edge, fill) = if pre {
                (0x005A5A5A, 0x00F0F0F0)
            } else if hov {
                (0x00767676, 0x00F5F5F5)
            } else {
                (0x008A8A8A, c.card)
            };
            card(g, r, fill, edge, 4, scale, card_alpha);
        }
        let column_right = if r.x < l.role.x { l.role.x - 24 } else { l.card.x + l.card.w - 24 };
        let lr = R { x: r.x + 32, y: r.y - 2, w: (column_right - r.x - 32).max(0), h: r.h + 4 };
        let (x, y, w, h) = geo(&lr);
        g.text(UI, label, x, y, w, h, 14.0, 400, panel.text1, 1.0, false);
    };
    cb(g, &l.remember, "记住密码", st.remember, Hit::Remember);
    cb(g, &l.auto, "自动连接", st.auto, Hit::Auto);

    // 身份下拉列表（展开时覆盖在下方内容之上）
    if st.role_open {
        let roles = ["学生", "教职工", "科院学生", "其他用户"];
        // 先画一层阴影感的底板，避免和下面控件糊在一起
        let r0 = l.role_list[0];
        let r3 = l.role_list[3];
        card(
            g,
            &R { x: r0.x - 1, y: r0.y - 1, w: r0.w + 2, h: (r3.y + r3.h) - r0.y + 2 },
            c.field_bg,
            c.field_edge,
            6,
            scale,
            1.0,
        );
        for (i, r) in l.role_list.iter().enumerate() {
            let (x, y, w, h) = geo(r);
            if i==st.role_choice{g.fill_round(x+2.0,y+2.0,w-4.0,h-4.0,3.0,c.accent,0.10);}
            if i == st.role {
                g.text(UI, roles[i], x + 12.0, y, w - 12.0, h, 14.0, 600, c.accent, 1.0, false);
            } else {
                let hov = st.hover
                    == match i {
                        0 => Hit::Role0,
                        1 => Hit::Role1,
                        2 => Hit::Role2,
                        _ => Hit::Role3,
                    };
                let col = if hov { c.accent_hover } else { c.text1 };
                g.text(UI, roles[i], x + 12.0, y, w - 12.0, h, 14.0, 400, col, 1.0, false);
            }
        }
    }
    } else {
        // ── 连接后：监控面板（替代输入控件）──
        let v4 = if st.ipv4.is_empty() { "—" } else { st.ipv4.as_str() };
        let v6 = if st.ipv6.is_empty() { "—" } else { st.ipv6.as_str() };
        let dur = crate::netstat::human_dur(st.up_secs);
        let used = format!(
            "↓ {}  ↑ {}",
            crate::netstat::human(st.used_rx as f64),
            crate::netstat::human(st.used_tx as f64)
        );
        let down = format!("{}/s", crate::netstat::human(st.rx_bps));
        let up = format!("{}/s", crate::netstat::human(st.tx_bps));
        // 右列按最宽实际数值整体左移，IPv6 保持原字号、完整单行。
        let required = [v6, used.as_str(), up.as_str()].into_iter()
            .map(|value| g.measure(UI, value, 16.0, 600)).fold(0.0f32, f32::max);
        let (left, right) = connected_columns(&l, required);
        for (r, row, label, value, color) in [
            (left, 0, "IPv4 地址", v4, panel.text1), (right, 0, "IPv6 地址", v6, panel.text1),
            (left, 1, "在线时长", dur.as_str(), panel.text1), (right, 1, "本次流量", used.as_str(), panel.text1),
            (left, 2, "下行速度", down.as_str(), c.ok), (right, 2, "上行速度", up.as_str(), c.accent),
        ] {
            let y = r.y + row * CONNECTED_ROW_HEIGHT;
            g.text(UI, label, r.x as f32, (y - 17) as f32, r.w as f32, 15.0, 11.0, 400, panel.text3, 1.0, false);
            g.text(UI, value, r.x as f32, y as f32, r.w as f32, r.h as f32, 16.0, 600, color, 1.0, false);
        }
    }

    // 主按钮
    let bcol = if busy {
        if dark { 0x0046464A } else { 0x00C7C7C7 }
    } else if disconnect_available {
        // 已连接：主按钮是「断开」，用危险色
        if st.hover == Hit::Login {
            0x003A4AE0
        } else {
            0x002F40D0
        }
    } else if st.pressed == Hit::Login {
        c.accent_press
    } else if st.hover == Hit::Login {
        c.accent_hover
    } else {
        c.accent
    };
    g.fill_round(
        sc(l.login.x, scale),
        sc(l.login.y, scale),
        sc(l.login.w, scale),
        sc(l.login.h, scale),
        sc(4, scale),
        bcol,
        1.0,
    );
    let down = if st.pressed == Hit::Login { sc(1, scale) } else { 0.0 };
    let (x, y, w, h) = geo(&l.login);
    g.text(
        UI,
        if disconnect_available { "断开" } else { "连接" },
        x,
        y + down,
        w,
        h,
        14.0,
        600,
        0x00FF_FFFF,
        1.0,
        true,
    );

    // 状态
    let dot = R { x: l.status.x, y: l.status.y + 7, w: 6, h: 6 };
    let (x, y, w, h) = geo(&dot);
    let save_failed = status.starts_with("保存失败");
    let dc = if save_failed {
        c.danger
    } else if busy {
        c.accent
    } else if connected && matches!(status,"已连接"|"认证成功") {
        c.ok
    } else {
        0x00A0A0A0
    };
    g.fill_round(x, y, w, h, w / 2.0, dc, 1.0);
    // 状态文本左侧留给状态灯，右侧留给常驻的导航链接
    // 会话仍存在时也必须显示下线失败、DNS未应用和探测未知等当前结果。
    let sr = R { x: l.status.x + 16, y: l.status.y, w: l.status.w - 16 - 168, h: l.status.h };
    let (x, y, w, h) = geo(&sr);
    let (txt, col) = if save_failed {
        (status.to_string(), c.danger)
    } else if busy {
        (status.to_string(), c.accent)
    } else if connected && matches!(status,"已连接"|"认证成功") {
        ("已连接".to_string(), c.ok)
    } else {
        (status.to_string(), panel.text2)
    };
    g.text(UI, &txt, x, y, w, h, 12.0, 400, col, 1.0, false);

    // 数字资源导航 ↗（常驻，不依赖连接状态）
    {
        let name = if cfg.app.portal_name.trim().is_empty() {
            "数字资源导航"
        } else {
            cfg.app.portal_name.as_str()
        };
        let label = name.to_string();
        let (px, py, pw, ph) = geo(&l.portal);
        let pc = if st.hover == Hit::Portal { c.accent_hover } else { c.accent };
        // 真正右对齐：先量宽，再按右边缘定位（text 的 center 参数是"居中"而非"右对齐"）
        let tw = g.measure(UI, &label, 12.0, 400);
        let tx = (px + pw - tw).max(px);
        g.text(UI, &label, tx, py, tw + 2.0, ph, 12.0, 400, pc, 1.0, false);
    }

    if view.limit()>0{g.translate_y(0.0);g.pop_clip();}
    // 内置日志浮层（放在最上层，遮住表单）
    if st.show_log {
        let (ww, wh) = {
            let mut r: windows_sys::Win32::Foundation::RECT = unsafe { std::mem::zeroed() };
            unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut r) };
            (r.right as f32 / scale, r.bottom as f32 / scale)
        };
        g.scrim(ww, wh, 0.45);
        let (px, py, pw, ph) = geo(&l.log_panel);
        card(g, &l.log_panel, c.card, c.card_edge, 8, scale, 0.99);
        // 内容区：等宽感的小字号，逐行
        let line_h = 15.0;
        let top = py + 40.0;
        let bottom = py + ph - 48.0;
        let max_lines = (((bottom - top) / line_h).floor().max(1.0)) as usize;
        // 滚动：log_scroll 表示从末尾往前翻多少行
        let lsc = st.log_scroll.min(st.log_lines.len().saturating_sub(max_lines));
        let end = st.log_lines.len().saturating_sub(lsc);
        let start = end.saturating_sub(max_lines);
        // 标题与状态共用一个几何预算，不再把两段状态画在同一行的相邻窄框。
        let title_w = 80.0f32.min((pw - 32.0).max(0.0) * 0.4);
        let state_x = px + 16.0 + title_w + 12.0;
        let state_w = (px + pw - 16.0 - state_x).max(0.0);
        g.text(UI, "运行日志", px + 16.0, py + 10.0, title_w, 22.0, 13.0, 600, c.text1, 1.0, false);
        let state = log_status_text(st.log_lines.len(), start, end, lsc, state_w,
            |text| g.measure(UI, text, 11.0, 400));
        let state_width = g.measure(UI, &state, 11.0, 400).min(state_w);
        g.text(UI, &state, state_x + state_w - state_width, py + 12.0, state_width, 18.0,
            11.0, 400, if lsc > 0 { c.accent } else { c.text3 }, 1.0, false);
        for (i, ln) in st.log_lines[start..end].iter().enumerate() {
            let y = top + i as f32 * line_h;
            let col = if ln.contains("PANIC") || ln.contains("[E]") {
                c.danger
            } else {
                c.text2
            };
            g.text(UI, ln, px + 16.0, y, pw - 32.0, line_h, 11.0, 400, col, 1.0, false);
        }

        // 关闭按钮
        let (cx, cy, cw2, chh) = geo(&l.log_close);
        let hovc = st.hover == Hit::LogClose;
        g.fill_round(cx, cy, cw2, chh, sc(4, scale), if hovc { c.accent_hover } else { c.accent }, 1.0);
        g.text(UI, "关闭", cx, cy, cw2, chh, 12.0, 600, 0x00FF_FFFF, 1.0, true);
    }

    // The shared fusion shell owns navigation and footer for every page.
}
