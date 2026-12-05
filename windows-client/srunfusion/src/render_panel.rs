// 设置面板 D2D 渲染（方案 B），复用 panel_view::{geom, rows, ctl_rect, field_text, seg_sel, PAGES, Kind}

use crate::gfx::Gfx;
use crate::login::{palette, R};
use crate::panel_view::{self as pv, Kind};

const UI: &str = "Segoe UI Variable Text";

/// 几何已是 DIP 口径（layout/geom 返回 DIP），缩放交给 D2D 的 target dpi。
/// 历史 BUG：此处曾再乘一次 scale，导致内容被放大 1.5625 倍、右/下溢出。
fn sc(v: i32, _scale: f32) -> f32 {
    v as f32
}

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

pub fn paint(
    g: &mut Gfx,
    hwnd: windows_sys::Win32::Foundation::HWND,
    cfg: &crate::cfg::Config,
    panel: &pv::Panel,
    dark: bool,
    scale: f32,
    vpn_active: bool,
) {
    let geo = pv::geom_for_panel(hwnd, scale, panel);
    let (w, h) = {
        let mut r: windows_sys::Win32::Foundation::RECT = unsafe { std::mem::zeroed() };
        unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut r) };
        (r.right as f32 / scale, r.bottom as f32 / scale)
    };
    crate::render_surface::background(g,w,h,geo.card,&cfg.appearance,dark);
    let c = crate::render_surface::control_palette(g,dark);
    let ca=crate::render_surface::opacity(&cfg.appearance);
    let field_alpha=crate::render_surface::field_opacity(g,&cfg.appearance);
    let shell = crate::render_surface::text_palette(g,dark);
    let ink = crate::render_surface::panel_text_palette(g,&cfg.appearance,dark);

    // 标题栏与右上角三键（统一共用绘制逻辑）
    let chrome = crate::login::ChromeLayout {
        icon: geo.tb_icon,
        title: geo.tb_title,
        min: geo.tb_min,
        max: geo.tb_max,
        close: geo.tb_close,
    };
    let cap_hover = match panel.hover {
        pv::Field::PanelMin => Some(0),
        pv::Field::PanelMax => Some(1),
        pv::Field::PanelClose => Some(2),
        _ => None,
    };
    crate::render_surface::paint_chrome(g, &chrome, &cfg.app.title, cap_hover, dark);

    // 五组导航共用几何与命中区域。
    for (i,r) in geo.tabs.iter().enumerate() {
        let selected=i==panel.page;
        if selected {g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.accent,0.10);g.fill_rect(r.x as f32,r.y as f32,3.0,r.h as f32,c.accent,1.0);}
        let color=g.wallpaper_text().unwrap_or(if selected{c.accent}else{c.text1});
        g.text_face(crate::fusion_view::ICON,["\u{E80F}","\u{E917}","\u{E790}","\u{E774}","\u{E7E8}","\u{E946}"][i],(r.x+10)as f32,r.y as f32,22.0,r.h as f32,16.0,400,color,1.0,true);
        crate::fusion_view::text(g,pv::PAGES[i],R{x:r.x+40,y:r.y,w:r.w-44,h:r.h},14.0,selected,color);
    }
    crate::render_surface::card(g,geo.card,&cfg.appearance,dark);

    g.push_clip((geo.card.x+1)as f32,(geo.card.y+1)as f32,(geo.card.w-2)as f32,(geo.card.h-2)as f32);
    if panel.page==5 {
        crate::fusion_view::text(g,pv::ABOUT_VERSION,R{x:geo.card.x+24,y:geo.card.y+28,w:geo.card.w-48,h:36},24.0,true,ink.text1);
        crate::fusion_view::text(g,"作者",R{x:geo.card.x+24,y:geo.card.y+88,w:120,h:24},13.0,false,ink.text2);
        crate::fusion_view::text(g,pv::ABOUT_AUTHOR,R{x:geo.card.x+160,y:geo.card.y+84,w:geo.card.w-184,h:32},16.0,true,ink.text1);
        crate::fusion_view::text(g,"技术栈",R{x:geo.card.x+24,y:geo.card.y+128,w:120,h:24},13.0,false,ink.text2);
        crate::fusion_view::text(g,pv::ABOUT_STACK,R{x:geo.card.x+160,y:geo.card.y+124,w:geo.card.w-184,h:32},16.0,true,ink.text1);
        let link=pv::about_repo_rect(&geo);
        card(g,&link,c.card,c.field_edge,4,scale,ca);
        crate::fusion_view::text(g,"项目仓库",R{x:link.x+12,y:link.y+6,w:link.w-24,h:18},12.0,false,ink.text2);
        crate::fusion_view::text(g,pv::ABOUT_REPOSITORY,R{x:link.x+12,y:link.y+26,w:link.w-24,h:22},13.0,false,c.accent);
        crate::fusion_view::text(g,"开源协议",R{x:geo.card.x+24,y:link.y+link.h+20,w:120,h:24},13.0,false,ink.text2);
        crate::fusion_view::text(g,pv::ABOUT_LICENSE,R{x:geo.card.x+160,y:link.y+link.h+16,w:geo.card.w-184,h:32},14.0,false,ink.text1);
    }
    // 行
    for (i, (label, f, kind)) in pv::rows(panel.page).iter().enumerate() {
        let ly = pv::row_y(&geo,i);
        if let Some(title)=pv::section_heading(panel.page,i){
            crate::fusion_view::text(g,title,R{x:geo.card.x+20,y:ly-24,w:geo.card.w-40,h:24},14.0,true,ink.text1);
            let start=geo.card.x as f32+32.0+g.measure(UI,title,14.0,600);g.line(start,(ly-12)as f32,(geo.card.x+geo.card.w-20)as f32,(ly-12)as f32,c.card_edge,1.0);
        }
        if *kind!=Kind::Radio{g.text(
            UI,
            label,
            sc(geo.card.x + 20, scale),
            sc(ly, scale),
            sc(106, scale),
            sc(pv::ROW_H, scale),
            14.0,
            400,
            ink.text2,
            1.0,
            false,
        );}

        let r = pv::ctl_rect(&geo, scale, i);
        match kind {
            Kind::Pick => {
                let items = &panel.adapters;
                let vpn_source=*f==pv::Field::VpnSource;
                let cur = if vpn_source{cfg.vpn.source_iface.trim()}else{cfg.network.iface.trim()};
                // 这一行就叫「无线网卡」，与认证方式无关 —— 有线模式下也照样显示，
                // 否则用户切到 PPPoE 就看到一行"无需指定"，信息直接消失。
                let label = if cur.is_empty() || cur == "auto" {
                    if vpn_source{"自动 · 当前互联网出口".into()}else{
                    // 显示"自动"到底匹配了谁，避免用户不知道实际用了哪块网卡
                    match crate::netstat::auto_pick_from(items, &cfg.wifi.ssid) {
                        Some(a) => format!(
                            "自动 · {} · {} · {}",
                            a.name,
                            a.ssid.clone().unwrap_or_else(|| "未连接".into()),
                            a.ipv4
                        ),
                        None => "自动 · 未找到可用无线网卡".to_string(),
                    }
                    }
                } else {
                    items
                        .iter()
                        .find(|a| a.guid == cur)
                        .map(|a| format!("已指定 · {} · {}", a.name, a.ipv4))
                        .unwrap_or_else(|| cur.to_string())
                };
                card(g, &r, c.card, c.field_edge, 4, scale, field_alpha);
                g.text(
                    UI,
                    &label,
                    sc(r.x + 12, scale),
                    sc(r.y, scale),
                    sc(r.w - 44, scale),
                    sc(r.h, scale),
                    13.0,
                    400,
                    c.text1,
                    1.0,
                    false,
                );
                {
                    g.text(
                        UI,
                        "▾",
                        sc(r.x + r.w - 26, scale),
                        sc(r.y, scale),
                        sc(18, scale),
                        sc(r.h, scale),
                        11.0,
                        400,
                        c.text2,
                        1.0,
                        true,
                    );
                }

            }
            Kind::Seg2 | Kind::Seg3 | Kind::Seg4 => {
                let labels = seg_labels(*f);
                let n = labels.len().max(1);
                card(g, &r, c.card, c.field_edge, 4, scale, field_alpha);
                let sel = pv::seg_sel(cfg, *f);
                for k in 0..n {
                    let x0 = r.x + k as i32 * r.w / n as i32;
                    let x1 = r.x + (k as i32 + 1) * r.w / n as i32;
                    let seg = R { x: x0 + 2, y: r.y + 2, w: (x1 - x0 - 4).max(1), h: r.h - 4 };
                    if k == sel {
                        g.fill_round(
                            sc(seg.x, scale), sc(seg.y, scale), sc(seg.w, scale), sc(seg.h, scale),
                            sc(3, scale), c.accent, 1.0,
                        );
                    }
                    let col = if k == sel { 0x00FF_FFFF } else { c.text2 };
                    g.text(UI, labels[k], sc(seg.x, scale), sc(seg.y, scale), sc(seg.w, scale), sc(seg.h, scale), 12.0, 400, col, 1.0, true);
                }
            }
            Kind::Link=>crate::fusion_view::text(g,if *f==pv::Field::AboutRepo{pv::ABOUT_REPOSITORY}else{"VPN 重连设置"},r,14.0,false,c.accent),
            Kind::Radio=>{
                let on=pv::checked(cfg,*f);let disabled=*f==pv::Field::KeepAlive&&vpn_active;
                let color=if disabled{c.text3}else if on{c.accent}else{c.field_edge};
                g.stroke_round(r.x as f32,(r.y+3)as f32,20.0,20.0,10.0,color,1.0,1.5);
                if on{g.fill_round((r.x+5)as f32,(r.y+8)as f32,10.0,10.0,5.0,color,1.0);}
                crate::fusion_view::text(g,label,R{x:r.x+32,y:r.y,w:r.w-32,h:24},14.0,false,if disabled{c.text3}else{ink.text1});
                crate::fusion_view::text(g,pv::close_option_note(*f,vpn_active),R{x:r.x+32,y:r.y+24,w:r.w-32,h:20},12.0,false,ink.text3);
            }
            Kind::Check => {
                let on = pv::checked(cfg,*f);
                if matches!(panel.page,3|4){
                    g.fill_round(r.x as f32,(r.y+6)as f32,40.0,20.0,10.0,if on{c.accent}else{c.field_edge},1.0);
                    g.fill_round((r.x+if on{22}else{2})as f32,(r.y+8)as f32,16.0,16.0,8.0,if on{0xffffff}else{c.text2},1.0);
                    crate::fusion_view::text(g,if on{"已启用"}else{"已关闭"},R{x:r.x+50,y:r.y,w:r.w-50,h:r.h},14.0,false,ink.text1);
                    continue;
                }
                let boxr = R { x: r.x, y: r.y + 6, w: 20, h: 20 };
                if on {
                    g.fill_round(sc(boxr.x, scale), sc(boxr.y, scale), sc(20, scale), sc(20, scale), sc(4, scale), c.accent, 1.0);
                    g.text_face("Segoe Fluent Icons", "\u{E73E}", sc(boxr.x, scale), sc(boxr.y, scale), sc(20, scale), sc(20, scale), 10.0, 400, 0x00FF_FFFF, 1.0, true);
                } else {
                    card(g, &boxr, c.card, 0x008A8A8A, 4, scale, ca);
                }
                g.text(
                    UI,
                    if on { "已启用" } else { "已关闭" },
                    sc(r.x + 28, scale), sc(r.y, scale), sc(120, scale), sc(r.h, scale),
                    14.0, 400, ink.text1, 1.0, false,
                );
            }
            Kind::Text | Kind::Num => {
                let editing = panel.editing && panel.focus == *f;
                card(g, &r, c.field_bg, if editing { c.accent } else { c.field_edge }, 4, scale, field_alpha);
                let v = pv::field_text(cfg, *f, &panel.buf, editing);
                // Num 行两侧各留 28 DIP 给 ± 热区；值必须从热区之外起排，否则会被 "−" 压住
                let is_num = matches!(kind, Kind::Num);
                let pad_l = if is_num { 32 } else { 12 };
                let pad_r = if is_num { 32 } else { 12 };
                let view_w = (r.w - pad_l - pad_r) as f32;
                let scroll_x = if editing && !is_num {
                    let pre: String = v.chars().take(panel.caret).collect();
                    crate::text_edit::visible_scroll(
                        panel.scroll_x,
                        g.measure(UI, &pre, 14.0, 400),
                        g.measure(UI, &v, 14.0, 400),
                        view_w,
                    )
                } else {
                    0.0
                };
                if !is_num {
                    g.push_clip((r.x + pad_l) as f32, r.y as f32, view_w, r.h as f32);
                }
                // 空值且未编辑 ⇒ 画灰色占位提示（否则这一行看起来是"空白的"）
                let (shown, shown_c, shown_a) = if v.is_empty() && !editing {
                    let ph = pv::placeholder(*f);
                    if ph.is_empty() {
                        (v.as_str(), c.text1, 1.0)
                    } else {
                        (ph, c.text3, 1.0)
                    }
                } else {
                    (v.as_str(), c.text1, 1.0)
                };
                // 选区高亮（Ctrl+A / 拖动选择后可见）
                if !is_num && editing {
                    if let Some((a, b)) = pv::sel_range(panel.sel) {
                        let cs: Vec<char> = v.chars().collect();
                        let n = cs.len();
                        let pre: String = cs[..a.min(n)].iter().collect();
                        let mid: String = cs[a.min(n)..b.min(n)].iter().collect();
                        let x0 = r.x as f32 + pad_l as f32 + g.measure(UI, &pre, 14.0, 400) - scroll_x;
                        let wd = g.measure(UI, &mid, 14.0, 400);
                        g.fill_rect(
                            x0,
                            r.y as f32 + 6.0,
                            wd.max(2.0),
                            (r.h - 12) as f32,
                            c.accent,
                            0.28,
                        );
                    }
                }
                // 滑条行不画字段文本（数值由滑条右侧单独显示），否则会与轨道重叠
                if !is_num {
                    g.text(
                        UI, shown,
                        sc(r.x + pad_l, scale) - scroll_x, sc(r.y, scale), view_w + scroll_x, sc(r.h, scale),
                        14.0, 400, shown_c, shown_a, false,
                    );
                }
                if is_num {
                    // 该滑条当前是否"无处生效"，需要提示用户原因
                    let has_bg = cfg.appearance.bg_mode == "full" && !cfg.appearance.bg_image.is_empty();
                    let material = matches!(
                        cfg.appearance.style.as_str(),
                        "mica" | "mica_alt" | "acrylic"
                    );
                    let hint = match f {
                        pv::Field::BgBlur | pv::Field::SheetBlur if !has_bg => Some("需背景图"),
                        pv::Field::SheetAlpha if !material => Some("需材质风格"),
                        _ => None,
                    };
                    // 0..100 滑条：轨道 + 已选段 + 圆钮 + 右侧实际数值
                    let v = pv::slider_val(cfg, *f);
                    let tx = r.x as f32 + 10.0;
                    let tw = pv::slider_track_width(&r);
                    let th = 4.0;
                    let ty = r.y as f32 + r.h as f32 / 2.0 - th / 2.0;
                    g.fill_round(tx, ty, tw, th, 2.0, c.field_edge, 1.0);
                    let fw = (tw * (v / 100.0)).max(0.0);
                    if fw > 1.0 {
                        g.fill_round(tx, ty, fw, th, 2.0, c.accent, 1.0);
                    }
                    g.fill_round(tx + fw - 7.0, ty - 5.0, 14.0, 14.0, 7.0, c.accent, 1.0);
                    let label = match hint {
                        Some(h) => h.to_string(),
                        None => format!("{}", v.round() as i32),
                    };
                    g.text(
                        UI,
                        &label,
                        sc(r.x + r.w - 88, scale),
                        sc(r.y, scale),
                        sc(80, scale),
                        sc(r.h, scale),
                        11.0,
                        400,
                        if hint.is_some() { c.text3 } else { c.text1 },
                        1.0,
                        true,
                    );
                }
                // 编辑光标（面板里此前完全没有光标）
                if editing && panel.caret_on {
                    // 光标按当前插入点定位，而不是永远画在末尾
                    let pre: String = v.chars().take(panel.caret).collect();
                    let w = g.measure(UI, &pre, 14.0, 400);
                    let cx = r.x as f32 + pad_l as f32 + w - scroll_x;
                    g.fill_rect(cx, r.y as f32 + 7.0, 1.2, (r.h - 14) as f32, c.text1, 1.0);
                }
                if !is_num {
                    g.pop_clip();
                }
            }
            Kind::Btn => {
                let half = r.w / 2;
                let a = R { x: r.x, y: r.y, w: half - 4, h: r.h };
                let b = R { x: r.x + half + 4, y: r.y, w: half - 4, h: r.h };
                let (la, lb) = match f {
                    pv::Field::TimeSync => ("立即校时", "移除开机项"),
                    pv::Field::IconBtn => ("选择图标", "重置"),
                    pv::Field::BgBtn => ("选择背景", "重置"),
                    _ => ("选择", "重置"),
                };
                card(g, &a, c.card, c.field_edge, 4, scale, ca);
                g.text(UI, la, sc(a.x, scale), sc(a.y, scale), sc(a.w, scale), sc(a.h, scale), 14.0, 400, c.text1, 1.0, true);
                card(g, &b, c.card, c.field_edge, 4, scale, ca);
                g.text(UI, lb, sc(b.x, scale), sc(b.y, scale), sc(b.w, scale), sc(b.h, scale), 14.0, 400, c.text1, 1.0, true);
            }
        }
    }

    if matches!(panel.page,3|4){
        let (note,height)=if panel.page==3{("校园资源由学校下发；互联网使用当前网络。\n出口或分流设置修改后，重新连接生效。",64)}else{("VPN 连接期间，请隐藏到托盘保持连接。",32)};
        g.wrapped_text(UI,note,(geo.card.x+20)as f32,(pv::content_bottom(&geo)-height)as f32,(geo.card.w-40)as f32,(height-8)as f32,12.0,ink.text3,0.0);
    }
    g.pop_clip();
    if let Some((_,thumb))=pv::scroll_bar(&geo){g.fill_round((thumb.x+3)as f32,thumb.y as f32,3.0,thumb.h as f32,1.5,c.text3,0.7);}
    // 底部
    card(g, &geo.foot[0], c.card, c.field_edge, 4, scale, ca);
    g.text(UI, "恢复本页默认", sc(geo.foot[0].x, scale), sc(geo.foot[0].y, scale), sc(geo.foot[0].w, scale), sc(geo.foot[0].h, scale), 14.0, 400, c.text2, 1.0, true);
    g.fill_round(
        sc(geo.foot[1].x, scale), sc(geo.foot[1].y, scale),
        sc(geo.foot[1].w, scale), sc(geo.foot[1].h, scale),
        sc(4, scale), c.accent, 1.0,
    );
    g.text(UI, "保存设置", sc(geo.foot[1].x, scale), sc(geo.foot[1].y, scale), sc(geo.foot[1].w, scale), sc(geo.foot[1].h, scale), 14.0, 600, 0x00FF_FFFF, 1.0, true);
    if panel.dirty{
        let x=geo.foot[0].x+geo.foot[0].w+12;
        let avail=(geo.foot[2].x-x-20).max(0);
        g.fill_round(x as f32,(geo.foot[0].y+18)as f32,8.0,8.0,4.0,crate::draw::rgb(180,113,0),1.0);
        if avail >= 42 {
            let badge=if avail<96{"未保存"}else{"有未保存的更改"};
            crate::fusion_view::text(g,badge,R{x:x+14,y:geo.foot[0].y,w:avail,h:44},12.0,false,shell.text2);
        } else if avail >= 12 {
            crate::fusion_view::text(g,"*",R{x:x+12,y:geo.foot[0].y,w:avail,h:44},12.0,true,crate::draw::rgb(180,113,0));
        }
    }
    let notice=panel.toast.as_str();
    if !notice.is_empty(){g.wrapped_text(UI,notice,sc(geo.notice.x,scale),sc(geo.notice.y,scale),
        sc(geo.notice.w,scale),sc(geo.notice.h,scale),12.0,if panel.toast_error||cfg.system_pending.any(){c.danger}else{c.ok},0.0);}
    card(g, &geo.foot[2], c.card, c.field_edge, 4, scale, ca);
    g.text(UI, "取消", sc(geo.foot[2].x, scale), sc(geo.foot[2].y, scale), sc(geo.foot[2].w, scale), sc(geo.foot[2].h, scale), 14.0, 400, c.text1, 1.0, true);
    if panel.keyboard_focus&&!panel.editing{
        if let Some((_,r))=pv::focus_targets(&geo).into_iter().find(|(field,_)|*field==panel.focus){
            let body=pv::body_field(panel.page,panel.focus);
            if body{g.push_clip((geo.card.x+1)as f32,(geo.card.y+1)as f32,(geo.card.w-2)as f32,(geo.card.h-2)as f32);}
            g.stroke_round((r.x-2)as f32,(r.y-2)as f32,(r.w+4)as f32,(r.h+4)as f32,4.0,c.accent,1.0,1.0);if body{g.pop_clip();}
        }
    }
    if panel.pick_open { paint_adapter_choices(g,&geo,cfg,panel,dark,scale); }
}

fn paint_adapter_choices(g:&mut Gfx,geo:&pv::G,cfg:&crate::cfg::Config,panel:&pv::Panel,dark:bool,scale:f32){
    let Some(r)=pv::pick_rect(geo,scale,panel)else{return};let c=palette(dark);
    let vpn=panel.page==3;let current=if vpn{cfg.vpn.source_iface.trim()}else{cfg.network.iface.trim()};
    card(g,&r,c.field_bg,c.field_edge,4,scale,1.0);
    let first=pv::pick_first(geo,scale,panel);
    for index in first..(first+(r.h/44)as usize).min(panel.adapters.len().min(7)+1){
        let row=R{x:r.x+4,y:r.y+(index-first)as i32*44,w:r.w-8,h:44};
        let (label,selected)=if index==0 {
            ((if vpn{"自动（当前互联网出口）"}else{"自动（按 SSID / 网卡名匹配）"}).into(),current.is_empty()||current=="auto")
        }else{
            let adapter=&panel.adapters[index-1];
            (format!("{} · {} · {}",adapter.name,adapter.ssid.as_deref().unwrap_or(if adapter.is_wlan{"无线"}else{"有线"}),adapter.ipv4),adapter.guid==current)
        };
        if index==panel.pick_index{g.fill_round(row.x as f32,(row.y+3)as f32,row.w as f32,38.0,3.0,c.accent,0.13);}
        g.text(UI,&label,(row.x+12)as f32,row.y as f32,(row.w-24)as f32,44.0,14.0,if selected{600}else{400},if selected{c.accent}else{c.text1},1.0,false);
    }
}

fn seg_labels(f: pv::Field) -> &'static [&'static str] {
    use pv::Field::*;
    match f {
        ModePppoe => &["有线 PPPoE", "无线 DHCP"],
        TimeHttp => &["HTTP 取时", "NTP"],
        TimeInterval => &["1 时", "6 时", "1 天", "7 天"],
        TimeApplyNone => &["关闭", "注册表", "计划任务"],
        ThemeLight => &["浅色", "深色", "跟随"],
        WallpaperTextBlack => &["黑色", "白色"],
        StyleP => &["纯色", "亚克力", "云母", "云母 Alt"],
        StartupConnections=>&["不连接","仅校园网","仅 VPN","两者"],
        _ => &[""],
    }
}
