//! 主窗口事件接线；所有网络调用在后台线程或 VPN runtime 内执行。
use super::*;
use crate::fusion_view::{Action,Input,Page,PhysicalSnapshot,LineSnapshot,LogLine,VpnState};

pub(super) fn physical_snapshot()->&'static std::sync::Mutex<PhysicalSnapshot>{
    static SNAP:std::sync::OnceLock<std::sync::Mutex<PhysicalSnapshot>>=std::sync::OnceLock::new();
    SNAP.get_or_init(||std::sync::Mutex::new(PhysicalSnapshot::default()))
}
pub(super) fn wired_snapshot()->&'static std::sync::Mutex<PhysicalSnapshot>{static SNAP:std::sync::OnceLock<std::sync::Mutex<PhysicalSnapshot>>=std::sync::OnceLock::new();SNAP.get_or_init(||std::sync::Mutex::new(Default::default()))}
fn vpn_wire(ip:&str)->Option<(u64,u64)>{ip.parse().ok().and_then(srun_vpn_core::wire::totals)}

pub(super) fn refresh(app:&mut App){
    let now=std::time::Instant::now();
    app.fusion.environment=crate::campus_env::snapshot().lock().unwrap().clone();
    let ethernet=wired_snapshot().lock().unwrap().clone();
    if ethernet.sample_id!=app.fusion.ethernet.sample_id{
        let ui=&mut app.fusion;
        if ethernet.sample.iface_id!=ui.ethernet.sample.iface_id||ethernet.sample.ipv4!=ui.ethernet.sample.ipv4{ui.ethernet_meter.reset();ui.ethernet_direct.reset();ui.ethernet_at=None;ui.ethernet_traffic=(None,None,None,None);ui.ethernet_raw=(None,None,None,None);}
        if !ethernet.sample.iface_id.is_empty()&&!ethernet.sample.ipv4.is_empty(){
            let rates=ui.ethernet_meter.sample(&ethernet.sample.iface_id,ethernet.sample.rx,ethernet.sample.tx,now);let ready=ui.ethernet_at.is_some();ui.ethernet_at.get_or_insert(now);
            ui.ethernet_raw=(ready.then_some(rates.0),ready.then_some(rates.1),Some(ui.ethernet_meter.received),Some(ui.ethernet_meter.sent));
            let direct=ui.ethernet_direct.sample(crate::traffic::Source::Wired(None,ethernet.sample.iface_id.clone()),ethernet.sample.rx,ethernet.sample.tx,vpn_wire(&ethernet.sample.ipv4),now);
            ui.ethernet_traffic=(direct.0,direct.1,ui.ethernet_direct.available.then_some(ui.ethernet_direct.received),ui.ethernet_direct.available.then_some(ui.ethernet_direct.sent));
        }else{ui.ethernet_at=None;ui.ethernet_traffic=(None,None,None,None);ui.ethernet_raw=(None,None,None,None);}
        ui.ethernet=ethernet;
    }
    let physical=physical_snapshot().lock().unwrap().clone();
    if physical.sample_id!=app.fusion.wifi_last_sample{
        app.fusion.wifi_last_sample=physical.sample_id;
        if physical.sample.iface_id!=app.fusion.wifi.sample.iface_id||physical.ssid!=app.fusion.wifi.ssid{
            app.fusion.wifi_meter.reset();app.fusion.wifi_at=None;app.fusion.wifi_rx_bps=None;app.fusion.wifi_tx_bps=None;
            app.fusion.direct_meters[0].reset();app.fusion.direct_traffic[0]=(None,None,None,None);
        }
        if !physical.sample.iface_id.is_empty()&&!physical.sample.ipv4.is_empty(){
            let rate=app.fusion.wifi_meter.sample(&physical.sample.iface_id,physical.sample.rx,physical.sample.tx,now);
            if app.fusion.wifi_at.is_some(){app.fusion.wifi_rx_bps=Some(rate.0);app.fusion.wifi_tx_bps=Some(rate.1);}else{app.fusion.wifi_at=Some(now);}
            let meter=&mut app.fusion.direct_meters[0];let direct=meter.sample(crate::traffic::Source::Wifi(physical.sample.iface_id.clone(),physical.ssid.clone()),physical.sample.rx,physical.sample.tx,vpn_wire(&physical.sample.ipv4),now);
            app.fusion.direct_traffic[0]=(direct.0,direct.1,meter.available.then_some(meter.received),meter.available.then_some(meter.sent));
        }else{app.fusion.wifi_at=None;app.fusion.wifi_rx_bps=None;app.fusion.wifi_tx_bps=None;app.fusion.wifi_meter.reset();app.fusion.direct_meters[0].reset();app.fusion.direct_traffic[0]=(None,None,None,None);}
        app.fusion.wifi=physical;
    }
    let wired=&app.sessions[0];let wireless=&app.sessions[1];
    app.fusion.campus_authenticated=wired.connected||wireless.connected;
    app.fusion.wired_traffic=if wired.connected&&wired.last_sample>0{(Some(wired.stats.rx_bps),Some(wired.stats.tx_bps),Some(wired.stats.used_rx),Some(wired.stats.used_tx))}else{app.fusion.ethernet_raw};
    let second=crate::hourly::current_seconds();let hour=second/3600;let ui=&mut app.fusion;
    let wifi_source=(!ui.wifi.ssid.is_empty()&&!ui.wifi.sample.iface_id.is_empty()&&!ui.wifi.sample.ipv4.is_empty()).then(||crate::traffic::Source::Wifi(ui.wifi.sample.iface_id.clone(),ui.wifi.ssid.clone()));
    ui.hourly.observe_at(0,second,now,wifi_source,ui.wifi_last_sample,(Some(ui.wifi.sample.rx),Some(ui.wifi.sample.tx)),vpn_wire(&ui.wifi.sample.ipv4));
    let wired_source=if wired.connected&&wired.last_sample>0{Some(crate::traffic::Source::Wired(wired.connected_at,wired.stats.ipv4.clone()))}else{ui.ethernet_at.map(|_|crate::traffic::Source::Wired(None,ui.ethernet.sample.iface_id.clone()))};
    let wired_revision=if wired.connected{wired.last_sample}else{ui.ethernet.sample_id};let wire=vpn_wire(if wired.connected{&wired.stats.ipv4}else{&ui.ethernet.sample.ipv4});
    ui.hourly.observe_at(1,second,now,wired_source.clone(),wired_revision,if wired.connected{(Some(wired.stats.used_rx),Some(wired.stats.used_tx))}else{(Some(ui.ethernet.sample.rx),Some(ui.ethernet.sample.tx))},wire);
    if !wired.connected{ui.direct_traffic[1]=ui.ethernet_traffic;}else if let Some(source)=wired_source{if ui.wired_direct_revision!=wired.last_sample{ui.wired_direct_revision=wired.last_sample;let meter=&mut ui.direct_meters[1];let direct=meter.sample(source,wired.stats.used_rx,wired.stats.used_tx,wire,now);ui.direct_traffic[1]=(direct.0,direct.1,meter.available.then_some(meter.received),meter.available.then_some(meter.sent));}}
    else{ui.direct_meters[1].reset();ui.wired_direct_revision=0;ui.direct_traffic[1]=(None,None,None,None);}
    ui.hourly.observe_at(2,second,now,ui.vpn.connected().then_some(crate::traffic::Source::Vpn(ui.connected_at)),ui.vpn_sample_id,(ui.rx,ui.tx),Some((0,0)));
    let stamp=if ui.chart.minutes{second/60}else{hour};let count=if ui.chart.minutes{60}else{24};
    if ui.hour_pin.is_some_and(|h|h<stamp.saturating_sub(count-1)||h>stamp){ui.hour_pin=None;}
    if ui.hour_hover.is_some_and(|h|h<stamp.saturating_sub(count-1)||h>stamp){ui.hour_hover=None;}
    if !app.fusion.scope_user_selected{
        let online=[!app.fusion.wifi.ssid.is_empty()&&app.fusion.wifi_at.is_some(),wired.connected||app.fusion.ethernet_at.is_some(),app.fusion.vpn.connected()];
        if !online[app.fusion.scope.min(2)]{if let Some(scope)=online.iter().position(|connected|*connected){app.fusion.scope=scope;app.fusion.trend.clear();app.fusion.hour_hover=None;app.fusion.hour_pin=None;}}
    }
    let (source,revision)=match app.fusion.scope{
        2=>(app.fusion.vpn.connected().then_some(crate::traffic::Source::Vpn(app.fusion.connected_at)),app.fusion.vpn_sample_id),
        1=>(if wired.connected{Some(crate::traffic::Source::Wired(wired.connected_at,wired.stats.ipv4.clone()))}else{app.fusion.ethernet_at.map(|_|crate::traffic::Source::Wired(None,app.fusion.ethernet.sample.iface_id.clone()))},if wired.connected{wired.last_sample}else{app.fusion.ethernet.sample_id}),
        _=>((!app.fusion.wifi.ssid.is_empty()&&!app.fusion.wifi.sample.iface_id.is_empty()).then(||crate::traffic::Source::Wifi(app.fusion.wifi.sample.iface_id.clone(),app.fusion.wifi.ssid.clone())),app.fusion.wifi_last_sample),
    };
    let values=app.fusion.scoped_traffic();app.fusion.trend.observe(now,source,revision,(values.0,values.1));
    let routed=app.fusion.environment.direct();let routed_ip=app.fusion.environment.source.map(|ip|ip.to_string());
    app.fusion.lines[0]=LineSnapshot{label:"有线".into(),state:if wired.connected{"校园网已认证".into()}else if app.fusion.ethernet_at.is_some(){if routed&&routed_ip.as_deref()==Some(&app.fusion.ethernet.sample.ipv4){"上游校园网可用".into()}else{"有线已连接".into()}}else{wired.status.clone()},address:if wired.connected{wired.stats.ipv4.clone()}else{app.fusion.ethernet.sample.ipv4.clone()},seconds:wired.connected_at.or(app.fusion.ethernet_at).map(|at|at.elapsed().as_secs()),online:wired.connected||app.fusion.ethernet_at.is_some()};
    let ssid=&app.fusion.wifi.ssid;
    app.fusion.lines[1]=LineSnapshot{label:"无线 Wi-Fi".into(),state:if wireless.connected{"校园网已认证".into()}else if !ssid.is_empty(){if routed&&routed_ip.as_deref()==Some(&app.fusion.wifi.sample.ipv4){"上游校园网可用".into()}else{"Wi-Fi 已连接".into()}}else{"未连接".into()},address:app.fusion.wifi.sample.ipv4.clone(),seconds:app.fusion.wifi_at.map(|at|at.elapsed().as_secs()),online:!ssid.is_empty()};
    app.fusion.lines[2]=LineSnapshot{label:"学校 VPN".into(),state:app.fusion.vpn.status().into(),address:match &app.fusion.vpn{VpnState::Connected{address,..}=>address.clone(),_=>String::new()},seconds:app.fusion.connected_at.map(|at|at.elapsed().as_secs()),online:app.fusion.vpn.connected()};
    if !app.fusion.vpn.active(){if let Some(adapter)=vpn_adapter(&committed_config(app).vpn.source_iface,&snap_for(Mode::Dhcp).lock().unwrap().adapters){
        app.fusion.source_network=adapter.ssid.as_deref().filter(|s|!s.is_empty()).unwrap_or(&adapter.name).into();app.fusion.source_ipv4=adapter.ipv4.clone();
        app.fusion.source_ipv6=if adapter.ipv4==app.fusion.wifi.sample.ipv4{app.fusion.wifi.sample.ipv6.clone()}else if adapter.ipv4==app.fusion.ethernet.sample.ipv4{app.fusion.ethernet.sample.ipv6.clone()}else{String::new()};
    }else{app.fusion.source_network.clear();app.fusion.source_ipv4.clear();app.fusion.source_ipv6.clear();}}
    if let Some((revision,entries))=crate::event_log::entries_after(app.fusion.log_revision){
        app.fusion.log_revision=revision;
        let view=view_for_app(app);let logs=crate::viewport::Viewport::new(view.w,view.h,Page::Logs,0);
        let visible=crate::fusion_view::log_visible(&crate::fusion_view::layout_for(logs.w,logs.canvas_h,&app.fusion));
        app.fusion.replace_logs(entries.into_iter().map(|e|LogLine{id:e.id,time:e.time,source:e.source.label().into(),level:e.level,message:e.message}).collect(),visible);
    }
    if app.fusion.log_follow{app.fusion.log_scroll=0;}
}

pub(super) fn flush_hourly(app:&mut App,force:bool){
    match app.fusion.hourly.flush(&app.hourly_path,std::time::Instant::now(),force){
        Ok(true)=>app.fusion.history_error.clear(),Ok(false)=>{},
        Err(error)=>{if error!=app.fusion.history_error{crate::event_log::record(crate::event_log::Source::App,crate::event_log::Level::Error,&error);app.fusion.history_error=error;}},
    }
}
fn save_chart(app:&mut App,previous:crate::hourly::ChartPrefs){
    app.cfg.chart=app.fusion.chart;
    if save_app(app){app.fusion.chart_notice.clear();}else{
        app.cfg.chart=previous;app.fusion.chart=previous;
        app.fusion.chart_notice="图表选择保存失败，已恢复原设置；详情见日志".into();
    }
}

fn save_internet_mode(app:&mut App,only:bool)->Result<(),String>{
    if only!=app.saved_cfg.vpn.internet_only_campus{
        let mut committed=app.saved_cfg.clone();
        committed.vpn.internet_only_campus=only;
        UI_CONFIG_WRITES.fetch_add(1,Ordering::Relaxed);
        crate::cfg::save_cfg(&committed)?;
        app.saved_cfg=committed;
    }
    app.cfg.vpn.internet_only_campus=only;
    if let Some(original)=app.panel_original.as_mut(){original.vpn.internet_only_campus=only;}
    Ok(())
}

fn choose(app:&mut App,choice:crate::fusion_view::Choice,index:usize){
    if choice==crate::fusion_view::Choice::InternetAccess{
        app.fusion.choices=None;
        if index>1{return;}let only=index==1;
        if only==app.fusion.internet_only_campus&&only==app.saved_cfg.vpn.internet_only_campus{return;}
        if app.fusion.vpn.connected(){
            let result=app.vpn_client.as_mut().ok_or_else(||"VPN 会话不存在，请重新连接".to_string()).and_then(|client|client.set_internet_only(only));
            app.fusion.message=match result{Ok(())=>"正在切换公网访问方式，请稍候…".into(),Err(error)=>error};
        }else if !app.fusion.vpn.active(){
            app.fusion.internet_only_campus=only;
            app.fusion.message=match save_internet_mode(app,only){
                Ok(())=>if only{"连接后将阻断整机公网，仅保留校园 VPN 所需连接；需要管理员权限"}else{"连接后保持公网与校园内网"}.into(),
                Err(error)=>{
                    crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Error,&format!("保存公网访问方式失败：{error}"));
                    "已选中，保存失败。恢复目录写入后点击该选项重试".into()
                },
            };
        }
        return;
    }
    let previous=app.fusion.chart;app.fusion.choose(choice,index);
    if app.fusion.chart!=previous{save_chart(app,previous);}
}

pub(super) unsafe fn navigate(hwnd:HWND,page:Page){cancel_ime(hwnd);let app=state(hwnd);refresh(app);app.fusion.end_drag();app.fusion.page_drag=None;app.fusion.focus=Input::None;app.fusion.tab_focus=None;app.fusion.keyboard_focus=false;app.fusion.choices=None;app.fusion.chrome_hover=None;app.char_decoder.clear();app.login.focus=Focus::None;app.login.hover=Hit::None;app.login.role_open=false;app.login.show_log=false;app.fusion.page=page;InvalidateRect(hwnd,std::ptr::null(),0);}
pub(super) fn view_for_app(app:&App)->crate::viewport::Viewport{let mut r=RECT::default();unsafe{GetClientRect(app.hwnd,&mut r)};crate::viewport::Viewport::new((r.right as f32/app.dpi).round()as i32,(r.bottom as f32/app.dpi).round()as i32,app.fusion.page,app.fusion.page_scroll[crate::viewport::index(app.fusion.page)])}
pub(super) fn reveal_current(app:&mut App){
    if app.in_panel{return;}let view=view_for_app(app);let action=app.fusion.tab_focus;
    let mut target=if app.fusion.page==Page::Campus{
        let l=login::layout(app.hwnd,app.dpi);
        if app.login.role_open{Some(l.role_list[app.login.role_choice.min(3)])}else{match app.login.focus{Focus::Account=>Some(l.account),Focus::Password=>Some(l.password),_=>unsafe{campus_targets(app.hwnd).into_iter().find(|(a,_)|Some(*a)==action&&crate::viewport::content_action(Page::Campus,*a)).map(|(_,r)|r)}}}
    }else{action.filter(|a|crate::viewport::content_action(app.fusion.page,*a)).and_then(|a|crate::fusion_view::action_rect(&crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion),&app.fusion,a))};
    if app.fusion.page==Page::Logs&&action==Some(Action::LogTable){if let Some(r)=target.as_mut(){
        let rows=app.fusion.filter_logs();let count=((r.h-32)/30).max(1)as usize;let start=crate::fusion_view::log_start(rows.len(),count,app.fusion.log_scroll);
        let selected=rows.iter().position(|row|Some(row.id)==app.fusion.log_selected).unwrap_or(start).saturating_sub(start).min(count-1);
        r.y+=32+selected as i32*30;r.h=30;
    }}
    let index=crate::viewport::index(app.fusion.page);app.fusion.page_scroll[index]=target.map_or(view.scroll,|r|view.reveal(r));
}
pub(super) fn campus_y(app:&App,y:i32)->i32{let view=view_for_app(app);if view.body().has(0,(y as f32/app.dpi).round()as i32){y+(view.scroll as f32*app.dpi).round()as i32}else{y}}
pub(super) unsafe fn drag_page(hwnd:HWND,lp:LPARAM)->bool{let app=state(hwnd);if app.in_panel{return false;}let view=view_for_app(app);let y=(((lp>>16)&0xffff)as i16 as f32/app.dpi).round()as i32;
    if let Some(grab)=app.fusion.log_drag{let l=crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion);app.fusion.log_scroll=crate::fusion_view::drag_log(&l,&app.fusion,view.canvas_y(y),grab);InvalidateRect(hwnd,std::ptr::null(),0);return true;}
    let Some(grab)=app.fusion.page_drag else{return false};app.fusion.page_scroll[crate::viewport::index(app.fusion.page)]=view.drag(y,grab);InvalidateRect(hwnd,std::ptr::null(),0);true}
pub(super) unsafe fn chrome_hover(hwnd:HWND,point:Option<LPARAM>){
    let app=state(hwnd);
    if app.in_panel||app.fusion.page==Page::Campus{return;}
    let view=view_for_app(app);
    let chrome=crate::fusion_view::layout(view.w,view.h).chrome;
    let next=point.and_then(|lp|{
        let x=((lp&0xffff)as i16 as f32/app.dpi).round()as i32;
        let y=(((lp>>16)&0xffff)as i16 as f32/app.dpi).round()as i32;
        let in_box=|r:login::R| x>=r.x && x<r.x+r.w && y>=r.y && y<r.y+r.h;
        if in_box(chrome.close){Some(Action::Close)}
        else if in_box(chrome.min){Some(Action::Min)}
        else if in_box(chrome.max){Some(Action::Max)}
        else{None}
    });
    if next.is_some(){
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent,TRACKMOUSEEVENT,TME_LEAVE};
        let mut track=TRACKMOUSEEVENT{cbSize:std::mem::size_of::<TRACKMOUSEEVENT>()as u32,dwFlags:TME_LEAVE,hwndTrack:hwnd,dwHoverTime:0};
        TrackMouseEvent(&mut track);
    }
    if app.fusion.chrome_hover!=next{app.fusion.chrome_hover=next;InvalidateRect(hwnd,std::ptr::null(),0);}
}
pub(super) unsafe fn chart_hover(hwnd:HWND,point:Option<LPARAM>){
    let app=state(hwnd);if app.in_panel||app.fusion.page!=Page::Monitor{return;}
    let view=view_for_app(app);let plot=crate::chart_view::geometry(&crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion)).plot;
    let hour=point.and_then(|lp|{let x=((lp&0xffff)as i16 as f32/app.dpi).round()as i32;let y=(((lp>>16)&0xffff)as i16 as f32/app.dpi).round()as i32;
        (app.fusion.chart.aggregated()&&app.fusion.choices.is_none()&&view.body().has(x,y)).then(||crate::chart_view::stamp_at(plot,&app.fusion,x,view.canvas_y(y))).flatten()});
    if hour.is_some(){use windows_sys::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent,TRACKMOUSEEVENT,TME_LEAVE};let mut track=TRACKMOUSEEVENT{cbSize:std::mem::size_of::<TRACKMOUSEEVENT>()as u32,dwFlags:TME_LEAVE,hwndTrack:hwnd,dwHoverTime:0};TrackMouseEvent(&mut track);}
    if app.fusion.hour_hover!=hour{app.fusion.hour_hover=hour;if app.fusion.hour_pin.is_none(){InvalidateRect(hwnd,std::ptr::null(),0);}}
}
pub(super) unsafe fn wheel(hwnd:HWND,wp:WPARAM,lp:LPARAM)->bool{
    let app=state(hwnd);if app.in_panel||app.login.show_log{return false;}let delta=((wp>>16)&0xffff)as i16 as i32;
    if let Some((choice,index))=app.fusion.choices{let count=crate::fusion_view::choice_labels(choice).len();app.fusion.choices=Some((choice,(index as i32-delta/120).clamp(0,count as i32-1)as usize));InvalidateRect(hwnd,std::ptr::null(),0);return true;}
    let mut point=POINT{x:(lp&0xffff)as i16 as i32,y:((lp>>16)&0xffff)as i16 as i32};ScreenToClient(hwnd,&mut point);let view=view_for_app(app);let(x,y)=((point.x as f32/app.dpi).round()as i32,(point.y as f32/app.dpi).round()as i32);
    if !view.body().has(x,y){return false;}let l=crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion);let cy=view.canvas_y(y);
    if app.fusion.page==Page::Logs{
        if l.detail.has(x,cy){if let Some(entry)=app.fusion.log_entries.iter().find(|e|Some(e.id)==app.fusion.log_selected){
            let body=crate::fusion_view::log_detail_body_for(&l,&app.fusion);let height=app.gfx.as_mut().map_or(0.0,|g|g.log_text_height(&entry.message,body.w as f32));
            let before=app.fusion.log_detail_scroll;app.fusion.log_detail_scroll=(before-delta as f32/120.0*54.0).clamp(0.0,(height-body.h as f32).max(0.0));
            if before!=app.fusion.log_detail_scroll||view.limit()==0{InvalidateRect(hwnd,std::ptr::null(),0);return true;}
        }}else if l.table.has(x,cy){
            let before=app.fusion.log_scroll;
            let limit=app.fusion.filter_logs().len().saturating_sub(crate::fusion_view::log_visible(&l));
            let step=(delta.unsigned_abs()as usize/120).max(1)*3;
            if delta>0{app.fusion.log_scroll=before.saturating_add(step).min(limit);app.fusion.log_follow=false;}else{app.fusion.log_scroll=before.saturating_sub(step);}
            app.fusion.focus_action(Action::LogTable,false);InvalidateRect(hwnd,std::ptr::null(),0);return true;
        }
    }
    if view.limit()==0{return false;}app.fusion.page_scroll[crate::viewport::index(app.fusion.page)]=(view.scroll-delta*48/120).clamp(0,view.limit());app.fusion.choices=None;app.login.role_open=false;InvalidateRect(hwnd,std::ptr::null(),0);true
}
pub(super) unsafe fn paint(g:&mut crate::gfx::Gfx,hwnd:HWND,app:&mut App){
    if app.in_panel{app.pstate.dirty=app.panel_original.as_ref().is_some_and(|original|original!=&app.cfg)||(app.pstate.editing&&app.pstate.buf!=app.pstate.edit_original);render_panel::paint(g,hwnd,&app.cfg,&app.pstate,app.dark,app.dpi,vpn_active(app));
        let view=view_for_app(app);let shared=crate::fusion_view::layout(view.w,view.h);crate::fusion_view::navigation_settings(g,&shared,app.fusion.page,true,app.dark);crate::fusion_view::footer(g,&shared,&app.fusion,app.dark);
    }else if app.fusion.page==Page::Campus{
        let view=view_for_app(app);let status=app.status.clone();render_login::paint_scrolled(g,hwnd,&app.login,&app.cfg,&status,app.connected,app.dark,app.dpi,&format!("v{}",VERSION),app.busy,primary_disconnect(app),view.scroll);
        let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);let l=crate::fusion_view::layout((rc.right as f32/app.dpi).round()as i32,(rc.bottom as f32/app.dpi).round()as i32);
        crate::fusion_view::navigation(g,&l,Page::Campus,app.dark);crate::fusion_view::footer(g,&l,&app.fusion,app.dark);
        if app.fusion.keyboard_focus&&app.login.focus==Focus::None{
            if let Some((action,r))=campus_targets(hwnd).into_iter().find(|(action,_)|Some(*action)==app.fusion.tab_focus){let content=crate::viewport::content_action(Page::Campus,action);let r=if content{view.project(r)}else{r};let body=view.body();if content&&view.limit()>0{g.push_clip(body.x as f32,body.y as f32,body.w as f32,body.h as f32);}g.stroke_round((r.x-2)as f32,(r.y-2)as f32,(r.w+4)as f32,(r.h+4)as f32,4.0,login::palette(app.dark).accent,1.0,1.0);if content&&view.limit()>0{g.pop_clip();}}
        }
        crate::fusion_view::paint_scrollbar(g,view,app.dark);
    }else{crate::fusion_view::paint(g,hwnd,&app.fusion,&app.cfg,app.dark,app.dpi);}
    if let Some((target,focused))=app.settings_confirm{let view=view_for_app(app);crate::confirm_view::paint(g,view.w,view.h,app.dark,focused,target.content());}
}
pub(super) fn input_rect(app:&App)->Option<login::R>{let view=view_for_app(app);crate::fusion_view::input_rect(&crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion),app.fusion.focus).map(|r|view.project(r))}
pub(super) fn refresh_scroll(app:&mut App){reveal_current(app);if app.fusion.focus==Input::Code{app.fusion.code_edit.scroll_x=0.0;return;}let Some(r)=input_rect(app)else{return};let text=app.fusion.display_text();let Some((_,editor))=app.fusion.input()else{return};let previous=editor.scroll_x;let prefix:String=text.chars().take(editor.caret).collect();if let Some(g)=app.gfx.as_mut(){let cx=g.measure("Segoe UI Variable Text",&prefix,14.0,400);let full=g.measure("Segoe UI Variable Text",&text,14.0,400);let scroll=crate::text_edit::visible_scroll(previous,cx,full,(r.w-26).max(4)as f32);app.fusion.edit(|e,_|e.scroll_x=scroll);}}
pub(super) fn caret(app:&mut App,lp:LPARAM)->usize{refresh_scroll(app);let Some(r)=input_rect(app)else{return 0};let text=app.fusion.display_text();let scroll=app.fusion.input().map(|(_,e)|e.scroll_x).unwrap_or(0.0);let x=(lp&0xffff)as i16 as i32;if app.fusion.focus==Input::Code{return crate::fusion_view::code_index(r,x as f32/app.dpi).min(text.len());}let relative=x as f32/app.dpi-r.x as f32-12.0+scroll;app.gfx.as_mut().map(|g|pv::index_at(g,"Segoe UI Variable Text",&text,relative.max(0.0),14.0)).unwrap_or(text.chars().count())}
pub(super) fn insert(app:&mut App,text:&str){app.fusion.reconcile_focus();if !app.fusion.input_visible(){return;}if app.fusion.focus==Input::Code{if let Err(error)=app.fusion.insert_code(text){app.fusion.message=error.into();}else{app.fusion.message.clear();}}else{app.fusion.edit(|e,t|{e.insert(t,text);e.clamp_chars(t,4096);});}refresh_scroll(app);}
pub(super) unsafe fn double_click_word(hwnd:HWND,lp:LPARAM)->bool{
    let app=state(hwnd);if app.in_panel||app.fusion.page==Page::Campus{return false;}
    let x=(lp&0xffff)as i16 as i32;let y=((lp>>16)&0xffff)as i16 as i32;
    let action=crate::fusion_view::hit_view(view_for_app(app),&app.fusion,(x as f32/app.dpi).round()as i32,(y as f32/app.dpi).round()as i32);
    if !matches!(action,Some(Action::Username|Action::Password|Action::Code|Action::LogSearch)){return false;}
    click(hwnd,x,y,lp);let app=state(hwnd);if !app.fusion.input_visible(){return true;}
    let pos=caret(app,lp);let secret=app.fusion.focus==Input::Code||(app.fusion.focus==Input::Password&&!app.fusion.pwd_shown);
    app.fusion.edit(|e,t|{if secret{e.select_all(t);e.end_drag();}else{e.select_word(t,pos);}});refresh_scroll(app);
    windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();InvalidateRect(hwnd,std::ptr::null(),0);true
}
pub(super) unsafe fn click(hwnd:HWND,x:i32,y:i32,lp:LPARAM)->bool{let app=state(hwnd);let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);let l=crate::fusion_view::layout((rc.right as f32/app.dpi).round()as i32,(rc.bottom as f32/app.dpi).round()as i32);let xx=(x as f32/app.dpi).round()as i32;let yy=(y as f32/app.dpi).round()as i32;
    if let Some(index)=l.nav.iter().position(|r|r.has(xx,yy)){top_action(hwnd,index);return true;}
    if app.in_panel{return false;}

    if app.fusion.page!=Page::Campus&&yy<=crate::login::CHROME_HEIGHT{
        let chrome=l.chrome;
        let in_box=|r:login::R| xx>=r.x && xx<r.x+r.w && yy>=r.y && yy<r.y+r.h;
        if in_box(chrome.close){exit_app(hwnd);return true;}
        if in_box(chrome.min){ShowWindow(hwnd,SW_MINIMIZE);return true;}
        if in_box(chrome.max){ShowWindow(hwnd,if IsZoomed(hwnd)!=0{SW_RESTORE}else{SW_MAXIMIZE});return true;}
    }
    let view=view_for_app(app);
    if app.fusion.page==Page::Logs&&app.fusion.choices.is_none()&&view.body().has(xx,yy){
        let logs=crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion);
        if let Some((track,thumb))=crate::fusion_view::log_bar(&logs,&app.fusion){if track.has(xx,view.canvas_y(yy)){
            let grab=if thumb.has(xx,view.canvas_y(yy)){view.canvas_y(yy)-thumb.y}else{thumb.h/2};
            app.fusion.focus_action(Action::LogTable,false);app.fusion.log_follow=false;
            app.fusion.log_scroll=crate::fusion_view::drag_log(&logs,&app.fusion,view.canvas_y(yy),grab);app.fusion.log_drag=Some(grab);
            windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);InvalidateRect(hwnd,std::ptr::null(),0);return true;
        }}
    }
    if let Some((track,thumb))=view.bar(){if track.has(xx,yy){let grab=if thumb.has(xx,yy){yy-thumb.y}else{thumb.h/2};app.fusion.page_scroll[crate::viewport::index(app.fusion.page)]=view.drag(yy,grab);app.fusion.page_drag=Some(grab);app.fusion.choices=None;app.login.role_open=false;windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);InvalidateRect(hwnd,std::ptr::null(),0);return true;}}
    let Some(action)=crate::fusion_view::hit_view(view,&app.fusion,xx,yy)else{return app.fusion.page!=Page::Campus||(yy>=32&&!view.body().has(xx,yy));};
    if !app.fusion.action_enabled(action){return true;}
    if !matches!(action,Action::Choose(..)|Action::CloseChoices){app.fusion.focus_action(if matches!(action,Action::LogRow(_)){Action::LogTable}else{action},false);app.char_decoder.clear();}
    if matches!(action,Action::Username|Action::Password|Action::Code|Action::LogSearch){
        let position=caret(app,lp);let shift=windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10)<0;
        app.fusion.edit(|e,t|e.begin_drag(position,t.chars().count(),shift));windows_sys::Win32::UI::Input::KeyboardAndMouse::SetCapture(hwnd);
    }else if action==Action::ChartPlot{
        let geometry=crate::chart_view::geometry(&crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion));
        app.fusion.hour_hover=crate::chart_view::stamp_at(geometry.plot,&app.fusion,xx,view.canvas_y(yy));
        app.fusion.hour_pin=app.fusion.hour_hover;
    }else{activate(hwnd,action);}
    InvalidateRect(hwnd,std::ptr::null(),0);true
}
pub(super) unsafe fn top_action(hwnd:HWND,index:usize){
    if index>4{return;}let app=state(hwnd);
    if app.in_panel{
        if index==4{return;}
        let target=[Page::Campus,Page::Vpn,Page::Monitor,Page::Logs,Page::Campus][index];
        if !prepare_settings_leave(hwnd,SettingsLeave::Navigate(target)){return;}
        if state(hwnd).in_panel{exit_panel(hwnd);}
    }
    let page=[Page::Campus,Page::Vpn,Page::Monitor,Page::Logs,Page::Campus][index];
    if index==4{enter_panel(hwnd);}else{if page==Page::Logs&&state(hwnd).fusion.page!=Page::Logs{state(hwnd).fusion.return_page=state(hwnd).fusion.page;}navigate(hwnd,page);}
}
unsafe fn activate(hwnd:HWND,action:Action){
    let app=state(hwnd);let l=layout_for_app(hwnd);
    match action{
        Action::Navigate(page)=>navigate(hwnd,page),Action::Settings=>enter_panel(hwnd),Action::Logs=>{app.fusion.return_page=app.fusion.page;refresh(app);navigate(hwnd,Page::Logs);},
        Action::Eye=>app.fusion.pwd_shown=!app.fusion.pwd_shown,
        Action::Remember=>{
            let previous=app.cfg.vpn.clone();app.fusion.remember=!app.fusion.remember;app.cfg.vpn.remember_password=app.fusion.remember;
            if let Err(error)=app.cfg.vpn.set_password(&app.fusion.password){app.fusion.remember=previous.remember_password;app.cfg.vpn=previous;app.fusion.message=error;}
            else if !save_app(app){app.fusion.message="密码记忆设置未能保存，输入已保留".into();}
        },
        Action::Auto=>{app.fusion.auto=!app.fusion.auto;app.cfg.vpn.auto_connect=app.fusion.auto;if !save_app(app){app.fusion.message="自动连接设置未能保存".into();}},
        Action::Connect=>start_vpn(hwnd),Action::SubmitCode=>vpn_command(hwnd,srun_vpn_core::runtime::Command::SubmitCode(app.fusion.code.clone())),
        Action::ResendCode=>{if app.fusion.resend_secs()==0{vpn_command(hwnd,srun_vpn_core::runtime::Command::ResendCode);}},
        Action::Cancel|Action::Disconnect=>disconnect_vpn(hwnd),
        Action::Resource=>open_url("http://jwc-publish2.jwc.nchu.edu.cn/"),Action::Portal=>open_url(if app.cfg.app.portal_url.is_empty(){"https://web.nchu.edu.cn/"}else{&app.cfg.app.portal_url}),
        Action::InternetPath=>{if app.fusion.action_enabled(action){app.fusion.open_choices(crate::fusion_view::Choice::InternetAccess);}},
        Action::InternetKeep|Action::InternetOnly=>{if app.fusion.action_enabled(action){choose(app,crate::fusion_view::Choice::InternetAccess,usize::from(action==Action::InternetOnly));}},
        Action::CampusPath=>{if app.fusion.action_enabled(action){let keyboard=app.fusion.keyboard_focus;navigate(hwnd,Page::Monitor);state(hwnd).fusion.focus_action(Action::Resource,keyboard);reveal_current(state(hwnd));}},
        Action::Scope=>app.fusion.open_choices(crate::fusion_view::Choice::Scope),
        Action::ChartPeriod=>app.fusion.open_choices(crate::fusion_view::Choice::ChartPeriod),
        Action::ChartMetric=>app.fusion.open_choices(crate::fusion_view::Choice::ChartMetric),
        Action::IncludeVpn=>{let previous=app.fusion.chart;app.fusion.chart.include_vpn=!previous.include_vpn;save_chart(app,previous);app.fusion.trend.clear();refresh(app);},
        Action::ChartFlow|Action::ChartDown|Action::ChartUp=>{
            let previous=app.fusion.chart;app.fusion.chart.layers^=match action{Action::ChartFlow=>1,Action::ChartDown=>2,_=>4};save_chart(app,previous);
        },
        Action::LogSource=>app.fusion.open_choices(crate::fusion_view::Choice::Source),Action::LogLevel=>app.fusion.open_choices(crate::fusion_view::Choice::Level),
        Action::Choose(choice,index)=>choose(app,choice,index),Action::CloseChoices=>app.fusion.choices=None,
        Action::LogRow(index)=>{let filtered=app.fusion.filter_logs();let count=crate::fusion_view::log_visible(&l);let start=crate::fusion_view::log_start(filtered.len(),count,app.fusion.log_scroll);app.fusion.log_selected=filtered.get(start+index).map(|e|e.id);app.fusion.log_detail_scroll=0.0;app.fusion.log_follow=false;if app.fusion.log_selected.is_some()&&app.fusion.log_notice.starts_with("所选记录已超出最近"){app.fusion.log_notice.clear();}},
        Action::LogFollow=>{app.fusion.log_follow=!app.fusion.log_follow;if app.fusion.log_follow{app.fusion.log_scroll=0;}},
        Action::LogCopy=>{if let Some(e)=app.fusion.log_entries.iter().find(|e|Some(e.id)==app.fusion.log_selected){
            let result=crate::clipboard::set_text(hwnd,&format!("{}\t{}\t{}\t{}",e.time,e.source,e.level.label(),e.message));
            app.fusion.log_notice_error=result.is_err();app.fusion.log_notice=result.map(|_|"已复制所选日志".into()).unwrap_or_else(|error|error);
        }},
        Action::LogExport=>{
            let picked = save_log_path(hwnd);
            if IsWindow(hwnd) == 0 || GetWindowLongPtrW(hwnd, GWLP_USERDATA) == 0 {
                return;
            }
            let app = state(hwnd);
            match picked {
                Ok(Some(path))=>{let result=crate::event_log::export_selected(&path);app.fusion.log_notice_error=result.is_err();app.fusion.log_notice=match result{Ok(())=>{app.fusion.log_export_path=Some(path.clone());format!("日志已导出：{}",path.display())},Err(e)=>e};},
                Ok(None)=>{},Err(error)=>{app.fusion.log_notice_error=true;app.fusion.log_notice=error;},
            }
        },
        Action::LogFolder=>{if let Some(path)=app.fusion.log_export_path.as_ref(){if let Err(error)=open_log_folder(path){app.fusion.log_notice_error=true;app.fusion.log_notice=error;}}},_=>{},
    }
}
unsafe fn save_log_path(hwnd:HWND)->Result<Option<std::path::PathBuf>,String>{
    if std::env::var_os("SRUN_TEST_MODE").is_some(){return Ok(std::env::var_os("SRUN_TEST_EXPORT").filter(|p|!p.is_empty()).map(std::path::PathBuf::from));}
    use windows_sys::Win32::UI::Controls::Dialogs::{GetSaveFileNameW,CommDlgExtendedError,OPENFILENAMEW};
    let mut buffer=vec![0u16;32768];let name=format!("连接日志-{}.txt",crate::event_log::local_time().replace(':',""));for (slot,unit)in buffer.iter_mut().zip(name.encode_utf16()){*slot=unit;}
    let title:Vec<u16>="导出脱敏日志".encode_utf16().chain(Some(0)).collect();let filter:Vec<u16>="文本日志 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0\0".encode_utf16().collect();let extension=[b't' as u16,b'x' as u16,b't' as u16,0];
    let mut dialog:OPENFILENAMEW=std::mem::zeroed();dialog.lStructSize=std::mem::size_of::<OPENFILENAMEW>()as u32;dialog.hwndOwner=hwnd;dialog.lpstrFilter=filter.as_ptr();dialog.lpstrFile=buffer.as_mut_ptr();dialog.nMaxFile=buffer.len()as u32;dialog.lpstrTitle=title.as_ptr();dialog.lpstrDefExt=extension.as_ptr();dialog.Flags=0x2|0x800|0x8|0x80000;
    if GetSaveFileNameW(&mut dialog)!=0{let length=buffer.iter().position(|&c|c==0).unwrap_or(buffer.len());return Ok(Some(std::path::PathBuf::from(String::from_utf16_lossy(&buffer[..length]))));}
    let error=CommDlgExtendedError();if error==0{Ok(None)}else{Err(format!("打开日志保存对话框失败：{error}"))}
}
fn open_log_folder(path:&std::path::Path)->Result<(),String>{
    let folder=path.parent().ok_or("日志保存目录无效")?;
    if std::env::var_os("SRUN_TEST_MODE").is_some(){if let Some(report)=std::env::var_os("SRUN_TEST_FOLDER_REPORT"){std::fs::write(report,folder.to_string_lossy().as_bytes()).map_err(|e|e.to_string())?;}return Ok(());}
    use std::os::windows::process::CommandExt;
    std::process::Command::new("explorer.exe").arg(folder).creation_flags(0x0800_0000).spawn().map(|_|()).map_err(|e|format!("打开日志目录失败：{e}"))
}
unsafe fn layout_for_app(hwnd:HWND)->crate::fusion_view::Layout{let app=state(hwnd);let view=view_for_app(app);crate::fusion_view::layout_for(view.w,view.canvas_h,&app.fusion)}

unsafe fn keyboard_click(hwnd:HWND,r:login::R){
    let scale=state(hwnd).dpi;let x=((r.x+r.w/2)as f32*scale).round()as i32;let y=((r.y+r.h/2)as f32*scale).round()as i32;
    let point=((y as isize&0xffff)<<16)|(x as isize&0xffff);
    SendMessageW(hwnd,WM_LBUTTONDOWN,0,point);SendMessageW(hwnd,WM_LBUTTONUP,0,point);
}
pub(super) unsafe fn campus_targets(hwnd:HWND)->Vec<(Action,login::R)>{
    let app=state(hwnd);let l=login::layout(hwnd,app.dpi);let view=view_for_app(app);let shared=crate::fusion_view::layout(view.w,view.h);let mut result=Vec::new();
    if !app.connected{
        for (hit,r)in[(Hit::Account,l.account),(Hit::Password,l.password),(Hit::Eye,l.eye),(Hit::Role,l.role),(Hit::Remember,login::R{w:160,h:28,..l.remember}),(Hit::Auto,login::R{w:160,h:28,..l.auto})]{result.push((Action::Campus(hit),r));}
    }
    if !app.busy{result.push((Action::Campus(Hit::Login),l.login));}
    result.extend([(Action::Campus(Hit::ModePppoe),l.mode_pppoe),(Action::Campus(Hit::ModeDhcp),l.mode_dhcp),(Action::Campus(Hit::Portal),l.portal)]);
    for(index,action)in crate::fusion_view::nav_actions().into_iter().enumerate(){result.push((action,shared.nav[index]));}result
}
unsafe fn campus_focus(hwnd:HWND,action:Action){
    let app=state(hwnd);set_login_focus(app,match action{Action::Campus(Hit::Account)=>Focus::Account,Action::Campus(Hit::Password)=>Focus::Password,_=>Focus::None});
    app.fusion.focus_action(action,true);app.char_decoder.clear();reveal_current(app);refresh_login_scroll(app);
}
unsafe fn campus_keyboard_click(hwnd:HWND,r:login::R,action:Action){let app=state(hwnd);let view=view_for_app(app);keyboard_click(hwnd,if crate::viewport::content_action(Page::Campus,action){view.project(r)}else{r});}
unsafe fn campus_key(hwnd:HWND,wp:WPARAM,ctrl:bool,shift:bool)->bool{
    let app=state(hwnd);if app.connected&&app.login.focus!=Focus::None{set_login_focus(app,Focus::None);}
    if app.login.role_open{
        match wp{
            0x26=>app.login.role_choice=(app.login.role_choice+3)%4,0x28=>app.login.role_choice=(app.login.role_choice+1)%4,
            0x24=>app.login.role_choice=0,0x23=>app.login.role_choice=3,
            0x0d|0x20=>{let r=login::layout(hwnd,app.dpi).role_list[app.login.role_choice];reveal_current(app);campus_keyboard_click(hwnd,r,Action::Campus(Hit::Role));campus_focus(hwnd,Action::Campus(Hit::Role));},
            0x1b=>{app.login.role_open=false;campus_focus(hwnd,Action::Campus(Hit::Role));},0x09=>app.login.role_open=false,_=>{},
        }
        if wp!=0x09{reveal_current(state(hwnd));InvalidateRect(hwnd,std::ptr::null(),0);return true;}
    }
    if ctrl{return false;}
    let targets=campus_targets(hwnd);
    if wp==0x09{
        let previous=match app.login.focus{Focus::Account=>Some(Action::Campus(Hit::Account)),Focus::Password=>Some(Action::Campus(Hit::Password)),_=>app.fusion.tab_focus};
        let next=targets.iter().position(|(action,_)|Some(*action)==previous).map_or(if shift{targets.len()-1}else{0},|index|if shift{(index+targets.len()-1)%targets.len()}else{(index+1)%targets.len()});
        campus_focus(hwnd,targets[next].0);InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if app.login.focus==Focus::None&&matches!(wp,0x0d|0x20|0x28){
        if let Some((action,r))=targets.into_iter().find(|(action,_)|Some(*action)==app.fusion.tab_focus){
            if wp==0x28&&action!=Action::Campus(Hit::Role){return false;}
            reveal_current(app);campus_keyboard_click(hwnd,r,action);if state(hwnd).fusion.page==Page::Campus&&!state(hwnd).in_panel{campus_focus(hwnd,action);}
            InvalidateRect(hwnd,std::ptr::null(),0);return true;
        }
    }
    false
}
pub(super) unsafe fn panel_key(hwnd:HWND,wp:WPARAM,ctrl:bool)->bool{
    let app=state(hwnd);if !app.in_panel{return false;}
    let shift=windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10)<0;
    if !ctrl&&matches!(wp,0x21|0x22)&&!app.pstate.pick_open{
        if !commit_edit(app){InvalidateRect(hwnd,std::ptr::null(),0);return true;}app.pstate.cancel_edit();
        let geo=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);let distance=(geo.card.h-pv::ROW_H).max(pv::ROW_H);pv::scroll_by(&geo,&mut app.pstate,if wp==0x21{-distance}else{distance});InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    pv::reveal_focus(hwnd,app.dpi,&mut app.pstate);
    let geo=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);
    if wp==0x09{
        if !commit_edit(app){InvalidateRect(hwnd,std::ptr::null(),0);return true;}
        app.pstate.pick_open=false;
        if ctrl{
            let pages=[0,3,4,1,2,5];let current=pages.iter().position(|page|*page==app.pstate.page).unwrap_or(0);
            let index=if shift{(current+5)%6}else{(current+1)%6};
            keyboard_click(hwnd,geo.tabs[pages[index]]);state(hwnd).pstate.keyboard_focus=true;
        }else{
            let targets=pv::focus_targets(&geo);let previous=pv::focus_field(app.pstate.page,app.pstate.focus);
            let next=targets.iter().position(|(field,_)|*field==previous).map_or(if shift{targets.len()-1}else{0},|index|if shift{(index+targets.len()-1)%targets.len()}else{(index+1)%targets.len()});
            let field=targets[next].0;app.pstate.cancel_edit();app.pstate.focus=field;app.pstate.keyboard_focus=true;
            pv::reveal_focus(hwnd,app.dpi,&mut app.pstate);
            if pv::rows(app.pstate.page).iter().any(|(_,f,kind)|*f==field&&*kind==pv::Kind::Text){
                let value=match field{pv::Field::WifiPwd=>app.cfg.wifi.password.clone(),pv::Field::VpnPassword=>crate::cfg::unprotect(&app.cfg.vpn.password_enc),_=>pv::field_text(&app.cfg,field,"",false)};
                app.pstate.begin_edit(field,value);app.pstate.edit(|editor,text|editor.select_all(text));refresh_panel_scroll(app);
            }
        }
        state(hwnd).char_decoder.clear();InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if ctrl||app.pstate.editing||app.pstate.pick_open{return false;}
    let field=pv::focus_field(app.pstate.page,app.pstate.focus);
    if pv::is_slider(field)&&matches!(wp,0x25|0x27|0x24|0x23){
        let value=match wp{0x24=>0.0,0x23=>100.0,_=>pv::slider_val(&app.cfg,field)+if wp==0x25{-5.0}else{5.0}};
        pv::set_slider(&mut app.cfg,field,value);
        if matches!(field,pv::Field::BgBlur|pv::Field::SheetBlur){if let Some(g)=app.gfx.as_mut(){g.refresh_blurs(app.cfg.appearance.blur,app.cfg.appearance.sheet_blur);}}
    }else if pv::rows(app.pstate.page).iter().any(|(_,f,kind)|*f==field&&*kind==pv::Kind::Radio)&&matches!(wp,0x25|0x27|0x26|0x28|0x24|0x23){
        let options:Vec<_>=pv::focus_targets(&geo).into_iter().filter(|(f,_)|matches!(f,pv::Field::CloseToTray|pv::Field::DisconnectOnClose|pv::Field::KeepAlive)).collect();
        let current=options.iter().position(|(f,_)|*f==field).unwrap_or(0);let count=options.len();
        let next=match wp{0x24=>0,0x23=>count-1,0x25|0x26=>(current+count-1)%count,_=>(current+1)%count};let target=options[next].0;app.pstate.focus=target;pv::reveal_focus(hwnd,app.dpi,&mut app.pstate);let updated=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);let r=pv::focus_targets(&updated).into_iter().find(|(f,_)|*f==target).unwrap().1;keyboard_click(hwnd,r);
    }else if let Some((index,(_,_,kind)))=pv::rows(app.pstate.page).iter().enumerate().find(|(_,(_,f,kind))|*f==field&&pv::segment_count(*kind)>0){
        if !matches!(wp,0x25|0x27|0x24|0x23|0x20|0x0d){return false;}
        let count=pv::segment_count(*kind);let current=pv::seg_sel(&app.cfg,field);
        let next=match wp{0x24=>0,0x23=>count-1,0x25=>(current+count-1)%count,_=>(current+1)%count};
        let r=pv::ctl_rect(&geo,app.dpi,index);let width=r.w/count as i32;
        keyboard_click(hwnd,login::R{x:r.x+next as i32*width,w:width,..r});
    }else if matches!(wp,0x20|0x0d){
        let Some((_,r))=pv::focus_targets(&geo).into_iter().find(|(f,_)|*f==field)else{return false;};keyboard_click(hwnd,r);
    }else{return false;}
    state(hwnd).pstate.keyboard_focus=true;InvalidateRect(hwnd,std::ptr::null(),0);true
}

pub(super) unsafe fn key(hwnd:HWND,wp:WPARAM,ctrl:bool)->bool{let app=state(hwnd);if app.in_panel{return false;}let shift=windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x10)<0;
    if ctrl&&wp==0x09{let current=match app.fusion.page{Page::Campus=>0,Page::Vpn=>1,Page::Monitor=>2,Page::Logs=>3};top_action(hwnd,if shift{(current+4)%5}else{(current+1)%5});return true;}
    if !ctrl&&matches!(wp,0x21|0x22)&&app.fusion.choices.is_none()&&!app.login.role_open&&!(app.fusion.page==Page::Logs&&app.fusion.tab_focus==Some(Action::LogTable)){
        let view=view_for_app(app);if view.limit()>0{let step=(view.body().h-48).max(48);app.fusion.page_scroll[crate::viewport::index(app.fusion.page)]=(view.scroll+if wp==0x21{-step}else{step}).clamp(0,view.limit());InvalidateRect(hwnd,std::ptr::null(),0);return true;}
    }
    if app.fusion.page==Page::Campus{return campus_key(hwnd,wp,ctrl,shift);}app.fusion.reconcile_focus();
    if let Some((choice,index))=app.fusion.choices {
        let count=crate::fusion_view::choice_labels(choice).len();
        match wp {
            0x26=>app.fusion.choices=Some((choice,(index+count-1)%count)),
            0x28=>app.fusion.choices=Some((choice,(index+1)%count)),
            0x24=>app.fusion.choices=Some((choice,0)),0x23=>app.fusion.choices=Some((choice,count-1)),
            0x0d|0x20=>choose(app,choice,index),0x1b=>app.fusion.choices=None,0x09=>{app.fusion.choices=None;app.fusion.next_focus(shift);app.char_decoder.clear();},_=>{},
        }
        reveal_current(app);InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if wp==0x09{
        app.fusion.next_focus(shift);app.char_decoder.clear();refresh_scroll(app);
        InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if app.fusion.page==Page::Monitor&&app.fusion.chart.aggregated()&&wp==0x1b&&(app.fusion.hour_pin.is_some()||app.fusion.hour_hover.is_some()){
        app.fusion.hour_pin=None;app.fusion.hour_hover=None;InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if app.fusion.page==Page::Monitor&&app.fusion.chart.aggregated()&&app.fusion.tab_focus==Some(Action::ChartPlot){
        let now=crate::chart_view::now(&app.fusion);let count=crate::chart_view::count(&app.fusion);let current=app.fusion.hour_pin.or(app.fusion.hour_hover).unwrap_or(now);
        let selected=match wp{0x25=>Some(current.saturating_sub(1).max(now.saturating_sub(count-1))),0x27=>Some((current+1).min(now)),0x24=>Some(now.saturating_sub(count-1)),0x23=>Some(now),0x0d|0x20=>Some(current),_=>None};
        if let Some(hour)=selected{app.fusion.hour_pin=Some(hour);app.fusion.hour_hover=None;InvalidateRect(hwnd,std::ptr::null(),0);return true;}
    }
    if app.fusion.tab_focus==Some(Action::LogTable)&&app.fusion.page==Page::Logs{
        let count=crate::fusion_view::log_visible(&layout_for_app(hwnd));
        let step=match wp{0x26=>Some(-1),0x28=>Some(1),0x21=>Some(-(count as i32)),0x22=>Some(count as i32),0x24=>Some(i32::MIN),0x23=>Some(i32::MAX),_=>None};
        if let Some(step)=step{app.fusion.select_log(step,count);reveal_current(app);InvalidateRect(hwnd,std::ptr::null(),0);return true;}
    }
    if app.fusion.focus==Input::None&&matches!(wp,0x0d|0x20){
        if let Some(action)=app.fusion.tab_focus.filter(|action|app.fusion.action_enabled(*action)){reveal_current(app);activate(hwnd,action);}
        else if wp==0x0d&&app.fusion.page==Page::Vpn&&!app.fusion.vpn.active(){start_vpn(hwnd);}
        InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if wp==0x75&&matches!(app.fusion.page,Page::Logs|Page::Monitor) {
        app.fusion.open_choices(if app.fusion.page==Page::Monitor{crate::fusion_view::Choice::Scope}else if shift{crate::fusion_view::Choice::Level}else{crate::fusion_view::Choice::Source});
        app.fusion.keyboard_focus=true;
        reveal_current(app);
        InvalidateRect(hwnd,std::ptr::null(),0);return true;
    }
    if ctrl&&app.fusion.focus!=Input::None{match wp{
        0x41=>app.fusion.edit(|e,t|e.select_all(t)),0x43|0x58=>{if matches!(app.fusion.focus,Input::Password|Input::Code){app.fusion.message="为保护凭据，不复制密码或验证码".into();}else if let Some((text,editor))=app.fusion.input(){let value=editor.selected(text);if !value.is_empty(){match crate::clipboard::set_text(hwnd,&value){Ok(())if wp==0x58=>app.fusion.edit(|e,t|{e.delete_selection(t);}),Err(e)=>app.fusion.message=e,_=>{}}}}},
        0x56=>{let value=crate::clipboard::get_text().chars().filter(|c|!c.is_control()).collect::<String>();insert(app,&value);},0x5a=>app.fusion.edit(|e,t|if shift{e.redo(t)}else{e.undo(t)}),0x59=>app.fusion.edit(|e,t|e.redo(t)),_=>{},
    }}else{match wp{0x08=>app.fusion.edit(|e,t|e.backspace(t)),0x2e=>app.fusion.edit(|e,t|e.delete(t)),0x25=>app.fusion.edit(|e,t|e.move_left(t,shift)),0x27=>app.fusion.edit(|e,t|e.move_right(t,shift)),0x24=>app.fusion.edit(|e,t|e.home(t,shift)),0x23=>app.fusion.edit(|e,t|e.end(t,shift)),0x1b=>{if app.fusion.page==Page::Logs{navigate(hwnd,app.fusion.return_page);}else{app.fusion.focus=Input::None;app.fusion.tab_focus=None;app.fusion.keyboard_focus=false;}},0x0d=>{if matches!(app.fusion.vpn,VpnState::WaitingCode{..}){vpn_command(hwnd,srun_vpn_core::runtime::Command::SubmitCode(app.fusion.code.clone()));}else if app.fusion.page==Page::Vpn&&!app.fusion.vpn.active(){start_vpn(hwnd);}},_=>{}}}refresh_scroll(state(hwnd));InvalidateRect(hwnd,std::ptr::null(),0);true}

pub(super) fn vpn_active(app:&App)->bool {
    app.vpn_preflight.is_some()||app.fusion.vpn.active()||app.vpn_client.as_ref().is_some_and(|client|client.active())
}
pub(super) fn vpn_needs_local_cleanup(app:&App)->bool {
    if app.vpn_preflight.is_some(){return false;}
    app.vpn_recovery_pending||app.vpn_client.as_ref().map_or_else(||app.fusion.vpn.active(),|client|client.needs_local_cleanup())
}
pub(super) fn cancel_vpn_preflight(app:&mut App){
    if app.vpn_preflight.take().is_some(){app.fusion.vpn=VpnState::Offline;app.fusion.vpn_started=None;app.fusion.message="VPN 连接已取消".into();VPN_RUNNING.store(false,Ordering::Release);}
}
pub(super) unsafe fn vpn_command(hwnd:HWND,command:srun_vpn_core::runtime::Command) {
    let app=state(hwnd);
    let stage=match command{srun_vpn_core::runtime::Command::SubmitCode(_)=>"正在验证学校验证码",srun_vpn_core::runtime::Command::ResendCode=>"正在请求新的验证码",_=>"正在处理 VPN 请求"};
    if let Some(client)=app.vpn_client.as_mut(){match client.command(command){Err(error)=>app.fusion.message=error,Ok(())=>{app.fusion.vpn=VpnState::Connecting(stage.into());app.fusion.message.clear();app.fusion.reconcile_focus();}}}
}
pub(super) unsafe fn disconnect_vpn(hwnd:HWND) {
    let app=state(hwnd);app.vpn_retry.stop();app.vpn_retry_ready=false;app.vpn_auto_pending=false;app.fusion.reconnect_secs=None;
    if app.vpn_preflight.is_some(){cancel_vpn_preflight(app);return;}
    if !vpn_active(app){app.fusion.vpn=VpnState::Offline;app.fusion.message="自动重连已取消".into();return;}
    if let Some(client)=app.vpn_client.as_mut(){match client.disconnect(){
        Ok(())=>{app.fusion.vpn=VpnState::Disconnecting;app.fusion.message="正在恢复网络并断开 VPN".into();},
        Err(message)=>{app.fusion.message=message.clone();app.fusion.vpn=VpnState::Failed{message,cleanup_pending:true};}
    }}
}
pub(super) unsafe fn start_vpn(hwnd:HWND) {
    connect_vpn(hwnd,false);
}
fn vpn_adapter<'a>(choice:&str,adapters:&'a[crate::netstat::Adapter])->Option<&'a crate::netstat::Adapter>{
    let usable=|adapter:&crate::netstat::Adapter|adapter.ipv4.parse::<std::net::Ipv4Addr>().is_ok_and(|ip|!ip.is_unspecified()&&!ip.is_loopback()&&!ip.is_link_local()&&!ip.is_multicast()&&!ip.is_broadcast());
    let choice=choice.trim();
    if choice.is_empty()||choice=="auto"{
        adapters.iter().find(|a|a.is_wlan&&a.ssid.as_ref().is_some_and(|ssid|!ssid.is_empty())&&usable(a)).or_else(||{let ethernet=wired_snapshot().lock().unwrap();adapters.iter().find(|a|a.guid.trim_matches(['{','}']).eq_ignore_ascii_case(&ethernet.sample.iface_id)&&usable(a))}).or_else(||adapters.iter().find(|a|usable(a)))
    }else{adapters.iter().find(|a|a.guid.eq_ignore_ascii_case(choice)&&usable(a))}
}
fn vpn_source(choice:&str,adapters:&[crate::netstat::Adapter])->Option<std::net::Ipv4Addr>{vpn_adapter(choice,adapters)?.ipv4.parse().ok()}
fn vpn_connection(vpn:&crate::cfg::Vpn,adapters:&[crate::netstat::Adapter])->Option<crate::fusion_view::VpnConnection>{
    let adapter=vpn_adapter(&vpn.source_iface,adapters)?;
    Some(crate::fusion_view::VpnConnection{server:vpn.server.clone(),source:adapter.ipv4.parse().ok()?,
        network:adapter.ssid.as_deref().filter(|s|!s.is_empty()).unwrap_or(if adapter.name.is_empty(){"选定网卡"}else{&adapter.name}).into(),preserve_proxy:vpn.preserve_proxy})
}
unsafe fn connect_vpn(hwnd:HWND,automatic:bool) {
    let app=state(hwnd);refresh(app);if vpn_active(app){return;}
    if app.vpn_recovery_pending{app.fusion.message="正在核对上次网络恢复记录，请稍候".into();return;}
    if app.exit_all||app.campus_after_vpn.is_some()||app.sessions.iter().any(|s|s.busy){app.fusion.message="请等待校园网操作结束后再连接 VPN".into();return;}
    if std::env::var_os("SRUN_TEST_MODE").is_some(){app.fusion.message="离线自检：未发送真实 VPN 请求".into();return;}
    let key=crate::campus_env::network_key(&crate::netstat::list_adapters());
    if key.is_empty(){app.fusion.message="当前没有可用网络，请先连接网络".into();return;}
    let(send,receive)=std::sync::mpsc::sync_channel(1);let owned=key.clone();
    match std::thread::Builder::new().name("vpn-campus-preflight".into()).spawn(move||{
        let(status,source)=crate::campus_env::discover();let _=send.send(crate::campus_env::Snapshot{key:owned,status,source,checked:Some(std::time::Instant::now()),checking:false});
    }){
        Ok(_)=>{app.vpn_preflight=Some((automatic,key,receive));app.fusion.connection=None;app.fusion.vpn_started=Some(std::time::Instant::now());app.fusion.vpn=VpnState::Connecting("正在直连检查校园内网…".into());app.fusion.message="检查完成后继续，可随时取消".into();VPN_RUNNING.store(true,Ordering::Release);},
        Err(error)=>app.fusion.message=format!("校园内网检查未能启动：{error}"),
    }
}
unsafe fn poll_vpn_preflight(hwnd:HWND){
    let app=state(hwnd);if app.settings_confirm.is_some(){return;}let Some((_,_,receive))=&app.vpn_preflight else{return;};
    let result=match receive.try_recv(){Ok(result)=>Ok(result),Err(std::sync::mpsc::TryRecvError::Empty)=>return,Err(_)=>Err("校园内网检查未完成，请重试")};
    let(automatic,key,_)=app.vpn_preflight.take().unwrap();app.fusion.vpn=VpnState::Offline;VPN_RUNNING.store(false,Ordering::Release);
    if app.exit_all||app.campus_after_vpn.is_some(){return;}
    if key!=crate::campus_env::network_key(&crate::netstat::list_adapters()){
        app.vpn_retry.stop();app.fusion.reconnect_secs=None;app.fusion.message="检查期间网络已改变，请重新连接 VPN".into();return;
    }
    let result=match result{Ok(result)=>result,Err(error)=>{app.fusion.message=error.into();return;}};
    let message=if result.direct(){"本机可直达校园内网，跳过 VPN 认证".into()}else{match &result.status{
        crate::connectivity::Status::Restricted=>"校园资源直连访问受限，继续尝试学校 VPN".into(),
        crate::connectivity::Status::Failed(error)=>format!("{error}，继续尝试学校 VPN"),
        _=>"本机校园可达性未确认，继续尝试学校 VPN".into(),
    }};
    crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Info,&message);
    *crate::campus_env::snapshot().lock().unwrap()=result.clone();app.fusion.environment=result;
    if app.fusion.environment.direct(){
        app.vpn_retry.stop();app.vpn_retry_ready=false;app.vpn_auto_pending=false;app.fusion.reconnect_secs=None;
        app.fusion.message="当前可直接访问校园内网，无需连接 VPN".into();app.settings_confirm=Some((Confirmation::CampusReachable,0));
        cancel_ime(hwnd);windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture();InvalidateRect(hwnd,std::ptr::null(),0);return;
    }
    begin_vpn(hwnd,automatic);
}
unsafe fn begin_vpn(hwnd:HWND,automatic:bool){
    let app=state(hwnd);
    if vpn_active(app)||app.exit_all||app.campus_after_vpn.is_some()||app.sessions.iter().any(|s|s.busy){return;}
    if app.fusion.username.trim().is_empty()||app.fusion.password.is_empty(){app.fusion.message="请填写 VPN 账号与密码".into();return;}
    let mut config=committed_config(app).vpn.clone();
    if !automatic&&!app.in_panel{config.internet_only_campus=app.fusion.internet_only_campus;}
    if let Err(error)=config.validate(){app.fusion.message=error;return;}
    config.username=app.fusion.username.trim().into();config.remember_password=app.fusion.remember;
    if let Err(error)=config.set_password(&app.fusion.password){app.fusion.message=error;return;}
    if !app.in_panel{
        app.cfg.vpn=config.clone();
        if !save_app(app){
            app.cfg.vpn.internet_only_campus=app.saved_cfg.vpn.internet_only_campus;
            app.fusion.message="VPN 设置保存失败，输入已保留。详情见日志".into();
            return;
        }
    }
    if std::env::var_os("SRUN_TEST_MODE").is_some(){app.fusion.message="离线自检：未发送真实 VPN 请求".into();return;}
    let adapters=snap_for(Mode::Dhcp).lock().unwrap().adapters.clone();
    let Some(connection)=vpn_connection(&config,&adapters)else{app.fusion.message="连接出口尚无可用 IPv4，请在设置中选择可用网卡".into();return;};
    if app.vpn_client.is_none(){match crate::vpn_client::Client::spawn(){Ok(client)=>app.vpn_client=Some(client),Err(error)=>{app.fusion.message=format!("VPN 后台启动失败：{error}");return;}}}
    let mut options=srun_vpn_core::runtime::Options::new(connection.server.clone(),app.fusion.username.trim().to_owned(),app.fusion.password.clone(),connection.source);
    options.proxy_bind=std::net::SocketAddr::from(([127,0,0,1],config.proxy_port));
    match app.vpn_client.as_mut().unwrap().connect_with_mode(options,connection.preserve_proxy,config.internet_only_campus){
        Ok(())=>{VPN_RUNNING.store(true,Ordering::Release);if !automatic{app.vpn_retry.start();app.vpn_retry_ready=false;}app.fusion.internet_only_campus=config.internet_only_campus;app.fusion.source_ipv4=connection.source.to_string();app.fusion.source_network=connection.network.clone();app.fusion.vpn_started=Some(std::time::Instant::now());app.fusion.connection=Some(connection);app.fusion.reconnect_secs=None;app.fusion.vpn=VpnState::Connecting("正在准备校园分流".into());app.fusion.reconcile_focus();app.fusion.message.clear();},
        Err(message)=>app.fusion.message=message,
    }
}
pub(super) fn internet_mode_applied(app:&mut App,result:Result<bool,String>){
    match result{
        Ok(only)=>{
            app.fusion.internet_only_campus=only;
            // A live network acknowledgement is committed independently of settings drafts.
            app.fusion.message=match save_internet_mode(app,only){
                Ok(())=>if only{"整机公网已阻断，仅保留校园 VPN 所需连接"}else{"公网访问已恢复，校园 VPN 保持连接"}.into(),
                Err(error)=>{crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Warning,&format!("网络方式已生效，但偏好保存失败：{error}"));"网络方式已切换，但偏好保存失败；当前模式仍生效".into()},
            };
        },Err(error)=>app.fusion.message=error,
    }
}
pub(super) unsafe fn poll_vpn(hwnd:HWND) {
    poll_vpn_preflight(hwnd);
    let app=state(hwnd);let events=app.vpn_client.as_mut().map(|client|client.poll()).unwrap_or_default();
    if let Some(result)=app.vpn_client.as_mut().and_then(|client|client.take_mode_result()){
        internet_mode_applied(app,result);
    }
    for event in events{use srun_vpn_core::runtime::EventKind;match event{
        EventKind::Connecting{stage}=>{
            if stage.contains("验证码"){app.fusion.message=stage.clone();crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Info,&stage);}
            if !app.vpn_stop_after_disconnect{app.fusion.vpn=VpnState::Connecting(stage);}else{app.fusion.message=stage;}
        },
        EventKind::WaitingCode{resend_after,delivery_reported}=>{
            app.vpn_retry.success();app.vpn_retry_ready=false;app.fusion.set_code_wait(resend_after as u64,delivery_reported);
            let operation=app.vpn_client.as_ref().map(|client|client.operation()).unwrap_or(0);
            if operation!=app.vpn_notified_operation&&std::env::var_os("SRUN_TEST_MODE").is_none(){if let Some(tray)=app.tray.as_mut(){let _=tray.notify_verification();}app.vpn_notified_operation=operation;}
        },
        EventKind::Connected{virtual_ip,proxy_address,pac_url,policy_limited}=>{
            app.fusion.vpn=VpnState::Connected{address:virtual_ip.to_string(),proxy:proxy_address.to_string(),pac:pac_url,policy_limited};
            app.fusion.connected_at=Some(std::time::Instant::now());app.fusion.code.clear();app.fusion.code_edit=crate::text_edit::TextEdit::default();
            app.vpn_retry.success();app.vpn_retry_ready=true;
            app.fusion.message=format!("校园分流已应用；{}{}",app.fusion.internet_path(),if policy_limited{"，部分校园资源暂不支持"}else{""});
            crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Success,"校园内网隧道与系统分流已就绪");
        },
        EventKind::Stats(stats)=>{app.fusion.vpn_sample_id=app.fusion.vpn_sample_id.wrapping_add(1);app.fusion.rx=Some(stats.bytes_received);app.fusion.tx=Some(stats.bytes_sent);app.fusion.rx_bps=Some(stats.download_bytes_per_second as f64);app.fusion.tx_bps=Some(stats.upload_bytes_per_second as f64);},
        EventKind::Disconnected{logout_confirmed:true}=>{
            app.fusion.vpn=VpnState::Offline;app.fusion.end_vpn_session();
            app.fusion.internet_only_campus=app.cfg.vpn.internet_only_campus;
            app.fusion.message="VPN 已结束，本机网络已恢复".into();app.fusion.code.clear();
        },
        EventKind::Disconnected{logout_confirmed:false}=>{
            app.fusion.message="本机连接已结束，学校注销尚未确认，请重试断开".into();
            app.fusion.vpn=VpnState::Failed{message:app.fusion.message.clone(),cleanup_pending:true};
        },
        EventKind::Failed{message,cleanup_pending}=>{
            crate::event_log::record(crate::event_log::Source::Vpn,crate::event_log::Level::Error,&message);
            app.fusion.message=message.clone();app.fusion.vpn=VpnState::Failed{message,cleanup_pending};
            if !cleanup_pending{app.fusion.end_vpn_session();}
        },
    }}
    VPN_RUNNING.store(vpn_needs_local_cleanup(app)||app.vpn_preflight.is_some(),Ordering::Release);
    if let Some(client)=app.vpn_client.as_ref(){app.fusion.vpn_remote_pending=!client.needs_local_cleanup()&&!client.logout_confirmed();}
    app.fusion.reconcile_focus();
    if app.vpn_auto_pending&&!app.vpn_recovery_pending&&!vpn_active(app)&&!app.exit_all&&app.campus_after_vpn.is_none()&&!app.sessions.iter().any(|s|s.busy){
        refresh(app);
        if app.fusion.username.is_empty()||app.fusion.password.is_empty(){app.vpn_auto_pending=false;app.fusion.message="VPN 自动连接需要已保存的账号与密码".into();}
        else if vpn_source(&committed_config(app).vpn.source_iface,&snap_for(Mode::Dhcp).lock().unwrap().adapters).is_some(){app.vpn_auto_pending=false;start_vpn(hwnd);}
        else{app.fusion.message="VPN 自动连接正在等待所选出口取得 IPv4 地址".into();}
    }
    let app=state(hwnd);let now=std::time::Instant::now();
    if !committed_config(app).vpn.auto_reconnect{app.vpn_retry.due=None;app.fusion.reconnect_secs=None;}
    if committed_config(app).vpn.auto_reconnect&&app.vpn_retry_ready&&app.vpn_retry.desired&&!vpn_active(app)&&!app.exit_all{
        app.vpn_retry.schedule(now);app.fusion.reconnect_secs=app.vpn_retry.due.map(|due|due.saturating_duration_since(now).as_secs());
        if let Some(seconds)=app.fusion.reconnect_secs{app.fusion.message=format!("VPN 连接中断，{seconds} 秒后重连；可取消自动重连");}
        if app.vpn_retry.take_due(now){connect_vpn(hwnd,true);}
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn active_connection_metadata_uses_the_exact_selected_source(){
        let mut vpn=crate::cfg::Vpn::default();vpn.server="active.synthetic.example".into();vpn.source_iface="wired".into();vpn.preserve_proxy=true;
        let mut adapters=vec![crate::netstat::Adapter{name:"wired adapter".into(),guid:"wired".into(),ipv4:"192.0.2.2".into(),is_wlan:false,ssid:None},crate::netstat::Adapter{name:"wifi adapter".into(),guid:"wifi".into(),ipv4:"192.0.2.9".into(),is_wlan:true,ssid:Some("unselected hotspot".into())}];
        let connection=vpn_connection(&vpn,&adapters).unwrap();assert_eq!(connection.source,vpn_source("wired",&adapters).unwrap());assert_eq!(connection.network,"wired adapter");
        vpn.server="next.synthetic.example".into();vpn.source_iface="wifi".into();vpn.preserve_proxy=false;adapters[0].name="renamed".into();
        assert_eq!(connection.server,"active.synthetic.example");assert!(connection.preserve_proxy);assert_eq!(connection.network,"wired adapter");
        let next=vpn_connection(&vpn,&adapters).unwrap();assert_eq!(next.source,"192.0.2.9".parse::<std::net::Ipv4Addr>().unwrap());assert_eq!(next.network,"unselected hotspot");assert!(!next.preserve_proxy);
    }
    #[test]fn selected_vpn_source_waits_for_its_own_address_and_never_falls_back(){
        let adapter=|guid:&str,ip:&str|crate::netstat::Adapter{name:guid.into(),guid:guid.into(),ipv4:ip.into(),is_wlan:true,ssid:Some("synthetic".into())};
        let mut adapters=vec![adapter("selected","169.254.1.2"),adapter("other","192.0.2.2")];
        assert_eq!(vpn_source("selected",&adapters),None);assert_eq!(vpn_source("auto",&adapters),Some("192.0.2.2".parse().unwrap()));
        adapters[0].ipv4="192.0.2.9".into();assert_eq!(vpn_source("SELECTED",&adapters),Some("192.0.2.9".parse().unwrap()));
        adapters.remove(0);assert_eq!(vpn_source("selected",&adapters),None);
    }
}
