//! 隔离配置上的 Win32 消息集成自检。不是物理鼠标或真实 IME 验收。
use super::*;

unsafe fn key(hwnd: HWND, value: usize, ctrl: bool, shift: bool) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardState,SetKeyboardState};
    let mut original=[0u8;256]; GetKeyboardState(original.as_mut_ptr());
    let mut modified=[0u8;256];
    modified[0x11]=if ctrl {0x80} else {0}; modified[0x10]=if shift {0x80} else {0};
    SetKeyboardState(modified.as_ptr());
    wndproc(hwnd,WM_KEYDOWN,value,0);
    SetKeyboardState(original.as_ptr());
}
unsafe fn chars(hwnd: HWND, value: &str) {
    for c in value.encode_utf16() { wndproc(hwnd,WM_CHAR,c as usize,0); }
}

unsafe fn click(hwnd: HWND, rect: login::R) {
    let scale=state(hwnd).dpi;
    let x=((rect.x as f32+rect.w as f32/2.0)*scale).round() as i32;
    let y=((rect.y as f32+rect.h as f32/2.0)*scale).round() as i32;
    let point=((y as isize & 0xffff)<<16)|(x as isize & 0xffff);
    wndproc(hwnd,WM_LBUTTONDOWN,1,point); wndproc(hwnd,WM_LBUTTONUP,0,point);
}

pub unsafe fn benchmark_panel(hwnd: HWND,dir:&str) -> Result<(),String> {
    let mut rows=Vec::new();
    for n in 0..21 {
        let saves=UI_CONFIG_WRITES.load(Ordering::Relaxed);
        let t=std::time::Instant::now();
        let view=fusion_actions::view_for_app(state(hwnd));let rect=fusion_view::layout(view.w,view.h).nav[4];
        click(hwnd,rect);
        let opened=t.elapsed().as_micros();
        let draw=std::time::Instant::now(); wndproc(hwnd,WM_PAINT,0,0);
        let open_paint=draw.elapsed().as_micros();
        let t=std::time::Instant::now();
        let rect=pv::geom(hwnd,state(hwnd).dpi,state(hwnd).pstate.page).foot[2];
        click(hwnd,rect);
        let closed=t.elapsed().as_micros();
        let draw=std::time::Instant::now(); wndproc(hwnd,WM_PAINT,0,0);
        let close_paint=draw.elapsed().as_micros();
        rows.push(serde_json::json!({"iteration":n,"open_us":opened,"open_paint_us":open_paint,
            "close_us":closed,"close_paint_us":close_paint,"config_writes":UI_CONFIG_WRITES.load(Ordering::Relaxed)-saves}));
    }
    std::fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    std::fs::write(Path::new(dir).join("panel_timing.json"),serde_json::to_vec_pretty(&rows).unwrap()).map_err(|e|e.to_string())?;
    Ok(())
}

pub unsafe fn run(hwnd: HWND, dir: &str) -> Result<(),String> {
    if std::env::var_os("SRUN_TEST_MODE").is_none() { return Err("UI 自检必须设置 SRUN_TEST_MODE 并使用独立配置".into()); }
    if std::env::var_os("SRUN_PANEL_BENCH").is_some() { benchmark_panel(hwnd,dir)?; }
    let mut results=Vec::new();
    macro_rules! check { ($name:expr,$condition:expr) => {{
        if !$condition { return Err(format!("{}\nFAIL {}",results.join("\n"),$name)); }
        results.push(format!("PASS {}",$name));
    }}; }
    state(hwnd).cfg.app.auto_reconnect=true;
    set_login_focus(state(hwnd),Focus::Password); chars(hwnd,"SyntheticSecret!"); chars(hwnd,"x");
    set_login_focus(state(hwnd),Focus::Account); key(hwnd,0x5a,true,false);
    check!("password history cannot appear in account",state(hwnd).login.account.is_empty());
    chars(hwnd,"SyntheticAccount"); key(hwnd,0x41,true,false); chars(hwnd,"替换😀");
    check!("Ctrl+A replaces selection and UTF16 input stays intact",state(hwnd).login.account=="替换😀");
    key(hwnd,0x5a,true,false); key(hwnd,0x59,true,false);
    check!("redo returns field text",state(hwnd).login.account=="替换😀");
    let remembered=state(hwnd).login.remember;
    key(hwnd,0x20,false,false); chars(hwnd," ");
    check!("space edits text without toggling remember",state(hwnd).login.remember==remembered && state(hwnd).login.account.ends_with(' '));
    key(hwnd,0x09,false,false);
    check!("Tab changes field",state(hwnd).login.focus==Focus::Password);
    key(hwnd,0x43,true,false);
    check!("password copy is blocked before touching clipboard",state(hwnd).status.contains("不复制"));

    enter_panel(hwnd);
    let original=state(hwnd).cfg.auth.server.clone();
    state(hwnd).pstate.begin_edit(pv::Field::Server,original.clone());
    chars(hwnd,"changed"); key(hwnd,0x1b,false,false);
    check!("Esc cancels panel draft without changing configuration",state(hwnd).cfg.auth.server==original && !state(hwnd).pstate.editing);
    state(hwnd).pstate.begin_edit(pv::Field::Server,original.clone());
    key(hwnd,0x41,true,false); chars(hwnd,"127.0.0.1:18081"); key(hwnd,0x0d,false,false);
    check!("Enter commits panel draft without saving",state(hwnd).cfg.auth.server=="127.0.0.1:18081"&&crate::cfg::load_cfg_result()?.auth.server==original);
    click(hwnd,pv::geom(hwnd,state(hwnd).dpi,0).foot[1]);
    check!("explicit Save persists panel text",crate::cfg::load_cfg_result()?.auth.server=="127.0.0.1:18081");
    let mut min: MINMAXINFO=std::mem::zeroed();
    wndproc(hwnd,WM_GETMINMAXINFO,0,&mut min as *mut _ as isize);
    check!("settings minimum height matches geometry",min.ptMinTrackSize.y>=(pv::page_min_height(0) as f32*state(hwnd).dpi) as i32);
    state(hwnd).char_decoder.feed(0xd83d);
    exit_panel(hwnd);
    set_login_focus(state(hwnd),Focus::Account);
    let before=state(hwnd).login.account.clone();
    wndproc(hwnd,WM_CHAR,0xde00,0);
    check!("pending surrogate never crosses panel exit",state(hwnd).login.account==before);
    state(hwnd).login.account_edit.begin_drag(0,0,false);
    wndproc(hwnd,WM_CAPTURECHANGED,0,0);
    check!("capture loss ends selection drag",!state(hwnd).login.account_edit.dragging);

    state(hwnd).op_seq=50; state(hwnd).busy=true;
    post_event(hwnd,PendingEvent::Connect{seq:49,ok:true,msg:"stale".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("stale connection result cannot complete current operation",state(hwnd).busy && !state(hwnd).connected);
    state(hwnd).retry.start();
    post_event(hwnd,PendingEvent::Connect{seq:50,ok:false,msg:"synthetic failure".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("failed connection schedules a future retry",!state(hwnd).busy && state(hwnd).retry.due.is_some());
    state(hwnd).retry.stop();
    post_event(hwnd,PendingEvent::Connect{seq:50,ok:true,msg:"synthetic success".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("UI thread applies successful connection result",state(hwnd).connected && state(hwnd).session_active && state(hwnd).connected_at.is_some());
    // 停探测，避免自检退出前产生任何目标外请求。
    probe_on(state(hwnd).active_mode).store(false,Ordering::SeqCst);
    post_event(hwnd,PendingEvent::Disconnect{seq:50,ok:true,auth_ok:true,wifi_ok:true,msg:"已断开；Wi-Fi 已断开".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("disconnect clears session",!state(hwnd).connected && !state(hwnd).session_active && state(hwnd).active_cfg.is_none());

    state(hwnd).op_seq=51; state(hwnd).busy=true; state(hwnd).connected=true; state(hwnd).session_active=true;
    probe_on(state(hwnd).active_mode).store(true,Ordering::SeqCst);
    post_event(hwnd,PendingEvent::Disconnect{seq:51,ok:false,auth_ok:true,wifi_ok:false,msg:"已断开；Wi-Fi 断开失败：synthetic".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("auth logout clears session even when Wi-Fi disconnect fails",
        !state(hwnd).connected && !state(hwnd).session_active && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst)
            && state(hwnd).status.contains("Wi-Fi 断开失败"));

    state(hwnd).op_seq=52; state(hwnd).busy=true; state(hwnd).connected=true; state(hwnd).session_active=true;
    state(hwnd).active_cfg=Some(state(hwnd).cfg.clone());
    state(hwnd).active_password="Synthetic-retained-session".into();
    probe_on(state(hwnd).active_mode).store(false,Ordering::SeqCst);
    post_event(hwnd,PendingEvent::Disconnect{seq:51,ok:true,auth_ok:true,wifi_ok:true,msg:"stale successful disconnect".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("stale successful disconnect cannot clear the current session or complete the pending operation",
        state(hwnd).busy && state(hwnd).connected && state(hwnd).session_active && state(hwnd).active_cfg.is_some()
            && state(hwnd).active_password=="Synthetic-retained-session" && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    post_event(hwnd,PendingEvent::Disconnect{seq:52,ok:false,auth_ok:false,wifi_ok:false,msg:"认证下线失败：synthetic".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("auth logout failure preserves session for retry",
        state(hwnd).connected && state(hwnd).session_active && state(hwnd).status.contains("认证下线失败")
            && state(hwnd).active_cfg.is_some() && state(hwnd).active_password=="Synthetic-retained-session");
    state(hwnd).connected=false; state(hwnd).session_active=false; state(hwnd).active_cfg=None;
    state(hwnd).active_password.clear(); state(hwnd).connected_at=None; state(hwnd).wifi_cleanup_pending=false;

    // 系统面板失去关联只暂停认证；保留明确的会话IP，清掉过期的连接展示。
    let saved_config=state(hwnd).cfg.clone();
    let mut wireless_session=saved_config.clone();
    wireless_session.app.mode="dhcp".into(); wireless_session.network.iface="auto".into();
    wireless_session.auth.server="127.0.0.1:18080".into();
    state(hwnd).active_cfg=Some(wireless_session);
    state(hwnd).authenticated_ip.clear(); state(hwnd).op_seq=80; state(hwnd).busy=true;
    post_event(hwnd,PendingEvent::SessionLink{seq:79,iface:"stale-interface".into(),ip:"198.51.100.79".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("stale session-link result cannot replace the current authentication interface or address",
        state(hwnd).active_cfg.as_ref().unwrap().network.iface=="auto" && state(hwnd).authenticated_ip.is_empty());
    state(hwnd).busy=false; state(hwnd).session_active=false; state(hwnd).connected=false; state(hwnd).link_paused=false;
    state(hwnd).retry.start(); let initial_retry_now=std::time::Instant::now(); state(hwnd).retry.schedule(initial_retry_now);
    let initial_due=state(hwnd).retry.due;
    reconcile_wifi_link(state(hwnd),Some(false),initial_retry_now);
    check!("an initial unassociated Wi-Fi attempt preserves its authorized retry instead of entering session-loss pause",
        !state(hwnd).link_paused && state(hwnd).retry.desired && state(hwnd).retry.due==initial_due
            && initial_due.is_some() && !state(hwnd).session_active && state(hwnd).authenticated_ip.is_empty());
    state(hwnd).retry.stop(); state(hwnd).busy=true;
    let session_guid="00000000-0000-0000-0000-000000000057";
    post_event(hwnd,PendingEvent::SessionLink{seq:80,iface:session_guid.into(),ip:"192.0.2.10".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("current session-link result freezes an automatic interface choice and authentication address",
        state(hwnd).active_cfg.as_ref().unwrap().network.iface==session_guid && state(hwnd).authenticated_ip=="192.0.2.10");
    state(hwnd).busy=false; state(hwnd).connected=true; state(hwnd).session_active=true;
    state(hwnd).connected_at=Some(std::time::Instant::now());
    state(hwnd).active_password="Synthetic-preserved-wireless-secret".into();
    state(hwnd).manual_off=false; state(hwnd).link_paused=false; state(hwnd).cfg.app.auto_reconnect=true;
    state(hwnd).login.ipv4="192.0.2.10".into(); state(hwnd).login.ipv6="2001:db8::10".into();
    state(hwnd).login.rx_bps=1200.0; state(hwnd).login.tx_bps=300.0;
    state(hwnd).login.used_rx=9000; state(hwnd).login.used_tx=800; state(hwnd).login.up_secs=20;
    state(hwnd).retry.start();
    let link_now=std::time::Instant::now(); state(hwnd).retry.schedule(link_now);
    let previous_due=state(hwnd).retry.due; probe_on(state(hwnd).active_mode).store(true,Ordering::SeqCst);
    reconcile_wifi_link(state(hwnd),None,link_now);
    check!("unknown Wi-Fi association does not invent a link loss",
        state(hwnd).connected && !state(hwnd).link_paused && state(hwnd).retry.due==previous_due
            && state(hwnd).login.ipv4=="192.0.2.10" && probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    reconcile_wifi_link(state(hwnd),Some(false),link_now);
    check!("lost Wi-Fi association pauses probes and retry while retaining the authenticated session",
        state(hwnd).link_paused && !state(hwnd).connected && state(hwnd).connected_at.is_none()
            && state(hwnd).session_active && state(hwnd).retry.desired && state(hwnd).retry.due.is_none()
            && state(hwnd).active_cfg.as_ref().unwrap().network.iface==session_guid
            && state(hwnd).authenticated_ip=="192.0.2.10" && state(hwnd).active_password=="Synthetic-preserved-wireless-secret"
            && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    check!("lost Wi-Fi association removes obsolete IP addresses, rates, totals and online duration",
        state(hwnd).login.ipv4.is_empty() && state(hwnd).login.ipv6.is_empty()
            && state(hwnd).login.rx_bps==0.0 && state(hwnd).login.tx_bps==0.0
            && state(hwnd).login.used_rx==0 && state(hwnd).login.used_tx==0 && state(hwnd).login.up_secs==0);
    // 将旧关联/统计样本投进真实Timer；epoch不匹配时不得恢复连接或重新发起认证。
    let current_epoch=worker_config_for(Mode::Dhcp).lock().unwrap().1.wrapping_add(1024);
    state(hwnd).network_epoch=current_epoch; state(hwnd).cfg.time.enabled=false;
    state(hwnd).retry.due=Some(link_now-std::time::Duration::from_secs(1));
    let old_snapshot={
        let mut shared=snap_for(Mode::Dhcp).lock().unwrap();
        std::mem::replace(&mut *shared,Snap{
            sample:crate::netstat::Sample{iface_id:"old-interface".into(),ipv4:"198.51.100.99".into(),ipv6:"2001:db8::99".into(),rx:999999,tx:999999},
            adapters:Vec::new(),online:Some(true),probe_error:None,probe_id:99999,sample_id:99999,wifi_associated:Some(true),epoch:current_epoch.wrapping_sub(1),
        })
    };
    let previous_operation=state(hwnd).op_seq;
    wndproc(hwnd,WM_TIMER,TIMER_STAT,0);
    *snap_for(Mode::Dhcp).lock().unwrap()=old_snapshot;
    check!("late positive link and traffic samples cannot resume a paused session or start a retry",
        state(hwnd).link_paused && !state(hwnd).connected && !state(hwnd).busy && state(hwnd).op_seq==previous_operation
            && state(hwnd).retry.due.is_none() && state(hwnd).login.ipv4.is_empty() && state(hwnd).login.used_rx==0
            && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    reconcile_wifi_link(state(hwnd),Some(true),link_now);
    check!("reassociated Wi-Fi schedules authentication only while automatic reconnect remains requested",
        !state(hwnd).link_paused && state(hwnd).retry.desired && state(hwnd).retry.due.is_some_and(|due|due>link_now)
            && !state(hwnd).connected && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    state(hwnd).manual_off=true; state(hwnd).retry.stop(); state(hwnd).link_paused=false;
    state(hwnd).status="认证下线失败：synthetic retained error".into();
    reconcile_wifi_link(state(hwnd),Some(false),link_now);
    reconcile_wifi_link(state(hwnd),Some(false),link_now);
    check!("repeated absent Wi-Fi samples cannot overwrite a manual logout failure",
        state(hwnd).status=="认证下线失败：synthetic retained error" && state(hwnd).link_paused
            && !state(hwnd).retry.desired && state(hwnd).retry.due.is_none() && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    state(hwnd).manual_off=true; state(hwnd).retry.stop(); state(hwnd).link_paused=true;
    reconcile_wifi_link(state(hwnd),Some(true),link_now);
    check!("Wi-Fi reassociation does not undo a manual disconnect",
        !state(hwnd).link_paused && !state(hwnd).retry.desired && state(hwnd).retry.due.is_none()
            && !state(hwnd).connected && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst));
    state(hwnd).manual_off=false; state(hwnd).retry.start(); state(hwnd).link_paused=true; state(hwnd).cfg.app.auto_reconnect=false;
    reconcile_wifi_link(state(hwnd),Some(true),link_now);
    check!("Wi-Fi reassociation respects disabled automatic reconnect",
        !state(hwnd).link_paused && state(hwnd).retry.due.is_none() && !state(hwnd).connected);
    state(hwnd).cfg.app.auto_reconnect=true; state(hwnd).retry.start();
    reconcile_wifi_link(state(hwnd),Some(true),link_now);
    for _ in 0..3 {state(hwnd).retry.observe(Some(false),link_now);}
    check!("portal failures on an associated Wi-Fi link still retain normal authentication retry",
        !state(hwnd).link_paused && state(hwnd).retry.desired && state(hwnd).retry.due.is_some());
    let guid_a="aaaaaaaa-bbbb-cccc-dddd-000000000057";
    let guid_b="aaaaaaaa-bbbb-cccc-dddd-000000000058";
    let adapters=vec![
        crate::netstat::Adapter{name:"Synthetic Wi-Fi A".into(),guid:format!("{{{}}}",guid_a),is_wlan:true,ssid:Some("Synthetic A".into()),ipv4:"192.0.2.10".into()},
        crate::netstat::Adapter{name:"Synthetic Wi-Fi B".into(),guid:guid_b.into(),is_wlan:true,ssid:Some("Synthetic B".into()),ipv4:"192.0.2.11".into()},
        crate::netstat::Adapter{name:"Synthetic wired".into(),guid:guid_a.into(),is_wlan:false,ssid:Some("Synthetic A".into()),ipv4:"198.51.100.20".into()},
    ];
    state(hwnd).cfg.network.iface=guid_b.into();
    state(hwnd).active_cfg.as_mut().unwrap().network.iface=guid_a.to_uppercase();
    check!("Wi-Fi target uses the active session GUID and excludes wired adapters even when current settings differ",
        wifi_target(state(hwnd),&adapters).map(|a|a.name.as_str())==Some("Synthetic Wi-Fi A"));
    state(hwnd).active_cfg.as_mut().unwrap().network.iface="auto".into();
    state(hwnd).active_cfg.as_mut().unwrap().wifi.ssid="Synthetic B".into();
    check!("automatic Wi-Fi target requires an exact matching SSID",
        wifi_target(state(hwnd),&adapters).map(|a|a.name.as_str())==Some("Synthetic Wi-Fi B"));
    state(hwnd).active_cfg.as_mut().unwrap().wifi.ssid="Missing synthetic SSID".into();
    check!("automatic Wi-Fi target never falls back to an unrelated associated adapter",wifi_target(state(hwnd),&adapters).is_none());
    state(hwnd).active_cfg.as_mut().unwrap().wifi.ssid="Synthetic A".into();
    let mut ambiguous=adapters.clone(); let mut duplicate=adapters[0].clone(); duplicate.guid=guid_b.into(); ambiguous.push(duplicate);
    check!("multiple matching SSIDs cannot choose an arbitrary Wi-Fi target",wifi_target(state(hwnd),&ambiguous).is_none());
    state(hwnd).active_cfg.as_mut().unwrap().network.iface=guid_a.into();
    ambiguous.push(adapters[0].clone());
    check!("duplicate explicit Wi-Fi interface candidates remain unresolved",wifi_target(state(hwnd),&ambiguous).is_none());
    state(hwnd).cfg=saved_config; state(hwnd).network_epoch=publish_network_config(&state(hwnd).cfg);
    state(hwnd).active_cfg=None; state(hwnd).active_password.clear(); state(hwnd).authenticated_ip.clear();
    state(hwnd).link_paused=false; state(hwnd).manual_off=false; state(hwnd).connected=false; state(hwnd).session_active=false;
    state(hwnd).wifi_cleanup_pending=false;
    state(hwnd).retry.stop(); clear_link_display(state(hwnd)); probe_on(state(hwnd).active_mode).store(false,Ordering::SeqCst);

    // 校时的自动失败只反馈状态；手动权限失败才请求弹窗，迟到结果不影响当前任务。
    let _=TEST_NOTICE.lock().unwrap().take();
    state(hwnd).time_seq=60; state(hwnd).time_busy=true; state(hwnd).busy=true;
    state(hwnd).status="synthetic connection in progress".into();
    state(hwnd).pstate.toast.clear(); state(hwnd).pstate.toast_error=false;
    post_event(hwnd,PendingEvent::Time{seq:59,ok:false,interactive:true,msg:"迟到校时失败：请使用管理员权限运行".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("stale interactive time failure does not request a notice or change current state",
        TEST_NOTICE.lock().unwrap().is_none() && state(hwnd).time_busy && state(hwnd).pstate.toast.is_empty()
            && state(hwnd).status=="synthetic connection in progress");
    post_event(hwnd,PendingEvent::Time{seq:60,ok:false,interactive:false,msg:"自动校时失败：请使用管理员权限运行".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("current automatic time failure reports an error without opening a notice or replacing connection status",
        TEST_NOTICE.lock().unwrap().is_none() && !state(hwnd).time_busy && state(hwnd).pstate.toast_error
            && state(hwnd).pstate.toast.contains("请使用管理员权限运行") && state(hwnd).status=="synthetic connection in progress");
    state(hwnd).time_seq=61; state(hwnd).time_busy=true; state(hwnd).busy=false;
    state(hwnd).pstate.toast_error=false;
    post_event(hwnd,PendingEvent::Time{seq:61,ok:false,interactive:true,msg:"手动校时失败：请使用管理员权限运行".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    let notice=TEST_NOTICE.lock().unwrap().take().unwrap_or_default();
    check!("current interactive time permission failure requests a notice and clears the running state",
        notice.contains("请使用管理员权限运行") && !state(hwnd).time_busy && state(hwnd).pstate.toast_error
            && state(hwnd).pstate.toast.contains("请使用管理员权限运行") && state(hwnd).status.contains("手动校时失败"));
    state(hwnd).pstate.toast.clear(); state(hwnd).pstate.toast_tick=0; state(hwnd).pstate.toast_error=false;

    for (offset,saved_exit) in [false,true].into_iter().enumerate(){
        state(hwnd).cfg.app.exit_after_connect=saved_exit;save_app(state(hwnd));
        let before=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
        enter_panel(hwnd);state(hwnd).pstate.page=4;
        click(hwnd,crate::ui_control_test::field_rect(hwnd,pv::Field::ExitAfterConnect)?);
        state(hwnd).op_seq=700+offset as u64;state(hwnd).busy=true;state(hwnd).active_cfg=state(hwnd).panel_original.clone();
        TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);
        post_event(hwnd,PendingEvent::Connect{seq:700+offset as u64,ok:true,msg:"synthetic success while exit preference is a draft".into()});wndproc(hwnd,WM_APP_STATUS,0,0);
        check!(format!("unsaved exit-after-connect {} does not replace the saved choice on authentication success",!saved_exit),TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst)==saved_exit&&state(hwnd).cfg.app.exit_after_connect==!saved_exit&&fs::read(crate::cfg::cfg_path()).unwrap()==before);
        exit_panel(hwnd);state(hwnd).connected=false;state(hwnd).session_active=false;state(hwnd).connected_at=None;state(hwnd).active_cfg=None;state(hwnd).retry.stop();probe_on(state(hwnd).active_mode).store(false,Ordering::SeqCst);
    }
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);
    // 新意愿只在当前成功结果执行；测试拦截保持退出请求，不销毁本验收窗口。
    state(hwnd).cfg.app.exit_after_connect=false;
    state(hwnd).login.exit_after_connect=false;
    state(hwnd).cfg.app.close_to_tray=true;
    state(hwnd).cfg.app.keep_alive=false;
    state(hwnd).op_seq=70; state(hwnd).busy=true;
    state(hwnd).active_cfg=Some(state(hwnd).cfg.clone());
    crate::ui_control_test::toggle_startup_choice(hwnd,pv::Field::ExitAfterConnect)?;
    check!("exit-after-connect checkbox remains editable and persists while connecting",
        state(hwnd).cfg.app.exit_after_connect && state(hwnd).login.exit_after_connect
            && crate::cfg::load_cfg_result()?.app.exit_after_connect
            && !state(hwnd).active_cfg.as_ref().unwrap().app.exit_after_connect);
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);
    post_event(hwnd,PendingEvent::Connect{seq:69,ok:true,msg:"stale exit-after-connect result".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("stale successful result does not exit even when exit-after-connect is checked",
        !TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && state(hwnd).busy && IsWindow(hwnd)!=0);
    post_event(hwnd,PendingEvent::Connect{seq:70,ok:false,msg:"synthetic 691 failure".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("failed current result does not trigger exit-after-connect",
        !TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && !state(hwnd).connected && IsWindow(hwnd)!=0);
    // 连接中关掉选项，当前成功也不退出；active_cfg故意保持旧意愿作为反例。
    let mut old_preference=state(hwnd).cfg.clone(); old_preference.app.exit_after_connect=true;
    state(hwnd).active_cfg=Some(old_preference);
    state(hwnd).cfg.app.exit_after_connect=true; state(hwnd).login.exit_after_connect=true;
    state(hwnd).op_seq=71; state(hwnd).busy=true;
    crate::ui_control_test::toggle_startup_choice(hwnd,pv::Field::ExitAfterConnect)?;
    check!("turning exit-after-connect off while connecting persists without changing the active snapshot",
        !state(hwnd).cfg.app.exit_after_connect && !crate::cfg::load_cfg_result()?.app.exit_after_connect
            && state(hwnd).active_cfg.as_ref().unwrap().app.exit_after_connect);
    post_event(hwnd,PendingEvent::Connect{seq:71,ok:true,msg:"success after opting out".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("turning exit-after-connect off while connecting prevents exit on success",
        !TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && state(hwnd).connected && IsWindow(hwnd)!=0);
    // 反向开启意愿：close_to_tray/keep_alive不应覆盖明确的成功后保持退出。
    let mut old_preference=state(hwnd).cfg.clone(); old_preference.app.exit_after_connect=false;
    state(hwnd).active_cfg=Some(old_preference);
    state(hwnd).connected=false; state(hwnd).session_active=false; state(hwnd).connected_at=None;
    state(hwnd).cfg.app.exit_after_connect=false; state(hwnd).login.exit_after_connect=false;
    state(hwnd).op_seq=72; state(hwnd).busy=true;
    crate::ui_control_test::toggle_startup_choice(hwnd,pv::Field::ExitAfterConnect)?;
    check!("turning exit-after-connect on while connecting persists without changing the active snapshot",
        state(hwnd).cfg.app.exit_after_connect && crate::cfg::load_cfg_result()?.app.exit_after_connect
            && !state(hwnd).active_cfg.as_ref().unwrap().app.exit_after_connect);
    post_event(hwnd,PendingEvent::Connect{seq:72,ok:true,msg:"success after opting in".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("current successful result requests keep-session exit despite close-to-tray and keep-alive settings",
        TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && state(hwnd).connected && state(hwnd).session_active
            && !state(hwnd).exit_after_disconnect && IsWindow(hwnd)!=0);
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);
    state(hwnd).cfg.app.exit_after_connect=false; state(hwnd).connected=false; state(hwnd).session_active=false;
    state(hwnd).active_cfg=None; state(hwnd).active_password.clear();
    state(hwnd).cfg.app.close_to_tray=false; state(hwnd).cfg.app.keep_alive=false;
    state(hwnd).link_paused=false; state(hwnd).authenticated_ip.clear(); state(hwnd).wifi_cleanup_pending=false;
    probe_on(state(hwnd).active_mode).store(false,Ordering::SeqCst);

    let saved_dpi=state(hwnd).dpi;
    let mut saved_rect:RECT=std::mem::zeroed();GetClientRect(hwnd,&mut saved_rect);
    for scale in [1.0f32,1.25,1.5,2.0] {
        state(hwnd).dpi=scale;
        state(hwnd).in_panel=true;state(hwnd).pstate.page=4;
        resize_dip(hwnd,720.0,pv::page_min_height(4) as f32,scale);
        state(hwnd).pstate.focus=pv::Field::ExitAfterConnect;pv::reveal_focus(hwnd,scale,&mut state(hwnd).pstate);
        let geo=pv::geom_for_panel(hwnd,scale,&state(hwnd).pstate);
        let index=pv::rows(4).iter().position(|(_,field,_)|*field==pv::Field::ExitAfterConnect).unwrap();
        let r=pv::ctl_rect(&geo,scale,index);
        let hit=pv::hit(hwnd,&geo,scale,&state(hwnd).pstate,((r.x+r.w-2)as f32*scale)as i32,((r.y+r.h/2)as f32*scale)as i32);
        check!(format!("startup option fits settings and its full control is clickable at {}%",(scale*100.0)as u32),
            r.x+r.w<=geo.card.x+geo.card.w&&r.y+r.h<geo.foot[0].y&&hit==pv::Field::ExitAfterConnect);
        let mut min:MINMAXINFO=std::mem::zeroed();wndproc(hwnd,WM_GETMINMAXINFO,0,&mut min as *mut _ as isize);
        check!(format!("settings minimum width is 560 DIP at {}% geometry",(scale*100.0)as u32),min.ptMinTrackSize.x==(crate::viewport::MIN_WIDTH as f32*scale).round()as i32);
    }
    state(hwnd).in_panel=false;state(hwnd).pstate=pv::Panel::default();
    state(hwnd).dpi=saved_dpi;
    resize_dip(hwnd,saved_rect.right as f32/saved_dpi,saved_rect.bottom as f32/saved_dpi,saved_dpi);
    results.extend(crate::ui_control_test::run(hwnd,dir)?);
    state(hwnd).login=Login::new(); state(hwnd).login.account="synthetic-user".into();
    state(hwnd).cfg.app.auto_connect=false; state(hwnd).cfg.app.boot=false;
    state(hwnd).status="未连接".into(); state(hwnd).in_panel=false;
    std::fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    std::fs::write(Path::new(dir).join("ui_test.txt"),format!("{}\n{} checks passed\n",results.join("\n"),results.len())).map_err(|e|e.to_string())?;
    Ok(())
}
