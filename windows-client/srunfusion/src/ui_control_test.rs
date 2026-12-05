//! 当前窗口过程上的逐控件集成验收；不替代物理鼠标、真实 IME 或生产系统设置验收。
use super::*;

fn verify(results: &mut Vec<String>, name: impl Into<String>, ok: bool) -> Result<(), String> {
    let name = name.into();
    if !ok { return Err(format!("{}\nFAIL {}", results.join("\n"), name)); }
    results.push(format!("PASS {}", name));
    Ok(())
}

unsafe fn key(hwnd: HWND, value: usize, ctrl: bool, shift: bool) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardState, SetKeyboardState};
    let mut original = [0u8; 256];
    GetKeyboardState(original.as_mut_ptr());
    let mut modified = [0u8; 256];
    modified[0x11] = if ctrl { 0x80 } else { 0 };
    modified[0x10] = if shift { 0x80 } else { 0 };
    SetKeyboardState(modified.as_ptr());
    wndproc(hwnd, WM_KEYDOWN, value, 0);
    SetKeyboardState(original.as_ptr());
}

unsafe fn chars(hwnd: HWND, value: &str) {
    for unit in value.encode_utf16() { wndproc(hwnd, WM_CHAR, unit as usize, 0); }
}

unsafe fn click_at(hwnd: HWND, x: f32, y: f32) {
    let scale = state(hwnd).dpi;
    let x = (x * scale).round() as i32;
    let y = (y * scale).round() as i32;
    let point = ((y as isize & 0xffff) << 16) | (x as isize & 0xffff);
    wndproc(hwnd, WM_LBUTTONDOWN, 1, point);
    wndproc(hwnd, WM_LBUTTONUP, 0, point);
}

unsafe fn click(hwnd: HWND, rect: login::R) {
    click_at(hwnd, rect.x as f32 + rect.w as f32 / 2.0, rect.y as f32 + rect.h as f32 / 2.0);
}

pub(super) unsafe fn field_rect(hwnd: HWND, field: pv::Field) -> Result<login::R, String> {
    let app = state(hwnd);
    let row = pv::rows(app.pstate.page).iter().position(|(_, f, _)| *f == field)
        .ok_or("验收脚本找不到当前页字段")?;
    let g=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);let r=pv::ctl_rect(&g,app.dpi,row);
    let delta=if r.y<g.card.y+4{r.y-g.card.y-4}else{(r.y+r.h-g.card.y-g.card.h+4).max(0)};
    pv::scroll_by(&g,&mut app.pstate,delta);
    Ok(pv::ctl_rect(&pv::geom_for_panel(hwnd,app.dpi,&app.pstate),app.dpi,row))
}

unsafe fn page(hwnd: HWND, index: usize) {
    if !state(hwnd).in_panel {
        let view=fusion_actions::view_for_app(state(hwnd));click(hwnd,fusion_view::layout(view.w,view.h).nav[4]);
    }
    let rect = pv::geom(hwnd, state(hwnd).dpi, state(hwnd).pstate.page).tabs[index];
    click(hwnd, rect);
}
unsafe fn save_panel(hwnd:HWND)->Result<(),String>{
    click(hwnd,pv::geom(hwnd,state(hwnd).dpi,state(hwnd).pstate.page).foot[1]);
    crate::fusion_test::wait_settings(hwnd)
}
pub(super) unsafe fn toggle_startup_choice(hwnd:HWND,field:pv::Field)->Result<(),String>{
    page(hwnd,4);click(hwnd,field_rect(hwnd,field)?);save_panel(hwnd)?;
    click(hwnd,pv::geom(hwnd,state(hwnd).dpi,4).foot[2]);Ok(())
}

unsafe fn segment(hwnd: HWND, field: pv::Field, index: usize, count: usize) -> Result<(), String> {
    let rect = field_rect(hwnd, field)?;
    click_at(hwnd, rect.x as f32 + (index as f32 + 0.5) * rect.w as f32 / count as f32,
        rect.y as f32 + rect.h as f32 / 2.0);
    save_panel(hwnd)?;
    Ok(())
}

unsafe fn button(hwnd: HWND, field: pv::Field, right: bool) -> Result<(), String> {
    let rect = field_rect(hwnd, field)?;
    click_at(hwnd, rect.x as f32 + rect.w as f32 * if right { 0.75 } else { 0.25 },
        rect.y as f32 + rect.h as f32 / 2.0);
    Ok(())
}

fn field_value(cfg: &Config, field: pv::Field) -> String {
    if field == pv::Field::WifiPwd { cfg.wifi.password.clone() }
    else { pv::field_text(cfg, field, "", false) }
}

unsafe fn text_field(hwnd: HWND, results: &mut Vec<String>, field: pv::Field, name: &str, value: &str) -> Result<(), String> {
    let before=fs::read(crate::cfg::cfg_path()).map_err(|error|error.to_string())?;
    click(hwnd, field_rect(hwnd, field)?);
    verify(results, format!("{} opens its own editor", name), state(hwnd).pstate.editing && state(hwnd).pstate.focus == field)?;
    key(hwnd, 0x41, true, false);
    chars(hwnd, value);
    key(hwnd, 0x0d, false, false);
    verify(results,format!("{} Enter retains the draft without saving",name),field_value(&state(hwnd).cfg,field)==value&&fs::read(crate::cfg::cfg_path()).unwrap()==before)?;
    save_panel(hwnd)?;
    let persisted = crate::cfg::load_cfg_result()?;
    verify(results, format!("{} controller persists exact submitted value", name),
        field_value(&persisted, field) == value && !state(hwnd).pstate.editing)?;
    if field == pv::Field::WifiPwd {
        click(hwnd, field_rect(hwnd, field)?);
        key(hwnd, 0x41, true, false);
        key(hwnd, 0x43, true, false);
        key(hwnd, 0x58, true, false);
        verify(results, "WiFi password copy/cut are blocked before clipboard access and retain the text",
            state(hwnd).pstate.buf == value && state(hwnd).pstate.toast.contains("不复制"))?;
        key(hwnd, 0x1b, false, false);
    }
    Ok(())
}

fn synthetic_adapters() -> Vec<crate::netstat::Adapter> {
    vec![
        crate::netstat::Adapter { name: "Synthetic WiFi A".into(), guid: "{synthetic-a}".into(), is_wlan: true, ssid: Some("Synthetic SSID".into()), ipv4: "192.0.2.10".into() },
        crate::netstat::Adapter { name: "Synthetic WiFi B".into(), guid: "{synthetic-b}".into(), is_wlan: true, ssid: Some("Synthetic SSID B".into()), ipv4: "192.0.2.11".into() },
    ]
}

fn write_background(path: &Path) -> Result<(), String> {
    // 2x2、24-bit Windows BMP，行宽8字节，不依赖外部图片或真人资源。
    let mut bmp = vec![0u8; 70];
    bmp[..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&70u32.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&2u32.to_le_bytes());
    bmp[22..26].copy_from_slice(&2u32.to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    bmp[34..38].copy_from_slice(&16u32.to_le_bytes());
    bmp[54..].copy_from_slice(&[20, 80, 180, 60, 160, 50, 0, 0, 190, 40, 90, 200, 180, 60, 0, 0]);
    fs::write(path, bmp).map_err(|e| e.to_string())
}

struct DisconnectTestEnv(Vec<(&'static str, Option<std::ffi::OsString>)>);
impl DisconnectTestEnv {
    fn new() -> Self {
        Self(["SRUN_TEST_LOGOUT", "SRUN_TEST_WIFI_DISCONNECT", "SRUN_TEST_DISCONNECT_TRACE", "SRUN_SIM_RAS", "SRUN_TEST_RAS_ENTRIES"]
            .into_iter().map(|key| (key, std::env::var_os(key))).collect())
    }
}
impl Drop for DisconnectTestEnv {
    fn drop(&mut self) {
        for (key, old) in &self.0 {
            if let Some(value) = old { std::env::set_var(key, value); }
            else { std::env::remove_var(key); }
        }
    }
}

unsafe fn reset_sessions(hwnd: HWND, mode: Mode) {
    state(hwnd).sessions=[SessionState::new(),SessionState::new()];
    probe_on(Mode::Pppoe).store(false,Ordering::SeqCst);
    probe_on(Mode::Dhcp).store(false,Ordering::SeqCst);
    select_session(hwnd,mode);
}

unsafe fn pump_network_events(hwnd: HWND) {
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
    while state(hwnd).sessions.iter().any(|session|session.busy) && std::time::Instant::now()<deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
        wndproc(hwnd,WM_APP_STATUS,0,0);
    }
}

unsafe fn wireless_disconnect(hwnd: HWND, folder: &Path, results: &mut Vec<String>) -> Result<(), String> {
    let _env = DisconnectTestEnv::new();
    let saved = state(hwnd).cfg.clone();
    let old_ip = state(hwnd).login.ipv4.clone();
    let old_authenticated_ip = state(hwnd).authenticated_ip.clone();
    let old_account = state(hwnd).login.account.clone();
    let old_password = state(hwnd).login.password.clone();
    let session_interface = "{00000000-0000-0000-0000-000000000057}";
    for (name, logout, wifi, has_ip) in [
        ("logout-fails", "fail", "ok", true),
        ("wifi-fails", "ok", "fail", true),
        ("both-succeed", "ok", "ok", true),
        ("missing-ip", "ok", "ok", false),
    ] {
        reset_sessions(hwnd,Mode::Dhcp);
        let mut wired=saved.clone();wired.app.mode="pppoe".into();wired.pppoe.connection_name="Synthetic independent PPPoE".into();
        let peer=&mut state(hwnd).sessions[Mode::Pppoe.index()];
        peer.connected=true;peer.session_active=true;peer.active_cfg=Some(wired);peer.active_password="Synthetic-independent-wired-secret".into();
        peer.op_seq=581;peer.stats.ipv4="198.51.100.81".into();peer.stats.used_rx=581;peer.retry.start();
        probe_on(Mode::Pppoe).store(true,Ordering::SeqCst);
        let trace = folder.join(format!("disconnect-{}.txt", name));
        fs::write(&trace, "").map_err(|e| e.to_string())?;
        std::env::set_var("SRUN_TEST_LOGOUT", logout);
        std::env::set_var("SRUN_TEST_WIFI_DISCONNECT", wifi);
        std::env::set_var("SRUN_TEST_DISCONNECT_TRACE", &trace);
        let mut session = saved.clone();
        session.app.mode = "dhcp".into();
        session.network.iface = session_interface.into();
        session.auth.username = "synthetic-disconnect@invalid".into();
        session.auth.server = "127.0.0.1:18080".into();
        // 当前选择故意不同；必须按已认证会话断开，不能误选其它真实网卡。
        state(hwnd).cfg.app.mode = "pppoe".into();
        state(hwnd).cfg.network.iface = "{00000000-0000-0000-0000-000000000058}".into();
        state(hwnd).active_cfg = Some(session.clone());
        state(hwnd).active_password = "Synthetic-session-secret".into();
        state(hwnd).authenticated_ip = if has_ip { "192.0.2.10" } else { "" }.into();
        state(hwnd).login.ipv4.clear(); // 系统已失去关联，仍须使用保存的认证地址下线。
        state(hwnd).busy = false; state(hwnd).connected = true; state(hwnd).session_active = true;
        state(hwnd).connected_at = Some(std::time::Instant::now());
        state(hwnd).manual_off = false; state(hwnd).exit_after_disconnect = false; state(hwnd).link_paused = false;
        state(hwnd).wifi_cleanup_pending = false;
        state(hwnd).retry.start(); state(hwnd).retry.schedule(std::time::Instant::now());
        probe_on(state(hwnd).active_mode).store(true, Ordering::SeqCst);
        verify(results, format!("{} fixture has no current address on the selected synthetic interface", name), cert_ip(&session).is_empty())?;
        click(hwnd, login::layout(hwnd, state(hwnd).dpi).login);
        verify(results, format!("{} disconnect button immediately stops probes and reconnect intent", name),
            state(hwnd).busy && state(hwnd).manual_off && !state(hwnd).retry.desired
                && state(hwnd).retry.due.is_none() && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while state(hwnd).busy && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
            wndproc(hwnd, WM_APP_STATUS, 0, 0);
        }
        verify(results, format!("{} disconnect worker completes through the UI event", name), !state(hwnd).busy)?;
        let peer=&state(hwnd).sessions[Mode::Pppoe.index()];
        verify(results,format!("{} actual wireless disconnect leaves the independent wired session, traffic and probe intent intact",name),
            peer.connected && peer.session_active && !peer.busy && peer.op_seq==581
                && peer.active_password=="Synthetic-independent-wired-secret" && peer.retry.desired
                && peer.stats.ipv4=="198.51.100.81" && peer.stats.used_rx==581
                && probe_on(Mode::Pppoe).load(Ordering::SeqCst))?;
        let calls = fs::read_to_string(&trace).map_err(|e| e.to_string())?;
        let expected = if !has_ip { String::new() }
            else if logout == "fail" { "logout\nlogout_ip=192.0.2.10\n".into() }
            else { format!("logout\nlogout_ip=192.0.2.10\nwifi\nwifi_iface={}\n", session_interface) };
        verify(results, format!("{} executes logout before Wi-Fi only after confirmed logout on the active interface", name),
            calls.replace("\r\n", "\n") == expected)?;
        let auth_ok = has_ip && logout == "ok";
        verify(results, format!("{} authentication result preserves or clears the full session truthfully", name),
            if auth_ok {
                !state(hwnd).connected && !state(hwnd).session_active
                    && (if wifi == "fail" {
                        state(hwnd).wifi_cleanup_pending && state(hwnd).active_cfg.as_ref()==Some(&session)
                    } else { !state(hwnd).wifi_cleanup_pending && state(hwnd).active_cfg.is_none() })
                    && state(hwnd).active_password.is_empty() && state(hwnd).connected_at.is_none()
                    && state(hwnd).authenticated_ip.is_empty() && state(hwnd).login.ipv4.is_empty()
            } else {
                state(hwnd).connected && state(hwnd).session_active && state(hwnd).active_cfg.as_ref() == Some(&session)
                    && state(hwnd).active_password == "Synthetic-session-secret" && state(hwnd).connected_at.is_some()
                    && state(hwnd).authenticated_ip == if has_ip { "192.0.2.10" } else { "" }
            })?;
        let expected_status = if !has_ip { "未取得认证地址" } else if logout == "fail" { "认证下线失败" }
            else if wifi == "fail" { "Wi-Fi 断开失败" } else { "已断开；Wi-Fi 已断开" };
        verify(results, format!("{} disconnect outcome stays visible without re-enabling probes or retry", name),
            state(hwnd).status.contains(expected_status) && state(hwnd).manual_off
                && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst) && !state(hwnd).retry.desired && state(hwnd).retry.due.is_none())?;
        if auth_ok && wifi == "fail" {
            fs::write(&trace, "").map_err(|e| e.to_string())?;
            std::env::set_var("SRUN_TEST_LOGOUT", "fail");
            std::env::set_var("SRUN_TEST_WIFI_DISCONNECT", "ok");
            click(hwnd, login::layout(hwnd, state(hwnd).dpi).login);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while state(hwnd).busy && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
                wndproc(hwnd, WM_APP_STATUS, 0, 0);
            }
            let calls = fs::read_to_string(&trace).map_err(|e| e.to_string())?;
            verify(results, "main button retries incomplete Wi-Fi cleanup on the original session interface without repeating logout",
                calls.replace("\r\n", "\n")==format!("wifi\nwifi_iface={}\n",session_interface)
                    && !state(hwnd).busy && !state(hwnd).wifi_cleanup_pending && state(hwnd).active_cfg.is_none()
                    && !state(hwnd).connected && !state(hwnd).session_active && state(hwnd).active_password.is_empty()
                    && state(hwnd).status=="已断开；Wi-Fi 已断开" && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst))?;
        }
    }
    let mut reconnect_session=saved.clone();
    reset_sessions(hwnd,Mode::Dhcp);
    reconnect_session.app.mode="dhcp".into(); reconnect_session.network.iface=session_interface.into();
    reconnect_session.auth.username="synthetic-preserved@invalid".into(); reconnect_session.auth.server="127.0.0.1:18080".into();
    state(hwnd).active_cfg=Some(reconnect_session.clone()); state(hwnd).active_password="Synthetic-preserved-credential".into();
    state(hwnd).authenticated_ip="192.0.2.10".into(); state(hwnd).login.account="unrelated-current-account".into();
    state(hwnd).login.password="Synthetic-unrelated-current-credential".into();
    state(hwnd).cfg.app.mode="pppoe".into(); state(hwnd).cfg.app.auto_reconnect=false;
    state(hwnd).cfg.network.iface="{00000000-0000-0000-0000-000000000058}".into();
    state(hwnd).busy=false; state(hwnd).connected=false; state(hwnd).session_active=true;
    state(hwnd).wifi_cleanup_pending=false; state(hwnd).link_paused=true; state(hwnd).manual_off=true; state(hwnd).retry.stop();
    click(hwnd, login::layout(hwnd,state(hwnd).dpi).login);
    verify(results,"main button can manually reauthenticate a paused session with automatic reconnect disabled while retaining its original interface and credentials",
        state(hwnd).busy && !state(hwnd).link_paused && !state(hwnd).manual_off && state(hwnd).retry.desired
            && state(hwnd).active_cfg.as_ref()==Some(&reconnect_session) && state(hwnd).active_password=="Synthetic-preserved-credential"
            && state(hwnd).authenticated_ip=="192.0.2.10" && state(hwnd).session_active)?;
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
    while state(hwnd).busy && std::time::Instant::now()<deadline {
        std::thread::sleep(std::time::Duration::from_millis(5)); wndproc(hwnd,WM_APP_STATUS,0,0);
    }
    verify(results,"isolated manual reauthentication failure retains the prior session for an explicit retry",
        !state(hwnd).busy && !state(hwnd).connected && state(hwnd).session_active
            && state(hwnd).active_cfg.as_ref()==Some(&reconnect_session) && state(hwnd).active_password=="Synthetic-preserved-credential"
            && state(hwnd).authenticated_ip=="192.0.2.10" && state(hwnd).retry.due.is_none() && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst))?;
    for (name, pppoe_active) in [("unmanaged-wifi-logout-success", false), ("unmanaged-logout-failure-preserves-pppoe", true)] {
        reset_sessions(hwnd,Mode::Pppoe);
        let trace = folder.join(format!("disconnect-{}.txt", name));
        fs::write(&trace, "").map_err(|e| e.to_string())?;
        std::env::set_var("SRUN_TEST_LOGOUT", if pppoe_active {"fail"} else {"ok"});
        std::env::set_var("SRUN_TEST_WIFI_DISCONNECT", "ok");
        std::env::set_var("SRUN_TEST_DISCONNECT_TRACE", &trace);
        let mut pppoe = saved.clone(); pppoe.app.mode = "pppoe".into();
        state(hwnd).active_cfg = if pppoe_active { Some(pppoe.clone()) } else { None };
        state(hwnd).cfg = pppoe.clone();
        state(hwnd).active_password = if pppoe_active { "Synthetic-PPPoE-session" } else { "" }.into();
        state(hwnd).busy = false; state(hwnd).connected = pppoe_active; state(hwnd).session_active = pppoe_active;
        state(hwnd).connected_at = if pppoe_active { Some(std::time::Instant::now()) } else { None };
        state(hwnd).wifi_cleanup_pending = false; state(hwnd).manual_off = false; state(hwnd).link_paused = false;
        state(hwnd).authenticated_ip = if pppoe_active { "192.0.2.25" } else { "" }.into();
        state(hwnd).login.ipv4 = "192.0.2.25".into();
        if pppoe_active {state(hwnd).retry.start();} else {state(hwnd).retry.stop();}
        probe_on(state(hwnd).active_mode).store(pppoe_active, Ordering::SeqCst);
        disconnect_unmanaged_wifi(hwnd, session_interface.into(), "192.0.2.10".into());
        pump_network_events(hwnd);
        let calls = fs::read_to_string(&trace).map_err(|e| e.to_string())?;
        let expected_calls=if pppoe_active {"logout\nlogout_ip=192.0.2.10\n".into()}
            else {format!("logout\nlogout_ip=192.0.2.10\nwifi\nwifi_iface={}\n",session_interface)};
        let expected_status=if pppoe_active {"认证下线失败"}else{"Wi-Fi 已断开"};
        verify(results, format!("{} unmanaged action logs out its exact address before any targeted Wi-Fi disconnect", name),
            calls.replace("\r\n", "\n")==expected_calls
                && !state(hwnd).sessions[Mode::Dhcp.index()].busy
                && state(hwnd).sessions[Mode::Dhcp.index()].status.contains(expected_status))?;
        verify(results, format!("{} unmanaged completion preserves unrelated session state", name),
            if pppoe_active {
                state(hwnd).connected && state(hwnd).session_active && state(hwnd).active_cfg.as_ref()==Some(&pppoe)
                    && state(hwnd).active_password=="Synthetic-PPPoE-session" && state(hwnd).connected_at.is_some()
                    && state(hwnd).authenticated_ip=="192.0.2.25"
                    && state(hwnd).retry.desired && !state(hwnd).manual_off && probe_on(state(hwnd).active_mode).load(Ordering::SeqCst)
            } else {
                !state(hwnd).connected && !state(hwnd).session_active && state(hwnd).active_cfg.is_none()
                    && state(hwnd).active_password.is_empty() && state(hwnd).connected_at.is_none()
                    && !state(hwnd).sessions[Mode::Dhcp.index()].retry.desired
                    && state(hwnd).sessions[Mode::Dhcp.index()].manual_off
                    && !probe_on(Mode::Dhcp).load(Ordering::SeqCst)
            })?;
    }
    reset_sessions(hwnd,Mode::from_str(&saved.app.mode));
    state(hwnd).cfg = saved; state(hwnd).login.ipv4 = old_ip;
    state(hwnd).login.account = old_account; state(hwnd).login.password = old_password;
    state(hwnd).authenticated_ip = old_authenticated_ip; state(hwnd).link_paused = false;
    state(hwnd).wifi_cleanup_pending = false;
    state(hwnd).busy = false; state(hwnd).connected = false; state(hwnd).session_active = false;
    state(hwnd).active_cfg = None; state(hwnd).active_password.clear(); state(hwnd).connected_at = None;
    state(hwnd).manual_off = false; state(hwnd).exit_after_disconnect = false;
    state(hwnd).retry.stop(); probe_on(state(hwnd).active_mode).store(false, Ordering::SeqCst);
    Ok(())
}

// 用当前配置 epoch 注入目标链路状态，不查询或修改真实 Wi-Fi。
unsafe fn set_wireless_snapshot(hwnd: HWND, associated: Option<bool>, stale: bool) {
    let epoch=worker_config_for(Mode::Dhcp).lock().unwrap().1.wrapping_add(2048);
    state(hwnd).sessions[Mode::Dhcp.index()].network_epoch=epoch;
    let mut sample=snap_for(Mode::Dhcp).lock().unwrap();
    *sample=Snap{sample:crate::netstat::Sample::default(),adapters:Vec::new(),online:None,probe_error:None,
        probe_id:0,sample_id:0,epoch:if stale {epoch.wrapping_sub(1)}else{epoch},wifi_associated:associated};
}

unsafe fn seed_wireless_session(hwnd: HWND, config: &Config, active: bool) {
    reset_sessions(hwnd,Mode::Dhcp);
    let mut session=config.clone(); session.app.mode="dhcp".into(); session.app.auto_reconnect=true;
    session.app.close_to_tray=false; session.app.keep_alive=false; session.app.exit_after_connect=false;
    session.auth.server="127.0.0.1:18080".into(); session.auth.username="synthetic-switch@invalid".into();
    session.network.iface="{00000000-0000-0000-0000-000000000059}".into();
    state(hwnd).cfg=session.clone(); state(hwnd).active_cfg=Some(session);
    state(hwnd).active_password="Synthetic-switch-session-only".into();
    state(hwnd).busy=false; state(hwnd).connected=active; state(hwnd).session_active=active;
    state(hwnd).connected_at=if active {Some(std::time::Instant::now())}else{None};
    state(hwnd).wifi_cleanup_pending=false; state(hwnd).manual_off=false; state(hwnd).link_paused=false;
    state(hwnd).authenticated_ip=if active {"192.0.2.19"}else{""}.into();
    state(hwnd).login.ipv4=if active {"192.0.2.19"}else{""}.into();
    state(hwnd).stats.ipv4=state(hwnd).login.ipv4.clone();
    state(hwnd).login.show_log=false; state(hwnd).login.role_open=false;
    state(hwnd).in_panel=false; state(hwnd).retry.start(); state(hwnd).retry.schedule(std::time::Instant::now());
    probe_on(state(hwnd).active_mode).store(active,Ordering::SeqCst);
}

unsafe fn switch_and_exit_recovery(hwnd: HWND, folder: &Path, results: &mut Vec<String>) -> Result<(),String> {
    let _env=DisconnectTestEnv::new();
    let saved=state(hwnd).cfg.clone();
    let saved_snapshot={let mut shared=snap_for(Mode::Dhcp).lock().unwrap();std::mem::replace(&mut *shared,Snap{
        sample:crate::netstat::Sample::default(),adapters:Vec::new(),online:None,probe_error:None,probe_id:0,sample_id:0,epoch:0,wifi_associated:None})};
    let trace=folder.join("dual-session-switch-exit-trace.txt");
    fs::write(&trace,"").map_err(|e|e.to_string())?;
    std::env::set_var("SRUN_TEST_LOGOUT","fail"); std::env::set_var("SRUN_TEST_WIFI_DISCONNECT","ok");
    std::env::set_var("SRUN_TEST_DISCONNECT_TRACE",&trace);
    std::env::set_var("SRUN_SIM_RAS","ok");

    // 切换只是选择页面；旧模式的重试、连接任务和会话均由原槽继续拥有。
    for panel in [false,true] {
        seed_wireless_session(hwnd,&saved,false);
        let old_seq=state(hwnd).op_seq; let due=state(hwnd).retry.due;
        if panel {page(hwnd,0);segment(hwnd,pv::Field::ModePppoe,0,2)?;}
        else {click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_pppoe);}
        let wireless=&state(hwnd).sessions[Mode::Dhcp.index()];
        verify(results,format!("{} switches to wired without cancelling a queued wireless retry",if panel {"settings"}else{"main page"}),
            state(hwnd).cfg.app.mode=="pppoe" && crate::cfg::load_cfg_result()?.app.mode=="pppoe"
                && state(hwnd).active_mode==Mode::Pppoe && !state(hwnd).connected && !state(hwnd).busy
                && wireless.op_seq==old_seq && wireless.retry.desired && wireless.retry.due==due
                && wireless.active_cfg.is_some())?;
        if panel {exit_panel(hwnd);}
    }
    seed_wireless_session(hwnd,&saved,false); state(hwnd).busy=true;
    state(hwnd).op_seq=300;
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_pppoe);
    verify(results,"an in-flight wireless operation permits selecting wired while retaining its original operation identity",
        state(hwnd).cfg.app.mode=="pppoe" && state(hwnd).active_mode==Mode::Pppoe && !state(hwnd).busy
            && state(hwnd).sessions[Mode::Dhcp.index()].busy && state(hwnd).sessions[Mode::Dhcp.index()].op_seq==300)?;
    let mut wired=state(hwnd).cfg.clone(); wired.app.mode="pppoe".into(); wired.pppoe.connection_name="Synthetic dual PPPoE".into();
    state(hwnd).active_cfg=Some(wired); state(hwnd).busy=true; state(hwnd).op_seq=300;state(hwnd).retry.start();
    post_network_event(hwnd,Mode::Dhcp,PendingEvent::Connect{seq:299,ok:true,msg:"stale wireless success".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    verify(results,"a stale tagged wireless result cannot complete either mode even when both use the same current sequence",
        state(hwnd).sessions.iter().all(|session|session.busy && !session.connected))?;
    post_network_event(hwnd,Mode::Dhcp,PendingEvent::Connect{seq:300,ok:true,msg:"wireless dual success".into()});
    post_network_event(hwnd,Mode::Pppoe,PendingEvent::Connect{seq:300,ok:true,msg:"wired dual success".into()});
    wndproc(hwnd,WM_APP_STATUS,0,0);
    verify(results,"tagged concurrent results independently complete wired and wireless sessions with equal sequence numbers",
        state(hwnd).active_mode==Mode::Pppoe && state(hwnd).cfg.app.mode=="pppoe"
            && state(hwnd).sessions.iter().all(|session|session.connected && session.session_active && !session.busy && session.retry.due.is_none())
            && state(hwnd).sessions[Mode::Dhcp.index()].status=="wireless dual success"
            && state(hwnd).sessions[Mode::Pppoe.index()].status=="wired dual success"
            && probe_on(Mode::Dhcp).load(Ordering::SeqCst) && probe_on(Mode::Pppoe).load(Ordering::SeqCst))?;
    state(hwnd).sessions[Mode::Pppoe.index()].stats.ipv4="198.51.100.30".into();
    state(hwnd).sessions[Mode::Pppoe.index()].stats.used_rx=300;
    state(hwnd).sessions[Mode::Dhcp.index()].stats.ipv4="192.0.2.19".into();
    state(hwnd).sessions[Mode::Dhcp.index()].stats.used_rx=190;
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_dhcp);
    verify(results,"selecting wireless restores its own traffic without changing the connected wired session",
        state(hwnd).active_mode==Mode::Dhcp && state(hwnd).login.ipv4=="192.0.2.19" && state(hwnd).login.used_rx==190
            && state(hwnd).sessions[Mode::Pppoe.index()].connected && state(hwnd).sessions[Mode::Pppoe.index()].stats.used_rx==300)?;
    let same_mode_seq=state(hwnd).op_seq;
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_dhcp);
    verify(results,"clicking the current mode preserves its active session and operation identity",
        state(hwnd).session_active && state(hwnd).connected && state(hwnd).op_seq==same_mode_seq)?;
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_pppoe);
    verify(results,"selecting wired restores its own traffic while wireless remains authenticated",
        state(hwnd).active_mode==Mode::Pppoe && state(hwnd).login.ipv4=="198.51.100.30" && state(hwnd).login.used_rx==300
            && state(hwnd).sessions[Mode::Dhcp.index()].connected && state(hwnd).sessions[Mode::Dhcp.index()].session_active)?;

    for (name,association,stale) in [("unknown",None,false),("stale disconnected",Some(false),true),("associated",Some(true),false)] {
        seed_wireless_session(hwnd,&saved,true); state(hwnd).connected=false;state(hwnd).link_paused=true;
        set_wireless_snapshot(hwnd,association,stale);
        let session=state(hwnd).active_cfg.clone();let password=state(hwnd).active_password.clone();
        click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_pppoe);
        let wireless=&state(hwnd).sessions[Mode::Dhcp.index()];
        verify(results,format!("{} wireless evidence is retained while selecting the independent wired page",name),
            state(hwnd).active_mode==Mode::Pppoe && state(hwnd).cfg.app.mode=="pppoe"
                && wireless.session_active && wireless.active_cfg==session && wireless.active_password==password
                && wireless.authenticated_ip=="192.0.2.19" && wireless.link_paused)?;
    }
    seed_wireless_session(hwnd,&saved,false);state(hwnd).wifi_cleanup_pending=true;
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).mode_pppoe);
    verify(results,"pending Wi-Fi cleanup remains in the wireless slot when selecting wired",
        state(hwnd).active_mode==Mode::Pppoe && state(hwnd).sessions[Mode::Dhcp.index()].wifi_cleanup_pending
            && state(hwnd).sessions[Mode::Dhcp.index()].active_cfg.is_some())?;
    verify(results,"switching authentication pages performs no portal logout or Wi-Fi command",
        fs::read_to_string(&trace).map_err(|e|e.to_string())?.is_empty())?;

    // 已关闭 Wi-Fi 的正常关闭动作应完成退出；不把未知或旧样本当成已断开。
    seed_wireless_session(hwnd,&saved,true); set_wireless_snapshot(hwnd,Some(false),false);
    reconcile_wifi_link(state(hwnd),Some(false),std::time::Instant::now());
    TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    wndproc(hwnd,WM_CLOSE,0,0);
    verify(results,"closing with confirmed absent Wi-Fi requests destruction without a disconnect worker",
        TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst) && !state(hwnd).sessions.iter().any(|session|session.busy || session.session_active)
            && fs::read_to_string(&trace).map_err(|e|e.to_string())?.is_empty())?;
    TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    for (name,association,stale) in [("unknown",None,false),("stale disconnected",Some(false),true)] {
        seed_wireless_session(hwnd,&saved,true);state(hwnd).link_paused=true;state(hwnd).connected=false;
        set_wireless_snapshot(hwnd,association,stale);
        fs::write(&trace,"").map_err(|e|e.to_string())?;
        wndproc(hwnd,WM_CLOSE,0,0);pump_network_events(hwnd);
        let wireless=&state(hwnd).sessions[Mode::Dhcp.index()];
        verify(results,format!("{} Wi-Fi evidence does not shortcut logout or destroy the window on failed exit",name),
            !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst) && !wireless.busy && IsWindow(hwnd)!=0
                && wireless.session_active && !wireless.exit_after_disconnect
                && fs::read_to_string(&trace).map_err(|e|e.to_string())?.replace("\r\n","\n")=="logout\nlogout_ip=192.0.2.19\n"
                && wireless.status.contains("认证下线失败"))?;
    }
    reset_sessions(hwnd,Mode::from_str(&saved.app.mode));state(hwnd).cfg=saved;
    publish_session(state(hwnd));*snap_for(Mode::Dhcp).lock().unwrap()=saved_snapshot;
    TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    Ok(())
}

unsafe fn seed_dual_sessions(hwnd: HWND, config: &Config) {
    seed_wireless_session(hwnd,config,true);
    set_wireless_snapshot(hwnd,Some(true),false);
    select_session(hwnd,Mode::Pppoe);
    state(hwnd).cfg.app.mode="pppoe".into();
    let mut wired=state(hwnd).cfg.clone();wired.app.mode="pppoe".into();
    wired.pppoe.connection_name="Synthetic exit dual PPPoE".into();
    state(hwnd).active_cfg=Some(wired);state(hwnd).active_password="Synthetic-exit-wired-secret".into();
    state(hwnd).connected=true;state(hwnd).session_active=true;state(hwnd).connected_at=Some(std::time::Instant::now());
    state(hwnd).op_seq=905;state(hwnd).retry.start();probe_on(Mode::Pppoe).store(true,Ordering::SeqCst);
}

unsafe fn dual_exit_recovery(hwnd: HWND, folder: &Path, results: &mut Vec<String>) -> Result<(),String> {
    let _env=DisconnectTestEnv::new();let saved=state(hwnd).cfg.clone();
    let trace=folder.join("dual-session-all-exit-trace.txt");
    std::env::set_var("SRUN_TEST_DISCONNECT_TRACE",&trace);
    std::env::set_var("SRUN_TEST_WIFI_DISCONNECT","ok");std::env::set_var("SRUN_SIM_RAS","ok");
    seed_dual_sessions(hwnd,&saved);state(hwnd).sessions[Mode::Dhcp.index()].busy=true;
    TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    request_exit(hwnd,false);
    verify(results,"global exit sees an in-flight background wireless operation while the wired page is selected",
        !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst) && IsWindow(hwnd)!=0
            && state(hwnd).sessions[Mode::Dhcp.index()].busy && state(hwnd).sessions[Mode::Pppoe.index()].connected)?;
    state(hwnd).sessions[Mode::Dhcp.index()].busy=false;
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);
    request_exit(hwnd,true);
    verify(results,"explicit keep-session exit preserves both authenticated modes",
        TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)
            && state(hwnd).sessions.iter().all(|session|session.connected && session.session_active && session.active_cfg.is_some()))?;
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);

    for (logout,success) in [("fail",false),("ok",true)] {
        seed_dual_sessions(hwnd,&saved);fs::write(&trace,"").map_err(|e|e.to_string())?;
        std::env::set_var("SRUN_TEST_LOGOUT",logout);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
        request_exit(hwnd,false);pump_network_events(hwnd);
        let calls=fs::read_to_string(&trace).map_err(|e|e.to_string())?.replace("\r\n","\n");
        if success {
            verify(results,"global normal exit disconnects both modes and destroys only after both workers succeed",
                TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)
                    && state(hwnd).sessions.iter().all(|session|!session.busy && !session.connected && !session.session_active && session.active_cfg.is_none())
                    && !probe_on(Mode::Pppoe).load(Ordering::SeqCst) && !probe_on(Mode::Dhcp).load(Ordering::SeqCst)
                    && calls=="logout\nlogout_ip=192.0.2.19\nwifi\nwifi_iface={00000000-0000-0000-0000-000000000059}\n")?;
        } else {
            let wireless=&state(hwnd).sessions[Mode::Dhcp.index()];
            verify(results,"a failed wireless logout during global exit preserves its session and keeps the application usable",
                !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst) && IsWindow(hwnd)!=0
                    && !wireless.busy && wireless.session_active && wireless.active_cfg.is_some()
                    && wireless.active_password=="Synthetic-switch-session-only" && wireless.status.contains("认证下线失败")
                    && calls=="logout\nlogout_ip=192.0.2.19\n")?;
        }
    }
    reset_sessions(hwnd,Mode::from_str(&saved.app.mode));state(hwnd).cfg=saved;publish_session(state(hwnd));
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    Ok(())
}

unsafe fn wired_connect_recovery(hwnd: HWND, results: &mut Vec<String>) -> Result<(),String> {
    let _env=DisconnectTestEnv::new();
    let saved=state(hwnd).cfg.clone(); let old_account=state(hwnd).login.account.clone(); let old_password=state(hwnd).login.password.clone();
    reset_sessions(hwnd,Mode::Pppoe);
    let mut wired=saved.clone(); wired.app.mode="pppoe".into(); wired.app.auto_reconnect=true;
    wired.app.exit_after_connect=false;wired.app.close_to_tray=false;wired.app.keep_alive=false;
    wired.pppoe.connection_name="Synthetic PPPoE regression".into();
    wired.network.dns1.clear();wired.network.dns2.clear();
    state(hwnd).cfg=wired.clone();state(hwnd).login.account="synthetic-wired-regression".into();
    let mut wireless=wired.clone();wireless.app.mode="dhcp".into();wireless.auth.server="127.0.0.1:18080".into();
    wireless.network.iface="{00000000-0000-0000-0000-000000000061}".into();
    let peer=&mut state(hwnd).sessions[Mode::Dhcp.index()];
    peer.active_cfg=Some(wireless);peer.active_password="Synthetic-independent-wireless-secret".into();
    peer.authenticated_ip="192.0.2.61".into();peer.connected=true;peer.session_active=true;peer.op_seq=610;
    peer.stats.ipv4="192.0.2.61".into();peer.stats.used_rx=610;peer.retry.start();
    probe_on(Mode::Dhcp).store(true,Ordering::SeqCst);
    state(hwnd).login.password="Synthetic-wired-regression-secret".into();state(hwnd).login.exit_after_connect=false;
    state(hwnd).login.role_open=false;state(hwnd).login.show_log=false;state(hwnd).in_panel=false;
    state(hwnd).busy=false;state(hwnd).connected=false;state(hwnd).session_active=false;state(hwnd).connected_at=None;
    state(hwnd).active_cfg=None;state(hwnd).active_password.clear();state(hwnd).authenticated_ip.clear();
    state(hwnd).wifi_cleanup_pending=false;state(hwnd).link_paused=false;state(hwnd).manual_off=false;state(hwnd).exit_after_disconnect=false;
    state(hwnd).retry.stop();probe_on(state(hwnd).active_mode).store(false,Ordering::SeqCst);
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    for code in [623,691] {
        std::env::set_var("SRUN_SIM_RAS",format!("err:{}",code));
        click(hwnd,login::layout(hwnd,state(hwnd).dpi).login);
        verify(results,format!("wired error {} starts through the actual connection button and worker",code),
            state(hwnd).busy && state(hwnd).active_cfg.as_ref().is_some_and(|c|c.app.mode=="pppoe") && state(hwnd).retry.desired)?;
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while state(hwnd).busy && std::time::Instant::now()<deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));wndproc(hwnd,WM_APP_STATUS,0,0);
        }
        let app=state(hwnd);
        let retry_behavior=if code==691{
            app.status.contains("检查账号和密码")&&!app.retry.desired&&app.retry.due.is_none()
        }else{
            app.status.contains(&code.to_string())&&app.retry.desired&&app.retry.due.is_some()
        };
        verify(results,format!("wired error {} reports the right retry behavior without exiting or claiming a session",code),
            !app.busy&&!app.connected&&!app.session_active&&retry_behavior
                && !TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)
                && IsWindow(hwnd)!=0)?;
    }
    state(hwnd).cfg.pppoe.connection_name.clear();
    std::env::set_var("SRUN_SIM_RAS","ok");
    for (entries,message) in [("","未找到 PPPoE"),("Synthetic A;Synthetic B","多个 PPPoE")] {
        std::env::set_var("SRUN_TEST_RAS_ENTRIES",entries);
        click(hwnd,login::layout(hwnd,state(hwnd).dpi).login);
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
        while state(hwnd).busy && std::time::Instant::now()<deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));wndproc(hwnd,WM_APP_STATUS,0,0);
        }
        verify(results,format!("blank wired entry reports {} instead of claiming a successful connection or exiting",message),
            !state(hwnd).busy && !state(hwnd).connected && !state(hwnd).session_active
                && state(hwnd).status.contains(message) && state(hwnd).cfg.pppoe.connection_name.is_empty()
                && !TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst) && !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)
                && IsWindow(hwnd)!=0)?;
    }
    std::env::set_var("SRUN_TEST_RAS_ENTRIES","Synthetic Auto PPPoE regression");
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).login);
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
    while state(hwnd).busy && std::time::Instant::now()<deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));wndproc(hwnd,WM_APP_STATUS,0,0);
    }
    verify(results,"a wired connection can succeed after both missing-entry and bad-password failures without reopening the application",
        !state(hwnd).busy && state(hwnd).connected && state(hwnd).session_active && state(hwnd).connected_at.is_some()
            && state(hwnd).active_cfg.as_ref().is_some_and(|c|c.app.mode=="pppoe" && c.pppoe.connection_name=="Synthetic Auto PPPoE regression")
            && state(hwnd).cfg.pppoe.connection_name.is_empty()
            && state(hwnd).retry.due.is_none() && !TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst)
            && !TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst) && IsWindow(hwnd)!=0)?;
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).login);
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(2);
    while state(hwnd).busy && std::time::Instant::now()<deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));wndproc(hwnd,WM_APP_STATUS,0,0);
    }
    verify(results,"the same wired session remains disconnectable after recovery",
        !state(hwnd).busy && !state(hwnd).connected && !state(hwnd).session_active && state(hwnd).active_cfg.is_none()
            && !state(hwnd).retry.desired && !probe_on(state(hwnd).active_mode).load(Ordering::SeqCst) && IsWindow(hwnd)!=0)?;
    let peer=&state(hwnd).sessions[Mode::Dhcp.index()];
    verify(results,"actual wired connect failures, success and disconnect preserve the concurrent wireless session",
        peer.connected && peer.session_active && !peer.busy && peer.op_seq==610
            && peer.active_password=="Synthetic-independent-wireless-secret" && peer.authenticated_ip=="192.0.2.61"
            && peer.stats.ipv4=="192.0.2.61" && peer.stats.used_rx==610 && peer.retry.desired
            && probe_on(Mode::Dhcp).load(Ordering::SeqCst))?;
    reset_sessions(hwnd,Mode::from_str(&saved.app.mode));
    state(hwnd).cfg=saved;state(hwnd).login.account=old_account;state(hwnd).login.password=old_password;
    publish_session(state(hwnd));state(hwnd).manual_off=false;state(hwnd).exit_after_disconnect=false;
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    Ok(())
}

/// 只允许独立 APPDATA/TEMP 和 SRUN_TEST_MODE；系统设置按钮必须返回可见的拒写错误。
pub unsafe fn run(hwnd: HWND, dir: &str) -> Result<Vec<String>, String> {
    if std::env::var_os("SRUN_TEST_MODE").is_none() { return Err("逐控件自检必须运行在 SRUN_TEST_MODE".into()); }
    let folder = Path::new(dir).join("control-fixtures");
    fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let mut baseline = Config::default();
    baseline.app.theme = state(hwnd).cfg.app.theme.clone();
    baseline.app.mode = "dhcp".into();
    baseline.app.auto_connect = false;
    baseline.app.boot = false;
    baseline.app.close_to_tray = false;
    // 截图基准固定纯色；离屏透明合成不能代表真实 DWM 桌面材质。
    baseline.appearance.style = "plain".into();
    baseline.appearance.pierce = false;
    baseline.appearance.sheet_alpha = 1.0;
    baseline.appearance.bg_mode = "none".into();
    baseline.appearance.bg_image.clear();
    baseline.appearance.icon.clear();
    baseline.appearance.veil = 0.0;
    baseline.time.enabled = false;
    baseline.auth.username.clear();
    baseline.auth.password_enc.clear();
    baseline.wifi.ssid = "Synthetic SSID".into();
    baseline.wifi.password.clear();
    baseline.network.iface = "auto".into();
    reset_sessions(hwnd,Mode::Dhcp);
    state(hwnd).cfg = baseline.clone();
    state(hwnd).login = Login::new();
    state(hwnd).busy = false;
    state(hwnd).connected = false;
    state(hwnd).session_active = false;
    state(hwnd).retry.stop();
    state(hwnd).in_panel = false;
    state(hwnd).dns_dirty = false;
    state(hwnd).time_busy = false;
    probe_on(state(hwnd).active_mode).store(false, Ordering::SeqCst);
    if !save_app(state(hwnd)) { return Err("无法建立逐控件测试基准配置".into()); }
    create_ui(hwnd);
    let mut results = Vec::new();

    // 登录字段、下拉与全部偏好：点击当前矩形，不能直接改控件结果冒充验收。
    click(hwnd, login::layout(hwnd, state(hwnd).dpi).account);
    chars(hwnd, "synthetic-user");
    verify(&mut results, "login account click accepts synthetic Unicode-safe text", state(hwnd).login.account == "synthetic-user")?;
    click(hwnd, login::layout(hwnd, state(hwnd).dpi).password);
    chars(hwnd, "SyntheticSecret!\"\\");
    let password = state(hwnd).login.password.clone();
    click(hwnd, login::layout(hwnd, state(hwnd).dpi).eye);
    verify(&mut results, "password eye reveals without modifying value", state(hwnd).login.pwd_shown && state(hwnd).login.password == password)?;
    click(hwnd, login::layout(hwnd, state(hwnd).dpi).eye);
    verify(&mut results, "password eye masks again without modifying value", !state(hwnd).login.pwd_shown && state(hwnd).login.password == password)?;
    key(hwnd, 0x41, true, false);
    key(hwnd, 0x58, true, false);
    verify(&mut results, "login password cut is blocked before clipboard access and retains the value",
        state(hwnd).login.password == password && state(hwnd).status.contains("不复制"))?;
    for index in 0..4 {
        click(hwnd, login::layout(hwnd, state(hwnd).dpi).role);
        verify(&mut results, format!("identity dropdown opens for option {}", index), state(hwnd).login.role_open)?;
        click(hwnd, login::layout(hwnd, state(hwnd).dpi).role_list[index]);
        let saved = crate::cfg::load_cfg_result()?;
        let expected = username_for("synthetic-user", index, "");
        verify(&mut results, format!("identity option {} persists its username suffix and closes dropdown", index),
            state(hwnd).login.role == index && !state(hwnd).login.role_open && saved.auth.username == expected)?;
    }
    for (name,field,getter) in [
        ("remember password",None,(|c:&Config|c.app.remember_password)as fn(&Config)->bool),
        ("automatic login",None,(|c:&Config|c.app.auto_connect)as fn(&Config)->bool),
        ("silent start",Some(pv::Field::Silent),(|c:&Config|c.app.silent_start)as fn(&Config)->bool),
        ("automatic reconnect",Some(pv::Field::AutoReconnect),(|c:&Config|c.app.auto_reconnect)as fn(&Config)->bool),
        ("exit after connecting and keep session",Some(pv::Field::ExitAfterConnect),(|c:&Config|c.app.exit_after_connect)as fn(&Config)->bool),
    ] {
        let before=getter(&crate::cfg::load_cfg_result()?);
        if let Some(field)=field{toggle_startup_choice(hwnd,field)?;}
        else{let l=login::layout(hwnd,state(hwnd).dpi);click(hwnd,if name=="remember password"{l.remember}else{l.auto});}
        verify(&mut results,format!("{} option persists through its current UI",name),getter(&crate::cfg::load_cfg_result()?)==!before)?;
    }
    for field in [pv::Field::KeepAlive,pv::Field::CloseToTray,pv::Field::DisconnectOnClose,pv::Field::CloseToTray,pv::Field::CloseToTray]{
        toggle_startup_choice(hwnd,field)?;let saved=crate::cfg::load_cfg_result()?;
        verify(&mut results,"close policy selection persists exactly one effective choice",[pv::Field::CloseToTray,pv::Field::DisconnectOnClose,pv::Field::KeepAlive].into_iter().filter(|f|pv::checked(&saved,*f)).count()==1&&pv::checked(&saved,field))?;
    }
    let expected=crate::cfg::load_cfg_result()?.app.exit_after_connect;
    state(hwnd).login.exit_after_connect=!expected;create_ui(hwnd);
    verify(&mut results,"exit-after-connect option reloads into login state",state(hwnd).login.exit_after_connect==expected)?;
    page(hwnd,4);let before=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
    click(hwnd,field_rect(hwnd,pv::Field::Boot)?);
    verify(&mut results,"autostart selection remains an unsaved draft",fs::read(crate::cfg::cfg_path()).unwrap()==before)?;
    save_panel(hwnd)?;
    verify(&mut results,"autostart failure retains saved intent without claiming applied",state(hwnd).pstate.toast_error&&state(hwnd).pstate.toast.contains("隔离测试禁止")&&crate::cfg::load_cfg_result()?.system_pending.boot)?;
    click(hwnd,pv::geom(hwnd,state(hwnd).dpi,4).foot[2]);
    for (wireless, name) in [(false, "PPPoE"), (true, "DHCP")] {
        let l = login::layout(hwnd, state(hwnd).dpi);
        click(hwnd, if wireless { l.mode_dhcp } else { l.mode_pppoe });
        verify(&mut results, format!("login {} mode persists through actual hit path", name), crate::cfg::load_cfg_result()?.app.mode == if wireless { "dhcp" } else { "pppoe" })?;
    }
    let view=fusion_actions::view_for_app(state(hwnd));click(hwnd,fusion_view::layout(view.w,view.h).nav[3]);
    verify(&mut results,"log page opens with readable entries",state(hwnd).fusion.page==fusion_view::Page::Logs&&!state(hwnd).fusion.log_entries.is_empty())?;
    let view=fusion_actions::view_for_app(state(hwnd));click(hwnd,fusion_view::layout(view.w,view.h).nav[0]);
    verify(&mut results,"campus top tab returns from the log page",state(hwnd).fusion.page==fusion_view::Page::Campus)?;
    wireless_disconnect(hwnd, &folder, &mut results)?;
    switch_and_exit_recovery(hwnd, &folder, &mut results)?;
    wired_connect_recovery(hwnd, &mut results)?;
    dual_exit_recovery(hwnd, &folder, &mut results)?;

    page(hwnd, 0);
    verify(&mut results, "advanced settings button opens network tab", state(hwnd).in_panel && state(hwnd).pstate.page == 0)?;
    for (field, name, value) in [
        (pv::Field::Ssid, "WiFi SSID", "Synthetic SSID"),
        (pv::Field::WifiPwd, "WiFi password", "SyntheticWifiSecret!\"\\&"),
        (pv::Field::Server, "portal server", "127.0.0.1:18080"),
        (pv::Field::Conn, "RAS entry name", "Synthetic PPPoE"),
        (pv::Field::Dns1, "primary DNS", "192.0.2.53"),
        (pv::Field::Dns2, "secondary DNS", "192.0.2.54"),
        (pv::Field::Domain, "custom account domain", "synthetic.invalid"),
        (pv::Field::PortalName, "portal navigation name", "合成导航"),
        (pv::Field::PortalUrl, "portal navigation URL", "https://example.invalid/synthetic?a=1"),
    ] { text_field(hwnd, &mut results, field, name, value)?; }
    segment(hwnd, pv::Field::ModePppoe, 0, 2)?;
    verify(&mut results, "settings PPPoE segment persists", crate::cfg::load_cfg_result()?.app.mode == "pppoe")?;
    segment(hwnd, pv::Field::ModePppoe, 1, 2)?;
    verify(&mut results, "settings DHCP segment persists", crate::cfg::load_cfg_result()?.app.mode == "dhcp")?;
    state(hwnd).pstate.adapters = synthetic_adapters();
    for index in [1usize, 2, 0] {
        click(hwnd, field_rect(hwnd, pv::Field::Iface)?);
        verify(&mut results, "adapter dropdown opens from cached adapters", state(hwnd).pstate.pick_open)?;
        let g=pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate);let menu=pv::pick_rect(&g,state(hwnd).dpi,&state(hwnd).pstate).ok_or("missing adapter menu")?;
        click_at(hwnd,(menu.x+20)as f32,(menu.y+index as i32*44+22)as f32);save_panel(hwnd)?;
        let expected = ["auto", "{synthetic-a}", "{synthetic-b}"][index];
        verify(&mut results, format!("adapter option {} commits stable GUID", index), !state(hwnd).pstate.pick_open && crate::cfg::load_cfg_result()?.network.iface == expected)?;
    }
    let foot = pv::geom(hwnd, state(hwnd).dpi, 0).foot;
    click(hwnd, foot[1]);crate::fusion_test::wait_settings(hwnd)?;
    verify(&mut results, "DNS Save reports blocked system effect while preserving saved DNS",
        state(hwnd).saved_cfg.system_pending.dns && state(hwnd).pstate.toast.contains("隔离测试禁止") && crate::cfg::load_cfg_result()?.network.dns1 == "192.0.2.53")?;

    page(hwnd, 1);
    verify(&mut results, "time tab click switches work surface", state(hwnd).pstate.page == 1)?;
    for (field, name, value) in [
        (pv::Field::TimeUrl, "HTTP time URL", "http://127.0.0.1:18080/time"),
        (pv::Field::TimeNtpSrv, "NTP server", "ntp.synthetic.invalid"),
        (pv::Field::TimeManual, "manual time", "20261031120000"),
    ] { text_field(hwnd, &mut results, field, name, value)?; }
    let enabled = state(hwnd).cfg.time.enabled;
    click(hwnd, field_rect(hwnd, pv::Field::TimeEnable)?);save_panel(hwnd)?;
    verify(&mut results, "automatic time checkbox persists", crate::cfg::load_cfg_result()?.time.enabled == !enabled)?;
    if !state(hwnd).cfg.time.enabled { click(hwnd, field_rect(hwnd, pv::Field::TimeEnable)?);save_panel(hwnd)?; }
    for (index, method) in [(1usize, "ntp"), (0, "http")] {
        segment(hwnd, pv::Field::TimeHttp, index, 2)?;
        verify(&mut results, format!("{} time method segment persists", method), crate::cfg::load_cfg_result()?.time.method == method)?;
    }
    for (index, hours) in [1u64, 6, 24, 168].into_iter().enumerate() {
        segment(hwnd, pv::Field::TimeInterval, index, 4)?;
        verify(&mut results, format!("time interval segment {} maps to {} hours", index, hours), crate::cfg::load_cfg_result()?.time.interval == hours)?;
    }
    for (index, name) in ["disabled", "registry", "task"].into_iter().enumerate() {
        segment(hwnd, pv::Field::TimeApplyNone, index, 3)?;
        let desired=["none","registry","task"][index];
        verify(&mut results, format!("{} time startup action saves intent and retains failed application", name),
            state(hwnd).pstate.toast.contains("隔离测试禁止")&&state(hwnd).pstate.toast_error&&state(hwnd).cfg.time.apply==desired&&crate::cfg::load_cfg_result()?.time.apply==desired&&crate::cfg::load_cfg_result()?.system_pending.time)?;
    }
    for (index, name) in [(1usize, "registry"), (2, "task")] {
        let _ = TEST_NOTICE.lock().unwrap().take();
        state(hwnd).pstate.toast_error = false;
        std::env::set_var("SRUN_TEST_TIME_HOOK_ERROR", "permission");
        let permission_action = segment(hwnd, pv::Field::TimeApplyNone, index, 3);
        std::env::remove_var("SRUN_TEST_TIME_HOOK_ERROR");
        permission_action?;
        let notice = TEST_NOTICE.lock().unwrap().take().unwrap_or_default();
        verify(&mut results, format!("{} asynchronous permission failure stays visible with saved pending intent", name),
            notice.is_empty()&&state(hwnd).pstate.toast.contains("请使用管理员权限运行")&&state(hwnd).pstate.toast_error&&crate::cfg::load_cfg_result()?.system_pending.time&&state(hwnd).cfg.time.apply==["none","registry","task"][index])?;
    }
    button(hwnd, pv::Field::TimeSync, false)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while state(hwnd).time_busy && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
        wndproc(hwnd, WM_APP_STATUS, 0, 0);
    }
    verify(&mut results, "synchronize time button receives visible blocked result", !state(hwnd).time_busy && state(hwnd).pstate.toast.contains("隔离测试禁止"))?;
    button(hwnd, pv::Field::TimeSync, true)?;save_panel(hwnd)?;
    verify(&mut results, "remove time startup button reports blocked operation", state(hwnd).pstate.toast.contains("隔离测试禁止"))?;

    page(hwnd, 2);
    verify(&mut results, "appearance tab click switches work surface", state(hwnd).pstate.page == 2)?;
    text_field(hwnd, &mut results, pv::Field::Title, "window title", "Synthetic Window")?;
    let mut title = [0u16; 128];
    let count = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
    verify(&mut results, "window title input updates actual HWND title", String::from_utf16_lossy(&title[..count.max(0) as usize]) == "Synthetic Window")?;
    for (index, theme) in ["light", "dark", "system"].into_iter().enumerate() {
        segment(hwnd, pv::Field::ThemeLight, index, 3)?;
        verify(&mut results, format!("{} theme segment updates controller and persistence", theme), crate::cfg::load_cfg_result()?.app.theme == theme && state(hwnd).dark == is_dark(theme))?;
    }
    for (index, style) in ["plain", "acrylic", "mica", "mica_alt"].into_iter().enumerate() {
        segment(hwnd, pv::Field::StyleP, index, 4)?;
        verify(&mut results, format!("{} material segment persists through controller", style), crate::cfg::load_cfg_result()?.appearance.style == style)?;
    }
    let pierce = state(hwnd).cfg.appearance.pierce;
    click(hwnd, field_rect(hwnd, pv::Field::Pierce)?);save_panel(hwnd)?;
    verify(&mut results, "background transparency checkbox persists", crate::cfg::load_cfg_result()?.appearance.pierce == !pierce)?;
    for (field, name) in [
        (pv::Field::SheetBlur, "card blur"), (pv::Field::SheetAlpha, "card opacity"),
        (pv::Field::BgBlur, "background blur"), (pv::Field::BgVeil, "background veil"),
    ] {
        for percent in [0.0f32, 50.0, 100.0] {
            let rect = field_rect(hwnd, field)?;
            let x = rect.x as f32 + 10.0 + pv::slider_track_width(&rect) * percent / 100.0;
            click_at(hwnd, x, rect.y as f32 + rect.h as f32 / 2.0);
            save_panel(hwnd)?;let value = pv::slider_val(&crate::cfg::load_cfg_result()?, field);
            verify(&mut results, format!("{} slider {} commits requested endpoint/value", name, percent), (value - percent).abs() <= 0.3)?;
        }
    }

    let icon = folder.join("synthetic-control.ico");
    fs::write(&icon, include_bytes!("../icon.ico")).map_err(|e| e.to_string())?;
    let background = folder.join("synthetic-control.bmp");
    write_background(&background)?;
    // 自检运行在 WM_CREATE 中，main 在 CreateWindowEx 返回后才设置 WM_SETICON；
    // 此时 WM_GETICON 尚可能为0，因此默认值从同一exe的资源1读取。
    let original_icon = LoadIconW(GetModuleHandleW(std::ptr::null()), 1 as *const u16) as isize;
    std::env::set_var("SRUN_TEST_PICK", &icon);
    button(hwnd, pv::Field::IconBtn, false)?;
    std::env::remove_var("SRUN_TEST_PICK");
    save_panel(hwnd)?;let icon_saved = crate::cfg::load_cfg_result()?.appearance.icon;
    verify(&mut results, "icon chooser imports file and updates actual window icon",
        Path::new(&icon_saved).is_file() && SendMessageW(hwnd, WM_GETICON, 1, 0) != 0
            && SendMessageW(hwnd, WM_GETICON, 1, 0) != original_icon)?;
    let invalid_icon = folder.join("damaged-control.ico");
    fs::write(&invalid_icon, b"synthetic invalid icon").map_err(|e| e.to_string())?;
    std::env::set_var("SRUN_TEST_PICK", &invalid_icon);
    button(hwnd, pv::Field::IconBtn, false)?;
    std::env::remove_var("SRUN_TEST_PICK");
    verify(&mut results, "damaged icon reports failure and preserves previously saved icon",
        state(hwnd).pstate.toast.contains("失败") && crate::cfg::load_cfg_result()?.appearance.icon == icon_saved)?;
    button(hwnd, pv::Field::IconBtn, false)?;
    verify(&mut results, "cancel icon chooser preserves configuration", crate::cfg::load_cfg_result()?.appearance.icon == icon_saved)?;
    button(hwnd, pv::Field::IconBtn, true)?;save_panel(hwnd)?;
    verify(&mut results, "icon reset clears custom path and restores original window icon",
        crate::cfg::load_cfg_result()?.appearance.icon.is_empty() && SendMessageW(hwnd, WM_GETICON, 1, 0) == original_icon)?;
    std::env::set_var("SRUN_TEST_PICK", &background);
    button(hwnd, pv::Field::BgBtn, false)?;
    std::env::remove_var("SRUN_TEST_PICK");
    save_panel(hwnd)?;let background_saved = crate::cfg::load_cfg_result()?.appearance.bg_image;
    verify(&mut results, "background chooser copies file, loads WIC bitmap, and persists mode",
        Path::new(&background_saved).is_file() && crate::cfg::load_cfg_result()?.appearance.bg_mode == "full" && state(hwnd).gfx.as_ref().map(|g| g.background_loaded()).unwrap_or(false))?;
    let invalid_background = folder.join("damaged-control.bmp");
    fs::write(&invalid_background, b"synthetic invalid bitmap").map_err(|e| e.to_string())?;
    std::env::set_var("SRUN_TEST_PICK", &invalid_background);
    button(hwnd, pv::Field::BgBtn, false)?;
    std::env::remove_var("SRUN_TEST_PICK");
    verify(&mut results, "damaged background reports failure and preserves loaded and saved image",
        state(hwnd).pstate.toast.contains("失败") && crate::cfg::load_cfg_result()?.appearance.bg_image == background_saved
            && state(hwnd).gfx.as_ref().map(|g| g.background_loaded()).unwrap_or(false))?;
    button(hwnd, pv::Field::BgBtn, false)?;
    verify(&mut results, "cancel background chooser preserves loaded image", crate::cfg::load_cfg_result()?.appearance.bg_image == background_saved && state(hwnd).gfx.as_ref().map(|g| g.background_loaded()).unwrap_or(false))?;
    button(hwnd, pv::Field::BgBtn, true)?;save_panel(hwnd)?;
    verify(&mut results, "background reset clears persisted image and actual renderer bitmap",
        crate::cfg::load_cfg_result()?.appearance.bg_image.is_empty() && !state(hwnd).gfx.as_ref().map(|g| g.background_loaded()).unwrap_or(false))?;

    // 每页恢复默认必须覆盖该页全部值，并保留其它页；这是产品行为断言。
    let defaults = Config::default();
    for index in 0..3 {
        page(hwnd, index);
        let before = state(hwnd).cfg.clone();
        click(hwnd, pv::geom(hwnd, state(hwnd).dpi, index).foot[0]);
        save_panel(hwnd)?;let got = crate::cfg::load_cfg_result()?;
        let correct = match index {
            0 => got.wifi == defaults.wifi && got.network == defaults.network && got.pppoe == defaults.pppoe
                && got.auth.server == defaults.auth.server && got.app.domain == defaults.app.domain
                && got.app.portal_name == defaults.app.portal_name && got.app.portal_url == defaults.app.portal_url
                && got.time == before.time && got.appearance == before.appearance,
            1 => got.time == defaults.time && got.wifi == before.wifi && got.appearance == before.appearance,
            _ => got.appearance == defaults.appearance && got.app.theme == defaults.app.theme && got.app.title == defaults.app.title
                && got.time == before.time && got.wifi == before.wifi,
        };
        verify(&mut results, format!("page {} restore defaults resets all page values and keeps other pages", index), correct)?;
        state(hwnd).dns_dirty = false; // 系统DNS拒写已经独立验证，这里只验普通保存/返回。
        save_panel(hwnd)?;
        verify(&mut results, format!("page {} Save confirms persisted controller state", index), state(hwnd).pstate.toast.contains("已保存") && crate::cfg::load_cfg_result()? == state(hwnd).cfg)?;
        click(hwnd, pv::geom(hwnd, state(hwnd).dpi, index).foot[2]);
        verify(&mut results, format!("page {} Back returns to login without discarding saved values", index), !state(hwnd).in_panel && crate::cfg::load_cfg_result()? == state(hwnd).cfg)?;
    }

    // 导航经实际按钮命中进入控制器，只截获最终外开边界，不启动真人浏览器。
    state(hwnd).cfg.app.portal_url = "https://example.invalid/exact?source=control-test".into();
    save_app(state(hwnd));
    let _ = take_test_opened_url();
    click(hwnd, login::layout(hwnd, state(hwnd).dpi).portal);
    verify(&mut results, "navigation button forwards exact saved URL to opener boundary", take_test_opened_url().as_deref() == Some("https://example.invalid/exact?source=control-test"))?;

    // 给后续所有页截图恢复统一合成状态，禁止带入真实OS网卡身份或凭据。
    reset_sessions(hwnd,Mode::Dhcp);
    state(hwnd).cfg = baseline;
    state(hwnd).login = Login::new();
    state(hwnd).login.account = "synthetic-user".into();
    state(hwnd).pstate = pv::Panel::default();
    state(hwnd).pstate.adapters = synthetic_adapters();
    state(hwnd).in_panel = false;
    state(hwnd).dns_dirty = false;
    state(hwnd).status = "未连接".into();
    state(hwnd).dark = is_dark(&state(hwnd).cfg.app.theme);
    if let Some(g) = state(hwnd).gfx.as_mut() { g.clear_bg(); }
    apply_backdrop(hwnd, &state(hwnd).cfg.appearance.style);
    if !save_app(state(hwnd)) { return Err("逐控件验收结束后恢复基准配置失败".into()); }
    Ok(results)
}
