//! Runs only on an isolated profile, through the application's WndProc and paint path.
use super::*;
unsafe fn key(hwnd:HWND,value:usize,ctrl:bool,shift:bool){
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardState,SetKeyboardState};
    let mut original=[0u8;256];GetKeyboardState(original.as_mut_ptr());let mut modified=[0u8;256];
    modified[0x11]=if ctrl{0x80}else{0};modified[0x10]=if shift{0x80}else{0};SetKeyboardState(modified.as_ptr());
    wndproc(hwnd,WM_KEYDOWN,value,0);SetKeyboardState(original.as_ptr());
}
unsafe fn click(hwnd:HWND,r:login::R){let scale=state(hwnd).dpi;let x=((r.x+r.w/2)as f32*scale)as i32;let y=((r.y+r.h/2)as f32*scale)as i32;let point=((y as isize&0xffff)<<16)|(x as isize&0xffff);wndproc(hwnd,WM_LBUTTONDOWN,1,point);wndproc(hwnd,WM_LBUTTONUP,0,point);}
unsafe fn panel_click(hwnd:HWND,field:pv::Field){
    let app=state(hwnd);let g=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);
    let r=pv::focus_targets(&g).into_iter().find(|(candidate,_)|*candidate==field).unwrap().1;
    if pv::body_field(app.pstate.page,field){let delta=if r.y<g.card.y+4{r.y-g.card.y-4}else{(r.y+r.h-g.card.y-g.card.h+4).max(0)};pv::scroll_by(&g,&mut app.pstate,delta);}
    let g=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);let r=pv::focus_targets(&g).into_iter().find(|(candidate,_)|*candidate==field).unwrap().1;click(hwnd,r);
}
unsafe fn chars(hwnd:HWND,value:&str){for unit in value.encode_utf16(){wndproc(hwnd,WM_CHAR,unit as usize,0);}}
unsafe fn layout_for(hwnd:HWND)->fusion_view::Layout{let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);let app=state(hwnd);let scale=app.dpi;fusion_view::layout_for((rc.right as f32/scale)as i32,(rc.bottom as f32/scale)as i32,&app.fusion)}
unsafe fn check_log_paths(hwnd:HWND,dir:&str)->Result<(),String>{
    let saved_ui=std::mem::take(&mut state(hwnd).fusion);let saved_dpi=state(hwnd).dpi;let cfg=state(hwnd).cfg.clone();let mut rows=Vec::new();
    fusion_actions::navigate(hwnd,fusion_view::Page::Logs);state(hwnd).fusion.log_notice.clear();
    let paths=[r"C:\Logs\校园连接日志.txt".to_string(),format!("C:\\Users\\Synthetic\\{}\\校园连接日志.txt",r"Documents\资源管理\账户资料\日志存档".repeat(5)),format!("\\\\server\\共享资料\\{}\\连接记录.txt",r"历史资料\课程数据\".repeat(10))];
    for scale in [1.0,1.25,1.5,2.0]{for width in [560,640,840,960]{for (index,path) in paths.iter().enumerate(){
        state(hwnd).dpi=scale;resize_dip(hwnd,width as f32,480.0,scale);state(hwnd).fusion.log_export_path=Some(path.into());
        let l=layout_for(hwnd);let app=state(hwnd);let mut g=app.gfx.take().unwrap();let label=fusion_view::log_notice_label(&mut g,&l,&app.fusion);let r=fusion_view::log_notice_rect(&l);
        let height=g.wrapped_height("Segoe UI Variable Text",&label,(r.w-38)as f32,12.0);app.gfx=Some(g);let kept=app.fusion.log_export_path.as_ref()==Some(&std::path::PathBuf::from(path));
        let filename=std::path::Path::new(path).file_name().unwrap().to_string_lossy();
        rows.push(serde_json::json!({"scale":scale,"width":width,"case":index,"height":height,"availableHeight":r.h,"label":label,"pass":height>0.0&&height<=r.h as f32&&kept&&label.contains(filename.as_ref())}));
        if scale==1.25&&width==560&&index==1{shot(hwnd,dir,"log-export-deep-narrow")?;}
    }}}
    let passed=rows.iter().all(|row|row["pass"]==true)&&state(hwnd).cfg==cfg;
    state(hwnd).fusion=saved_ui;state(hwnd).dpi=saved_dpi;
    fs::write(format!("{dir}/log-path-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"rows":rows,"scope":"Production font/layout and paint for synthetic local/UNC export paths, four widths and four DPIs. No Save dialog, export or Explorer interaction."})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Export path was clipped or lost its filename".into())}
}
unsafe fn check_vpn_mode(hwnd: HWND, dir: &str) -> Result<(), String> {
    use fusion_view::{Action, Page, VpnState};
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let report = std::path::Path::new(dir).join("vpn-mode-check.json");
    let mut rows = Vec::new();
    macro_rules! check {
        ($name:expr, $value:expr) => {{
            let pass = $value;
            rows.push(serde_json::json!({"name": $name, "pass": pass}));
            if !pass {
                fs::write(&report, serde_json::to_vec_pretty(&serde_json::json!({
                    "passed": false, "rows": rows
                })).unwrap()).map_err(|e| e.to_string())?;
                return Err($name.into());
            }
        }};
    }
    let rect = |action| {
        let app = state(hwnd);
        fusion_view::visible_action_rect(fusion_actions::view_for_app(app), &app.fusion, action)
            .ok_or_else(|| format!("Missing VPN action: {action:?}"))
    };
    fusion_actions::navigate(hwnd, Page::Vpn);
    resize_dip(hwnd, 640.0, 620.0, state(hwnd).dpi);
    check!("Initial UI mode matches the saved preference",
        state(hwnd).fusion.internet_only_campus == state(hwnd).cfg.vpn.internet_only_campus);
    if std::env::var_os("SRUN_VPN_MODE_RELOAD").is_some() {
        check!("A new process restores the saved campus-only preference", state(hwnd).fusion.internet_only_campus);
    } else if std::env::var_os("SRUN_VPN_MODE_DENIED").is_some() {
        let path = crate::cfg::cfg_path();
        let saved = fs::read(&path).map_err(|e| e.to_string())?;
        check!("The denied-directory fixture starts in keep-public mode", !state(hwnd).cfg.vpn.internet_only_campus);
        click(hwnd, rect(Action::InternetOnly)?);
        check!("A denied directory keeps the visible campus-only choice and the saved keep-public mode",
            state(hwnd).fusion.internet_only_campus && !state(hwnd).cfg.vpn.internet_only_campus
                && !state(hwnd).saved_cfg.vpn.internet_only_campus
                && state(hwnd).fusion.message.contains("保存失败") && state(hwnd).fusion.message.contains("重试")
                && fs::read(&path).is_ok_and(|bytes| bytes == saved));
        check!("The detail log attributes the denial to temporary config creation",
            crate::event_log::entries().iter().any(|entry| entry.source == crate::event_log::Source::Vpn
                && entry.level == crate::event_log::Level::Error && entry.message.contains("创建配置临时文件失败")
                && entry.message.contains("os error 5")));
        shot(hwnd, dir, "vpn-mode-create-denied")?;

        fusion_actions::navigate(hwnd, Page::Campus);
        let campus = login::layout(hwnd, state(hwnd).dpi);
        let view = fusion_actions::view_for_app(state(hwnd));
        click(hwnd, view.project(campus.account));
        chars(hwnd, "fixture-student");
        click(hwnd, view.project(campus.password));
        chars(hwnd, "fixture password");
        let epoch = state(hwnd).network_epoch;
        click(hwnd, view.project(campus.login));
        let app = state(hwnd);
        check!("Campus login shows the save failure, keeps the entered credentials and stops before connecting",
            app.status.starts_with("保存失败") && app.login.account == "fixture-student"
                && app.login.password == "fixture password" && app.saved_cfg.auth.username.is_empty()
                && !app.busy && !app.connected && !app.retry.desired && app.network_epoch == epoch
                && fs::read(&path).is_ok_and(|bytes| bytes == saved));
        check!("The campus log retains the original access-denied detail",
            crate::event_log::entries().iter().any(|entry| entry.source == crate::event_log::Source::App
                && entry.level == crate::event_log::Level::Error && entry.message.contains("创建配置临时文件失败")
                && entry.message.contains("os error 5")));
        shot(hwnd, dir, "campus-save-denied")?;
    } else {
        state(hwnd).fusion.vpn = VpnState::Offline;
        click(hwnd, rect(Action::InternetOnly)?);
        check!("Mouse selects the campus-only segment without opening a menu",
            state(hwnd).fusion.choices.is_none() && state(hwnd).fusion.internet_only_campus);
        check!("Campus-only selection reaches the configuration file", crate::cfg::load_cfg_result()?.vpn.internet_only_campus);
        check!("Offline isolation is described as a future action requiring elevation",
            state(hwnd).fusion.internet_path().contains("连接后") && state(hwnd).fusion.internet_path().contains("管理员"));
        shot(hwnd, dir, "vpn-mode-offline-campus-only")?;

        key(hwnd, 0x09, false, true);
        check!("Shift+Tab moves focus to the keep-public segment",
            state(hwnd).fusion.tab_focus == Some(Action::InternetKeep));
        let path = crate::cfg::cfg_path();
        let saved = fs::read(&path).map_err(|e| e.to_string())?;
        // Other handles can read the file, but the atomic replacement cannot delete it.
        let lock = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path)
            .map_err(|e| format!("Locking the isolated config failed: {e}"))?;
        key(hwnd, 0x20, false, false);
        check!("A rejected replacement keeps the selected segment, shows retry and preserves the disk value",
            !state(hwnd).fusion.internet_only_campus && state(hwnd).cfg.vpn.internet_only_campus
                && state(hwnd).saved_cfg.vpn.internet_only_campus && state(hwnd).fusion.message.contains("保存失败")
                && state(hwnd).fusion.message.contains("重试") && fs::read(&path).is_ok_and(|bytes| bytes == saved));
        shot(hwnd, dir, "vpn-mode-save-denied")?;
        drop(lock);
        key(hwnd, 0x20, false, false);
        check!("Space retries the save after the lock is released and updates the selected mode",
            !state(hwnd).fusion.internet_only_campus && !crate::cfg::load_cfg_result()?.vpn.internet_only_campus
                && !state(hwnd).fusion.message.contains("未保存") && !state(hwnd).fusion.message.contains("保存失败"));
        key(hwnd, 0x09, false, false);
        check!("Tab moves focus to the campus-only segment",
            state(hwnd).fusion.tab_focus == Some(Action::InternetOnly));
        key(hwnd, 0x0d, false, false);
        check!("Enter selects the campus-only segment and saves it",
            state(hwnd).fusion.internet_only_campus && crate::cfg::load_cfg_result()?.vpn.internet_only_campus);

        state(hwnd).fusion.vpn = VpnState::WaitingCode {
            resend_at: Some(std::time::Instant::now()),
            delivery_reported: false,
        };
        check!("Waiting for verification cannot change internet policy",
            [Action::InternetKeep, Action::InternetOnly].into_iter().all(|action|
                !state(hwnd).fusion.action_enabled(action) && !state(hwnd).fusion.focus_order().contains(&action)));
        state(hwnd).fusion.vpn = VpnState::Connected {
            address: "10.0.0.2".into(),
            proxy: "127.0.0.1:18082".into(),
            pac: "http://127.0.0.1:18083/proxy.pac".into(),
            policy_limited: false,
        };
        click(hwnd, rect(Action::InternetKeep)?);
        check!("A missing live coordinator preserves the confirmed mode and explains the failure",
            state(hwnd).fusion.internet_only_campus && state(hwnd).cfg.vpn.internet_only_campus
                && state(hwnd).fusion.message.contains("不存在"));
        let saved_title = state(hwnd).saved_cfg.app.title.clone();
        enter_panel(hwnd);
        state(hwnd).cfg.app.title = "不应被联网回执保存的草稿".into();
        fusion_actions::internet_mode_applied(state(hwnd), Ok(false));
        let disk = crate::cfg::load_cfg_result()?;
        check!("A successful network acknowledgement saves its mode without saving other settings drafts",
            !disk.vpn.internet_only_campus && disk.app.title == saved_title
                && state(hwnd).cfg.app.title == "不应被联网回执保存的草稿");
        exit_panel(hwnd);
        check!("Discarding settings preserves the acknowledged mode",
            !state(hwnd).cfg.vpn.internet_only_campus && !state(hwnd).saved_cfg.vpn.internet_only_campus
                && !state(hwnd).fusion.internet_only_campus && state(hwnd).cfg.app.title == saved_title);
        fusion_actions::internet_mode_applied(state(hwnd), Err("synthetic apply failure".into()));
        check!("A failed acknowledgement preserves the confirmed mode",
            !state(hwnd).fusion.internet_only_campus && !crate::cfg::load_cfg_result()?.vpn.internet_only_campus);
        fusion_actions::internet_mode_applied(state(hwnd), Ok(true));

        state(hwnd).fusion.vpn = VpnState::Offline;
        state(hwnd).fusion.message.clear();
        fusion_actions::navigate(hwnd, Page::Vpn);
        for width in [560.0, 640.0] {
            resize_dip(hwnd, width, 620.0, state(hwnd).dpi);
            let l = layout_for(hwnd);
            let app = state(hwnd);
            let view = fusion_actions::view_for_app(app);
            let keep = rect(Action::InternetKeep)?;
            let only = rect(Action::InternetOnly)?;
            let connect = rect(Action::Connect)?;
            check!("Both equal-width segments fit between the toggles and Connect",
                keep.y >= l.remember.y + l.remember.h && keep.y == only.y && keep.h == only.h
                    && only.y + only.h <= connect.y && keep.x >= l.card.x && only.x + only.w <= l.card.x + l.card.w
                    && (keep.w - only.w).abs() <= 1 && keep.x + keep.w < only.x);
            check!("The centre of each visible segment hits its own action",
                [(keep, Action::InternetKeep), (only, Action::InternetOnly)].into_iter().all(|(r, action)|
                    fusion_view::hit_view(view, &app.fusion, r.x + r.w / 2, r.y + r.h / 2) == Some(action)));
            shot(hwnd, dir, &format!("vpn-mode-offline-{}", width as i32))?;
        }
    }
    fs::write(&report, serde_json::to_vec_pretty(&serde_json::json!({
        "passed": true,
        "rows": rows,
        "scope": "Isolated WndProc mouse and keyboard messages, Windows file lock and isolated directory ACL, preference persistence and simulated VPN acknowledgements."
    })).unwrap()).map_err(|e| e.to_string())?;
    Ok(())
}
unsafe fn check_eye_center(hwnd:HWND,dir:&str)->Result<(),String>{
    let saved_dpi=state(hwnd).dpi;let saved_page=state(hwnd).fusion.page;let mut rows=Vec::new();
    for scale in [1.0,1.25,1.5,2.0]{for width in [560.0,640.0]{
        state(hwnd).dpi=scale;fusion_actions::navigate(hwnd,fusion_view::Page::Campus);resize_dip(hwnd,width,620.0,scale);
        let l=login::layout(hwnd,scale);
        let center=l.eye.y*2+l.eye.h==l.password.y*2+l.password.h;
        let inside=l.eye.y>=l.password.y&&l.eye.y+l.eye.h<=l.password.y+l.password.h&&l.eye.x+l.eye.w<=l.password.x+l.password.w;
        rows.push(serde_json::json!({"scale":scale,"width":width,"eye":[l.eye.x,l.eye.y,l.eye.w,l.eye.h],"password":[l.password.x,l.password.y,l.password.w,l.password.h],"pass":center&&inside}));
        if width==640.0{for shown in [false,true]{state(hwnd).login.pwd_shown=shown;state(hwnd).login.password="Synthetic preview".into();shot(hwnd,dir,&format!("eye-{}-{}",(scale*100.0)as i32,shown))?;}}
    }}
    state(hwnd).login.password.clear();state(hwnd).login.pwd_shown=false;state(hwnd).dpi=saved_dpi;fusion_actions::navigate(hwnd,saved_page);
    let passed=rows.iter().all(|r|r["pass"]==true);fs::write(format!("{dir}/eye-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"rows":rows,"scope":"Current production eye geometry and paint for both states at 100/125/150/200 percent; synthetic password only, no authentication."})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Password eye is not vertically centered".into())}
}
unsafe fn check_settings_leave(hwnd:HWND,dir:&str)->Result<(),String>{
    let mut checks=Vec::new();let original=state(hwnd).cfg.clone();let original_bytes=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
    macro_rules! check{($name:expr,$condition:expr)=>{{let pass=$condition;checks.push(serde_json::json!({"name":$name,"pass":pass}));if !pass{let _=fs::write(format!("{dir}/settings-leave-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":false,"checks":checks})).unwrap());return Err($name.into());}}}}
    let ui_test=std::env::var_os("SRUN_UI_TEST");std::env::set_var("SRUN_UI_TEST","1");
    let reset=|hwnd:HWND|{if state(hwnd).in_panel{exit_panel(hwnd);}state(hwnd).cfg=original.clone();state(hwnd).saved_cfg=original.clone();fs::write(crate::cfg::cfg_path(),&original_bytes).unwrap();};
    TEST_SETTINGS_CHOICE.store(0,Ordering::Relaxed);let before=TEST_SETTINGS_PROMPTS.load(Ordering::Relaxed);
    enter_panel(hwnd);state(hwnd).cfg.app.title="合成未保存标题".into();panel_click(hwnd,pv::Field::Back);
    check!("Cancel offers continue editing without silently discarding the draft",state(hwnd).in_panel&&state(hwnd).cfg.app.title=="合成未保存标题"&&fs::read(crate::cfg::cfg_path()).unwrap()==original_bytes&&TEST_SETTINGS_PROMPTS.load(Ordering::Relaxed)==before+1);
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    check!("Discard and return restores the saved settings without writes",!state(hwnd).in_panel&&state(hwnd).cfg==original&&fs::read(crate::cfg::cfg_path()).unwrap()==original_bytes);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::Server);key(hwnd,0x41,true,false);chars(hwnd,"draft.example.invalid");TEST_SETTINGS_CHOICE.store(0,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    check!("A focused text buffer is included in the unsaved confirmation",state(hwnd).in_panel&&state(hwnd).pstate.editing&&state(hwnd).pstate.buf=="draft.example.invalid"&&state(hwnd).cfg.auth.server==original.auth.server);
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);enter_panel(hwnd);state(hwnd).cfg.app.title="切页草稿".into();
    TEST_SETTINGS_CHOICE.store(0,Ordering::Relaxed);fusion_actions::top_action(hwnd,2);
    check!("Continue editing blocks top navigation and preserves the draft",state(hwnd).in_panel&&state(hwnd).cfg.app.title=="切页草稿");
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);fusion_actions::top_action(hwnd,2);
    check!("Discard can continue to the requested top page",!state(hwnd).in_panel&&state(hwnd).fusion.page==fusion_view::Page::Monitor&&state(hwnd).cfg==original);
    enter_panel(hwnd);state(hwnd).cfg.app.title="已保存标题".into();TEST_SETTINGS_CHOICE.store(1,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    check!("Save and apply commits the draft before returning",!state(hwnd).in_panel&&crate::cfg::load_cfg_result()?.app.title=="已保存标题");reset(hwnd);
    enter_panel(hwnd);state(hwnd).cfg.app.title="失败保留草稿".into();fs::write(crate::cfg::cfg_path(),b"{damaged").map_err(|e|e.to_string())?;TEST_SETTINGS_CHOICE.store(1,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    check!("A failed save leaves the draft and current page intact",state(hwnd).in_panel&&state(hwnd).cfg.app.title=="失败保留草稿"&&state(hwnd).pstate.toast_error&&fs::read(crate::cfg::cfg_path()).unwrap()==b"{damaged");reset(hwnd);
    enter_panel(hwnd);state(hwnd).cfg.app.title="关闭草稿".into();TEST_SETTINGS_CHOICE.store(0,Ordering::Relaxed);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);wndproc(hwnd,WM_CLOSE,0,0);
    check!("Window close offers continue editing before hide or exit",state(hwnd).in_panel&&state(hwnd).cfg.app.title=="关闭草稿"&&!TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst));
    TEST_SETTINGS_CHOICE.store(0,Ordering::Relaxed);tray_command(hwnd,crate::tray::M_EXIT_DISC,None);
    check!("Explicit tray exit also preserves an unsaved draft when cancelled",state(hwnd).in_panel&&!TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst));
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);tray_command(hwnd,crate::tray::M_EXIT_DISC,None);
    check!("Discard and exit reaches the existing cleanup exit path",!state(hwnd).in_panel&&TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst));TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);reset(hwnd);
    enter_panel(hwnd);state(hwnd).cfg.app.boot=!original.app.boot;TEST_SETTINGS_CHOICE.store(1,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    check!("Save waits for its asynchronous system application before leaving",state(hwnd).in_panel&&state(hwnd).settings_job.is_some()&&state(hwnd).settings_leave.is_some());wait_settings(hwnd)?;
    check!("A rejected system application stays in settings and cancels deferred leaving",state(hwnd).in_panel&&state(hwnd).pstate.toast_error&&state(hwnd).settings_leave.is_none());reset(hwnd);
    enter_panel(hwnd);state(hwnd).settings_job=Some(std::thread::spawn(||{}));state(hwnd).settings_leave=Some(SettingsLeave::Navigate(fusion_view::Page::Logs));finish_settings(hwnd,Default::default(),Vec::new());
    check!("A successful system acknowledgement resumes the requested navigation",!state(hwnd).in_panel&&state(hwnd).fusion.page==fusion_view::Page::Logs);
    enter_panel(hwnd);state(hwnd).settings_job=Some(std::thread::spawn(||{}));state(hwnd).settings_leave=Some(SettingsLeave::Navigate(fusion_view::Page::Monitor));state(hwnd).cfg.app.title="应用期间新草稿".into();finish_settings(hwnd,Default::default(),Vec::new());
    check!("New edits made while applying are not discarded by a late success",state(hwnd).in_panel&&state(hwnd).cfg.app.title=="应用期间新草稿"&&state(hwnd).settings_leave.is_none());reset(hwnd);
    enter_panel(hwnd);state(hwnd).settings_job=Some(std::thread::spawn(||{}));state(hwnd).settings_leave=Some(SettingsLeave::Exit(false));finish_settings(hwnd,Default::default(),Vec::new());
    check!("A successful system acknowledgement can resume explicit exit",TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst));TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);reset(hwnd);
    for(width,height)in[(560.0,480.0),(640.0,620.0),(840.0,816.0)]{
        enter_panel(hwnd);panel_click(hwnd,pv::Field::TabLook);resize_dip(hwnd,width,height,state(hwnd).dpi);
        state(hwnd).pstate.toast.clear();let plain=pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate);
        check!(&format!("Settings use the freed content height at {}x{}",width as i32,height as i32),plain.card.h==height as i32-214&&plain.notice.h==0&&plain.foot[0].y+plain.foot[0].h==height as i32-pv::STATUS_STRIP_H-12);
        shot(hwnd,dir,&format!("settings-expanded-{}",width as i32))?;
        state(hwnd).pstate.toast="合成反馈：设置未全部应用，请检查后保存重试。".into();state(hwnd).pstate.toast_error=true;let feedback=pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate);
        check!(&format!("Feedback stays above fixed actions at {}x{}",width as i32,height as i32),feedback.card.h==plain.card.h-40&&feedback.foot.iter().zip(&plain.foot).all(|(a,b)|a.y==b.y)&&feedback.card.y+feedback.card.h<=feedback.notice.y&&feedback.notice.y+feedback.notice.h+4<=feedback.foot[0].y);
        shot(hwnd,dir,&format!("settings-feedback-{}",width as i32))?;
        let page=state(hwnd).pstate.page;state(hwnd).pstate.scroll_y[page]=pv::max_scroll(&feedback);state(hwnd).pstate.toast.clear();let expanded=pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate);
        check!(&format!("Removing feedback clamps existing content scroll at {}x{}",width as i32,height as i32),expanded.scroll_y<=pv::max_scroll(&expanded)&&expanded.card.h==plain.card.h);
        exit_panel(hwnd);
    }
    enter_panel(hwnd);state(hwnd).cfg.system_pending.boot=true;state(hwnd).pstate.toast="合成待应用错误，保存可重试".into();state(hwnd).pstate.toast_tick=1;wndproc(hwnd,WM_TIMER,TIMER_CARET,0);
    check!("Pending system feedback remains visible after the transient timer expires",!state(hwnd).pstate.toast.is_empty()&&pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate).notice.h==40);
    state(hwnd).cfg.system_pending=Default::default();state(hwnd).pstate.toast_tick=1;wndproc(hwnd,WM_TIMER,TIMER_CARET,0);
    check!("Cleared pending state releases feedback space on timer completion",state(hwnd).pstate.toast.is_empty()&&pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate).notice.h==0);reset(hwnd);
    if let Some(value)=ui_test{std::env::set_var("SRUN_UI_TEST",value);}else{std::env::remove_var("SRUN_UI_TEST");}
    fs::write(format!("{dir}/settings-leave-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":true,"checks":checks,"scope":"Owned native WndProc with controlled dialog choices and synthetic system acknowledgements; no visible modal, physical input, network or real system setting write."})).unwrap()).map_err(|e|e.to_string())?;Ok(())
}
unsafe fn check_double_word(hwnd:HWND,dir:&str)->Result<(),String>{
    let mut checks=Vec::new();let saved=state(hwnd).cfg.clone();let writes=UI_CONFIG_WRITES.load(Ordering::Relaxed);
    macro_rules! check{($name:expr,$condition:expr)=>{{let pass=$condition;checks.push(serde_json::json!({"name":$name,"pass":pass}));if !pass{fs::write(format!("{dir}/word-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":false,"checks":checks})).unwrap()).map_err(|e|e.to_string())?;return Err($name.into());}}}}
    let dbl=|r:login::R,hwnd:HWND|{let scale=state(hwnd).dpi;let x=((r.x+20)as f32*scale).round()as isize;let y=((r.y+r.h/2)as f32*scale).round()as isize;let lp=((y&0xffff)<<16)|(x&0xffff);wndproc(hwnd,WM_LBUTTONDOWN,1,lp);wndproc(hwnd,WM_LBUTTONUP,0,lp);wndproc(hwnd,WM_LBUTTONDBLCLK,1,lp);wndproc(hwnd,WM_LBUTTONUP,0,lp);};
    fusion_actions::navigate(hwnd,fusion_view::Page::Campus);resize_dip(hwnd,640.0,620.0,state(hwnd).dpi);state(hwnd).login.account="student.name@stu.nchu.edu.cn second".into();
    dbl(login::layout(hwnd,state(hwnd).dpi).account,hwnd);
    check!("campus double click selects one account token and survives button release",state(hwnd).login.account_edit.selected(&state(hwnd).login.account)=="student.name@stu.nchu.edu.cn"&&!state(hwnd).login.account_edit.dragging);
    state(hwnd).login.password="Synthetic secret.".into();dbl(login::layout(hwnd,state(hwnd).dpi).password,hwnd);
    check!("masked campus password selects all without exposing words",state(hwnd).login.password_edit.selected(&state(hwnd).login.password)=="Synthetic secret.");
    state(hwnd).login.pwd_shown=true;dbl(login::layout(hwnd,state(hwnd).dpi).password,hwnd);
    check!("shown campus password selects only the clicked word",state(hwnd).login.password_edit.selected(&state(hwnd).login.password)=="Synthetic");state(hwnd).login.pwd_shown=false;
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);state(hwnd).fusion.username="staff@nchu.edu.cn other".into();dbl(layout_for(hwnd).username,hwnd);
    check!("VPN account uses the same word selection",state(hwnd).fusion.username_edit.selected(&state(hwnd).fusion.username)=="staff@nchu.edu.cn");
    state(hwnd).fusion.password="Synthetic secret.".into();dbl(layout_for(hwnd).password,hwnd);
    check!("masked VPN password selects all",state(hwnd).fusion.password_edit.selected(&state(hwnd).fusion.password)=="Synthetic secret.");
    state(hwnd).fusion.pwd_shown=true;dbl(layout_for(hwnd).password,hwnd);
    check!("shown VPN password follows normal word boundaries",state(hwnd).fusion.password_edit.selected(&state(hwnd).fusion.password)=="Synthetic");state(hwnd).fusion.pwd_shown=false;
    state(hwnd).fusion.set_code_wait(0,false);state(hwnd).fusion.insert_code("001234").unwrap();dbl(layout_for(hwnd).code,hwnd);
    check!("six-digit code selects all and keeps leading zero",state(hwnd).fusion.code_edit.selected(&state(hwnd).fusion.code)=="001234");state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;
    fusion_actions::navigate(hwnd,fusion_view::Page::Logs);state(hwnd).fusion.search="校园网络 测试".into();dbl(layout_for(hwnd).search,hwnd);
    check!("log search selects a contiguous Chinese phrase",state(hwnd).fusion.search_edit.selected(&state(hwnd).fusion.search)=="校园网络");
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabNet);let field=crate::ui_control_test::field_rect(hwnd,pv::Field::Server)?;panel_click(hwnd,pv::Field::Server);state(hwnd).pstate.buf="10.1.88.4 other".into();state(hwnd).pstate.editor=Default::default();dbl(field,hwnd);
    check!("settings editor selects a complete server address",state(hwnd).pstate.editor.selected(&state(hwnd).pstate.buf)=="10.1.88.4"&&!state(hwnd).pstate.editor.dragging);
    exit_panel(hwnd);
    for (tab,field) in [(pv::Field::TabNet,pv::Field::WifiPwd),(pv::Field::TabVpn,pv::Field::VpnPassword)]{
        enter_panel(hwnd);panel_click(hwnd,tab);let rect=crate::ui_control_test::field_rect(hwnd,field)?;panel_click(hwnd,field);state(hwnd).pstate.buf="Synthetic hidden secret.".into();state(hwnd).pstate.editor=Default::default();dbl(rect,hwnd);
        check!("settings masked credentials select all and keep the editor active",state(hwnd).pstate.editor.selected(&state(hwnd).pstate.buf)=="Synthetic hidden secret."&&state(hwnd).pstate.editing);exit_panel(hwnd);
    }
    fusion_actions::navigate(hwnd,fusion_view::Page::Logs);resize_dip(hwnd,560.0,480.0,state(hwnd).dpi);state(hwnd).fusion.search="history token".into();state(hwnd).fusion.search_edit=Default::default();dbl(layout_for(hwnd).search,hwnd);
    check!("narrow log search double selection uses projected content coordinates",state(hwnd).fusion.search_edit.selected(&state(hwnd).fusion.search)=="history");
    check!("double selection makes no configuration writes",state(hwnd).cfg==saved&&UI_CONFIG_WRITES.load(Ordering::Relaxed)==writes);
    check!("native class enables Windows double-click messages",GetClassLongW(hwnd,GCL_STYLE)&CS_DBLCLKS!=0);
    fs::write(format!("{dir}/word-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":true,"checks":checks,"scope":"Owned WndProc real click/double-click/button-up sequence with synthetic fields; no physical mouse or authentication."})).unwrap()).map_err(|e|e.to_string())?;Ok(())
}
unsafe fn check_window_stability(hwnd:HWND,dir:&str)->Result<(),String>{
    use fusion_view::{Page, VpnState};
    let saved_dpi=state(hwnd).dpi;let saved_page=state(hwnd).fusion.page;
    let original=state(hwnd).cfg.clone();let initial_writes=UI_CONFIG_WRITES.load(Ordering::Relaxed);
    let pages = [Page::Campus, Page::Vpn, Page::Monitor, Page::Logs];
    let sizes = [(1291.0,620.0),(560.0,480.0),(640.0,620.0),(840.0,816.0),(960.0,640.0)];
    let mut rows=Vec::new();
    for scale in [1.0,1.5,2.0]{for (width,height) in sizes{
        if scale != 1.0 && width == 1291.0 { continue; }
        if state(hwnd).in_panel{exit_panel(hwnd);}state(hwnd).dpi=scale;resize_dip(hwnd,width,height,scale);
        let view = fusion_actions::view_for_app(state(hwnd));
        let shell = fusion_view::layout(view.w, view.h);
        let widths = shell.nav.map(|r| r.w);
        let navigation_is_even = widths.iter().min() > Some(&0)
            && widths.iter().max().unwrap() - widths.iter().min().unwrap() <= 1
            && shell.nav[0].x == shell.card.x
            && shell.nav[4].x + shell.nav[4].w == shell.card.x + shell.card.w
            && shell.nav.windows(2).all(|pair| pair[1].x - pair[0].x - pair[0].w == 8);
        rows.push(serde_json::json!({"scale":scale,"requested":[width,height],"clientWidth":view.w,
            "navWidths":widths,"pass":navigation_is_even}));
        let mut before=RECT::default();GetWindowRect(hwnd,&mut before);
        for index in [0,1,2,3,4,0,4,2,1,3,0]{
            click(hwnd,shell.nav[index]);
            let mut after=RECT::default();GetWindowRect(hwnd,&mut after);
            let app = state(hwnd);
            let reached_page = if index == 4 { app.in_panel } else { !app.in_panel && app.fusion.page == pages[index] };
            let same_rect = (before.left,before.top,before.right,before.bottom)==(after.left,after.top,after.right,after.bottom);
            let passed = reached_page && same_rect;
            rows.push(serde_json::json!({"scale":scale,"requested":[width,height],"page":index,"before":[before.left,before.top,before.right,before.bottom],"after":[after.left,after.top,after.right,after.bottom],"reachedPage":reached_page,"pass":passed}));
            if scale==1.0&&width==640.0&&height==620.0{shot(hwnd,dir,&format!("page-stable-{index}"))?;}
            if width == 1291.0 && index == 2 { shot(hwnd,dir,"monitor-wide-navigation")?; }
            if !passed{fs::write(format!("{dir}/window-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":false,"rows":rows})).unwrap()).map_err(|e|e.to_string())?;return Err("A navigation click missed its page or changed the window rectangle".into());}
        }
        if scale == 1.0 && width == 560.0 {
            fusion_actions::navigate(hwnd, Page::Monitor);
            let app = state(hwnd);
            let previous_scroll = std::mem::replace(&mut app.fusion.page_scroll[2], 0);
            let previous_policy = std::mem::replace(&mut app.fusion.internet_only_campus, true);
            let previous_vpn = std::mem::replace(&mut app.fusion.vpn, VpnState::Connected {
                address: "192.0.2.2".into(), proxy: String::new(), pac: String::new(), policy_limited: false,
            });
            let view = fusion_actions::view_for_app(app);
            let route = fusion_view::layout(view.w, view.canvas_h).monitor_route;
            let body = view.body();
            let gfx = app.gfx.as_mut().ok_or("D2D unavailable")?;
            let face = "Segoe UI Variable Text";
            // The row reserves 10 DIP each for left padding, label gap and right padding.
            let internet_width = route.w / 2 - 30 - gfx.measure(face, "互联网出口", 12.0, 400).ceil() as i32;
            let campus_width = route.w - route.w / 2 - 30 - gfx.measure(face, "校园资源", 12.0, 400).ceil() as i32;
            let internet = app.fusion.internet_path();
            let campus = app.fusion.campus_path();
            let internet_height = gfx.wrapped_height(face, internet, internet_width as f32, 12.0);
            let campus_height = gfx.wrapped_height(face, campus, campus_width as f32, 12.0);
            let fits = internet == "公网已阻断，仅保留校园 VPN 所需连接" && campus == "已连接校园内网"
                && [internet_height,campus_height].into_iter().all(|h| h > 0.0 && h <= route.h as f32)
                && route.y >= body.y && route.y + route.h <= body.y + body.h;
            rows.push(serde_json::json!({"monitorRouteClientWidth":view.w,"routeHeight":route.h,
                "statusWidths":[internet_width,campus_width],"statusHeights":[internet_height,campus_height],"pass":fits}));
            let screenshot = shot(hwnd,dir,"monitor-narrow-route-wrap");
            let app = state(hwnd);
            app.fusion.vpn = previous_vpn;
            app.fusion.internet_only_campus = previous_policy;
            app.fusion.page_scroll[2] = previous_scroll;
            screenshot?;
            fusion_actions::navigate(hwnd, Page::Campus);
        }
    }}
    enter_panel(hwnd);let mut before=RECT::default();GetWindowRect(hwnd,&mut before);
    for (index,field) in [pv::Field::TabNet,pv::Field::TabVpn,pv::Field::TabStartup,pv::Field::TabTime,pv::Field::TabLook].into_iter().enumerate(){
        panel_click(hwnd,field);let mut after=RECT::default();GetWindowRect(hwnd,&mut after);
        rows.push(serde_json::json!({"settingsTab":index,"pass":(before.left,before.top,before.right,before.bottom)==(after.left,after.top,after.right,after.bottom)}));
    }
    exit_panel(hwnd);state(hwnd).dpi=saved_dpi;fusion_actions::navigate(hwnd,saved_page);
    let passed=rows.iter().all(|r|r["pass"]==true)&&state(hwnd).cfg==original&&UI_CONFIG_WRITES.load(Ordering::Relaxed)==initial_writes;
    fs::write(format!("{dir}/window-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"rows":rows,"configurationUnchanged":state(hwnd).cfg==original,"scope":"Owned native WndProc navigation across all five pages and settings tabs at 100/150/200 percent. Validates balanced navigation and captures the wide and narrow monitor layout. Uses synthetic VPN state without authentication or physical input."})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Window layout, navigation or configuration invariant failed".into())}
}
unsafe fn check_log_history(hwnd:HWND,dir:&str)->Result<(),String>{
    let original=state(hwnd).cfg.clone();let writes=UI_CONFIG_WRITES.load(Ordering::Relaxed);let mut rows=Vec::new();
    macro_rules! check{($name:expr,$condition:expr)=>{{let pass=$condition;rows.push(serde_json::json!({"name":$name,"pass":pass}));if !pass{let _=shot(hwnd,dir,"failure");fs::write(format!("{dir}/log-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":false,"rows":rows})).unwrap()).map_err(|e|e.to_string())?;return Err($name.into());}}}}
    let fixtures=|first:u64,last:u64|(first..=last).map(|id|fusion_view::LogLine{id,time:"12:34:56".into(),source:if id%2==0{"VPN"}else{"应用"}.into(),level:crate::event_log::Level::ALL[id as usize%4],message:format!("synthetic record {id}")}).collect::<Vec<_>>();
    let point=|x:i32,y:i32,scale:f32|((((y as f32*scale)as isize&0xffff)<<16)|((x as f32*scale)as isize&0xffff));
    fusion_actions::navigate(hwnd,fusion_view::Page::Logs);
    for (width,height) in [(560.0,480.0),(640.0,620.0),(960.0,760.0)]{
        resize_dip(hwnd,width,height,state(hwnd).dpi);state(hwnd).fusion.log_entries=fixtures(1,500);state(hwnd).fusion.log_source=0;state(hwnd).fusion.log_level=0;state(hwnd).fusion.search.clear();state(hwnd).fusion.log_scroll=0;state(hwnd).fusion.log_follow=true;state(hwnd).fusion.page_scroll[3]=0;
        let view=fusion_actions::view_for_app(state(hwnd));let l=fusion_view::layout_for(view.w,view.canvas_h,&state(hwnd).fusion);let visible=fusion_view::log_visible(&l);let scale=state(hwnd).dpi;
        check!("log table and selected detail both fit without outer scrolling",view.limit()==0&&l.table.y+l.table.h<=l.detail.y&&l.detail.y+l.detail.h<=view.h-36);
        check!("follow control stays beside a usable search field",l.search.w>=140&&l.search.x+l.search.w+8<=l.follow.x&&l.follow.y==l.search.y&&l.follow.x+l.follow.w<=view.w-24);
        let mut at=POINT{x:((l.table.x+40)as f32*scale)as i32,y:((l.table.y+44)as f32*scale)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut at);
        wndproc(hwnd,WM_MOUSEWHEEL,(120usize)<<16,((at.y as isize&0xffff)<<16)|(at.x as isize&0xffff));
        check!("wheel scrolls only the log list and pauses following",state(hwnd).fusion.log_scroll==3&&!state(hwnd).fusion.log_follow&&state(hwnd).fusion.page_scroll[3]==0);
        key(hwnd,0x24,false,false);check!("Home selects the oldest retained row",state(hwnd).fusion.log_selected==Some(1)&&fusion_view::log_start(500,visible,state(hwnd).fusion.log_scroll)==0);
        key(hwnd,0x23,false,false);check!("End selects the newest retained row",state(hwnd).fusion.log_selected==Some(500)&&state(hwnd).fusion.log_scroll==0);
        state(hwnd).fusion.page_scroll[3]=0;let(track,thumb)=fusion_view::log_bar(&l,&state(hwnd).fusion).unwrap();
        let y=(track.y+6).min(view.body().y+view.body().h-2);let lp=point(track.x+track.w/2,y,scale);
        wndproc(hwnd,WM_LBUTTONDOWN,1,lp);check!("log scrollbar captures an internal drag",state(hwnd).fusion.log_drag.is_some());
        wndproc(hwnd,WM_MOUSEMOVE,1,point(track.x+track.w/2,track.y-100,scale));wndproc(hwnd,WM_LBUTTONUP,0,lp);
        check!("dragging to the top reaches the first retained record",state(hwnd).fusion.log_scroll==500-visible&&state(hwnd).fusion.log_drag.is_none());
        let _=thumb;
        if width==960.0{
            let selected=state(hwnd).fusion.log_selected;
            click(hwnd,login::R{x:l.table.x+40,y:l.table.y+32+visible as i32*30+1,w:2,h:2});
            check!("unused table space does not select an unpainted record",state(hwnd).fusion.log_selected==selected);
            click(hwnd,login::R{x:l.table.x+40,y:l.table.y+10,w:2,h:2});
            check!("table header does not change the selected record",state(hwnd).fusion.log_selected==selected);
            shot(hwnd,dir,"logs500-oldest")?;
        }
        shot(hwnd,dir,&format!("logs500-list-{}",width as i32))?;
    }
    let view=fusion_actions::view_for_app(state(hwnd));let visible=fusion_view::log_visible(&fusion_view::layout_for(view.w,view.canvas_h,&state(hwnd).fusion));state(hwnd).fusion.log_scroll=200;state(hwnd).fusion.log_follow=false;
    let anchor={let ui=&state(hwnd).fusion;let list=ui.filter_logs();list[fusion_view::log_start(list.len(),visible,ui.log_scroll)].id};
    state(hwnd).fusion.replace_logs(fixtures(2,501),visible);
    check!("new entries preserve the first visible history identity",{let ui=&state(hwnd).fusion;let list=ui.filter_logs();list[fusion_view::log_start(list.len(),visible,ui.log_scroll)].id==anchor});
    state(hwnd).fusion.log_selected=Some(2);state(hwnd).fusion.log_scroll=usize::MAX;state(hwnd).fusion.replace_logs(fixtures(20,519),visible);
    check!("eviction clamps history and clears expired selection",state(hwnd).fusion.log_scroll==500-visible&&state(hwnd).fusion.log_selected.is_none());
    state(hwnd).fusion.choose(fusion_view::Choice::Source,3);state(hwnd).fusion.focus_action(fusion_view::Action::LogTable,true);key(hwnd,0x24,false,false);
    check!("source filtering and keyboard selection use retained identities",state(hwnd).fusion.filter_logs().len()==250&&state(hwnd).fusion.log_selected==Some(20)&&state(hwnd).fusion.log_notice.is_empty());
    state(hwnd).fusion.choose(fusion_view::Choice::Source,0);let l=layout_for(hwnd);click(hwnd,l.search);chars(hwnd,"record 123");state(hwnd).fusion.focus_action(fusion_view::Action::LogTable,true);key(hwnd,0x24,false,false);
    check!("search can find and select an older retained record",state(hwnd).fusion.filter_logs().len()==1&&state(hwnd).fusion.log_selected==Some(123));shot(hwnd,dir,"logs500-search")?;
    let export=Path::new(dir).join("chosen-log.txt");let l=layout_for(hwnd);
    std::env::remove_var("SRUN_TEST_EXPORT");let previous_notice=state(hwnd).fusion.log_notice.clone();click(hwnd,l.export);
    check!("cancelling the Save dialog keeps files and feedback unchanged",!export.exists()&&state(hwnd).fusion.log_export_path.is_none()&&state(hwnd).fusion.log_notice==previous_notice);
    fs::write(&export,b"previous file").map_err(|e|e.to_string())?;std::env::set_var("SRUN_TEST_EXPORT",&export);click(hwnd,l.export);std::env::remove_var("SRUN_TEST_EXPORT");
    check!("confirmed save uses the chosen path and replaces only a complete log",state(hwnd).fusion.log_export_path.as_ref()==Some(&export)&&!state(hwnd).fusion.log_notice_error&&fs::read_to_string(&export).unwrap().starts_with("时间\t来源\t级别\t信息\n"));
    let folder_report=Path::new(dir).join("opened-log-folder.txt");std::env::set_var("SRUN_TEST_FOLDER_REPORT",&folder_report);click(hwnd,fusion_view::log_folder_rect(&l));std::env::remove_var("SRUN_TEST_FOLDER_REPORT");
    check!("exported path folder action opens the selected parent directory",fs::read_to_string(&folder_report).unwrap()==export.parent().unwrap().to_string_lossy());
    shot(hwnd,dir,"logs-exported-path")?;
    check!("log operations do not write configuration",state(hwnd).cfg==original&&UI_CONFIG_WRITES.load(Ordering::Relaxed)==writes);
    fs::write(format!("{dir}/log-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":true,"rows":rows,"scope":"Owned native WndProc wheel, keyboard, scrollbar drag, retained identity and production paint with 500 synthetic entries; no authentication or physical input."})).unwrap()).map_err(|e|e.to_string())?;Ok(())
}
unsafe fn shot(hwnd:HWND,dir:&str,name:&str)->Result<(),String>{
    let app=state(hwnd);let mut g=app.gfx.take().ok_or("D2D unavailable")?;let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);
    g.set_dpi(app.dpi*96.0);g.begin_offscreen(rc.right as u32,rc.bottom as u32)?;
    fusion_actions::paint(&mut g,hwnd,app);let result=g.end_offscreen(&format!("{dir}/{name}.bmp"));app.gfx=Some(g);result
}
pub(super) unsafe fn wait_settings(hwnd:HWND)->Result<(),String>{
    let until=std::time::Instant::now()+std::time::Duration::from_secs(5);
    while state(hwnd).settings_job.is_some(){
        wndproc(hwnd,WM_APP_STATUS,0,0);
        if std::time::Instant::now()>until{return Err("settings worker did not finish".into());}
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(())
}
unsafe fn check_wallpaper_text(hwnd:HWND,dir:&str)->Result<(),String>{
    use crate::cfg::WallpaperText::{Black,White};
    let mut checks=Vec::new();
    let mut save_observation=None;
    let record=|checks:&mut Vec<serde_json::Value>,name:&str,pass:bool|{
        checks.push(serde_json::json!({"name":name,"pass":pass}));
    };
    let app=state(hwnd);
    let configured=app.cfg.appearance.wallpaper_text;
    let reload=std::env::var_os("SRUN_WALLPAPER_TEXT_RELOAD").is_some();
    if reload {
        record(&mut checks,"a new process restores White and the saved wallpaper",
            configured==White&&app.gfx.as_ref().is_some_and(|g|g.background_loaded()));
    }else{
        let original=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
        let source=Path::new(dir).join("wallpaper-fixture.bmp");
        snapshot_background(&source)?;
        let mut bitmap=fs::read(&source).map_err(|e|e.to_string())?;
        // Neutral patches make both an unwanted outline and a position-dependent ink switch detectable.
        for bgr in bitmap[54..].chunks_exact_mut(3){
            bgr.fill(if bgr[0]==218{160}else{96});
        }
        fs::write(&source,&bitmap).map_err(|e|e.to_string())?;
        let assets=state(hwnd).cfg.appearance.clone();
        std::env::set_var("SRUN_TEST_PICK",&source);
        enter_panel(hwnd);panel_click(hwnd,pv::Field::TabLook);panel_click(hwnd,pv::Field::BgBtn);
        std::env::remove_var("SRUN_TEST_PICK");
        record(&mut checks,"legacy profile defaults to Black and selecting a wallpaper loads the draft",configured==Black&&state(hwnd).gfx.as_ref().is_some_and(|g|g.background_loaded()));
        let field=pv::Field::WallpaperTextBlack;
        state(hwnd).pstate.focus=field;
        pv::reveal_focus(hwnd,state(hwnd).dpi,&mut state(hwnd).pstate);
        let app=state(hwnd);let geo=pv::geom_for_panel(hwnd,app.dpi,&app.pstate);
        let row=pv::focus_targets(&geo).into_iter().find(|(f,_)|*f==field).ok_or("Wallpaper text row not found")?.1;
        click(hwnd,login::R{x:row.x+row.w/2,w:row.w/2,..row});
        record(&mut checks,"clicking White previews it without saving",state(hwnd).cfg.appearance.wallpaper_text==White&&fs::read(crate::cfg::cfg_path()).unwrap()==original);
        key(hwnd,0x25,false,false);
        record(&mut checks,"the left arrow selects Black",state(hwnd).cfg.appearance.wallpaper_text==Black);
        key(hwnd,0x27,false,false);
        record(&mut checks,"the right arrow selects White",state(hwnd).cfg.appearance.wallpaper_text==White);
        shot(hwnd,dir,"wallpaper-settings-white")?;
        TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
        record(&mut checks,"discarding restores the previous appearance without writing",
            !state(hwnd).in_panel&&state(hwnd).cfg.appearance==assets&&fs::read(crate::cfg::cfg_path()).unwrap()==original);

        std::env::set_var("SRUN_TEST_PICK",&source);
        enter_panel(hwnd);panel_click(hwnd,pv::Field::TabLook);panel_click(hwnd,pv::Field::BgBtn);
        std::env::remove_var("SRUN_TEST_PICK");
        state(hwnd).pstate.focus=field;pv::reveal_focus(hwnd,state(hwnd).dpi,&mut state(hwnd).pstate);
        let starting_color=state(hwnd).cfg.appearance.wallpaper_text;
        key(hwnd,0x27,false,false);
        let keyboard_color=state(hwnd).cfg.appearance.wallpaper_text;
        let keyboard_focused=state(hwnd).pstate.keyboard_focus;
        record(&mut checks,"reopening the settings restores Black and a right arrow previews White",
            starting_color==Black&&keyboard_color==White&&keyboard_focused);
        panel_click(hwnd,pv::Field::Save);
        let persisted=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
        let cfg=crate::cfg::load_cfg_result()?;
        save_observation=Some(serde_json::json!({
            "startingColor":starting_color,"afterRight":keyboard_color,"keyboardFocused":keyboard_focused,
            "afterSave":state(hwnd).cfg.appearance.wallpaper_text,"savedColor":cfg.appearance.wallpaper_text,
            "saveFocused":state(hwnd).pstate.focus==pv::Field::Save,"saveError":state(hwnd).pstate.toast_error
        }));
        record(&mut checks,"Save commits White and the selected wallpaper",
            cfg.appearance.wallpaper_text==White&&cfg.appearance.bg_mode=="full"&&Path::new(&cfg.appearance.bg_image).is_file());
        panel_click(hwnd,pv::Field::Reset);
        record(&mut checks,"resetting the appearance returns to Black without saving",
            state(hwnd).cfg.appearance.wallpaper_text==Black&&fs::read(crate::cfg::cfg_path()).unwrap()==persisted);
        TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
        record(&mut checks,"discarding the reset restores White",state(hwnd).cfg.appearance.wallpaper_text==White);

        let configured=state(hwnd).cfg.appearance.clone();
        let app=state(hwnd);
        app.dpi=1.0;
        app.cfg.appearance.style="plain".into();
        app.cfg.appearance.pierce=false;
        app.cfg.appearance.blur=0.0;
        app.cfg.appearance.veil=0.0;
        app.fusion.username="synthetic@stu.example".into();
        resize_dip(hwnd,640.0,620.0,1.0);
        let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);
        let w=rc.right as usize;let h=rc.bottom as usize;
        if w<560||h<480{return Err(format!("Wallpaper capture is too small: {w}×{h}"));}
        let layout=fusion_view::layout(w as i32,h as i32);
        let regions=[("title",login::R{x:42,y:5,w:95,h:26}),
            ("caption",login::R{x:w as i32-144,y:1,w:137,h:30}),
            ("navigation",login::R{h:layout.nav[0].h-3,..layout.nav[0]}),
            ("selected navigation",login::R{h:layout.nav[1].h-3,..layout.nav[1]}),
            ("status",login::R{x:layout.footer.x+16,w:56,..layout.footer}),
            ("traffic",login::R{x:w as i32-224,w:200,..layout.footer})];
        let stride=(w*3+3)&!3;
        let pixel=|bmp:&[u8],x:usize,y:usize|{
            let at=54+(h-1-y)*stride+x*3;
            [bmp[at],bmp[at+1],bmp[at+2]]
        };
        let capture=|color,label:&str|{
            state(hwnd).cfg.appearance.wallpaper_text=color;
            shot(hwnd,dir,label)?;
            fs::read(Path::new(dir).join(format!("{label}.bmp"))).map_err(|e|e.to_string())
        };
        fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);
        let black=capture(Black,"wallpaper-vpn-black")?;
        let white=capture(White,"wallpaper-vpn-white")?;
        for (name,r) in regions{
            let mut darker=0;
            let mut brighter=0;
            for y in r.y..r.y+r.h{for x in r.x..r.x+r.w{
                let b=pixel(&black,x as usize,y as usize);
                let a=pixel(&white,x as usize,y as usize);
                if b.iter().zip(a).all(|(b,a)| a as i16-*b as i16>=25){brighter+=1;}
                if b.iter().zip(a).all(|(b,a)| *b as i16-a as i16>=12){darker+=1;}
            }}
            record(&mut checks,&format!("{name} lightens with White and has no opposite-color outline"),brighter>=5&&darker==0);
        }
        let input=layout.username;
        let same_input=(input.y+4..input.y+input.h-4).all(|y|
            (input.x+6..input.x+input.w-6).all(|x|pixel(&black,x as usize,y as usize)==pixel(&white,x as usize,y as usize)));
        record(&mut checks,"opaque VPN input retains its themed ink",same_input);
        state(hwnd).cfg.appearance.bg_mode="none".into();
        record(&mut checks,"no-wallpaper rendering is independent of the stored wallpaper ink",
            capture(Black,"no-wallpaper-black")?==capture(White,"no-wallpaper-white")?);

        let pale = Path::new(dir).join("near-white-fixture.bmp");
        for patch in bitmap[54..].chunks_exact_mut(3) {
            patch.fill(if patch[0] == 160 { 249 } else { 233 });
        }
        fs::write(&pale, bitmap).map_err(|e|e.to_string())?;
        fusion_actions::navigate(hwnd, fusion_view::Page::Campus);
        let app = state(hwnd);
        let dark = app.dark;
        let appearance = &mut app.cfg.appearance;
        appearance.bg_mode = "full".into();
        appearance.bg_image = pale.to_string_lossy().into_owned();
        appearance.pierce = true;
        appearance.sheet_alpha = 0.15;
        if !app.gfx.as_mut().is_some_and(|g| g.load_bg(&appearance.bg_image)) {
            return Err("Near-white wallpaper was not loaded".into());
        }
        let form = login::layout(hwnd, 1.0);
        let ink = if dark { White } else { Black };
        let normal = capture(ink, "wallpaper-campus-boundaries")?;
        let luminance = |bgr: [u8; 3]| {
            let linear = |channel| {
                let level = f64::from(channel) / 255.0;
                if level <= 0.04045 { level / 12.92 } else { ((level + 0.055) / 1.055).powf(2.4) }
            };
            0.0722 * linear(bgr[0]) + 0.7152 * linear(bgr[1]) + 0.2126 * linear(bgr[2])
        };
        let edge_contrast = |r: login::R, sample_y: i32| {
            let x = (r.x + r.w / 2) as usize;
            let edge = luminance(pixel(&normal, x, r.y as usize));
            let surface = luminance(pixel(&normal, x, sample_y as usize));
            (edge.max(surface) + 0.05) / (edge.min(surface) + 0.05)
        };
        for (name, field) in [("account", form.account), ("role", form.role), ("password", form.password)] {
            let ratio = edge_contrast(field, field.y + 4);
            let outside = edge_contrast(field, field.y - 3);
            checks.push(serde_json::json!({"name":format!("near-white wallpaper {name} outline"),
                "insideContrast":ratio, "outsideContrast":outside,
                "pass":ratio >= 3.0 && (dark || outside >= 3.0)}));
        }
        let ratio = edge_contrast(form.card, form.card.y - 3);
        checks.push(serde_json::json!({"name":"near-white wallpaper outer card outline",
            "outsideContrast":ratio, "pass":ratio >= 1.8}));
        click(hwnd, form.account);
        let focused = capture(ink, "wallpaper-campus-focus")?;
        let accent = login::palette(dark).accent.to_le_bytes();
        let actual = pixel(&focused, (form.account.x + form.account.w / 2) as usize, form.account.y as usize);
        record(&mut checks, "near-white wallpaper input focus retains the blue accent",
            state(hwnd).login.focus == login::Focus::Account
                && actual.iter().zip([accent[2], accent[1], accent[0]]).all(|(a,b)|a.abs_diff(b) <= 3));

        state(hwnd).cfg.appearance=configured;
        record(&mut checks,"visual verification preserves the saved file",fs::read(crate::cfg::cfg_path()).unwrap()==persisted);
    }
    let passed=checks.iter().all(|row|row["pass"]==true);
    fs::write(Path::new(dir).join("wallpaper-text-check.json"),serde_json::to_vec_pretty(&serde_json::json!({
        "passed":passed,"checks":checks,"saveObservation":save_observation,"scope":"Isolated native window messages, settings persistence and Direct2D pixels. No physical desktop input or network writes."
    })).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Wallpaper text regression".into())}
}

pub unsafe fn run(hwnd:HWND,dir:&str)->Result<(),String>{
    if std::env::var_os("SRUN_TEST_MODE").is_none(){return Err("Fusion checks require an isolated SRUN_TEST_MODE profile".into());}
    if std::env::var_os("SRUN_ASSET_RELOAD").is_some(){return check_asset_reload(hwnd,dir);}
    fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    if std::env::var_os("SRUN_WALLPAPER_TEXT_TEST").is_some(){let result=check_wallpaper_text(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_LOG_PATH_TEST").is_some(){let result=check_log_paths(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_VPN_MODE_TEST").is_some(){let result=check_vpn_mode(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_EYE_TEST").is_some(){let result=check_eye_center(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_SETTINGS_LEAVE_TEST").is_some(){let result=check_settings_leave(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_WORD_TEST").is_some(){let result=check_double_word(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_LOG_TEST").is_some(){let result=check_log_history(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_WINDOW_TEST").is_some(){let result=check_window_stability(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_CHART_TEST").is_some(){let result=check_combo_chart(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_STATE_TEST").is_some(){let result=check_state_publication(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_ADDRESS_TEST").is_some(){let result=check_connected_addresses(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_TREND_TEST").is_some(){let result=check_trend_sources(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_WIDTH_TEST").is_some(){let result=check_narrow_windows(hwnd,dir);if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}return result;}
    if std::env::var_os("SRUN_ASSET_ABANDON").is_some(){
        let original=Path::new(dir).join("crash-original.bmp");fs::write(&original,b"synthetic interrupted image copy").map_err(|e|e.to_string())?;
        let mut paths=Vec::new();for kind in ["bg","icon"]{paths.push(copy_asset(state(hwnd),original.to_str().unwrap(),kind)?);}
        let unowned=crate::cfg::data_dir().join("bg/legacy-crash-test.bmp");fs::write(&unowned,b"unowned legacy").map_err(|e|e.to_string())?;
        fs::write(Path::new(dir).join("abandoned.json"),serde_json::to_vec(&serde_json::json!({"original":original,"copies":paths,"unowned":unowned})).unwrap()).map_err(|e|e.to_string())?;
        std::thread::sleep(std::time::Duration::from_secs(30));std::process::exit(2);
    }
    let mut checks=Vec::new();
    macro_rules! check{($name:expr,$condition:expr)=>{{let passed=$condition;checks.push(serde_json::json!({"name":$name,"pass":passed}));if !passed{if IsWindow(hwnd)!=0&&GetWindowLongPtrW(hwnd,GWLP_USERDATA)!=0{let _=shot(hwnd,dir,"failure");}let _=fs::write(format!("{dir}/checks.json"),serde_json::to_vec_pretty(&checks).unwrap());return Err($name.into());}}}}
    let settings_tabs=[pv::Field::TabNet,pv::Field::TabTime,pv::Field::TabLook,pv::Field::TabVpn,pv::Field::TabStartup,pv::Field::TabAbout];
    let initial=state(hwnd).cfg.clone();let initial_bytes=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
    let initial_status=state(hwnd).status.clone();
    let asset_source=Path::new(dir).join("fixtures/asset-source.bmp");snapshot_background(&asset_source)?;
    let source_bytes=fs::read(&asset_source).map_err(|e|e.to_string())?;
    check!("VPN, monitor and logs share campus background, material, mask and blur settings",check_page_materials(hwnd,dir,&asset_source).is_ok());
    if let Ok(report)=std::env::var("SRUN_ASSET_ABANDON_REPORT"){
        let value:serde_json::Value=serde_json::from_slice(&fs::read(report).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        check!("startup reclaims both copies after the previous process was forcibly ended",value["copies"].as_array().unwrap().iter().all(|path|!Path::new(path.as_str().unwrap()).exists()));
        check!("startup recovery preserves the original and unowned legacy file",fs::read(value["original"].as_str().unwrap()).unwrap()==b"synthetic interrupted image copy"&&fs::read(value["unowned"].as_str().unwrap()).unwrap()==b"unowned legacy");
        fs::remove_file(crate::cfg::data_dir().join("bg/legacy-crash-test.bmp")).map_err(|e|e.to_string())?;
    }
    check!("all five pages preserve the same window rectangle",check_window_stability(hwnd,dir).is_ok());
    let viewport_dpi=state(hwnd).dpi;
    state(hwnd).dpi=2.0;fusion_actions::navigate(hwnd,fusion_view::Page::Monitor);
    let work=current_work_area(hwnd).ok_or("main page has no monitor work area")?;let mut current=RECT::default();GetWindowRect(hwnd,&mut current);
    check!("opening the monitor at 200% stays within a work area that fits its minimum",current.top>=work.top&&current.bottom<=work.bottom);
    enter_panel(hwnd);exit_panel(hwnd);GetWindowRect(hwnd,&mut current);
    check!("returning from settings to the monitor preserves the work-area height bound",current.top>=work.top&&current.bottom<=work.bottom);
    state(hwnd).dpi=viewport_dpi;fusion_actions::navigate(hwnd,fusion_view::Page::Campus);
    let saved_ui=std::mem::take(&mut state(hwnd).fusion);
    for scale in [1.0f32,1.5,2.0]{for height in [480,640]{for scenario in 0..6{
        let page=match scenario{0=>fusion_view::Page::Campus,1..=3=>fusion_view::Page::Vpn,4=>fusion_view::Page::Monitor,_=>fusion_view::Page::Logs};
        state(hwnd).fusion=fusion_view::FusionUi::default();state(hwnd).dpi=scale;fusion_actions::navigate(hwnd,page);
        if scenario==2{state(hwnd).fusion.set_code_wait(0,false);state(hwnd).fusion.insert_code("001234").unwrap();state(hwnd).fusion.focus=fusion_view::Input::None;state(hwnd).fusion.tab_focus=None;}
        if scenario==3{state(hwnd).fusion.vpn=fusion_view::VpnState::Connected{address:"10.0.0.2".into(),proxy:"127.0.0.1:18082".into(),pac:String::new(),policy_limited:false};}
        if scenario==5{state(hwnd).fusion.log_entries=(1..=3).map(|id|fusion_view::LogLine{id,time:"12:00:00".into(),source:"应用".into(),level:crate::event_log::Level::Info,message:format!("合成低高度日志 {id}")}).collect();state(hwnd).fusion.log_selected=Some(1);}
        resize_dip(hwnd,if scenario==4{840.0}else if scenario==5{960.0}else{640.0},height as f32,scale);
        let count=if scenario==0{fusion_actions::campus_targets(hwnd).len()}else{state(hwnd).fusion.focus_order().len()};let mut seen=Vec::new();let mut visible=true;let mut missed=Vec::new();
        for _ in 0..count{
            key(hwnd,0x09,false,false);let app=state(hwnd);let action=app.fusion.tab_focus.unwrap();let view=fusion_actions::view_for_app(app);
            let mut r=if scenario==0{fusion_actions::campus_targets(hwnd).into_iter().find(|(a,_)|*a==action).map(|(_,r)|if crate::viewport::content_action(page,action){view.project(r)}else{r})}else{fusion_view::visible_action_rect(view,&app.fusion,action)};
            if action==fusion_view::Action::LogTable{if let Some(r)=r.as_mut(){r.y+=32;r.h=30;}}
            let passed=r.is_some_and(|r|{
                let body=view.body();let content=crate::viewport::content_action(page,action);
                let inside=if content{r.y>=body.y&&r.y+r.h<=body.y+body.h}else{r.y>=0&&r.y+r.h<=view.h};
                let(x,y)=(r.x+r.w/2,r.y+r.h/2);
                let hit=if scenario==0&&content{Some(fusion_view::Action::Campus(login::hit_at(&login::layout(hwnd,scale),scale,(x as f32*scale)as i32,(view.canvas_y(y)as f32*scale)as i32,false,false,false)))}else{fusion_view::hit_view(view,&app.fusion,x,y)};
                inside&&if action==fusion_view::Action::LogTable{matches!(hit,Some(fusion_view::Action::LogRow(_)))}else{hit==Some(action)}
            });
            if !passed{missed.push(serde_json::json!({"action":format!("{action:?}"),"rect":r.map(|r|[r.x,r.y,r.w,r.h]),"scroll":view.scroll}));}visible&=passed;
            if !seen.contains(&action){seen.push(action);}
        }
        if !missed.is_empty(){fs::write(format!("{dir}/main-viewport-focus-failure.json"),serde_json::to_vec_pretty(&missed).unwrap()).map_err(|e|e.to_string())?;}
        check!(format!("main scenario {scenario} at {height} DIP and {}% exposes every keyboard target and matching hit",(scale*100.0)as i32),visible&&seen.len()==count);
        state(hwnd).fusion.tab_focus=None;state(hwnd).fusion.focus=fusion_view::Input::None;state(hwnd).login.focus=Focus::None;
        for _ in 0..4{key(hwnd,0x21,false,false);}
        if height==480&&scale==1.0{shot(hwnd,dir,&format!("00p-main-{scenario}-top@100"))?;}
        for _ in 0..4{key(hwnd,0x22,false,false);}
        if height==480&&(scale==1.0||(scale==2.0&&scenario>=4)){shot(hwnd,dir,&format!("00q-main-{scenario}-bottom@{}",(scale*100.0)as i32))?;}
    }}}
    state(hwnd).dpi=1.0;state(hwnd).fusion=fusion_view::FusionUi::default();fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);resize_dip(hwnd,640.0,480.0,1.0);
    let input=fusion_view::visible_action_rect(fusion_actions::view_for_app(state(hwnd)),&state(hwnd).fusion,fusion_view::Action::Username).unwrap();click(hwnd,input);chars(hwnd,"合成低高度");
    let wheel_point=|hwnd:HWND,x:i32,y:i32,delta:i16|{let scale=state(hwnd).dpi;let mut point=POINT{x:(x as f32*scale)as i32,y:(y as f32*scale)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut point);wndproc(hwnd,WM_MOUSEWHEEL,(delta as u16 as usize)<<16,((point.y as isize&0xffff)<<16)|(point.x as isize&0xffff));};
    wheel_point(hwnd,32,200,-600);let moved=state(hwnd).fusion.page_scroll[1]>0;chars(hwnd,"🙂");let view=fusion_actions::view_for_app(state(hwnd));let input=fusion_actions::input_rect(state(hwnd)).unwrap();
    check!("typing after a main-page wheel scroll reveals the input without losing Unicode text",moved&&state(hwnd).fusion.username=="合成低高度🙂"&&input.y>=view.body().y&&input.y+input.h<=view.body().y+view.body().h);
    fusion_actions::navigate(hwnd,fusion_view::Page::Monitor);resize_dip(hwnd,840.0,480.0,1.0);let view=fusion_actions::view_for_app(state(hwnd));let(track,thumb)=view.bar().unwrap();
    let px=(thumb.x+thumb.w/2)as isize;let py=(thumb.y+thumb.h/2)as isize;wndproc(hwnd,WM_LBUTTONDOWN,1,((py&0xffff)<<16)|(px&0xffff));wndproc(hwnd,WM_MOUSEMOVE,1,(((track.y+track.h-1)as isize&0xffff)<<16)|(px&0xffff));wndproc(hwnd,WM_LBUTTONUP,0,0);
    check!("dragging the main-page thumb reaches the bottom and releases its capture",state(hwnd).fusion.page_scroll[2]==view.limit()&&state(hwnd).fusion.page_drag.is_none());
    let view=fusion_actions::view_for_app(state(hwnd));let(_,thumb)=view.bar().unwrap();wndproc(hwnd,WM_LBUTTONDOWN,1,(((thumb.y+thumb.h/2)as isize&0xffff)<<16)|((thumb.x+thumb.w/2)as isize&0xffff));wndproc(hwnd,WM_CAPTURECHANGED,0,0);
    check!("capture loss stops the main-page scrollbar drag",state(hwnd).fusion.page_drag.is_none());
    fusion_actions::navigate(hwnd,fusion_view::Page::Campus);resize_dip(hwnd,640.0,480.0,1.0);state(hwnd).fusion.page_scroll[0]=140;state(hwnd).fusion.focus_action(fusion_view::Action::Campus(Hit::Role),true);key(hwnd,0x0d,false,false);key(hwnd,0x23,false,false);
    let view=fusion_actions::view_for_app(state(hwnd));let option=view.project(login::layout(hwnd,1.0).role_list[3]);
    check!("the campus identity menu keeps its final option visible after a page scroll",state(hwnd).login.role_open&&state(hwnd).login.role_choice==3&&option.y>=view.body().y&&option.y+option.h<=view.body().y+view.body().h);
    shot(hwnd,dir,"00r-main-role-menu@100")?;key(hwnd,0x1b,false,false);
    fusion_actions::navigate(hwnd,fusion_view::Page::Logs);resize_dip(hwnd,960.0,480.0,1.0);key(hwnd,0x75,false,true);key(hwnd,0x23,false,false);
    let view=fusion_actions::view_for_app(state(hwnd));let menu=fusion_view::visible_choice_rect(view,fusion_view::Choice::Level);
    check!("the low-height log filter popup stays in its viewport and exposes warning",state(hwnd).fusion.choices==Some((fusion_view::Choice::Level,4))&&menu.y>=88&&menu.y+menu.h<=view.h-60);
    shot(hwnd,dir,"00s-main-log-menu@100")?;key(hwnd,0x0d,false,false);
    check!("choosing the last low-height filter changes only the displayed log level",state(hwnd).fusion.log_level==4&&state(hwnd).fusion.choices.is_none()&&state(hwnd).cfg==initial);
    state(hwnd).fusion.log_level=0;state(hwnd).fusion.log_entries=vec![fusion_view::LogLine{id:1,time:"12:00:00".into(),source:"应用".into(),level:crate::event_log::Level::Info,message:"合成低高度详情 Long detail with spaces. ".repeat(100)}];state(hwnd).fusion.log_selected=Some(1);state(hwnd).fusion.tab_focus=None;
    for _ in 0..4{key(hwnd,0x22,false,false);}let before=fusion_actions::view_for_app(state(hwnd));let canvas=fusion_view::layout_for(before.w,before.canvas_h,&state(hwnd).fusion);let detail=before.project(canvas.detail);wheel_point(hwnd,detail.x+24,detail.y+90,-120);
    check!("a wheel inside a long low-height log detail scrolls text before its page",state(hwnd).fusion.log_detail_scroll>0.0&&state(hwnd).fusion.page_scroll[3]==before.scroll);
    for _ in 0..3{wheel_point(hwnd,detail.x+24,detail.y+90,120);}
    check!("a log detail at its start leaves the page fixed and visible",state(hwnd).fusion.log_detail_scroll==0.0&&state(hwnd).fusion.page_scroll[3]==0&&before.limit()==0);
    state(hwnd).fusion=saved_ui;state(hwnd).dpi=viewport_dpi;set_login_focus(state(hwnd),Focus::None);fusion_actions::navigate(hwnd,fusion_view::Page::Campus);
    check!("main-page scrolling and focus navigation preserve saved settings",state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabStartup);resize_dip(hwnd,720.0,640.0,state(hwnd).dpi);key(hwnd,0x22,false,false);
    let short_geo=pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate);let short_last=pv::ctl_rect(&short_geo,state(hwnd).dpi,pv::rows(4).len()-1);
    shot(hwnd,dir,"04f-short-settings")?;
    let mut short_client=RECT::default();GetClientRect(hwnd,&mut short_client);
    check!("PageDown reveals the final startup option inside a 640 DIP settings body",(short_client.bottom as f32/state(hwnd).dpi-640.0).abs()<1.0&&short_last.y>=short_geo.card.y&&short_last.y+short_last.h<=short_geo.card.y+short_geo.card.h);
    exit_panel(hwnd);
    let original_dpi=state(hwnd).dpi;
    for scale in [1.0f32,1.5,2.0]{for height in [480,640]{
        state(hwnd).dpi=scale;enter_panel(hwnd);resize_dip(hwnd,720.0,height as f32,scale);
        for page in [0,3,4,1,2,5]{
            panel_click(hwnd,settings_tabs[page]);state(hwnd).pstate.focus=pv::Field::None;state(hwnd).pstate.cancel_edit();
            let count=pv::rows(page).iter().map(|(_,_,kind)|if *kind==pv::Kind::Btn{2}else{1}).sum::<usize>();let mut visited=Vec::new();let mut visible=true;
            for _ in 0..count{
                key(hwnd,0x09,false,false);let field=state(hwnd).pstate.focus;let g=pv::geom_for_panel(hwnd,scale,&state(hwnd).pstate);
                let r=pv::focus_targets(&g).into_iter().find(|(f,_)|*f==field).map(|(_,r)|r);
                visible&=r.is_some_and(|r|{let hit=pv::hit(hwnd,&g,scale,&state(hwnd).pstate,((r.x+r.w/2)as f32*scale)as i32,((r.y+r.h/2)as f32*scale)as i32);r.y>=g.card.y&&r.y+r.h<=g.card.y+g.card.h&&pv::focus_field(page,hit)==field});
                if !visited.contains(&field){visited.push(field);}
            }
            check!(format!("settings page {page} at {height} DIP and {}% keeps every keyboard target visible and clickable",(scale*100.0)as i32),visible&&visited.len()==count&&pv::rows(page).iter().all(|(_,field,_)|visited.contains(field)));
            for _ in 0..3{key(hwnd,0x22,false,false);}
            if scale==1.0&&height==480{shot(hwnd,dir,&format!("04g-short-page-{page}@100"))?;}
            if page==4&&scale!=1.0{shot(hwnd,dir,&format!("04h-short-startup-{height}@{}",(scale*100.0)as i32))?;}
        }
        exit_panel(hwnd);
    }}
    state(hwnd).dpi=original_dpi;enter_panel(hwnd);panel_click(hwnd,pv::Field::TabStartup);resize_dip(hwnd,720.0,480.0,original_dpi);
    for _ in 0..3{key(hwnd,0x21,false,false);}let top=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);let fixed_footer=top.foot[1];
    let mut wheel=POINT{x:((top.card.x+top.card.w/2)as f32*original_dpi)as i32,y:((top.card.y+top.card.h/2)as f32*original_dpi)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut wheel);
    wndproc(hwnd,WM_MOUSEWHEEL,((-120i16)as u16 as usize)<<16,((wheel.y as isize&0xffff)<<16)|(wheel.x as isize&0xffff));
    let scrolled=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);
    check!("settings mouse wheel scrolls only the body and keeps Save fixed",scrolled.scroll_y>0&&scrolled.foot[1].y==fixed_footer.y);
    let (track,thumb)=pv::scroll_bar(&scrolled).unwrap();let px=((thumb.x+thumb.w/2)as f32*original_dpi)as isize;let py=((thumb.y+thumb.h/2)as f32*original_dpi)as isize;let end=((track.y+track.h-1)as f32*original_dpi)as isize;
    wndproc(hwnd,WM_LBUTTONDOWN,1,((py&0xffff)<<16)|(px&0xffff));wndproc(hwnd,WM_MOUSEMOVE,1,((end&0xffff)<<16)|(px&0xffff));wndproc(hwnd,WM_LBUTTONUP,0,((end&0xffff)<<16)|(px&0xffff));
    let dragged=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);
    check!("dragging the settings thumb reaches the bottom without writing config",dragged.scroll_y==pv::max_scroll(&dragged)&&state(hwnd).pstate.drag.is_none()&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    let selected=state(hwnd).cfg.app.exit_after_connect;panel_click(hwnd,pv::Field::ExitAfterConnect);
    check!("a scrolled startup option edits its own draft instead of a footer action",state(hwnd).cfg.app.exit_after_connect!=selected&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    panel_click(hwnd,pv::Field::TabVpn);let startup_scroll=state(hwnd).pstate.scroll_y[4];panel_click(hwnd,pv::Field::TabStartup);
    check!("each settings page retains its own scroll offset",state(hwnd).pstate.scroll_y[4]==startup_scroll);
    exit_panel(hwnd);enter_panel(hwnd);panel_click(hwnd,pv::Field::TabVpn);resize_dip(hwnd,720.0,480.0,original_dpi);
    state(hwnd).pstate.adapters=(0..7).map(|i|crate::netstat::Adapter{name:format!("合成出口{i}"),guid:format!("synthetic-source-{i}"),is_wlan:true,ssid:Some(format!("合成 Wi-Fi {i}")),ipv4:format!("192.0.2.{}",i+1)}).collect();
    key(hwnd,0x75,false,false);key(hwnd,0x23,false,false);let pick_geo=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);let menu=pv::pick_rect(&pick_geo,original_dpi,&state(hwnd).pstate).unwrap();let first=pv::pick_first(&pick_geo,original_dpi,&state(hwnd).pstate);
    check!("short settings adapter menu stays inside the body and reveals its last option",menu.y>=pick_geo.card.y&&menu.y+menu.h<=pick_geo.card.y+pick_geo.card.h&&first>0&&state(hwnd).pstate.pick_index==7);
    shot(hwnd,dir,"04i-short-adapter-menu")?;click(hwnd,login::R{x:menu.x,y:menu.y+(7-first)as i32*44,w:menu.w,h:44});
    check!("the last visible adapter row selects the matching stable source ID",state(hwnd).cfg.vpn.source_iface=="synthetic-source-6"&&!state(hwnd).pstate.pick_open);
    exit_panel(hwnd);check!("short-window navigation and cancellation preserve the saved settings",state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    enter_panel(hwnd);resize_dip(hwnd,720.0,480.0,original_dpi);panel_click(hwnd,pv::Field::Ssid);chars(hwnd,"滚动草稿");key(hwnd,0x23,false,false);let text_draft=state(hwnd).pstate.buf.clone();
    let area=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate).card;let mut pointer=POINT{x:((area.x+area.w/2)as f32*original_dpi)as i32,y:((area.y+area.h/2)as f32*original_dpi)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut pointer);
    for _ in 0..7{wndproc(hwnd,WM_MOUSEWHEEL,((-120i16)as u16 as usize)<<16,((pointer.y as isize&0xffff)<<16)|(pointer.x as isize&0xffff));}
    chars(hwnd,"🙂");let shown=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);let row=pv::rows(0).iter().position(|(_,f,_)|*f==pv::Field::Ssid).unwrap();let input=pv::ctl_rect(&shown,original_dpi,row);
    check!("typing after scrolling restores the focused field and preserves its Unicode draft",state(hwnd).pstate.editing&&state(hwnd).pstate.buf==format!("{text_draft}🙂")&&input.y>=shown.card.y&&input.y+input.h<=shown.card.y+shown.card.h&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    exit_panel(hwnd);
    enter_panel(hwnd);let mut previous_window=RECT::default();GetWindowRect(hwnd,&mut previous_window);let work=current_work_area(hwnd).ok_or("settings DPI check has no monitor work area")?;
    let oversized=RECT{left:work.left,top:work.top,right:work.left+720,bottom:work.top+5000};wndproc(hwnd,WM_DPICHANGED,96|(96<<16),&oversized as *const RECT as isize);let mut resized=RECT::default();GetWindowRect(hwnd,&mut resized);
    let dpi_fits=resized.top>=work.top&&resized.bottom<=work.bottom;
    fs::write(format!("{dir}/settings-dpi-work-area.json"),serde_json::to_vec_pretty(&serde_json::json!({"requestedHeight":5000,"actualHeight":resized.bottom-resized.top,"workHeight":work.bottom-work.top,"fits":dpi_fits})).unwrap()).map_err(|e|e.to_string())?;
    let old_dpi=(original_dpi*96.0).round()as usize;wndproc(hwnd,WM_DPICHANGED,old_dpi|(old_dpi<<16),&previous_window as *const RECT as isize);
    check!("settings DPI changes fit their suggested height to the monitor work area",dpi_fits);exit_panel(hwnd);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabTime);resize_dip(hwnd,720.0,640.0,original_dpi);state(hwnd).pstate.focus=pv::Field::None;
    for _ in 0..9{key(hwnd,0x09,false,false);}resize_dip(hwnd,720.0,480.0,original_dpi);let resized_geo=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);let focused=pv::focus_targets(&resized_geo).into_iter().find(|(f,_)|*f==pv::Field::TimeClear).unwrap().1;
    check!("resizing settings keeps the existing focused button inside the body",state(hwnd).pstate.focus==pv::Field::TimeClear&&focused.y>=resized_geo.card.y&&focused.y+focused.h<=resized_geo.card.y+resized_geo.card.h);
    state(hwnd).pstate.focus=pv::Field::None;state(hwnd).pstate.scroll_y[1]=0;
    for _ in 0..9{key(hwnd,0x09,false,false);}let button_geo=pv::geom_for_panel(hwnd,original_dpi,&state(hwnd).pstate);let mut back_to_top=POINT{x:((button_geo.card.x+button_geo.card.w/2)as f32*original_dpi)as i32,y:((button_geo.card.y+button_geo.card.h/2)as f32*original_dpi)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut back_to_top);
    for _ in 0..7{wndproc(hwnd,WM_MOUSEWHEEL,(120usize)<<16,((back_to_top.y as isize&0xffff)<<16)|(back_to_top.x as isize&0xffff));}key(hwnd,0x0d,false,false);
    check!("keyboard activation reveals a scrolled-out secondary settings button",state(hwnd).cfg.time.apply=="none"&&state(hwnd).pstate.toast=="保存后移除开机校时"&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);exit_panel(hwnd);
    let initial_message=state(hwnd).fusion.message.clone();let original_seq=state(hwnd).op_seq;
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabStartup);panel_click(hwnd,pv::Field::AutoReconnect);
    state(hwnd).retry.start();state(hwnd).op_seq=880;state(hwnd).busy=true;
    post_event(hwnd,PendingEvent::Connect{seq:880,ok:false,msg:"synthetic failure with a reconnect draft".into()});wndproc(hwnd,WM_APP_STATUS,0,0);
    let campus_draft_ignored=state(hwnd).retry.due.is_none();state(hwnd).retry.stop();state(hwnd).op_seq=original_seq;exit_panel(hwnd);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabVpn);panel_click(hwnd,pv::Field::VpnReconnect);
    state(hwnd).vpn_retry.start();state(hwnd).vpn_retry_ready=true;let retry_due=std::time::Instant::now()+std::time::Duration::from_secs(60);state(hwnd).vpn_retry.due=Some(retry_due);
    fusion_actions::poll_vpn(hwnd);let vpn_draft_ignored=state(hwnd).vpn_retry.due==Some(retry_due)&&state(hwnd).vpn_client.is_none();
    state(hwnd).vpn_retry.stop();state(hwnd).vpn_retry_ready=false;state(hwnd).fusion.reconnect_secs=None;exit_panel(hwnd);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabTime);panel_click(hwnd,pv::Field::TimeEnable);
    let original_sync=state(hwnd).last_time_sync;state(hwnd).last_time_sync=std::time::Instant::now().checked_sub(std::time::Duration::from_secs(604801)).unwrap_or(original_sync);let time_seq=state(hwnd).time_seq;
    wndproc(hwnd,WM_TIMER,TIMER_STAT,0);let time_draft_ignored=state(hwnd).time_seq==time_seq&&!state(hwnd).time_busy;
    let until=std::time::Instant::now()+std::time::Duration::from_secs(3);while state(hwnd).time_busy&&std::time::Instant::now()<until{wndproc(hwnd,WM_APP_STATUS,0,0);std::thread::sleep(std::time::Duration::from_millis(5));}
    state(hwnd).last_time_sync=original_sync;exit_panel(hwnd);state(hwnd).status=initial_status.clone();state(hwnd).fusion.message=initial_message;
    let draft_proof=serde_json::json!({"campusReconnectDraftIgnored":campus_draft_ignored,"vpnReconnectDraftIgnored":vpn_draft_ignored,"automaticTimeDraftIgnored":time_draft_ignored,"configUnchanged":state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes});
    fs::write(format!("{dir}/background-draft-proof.json"),serde_json::to_vec_pretty(&draft_proof).unwrap()).map_err(|e|e.to_string())?;
    check!("campus failure ignores an unsaved enable-reconnect draft",campus_draft_ignored);
    check!("VPN retry countdown survives an unsaved disable-reconnect draft",vpn_draft_ignored);
    check!("automatic clock work ignores an unsaved enable-time draft",time_draft_ignored);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabStartup);panel_click(hwnd,pv::Field::AutoReconnect);
    fs::write(crate::cfg::cfg_path(),b"{damaged config").map_err(|e|e.to_string())?;
    check!("failed save retains the reconnect draft and the previous background policy",!save_settings(hwnd)&&state(hwnd).cfg.app.auto_reconnect&&!committed_config(state(hwnd)).app.auto_reconnect&&state(hwnd).pstate.toast_error);
    fs::write(crate::cfg::cfg_path(),&initial_bytes).map_err(|e|e.to_string())?;
    check!("successful save changes the policy used by the next background callback",save_settings(hwnd)&&committed_config(state(hwnd)).app.auto_reconnect&&crate::cfg::load_cfg_result()?.app.auto_reconnect);
    state(hwnd).retry.start();state(hwnd).op_seq=881;state(hwnd).busy=true;
    post_event(hwnd,PendingEvent::Connect{seq:881,ok:false,msg:"synthetic failure after reconnect was saved".into()});wndproc(hwnd,WM_APP_STATUS,0,0);
    check!("a failure after saving reconnect now schedules the actual retry",state(hwnd).retry.due.is_some());
    let campus_due=state(hwnd).retry.due;panel_click(hwnd,pv::Field::AutoReconnect);tick_session(hwnd,std::time::Instant::now());
    check!("campus countdown survives an unsaved disable-reconnect draft",state(hwnd).retry.due==campus_due);
    state(hwnd).retry.stop();state(hwnd).op_seq=original_seq;exit_panel(hwnd);
    check!("cancel restores the newly saved reconnect policy",state(hwnd).cfg.app.auto_reconnect&&committed_config(state(hwnd)).app.auto_reconnect);
    state(hwnd).cfg=initial.clone();state(hwnd).saved_cfg=initial.clone();fs::write(crate::cfg::cfg_path(),&initial_bytes).map_err(|e|e.to_string())?;
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabVpn);panel_click(hwnd,pv::Field::VpnReconnect);
    check!("saving VPN reconnect off changes its committed policy",save_settings(hwnd)&&!committed_config(state(hwnd)).vpn.auto_reconnect);
    state(hwnd).vpn_retry.start();state(hwnd).vpn_retry_ready=true;panel_click(hwnd,pv::Field::VpnReconnect);fusion_actions::poll_vpn(hwnd);
    check!("VPN does not schedule retries from an unsaved enable-reconnect draft",state(hwnd).cfg.vpn.auto_reconnect&&state(hwnd).vpn_retry.due.is_none()&&state(hwnd).fusion.reconnect_secs.is_none());
    state(hwnd).vpn_retry.stop();state(hwnd).vpn_retry_ready=false;exit_panel(hwnd);
    state(hwnd).cfg=initial.clone();state(hwnd).saved_cfg=initial.clone();fs::write(crate::cfg::cfg_path(),&initial_bytes).map_err(|e|e.to_string())?;
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabVpn);
    let credentials=(state(hwnd).fusion.username.clone(),state(hwnd).fusion.password.clone());state(hwnd).fusion.username="synthetic-background@invalid".into();state(hwnd).fusion.password="synthetic-background-password".into();
    state(hwnd).cfg.vpn.server="https://unsaved.invalid".into();state(hwnd).cfg.vpn.source_iface="unsaved-source".into();state(hwnd).cfg.vpn.proxy_port=0;state(hwnd).cfg.vpn.username="unsaved-account".into();
    let vpn_draft=state(hwnd).cfg.clone();fusion_actions::start_vpn(hwnd);
    check!("background VPN preparation uses saved settings without overwriting the open draft",state(hwnd).fusion.message=="离线自检：未发送真实 VPN 请求"&&state(hwnd).cfg==vpn_draft&&state(hwnd).vpn_client.is_none()&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    state(hwnd).fusion.username=credentials.0;state(hwnd).fusion.password=credentials.1;exit_panel(hwnd);
    enter_panel(hwnd);state(hwnd).cfg.auth.server="unsaved-server.invalid".into();state(hwnd).cfg.network.iface="unsaved-interface".into();state(hwnd).cfg.wifi.ssid="unsaved-ssid".into();
    let session=config_for_session(state(hwnd));check!("new campus worker snapshots exclude uncommitted server interface and SSID",session.auth.server==initial.auth.server&&session.network.iface==initial.network.iface&&session.wifi.ssid==initial.wifi.ssid);
    exit_panel(hwnd);state(hwnd).status=initial_status.clone();state(hwnd).fusion.message.clear();
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabStartup);panel_click(hwnd,pv::Field::KeepAlive);
    let saved_ui_test=std::env::var_os("SRUN_UI_TEST");std::env::set_var("SRUN_UI_TEST","1");
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);
    wndproc(hwnd,WM_CLOSE,0,0);
    let closed_with_saved_policy=TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)&&!TEST_EXIT_KEEP_REQUESTED.load(Ordering::SeqCst);
    match saved_ui_test{Some(value)=>std::env::set_var("SRUN_UI_TEST",value),None=>std::env::remove_var("SRUN_UI_TEST")}
    TEST_EXIT_KEEP_REQUESTED.store(false,Ordering::SeqCst);TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);
    check!("discarding the keep-campus draft before close uses the saved disconnect policy",closed_with_saved_policy&&!state(hwnd).in_panel&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    exit_panel(hwnd);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::TabStartup);
    panel_click(hwnd,pv::Field::KeepAlive);panel_click(hwnd,pv::Field::CloseToTray);
    check!("selecting hide to tray replaces keep-campus-on-close without saving",state(hwnd).cfg.app.close_to_tray&&!state(hwnd).cfg.app.keep_alive&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    panel_click(hwnd,pv::Field::CloseToTray);
    check!("clicking the selected close policy leaves it selected",state(hwnd).cfg.app.close_to_tray&&!state(hwnd).cfg.app.keep_alive);
    key(hwnd,0x28,false,false);
    check!("Down selects disconnect-all on close",!state(hwnd).cfg.app.close_to_tray&&!state(hwnd).cfg.app.keep_alive&&state(hwnd).pstate.focus==pv::Field::DisconnectOnClose);
    key(hwnd,0x27,false,false);
    check!("Right selects keep-campus on close while VPN is inactive",!state(hwnd).cfg.app.close_to_tray&&state(hwnd).cfg.app.keep_alive&&state(hwnd).pstate.focus==pv::Field::KeepAlive);
    shot(hwnd,dir,"04d-close-keep-campus")?;
    key(hwnd,0x24,false,false);key(hwnd,0x23,false,false);key(hwnd,0x26,false,false);
    check!("Home End and Up navigate the close policy choices",pv::checked(&state(hwnd).cfg,pv::Field::DisconnectOnClose));
    let exit_after=state(hwnd).cfg.app.exit_after_connect;
    for (name,vpn) in [
        ("connecting",fusion_view::VpnState::Connecting("合成连接阶段".into())),
        ("code",fusion_view::VpnState::WaitingCode{resend_at:None,delivery_reported:false}),
        ("online",fusion_view::VpnState::Connected{address:"192.0.2.25".into(),proxy:"127.0.0.1:18083".into(),pac:"http://127.0.0.1:18084/proxy.pac".into(),policy_limited:false}),
        ("disconnecting",fusion_view::VpnState::Disconnecting),
        ("cleanup",fusion_view::VpnState::Failed{message:"合成待清理".into(),cleanup_pending:true}),
    ]{
        state(hwnd).fusion.vpn=vpn;panel_click(hwnd,pv::Field::KeepAlive);
        check!(format!("{name}: active VPN prevents keep-campus exit and explains why"),pv::checked(&state(hwnd).cfg,pv::Field::DisconnectOnClose)&&state(hwnd).pstate.toast_error&&state(hwnd).pstate.toast.contains("清理"));
        panel_click(hwnd,pv::Field::ExitAfterConnect);
        check!(format!("{name}: active VPN prevents authenticate-then-exit and shows rejection"),state(hwnd).cfg.app.exit_after_connect==exit_after&&state(hwnd).pstate.toast_error);
        panel_click(hwnd,pv::Field::CloseToTray);panel_click(hwnd,pv::Field::DisconnectOnClose);
        check!(format!("{name}: hide and disconnect choices remain available"),pv::checked(&state(hwnd).cfg,pv::Field::DisconnectOnClose));
        check!(format!("{name}: unrelated draft choices retain rejection feedback severity"),state(hwnd).pstate.toast_error&&state(hwnd).pstate.toast.contains("不能"));
        if name=="online"{shot(hwnd,dir,"04e-close-vpn-active")?;}
    }
    state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;
    panel_click(hwnd,pv::Field::KeepAlive);panel_click(hwnd,pv::Field::CloseToTray);
    check!("close policy leaves authenticate-then-exit intent and saved settings unchanged",state(hwnd).cfg.app.exit_after_connect==exit_after&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    exit_panel(hwnd);
    check!("cancel restores the original close policy without writing",state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    let footer_proof=Path::new(dir).join("settings-footer-proof");fs::create_dir_all(&footer_proof).map_err(|e|e.to_string())?;
    enter_panel(hwnd);state(hwnd).pstate.toast="合成保存失败，当前草稿已保留".into();state(hwnd).pstate.toast_error=true;
    let wired_before=state(hwnd).fusion.lines[0].online;shot(hwnd,footer_proof.to_str().unwrap(),"before")?;
    state(hwnd).fusion.lines[0].online=!wired_before;shot(hwnd,footer_proof.to_str().unwrap(),"after")?;
    check!("settings keeps live connection status visible beside save failure feedback",fs::read(footer_proof.join("before.bmp")).unwrap()!=fs::read(footer_proof.join("after.bmp")).unwrap()&&state(hwnd).pstate.toast_error&&state(hwnd).pstate.toast.contains("草稿")&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    state(hwnd).fusion.lines[0].online=wired_before;exit_panel(hwnd);
    enter_panel(hwnd);panel_click(hwnd,pv::Field::PortalName);key(hwnd,0x41,true,false);chars(hwnd,"中文组合测试");
    wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);key(hwnd,0x0d,false,false);
    check!("IME candidate Enter keeps settings text as an unsaved draft",state(hwnd).pstate.editing&&state(hwnd).pstate.buf=="中文组合测试"&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    for (value,ctrl) in [(0x09,false),(0x09,true),(0xbc,true),(0x1b,false),(0x08,false),(0x2e,false),(0x25,false),(0x27,false),(0x24,false),(0x23,false),(0xe5,false)]{key(hwnd,value,ctrl,false);}
    check!("IME navigation and editing keys cannot commit, discard or move a settings draft",state(hwnd).in_panel&&state(hwnd).pstate.page==0&&state(hwnd).pstate.focus==pv::Field::PortalName&&state(hwnd).pstate.editing&&state(hwnd).pstate.buf=="中文组合测试"&&state(hwnd).cfg==initial);
    chars(hwnd,"已确认🙂");wndproc(hwnd,WM_IME_ENDCOMPOSITION,0,0);key(hwnd,0x0d,false,false);
    check!("IME committed Unicode text and normal Enter resume without saving the form",!state(hwnd).pstate.editing&&state(hwnd).cfg.app.portal_name=="中文组合测试已确认🙂"&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    panel_click(hwnd,pv::Field::PortalName);wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);panel_click(hwnd,pv::Field::PortalUrl);key(hwnd,0x0d,false,false);
    check!("switching text fields cancels composition and releases normal keyboard handling",!state(hwnd).ime_composing&&!state(hwnd).pstate.editing&&state(hwnd).pstate.focus==pv::Field::PortalUrl);
    panel_click(hwnd,pv::Field::PortalName);wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);wndproc(hwnd,WM_IME_COMPOSITION,0,0);key(hwnd,0x0d,false,false);
    check!("IME cancellation notification cannot leave keyboard handling blocked",!state(hwnd).ime_composing&&!state(hwnd).pstate.editing);
    panel_click(hwnd,pv::Field::PortalName);wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);wndproc(hwnd,WM_KILLFOCUS,0,0);key(hwnd,0x0d,false,false);
    check!("losing window focus clears the composition guard",!state(hwnd).ime_composing&&!state(hwnd).pstate.editing);
    wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);exit_panel(hwnd);
    check!("cancelling settings releases composition without persisting its draft",!state(hwnd).ime_composing&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    click(hwnd,login::layout(hwnd,state(hwnd).dpi).account);wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);
    for value in [0x0d,0x1b,0x09]{key(hwnd,value,false,false);}key(hwnd,0x09,true,false);
    check!("IME confirmation cannot start campus authentication or change its page",state(hwnd).fusion.page==fusion_view::Page::Campus&&state(hwnd).login.focus==Focus::Account&&state(hwnd).status==initial_status&&!state(hwnd).busy&&state(hwnd).cfg==initial);
    wndproc(hwnd,WM_IME_ENDCOMPOSITION,0,0);fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);
    let ime_message=state(hwnd).fusion.message.clone();let ime_operation=state(hwnd).vpn_client.as_ref().map(|c|c.operation());let l=layout_for(hwnd);click(hwnd,l.username);wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);
    for value in [0x0d,0x1b,0x09]{key(hwnd,value,false,false);}key(hwnd,0x09,true,false);
    check!("IME confirmation cannot start VPN authentication or leave its input",state(hwnd).fusion.page==fusion_view::Page::Vpn&&state(hwnd).fusion.focus==fusion_view::Input::Username&&state(hwnd).fusion.message==ime_message&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    wndproc(hwnd,WM_IME_ENDCOMPOSITION,0,0);key(hwnd,0x0d,false,false);
    check!("VPN Enter resumes after composition ends and stops at the offline request guard",state(hwnd).fusion.message.contains("离线自检")&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==ime_operation&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);state(hwnd).fusion.message=ime_message;
    fusion_actions::navigate(hwnd,fusion_view::Page::Logs);let l=layout_for(hwnd);click(hwnd,l.search);wndproc(hwnd,WM_IME_STARTCOMPOSITION,0,0);key(hwnd,0x1b,false,false);key(hwnd,0x09,true,false);
    check!("IME cancellation key does not close log search or switch its page",state(hwnd).fusion.page==fusion_view::Page::Logs&&state(hwnd).fusion.focus==fusion_view::Input::Search);
    fusion_actions::navigate(hwnd,fusion_view::Page::Campus);
    check!("page navigation releases composition and leaves saved settings untouched",!state(hwnd).ime_composing&&state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    std::env::set_var("SRUN_TEST_PICK",&asset_source);enter_panel(hwnd);state(hwnd).pstate.page=2;
    panel_click(hwnd,pv::Field::BgBtn);
    let asset_copy=state(hwnd).cfg.appearance.bg_image.clone();
    check!("background preview creates an independent copy without saving config",asset_copy!=asset_source.to_string_lossy()&&fs::read(&asset_copy).ok()==Some(source_bytes.clone())&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    exit_panel(hwnd);std::env::remove_var("SRUN_TEST_PICK");
    check!("cancelling background preview removes only its new copy",!Path::new(&asset_copy).exists()&&fs::read(&asset_source).unwrap()==source_bytes&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    let bad_source=Path::new(dir).join("fixtures/invalid-image.png");fs::write(&bad_source,b"invalid image").map_err(|e|e.to_string())?;
    for (field,reset,kind) in [(pv::Field::BgBtn,pv::Field::BgReset,"bg"),(pv::Field::IconBtn,pv::Field::IconReset,"icon")]{
        let current=|hwnd|if kind=="bg"{state(hwnd).cfg.appearance.bg_image.clone()}else{state(hwnd).cfg.appearance.icon.clone()};
        let folder=crate::cfg::data_dir().join(kind);fs::create_dir_all(&folder).map_err(|e|e.to_string())?;
        let unowned=folder.join("legacy-unowned.bmp");fs::write(&unowned,&source_bytes).map_err(|e|e.to_string())?;
        let file_count=||fs::read_dir(&folder).unwrap().count();
        std::env::set_var("SRUN_TEST_PICK",&asset_source);enter_panel(hwnd);state(hwnd).pstate.page=2;
        panel_click(hwnd,field);let mut previous=current(hwnd);let mut replaced=true;
        for _ in 0..20{panel_click(hwnd,field);let next=current(hwnd);replaced&=next!=previous&&!Path::new(&previous).exists()&&Path::new(&next).is_file()&&file_count()==2;previous=next;}
        check!(format!("{kind}: repeated preview replacement keeps one copy and the unowned file"),replaced);
        std::env::set_var("SRUN_TEST_PICK",&bad_source);panel_click(hwnd,field);
        check!(format!("{kind}: invalid image keeps the previous preview and reports an error"),current(hwnd)==previous&&file_count()==2&&Path::new(&previous).is_file()&&state(hwnd).pstate.toast_error);
        std::env::set_var("SRUN_TEST_PICK",&asset_source);panel_click(hwnd,field);let recovered=current(hwnd);
        check!(format!("{kind}: a valid preview clears the preceding image error"),recovered!=previous&&!Path::new(&previous).exists()&&file_count()==2&&!state(hwnd).pstate.toast_error);previous=recovered;
        fs::write(crate::cfg::cfg_path(),b"{damaged config").map_err(|e|e.to_string())?;
        check!(format!("{kind}: save failure preserves the draft image and original file"),!save_settings(hwnd)&&current(hwnd)==previous&&Path::new(&previous).is_file()&&fs::read(crate::cfg::cfg_path()).unwrap()==b"{damaged config");
        fs::write(crate::cfg::cfg_path(),&initial_bytes).map_err(|e|e.to_string())?;
        check!(format!("{kind}: retry commits the exact preview copy and clears the old save error"),save_settings(hwnd)&&Path::new(&previous).is_file()&&!state(hwnd).status.starts_with("保存失败"));
        std::env::set_var("SRUN_TEST_PICK",&asset_source);panel_click(hwnd,field);let cancelled=current(hwnd);
        exit_panel(hwnd);
        check!(format!("{kind}: cancel preserves the last saved image and removes the new draft"),current(hwnd)==previous&&Path::new(&previous).is_file()&&!Path::new(&cancelled).exists());
        enter_panel(hwnd);state(hwnd).pstate.page=2;panel_click(hwnd,field);let committed=current(hwnd);panel_click(hwnd,pv::Field::Save);
        check!(format!("{kind}: successful replacement removes the superseded copy from this process"),!Path::new(&previous).exists()&&Path::new(&committed).is_file()&&file_count()==2);
        panel_click(hwnd,reset);
        check!(format!("{kind}: reset preview retains the saved copy until commit"),current(hwnd).is_empty()&&Path::new(&committed).is_file());
        exit_panel(hwnd);enter_panel(hwnd);state(hwnd).pstate.page=2;panel_click(hwnd,pv::Field::Reset);panel_click(hwnd,pv::Field::Save);exit_panel(hwnd);
        check!(format!("{kind}: saving defaults removes only newly owned copies"),!Path::new(&committed).exists()&&fs::read(&unowned).unwrap()==source_bytes&&file_count()==1&&fs::read(&asset_source).unwrap()==source_bytes);
        let app=state(hwnd);app.cfg=initial.clone();app.saved_cfg=initial.clone();app.dark=is_dark(&app.cfg.app.theme);fs::write(crate::cfg::cfg_path(),&initial_bytes).map_err(|e|e.to_string())?;
    }
    std::env::remove_var("SRUN_TEST_PICK");
    state(hwnd).status=initial_status;
    let app=state(hwnd);app.cfg.app.title="深澜校园网 · 离线验收".into();app.cfg.appearance.style="plain".into();app.cfg.appearance.veil=0.0;
    resize_dip(hwnd,640.0,620.0,app.dpi);shot(hwnd,dir,"01-campus")?;
    let login_layout=login::layout(hwnd,app.dpi);
    check!("removed homepage preferences cannot intercept connect",login::hit_at(&login_layout,1.0,login_layout.login.x+12,login_layout.login.y+3,false,false,false)==Hit::Login);
    click(hwnd,login_layout.password);let password=state(hwnd).login.password.clone();key(hwnd,0x09,false,false);key(hwnd,0x20,false,false);chars(hwnd," ");
    check!("campus password visibility is keyboard reachable and preserves text",state(hwnd).login.pwd_shown&&state(hwnd).login.password==password&&state(hwnd).login.focus==Focus::None);
    key(hwnd,0x09,false,true);check!("campus reverse Tab returns to the visible password",state(hwnd).login.focus==Focus::Password);
    key(hwnd,0x09,false,false);key(hwnd,0x09,false,false);key(hwnd,0x0d,false,false);let role=state(hwnd).login.role;key(hwnd,0x28,false,false);
    check!("campus role keyboard menu keeps pending choice separate",state(hwnd).login.role_open&&state(hwnd).login.role==role&&state(hwnd).login.role_choice!=role);
    key(hwnd,0x1b,false,false);check!("campus role escape restores focus without persisting selection",!state(hwnd).login.role_open&&state(hwnd).fusion.tab_focus==Some(fusion_view::Action::Campus(Hit::Role))&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    let old_connected=state(hwnd).connected;state(hwnd).connected=true;let account=state(hwnd).login.account.clone();key(hwnd,0x09,false,false);chars(hwnd,"hidden-campus-input");
    check!("connected campus keyboard cannot edit hidden credentials",state(hwnd).login.focus==Focus::None&&state(hwnd).login.account==account&&state(hwnd).login.password==password);state(hwnd).connected=old_connected;
    let campus_account=state(hwnd).login.account.clone();let l=layout_for(hwnd);click(hwnd,l.nav[1]);
    check!("VPN navigation uses actual window hit path",state(hwnd).fusion.page==fusion_view::Page::Vpn);
    let l=layout_for(hwnd);click(hwnd,l.username);chars(hwnd,"synthetic@stu.example");click(hwnd,l.password);chars(hwnd,"synthetic-password");
    check!("VPN edits preserve campus credentials",state(hwnd).login.account==campus_account&&state(hwnd).fusion.username=="synthetic@stu.example");
    let password=state(hwnd).fusion.password.clone();key(hwnd,0x09,false,false);key(hwnd,0x20,false,false);wndproc(hwnd,WM_CHAR,0x20,0);
    check!("password visibility button is keyboard reachable without editing text",state(hwnd).fusion.pwd_shown&&state(hwnd).fusion.password==password&&state(hwnd).fusion.focus==fusion_view::Input::None);
    shot(hwnd,dir,"02-vpn-login")?;
    state(hwnd).fusion.set_code_wait(60,true);let l=layout_for(hwnd);click(hwnd,l.code);chars(hwnd,"001234");
    check!("verification input retains leading zero",state(hwnd).fusion.code=="001234");shot(hwnd,dir,"03-verification")?;
    state(hwnd).fusion.vpn=fusion_view::VpnState::Connecting("合成准备状态".into());shot(hwnd,dir,"03a-connecting")?;
    state(hwnd).fusion.vpn=fusion_view::VpnState::Failed{message:"合成网络恢复失败，可重试".into(),cleanup_pending:true};shot(hwnd,dir,"03b-cleanup-retry")?;
    let l=layout_for(hwnd);check!("cleanup failure offers a retry action",fusion_view::hit(&l,&state(hwnd).fusion,l.primary.x+20,l.primary.y+20)==Some(fusion_view::Action::Disconnect));
    state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;state(hwnd).fusion.code.clear();
    let l=layout_for(hwnd);click(hwnd,l.nav[4]);
    check!("settings opens from the fifth top navigation page",state(hwnd).in_panel);
    panel_click(hwnd,pv::Field::TabAbout);
    check!("about page is reachable as the sixth settings page",
        state(hwnd).pstate.page==5&&state(hwnd).pstate.scroll_y[5]==0&&pv::PAGES[5]=="关于");
    let about_geo=pv::geom_for_panel(hwnd,state(hwnd).dpi,&state(hwnd).pstate);
    let about_link=pv::about_repo_rect(&about_geo);
    click(hwnd,about_link);
    check!("about repository link uses the native open-url path",
        take_test_opened_url().as_deref()==Some(pv::ABOUT_REPOSITORY));
    panel_click(hwnd,pv::Field::TabStartup);
    let original=state(hwnd).panel_original.clone();let server=state(hwnd).cfg.vpn.server.clone();state(hwnd).cfg.vpn.server="pending-settings-draft.example".into();
    tray_command(hwnd,crate::tray::M_SETTINGS,None);
    check!("reopening settings from tray preserves its cancellation baseline",state(hwnd).panel_original==original&&state(hwnd).cfg.vpn.server=="pending-settings-draft.example");
    let before_prompt=TEST_SETTINGS_PROMPTS.load(Ordering::Relaxed);tray_command(hwnd,crate::tray::M_MONITOR,None);
    check!("tray navigation protects an unsaved settings draft",state(hwnd).in_panel&&state(hwnd).cfg.vpn.server=="pending-settings-draft.example"&&TEST_SETTINGS_PROMPTS.load(Ordering::Relaxed)==before_prompt+1);
    state(hwnd).cfg.vpn.server=server;tray_command(hwnd,crate::tray::M_MONITOR,None);
    check!("tray monitor leaves an unchanged settings page and renders monitor",!state(hwnd).in_panel&&state(hwnd).fusion.page==fusion_view::Page::Monitor);
    tray_command(hwnd,crate::tray::M_LOGS,None);let previous=state(hwnd).fusion.return_page;tray_command(hwnd,crate::tray::M_LOGS,None);
    check!("reopening logs from tray preserves its real return page",state(hwnd).fusion.return_page==previous&&previous==fusion_view::Page::Monitor);
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);enter_panel(hwnd);
    for page in [0,3,4,1,2]{panel_click(hwnd,settings_tabs[page]);check!("settings page is reachable",state(hwnd).pstate.page==page);shot(hwnd,dir,&format!("04-settings-{page}"))?;}
    panel_click(hwnd,pv::Field::TabStartup);state(hwnd).pstate.focus=pv::Field::None;
    key(hwnd,0x09,false,false);
    check!("startup switches are reachable by keyboard without text fields",state(hwnd).pstate.focus==pv::Field::Boot);
    let boot=state(hwnd).cfg.app.boot;key(hwnd,0x20,false,false);
    check!("keyboard startup switch edits the draft without writing system settings",state(hwnd).cfg.app.boot!=boot&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    key(hwnd,0x20,false,false);key(hwnd,0x09,false,false);key(hwnd,0x09,false,false);key(hwnd,0x27,false,false);
    check!("startup connection segments respond to arrow keys",state(hwnd).pstate.focus==pv::Field::StartupConnections&&state(hwnd).cfg.app.auto_connect&&!state(hwnd).cfg.vpn.auto_connect);
    key(hwnd,0x25,false,false);shot(hwnd,dir,"04c-settings-keyboard")?;
    let before_startup=(state(hwnd).cfg.app.auto_connect,state(hwnd).cfg.vpn.auto_connect);
    panel_click(hwnd,pv::Field::TabStartup);let r=crate::ui_control_test::field_rect(hwnd,pv::Field::StartupConnections)?;
    click(hwnd,login::R{x:r.x+r.w/2,y:r.y,w:r.w/4,h:r.h});
    check!("startup scope changes VPN independently and keeps disk untouched",!state(hwnd).cfg.app.auto_connect&&state(hwnd).cfg.vpn.auto_connect&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    shot(hwnd,dir,"04b-startup-unsaved")?;check!("settings shows an actual unsaved draft",state(hwnd).pstate.dirty);
    panel_click(hwnd,pv::Field::VpnReconnectSettings);check!("startup VPN link preserves the draft and opens its settings",state(hwnd).pstate.page==3&&state(hwnd).cfg.vpn.auto_connect);
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);check!("cancel restores both startup scopes",!state(hwnd).in_panel&&(state(hwnd).cfg.app.auto_connect,state(hwnd).cfg.vpn.auto_connect)==before_startup);
    let l=layout_for(hwnd);click(hwnd,l.nav[4]);
    panel_click(hwnd,pv::Field::TabVpn);
    state(hwnd).pstate.adapters=vec![crate::netstat::Adapter{name:"合成手机热点网卡".into(),guid:"synthetic-vpn-adapter".into(),is_wlan:true,ssid:Some("合成热点".into()),ipv4:"192.0.2.2".into()}];
    let campus_iface=state(hwnd).cfg.network.iface.clone();panel_click(hwnd,pv::Field::VpnSource);
    check!("VPN source opens a snapshot menu",state(hwnd).pstate.pick_open&&state(hwnd).pstate.focus==pv::Field::VpnSource);shot(hwnd,dir,"04a-vpn-source-menu")?;
    key(hwnd,0x28,false,false);key(hwnd,0x0d,false,false);
    check!("VPN adapter choice leaves campus adapter and disk unchanged",state(hwnd).cfg.vpn.source_iface=="synthetic-vpn-adapter"&&state(hwnd).cfg.network.iface==campus_iface&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    let original_server=state(hwnd).cfg.vpn.server.clone();state(hwnd).cfg.vpn.server="unsaved.synthetic.example".into();TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    check!("cancel restores draft without a file write",!state(hwnd).in_panel&&state(hwnd).cfg.vpn.server==original_server&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    let l=layout_for(hwnd);click(hwnd,l.nav[4]);panel_click(hwnd,pv::Field::TabVpn);
    panel_click(hwnd,pv::Field::VpnProxyPort);
    edit_panel(state(hwnd),|editor,text|editor.select_all(text));chars(hwnd,"invalid-port");panel_click(hwnd,pv::Field::Save);
    check!("invalid proxy port keeps the exact input and original file",state(hwnd).pstate.editing&&state(hwnd).pstate.buf=="invalid-port"&&state(hwnd).pstate.toast_error&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    state(hwnd).pstate.cancel_edit();
    state(hwnd).cfg.vpn.server="https://invalid.example/path".into();panel_click(hwnd,pv::Field::Save);
    check!("invalid setting keeps draft and original file",state(hwnd).in_panel&&state(hwnd).cfg.vpn.server.starts_with("https://")&&fs::read(crate::cfg::cfg_path()).unwrap()==initial_bytes);
    shot(hwnd,dir,"05-settings-error")?;
    state(hwnd).cfg.vpn.server="saved.synthetic.example".into();panel_click(hwnd,pv::Field::Save);
    let saved:serde_json::Value=serde_json::from_slice(&fs::read(crate::cfg::cfg_path()).unwrap()).unwrap();
    check!("save commits only after valid input",saved["vpn"]["server"]=="saved.synthetic.example");
    check!("saving unrelated settings preserves unsubmitted VPN credentials",state(hwnd).fusion.username=="synthetic@stu.example"&&state(hwnd).fusion.password=="synthetic-password");
    state(hwnd).cfg.app.boot=!state(hwnd).cfg.app.boot;
    panel_click(hwnd,pv::Field::Save);
    check!("system application runs in a background worker",state(hwnd).settings_job.is_some());
    let seq=state(hwnd).settings_seq;
    check!("duplicate save is rejected while application is in flight",!save_settings(hwnd)&&state(hwnd).settings_seq==seq);
    request_exit(hwnd,false);
    check!("exit waits for system application ownership",IsWindow(hwnd)!=0&&state(hwnd).settings_job.is_some());
    wait_settings(hwnd)?;
    let pending:Config=serde_json::from_slice(&fs::read(crate::cfg::cfg_path()).unwrap()).unwrap();
    check!("denied system write remains saved as pending",pending.system_pending.boot&&state(hwnd).pstate.toast_error);
    panel_click(hwnd,pv::Field::Save);
    check!("same saved value starts a new application attempt",state(hwnd).settings_seq==seq+1&&state(hwnd).settings_job.is_some());
    state(hwnd).cfg.vpn.server="draft-during-apply.synthetic.example".into();
    wait_settings(hwnd)?;
    check!("repeated application failure stays an error",state(hwnd).saved_cfg.system_pending.boot&&state(hwnd).pstate.toast_error);
    // Inject only an acknowledgement; the actual OS backend above was denied by SRUN_TEST_MODE.
    finish_settings(hwnd,crate::cfg::SystemPending::default(),Vec::new());
    let acknowledged:Config=serde_json::from_slice(&fs::read(crate::cfg::cfg_path()).unwrap()).unwrap();
    check!("acknowledgement cannot save a newer draft",acknowledged.vpn.server=="saved.synthetic.example"&&!acknowledged.system_pending.any()&&state(hwnd).cfg.vpn.server=="draft-during-apply.synthetic.example");
    TEST_SETTINGS_CHOICE.store(2,Ordering::Relaxed);panel_click(hwnd,pv::Field::Back);
    for level in event_log::Level::ALL{event_log::record(event_log::Source::Vpn,level,&format!("合成 {} 记录",level.label()));}
    let l=layout_for(hwnd);click(hwnd,l.nav[3]);
    check!("logs opens from the fourth top navigation page",state(hwnd).fusion.page==fusion_view::Page::Logs);
    // This log fixture requests its size explicitly; page navigation preserves the user's window.
    resize_dip(hwnd,960.0,760.0,state(hwnd).dpi);state(hwnd).fusion.page_scroll[3]=0;
    let l=layout_for(hwnd);click(hwnd,l.level);shot(hwnd,dir,"06a-log-menu")?;
    key(hwnd,0x28,false,false);key(hwnd,0x28,false,false);key(hwnd,0x0d,false,false);
    check!("level filter selects success without other rows",state(hwnd).fusion.filter_logs().iter().all(|row|row.level==event_log::Level::Success)&&!state(hwnd).fusion.filter_logs().is_empty());
    click(hwnd,l.source);let menu=fusion_view::choice_rect(&l,fusion_view::Choice::Source);click(hwnd,login::R{x:menu.x,y:menu.y+3*44,w:menu.w,h:44});
    check!("source menu commits the clicked option",state(hwnd).fusion.log_source==3&&state(hwnd).fusion.choices.is_none());
    click(hwnd,l.level);key(hwnd,0x28,false,false);key(hwnd,0x1b,false,false);
    check!("escape discards menu selection",state(hwnd).fusion.log_level==2&&state(hwnd).fusion.choices.is_none());
    click(hwnd,l.search);chars(hwnd,"SUCCESS");check!("search includes case insensitive level text",!state(hwnd).fusion.filter_logs().is_empty());
    state(hwnd).fusion.log_source=0;state(hwnd).fusion.log_level=0;state(hwnd).fusion.search.clear();state(hwnd).fusion.focus=fusion_view::Input::None;
    shot(hwnd,dir,"06-logs")?;
    key(hwnd,0x09,false,false);key(hwnd,0x09,false,false);key(hwnd,0x28,false,false);
    check!(format!("keyboard log table selection drives the real detail (focus {:?}, rows {}, selected {:?}, follow {})",state(hwnd).fusion.tab_focus,state(hwnd).fusion.filter_logs().len(),state(hwnd).fusion.log_selected,state(hwnd).fusion.log_follow),state(hwnd).fusion.tab_focus==Some(fusion_view::Action::LogTable)&&state(hwnd).fusion.log_selected.is_some()&&!state(hwnd).fusion.log_follow);
    shot(hwnd,dir,"06d-keyboard-log-selection")?;
    let long_message=format!("{}END-OF-DETAIL", "Long resource connection diagnostic text with retry detail; ".repeat(16));
    event_log::record(event_log::Source::Vpn,event_log::Level::Warning,&long_message);fusion_actions::refresh(state(hwnd));
    state(hwnd).fusion.log_selected=state(hwnd).fusion.log_entries.last().map(|e|e.id);
    let stored_detail=state(hwnd).fusion.log_entries.last().unwrap().message.clone();
    resize_dip(hwnd,960.0,620.0,state(hwnd).dpi);let compact=layout_for(hwnd);let compact_body=fusion_view::log_detail_body_for(&compact,&state(hwnd).fusion);let compact_height=fusion_actions::view_for_app(state(hwnd)).h;
    resize_dip(hwnd,960.0,760.0,state(hwnd).dpi);let l=layout_for(hwnd);let body=fusion_view::log_detail_body_for(&l,&state(hwnd).fusion);let long_height=state(hwnd).gfx.as_mut().unwrap().log_text_height(&stored_detail,body.w as f32);let added_height=fusion_actions::view_for_app(state(hwnd)).h-compact_height;
    check!("log detail retains three fixed lines while added height belongs to its table",compact_body.h==60&&body.h==60&&l.detail.h==compact.detail.h&&added_height>0&&l.table.h-compact.table.h==added_height);
    check!("long log details overflow the three-line body for local scrolling",long_height>body.h as f32);
    state(hwnd).fusion.log_detail_scroll=0.0;
    let before=state(hwnd).fusion.log_scroll;let mut point=POINT{x:((body.x+20)as f32*state(hwnd).dpi)as i32,y:((body.y+20)as f32*state(hwnd).dpi)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut point);
    wndproc(hwnd,WM_MOUSEWHEEL,((-120i16 as u16 as usize)<<16),((point.y as isize&0xffff)<<16)|(point.x as isize&0xffff));
    check!("wheel over three-line detail scrolls text without moving its table",state(hwnd).fusion.log_detail_scroll>0.0&&state(hwnd).fusion.log_detail_scroll<=long_height-body.h as f32&&state(hwnd).fusion.log_scroll==before);
    shot(hwnd,dir,"06b-log-detail-three-lines")?;
    std::env::set_var("SRUN_TEST_EXPORT",Path::new(dir).join("first-export.txt"));click(hwnd,l.export);let first_notice=state(hwnd).fusion.log_notice.clone();std::env::set_var("SRUN_TEST_EXPORT",Path::new(dir).join("second-export.txt"));click(hwnd,l.export);std::env::remove_var("SRUN_TEST_EXPORT");
    check!("rapid log exports have distinct files and visible feedback",!state(hwnd).fusion.log_notice_error&&state(hwnd).fusion.log_notice.starts_with("日志已导出")&&state(hwnd).fusion.log_notice!=first_notice);
    shot(hwnd,dir,"06c-log-export-feedback")?;
    key(hwnd,0x1b,false,false);check!("escape returns to previous page",state(hwnd).fusion.page==fusion_view::Page::Vpn);
    let l=layout_for(hwnd);click(hwnd,l.nav[2]);check!("monitor is an independent page",state(hwnd).fusion.page==fusion_view::Page::Monitor);
    let hidden_credentials=(state(hwnd).fusion.username.clone(),state(hwnd).fusion.password.clone());
    key(hwnd,0x09,false,false);chars(hwnd,"must-not-edit-hidden-credentials");
    check!("monitor keyboard cannot edit hidden VPN credentials",state(hwnd).fusion.focus==fusion_view::Input::None&&(state(hwnd).fusion.username.clone(),state(hwnd).fusion.password.clone())==hidden_credentials);
    check!("monitor keyboard begins at the traffic scope",state(hwnd).fusion.tab_focus==Some(fusion_view::Action::Scope));
    key(hwnd,0x20,false,false);check!("Space opens traffic choices without an unrelated detector",state(hwnd).fusion.choices.is_some_and(|(c,_)|c==fusion_view::Choice::Scope));key(hwnd,0x1b,false,false);
    let l=layout_for(hwnd);click(hwnd,l.scope);shot(hwnd,dir,"07b-scope-menu")?;key(hwnd,0x28,false,false);key(hwnd,0x0d,false,false);
    check!("monitor scope menu changes the actual traffic scope",state(hwnd).fusion.scope==1&&state(hwnd).fusion.choices.is_none());
    shot(hwnd,dir,"07-monitor")?;
    let view=fusion_actions::view_for_app(state(hwnd));let previous_actions=(state(hwnd).sessions[0].op_seq,state(hwnd).sessions[1].op_seq,state(hwnd).fusion.page,state(hwnd).fusion.scope);
    let old_button=login::R{x:view.w-144,y:104,w:96,h:32};
    check!("removed detection button has no pointer target",fusion_view::hit_view(view,&state(hwnd).fusion,old_button.x+48,old_button.y+16).is_none());
    click(hwnd,old_button);
    check!("the former detection area cannot start a connection action",previous_actions==(state(hwnd).sessions[0].op_seq,state(hwnd).sessions[1].op_seq,state(hwnd).fusion.page,state(hwnd).fusion.scope)&&!state(hwnd).sessions.iter().any(|s|s.busy));
    let layout = fusion_view::layout(view.w, view.canvas_h);
    let geo = crate::chart_view::geometry(&layout);
    let resource = fusion_view::action_rect(&layout, &state(hwnd).fusion, fusion_view::Action::Resource).unwrap();
    check!("monitor fits the status row, statistics, chart and resource action into the compact canvas",
        view.canvas_h == view.h.max(crate::viewport::content_height(fusion_view::Page::Monitor, view.w))
            && layout.monitor_route.y + layout.monitor_route.h + 10 == layout.scope.y
            && geo.notice.y + geo.notice.h < resource.y);
    shot(hwnd,dir,"07a-monitor-compact-summary")?;
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);
    let source=state(hwnd).cfg.vpn.source_iface.clone();state(hwnd).cfg.vpn.source_iface="waiting-for-selected-adapter".into();state(hwnd).vpn_auto_pending=true;
    let (sample,adapters)={let mut snap=snap_for(Mode::Dhcp).lock().unwrap();let old=(snap.sample.clone(),snap.adapters.clone());snap.sample.ipv4="192.0.2.2".into();snap.adapters=vec![crate::netstat::Adapter{name:"other".into(),guid:"other".into(),is_wlan:true,ssid:Some("synthetic".into()),ipv4:"192.0.2.2".into()}];old};
    fusion_actions::poll_vpn(hwnd);
    check!("automatic VPN keeps waiting when only another source is ready",state(hwnd).vpn_auto_pending&&state(hwnd).vpn_client.is_none()&&state(hwnd).fusion.message.contains("所选出口"));
    state(hwnd).vpn_auto_pending=false;state(hwnd).cfg.vpn.source_iface=source;{let mut snap=snap_for(Mode::Dhcp).lock().unwrap();snap.sample=sample;snap.adapters=adapters;}
    state(hwnd).vpn_retry.start();state(hwnd).vpn_retry_ready=true;
    fusion_actions::poll_vpn(hwnd);
    check!("unexpected loss schedules a bounded retry countdown",state(hwnd).fusion.reconnect_secs.is_some_and(|n|n<=5)&&state(hwnd).vpn_retry.attempt==1);
    let l=layout_for(hwnd);click(hwnd,l.cancel);check!("manual cancel removes retry intent and countdown",!state(hwnd).vpn_retry.desired&&state(hwnd).fusion.reconnect_secs.is_none());
    state(hwnd).vpn_retry.start();state(hwnd).vpn_retry_ready=true;fusion_actions::poll_vpn(hwnd);tray_command(hwnd,crate::tray::M_DISC_VPN,None);
    check!("tray cancel stops automatic retry without starting a new authentication",!state(hwnd).vpn_retry.desired&&state(hwnd).fusion.reconnect_secs.is_none()&&state(hwnd).vpn_client.is_none());
    let app=state(hwnd);app.fusion.vpn=fusion_view::VpnState::Connected{address:"10.4.16.99".into(),proxy:"127.0.0.1:18082".into(),pac:"http://127.0.0.1:18082/proxy.pac".into(),policy_limited:false};
    app.cfg.vpn.server="vpn.nchu.edu.cn".into();app.fusion.connection=Some(fusion_view::VpnConnection{server:app.cfg.vpn.server.clone(),source:"192.0.2.2".parse().unwrap(),network:"合成手机热点".into(),preserve_proxy:true});
    app.fusion.message="合成连接状态，仅用于离线界面验收".into();app.fusion.rx=Some(1024*1024);app.fusion.tx=Some(128*1024);app.fusion.rx_bps=Some(32768.0);app.fusion.tx_bps=Some(4096.0);app.fusion.scope=2;
    app.fusion.connected_at=Some(std::time::Instant::now());
    *fusion_actions::physical_snapshot().lock().unwrap()=fusion_view::PhysicalSnapshot {
        sample_id:1,ssid:"合成手机热点".into(),sample:crate::netstat::Sample{iface_id:"synthetic-hotspot".into(),ipv4:"192.0.2.2".into(),..Default::default()},
    };
    fusion_actions::refresh(app);
    let (tray_state,managed_wifi)=tray_snapshot(state(hwnd));
    check!("tray uses the actual hotspot and preserves managed Wi-Fi command ownership",tray_state.wifi_name=="合成手机热点"&&!tray_state.wifi_port_up&&managed_wifi.is_none()&&tray_state.vpn.connected);
    app.cfg.vpn.preserve_proxy=false;check!("saved preferences cannot relabel the active VPN route",state(hwnd).fusion.internet_path().contains("代理"));
    check!("connected fixture has consistent VPN table and footer",state(hwnd).fusion.lines[2].online&&state(hwnd).fusion.lines[2].state=="已连接"&&state(hwnd).fusion.vpn.connected());
    let configured_server=state(hwnd).cfg.vpn.server.clone();let active_time=state(hwnd).fusion.connected_at.take();
    let route_proof=Path::new(dir).join("fixtures/active-route");fs::create_dir_all(&route_proof).map_err(|e|e.to_string())?;
    shot(hwnd,route_proof.to_str().unwrap(),"before-next-preference")?;
    enter_panel(hwnd);state(hwnd).cfg.vpn.server="next-connection.synthetic.example".into();
    check!("saving next VPN preferences does not replace the active session",save_settings(hwnd)&&state(hwnd).fusion.vpn_server()==configured_server&&state(hwnd).fusion.vpn_network()=="合成手机热点"&&state(hwnd).fusion.internet_path().contains("代理"));
    exit_panel(hwnd);
    shot(hwnd,route_proof.to_str().unwrap(),"after-next-preference")?;
    check!("next server preference cannot relabel the active VPN connection",fs::read(route_proof.join("before-next-preference.bmp")).unwrap()==fs::read(route_proof.join("after-next-preference.bmp")).unwrap());
    state(hwnd).cfg.vpn.server=configured_server;state(hwnd).fusion.connected_at=active_time;
    let route_scope=state(hwnd).fusion.scope;let l=layout_for(hwnd);let r=fusion_view::action_rect(&l,&state(hwnd).fusion,fusion_view::Action::CampusPath).unwrap();click(hwnd,r);
    check!("campus path opens monitor without changing the traffic scope",state(hwnd).fusion.page==fusion_view::Page::Monitor&&state(hwnd).fusion.scope==route_scope&&state(hwnd).fusion.tab_focus==Some(fusion_view::Action::Resource));
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);self::key(hwnd,0x09,false,false);self::key(hwnd,0x09,false,false);
    check!("keep-public mode is reachable by keyboard",state(hwnd).fusion.tab_focus==Some(fusion_view::Action::InternetKeep));shot(hwnd,dir,"08d-connected-route-focus")?;
    self::key(hwnd,0x09,false,false);
    check!("campus-only mode is the next keyboard action",state(hwnd).fusion.tab_focus==Some(fusion_view::Action::InternetOnly));
    self::key(hwnd,0x0d,false,false);
    check!("keyboard mode changes require a live coordinator",state(hwnd).fusion.page==fusion_view::Page::Vpn&&state(hwnd).fusion.scope==route_scope&&state(hwnd).fusion.choices.is_none()&&!state(hwnd).fusion.internet_only_campus&&state(hwnd).fusion.message.contains("不存在"));
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);let l=layout_for(hwnd);
    click(hwnd,fusion_view::action_rect(&l,&state(hwnd).fusion,fusion_view::Action::Resource).unwrap());
    check!("connected resource shortcut opens the actual teaching-system target",TEST_OPENED_URL.lock().unwrap().take().as_deref()==Some("http://jwc-publish2.jwc.nchu.edu.cn/"));
    let portal=state(hwnd).cfg.app.portal_url.clone();state(hwnd).cfg.app.portal_url="https://synthetic-resources.example/".into();
    click(hwnd,fusion_view::action_rect(&l,&state(hwnd).fusion,fusion_view::Action::Portal).unwrap());
    check!("connected portal shortcut preserves its configured target",TEST_OPENED_URL.lock().unwrap().take().as_deref()==Some("https://synthetic-resources.example/"));state(hwnd).cfg.app.portal_url=portal;
    let dpi=state(hwnd).dpi;
    for scale in [1.0,1.5,2.0]{state(hwnd).dpi=scale;fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);let l=layout_for(hwnd);click(hwnd,fusion_view::action_rect(&l,&state(hwnd).fusion,fusion_view::Action::CampusPath).unwrap());
        check!(format!("connected route hit testing follows actual DPI {scale}"),state(hwnd).fusion.page==fusion_view::Page::Monitor);fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);shot(hwnd,dir,&format!("08-vpn@{}",(scale*100.0)as i32))?;
    }
    state(hwnd).dpi=dpi;fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);
    if let fusion_view::VpnState::Connected{policy_limited,..}=&mut state(hwnd).fusion.vpn{*policy_limited=true;}
    check!("limited VPN policy keeps campus reachability separate from the internet route",matches!(state(hwnd).fusion.vpn,fusion_view::VpnState::Connected{policy_limited:true,..})&&state(hwnd).fusion.campus_path()=="已连接校园内网"&&state(hwnd).fusion.internet_path().contains("代理"));shot(hwnd,dir,"08c-connected-limited")?;
    if let fusion_view::VpnState::Connected{policy_limited,..}=&mut state(hwnd).fusion.vpn{*policy_limited=false;}
    let app=state(hwnd);
    app.fusion.trend=vec![(Some(12000.0),Some(1000.0)),(Some(24000.0),Some(3000.0)),(Some(32768.0),Some(4096.0))].into();
    shot(hwnd,dir,"08-connected-vpn")?;fusion_actions::navigate(hwnd,fusion_view::Page::Monitor);shot(hwnd,dir,"08a-connected-monitor")?;
    state(hwnd).fusion.choose(fusion_view::Choice::Scope,0);state(hwnd).fusion.chart.include_vpn=true;state(hwnd).fusion.wifi_meter.received=64*1024*1024;state(hwnd).fusion.wifi_meter.sent=8*1024*1024;
    state(hwnd).fusion.wifi_rx_bps=Some(2.5*1024.0*1024.0);state(hwnd).fusion.wifi_tx_bps=Some(128.0*1024.0);
    state(hwnd).fusion.trend=(0..60).map(|index|{let fraction=index as f64/59.0;let wave=(index as f64*0.55).sin()*(1.0-fraction)*0.1;let download=(0.7+1.8*fraction+wave)*1048576.0;let upload=(64.0+64.0*fraction)*1024.0;(Some(download),Some(upload))}).collect::<Vec<_>>().into();
    check!("physical statistics and persistent VPN summary stay independent",state(hwnd).fusion.scoped_traffic().2==Some(64*1024*1024)&&state(hwnd).fusion.vpn_traffic_summary().contains("1.0 MB")&&state(hwnd).fusion.campus_path()=="已连接校园内网");
    shot(hwnd,dir,"08b-physical-monitor-vpn-summary")?;
    for scale in [1.0,1.5,2.0] {
        state(hwnd).dpi=scale;
        fusion_actions::navigate(hwnd,fusion_view::Page::Logs);shot(hwnd,dir,&format!("09-logs@{}",(scale*100.0)as i32))?;
        fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);state(hwnd).fusion.set_code_wait(30,true);state(hwnd).fusion.insert_code("001234").unwrap();shot(hwnd,dir,&format!("09-verification@{}",(scale*100.0)as i32))?;
    }
    let cached_logs=state(hwnd).fusion.log_entries.as_ptr();fusion_actions::refresh(state(hwnd));fusion_actions::refresh(state(hwnd));
    check!("unchanged timer snapshots reuse existing log storage",state(hwnd).fusion.log_entries.as_ptr()==cached_logs);
    state(hwnd).fusion.log_selected=state(hwnd).fusion.log_entries.first().map(|e|e.id);
    let evicted_id=state(hwnd).fusion.log_selected;
    for _ in 0..500{event_log::record(event_log::Source::App,event_log::Level::Info,"合成日志容量测试");}
    fusion_actions::refresh(state(hwnd));
    check!("evicted selection has clear feedback and cannot copy a missing record",evicted_id.is_some()&&state(hwnd).fusion.log_entries.len()==500&&!state(hwnd).fusion.log_entries.iter().any(|row|Some(row.id)==evicted_id)&&state(hwnd).fusion.log_selected.is_none()&&!state(hwnd).fusion.action_enabled(fusion_view::Action::LogCopy)&&state(hwnd).fusion.log_notice.contains("500"));
    state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;
    let app=state(hwnd);app.cfg=initial;app.saved_cfg=app.cfg.clone();fs::write(crate::cfg::cfg_path(),initial_bytes).map_err(|e|e.to_string())?;
    if std::env::var_os("SRUN_TRAY_CHECK").is_some(){check_shell_registration(hwnd,dir)?;}
    if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}
    std::env::set_var("SRUN_TEST_PICK",&asset_source);enter_panel(hwnd);state(hwnd).pstate.page=4;panel_click(hwnd,pv::Field::KeepAlive);state(hwnd).pstate.page=2;
    panel_click(hwnd,pv::Field::BgBtn);panel_click(hwnd,pv::Field::IconBtn);panel_click(hwnd,pv::Field::Save);
    check!("saving the close policy commits it before the reload process starts",pv::checked(&state(hwnd).saved_cfg,pv::Field::KeepAlive)&&pv::checked(&crate::cfg::load_cfg_result()?,pv::Field::KeepAlive));
    let saved=state(hwnd).saved_cfg.appearance.clone();
    panel_click(hwnd,pv::Field::BgBtn);panel_click(hwnd,pv::Field::IconBtn);let drafts=state(hwnd).cfg.appearance.clone();
    std::env::remove_var("SRUN_TEST_PICK");destroy_app(hwnd);
    check!("actual window destruction removes unsaved images and preserves committed images",IsWindow(hwnd)==0&&!Path::new(&drafts.bg_image).exists()&&!Path::new(&drafts.icon).exists()&&Path::new(&saved.bg_image).is_file()&&Path::new(&saved.icon).is_file());
    fs::write(format!("{dir}/asset-shutdown.json"),serde_json::to_vec_pretty(&serde_json::json!({"background":saved.bg_image,"icon":saved.icon,"draftsRemoved":true,"sourceUnchanged":fs::read(&asset_source).unwrap()==source_bytes})).unwrap()).map_err(|e|e.to_string())?;
    fs::write(format!("{dir}/checks.json"),serde_json::to_vec_pretty(&checks).unwrap()).map_err(|e|e.to_string())?;
    Ok(())
}

unsafe fn chart_click(hwnd:HWND,action:fusion_view::Action){
    state(hwnd).fusion.focus_action(action,true);fusion_actions::reveal_current(state(hwnd));
    let r=fusion_view::visible_action_rect(fusion_actions::view_for_app(state(hwnd)),&state(hwnd).fusion,action).unwrap();click(hwnd,r);
}
unsafe fn check_combo_chart(hwnd:HWND,dir:&str)->Result<(),String>{
    use fusion_view::{Action as A,Choice as C,Page};
    let foreground=GetForegroundWindow();let mut checks=Vec::new();let mut foreground_trace=Vec::new();
    let mut lifecycle=Vec::new();
    macro_rules! check{($name:expr,$condition:expr)=>{{let pass=$condition;foreground_trace.push(GetForegroundWindow()as usize);checks.push(serde_json::json!({"name":$name,"pass":pass}));}}}
    let original=state(hwnd).cfg.clone();let now=crate::hourly::current_hour();
    if std::env::var_os("SRUN_CHART_RELOAD").is_some(){
        check!("new process starts at realtime while restoring committed layers and speed metric",!state(hwnd).fusion.chart.hourly&&!state(hwnd).fusion.chart.minutes&&state(hwnd).fusion.chart.layers==7&&state(hwnd).fusion.chart.metric==2&&state(hwnd).cfg.chart.layers==state(hwnd).fusion.chart.layers&&state(hwnd).cfg.chart.metric==state(hwnd).fusion.chart.metric);
        check!("new process loads all three bounded hourly routes",state(hwnd).fusion.history_error.is_empty()&&state(hwnd).fusion.hourly.routes.iter().all(|route|route.len()==24));
    }else{
        let physical=fusion_actions::physical_snapshot().lock().unwrap().clone();
        let p=&mut state(hwnd).sessions[0];p.connected=true;p.last_sample=10;p.stats.used_rx=200;p.stats.used_tx=20;p.connected_at=Some(std::time::Instant::now());p.stats.ipv4="192.0.2.8".into();
        *fusion_actions::physical_snapshot().lock().unwrap()=fusion_view::PhysicalSnapshot{sample_id:10,ssid:"合成采样网络".into(),sample:crate::netstat::Sample{iface_id:"synthetic-wifi".into(),ipv4:"192.0.2.2".into(),rx:100,tx:10,..Default::default()}};
        state(hwnd).fusion.vpn=fusion_view::VpnState::Connected{address:"10.0.0.2".into(),proxy:String::new(),pac:String::new(),policy_limited:false};state(hwnd).fusion.connected_at=Some(std::time::Instant::now());state(hwnd).fusion.rx=Some(400);state(hwnd).fusion.tx=Some(40);state(hwnd).fusion.vpn_sample_id=10;
        fusion_actions::refresh(state(hwnd));std::thread::sleep(std::time::Duration::from_millis(10));
        {let mut wifi=fusion_actions::physical_snapshot().lock().unwrap();wifi.sample_id+=1;wifi.sample.rx+=1000;wifi.sample.tx+=100;}
        state(hwnd).sessions[0].last_sample+=1;state(hwnd).sessions[0].stats.used_rx+=2000;state(hwnd).sessions[0].stats.used_tx+=200;
        state(hwnd).fusion.rx=Some(4400);state(hwnd).fusion.tx=Some(440);state(hwnd).fusion.vpn_sample_id+=1;fusion_actions::refresh(state(hwnd));fusion_actions::refresh(state(hwnd));
        let totals:Vec<_>=(0..3).map(|i|state(hwnd).fusion.hourly.bucket(i,now).map(|b|(b.received,b.sent))).collect();
        check!("production refresh records independent Wi-Fi wired and VPN counters once",totals==vec![Some((1000,100)),Some((2000,200)),Some((4000,400))]);
        *fusion_actions::physical_snapshot().lock().unwrap()=physical;state(hwnd).sessions[0].connected=false;state(hwnd).sessions[0].connected_at=None;state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;state(hwnd).fusion.end_vpn_session();
        let mut ledger=crate::hourly::Ledger::default();let t=std::time::Instant::now();
        for i in 0..24{for route in 0..3{let hour=now-23+i;let bytes=(512+i*192+route as u64*128)*1024;let source=crate::traffic::Source::Vpn(Some(t));
            ledger.observe(route,hour,t,Some(source.clone()),i*3,(Some(0),Some(0)));
            ledger.observe(route,hour,t+std::time::Duration::from_secs(2),Some(source.clone()),i*3+1,(Some(bytes),Some(bytes/4)));
            ledger.observe(route,hour,t+std::time::Duration::from_secs(4),Some(source),i*3+2,(Some(bytes+bytes/3),Some(bytes/4+bytes/10)));
        }}
        ledger.now_minute=crate::hourly::current_seconds()/60;
        let fixture_first_minute=ledger.now_minute-59;
        for route in 0..3{ledger.minutes[route]=(0..60).map(|i|{let mut b=ledger.routes[route].last().unwrap().clone();b.hour=fixture_first_minute+i;b.received=(i+8)*1024;b.sent=(i+4)*256;b.observed_us=60_000_000;b.peak_rx=Some(b.received as f64/20.0);b.peak_tx=Some(b.sent as f64/20.0);b.direct=Some(crate::hourly::Direct{received:b.received/2,sent:b.sent/2,peak_rx:Some(b.received as f64/40.0),peak_tx:Some(b.sent as f64/40.0)});b}).collect();}
        // Commands refresh the rolling clock. A still-unobserved new minute must leave a gap.
        let minutes_preserved=|ledger:&crate::hourly::Ledger|{
            let retained=ledger.now_minute.saturating_sub(59)..=ledger.now_minute;
            let expected=(0..60)
                .filter(|i|retained.contains(&(fixture_first_minute+i)))
                .map(|i|(fixture_first_minute+i,(i+8)*1024,(i+4)*256));
            ledger.minutes.iter().all(|route|route.iter()
                .map(|bucket|(bucket.hour,bucket.received,bucket.sent))
                .eq(expected.clone()))
        };
        state(hwnd).fusion.hourly=ledger;
        fusion_actions::navigate(hwnd,Page::Monitor);state(hwnd).fusion.scope=0;
        chart_click(hwnd,A::ChartPeriod);key(hwnd,0x24,false,false);key(hwnd,0x0d,false,false);
        check!("the hourly period is selected through the chart control",state(hwnd).fusion.chart.hourly&&!state(hwnd).fusion.chart.minutes);
        for metric in 0..3{chart_click(hwnd,A::ChartMetric);key(hwnd,0x24,false,false);for _ in 0..metric{key(hwnd,0x28,false,false);}key(hwnd,0x0d,false,false);
            check!(format!("metric {metric} is applied and atomically persisted through WndProc"),state(hwnd).fusion.chart.metric==metric&&crate::cfg::load_cfg_result()?.chart==state(hwnd).fusion.chart);
            resize_dip(hwnd,840.0,840.0,state(hwnd).dpi);state(hwnd).fusion.page_scroll[2]=0;shot(hwnd,dir,&format!("chart-metric-{metric}"))?;
        }
        for mask in 0u8..8{for (bit,action)in [(1,A::ChartFlow),(2,A::ChartDown),(4,A::ChartUp)]{if state(hwnd).fusion.chart.layers&bit!=mask&bit{chart_click(hwnd,action);}}
            check!(format!("layer combination {mask} updates all three independent toggles"),state(hwnd).fusion.chart.layers==mask&&crate::cfg::load_cfg_result()?.chart.layers==mask);
            if mask==0{shot(hwnd,dir,"chart-layers-off")?;}
        }
        chart_click(hwnd,A::ChartPlot);key(hwnd,0x24,false,false);let first=state(hwnd).fusion.hour_pin;key(hwnd,0x27,false,false);let next=state(hwnd).fusion.hour_pin;key(hwnd,0x23,false,false);
        check!("hour chart supports Home Right and End without changing data",first==Some(now-23)&&next==Some(now-22)&&state(hwnd).fusion.hour_pin==Some(now));
        key(hwnd,0x1b,false,false);check!("Escape clears a pinned hour and keeps the chart focused",state(hwnd).fusion.hour_pin.is_none()&&state(hwnd).fusion.tab_focus==Some(A::ChartPlot));
        let view=fusion_actions::view_for_app(state(hwnd));let plot=view.project(crate::chart_view::geometry(&fusion_view::layout(view.w,view.canvas_h)).plot);let scale=state(hwnd).dpi;let px=((plot.x+plot.w/24/2)as f32*scale).round()as isize;let py=((plot.y+plot.h/2)as f32*scale).round()as isize;
        wndproc(hwnd,WM_MOUSEMOVE,0,((py&0xffff)<<16)|(px&0xffff));check!("pointer movement selects the actual first hour",state(hwnd).fusion.hour_hover==Some(now-23));wndproc(hwnd,WM_MOUSELEAVE,0,0);
        check!("an unpinned hover is cleared on mouse leave",state(hwnd).fusion.hour_hover.is_none());
        chart_click(hwnd,A::ChartPlot);let pinned=state(hwnd).fusion.hour_pin;wndproc(hwnd,WM_MOUSELEAVE,0,0);check!("mouse leave clears hover and preserves the clicked hour",state(hwnd).fusion.hour_hover.is_none()&&state(hwnd).fusion.hour_pin==pinned);
        chart_click(hwnd,A::IncludeVpn);check!("include-VPN checkbox is saved independently of retained minute/hour data",state(hwnd).fusion.chart.include_vpn&&crate::cfg::load_cfg_result()?.chart.include_vpn&&minutes_preserved(&state(hwnd).fusion.hourly));
        chart_click(hwnd,A::IncludeVpn);check!("default excluded-VPN statistics can be restored without dropping history",!state(hwnd).fusion.chart.include_vpn&&!crate::cfg::load_cfg_result()?.chart.include_vpn&&state(hwnd).fusion.hourly.routes[0].len()==24);
        chart_click(hwnd,A::ChartPeriod);key(hwnd,0x23,false,false);key(hwnd,0x0d,false,false);
        check!("minute flow view uses all collected buckets still in the displayed window",state(hwnd).fusion.chart.minutes&&state(hwnd).fusion.chart.aggregated()&&minutes_preserved(&state(hwnd).fusion.hourly)&&state(hwnd).fusion.focus_order().contains(&A::ChartFlow));
        chart_click(hwnd,A::ChartPlot);key(hwnd,0x24,false,false);let first_minute=state(hwnd).fusion.hour_pin;key(hwnd,0x23,false,false);
        check!("minute plot supports the full sixty-minute keyboard range",first_minute==Some(state(hwnd).fusion.hourly.now_minute-59)&&state(hwnd).fusion.hour_pin==Some(state(hwnd).fusion.hourly.now_minute));
        key(hwnd,0x1b,false,false);state(hwnd).fusion.page_scroll[2]=0;shot(hwnd,dir,"chart-minutes")?;
        chart_click(hwnd,A::ChartPeriod);key(hwnd,0x24,false,false);key(hwnd,0x28,false,false);key(hwnd,0x0d,false,false);
        check!("live mode preserves hourly preferences and excludes disabled hourly controls from Tab",!state(hwnd).fusion.chart.aggregated()&&state(hwnd).fusion.chart.metric==2&&state(hwnd).fusion.chart.layers==7&&![A::ChartMetric,A::ChartFlow,A::ChartPlot].iter().any(|a|state(hwnd).fusion.focus_order().contains(a)));
        state(hwnd).fusion.trend=(0..60).map(|i|if (24..29).contains(&i){(None,None)}else{(Some((32+i*8)as f64*1024.0),Some((24+i)as f64*1024.0))}).collect::<Vec<_>>().into();resize_dip(hwnd,840.0,840.0,state(hwnd).dpi);state(hwnd).fusion.page_scroll[2]=0;shot(hwnd,dir,"chart-live-gap")?;
        chart_click(hwnd,A::ChartPeriod);key(hwnd,0x24,false,false);key(hwnd,0x0d,false,false);
        let config=crate::cfg::cfg_path();let bytes=fs::read(&config).map_err(|e|e.to_string())?;let preferences=state(hwnd).fusion.chart;fs::write(&config,b"{broken").map_err(|e|e.to_string())?;chart_click(hwnd,A::ChartDown);
        check!("failed preference save rolls back the chart and preserves a corrupt original",state(hwnd).fusion.chart==preferences&&state(hwnd).cfg.chart==preferences&&state(hwnd).saved_cfg.chart==preferences&&!state(hwnd).fusion.chart_notice.is_empty()&&fs::read(&config).unwrap()==b"{broken");
        shot(hwnd,dir,"chart-preference-save-failed")?;fs::write(&config,bytes).map_err(|e|e.to_string())?;state(hwnd).fusion.chart_notice.clear();
        let history=state(hwnd).hourly_path.clone();fs::write(&history,b"{broken").map_err(|e|e.to_string())?;fusion_actions::flush_hourly(state(hwnd),true);
        check!("history write errors stay visible and preserve the damaged file",!state(hwnd).fusion.history_error.is_empty()&&fs::read(&history).unwrap()==b"{broken");shot(hwnd,dir,"chart-history-save-failed")?;
        fs::remove_file(&history).map_err(|e|e.to_string())?;fusion_actions::flush_hourly(state(hwnd),true);
        check!("history resumes atomically after the file issue is resolved",state(hwnd).fusion.history_error.is_empty()&&crate::hourly::Ledger::load(&history)?.routes.iter().all(|r|r.len()==24)&&!history.with_extension("json.tmp").exists());
        let full=state(hwnd).fusion.hourly.routes[0].clone();state(hwnd).fusion.hourly.routes[0].retain(|b|b.hour<now-14||b.hour>now-11);state(hwnd).fusion.hour_pin=Some(now-12);state(hwnd).fusion.page_scroll[2]=0;shot(hwnd,dir,"chart-missing-hours")?;state(hwnd).fusion.hourly.routes[0]=full;
        for(width,height,scale)in[(560,480,1.0),(640,640,1.25),(840,640,1.5),(960,1120,2.0)]{
            state(hwnd).dpi=scale;resize_dip(hwnd,width as f32,height as f32,scale);state(hwnd).fusion.page_scroll[2]=0;
            let order=state(hwnd).fusion.focus_order();let mut visible=true;for action in order{state(hwnd).fusion.focus_action(action,true);fusion_actions::reveal_current(state(hwnd));let view=fusion_actions::view_for_app(state(hwnd));
                let r=fusion_view::visible_action_rect(view,&state(hwnd).fusion,action).unwrap();let body=view.body();visible&=(!crate::viewport::content_action(Page::Monitor,action)||r.y>=body.y&&r.y+r.h<=body.y+body.h)&&fusion_view::hit_view(view,&state(hwnd).fusion,r.x+r.w/2,r.y+r.h/2)==Some(action);
            }check!(format!("chart and retained controls remain visible and hit accurately at {width}x{height} {}percent",(scale*100.0)as i32),visible);
            chart_click(hwnd,A::ChartMetric);key(hwnd,0x23,false,false);let view=fusion_actions::view_for_app(state(hwnd));let menu=fusion_view::visible_choice_rect(view,C::ChartMetric);check!(format!("speed popup remains inside the viewport at {width} DIP"),menu.y>=view.body().y&&menu.y+menu.h<=view.body().y+view.body().h);key(hwnd,0x1b,false,false);
            state(hwnd).fusion.focus_action(A::ChartPlot,true);fusion_actions::reveal_current(state(hwnd));shot(hwnd,dir,&format!("chart-{width}x{height}@{}",(scale*100.0)as i32))?;
        }
        state(hwnd).dpi=1.0;state(hwnd).fusion.page_scroll[2]=0;
        for width in [159,320]{SetWindowPos(hwnd,std::ptr::null_mut(),0,0,width,480,SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE);shot(hwnd,dir,&format!("chart-transient-{width}"))?;check!(format!("a transient {width}-DIP client can paint without invalid chart bounds"),IsWindow(hwnd)!=0);}
        resize_dip(hwnd,840.0,840.0,1.0);
        let buckets=state(hwnd).fusion.hourly.routes.each_ref().map(Vec::len);
        for (phase,mode,expect_iconic) in [("minimized",SW_SHOWMINNOACTIVE,true),("restored",SW_SHOWNOACTIVATE,false)]{
            ShowWindow(hwnd,mode);
            let foreground_after_show=GetForegroundWindow();
            wndproc(hwnd,WM_PAINT,0,0);
            let foreground_after_paint=GetForegroundWindow();
            let iconic=IsIconic(hwnd)!=0;
            let counts=state(hwnd).fusion.hourly.routes.each_ref().map(Vec::len);
            let focused=foreground_after_show==hwnd||foreground_after_paint==hwnd;
            lifecycle.push(serde_json::json!({"phase":phase,"iconic":iconic,"counts":counts,
                "foregroundAfterShow":foreground_after_show as usize,"foregroundAfterPaint":foreground_after_paint as usize}));
            check!(format!("{phase} monitor has the expected window state, preserves history and stays out of the foreground"),iconic==expect_iconic&&counts==buckets&&!focused);
        }
        let saved_history=std::mem::take(&mut state(hwnd).fusion.hourly);state(hwnd).dpi=1.0;resize_dip(hwnd,840.0,840.0,1.0);state(hwnd).fusion.page_scroll[2]=0;shot(hwnd,dir,"chart-empty-history")?;state(hwnd).fusion.hourly=saved_history;
        let mut unchanged=state(hwnd).cfg.clone();unchanged.chart=original.chart;check!("chart changes preserve all credentials connection settings and unrelated configuration",unchanged==original);
        fusion_actions::flush_hourly(state(hwnd),true);
    }
    check!("chart checks never target the foreground",foreground!=hwnd&&GetForegroundWindow()!=hwnd&&foreground_trace.iter().all(|value|*value!=hwnd as usize));
    let passed=checks.iter().all(|row|row["pass"]==true);
    fs::write(format!("{dir}/chart-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"checks":checks,"foregroundBefore":foreground as usize,"foregroundAfter":GetForegroundWindow()as usize,"foregroundUnchanged":foreground==GetForegroundWindow(),"foregroundTrace":foreground_trace,"windowLifecycle":lifecycle,"ownedHwnd":hwnd as usize,"scope":"Isolated synthetic hourly counters, production refresh, WndProc, config/cache writes and D2D paint; no authentication, physical input or system network writes"})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Hourly chart contract failed".into())}
}
unsafe fn check_state_publication(hwnd:HWND,dir:&str)->Result<(),String>{
    let foreground=GetForegroundWindow();let initial=state(hwnd).cfg.clone();let bytes=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
    let mode=state(hwnd).active_mode;let sessions=std::mem::replace(&mut state(hwnd).sessions,[SessionState::new(),SessionState::new()]);let fusion=std::mem::take(&mut state(hwnd).fusion);let mut checks=Vec::new();
    state(hwnd).sessions[0].connected=true;state(hwnd).sessions[0].status="已连接".into();
    fusion_actions::navigate(hwnd,fusion_view::Page::Monitor);
    checks.push(serde_json::json!({"name":"navigation publishes the current session before its first paint without TIMER_STAT","pass":state(hwnd).fusion.lines[0].online&&state(hwnd).fusion.campus_authenticated}));shot(hwnd,dir,"state-navigation")?;
    for selected in [Mode::Pppoe,Mode::Dhcp]{
        state(hwnd).sessions=[SessionState::new(),SessionState::new()];state(hwnd).fusion=fusion_view::FusionUi::default();state(hwnd).fusion.wifi.ssid="合成校园无线".into();
        let index=selected.index();let seq=500+index as u64;state(hwnd).sessions[index].op_seq=seq;state(hwnd).sessions[index].busy=true;state(hwnd).sessions[index].status="正在连接…".into();fusion_actions::refresh(state(hwnd));
        post_event(hwnd,PendingEvent::Network{mode:selected,event:Box::new(PendingEvent::Connect{seq,ok:true,msg:"已连接".into()})});wndproc(hwnd,WM_APP_STATUS,0,0);
        let online=state(hwnd).fusion.lines[index].state=="校园网已认证"&&state(hwnd).fusion.campus_authenticated&&state(hwnd).fusion.campus_path()==if state(hwnd).fusion.environment.direct(){"已连接校园内网"}else{"当前未连接校园内网"};
        checks.push(serde_json::json!({"name":format!("{} success updates shared monitor and footer before the next timer",selected.as_str()),"pass":online}));shot(hwnd,dir,&format!("state-{}-online",selected.as_str()))?;
        post_event(hwnd,PendingEvent::Network{mode:selected,event:Box::new(PendingEvent::Disconnect{seq:seq-1,ok:true,auth_ok:true,wifi_ok:true,msg:"stale".into()})});wndproc(hwnd,WM_APP_STATUS,0,0);
        checks.push(serde_json::json!({"name":format!("{} late event cannot clear the current connection",selected.as_str()),"pass":state(hwnd).sessions[index].connected&&state(hwnd).fusion.lines[index].state=="校园网已认证"}));
        post_event(hwnd,PendingEvent::Network{mode:selected,event:Box::new(PendingEvent::Disconnect{seq,ok:true,auth_ok:true,wifi_ok:true,msg:"已断开".into()})});wndproc(hwnd,WM_APP_STATUS,0,0);
        checks.push(serde_json::json!({"name":format!("{} disconnect clears shared authentication immediately",selected.as_str()),"pass":!state(hwnd).sessions[index].connected&&!state(hwnd).fusion.campus_authenticated&&state(hwnd).fusion.lines[index].state==if selected==Mode::Dhcp{"Wi-Fi 已连接"}else{"已断开"}}));shot(hwnd,dir,&format!("state-{}-offline",selected.as_str()))?;
    }
    state(hwnd).sessions=[SessionState::new(),SessionState::new()];
    let client=state(hwnd).vpn_client.take();state(hwnd).vpn_client=Some(crate::vpn_client::Client::spawn().map_err(|e|e.to_string())?);
    let ui_test=std::env::var_os("SRUN_UI_TEST");std::env::set_var("SRUN_UI_TEST","1");
    state(hwnd).fusion.vpn=fusion_view::VpnState::Failed{message:"本机网络已恢复，学校注销未确认".into(),cleanup_pending:true};
    TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);request_exit(hwnd,false);
    checks.push(serde_json::json!({"name":"disconnect-all and exit is not held by a remote-only logout warning","pass":TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)&&!state(hwnd).exit_all}));
    state(hwnd).exit_all=true;state(hwnd).vpn_stop_after_disconnect=true;TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);wndproc(hwnd,WM_TIMER,TIMER_STAT,0);
    checks.push(serde_json::json!({"name":"a completed local cleanup resumes the pending exit even when the remote warning remains","pass":TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)&&!state(hwnd).vpn_stop_after_disconnect&&!state(hwnd).exit_all}));
    state(hwnd).vpn_recovery_pending=true;TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);request_exit(hwnd,false);wndproc(hwnd,WM_TIMER,TIMER_STAT,0);
    checks.push(serde_json::json!({"name":"exit waits for a local proxy-recovery job still in progress","pass":!TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)&&state(hwnd).vpn_stop_after_disconnect}));
    post_event(hwnd,PendingEvent::ProxyRecovery{result:Ok(false)});wndproc(hwnd,WM_APP_STATUS,0,0);wndproc(hwnd,WM_TIMER,TIMER_STAT,0);
    checks.push(serde_json::json!({"name":"the local recovery completion lets the pending exit finish","pass":TEST_EXIT_DESTROY_REQUESTED.load(Ordering::SeqCst)&&!state(hwnd).vpn_recovery_pending&&!state(hwnd).exit_all}));
    TEST_EXIT_DESTROY_REQUESTED.store(false,Ordering::SeqCst);state(hwnd).vpn_client=client;
    match ui_test{Some(value)=>std::env::set_var("SRUN_UI_TEST",value),None=>std::env::remove_var("SRUN_UI_TEST")}
    let ethernet=std::mem::take(&mut *fusion_actions::wired_snapshot().lock().unwrap());
    let environment=std::mem::take(&mut *crate::campus_env::snapshot().lock().unwrap());
    state(hwnd).sessions=[SessionState::new(),SessionState::new()];state(hwnd).fusion=Default::default();
    *fusion_actions::wired_snapshot().lock().unwrap()=fusion_view::PhysicalSnapshot{sample_id:100,ssid:"合成路由器接入".into(),sample:crate::netstat::Sample{iface_id:"synthetic-ethernet".into(),ipv4:"192.0.2.5".into(),ipv6:"2001:db8::5".into(),rx:1000,tx:100,..Default::default()}};
    *crate::campus_env::snapshot().lock().unwrap()=crate::campus_env::Snapshot{key:"synthetic-router".into(),status:crate::connectivity::Status::Reachable,source:Some("192.0.2.5".parse().unwrap()),checked:Some(std::time::Instant::now()),checking:false};
    fusion_actions::refresh(state(hwnd));
    checks.push(serde_json::json!({"name":"cached routed-campus access is visible without claiming this client owns the router authentication","pass":state(hwnd).fusion.environment.direct()&&state(hwnd).fusion.lines[0].online&&state(hwnd).fusion.lines[0].state=="上游校园网可用"&&!state(hwnd).sessions[0].connected&&!state(hwnd).sessions[0].session_active&&!state(hwnd).fusion.campus_authenticated}));
    let old_operation=state(hwnd).vpn_client.as_ref().map(|c|c.operation());fusion_actions::start_vpn(hwnd);
    checks.push(serde_json::json!({"name":"offline VPN start cannot issue a fresh probe or login even with a cached reachable-campus result","pass":state(hwnd).fusion.message.contains("离线自检")&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==old_operation&&!state(hwnd).fusion.campus_authenticated&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);shot(hwnd,dir,"state-router-campus-vpn-advice")?;
    *crate::campus_env::snapshot().lock().unwrap()=Default::default();fusion_actions::refresh(state(hwnd));state(hwnd).fusion.username.clear();state(hwnd).fusion.password.clear();fusion_actions::start_vpn(hwnd);
    checks.push(serde_json::json!({"name":"an unconfirmed router address stays unconfirmed and offline VPN start cannot write credentials","pass":!state(hwnd).fusion.environment.direct()&&state(hwnd).fusion.message.contains("离线自检")&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==old_operation&&!state(hwnd).fusion.campus_authenticated&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    *crate::campus_env::snapshot().lock().unwrap()=crate::campus_env::Snapshot{key:"synthetic-router-checking".into(),checking:true,..Default::default()};
    fusion_actions::refresh(state(hwnd));let old_operation=state(hwnd).vpn_client.as_ref().map(|c|c.operation());fusion_actions::start_vpn(hwnd);
    checks.push(serde_json::json!({"name":"offline VPN start preserves a checking cache without launching a fresh probe or login","pass":state(hwnd).fusion.environment.should_wait_for_vpn()&&state(hwnd).fusion.message.contains("离线自检")&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==old_operation&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);shot(hwnd,dir,"state-campus-environment-checking")?;
    let adapters=std::mem::replace(&mut snap_for(Mode::Dhcp).lock().unwrap().adapters,vec![crate::netstat::Adapter{name:"合成路由器接入".into(),guid:"synthetic-ethernet".into(),ipv4:"192.0.2.5".into(),is_wlan:false,ssid:None}]);
    let auto_pending=state(hwnd).vpn_auto_pending;let source_iface=state(hwnd).cfg.vpn.source_iface.clone();state(hwnd).cfg.vpn.source_iface="auto".into();state(hwnd).fusion.username="synthetic-auto-user".into();state(hwnd).fusion.password="synthetic-only".into();state(hwnd).vpn_auto_pending=true;
    fusion_actions::poll_vpn(hwnd);
    checks.push(serde_json::json!({"name":"automatic VPN reaches the offline guard once a synthetic source is ready without issuing requests","pass":!state(hwnd).vpn_auto_pending&&state(hwnd).fusion.message.contains("离线自检")&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==old_operation&&!state(hwnd).fusion.campus_authenticated&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    *crate::campus_env::snapshot().lock().unwrap()=crate::campus_env::Snapshot{key:"synthetic-router-checking".into(),status:crate::connectivity::Status::Reachable,source:Some("192.0.2.5".parse().unwrap()),checked:Some(std::time::Instant::now()),checking:false};
    fusion_actions::refresh(state(hwnd));fusion_actions::poll_vpn(hwnd);
    checks.push(serde_json::json!({"name":"a later cached-campus change alone cannot start an offline VPN probe or login","pass":!state(hwnd).vpn_auto_pending&&state(hwnd).fusion.environment.direct()&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==old_operation&&!state(hwnd).fusion.campus_authenticated&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    *crate::campus_env::snapshot().lock().unwrap()=crate::campus_env::Snapshot{key:"synthetic-router-checking".into(),checking:true,..Default::default()};
    state(hwnd).vpn_auto_pending=true;fusion_actions::poll_vpn(hwnd);fusion_actions::disconnect_vpn(hwnd);
    *crate::campus_env::snapshot().lock().unwrap()=Default::default();fusion_actions::poll_vpn(hwnd);
    checks.push(serde_json::json!({"name":"offline cancellation clears automatic intent and later cache changes cannot restart a VPN request","pass":!state(hwnd).vpn_auto_pending&&state(hwnd).vpn_preflight.is_none()&&state(hwnd).vpn_client.as_ref().map(|c|c.operation())==old_operation&&!state(hwnd).fusion.campus_authenticated&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    snap_for(Mode::Dhcp).lock().unwrap().adapters=adapters;state(hwnd).cfg.vpn.source_iface=source_iface;state(hwnd).vpn_auto_pending=auto_pending;state(hwnd).fusion.username.clear();state(hwnd).fusion.password.clear();fusion_actions::refresh(state(hwnd));
    state(hwnd).fusion.source_network="合成手机热点".into();state(hwnd).fusion.source_ipv4="192.0.2.5".into();state(hwnd).fusion.source_ipv6="2001:db8:1234:5678:abcd:1234:5678:90ab".into();state(hwnd).fusion.vpn=fusion_view::VpnState::Connecting("正在进行身份认证".into());state(hwnd).fusion.vpn_started=Some(std::time::Instant::now());shot(hwnd,dir,"state-vpn-connecting-details")?;state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;
    state(hwnd).fusion.vpn=fusion_view::VpnState::Failed{message:"合成连接中断".into(),cleanup_pending:false};state(hwnd).fusion.reconnect_secs=Some(3);state(hwnd).fusion.message="VPN 连接中断，3 秒后重连；可取消自动重连".into();resize_dip(hwnd,840.0,620.0,state(hwnd).dpi);shot(hwnd,dir,"state-vpn-reconnect-details")?;state(hwnd).fusion.reconnect_secs=None;state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;
    let layout=layout_for(hwnd);click(hwnd,layout.nav[3]);checks.push(serde_json::json!({"name":"the fourth top tab opens logs","pass":state(hwnd).fusion.page==fusion_view::Page::Logs}));let layout=layout_for(hwnd);click(hwnd,layout.nav[4]);
    checks.push(serde_json::json!({"name":"the fifth top tab opens settings","pass":state(hwnd).in_panel}));
    state(hwnd).cfg.app.title="uncommitted navigation guard".into();let layout=layout_for(hwnd);let before_prompt=TEST_SETTINGS_PROMPTS.load(Ordering::Relaxed);click(hwnd,layout.nav[0]);checks.push(serde_json::json!({"name":"leaving settings through the top bar offers confirmation and preserves the draft when cancelled","pass":state(hwnd).in_panel&&state(hwnd).cfg.app.title=="uncommitted navigation guard"&&TEST_SETTINGS_PROMPTS.load(Ordering::Relaxed)==before_prompt+1}));
    state(hwnd).cfg=initial.clone();exit_panel(hwnd);let layout=layout_for(hwnd);click(hwnd,layout.nav[0]);checks.push(serde_json::json!({"name":"a cancelled settings draft returns through the common top bar without a config write","pass":!state(hwnd).in_panel&&state(hwnd).fusion.page==fusion_view::Page::Campus&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes}));
    *fusion_actions::wired_snapshot().lock().unwrap()=ethernet;*crate::campus_env::snapshot().lock().unwrap()=environment;
    state(hwnd).sessions=sessions;state(hwnd).fusion=fusion;state(hwnd).active_mode=mode;sync_login_stats(state(hwnd));
    checks.push(serde_json::json!({"name":"state publication preserves configuration and foreground","pass":state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes&&GetForegroundWindow()==foreground,"configUnchanged":state(hwnd).cfg==initial,"fileUnchanged":fs::read(crate::cfg::cfg_path()).unwrap()==bytes,"foregroundBefore":foreground as usize,"foregroundAfter":GetForegroundWindow()as usize,"ownedHwnd":hwnd as usize}));
    let passed=checks.iter().all(|row|row["pass"]==true);fs::write(format!("{dir}/state-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"checks":checks,"scope":"Isolated navigation, queued WndProc events, synthetic cached-campus states and SRUN_TEST_MODE request guards. No fresh campus reachability probe, VPN authentication, OTP or system network writes; production preflight and late-result behavior remain unverified."})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Shared connection state waits for an unrelated timer".into())}
}
unsafe fn check_connected_addresses(hwnd:HWND,dir:&str)->Result<(),String>{
    let foreground=GetForegroundWindow();let initial=state(hwnd).cfg.clone();let bytes=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
    let dpi=state(hwnd).dpi;let mode=state(hwnd).active_mode;let sessions=std::mem::replace(&mut state(hwnd).sessions,[SessionState::new(),SessionState::new()]);
    let fusion=std::mem::take(&mut state(hwnd).fusion);let mut rows=Vec::new();let mut passed=true;
    let full="2001:0db8:aaaa:bbbb:cccc:dddd:eeee:ffff";
    for mode in [Mode::Pppoe,Mode::Dhcp]{for scale in [1.0f32,1.25,1.5,2.0]{for width in [560,640,960]{for height in [480,640]{
        state(hwnd).active_mode=mode;state(hwnd).cfg.app.mode=mode.as_str().into();state(hwnd).connected=true;state(hwnd).busy=false;state(hwnd).status="已连接".into();
        state(hwnd).stats=crate::session::TrafficStats{ipv4:"192.0.2.8".into(),ipv6:full.into(),up_secs:125,rx_bps:4096.0,tx_bps:256.0,..Default::default()};sync_login_stats(state(hwnd));
        state(hwnd).dpi=scale;state(hwnd).fusion=fusion_view::FusionUi::default();fusion_actions::navigate(hwnd,fusion_view::Page::Campus);resize_dip(hwnd,width as f32,height as f32,scale);
        let line=&mut state(hwnd).fusion.lines[mode.index()];line.online=true;line.state="已连接".into();line.address="192.0.2.8".into();
        if mode==Mode::Dhcp{state(hwnd).fusion.wifi.ssid="合成校园无线".into();}
        let l=login::layout(hwnd,scale);let size=16.0;let required=state(hwnd).gfx.as_mut().unwrap().measure("Segoe UI Variable Text",full,size,600);
        let (left,r)=crate::render_login::connected_columns(&l,required);
        let bound=r.x>=left.x+left.w+6&&r.x+r.w<=l.password.x+l.password.w&&r.y+r.h+4<=l.account.y+crate::render_login::CONNECTED_ROW_HEIGHT&&r.h==24;
        let mut metrics=Vec::new();let mut text_fits=true;
        for value in [full,"bbbb:bbbb:bbbb:bbbb:bbbb:bbbb:bbbb:bbbb","8888:8888:8888:8888:8888:8888:8888:8888","2409:8738:cfe:1200:c421:e199:1ff:6509","fe80::1234:5678:9abc:def0%15","—"]{
            let single=state(hwnd).gfx.as_mut().unwrap().measure("Segoe UI Variable Text",value,size,600);
            let (left,right)=crate::render_login::connected_columns(&l,single);
            let left_width=["255.255.255.255","9999天23时59分","999.9 MB/s"].into_iter().map(|text|state(hwnd).gfx.as_mut().unwrap().measure("Segoe UI Variable Text",text,size,600)).fold(0.0f32,f32::max);
            let fits=single<=right.w as f32&&left_width<=left.w as f32&&right.x>=left.x+left.w+6&&right.x+right.w<=l.password.x+l.password.w;text_fits&=fits;
            metrics.push(serde_json::json!({"text":value,"singleLineWidth":single,"leftTextWidth":left_width,"leftRect":[left.x,left.y,left.w,left.h],"rightRect":[right.x,right.y,right.w,right.h],"pass":fits}));
        }
        let count=fusion_actions::campus_targets(hwnd).len();let mut focus=true;
        for reverse in [false,true]{let mut seen=Vec::new();
            for _ in 0..count{
                key(hwnd,0x09,false,reverse);let app=state(hwnd);let action=app.fusion.tab_focus.unwrap();let view=fusion_actions::view_for_app(app);
                let r=fusion_actions::campus_targets(hwnd).into_iter().find(|(a,_)|*a==action).map(|(_,r)|if crate::viewport::content_action(fusion_view::Page::Campus,action){view.project(r)}else{r}).unwrap();
                let content=crate::viewport::content_action(fusion_view::Page::Campus,action);let body=view.body();let x=r.x+r.w/2;let y=r.y+r.h/2;
                let hit=if content{Some(fusion_view::Action::Campus(login::hit_at(&l,scale,(x as f32*scale)as i32,(view.canvas_y(y)as f32*scale)as i32,false,false,app.connected)))}else{fusion_view::hit_view(view,&app.fusion,x,y)};
                focus&=r.x>=0&&r.x+r.w<=view.w&&if content{r.y>=body.y&&r.y+r.h<=body.y+body.h}else{r.y>=0&&r.y+r.h<=view.h};
                focus&=hit==Some(action)&&app.login.focus==Focus::None;
                if !seen.contains(&action){seen.push(action);}
            }
            focus&=seen.len()==count&&seen.contains(&fusion_view::Action::Campus(Hit::Login));
        }
        let account=state(hwnd).login.account.clone();let password=state(hwnd).login.password.clone();chars(hwnd,"hidden-address-input");
        let hidden=state(hwnd).login.account==account&&state(hwnd).login.password==password;
        let okay=bound&&text_fits&&focus&&hidden;passed&=okay;rows.push(serde_json::json!({"mode":mode.as_str(),"scale":scale,"width":width,"height":height,"valueRect":[r.x,r.y,r.w,r.h],"size":size,"contentRight":l.password.x+l.password.w,"boundsAndFont":bound,"textMetrics":metrics,"focusAndDisconnectReachable":focus,"hiddenInputsUnchanged":hidden,"pass":okay}));
        if scale==1.25&&width==560&&height==480||scale==1.0&&width==640&&height==640{
            state(hwnd).fusion.tab_focus=None;state(hwnd).fusion.page_scroll[0]=0;shot(hwnd,dir,&format!("address-{}-{}x{}-top",mode.as_str(),width,height))?;
            state(hwnd).fusion.page_scroll[0]=fusion_actions::view_for_app(state(hwnd)).limit();shot(hwnd,dir,&format!("address-{}-{}x{}-bottom",mode.as_str(),width,height))?;
            if mode==Mode::Pppoe{
                state(hwnd).fusion.page_scroll[0]=0;state(hwnd).login.ipv6=if width==560{"bbbb:bbbb:bbbb:bbbb:bbbb:bbbb:bbbb:bbbb"}else{"2409:8738:cfe:1200:c421:e199:1ff:6509"}.into();
                shot(hwnd,dir,if width==560{"address-long39-560"}else{"address-reported-640"})?;
                state(hwnd).login.ipv6=full.into();
            }
        }
    }}}}
    state(hwnd).active_mode=mode;state(hwnd).sessions=sessions;state(hwnd).fusion=fusion;state(hwnd).dpi=dpi;state(hwnd).cfg.app.mode=initial.app.mode.clone();sync_login_stats(state(hwnd));
    let unchanged=state(hwnd).cfg==initial&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes;let quiet=GetForegroundWindow()==foreground;passed&=unchanged&&quiet;
    rows.push(serde_json::json!({"configurationUnchanged":unchanged,"foregroundUnchanged":quiet,"pass":unchanged&&quiet}));
    fs::write(format!("{dir}/address-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"rows":rows,"scope":"Synthetic connected PPPoE and DHCP through production D2D paint, layout, keyboard and hit testing; no authentication, physical input or system network writes"})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Connected address geometry, font or focus check failed".into())}
}
unsafe fn check_trend_sources(hwnd:HWND,dir:&str)->Result<(),String>{
    let foreground=GetForegroundWindow();let original=state(hwnd).cfg.clone();let bytes=fs::read(crate::cfg::cfg_path()).map_err(|e|e.to_string())?;
    let physical=fusion_actions::physical_snapshot().lock().unwrap().clone();let mut checks=Vec::new();
    fusion_actions::navigate(hwnd,fusion_view::Page::Monitor);state(hwnd).fusion.scope=0;state(hwnd).fusion.chart.hourly=false;state(hwnd).fusion.chart.include_vpn=true;
    *fusion_actions::physical_snapshot().lock().unwrap()=fusion_view::PhysicalSnapshot{sample_id:1,ssid:"合成网络甲".into(),sample:crate::netstat::Sample{iface_id:"synthetic-wifi".into(),ipv4:"192.0.2.2".into(),rx:100,tx:20,..Default::default()}};
    fusion_actions::refresh(state(hwnd));
    {let mut sample=fusion_actions::physical_snapshot().lock().unwrap();sample.sample_id+=1;sample.sample.rx+=10000;sample.sample.tx+=1000;}
    fusion_actions::refresh(state(hwnd));let learned=state(hwnd).fusion.trend.iter().any(|point|point.0.is_some_and(|value|value>0.0));
    {let mut sample=fusion_actions::physical_snapshot().lock().unwrap();sample.sample_id+=1;sample.ssid="合成网络乙".into();sample.sample.ipv4="198.51.100.2".into();sample.sample.rx=0;sample.sample.tx=0;}
    fusion_actions::refresh(state(hwnd));
    let reset=learned&&state(hwnd).fusion.trend.iter().all(|point|point.0.is_none()&&point.1.is_none());
    checks.push(serde_json::json!({"name":"changing Wi-Fi network cannot relabel old traffic as the new network","pass":reset,"oldFlowEstablished":learned,"after":state(hwnd).fusion.trend.iter().copied().collect::<Vec<_>>()}));shot(hwnd,dir,"trend-wifi-changed")?;
    state(hwnd).fusion.choose(fusion_view::Choice::Scope,1);
    let p=&mut state(hwnd).sessions[0];let saved=(p.connected,p.last_sample,p.stats.rx_bps,p.stats.tx_bps,p.stats.ipv4.clone());p.connected=true;p.last_sample=42;p.stats.rx_bps=4096.0;p.stats.tx_bps=256.0;p.stats.ipv4="192.0.2.8".into();
    fusion_actions::refresh(state(hwnd));let first=state(hwnd).fusion.trend.last().copied()==Some((Some(4096.0),Some(256.0)));
    state(hwnd).sessions[0].last_sample=43;state(hwnd).sessions[0].stats.rx_bps=8192.0;
    fusion_actions::refresh(state(hwnd));let second=state(hwnd).fusion.trend.last().copied()==Some((Some(8192.0),Some(256.0)));
    checks.push(serde_json::json!({"name":"wired traffic updates independently of a stalled Wi-Fi sampler","pass":first&&second,"firstSample":first,"secondSample":second}));shot(hwnd,dir,"trend-wired-independent")?;
    let before=state(hwnd).fusion.trend.len();let paused=std::time::Instant::now();std::thread::sleep(std::time::Duration::from_millis(2200));fusion_actions::refresh(state(hwnd));
    let gap=state(hwnd).fusion.trend.len()>=before+2&&state(hwnd).fusion.trend.iter().rev().take(2).all(|point|*point==(None,None));
    state(hwnd).sessions[0].last_sample=44;state(hwnd).sessions[0].stats.rx_bps=16384.0;fusion_actions::refresh(state(hwnd));
    let fresh=state(hwnd).fusion.trend.last().copied()==Some((Some(16384.0),Some(256.0)));
    checks.push(serde_json::json!({"name":"elapsed native refresh delay leaves a gap and a fresh sample resumes at now","pass":gap&&fresh,"elapsedMs":paused.elapsed().as_millis(),"samples":state(hwnd).fusion.trend.iter().copied().collect::<Vec<_>>()}));shot(hwnd,dir,"trend-gap-then-fresh")?;
    let p=&mut state(hwnd).sessions[0];p.connected=saved.0;p.last_sample=saved.1;p.stats.rx_bps=saved.2;p.stats.tx_bps=saved.3;p.stats.ipv4=saved.4;
    state(hwnd).fusion.choose(fusion_view::Choice::Scope,2);state(hwnd).fusion.vpn=fusion_view::VpnState::Connected{address:"10.0.0.2".into(),proxy:String::new(),pac:String::new(),policy_limited:false};state(hwnd).fusion.connected_at=Some(std::time::Instant::now());
    state(hwnd).fusion.vpn_sample_id=1;state(hwnd).fusion.rx_bps=Some(65536.0);state(hwnd).fusion.tx_bps=Some(1024.0);fusion_actions::refresh(state(hwnd));let first=state(hwnd).fusion.trend.last().copied()==Some((Some(65536.0),Some(1024.0)));
    state(hwnd).fusion.vpn_sample_id+=1;state(hwnd).fusion.rx_bps=Some(131072.0);fusion_actions::refresh(state(hwnd));let second=state(hwnd).fusion.trend.last().copied()==Some((Some(131072.0),Some(1024.0)));
    checks.push(serde_json::json!({"name":"VPN traffic follows its own sample revision independently of Wi-Fi","pass":first&&second}));
    state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;state(hwnd).fusion.end_vpn_session();checks.push(serde_json::json!({"name":"ending the selected VPN session clears its timed history","pass":state(hwnd).fusion.trend.is_empty()}));
    *fusion_actions::physical_snapshot().lock().unwrap()=physical;
    let quiet=GetForegroundWindow()==foreground;let unchanged=state(hwnd).cfg==original&&fs::read(crate::cfg::cfg_path()).unwrap()==bytes;
    checks.push(serde_json::json!({"name":"trend checks preserve configuration and foreground","pass":quiet&&unchanged}));
    let passed=checks.iter().all(|row|row["pass"]==true);
    fs::write(format!("{dir}/trend-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"checks":checks,"scope":"Production refresh and D2D paint with isolated synthetic adapter/session samples; no authentication or system network writes"})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Traffic history mixes sources or follows the wrong sampler".into())}
}
unsafe fn check_narrow_windows(hwnd:HWND,dir:&str)->Result<(),String>{
    let original=state(hwnd).cfg.clone();let dpi=state(hwnd).dpi;let mut rows=Vec::new();let mut passed=true;
    let mut footer_ui=fusion_view::FusionUi::default();footer_ui.lines[0].online=true;footer_ui.lines[0].state="校园内网可直达".into();footer_ui.wifi.ssid="合成超长无线网络名称不应挤占单行流量".into();footer_ui.wifi_at=Some(std::time::Instant::now());footer_ui.wifi_meter.received=1231453023109;footer_ui.wifi_meter.sent=2147483648;footer_ui.wifi_rx_bps=Some(134217728.0);footer_ui.wifi_tx_bps=Some(1048576.0);footer_ui.vpn=fusion_view::VpnState::Failed{message:"合成待清理".into(),cleanup_pending:true};
    for width in [560,640,840,960]{let l=fusion_view::layout(width,620);let g=state(hwnd).gfx.as_mut().unwrap();let row=fusion_view::footer_row(g,l.footer,&footer_ui);let mut rects:Vec<_>=row.statuses.iter().flatten().copied().collect();rects.extend(row.traffic.iter().map(|(r,_)|*r));
        let fits=rects.iter().all(|r|r.y==l.footer.y&&r.h==30&&r.x>=l.footer.x&&r.x+r.w<=l.footer.x+l.footer.w)&&rects.windows(2).all(|p|p[0].x+p[0].w+8<=p[1].x)&&row.traffic.iter().all(|(r,text)|g.measure("Segoe UI Variable Text",text,11.0,400)<=r.w as f32);
        let okay=fits&&row.statuses[0].is_some()&&row.statuses[1].is_some()&&(width!=560||row.statuses[2].is_none());passed&=okay;rows.push(serde_json::json!({"page":"single-row-footer","width":width,"vpnVisible":row.statuses[2].is_some(),"rects":rects.iter().map(|r|[r.x,r.y,r.w,r.h]).collect::<Vec<_>>(),"pass":okay}));
    }
    footer_ui.page=fusion_view::Page::Monitor;let saved_fusion=std::mem::replace(&mut state(hwnd).fusion,footer_ui);
    for width in [560,840]{resize_dip(hwnd,width as f32,620.0,dpi);shot(hwnd,dir,&format!("footer-populated-{width}"))?;}
    state(hwnd).fusion=saved_fusion;
    for(page,name)in[(fusion_view::Page::Logs,"logs"),(fusion_view::Page::Monitor,"monitor"),(fusion_view::Page::Vpn,"vpn"),(fusion_view::Page::Campus,"campus")]{
        fusion_actions::navigate(hwnd,page);
        let mut limits=windows_sys::Win32::UI::WindowsAndMessaging::MINMAXINFO::default();
        wndproc(hwnd,WM_GETMINMAXINFO,0,&mut limits as *mut _ as isize);
        resize_dip(hwnd,560.0,480.0,dpi);let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);
        let fits=limits.ptMinTrackSize.x<=(560.0*dpi).round()as i32&&rc.right<=(560.0*dpi).round()as i32+2;
        passed&=fits;rows.push(serde_json::json!({"page":name,"minimumWidthPx":limits.ptMinTrackSize.x,"requestedWidthDip":560,"actualWidthPx":rc.right,"dpi":dpi,"pass":fits}));
        shot(hwnd,dir,&format!("width-{name}"))?;
    }
    enter_panel(hwnd);let mut limits=windows_sys::Win32::UI::WindowsAndMessaging::MINMAXINFO::default();wndproc(hwnd,WM_GETMINMAXINFO,0,&mut limits as *mut _ as isize);
    resize_dip(hwnd,560.0,480.0,dpi);let mut rc=RECT::default();GetClientRect(hwnd,&mut rc);
    let fits=limits.ptMinTrackSize.x<=(560.0*dpi).round()as i32&&rc.right<=(560.0*dpi).round()as i32+2;passed&=fits;
    rows.push(serde_json::json!({"page":"settings","minimumWidthPx":limits.ptMinTrackSize.x,"requestedWidthDip":560,"actualWidthPx":rc.right,"dpi":dpi,"pass":fits}));shot(hwnd,dir,"width-settings")?;
    exit_panel(hwnd);
    let mut missed=Vec::new();let foreground=GetForegroundWindow();
    for scale in [1.0f32,1.25,1.5,2.0]{for width in [560,640,960]{for height in [480,640]{
        for scenario in 0..6{
            let page=match scenario{0=>fusion_view::Page::Campus,1..=3=>fusion_view::Page::Vpn,4=>fusion_view::Page::Monitor,_=>fusion_view::Page::Logs};
            state(hwnd).fusion=fusion_view::FusionUi::default();state(hwnd).dpi=scale;fusion_actions::navigate(hwnd,page);
            if scenario==2{state(hwnd).fusion.set_code_wait(0,false);state(hwnd).fusion.insert_code("001234").unwrap();state(hwnd).fusion.focus=fusion_view::Input::None;state(hwnd).fusion.tab_focus=None;}
            if scenario==3{state(hwnd).fusion.vpn=fusion_view::VpnState::Connected{address:"10.0.0.2".into(),proxy:"127.0.0.1:18082".into(),pac:String::new(),policy_limited:false};}
            if scenario==4{state(hwnd).fusion.lines[1].state="Wi-Fi 已连接 · 未进行校园认证".into();state(hwnd).fusion.lines[1].address="192.168.139.152".into();}
            if scenario==5{state(hwnd).fusion.log_entries=event_log::Level::ALL.into_iter().enumerate().map(|(i,level)|fusion_view::LogLine{id:i as u64+1,time:"12:00:00".into(),source:"应用".into(),level,message:format!("合成窄窗口 {} 日志",level.label())}).collect();state(hwnd).fusion.log_selected=Some(1);}
            resize_dip(hwnd,width as f32,height as f32,scale);
            let count=if scenario==0{fusion_actions::campus_targets(hwnd).len()}else{state(hwnd).fusion.focus_order().len()};let mut okay=true;
            for reverse in [false,true]{let mut seen=Vec::new();
                for _ in 0..count{
                    key(hwnd,0x09,false,reverse);let app=state(hwnd);let action=app.fusion.tab_focus.unwrap();let view=fusion_actions::view_for_app(app);
                    let mut r=if scenario==0{fusion_actions::campus_targets(hwnd).into_iter().find(|(a,_)|*a==action).map(|(_,r)|if crate::viewport::content_action(page,action){view.project(r)}else{r})}else{fusion_view::visible_action_rect(view,&app.fusion,action)};
                    if action==fusion_view::Action::LogTable{if let Some(r)=r.as_mut(){r.y+=32;r.h=30;}}
                    let fits=r.is_some_and(|r|{
                        let body=view.body();let content=crate::viewport::content_action(page,action);let(x,y)=(r.x+r.w/2,r.y+r.h/2);
                        let inside=r.w>0&&r.x>=0&&r.x+r.w<=view.w&&if content{r.y>=body.y&&r.y+r.h<=body.y+body.h}else{r.y>=0&&r.y+r.h<=view.h};
                        let hit=if scenario==0&&content{Some(fusion_view::Action::Campus(login::hit_at(&login::layout(hwnd,scale),scale,(x as f32*scale)as i32,(view.canvas_y(y)as f32*scale)as i32,false,false,false)))}else{fusion_view::hit_view(view,&app.fusion,x,y)};
                        inside&&if action==fusion_view::Action::LogTable{matches!(hit,Some(fusion_view::Action::LogRow(_)))}else{hit==Some(action)}
                    });
                    if !fits{missed.push(serde_json::json!({"scenario":scenario,"width":width,"height":height,"scale":scale,"reverse":reverse,"action":format!("{action:?}"),"rect":r.map(|r|[r.x,r.y,r.w,r.h]),"scroll":view.scroll}));}okay&=fits;
                    if !seen.contains(&action){seen.push(action);}
                }
                okay&=seen.len()==count;
            }
            passed&=okay;rows.push(serde_json::json!({"scenario":scenario,"width":width,"height":height,"scale":scale,"targets":count,"pass":okay}));
            if scale==1.25&&width==560&&height==480{
                state(hwnd).fusion.tab_focus=None;state(hwnd).fusion.focus=fusion_view::Input::None;state(hwnd).login.focus=Focus::None;
                for _ in 0..5{key(hwnd,0x21,false,false);}shot(hwnd,dir,&format!("narrow-{scenario}-top"))?;
                for _ in 0..5{key(hwnd,0x22,false,false);}shot(hwnd,dir,&format!("narrow-{scenario}-bottom"))?;
            }
        }
        state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;enter_panel(hwnd);resize_dip(hwnd,width as f32,height as f32,scale);
        for page in [0,3,4,1,2,5]{
            state(hwnd).pstate.page=page;state(hwnd).pstate.cancel_edit();state(hwnd).pstate.focus=pv::Field::None;
            let count=pv::focus_targets(&pv::geom_for_panel(hwnd,scale,&state(hwnd).pstate)).len();let mut okay=true;
            for reverse in [false,true]{let mut seen=Vec::new();
                for _ in 0..count{
                    key(hwnd,0x09,false,reverse);let field=state(hwnd).pstate.focus;let g=pv::geom_for_panel(hwnd,scale,&state(hwnd).pstate);
                    let r=pv::focus_targets(&g).into_iter().find(|(f,_)|*f==field).map(|(_,r)|r);
                    let view=fusion_actions::view_for_app(state(hwnd));
                    let fits=r.is_some_and(|r|{let hit=pv::hit(hwnd,&g,scale,&state(hwnd).pstate,((r.x+r.w/2)as f32*scale)as i32,((r.y+r.h/2)as f32*scale)as i32);r.w>0&&r.x>=0&&r.x+r.w<=view.w&&r.y>=0&&r.y+r.h<=view.h&&(!pv::body_field(page,field)||r.y>=g.card.y&&r.y+r.h<=g.card.y+g.card.h)&&pv::focus_field(page,hit)==field});
                    if !fits{missed.push(serde_json::json!({"settings":page,"width":width,"height":height,"scale":scale,"reverse":reverse,"targetIndex":pv::focus_targets(&g).iter().position(|(f,_)|*f==field),"rect":r.map(|r|[r.x,r.y,r.w,r.h])}));}okay&=fits;if !seen.contains(&field){seen.push(field);}
                }
                okay&=seen.len()==count;
            }
            passed&=okay;rows.push(serde_json::json!({"settings":page,"width":width,"height":height,"scale":scale,"targets":count,"pass":okay}));
            if scale==1.25&&width==560&&height==480{state(hwnd).pstate.cancel_edit();state(hwnd).pstate.focus=pv::Field::None;for _ in 0..5{key(hwnd,0x21,false,false);}shot(hwnd,dir,&format!("narrow-settings-{page}-top"))?;for _ in 0..5{key(hwnd,0x22,false,false);}shot(hwnd,dir,&format!("narrow-settings-{page}-bottom"))?;}
        }
        exit_panel(hwnd);
    }}}
    for scale in [1.0f32,1.25,1.5,2.0]{
        let work=current_work_area(hwnd).ok_or("Width test has no work area")?;let suggested=RECT{left:work.left-100,top:work.top,right:work.right+400,bottom:work.top+(480.0*scale)as i32};
        let units=(96.0*scale)as usize;wndproc(hwnd,WM_DPICHANGED,units|(units<<16),&suggested as *const _ as isize);
        let mut actual=RECT::default();GetWindowRect(hwnd,&mut actual);
        let fits=state(hwnd).dpi==scale&&actual.right-actual.left<=(work.right-work.left).max((560.0*scale)as i32)+2&&actual.left>=work.left&&actual.right<=work.right;
        passed&=fits;rows.push(serde_json::json!({"dpiChange":scale,"workArea":[work.left,work.top,work.right,work.bottom],"actual":[actual.left,actual.top,actual.right,actual.bottom],"foregroundTargeted":GetForegroundWindow()==hwnd,"pass":fits}));
    }
    state(hwnd).dpi=dpi;fusion_actions::navigate(hwnd,fusion_view::Page::Logs);resize_dip(hwnd,560.0,480.0,dpi);
    for choice in [fusion_view::Choice::Source,fusion_view::Choice::Level]{
        state(hwnd).fusion.page_scroll[3]=0;state(hwnd).fusion.open_choices(choice);key(hwnd,0x23,false,false);
        let view=fusion_actions::view_for_app(state(hwnd));let menu=fusion_view::visible_choice_rect(view,choice);let index=fusion_view::choice_labels(choice).len()-1;
        let fits=menu.x>=0&&menu.x+menu.w<=view.w&&menu.y>=88&&menu.y+menu.h<=view.h-60;
        shot(hwnd,dir,&format!("narrow-menu-{choice:?}"))?;click(hwnd,login::R{x:menu.x,y:menu.y+index as i32*44,w:menu.w,h:44});
        let chosen=match choice{fusion_view::Choice::Source=>state(hwnd).fusion.log_source,fusion_view::Choice::Level=>state(hwnd).fusion.log_level,_=>0};
        let okay=fits&&chosen==index&&state(hwnd).fusion.choices.is_none();passed&=okay;rows.push(serde_json::json!({"menu":format!("{choice:?}"),"foregroundTargeted":GetForegroundWindow()==hwnd,"pass":okay}));
    }
    state(hwnd).fusion=fusion_view::FusionUi::default();fusion_actions::navigate(hwnd,fusion_view::Page::Vpn);resize_dip(hwnd,560.0,480.0,dpi);
    let input=fusion_view::visible_action_rect(fusion_actions::view_for_app(state(hwnd)),&state(hwnd).fusion,fusion_view::Action::Username).unwrap();click(hwnd,input);chars(hwnd,"窄窗口🙂");
    let mut point=POINT{x:(32.0*dpi)as i32,y:(200.0*dpi)as i32};windows_sys::Win32::Graphics::Gdi::ClientToScreen(hwnd,&mut point);
    wndproc(hwnd,WM_MOUSEWHEEL,((-600i16 as u16 as usize)<<16),((point.y as isize&0xffff)<<16)|(point.x as isize&0xffff));
    let moved=state(hwnd).fusion.page_scroll[1]>0;chars(hwnd,"输入");let view=fusion_actions::view_for_app(state(hwnd));let input=fusion_actions::input_rect(state(hwnd)).unwrap();
    let okay=moved&&state(hwnd).fusion.username=="窄窗口🙂输入"&&input.y>=view.body().y&&input.y+input.h<=view.body().y+view.body().h;passed&=okay;rows.push(serde_json::json!({"unicodeAfterScroll":true,"foregroundTargeted":GetForegroundWindow()==hwnd,"pass":okay}));
    state(hwnd).fusion.set_code_wait(0,false);let r=fusion_view::action_rect(&fusion_view::layout(view.w,view.canvas_h),&state(hwnd).fusion,fusion_view::Action::Code).unwrap();state(hwnd).fusion.page_scroll[1]=view.reveal(r);let view=fusion_actions::view_for_app(state(hwnd));click(hwnd,view.project(r));chars(hwnd,"001234");
    let okay=state(hwnd).fusion.code=="001234";passed&=okay;rows.push(serde_json::json!({"leadingZeroCodeInput":true,"foregroundTargeted":GetForegroundWindow()==hwnd,"pass":okay}));
    state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;fusion_actions::navigate(hwnd,fusion_view::Page::Monitor);resize_dip(hwnd,560.0,480.0,dpi);
    let view=fusion_actions::view_for_app(state(hwnd));state(hwnd).fusion.page_scroll[2]=view.limit();let view=fusion_actions::view_for_app(state(hwnd));let r=fusion_view::visible_action_rect(view,&state(hwnd).fusion,fusion_view::Action::Resource).unwrap();click(hwnd,r);
    let okay=TEST_OPENED_URL.lock().unwrap().take().as_deref()==Some("http://jwc-publish2.jwc.nchu.edu.cn/");passed&=okay;rows.push(serde_json::json!({"scrolledResourceAction":true,"foregroundTargeted":GetForegroundWindow()==hwnd,"pass":okay}));
    state(hwnd).fusion.vpn=fusion_view::VpnState::Offline;state(hwnd).dpi=dpi;
    let unchanged=state(hwnd).cfg==original;let quiet=GetForegroundWindow()==foreground;
    passed&=unchanged&&quiet;rows.push(serde_json::json!({"configurationUnchanged":unchanged,"foregroundUnchanged":quiet,"foregroundTargeted":GetForegroundWindow()==hwnd,"pass":unchanged&&quiet}));
    fs::write(format!("{dir}/width-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"rows":rows,"missed":missed,"scope":"Owned native window minimum-track and client resize; 560/640/960DIP, 480/640DIP height, 100/125/150/200 percent layout scale, forward/reverse keyboard focus and hit testing; isolated profile, no authentication or physical input"})).unwrap()).map_err(|e|e.to_string())?;
    if passed{Ok(())}else{Err("Narrow window geometry or focus check failed".into())}
}
unsafe fn check_asset_reload(hwnd:HWND,dir:&str)->Result<(),String>{
    fs::create_dir_all(dir).map_err(|e|e.to_string())?;let app=state(hwnd);
    let background=std::env::var("SRUN_ASSET_EXPECTED_BG").map_err(|e|e.to_string())?;
    let icon=std::env::var("SRUN_ASSET_EXPECTED_ICON").map_err(|e|e.to_string())?;
    let loaded=app.cfg.appearance.bg_image==background&&app.cfg.appearance.icon==icon&&app.custom_icon.is_some()&&app.gfx.as_ref().is_some_and(|g|g.background_loaded());
    let close_loaded=pv::checked(&app.cfg,pv::Field::KeepAlive)&&!pv::checked(&app.cfg,pv::Field::CloseToTray)&&!pv::checked(&app.cfg,pv::Field::DisconnectOnClose);
    destroy_app(hwnd);
    let checks=[serde_json::json!({"name":"new process loads the saved background and icon through production initialization","pass":loaded}),serde_json::json!({"name":"closing the new process preserves inherited saved files","pass":Path::new(&background).is_file()&&Path::new(&icon).is_file()}),serde_json::json!({"name":"new process restores the selected close policy from its saved settings","pass":close_loaded})];
    fs::write(format!("{dir}/checks.json"),serde_json::to_vec_pretty(&checks).unwrap()).map_err(|e|e.to_string())?;
    if checks.iter().any(|row|row["pass"]!=true){return Err("Saved assets did not survive a new process".into());}Ok(())
}
unsafe fn check_shell_registration(hwnd:HWND,dir:&str)->Result<(),String>{
    let foreground=GetForegroundWindow();let mut rows=Vec::new();
    for cycle in 0..3{
        let tray=state(hwnd).tray.as_mut().ok_or("Tray missing")?;
        tray.remove();
        if tray.position().is_ok(){return Err("Removed test icon is still registered".into());}
        wndproc(hwnd,crate::tray::taskbar_created_message(),0,0);
        let until=std::time::Instant::now()+std::time::Duration::from_secs(2);
        loop{
            let tray=state(hwnd).tray.as_ref().unwrap();
            if let Ok(rect)=tray.position(){rows.push(serde_json::json!({"cycle":cycle,"registered":tray.is_added(),"width":rect.right-rect.left,"height":rect.bottom-rect.top}));break;}
            if std::time::Instant::now()>=until{return Err("Shell did not expose the restored test notification icon".into());}
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    let same_foreground=GetForegroundWindow()==foreground;
    fs::write(format!("{dir}/tray-shell-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"registeredCycles":rows,"foregroundUnchanged":same_foreground,"scope":"Real Shell notification registration and targeted TaskbarCreated recovery; no Explorer restart or popup input"})).unwrap()).map_err(|e|e.to_string())?;
    if !same_foreground{return Err("Foreground changed during isolated tray integration".into());}Ok(())
}
unsafe fn check_background_cycles(hwnd:HWND,dir:&str,path:&std::path::Path)->Result<(),String>{
    use windows_sys::Win32::System::{ProcessStatus::{GetProcessMemoryInfo,PROCESS_MEMORY_COUNTERS_EX},Threading::GetCurrentProcess};
    let foreground=GetForegroundWindow();let mut rows=Vec::new();let started=std::time::Instant::now();let mut foreground_targeted=false;
    let mut baseline:PROCESS_MEMORY_COUNTERS_EX=std::mem::zeroed();baseline.cb=std::mem::size_of_val(&baseline)as u32;
    if GetProcessMemoryInfo(GetCurrentProcess(),&mut baseline as *mut _ as _,baseline.cb)==0{return Err("Process memory query failed".into());}
    let original=state(hwnd).cfg.appearance.clone();state(hwnd).cfg.appearance.bg_mode="full".into();state(hwnd).cfg.appearance.bg_image=path.to_string_lossy().into_owned();state(hwnd).cfg.appearance.blur=20.0;state(hwnd).cfg.appearance.sheet_blur=20.0;
    for cycle in 0..50{
        resume_visible_background(hwnd);
        if !state(hwnd).gfx.as_ref().is_some_and(|g|g.background_loaded()){return Err("Synthetic background did not load".into());}
        wndproc(hwnd,WM_PAINT,0,0);
        foreground_targeted|=GetForegroundWindow()==hwnd;
        for phase in ["loaded","released"]{
            if phase=="released"{suspend_hidden_background(hwnd);if state(hwnd).gfx.as_ref().is_some_and(|g|g.background_loaded()){return Err("Hidden background cache was retained".into());}}
            let mut memory:PROCESS_MEMORY_COUNTERS_EX=std::mem::zeroed();memory.cb=std::mem::size_of_val(&memory)as u32;
            if GetProcessMemoryInfo(GetCurrentProcess(),&mut memory as *mut _ as _,memory.cb)==0{return Err("Process memory query failed".into());}
            rows.push(serde_json::json!({"cycle":cycle,"phase":phase,"privateKB":memory.PrivateUsage/1024,"workingSetKB":memory.WorkingSetSize/1024}));
        }
    }
    let same_foreground=GetForegroundWindow()==foreground;
    fs::write(format!("{dir}/background-cycles.json"),serde_json::to_vec_pretty(&serde_json::json!({"cycles":50,"elapsedMs":started.elapsed().as_millis(),"baselinePrivateKB":baseline.PrivateUsage/1024,"samples":rows,"foregroundUnchanged":same_foreground,"foregroundTargeted":foreground_targeted,"scope":"Fresh isolated process, current paint and actual background release/rebuild, while window remains hidden; samples precede screenshot capture; no GUI online or GPU-memory claim"})).unwrap()).map_err(|e|e.to_string())?;
    if foreground_targeted{return Err("Isolated background workload became foreground".into());}
    resume_visible_background(hwnd);shot(hwnd,dir,"background-quality")?;suspend_hidden_background(hwnd);state(hwnd).cfg.appearance=original;Ok(())
}
pub unsafe fn run_resources(hwnd:HWND,dir:&str)->Result<(),String>{
    if std::env::var_os("SRUN_TEST_MODE").is_none(){return Err("Resource checks require an isolated profile".into());}
    fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    let path=std::env::var_os("SRUN_RESOURCE_BACKGROUND").ok_or("Synthetic background missing")?;
    state(hwnd).fusion.page=fusion_view::Page::Monitor;resize_dip(hwnd,840.0,820.0,state(hwnd).dpi);
    let path=std::path::PathBuf::from(path);
    let result=if std::env::var_os("SRUN_RESOURCE_RESTORE").is_some(){check_minimize_restore(hwnd,dir,&path)}else if std::env::var_os("SRUN_RESOURCE_APPEARANCE").is_some(){check_page_materials(hwnd,dir,&path)}else{check_background_cycles(hwnd,dir,&path)};
    if let Some(tray)=state(hwnd).tray.as_mut(){tray.remove();}result
}

unsafe fn check_minimize_restore(hwnd:HWND,dir:&str,path:&Path)->Result<(),String>{
    let original=state(hwnd).cfg.appearance.clone();
    state(hwnd).cfg.appearance.bg_mode="full".into();state(hwnd).cfg.appearance.bg_image=path.to_string_lossy().into_owned();
    state(hwnd).cfg.appearance.blur=20.0;state(hwnd).cfg.appearance.sheet_blur=20.0;
    let foreground=GetForegroundWindow();let mut phases=Vec::new();let mut targeted=false;
    let sample=|name:&str|serde_json::json!({"phase":name,"visible":IsWindowVisible(hwnd)!=0,"minimized":IsIconic(hwnd)!=0,"backgroundLoaded":state(hwnd).gfx.as_ref().is_some_and(|g|g.background_loaded())});
    ShowWindow(hwnd,SW_SHOWNOACTIVATE);targeted|=GetForegroundWindow()==hwnd;
    phases.push(sample("visible-before"));shot(hwnd,dir,"restore-before")?;
    ShowWindow(hwnd,SW_SHOWMINNOACTIVE);targeted|=GetForegroundWindow()==hwnd;phases.push(sample("minimized"));
    ShowWindow(hwnd,SW_SHOWNOACTIVATE);targeted|=GetForegroundWindow()==hwnd;phases.push(sample("restored"));shot(hwnd,dir,"restore-after")?;
    ShowWindow(hwnd,SW_HIDE);phases.push(sample("hidden"));
    wndproc(hwnd,WM_SIZE,SIZE_RESTORED as usize,0);phases.push(sample("hidden-resize"));
    let passed=phases[0]["backgroundLoaded"]==true&&phases[0]["visible"]==true
        &&phases[1]["backgroundLoaded"]==false&&phases[1]["minimized"]==true
        &&phases[2]["backgroundLoaded"]==true&&phases[2]["visible"]==true&&phases[2]["minimized"]==false
        &&phases[3]["backgroundLoaded"]==false&&phases[4]["backgroundLoaded"]==false&&!targeted;
    fs::write(format!("{dir}/restore-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"phases":phases,"foregroundTargeted":targeted,"foregroundUnchanged":GetForegroundWindow()==foreground,"scope":"Owned isolated native window, real nonactivating ShowWindow minimize/restore and production WM_SIZE/WM_SHOWWINDOW; not physical taskbar input"})).unwrap()).map_err(|e|e.to_string())?;
    state(hwnd).cfg.appearance=original;
    if passed{Ok(())}else{Err("Minimize/restore did not restore the background or hidden resize reloaded it".into())}
}

unsafe fn check_page_materials(hwnd:HWND,dir:&str,path:&Path)->Result<(),String>{
    let original=state(hwnd).cfg.clone();let dark=state(hwnd).dark;let mut cfg=original.clone();
    let mut checks=Vec::new();let mut dwm=Vec::new();
    let mut g=state(hwnd).gfx.take().ok_or("D2D unavailable")?;
    if !g.load_bg(path.to_str().ok_or("Invalid fixture path")?){state(hwnd).gfx=Some(g);return Err("Synthetic background failed to load".into());}
    let result=(||{
        for (page,name,w,h) in [(fusion_view::Page::Vpn,"vpn",640,620),(fusion_view::Page::Monitor,"monitor",840,820),(fusion_view::Page::Logs,"logs",640,620)]{
            let mut ui=fusion_view::FusionUi::default();ui.page=page;
            let mut captures=Vec::new();
            for variant in ["plain","acrylic","mica","mica_alt","mask-low","mask-high","blur-zero","blur-high"]{
                cfg.appearance.style=if matches!(variant,"plain"|"acrylic"|"mica"|"mica_alt"){variant}else{"acrylic"}.into();
                cfg.appearance.bg_mode=if variant.contains('-'){"full"}else{"none"}.into();cfg.appearance.bg_image=path.to_string_lossy().into_owned();
                cfg.appearance.veil=0.0;cfg.appearance.blur=0.0;cfg.appearance.sheet_blur=if variant=="blur-high"{70.0}else{0.0};
                cfg.appearance.sheet_alpha=if variant=="mask-high"{0.85}else{0.15};cfg.appearance.pierce=variant.starts_with("blur-");
                g.refresh_blurs(cfg.appearance.blur,cfg.appearance.sheet_blur);
                apply_backdrop(hwnd,&cfg.appearance.style);let mut value=-1i32;
                let hr=windows_sys::Win32::Graphics::Dwm::DwmGetWindowAttribute(hwnd,DWMWA_SYSTEMBACKDROP_TYPE as u32,&mut value as *mut _ as _,std::mem::size_of::<i32>()as u32);
                dwm.push(serde_json::json!({"page":name,"variant":variant,"hresult":hr,"backdrop":value}));
                if !variant.contains('-'){let expected=match variant{"acrylic"=>3,"mica"=>2,"mica_alt"=>4,_=>0};checks.push(serde_json::json!({"name":format!("{name}: {variant} DWM setting is applied"),"pass":hr>=0&&value==expected}));}
                g.set_dpi(96.0);g.begin_offscreen(w,h)?;fusion_view::paint_size(&mut g,w as i32,h as i32,&ui,&cfg,dark);
                let file=format!("{dir}/10-{name}-{variant}.bmp");g.end_offscreen(&file)?;captures.push(fs::read(file).map_err(|e|e.to_string())?);
            }
            for (index,label) in [(1,"acrylic"),(2,"mica"),(3,"mica_alt")]{checks.push(serde_json::json!({"name":format!("{name}: {label} leaves the system backdrop visible"),"pass":captures[0]!=captures[index]}));}
            checks.push(serde_json::json!({"name":format!("{name}: card mask changes the rendered surface"),"pass":captures[4]!=captures[5]}));
            checks.push(serde_json::json!({"name":format!("{name}: card blur changes the pierced background"),"pass":captures[6]!=captures[7]}));
            if page==fusion_view::Page::Logs{
                let layout=fusion_view::layout_for(w as i32,h as i32,&ui);
                let stride=(w as usize*3+3)&!3;
                let pixel=|capture:usize,x:usize,y:usize|{
                    let start=54+(h as usize-1-y)*stride+x*3;
                    &captures[capture][start..start+3]
                };
                for (region,rect) in [("table",layout.table),("detail",layout.detail)]{
                    let inside=|first,second|(rect.y+8..rect.y+rect.h-8).any(|y|(rect.x+8..rect.x+rect.w-8).any(|x|pixel(first,x as usize,y as usize)!=pixel(second,x as usize,y as usize)));
                    checks.push(serde_json::json!({"name":format!("logs {region}: sheet opacity and blur affect its pixels"),"pass":inside(4,5)&&inside(6,7)}));
                }
            }
        }Ok::<(),String>(())
    })();
    g.clear_bg();state(hwnd).gfx=Some(g);apply_backdrop(hwnd,&original.appearance.style);
    let passed=result.is_ok()&&checks.iter().all(|row|row["pass"]==true);
    fs::write(format!("{dir}/material-check.json"),serde_json::to_vec_pretty(&serde_json::json!({"passed":passed,"checks":checks,"dwmReadback":dwm,"scope":"Production D2D pixels and actual DWM attribute readback; offscreen checkerboard represents transparency, not a desktop compositor screenshot"})).unwrap()).map_err(|e|e.to_string())?;
    result?;if passed{Ok(())}else{Err("VPN, monitor or logs did not honor shared material, card mask or card blur settings".into())}
}
