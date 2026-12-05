#![allow(dead_code,unused_imports,unused_mut,unused_variables)]
#[path="../../src/cfg.rs"] mod cfg;
#[path="../../src/draw.rs"] mod draw;
#[path="../../src/gfx.rs"] mod gfx;
#[path="../../src/login.rs"] mod login;
#[path="../../src/text_edit.rs"] mod text_edit;
#[path="../../src/traffic.rs"] mod traffic;
#[path="../../src/event_log.rs"] mod event_log;
#[path="../../src/fusion_view.rs"] mod fusion_view;
// Only the physical interface data boundary is synthetic. No adapter is queried.
mod netstat {
    #[derive(Clone,Default)]
    pub struct Sample {pub iface_id:String,pub ipv4:String,pub ipv6:String,pub rx:u64,pub tx:u64}
}
fn log_path()->std::path::PathBuf {std::env::temp_dir().join("log-badge-checks.log")}
fn log(message:&str){event_log::record_legacy(message);}

fn main() {
    use event_log::Level;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    let output=std::env::args().nth(1).map(std::path::PathBuf::from).expect("evidence directory");
    std::fs::create_dir_all(&output).unwrap();
    let mut ui=fusion_view::FusionUi::default();ui.page=fusion_view::Page::Logs;ui.log_selected=Some(7);ui.log_follow=false;ui.log_seen=7;
    let rows=[(Level::Error,"应用","设置保存失败，请检查目录权限"),(Level::Info,"应用","保留未保存的修改"),(Level::Success,"VPN","校园内网隧道已建立"),(Level::Success,"VPN","教务系统检测通过"),(Level::Info,"无线","Wi-Fi 已接入手机热点"),(Level::Info,"有线","未检测到有线连接"),(Level::Warning,"VPN","校园资源检测超时，保留当前连接")];
    ui.log_entries=rows.into_iter().enumerate().map(|(i,(level,source,message))|fusion_view::LogLine{id:i as u64+1,time:format!("14:38:{:02}",i*2),source:source.into(),level,message:message.into(),detail:message.into()}).collect();
    let mut config=cfg::Config::default();config.appearance.style="plain".into();config.appearance.veil=0.0;
    unsafe {
        let _=windows::Win32::System::Com::CoInitializeEx(None,windows::Win32::System::Com::COINIT_APARTMENTTHREADED);
        let class="STATIC\0".encode_utf16().collect::<Vec<_>>();
        let hwnd=CreateWindowExW(WS_EX_NOREDIRECTIONBITMAP,class.as_ptr(),class.as_ptr(),WS_POPUP,0,0,960,760,std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null());assert!(!hwnd.is_null());
        let mut g=gfx::Gfx::new(windows::Win32::Foundation::HWND(hwnd),960,760,96.0).unwrap();
        let icon_path=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../icon.ico");
        let icon_wide=icon_path.to_string_lossy().encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        let icon=LoadImageW(std::ptr::null_mut(),icon_wide.as_ptr(),IMAGE_ICON,64,64,LR_LOADFROMFILE);
        if !icon.is_null(){g.load_logo(windows::Win32::UI::WindowsAndMessaging::HICON(icon),64);DestroyIcon(icon);}
        for dark in [false,true] { for scale in [1.0f32,1.5] {
            g.set_dpi(96.0*scale);g.begin_offscreen((960.0*scale)as u32,(760.0*scale)as u32).unwrap();
            fusion_view::paint_size(&mut g,960,760,&ui,&config,dark);
            let filename=format!("native-log-badges-{}-{}.bmp",if dark{"dark"}else{"light"},(scale*100.0)as u32);
            g.end_offscreen(&output.join(filename).to_string_lossy()).unwrap();
        }}
        drop(g);DestroyWindow(hwnd);
    }
    println!("Rendered current production paint_size with four typed levels in light/dark, 100/150% DPI; only input data synthetic.");
}
