//! 托盘图标与右键菜单

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    NIM_MODIFY,NIF_INFO,NIIF_INFO,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos,
    RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu, MF_SEPARATOR, MF_STRING, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
    TPM_RETURNCMD,
};

pub const WM_TRAY: u32 = 0x0400 + 100;
pub const UID: u32 = 1;

/// Explorer 重启后托盘图标需要重新注册。
pub fn taskbar_created_message() -> u32 {
    unsafe { RegisterWindowMessageW(utf16("TaskbarCreated").as_ptr()) }
}

pub const M_SHOW: i32 = 2001;

pub struct Tray {
    data: NOTIFYICONDATAW,
    added: bool,
}

/// 从 PNG-ish 资源创建图标：这里用 CreateIconFromResource 需要 ICONDIR；
/// 简化使用系统应用图标（LoadIconW(IDI_APPLICATION)）保证零依赖。
impl Tray {
    pub fn new(hwnd: HWND, tip: &str) -> Self {
        unsafe {
            let mut data: NOTIFYICONDATAW = std::mem::zeroed();
            data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            data.hWnd = hwnd;
            data.uID = UID;
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            data.uCallbackMessage = WM_TRAY;
            // 与 exe / 窗口同源的应用图标（资源 ICON 1）
            let hinst = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null());
            data.hIcon = windows_sys::Win32::UI::WindowsAndMessaging::LoadIconW(
                hinst,
                1 as *const u16,
            );
            write_tip(&mut data.szTip, tip);

            Tray { data, added: false }
        }
    }

    /// 替换托盘图标（NIM_MODIFY）
    pub fn set_icon(&mut self, hicon: isize) -> bool {
        unsafe {
            self.data.hIcon = hicon as *mut core::ffi::c_void;
            self.data.uFlags = NIF_ICON;
            if !self.added {
                return false;
            }
            Shell_NotifyIconW(NIM_MODIFY, &mut self.data) != 0
        }
    }

    pub fn add(&mut self) -> bool {
        if self.added {
            return true;
        }
        self.data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &mut self.data) != 0 };
        self.added = ok;
        ok
    }

    /// Explorer 重启后重新加入托盘；失败时保持 added=false，调用方可稍后重试。
    pub fn restore(&mut self) -> bool {
        self.added = false;
        self.add()
    }

    pub fn is_added(&self) -> bool {
        self.added
    }

    pub fn remove(&mut self) {
        if !self.added {
            return;
        }
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &mut self.data);
        }
        self.added = false;
    }

    pub fn set_tip(&mut self, tip: &str) {
        write_tip(&mut self.data.szTip, tip);
        if self.added {
            unsafe {
                self.data.uFlags = NIF_TIP;
                Shell_NotifyIconW(NIM_MODIFY, &mut self.data);
            }
        }
    }

    pub fn notify_verification(&mut self)->bool {
        if !self.added{return false;}
        self.data.uFlags=NIF_INFO;self.data.dwInfoFlags=NIIF_INFO;
        self.data.szInfoTitle.fill(0);self.data.szInfo.fill(0);
        for (slot,unit) in self.data.szInfoTitle.iter_mut().zip("学校 VPN 需要验证".encode_utf16()){*slot=unit;}
        for (slot,unit) in self.data.szInfo.iter_mut().zip("请打开客户端，填写南昌航空大学服务号最新通知中的验证码。".encode_utf16()){*slot=unit;}
        unsafe{Shell_NotifyIconW(NIM_MODIFY,&mut self.data)!=0}
    }

    pub(crate) fn position(&self)->Result<windows_sys::Win32::Foundation::RECT,i32>{
        unsafe {
            let mut id:windows_sys::Win32::UI::Shell::NOTIFYICONIDENTIFIER=std::mem::zeroed();
            id.cbSize=std::mem::size_of_val(&id)as u32;id.hWnd=self.data.hWnd;id.uID=self.data.uID;
            let mut rect=windows_sys::Win32::Foundation::RECT::default();
            let result=windows_sys::Win32::UI::Shell::Shell_NotifyIconGetRect(&id,&mut rect);
            if result==0{Ok(rect)}else{Err(result)}
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.remove();
    }
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn write_tip(destination: &mut [u16; 128], tip: &str) {
    destination.fill(0);
    let mut offset = 0;
    for ch in tip.chars() {
        let mut units = [0u16; 2];
        let encoded = ch.encode_utf16(&mut units);
        if offset + encoded.len() >= destination.len() {
            break;
        }
        destination[offset..offset + encoded.len()].copy_from_slice(encoded);
        offset += encoded.len();
    }
}

#[cfg(test)]
mod tests {
    use super::write_tip;

    #[test]
    fn tooltip_replacement_clears_suffix_and_preserves_utf16() {
        let mut tip = [0u16; 128];
        write_tip(&mut tip, "原来的长标题");
        write_tip(&mut tip, "短");
        assert_eq!(tip[0], '短' as u16);
        assert!(tip[1..].iter().all(|u| *u == 0));
        write_tip(&mut tip, &"😀".repeat(80));
        let end = tip.iter().position(|u| *u == 0).unwrap();
        assert_eq!(end, 126);
        assert!(String::from_utf16(&tip[..end]).is_ok());
    }
}

#[allow(dead_code)]
fn _unused(_w: WPARAM, _l: LPARAM) {}

// ───────────────────────── 动态托盘菜单 ─────────────────────────
// 每次右键都按当前状态重建：文本里有 IP/流量，项的可点状态随连接状态变化。

pub const M_CONN_PPPOE: i32 = 3001;
pub const M_DISC_PPPOE: i32 = 3002;
pub const M_CONN_WIFI: i32 = 3003;
pub const M_DISC_WIFI: i32 = 3004;
pub const M_EXIT_KEEP: i32 = 3005;
pub const M_EXIT_DISC: i32 = 3006;
pub const M_MONITOR: i32 = 3010;
pub const M_SETTINGS: i32 = 3011;
pub const M_LOGS: i32 = 3012;
pub const M_JWC: i32 = 3013;
pub const M_RESOURCES: i32 = 3014;
pub const M_HIDE: i32 = 3015;
pub const M_CONN_VPN: i32 = 3016;
pub const M_DISC_VPN: i32 = 3017;
pub const M_VPN_DETAILS: i32 = 3018;

#[derive(Default)]
pub struct VpnMenuState {
    pub busy: bool,
    pub connected: bool,
    pub waiting_code: bool,
    pub cleanup_pending: bool,
    pub disconnecting:bool,
    pub reconnect_secs:Option<u64>,
    pub waiting_network:bool,
    pub server: String,
    pub ipv4: String,
    pub up_secs: u64,
    pub status: String,
}
impl VpnMenuState {
    pub fn requires_process(&self) -> bool {self.busy||self.connected||self.waiting_code||self.cleanup_pending}
}

pub struct MenuState {
    pub title:String,
    pub vpn: VpnMenuState,
    pub wifi_name: String,
    /// 认证或断开任务进行中，禁止重复发起网络动作。
    pub busy: bool,
    pub pppoe_busy: bool,
    pub wifi_busy: bool,
    /// 后台是否观察到有线 IPv4；PPPoE 拨号前可能尚无地址，不能据此禁用拨号。
    pub pppoe_port_up: bool,
    pub pppoe_connected: bool,
    pub pppoe_session_active:bool,
    /// 无线网卡是否已关联到 SSID
    pub wifi_port_up: bool,
    /// 当前认证连接可用，用于连接动作的灰化。
    pub dhcp_connected: bool,
    /// 保留待下线认证会话，链路丢失时可以与当前连接状态不同。
    pub dhcp_session_active: bool,
    /// 认证已下线，但指定无线网卡仍待清理；未知关联状态也保留重试入口。
    pub wifi_cleanup_pending: bool,
    pub wired_traffic:String,
    pub wifi_traffic:String,
    pub ipv4_pppoe: String,
    pub ipv4_dhcp: String,
    pub ipv6_pppoe: String,
    pub ipv6_dhcp: String,
}

const MF_DISABLED: u32 = 0x0000_0002;
const MF_POPUP: u32 = 0x0000_0010;

unsafe fn add(menu: *mut c_void, flags: u32, id: i32, text: &str) {
    let t = utf16(text);
    AppendMenuW(menu, flags | MF_STRING, id as usize, t.as_ptr());
}

unsafe fn add_sub(menu: *mut c_void, sub: *mut c_void, text: &str) {
    let t = utf16(text);
    AppendMenuW(menu, MF_POPUP, sub as usize, t.as_ptr());
}
unsafe fn line_details(menu:*mut c_void,ipv4:&str,ipv6:&str,traffic:&str){
    if ipv4.is_empty()&&ipv6.is_empty()&&traffic.is_empty(){return;}
    AppendMenuW(menu,MF_SEPARATOR,0,std::ptr::null());
    for (label,value)in[("IPv4",ipv4),("IPv6",ipv6),("本次校园认证流量",traffic)]{if !value.is_empty(){add(menu,MF_DISABLED,0,&format!("{label}：{value}"));}}
}

/// 只构造原生菜单，不显示窗口；由调用方销毁主菜单和所属子菜单。
pub(crate) unsafe fn build_menu(st: &MenuState) -> *mut c_void {
    let main = CreatePopupMenu();
    if main.is_null() {
        return std::ptr::null_mut();
    }

    add(main,MF_DISABLED,0,if st.title.is_empty(){"深澜校园网"}else{&st.title});
    add(main,0,M_SHOW,"打开主窗口");
    add(main,0,M_MONITOR,"连接监控");
    AppendMenuW(main,MF_SEPARATOR,0,std::ptr::null());

    // ① PPPoE 有线
    let sub_wire = CreatePopupMenu();
    let connect_flag = if st.busy || st.pppoe_busy || st.pppoe_connected || st.pppoe_session_active { MF_DISABLED } else { 0 };
    let disc_flag = if !st.busy && !st.pppoe_busy && (st.pppoe_connected||st.pppoe_session_active) { 0 } else { MF_DISABLED };
    add(sub_wire, connect_flag, M_CONN_PPPOE, "连接有线");
    add(sub_wire, disc_flag, M_DISC_PPPOE, "断开有线");
    line_details(sub_wire,&st.ipv4_pppoe,&st.ipv6_pppoe,&st.wired_traffic);
    add_sub(main, sub_wire, if st.pppoe_connected { "有线 · 已认证" } else if st.pppoe_busy { "有线 · 正在处理" } else if st.pppoe_session_active{"有线 · 认证待确认"}else { "有线 · 未连接" });

    // ② DHCP 无线
    let sub_wifi = CreatePopupMenu();
    // SSID 尚未关联时也必须保留连接入口；认证已下线但关联未断时允许重试断链。
    let connect_flag = if st.busy || st.wifi_busy || st.dhcp_connected { MF_DISABLED } else { 0 };
    let auth_active = st.dhcp_session_active || st.dhcp_connected;
    let disc_flag = if !st.busy && !st.wifi_busy && (st.wifi_port_up || auth_active || st.wifi_cleanup_pending) { 0 } else { MF_DISABLED };
    add(sub_wifi, connect_flag, M_CONN_WIFI, "连接 Wi-Fi");
    let disconnect_text = if !st.wifi_port_up && auth_active {
        "断开认证（Wi-Fi 已断开）"
    } else {
        "断开 Wi-Fi"
    };
    add(sub_wifi, disc_flag, M_DISC_WIFI, disconnect_text);
    line_details(sub_wifi,&st.ipv4_dhcp,&st.ipv6_dhcp,&st.wifi_traffic);
    let wifi_status=if st.dhcp_connected {"校园认证已连接".to_string()} else if st.wifi_busy {"正在处理".into()}
        else if st.wifi_cleanup_pending{"校园 Wi-Fi 待断开".into()}else if st.dhcp_session_active{"校园认证待确认".into()}
        else if !st.wifi_name.is_empty(){format!("{} 已接入",st.wifi_name)}else if st.wifi_port_up{"网络已接入".into()}else{"未接入".into()};
    add_sub(main, sub_wifi, &format!("Wi-Fi · {wifi_status}"));

    let vpn=CreatePopupMenu();
    let status=if !st.vpn.status.is_empty(){&st.vpn.status}else if st.vpn.cleanup_pending {"待清理"}else if st.vpn.disconnecting{"正在断开"} else if st.vpn.connected {"已连接"} else if st.vpn.waiting_code {"等待验证"} else if st.vpn.busy {"正在连接"}else if st.vpn.waiting_network{"等待网络"}else if st.vpn.reconnect_secs.is_some(){"待重连"} else {"未连接"};
    add(vpn,MF_DISABLED,0,&format!("VPN {status}"));
    if !st.vpn.server.is_empty(){add(vpn,MF_DISABLED,0,&st.vpn.server);}
    if !st.vpn.ipv4.is_empty(){add(vpn,MF_DISABLED,0,&format!("隧道地址 {}",st.vpn.ipv4));}
    if st.vpn.connected{let n=st.vpn.up_secs;add(vpn,MF_DISABLED,0,&format!("在线 {:02}:{:02}:{:02}",n/3600,n/60%60,n%60));}
    if let Some(seconds)=st.vpn.reconnect_secs{add(vpn,MF_DISABLED,0,&format!("{seconds} 秒后自动重连"));}
    if st.vpn.requires_process(){add(vpn,MF_DISABLED,0,"VPN 需要后台进程，隐藏到托盘可保持连接");}
    AppendMenuW(vpn,MF_SEPARATOR,0,std::ptr::null());
    add(vpn,0,M_VPN_DETAILS,"查看连接详情");
    add(vpn,if st.vpn.requires_process(){MF_DISABLED}else{0},M_CONN_VPN,"连接 VPN");
    let cancel=st.vpn.requires_process()||st.vpn.reconnect_secs.is_some()||st.vpn.waiting_network;
    add(vpn,if cancel&&!st.vpn.disconnecting{0}else{MF_DISABLED},M_DISC_VPN,if st.vpn.cleanup_pending{"重试清理 VPN"}else if st.vpn.connected{"断开 VPN"}else if st.vpn.reconnect_secs.is_some()||st.vpn.waiting_network{"取消自动连接"}else{"取消 VPN 连接"});
    add_sub(main,vpn,&format!("VPN · {status}"));

    AppendMenuW(main, MF_SEPARATOR, 0, std::ptr::null());

    add(main,0,M_JWC,"教务系统");
    add(main,0,M_RESOURCES,"数字资源导航");
    AppendMenuW(main,MF_SEPARATOR,0,std::ptr::null());
    add(main,0,M_SETTINGS,"高级设置");
    add(main,0,M_LOGS,"查看日志");
    AppendMenuW(main,MF_SEPARATOR,0,std::ptr::null());
    add(main,0,M_HIDE,"隐藏到托盘，保持连接");
    add(main,if st.vpn.requires_process(){MF_DISABLED}else{0},M_EXIT_KEEP,"保持校园网连接并退出");
    add(main,0,M_EXIT_DISC,"断开全部连接并退出");

    main
}

/// 弹出托盘菜单并返回命令 id（0 = 取消）
pub unsafe fn popup_menu(hwnd: HWND, st: &MenuState) -> i32 {
    let main = build_menu(st);
    if main.is_null() {
        return 0;
    }
    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    let cmd = TrackPopupMenu(
        main,
        TPM_LEFTALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
        pt.x,
        pt.y,
        0,
        hwnd,
        std::ptr::null_mut(),
    );
    windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(hwnd,windows_sys::Win32::UI::WindowsAndMessaging::WM_NULL,0,0);
    // 必须销毁，否则每次右键泄漏一个菜单句柄
    DestroyMenu(main);
    cmd as i32
}

#[cfg(test)]
mod menu_tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetMenuItemCount, GetMenuItemID, GetMenuState, GetMenuStringW, GetSubMenu,
        MF_BYPOSITION, MF_GRAYED,
    };

    struct Menu(*mut c_void);

    impl Drop for Menu {
        fn drop(&mut self) {
            unsafe { DestroyMenu(self.0); }
        }
    }

    fn state(wifi_port_up: bool, dhcp_connected: bool, busy: bool) -> MenuState {
        MenuState {
            title:String::new(),vpn: VpnMenuState::default(), wifi_name:String::new(),
            busy,pppoe_busy:false,wifi_busy:false,
            pppoe_port_up: true,
            pppoe_connected: false,pppoe_session_active:false,
            wifi_port_up,
            dhcp_connected,
            dhcp_session_active: dhcp_connected,
            wifi_cleanup_pending: false,
            wired_traffic:String::new(),wifi_traffic:String::new(),
            ipv4_pppoe: String::new(),
            ipv4_dhcp: String::new(),
            ipv6_pppoe: String::new(),
            ipv6_dhcp: String::new(),
        }
    }

    unsafe fn enabled(menu: *mut c_void, id: i32) -> bool {
        let flags = GetMenuState(menu, id as u32, 0);
        assert_ne!(flags, u32::MAX, "command {id} must exist");
        flags & (MF_DISABLED | MF_GRAYED) == 0
    }

    unsafe fn submenu(menu:*mut c_void,command:i32)->*mut c_void {
        for index in 0..GetMenuItemCount(menu) {
            let child=GetSubMenu(menu,index);
            if !child.is_null()&&GetMenuState(child,command as u32,0)!=u32::MAX{return child;}
        }
        panic!("submenu for command {command} missing");
    }

    unsafe fn text_at(menu: *mut c_void, position: u32) -> String {
        let mut text = [0u16; 128];
        let len = GetMenuStringW(menu, position, text.as_mut_ptr(), text.len() as i32, MF_BYPOSITION);
        String::from_utf16(&text[..len as usize]).unwrap()
    }

    fn check_wifi(wifi_port_up: bool, dhcp_connected: bool) {
        unsafe {
            let menu = Menu(build_menu(&state(wifi_port_up, dhcp_connected, false)));
            assert!(!menu.0.is_null());
            let wifi = submenu(menu.0, M_CONN_WIFI);
            assert!(!wifi.is_null());
            assert_eq!(GetMenuItemCount(wifi), 2);
            assert_eq!(GetMenuItemID(wifi, 0), M_CONN_WIFI as u32);
            assert_eq!(GetMenuItemID(wifi, 1), M_DISC_WIFI as u32);
            assert_eq!(text_at(wifi, 0), "连接 Wi-Fi");
            assert_eq!(enabled(wifi, M_CONN_WIFI), !dhcp_connected);
            assert_eq!(enabled(wifi, M_DISC_WIFI), wifi_port_up || dhcp_connected);
            let expected = if !wifi_port_up && dhcp_connected {
                "断开认证（Wi-Fi 已断开）"
            } else {
                "断开 Wi-Fi"
            };
            assert_eq!(text_at(wifi, 1), expected);
        }
    }
    #[test]fn physical_hotspot_is_visible_without_enabling_unmanaged_disconnect(){
        let mut st=state(false,false,false);st.wifi_name="合成手机热点".into();
        unsafe{let menu=Menu(build_menu(&st));let label=(0..GetMenuItemCount(menu.0)).map(|index|text_at(menu.0,index as u32)).find(|text|text.starts_with("Wi-Fi ·")).unwrap();
            assert!(label.contains("合成手机热点"));assert!(!enabled(submenu(menu.0,M_CONN_WIFI),M_DISC_WIFI));}
    }
    #[test]fn vpn_pending_retry_can_be_cancelled_from_the_native_menu(){
        for waiting in [false,true]{let mut st=state(false,false,false);st.vpn.waiting_network=waiting;st.vpn.reconnect_secs=(!waiting).then_some(5);
            unsafe{let menu=Menu(build_menu(&st));assert!(enabled(submenu(menu.0,M_CONN_VPN),M_DISC_VPN));assert!(enabled(menu.0,M_EXIT_KEEP));}}
    }

    #[test]
    fn wifi_unassociated_and_unauthenticated_can_connect() {
        check_wifi(false, false);
    }

    #[test]
    fn wired_without_ipv4_keeps_dial_and_disconnect_commands() {
        for busy in [false, true] {
            for pppoe_connected in [false, true] {
                let mut st = state(false, false, busy);
                st.pppoe_port_up = false;
                st.pppoe_connected = pppoe_connected;
                unsafe {
                    let menu = Menu(build_menu(&st));
                    let wired = submenu(menu.0, M_CONN_PPPOE);
                    assert_eq!(GetMenuItemCount(wired), 2);
                    assert_eq!(GetMenuItemID(wired, 0), M_CONN_PPPOE as u32);
                    assert_eq!(GetMenuItemID(wired, 1), M_DISC_PPPOE as u32);
                    assert_eq!(text_at(wired, 0), "连接有线");
                    assert_eq!(enabled(wired, M_CONN_PPPOE), !busy && !pppoe_connected);
                    assert_eq!(enabled(wired, M_DISC_PPPOE), !busy && pppoe_connected);
                }
            }
        }
    }

    #[test]
    fn wifi_associated_and_unauthenticated_can_retry_disconnect() {
        check_wifi(true, false);
    }

    #[test]
    fn wifi_unassociated_and_authenticated_can_clear_authentication() {
        check_wifi(false, true);
    }

    #[test]
    fn wifi_associated_and_authenticated_can_disconnect() {
        check_wifi(true, true);
    }

    #[test]
    fn wifi_cleanup_pending_keeps_native_disconnect_retry_without_association() {
        for busy in [false, true] {
            let mut st = state(false, false, busy);
            st.wifi_cleanup_pending = true;
            unsafe {
                let menu = Menu(build_menu(&st));
                let wifi = submenu(menu.0, M_CONN_WIFI);
                assert_eq!(enabled(wifi, M_DISC_WIFI), !busy);
                assert_eq!(text_at(wifi, 1), "断开 Wi-Fi");
            }
        }
    }

    #[test]
    fn native_connect_commands_disable_when_the_other_mode_is_authenticated() {
        unsafe {
            let menu = Menu(build_menu(&state(true, true, false)));
            assert!(enabled(submenu(menu.0, M_CONN_PPPOE), M_CONN_PPPOE));
            let mut st = state(true, false, false);
            st.pppoe_connected = true;
            let menu = Menu(build_menu(&st));
            assert!(enabled(submenu(menu.0, M_CONN_WIFI), M_CONN_WIFI));
        }
    }

    #[test]
    fn retained_dhcp_session_allows_reconnect_and_explicit_logout() {
        for wifi_port_up in [false, true] {
            let mut st = state(wifi_port_up, false, false);
            st.dhcp_session_active = true;
            unsafe {
                let menu = Menu(build_menu(&st));
                let wifi = submenu(menu.0, M_CONN_WIFI);
                assert!(enabled(wifi, M_CONN_WIFI));
                assert!(enabled(wifi, M_DISC_WIFI));
                assert!(enabled(submenu(menu.0, M_CONN_PPPOE), M_CONN_PPPOE));
                assert_eq!(text_at(wifi, 1), if wifi_port_up {
                    "断开 Wi-Fi"
                } else {
                    "断开认证（Wi-Fi 已断开）"
                });
            }
        }
    }

    #[test]
    fn busy_native_menu_disables_all_connection_commands() {
        for wifi_port_up in [false, true] {
            for dhcp_connected in [false, true] {
                for pppoe_connected in [false, true] {
                    let mut st = state(wifi_port_up, dhcp_connected, true);
                    st.pppoe_connected = pppoe_connected;
                    unsafe {
                        let menu = Menu(build_menu(&st));
                        assert!(!menu.0.is_null());
                        for (command, ids) in [
                            (M_CONN_PPPOE, [M_CONN_PPPOE, M_DISC_PPPOE]),
                            (M_CONN_WIFI, [M_CONN_WIFI, M_DISC_WIFI]),
                        ] {
                            let sub = submenu(menu.0, command);
                            for id in ids {
                                assert!(!enabled(sub, id), "busy command {id} must be disabled");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn vpn_process_lifecycle_disables_exit_keep_but_keeps_hide_available() {
        for phase in 0..5 {
            let mut st=state(false,false,false);
            st.vpn.connected=phase==1;st.vpn.waiting_code=phase==2;
            st.vpn.busy=phase==3;st.vpn.cleanup_pending=phase==4;
            unsafe {
                let menu=Menu(build_menu(&st));
                assert_eq!(enabled(menu.0,M_EXIT_KEEP),phase==0);
                assert!(enabled(menu.0,M_HIDE));
                let vpn=submenu(menu.0,M_CONN_VPN);
                assert_eq!(enabled(vpn,M_CONN_VPN),phase==0);
                assert_eq!(enabled(vpn,M_DISC_VPN),phase!=0);
                for command in [M_SHOW,M_MONITOR,M_SETTINGS,M_LOGS,M_JWC,M_RESOURCES,M_EXIT_DISC] {
                    assert!(enabled(menu.0,command));
                }
            }
        }
    }
    #[test]fn main_menu_matches_the_compact_design_and_keeps_details_with_their_line(){
        let mut st=state(true,true,false);st.title="合成校园客户端".into();st.ipv4_pppoe="192.0.2.1".into();st.ipv4_dhcp="192.0.2.2".into();st.wired_traffic="下载 1 MB / 上传 2 KB".into();st.wifi_traffic="下载 3 MB / 上传 4 KB".into();
        unsafe{let menu=Menu(build_menu(&st));assert_eq!(GetMenuItemCount(menu.0),17);assert_eq!(text_at(menu.0,0),st.title);
            for index in 0..GetMenuItemCount(menu.0){let text=text_at(menu.0,index as u32);assert!(!text.contains("192.0.2")&&!text.contains("本次校园认证流量"));}
            let wired=submenu(menu.0,M_CONN_PPPOE);let wifi=submenu(menu.0,M_CONN_WIFI);
            assert!((0..GetMenuItemCount(wired)).any(|index|text_at(wired,index as u32).contains("192.0.2.1")));
            assert!((0..GetMenuItemCount(wifi)).any(|index|text_at(wifi,index as u32).contains("192.0.2.2")));}
    }
    #[test]fn retained_wired_authentication_is_not_reported_as_confirmed_online(){
        let mut st=state(false,false,false);st.pppoe_session_active=true;
        unsafe{let menu=Menu(build_menu(&st));let wired=submenu(menu.0,M_CONN_PPPOE);assert!(enabled(wired,M_DISC_PPPOE)&&!enabled(wired,M_CONN_PPPOE));
            assert!((0..GetMenuItemCount(menu.0)).any(|index|text_at(menu.0,index as u32)=="有线 · 认证待确认"));}
    }
    #[test]fn disconnecting_vpn_is_distinct_and_cannot_queue_another_disconnect(){
        let mut st=state(false,false,false);st.vpn.busy=true;st.vpn.disconnecting=true;
        unsafe{let menu=Menu(build_menu(&st));assert!(!enabled(submenu(menu.0,M_CONN_VPN),M_DISC_VPN));assert!(!enabled(menu.0,M_EXIT_KEEP));assert!((0..GetMenuItemCount(menu.0)).any(|index|text_at(menu.0,index as u32)=="VPN · 正在断开"));}
    }
}
