/// 按网卡匹配取地址：DHCP 无线时应取「连接到指定 SSID 的那块无线网卡」的地址，
/// 而不是"第一个非回环网卡"（后者会拿到以太网/虚拟网卡的 172.x 地址）。
///
/// 做法：GetAdaptersAddresses 枚举适配器时，对 IfType==71(IEEE80211) 且 Up 的网卡，
/// 用它的 AdapterName（"{GUID}"）去 WLAN API 查「当前连接的 SSID」，与目标 SSID 比对。
use windows_sys::Win32::NetworkManagement::WiFi::{
    wlan_intf_opcode_current_connection, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
    WlanOpenHandle, WlanQueryInterface, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
};
use windows_sys::core::GUID;

/// "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" → GUID
pub fn parse_guid(s: &str) -> Option<GUID> {
    let s=s.trim();
    let t=if s.starts_with('{') && s.ends_with('}') {&s[1..s.len()-1]}
        else if s.starts_with('{') || s.ends_with('}') {return None;} else {s};
    let p: Vec<&str> = t.split('-').collect();
    if p.len() != 5 || p.iter().zip([8,4,4,4,12]).any(|(part,len)|part.len()!=len || !part.bytes().all(|b|b.is_ascii_hexdigit())) {
        return None;
    }
    let d1 = u32::from_str_radix(p[0], 16).ok()?;
    let d2 = u16::from_str_radix(p[1], 16).ok()?;
    let d3 = u16::from_str_radix(p[2], 16).ok()?;
    let mut d4 = [0u8; 8];
    let tail = format!("{}{}", p[3], p[4]);
    if tail.len() != 16 {
        return None;
    }
    for i in 0..8 {
        d4[i] = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    })
}

fn wlan_error(action: &str, code: u32) -> String {
    match code {
        5|740|1314=>format!("{}失败：请使用管理员权限运行",action),
        1062|1722|1753=>format!("{}失败：无线网络服务未启动或不可用（{}）",action,code),
        87=>format!("{}失败：目标无线网卡参数无效（87）",action),
        1168=>format!("{}失败：找不到本次连接的无线网卡（1168）",action),
        _=>format!("{}失败（系统错误 {}）",action,code),
    }
}

struct Client(windows_sys::Win32::Foundation::HANDLE);
impl Client {
    fn open() -> Result<Self,String> {
        unsafe {
            let mut handle=std::ptr::null_mut();let mut version=0;
            let rc=WlanOpenHandle(2,std::ptr::null(),&mut version,&mut handle);
            if rc!=0 {Err(wlan_error("打开无线网络服务",rc))} else {Ok(Self(handle))}
        }
    }
}
impl Drop for Client { fn drop(&mut self) { unsafe { WlanCloseHandle(self.0,std::ptr::null()); } } }

/// 只读关联状态：精确接口和目标 SSID；错误/过渡状态不能伪装成明确断开。
pub fn association_state(iface: Option<&str>, ssid: &str) -> Result<bool,String> {
    let selected=iface.map(str::trim).filter(|id|!id.is_empty() && !id.eq_ignore_ascii_case("auto"));
    let explicit=selected.map(|id|parse_guid(id).ok_or_else(||"无线网卡 GUID 无效".to_string())).transpose()?;
    let wanted=if ssid.trim().is_empty() {"NCHU_Wireless"} else {ssid.trim()};
    let client=Client::open()?;
    let targets=if let Some(guid)=explicit {vec![guid]} else {
        unsafe {
            let mut list=std::ptr::null_mut();
            let rc=WlanEnumInterfaces(client.0,std::ptr::null(),&mut list);
            if rc!=0 {return Err(wlan_error("枚举无线网卡",rc));}
            if list.is_null() {return Err("无线网卡列表响应无效".into());}
            let targets=std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(),(*list).dwNumberOfItems as usize)
                .iter().map(|item|item.InterfaceGuid).collect();
            WlanFreeMemory(list as *mut _);
            targets
        }
    };
    association_from(&targets,|guid|query_association(client.0,guid,wanted))
}

fn association_from(targets: &[GUID], mut query: impl FnMut(&GUID)->Result<bool,String>) -> Result<bool,String> {
    if targets.is_empty() {return Err("没有可查询的无线网卡".into());}
    let mut error=None;
    for guid in targets {
        match query(guid) {
            Ok(true)=>return Ok(true),
            Ok(false)=>{},
            Err(message)=>if error.is_none() {error=Some(message);},
        }
    }
    if let Some(error)=error {Err(error)} else {Ok(false)}
}

fn query_association(handle: windows_sys::Win32::Foundation::HANDLE, guid: &GUID, ssid: &str) -> Result<bool,String> {
    use windows_sys::Win32::NetworkManagement::WiFi::{wlan_interface_state_connected,wlan_interface_state_disconnected};
    match query_state(handle,guid)? {
        state if state==wlan_interface_state_disconnected=>return Ok(false),
        state if state!=wlan_interface_state_connected=>return Err("无线网卡关联状态尚未稳定".into()),
        _=>{},
    }
    unsafe {
        let mut size=0;let mut data=std::ptr::null_mut();let mut value_type=0;
        let rc=WlanQueryInterface(handle,guid,wlan_intf_opcode_current_connection,std::ptr::null(),&mut size,&mut data,&mut value_type);
        let result=if rc!=0 {Err(wlan_error("查询指定 Wi-Fi 关联",rc))}
            else if data.is_null() || size<std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() as u32 {Err("Wi-Fi 关联响应无效".into())}
            else {
                let current=&*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                let n=current.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize;
                if n>32 {Err("Wi-Fi SSID 长度异常".into())}
                else {Ok(&current.wlanAssociationAttributes.dot11Ssid.ucSSID[..n]==ssid.as_bytes())}
            };
        if !data.is_null() {WlanFreeMemory(data);}
        result
    }
}

/// 仅断开调用方冻结的本次会话接口，不枚举或回退到其它无线网卡。
pub fn disconnect_on(guid: &GUID) -> Result<(),String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止真实断开无线网络".into());
    }
    use windows_sys::Win32::NetworkManagement::WiFi::WlanDisconnect;
    let client=Client::open()?;
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(5);
    unsafe {
        disconnect_with(guid,
            |target|query_state(client.0,target),
            |target|{
                let rc=WlanDisconnect(client.0,target,std::ptr::null());
                if rc==0 {Ok(())} else {Err(wlan_error("断开指定 Wi-Fi",rc))}
            },
            ||{
                let left=deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {return false;}
                std::thread::sleep(left.min(std::time::Duration::from_millis(100)));
                true
            })
    }
}

fn query_state(handle: windows_sys::Win32::Foundation::HANDLE, guid: &GUID) -> Result<i32,String> {
    use windows_sys::Win32::NetworkManagement::WiFi::wlan_intf_opcode_interface_state;
    unsafe {
        let mut size=0;let mut data=std::ptr::null_mut();let mut value_type=0;
        let rc=WlanQueryInterface(handle,guid,wlan_intf_opcode_interface_state,std::ptr::null(),&mut size,&mut data,&mut value_type);
        let result=if rc!=0 {Err(wlan_error("查询指定 Wi-Fi 状态",rc))}
            else if data.is_null() || size<std::mem::size_of::<i32>() as u32 {Err("无线网卡状态响应无效，未确认断开".into())}
            else {Ok(*(data as *const i32))};
        if !data.is_null() {WlanFreeMemory(data);}
        result
    }
}

fn disconnect_with(
    guid: &GUID,
    mut state: impl FnMut(&GUID) -> Result<i32,String>,
    mut disconnect: impl FnMut(&GUID) -> Result<(),String>,
    mut wait: impl FnMut()->bool,
) -> Result<(),String> {
    use windows_sys::Win32::NetworkManagement::WiFi::wlan_interface_state_disconnected;
    if state(guid)?==wlan_interface_state_disconnected {return Ok(());}
    if let Err(error)=disconnect(guid) {
        // 其它线程恰好完成断开也可幂等成功；查询失败不能被当成已断开。
        return if state(guid)==Ok(wlan_interface_state_disconnected) {Ok(())} else {Err(error)};
    }
    for _ in 0..50 {
        if state(guid)?==wlan_interface_state_disconnected {return Ok(());}
        if !wait() {break;}
    }
    if state(guid)?==wlan_interface_state_disconnected {Ok(())}
    else {Err("Wi-Fi 断开请求已发送，5 秒内未确认指定网卡断开".into())}
}

/// 查某块无线网卡当前连的 SSID（未连接返回 None）
pub fn wlan_ssid_of(guid: &GUID) -> Option<String> {
    unsafe {
        let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        let mut neg: u32 = 0;
        if WlanOpenHandle(2, std::ptr::null(), &mut neg, &mut h) != 0 {
            return None;
        }
        let mut sz: u32 = 0;
        let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut vt: i32 = 0;
        let rc = WlanQueryInterface(
            h,
            guid,
            wlan_intf_opcode_current_connection,
            std::ptr::null(),
            &mut sz,
            &mut data,
            &mut vt,
        );
        let mut out = None;
        if rc == 0 && !data.is_null() {
            if sz as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                let ca = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                let n = (ca.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize).min(32);
                if n > 0 {
                    out = Some(
                        String::from_utf8_lossy(&ca.wlanAssociationAttributes.dot11Ssid.ucSSID[..n])
                            .to_string(),
                    );
                }
            }
            WlanFreeMemory(data);
        } else if !data.is_null() {
            WlanFreeMemory(data);
        }
        WlanCloseHandle(h, std::ptr::null());
        out
    }
}

/// 当前所有无线网卡的 (GUID, SSID, Up?)
pub fn wlan_interfaces() -> Vec<(GUID, Option<String>)> {
    let mut out = Vec::new();
    unsafe {
        let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        let mut neg: u32 = 0;
        if WlanOpenHandle(2, std::ptr::null(), &mut neg, &mut h) != 0 {
            return out;
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(h, std::ptr::null(), &mut list) == 0 && !list.is_null() {
            let n = (*list).dwNumberOfItems as usize;
            let arr = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);
            for it in arr {
                out.push((it.InterfaceGuid, wlan_ssid_of(&it.InterfaceGuid)));
            }
            WlanFreeMemory(list as *mut core::ffi::c_void);
        }
        WlanCloseHandle(h, std::ptr::null());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use windows_sys::Win32::NetworkManagement::WiFi::{wlan_interface_state_connected,wlan_interface_state_disconnected};

    fn target() -> GUID {parse_guid("{00000000-0000-0000-0000-000000000057}").unwrap()}

    #[test]
    fn disconnect_guid_parser_is_strict_and_handles_unicode_without_panicking() {
        for invalid in ["", "auto", "Wi-Fi", "{00000000-0000-0000-0000-000000000057", "0000000-0000-0000-0000-000000000057", "{00000000-0000-0000-0000-中00000000000}"] {
            assert!(parse_guid(invalid).is_none(),"{:?}",invalid);
        }
        assert_eq!(target().data4[7],0x57);
    }

    #[test]
    fn disconnect_uses_only_the_selected_guid_and_confirms_its_state() {
        let guid=target(); let queries=Cell::new(0);let sends=Cell::new(0);let waits=Cell::new(0);
        disconnect_with(&guid,|received|{
            assert_eq!(received.data4,guid.data4);
            let n=queries.get();queries.set(n+1);
            Ok(if n<2 {wlan_interface_state_connected} else {wlan_interface_state_disconnected})
        },|received|{assert_eq!(received.data4,guid.data4);sends.set(sends.get()+1);Ok(())},||{waits.set(waits.get()+1);true}).unwrap();
        assert_eq!(sends.get(),1);assert_eq!(queries.get(),3);assert_eq!(waits.get(),1);
    }

    #[test]
    fn disconnect_is_idempotent_and_never_sends_when_state_is_unknown() {
        disconnect_with(&target(),|_|Ok(wlan_interface_state_disconnected),|_|panic!("already disconnected must not send"),||panic!("must not wait")).unwrap();
        let error=disconnect_with(&target(),|_|Err("synthetic WLAN service unavailable".into()),|_|panic!("unknown state must not send"),||panic!("must not wait")).unwrap_err();
        assert!(error.contains("unavailable"));
    }

    #[test]
    fn disconnect_errors_and_timeout_do_not_become_success_or_global_fallback() {
        let error=disconnect_with(&target(),|_|Ok(wlan_interface_state_connected),|_|Err(wlan_error("断开",5)),||panic!("denied call must not poll")).unwrap_err();
        assert!(error.contains("请使用管理员权限运行"));
        let sends=Cell::new(0);let waits=Cell::new(0);
        let error=disconnect_with(&target(),|_|Ok(wlan_interface_state_connected),|_|{sends.set(sends.get()+1);Ok(())},||{waits.set(waits.get()+1);true}).unwrap_err();
        assert!(error.contains("未确认"));assert_eq!(sends.get(),1);assert_eq!(waits.get(),50);
        let polls=Cell::new(0);
        assert!(disconnect_with(&target(),|_|{polls.set(polls.get()+1);Ok(wlan_interface_state_connected)},|_|Ok(()),||false).is_err());
        assert_eq!(polls.get(),3);
    }

    #[test]
    fn association_errors_remain_unknown_and_targets_are_not_replaced() {
        let selected=target();let calls=Cell::new(0);
        assert_eq!(association_from(&[selected],|received|{calls.set(calls.get()+1);assert_eq!(received.data4,selected.data4);Ok(false)}).unwrap(),false);
        assert_eq!(calls.get(),1);
        assert!(association_from(&[selected],|_|Err("synthetic permission denied".into())).is_err());
        assert!(association_from(&[],|_|panic!("no targets")).is_err());
        assert_eq!(association_from(&[selected],|_|Ok(true)).unwrap(),true);
    }
}
