//! 仅在缺少指定条目时创建当前用户的 PPPoE 电话簿项，不查询或执行拨号。
use std::path::PathBuf;
use windows_sys::Win32::NetworkManagement::Rras::{
    RasEnumDevicesW, RasGetEntryPropertiesW, RasSetEntryPropertiesW, RasValidateEntryNameW,
    RASDEVINFOW, RASENTRYW, RASET_Broadband, RASFP_Ppp, RASNP_Ip, RASNP_Ipv6,
    RASEDM_DialAll, RASEO_RemoteDefaultGateway, RASEO2_IPv6RemoteDefaultGateway, ET_Optional,
};

fn wide(value: &str) -> Vec<u16> {value.encode_utf16().chain(Some(0)).collect()}
fn text(value: &[u16]) -> String {
    String::from_utf16_lossy(&value[..value.iter().position(|&c|c==0).unwrap_or(value.len())])
}
fn error(action: &str, code: u32) -> String {
    match code {
        5|740|1314=>format!("{}失败：请使用管理员权限运行",action),
        _=>format!("{}失败（系统错误 {}）",action,code),
    }
}
fn validate(name: &str) -> Result<(),String> {
    if name.trim().is_empty() || name.encode_utf16().count()>256 || name.chars().any(|c|c.is_control()) {
        Err("宽带连接名称为空、过长或包含控制字符".into())
    } else {Ok(())}
}

#[derive(Clone, Copy, PartialEq)]
enum Entry {Missing, Broadband, Other}

fn ensure_with(name: &str, mut lookup: impl FnMut()->Result<Entry,String>,
    device: impl FnOnce()->Result<Option<String>,String>,
    create: impl FnOnce(&str,&str)->Result<(),String>) -> Result<(),String> {
    validate(name)?;
    match lookup()? {
        Entry::Broadband=>return Ok(()),
        Entry::Other=>return Err("同名连接不是 PPPoE 宽带连接，未修改已有连接".into()),
        Entry::Missing=>{},
    }
    let device=device()?.ok_or("未检测到 PPPoE 适配器，请检查 WAN Miniport (PPPOE) 驱动")?;
    // 设备枚举后再次检查；已有连接不能被自动创建路径覆盖。
    match lookup()? {
        Entry::Broadband=>Ok(()),
        Entry::Other=>Err("同名连接已存在且不是 PPPoE，未修改已有连接".into()),
        Entry::Missing=>create(name,&device),
    }
}

/// 已有 PPPoE 原样保留；缺失时仅写当前用户的 rasphone.pbk。
pub fn ensure_entry(name: &str) -> Result<(),String> {
    validate(name)?;
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return match std::env::var("SRUN_TEST_RAS_CREATE").as_deref() {
            Ok("ok")=>Ok(()),
            Ok("fail")=>Err("隔离测试宽带连接创建失败".into()),
            _=>Err("隔离测试未授权创建宽带连接".into()),
        };
    }
    let name=name.trim();
    ensure_with(name,||lookup(None,name),pppoe_device,create_user_entry)
}

fn lookup(phonebook: Option<&[u16]>, name: &str) -> Result<Entry,String> {
    let name=wide(name);let phonebook=phonebook.map_or(std::ptr::null(),|p|p.as_ptr());
    unsafe {
        match RasValidateEntryNameW(phonebook,name.as_ptr()) {
            0|622=>return Ok(Entry::Missing),
            183=>{},
            code=>return Err(error("检查宽带连接名称",code)),
        }
        let size=std::mem::size_of::<RASENTRYW>();
        let mut rows=vec![RASENTRYW::default();1];let mut bytes=size as u32;
        for _ in 0..3 {
            rows[0].dwSize=size as u32;
            let code=RasGetEntryPropertiesW(phonebook,name.as_ptr(),rows.as_mut_ptr(),&mut bytes,std::ptr::null_mut(),std::ptr::null_mut());
            if code==0 {return Ok(if rows[0].dwType==RASET_Broadband {Entry::Broadband}else{Entry::Other});}
            if code!=603 {return Err(error("读取已有宽带连接",code));}
            let count=(bytes as usize).div_ceil(size).max(1);
            if count>1024 {return Err("宽带连接属性大小异常".into());}
            rows.resize(count,RASENTRYW::default());bytes=(rows.len()*size) as u32;
        }
    }
    Err("宽带连接属性持续变化，请重试".into())
}

fn pppoe_device() -> Result<Option<String>,String> {
    let size=std::mem::size_of::<RASDEVINFOW>();
    let mut rows=vec![RASDEVINFOW::default();8];let mut bytes=(rows.len()*size) as u32;let mut count=0;
    unsafe {
        for _ in 0..3 {
            rows[0].dwSize=size as u32;
            let code=RasEnumDevicesW(rows.as_mut_ptr(),&mut bytes,&mut count);
            if code==0 {
                return Ok(rows.iter().take(count as usize)
                    .find(|r|text(&r.szDeviceType).eq_ignore_ascii_case("pppoe"))
                    .map(|r|text(&r.szDeviceName)).filter(|n|!n.is_empty()));
            }
            if code!=603 {return Err(error("枚举 PPPoE 适配器",code));}
            let len=(bytes as usize).div_ceil(size).max(1);
            if len>4096 {return Err("RAS 设备数量异常".into());}
            rows.resize(len,RASDEVINFOW::default());bytes=(rows.len()*size) as u32;
        }
    }
    Err("PPPoE 设备列表持续变化，请重试".into())
}

fn user_phonebook() -> Result<PathBuf,String> {
    use windows_sys::Win32::UI::Shell::{SHGetFolderPathW,CSIDL_APPDATA,SHGFP_TYPE_CURRENT};
    let mut path=[0u16;260];
    let code=unsafe{SHGetFolderPathW(std::ptr::null_mut(),CSIDL_APPDATA as i32,std::ptr::null_mut(),SHGFP_TYPE_CURRENT as u32,path.as_mut_ptr())};
    if code<0 {return Err("无法确定当前用户的宽带电话簿目录".into());}
    let base=text(&path);if base.is_empty(){return Err("当前用户数据目录为空，未创建宽带连接".into());}
    Ok(PathBuf::from(base).join("Microsoft/Network/Connections/Pbk/rasphone.pbk"))
}

fn copy_text(dest: &mut [u16], value: &str) -> Result<(),String> {
    let value=wide(value);
    if value.len()>dest.len(){return Err("PPPoE 设备名称过长".into());}
    dest[..value.len()].copy_from_slice(&value);Ok(())
}
fn properties(device: &str) -> Result<RASENTRYW,String> {
    let mut entry=RASENTRYW::default();
    entry.dwSize=std::mem::size_of::<RASENTRYW>() as u32;
    entry.dwType=RASET_Broadband;entry.dwFramingProtocol=RASFP_Ppp;
    entry.dwfNetProtocols=RASNP_Ip|RASNP_Ipv6;entry.dwDialMode=RASEDM_DialAll;
    entry.dwfOptions=RASEO_RemoteDefaultGateway;
    entry.dwfOptions2=RASEO2_IPv6RemoteDefaultGateway;
    entry.dwEncryptionType=ET_Optional;
    copy_text(&mut entry.szDeviceType,"PPPoE")?;copy_text(&mut entry.szDeviceName,device)?;
    Ok(entry)
}
fn create_user_entry(name: &str, device: &str) -> Result<(),String> {
    let path=user_phonebook()?;
    std::fs::create_dir_all(path.parent().ok_or("宽带电话簿目录无效")?).map_err(|e|format!("创建用户宽带电话簿目录失败：{}",e))?;
    let path=wide(&path.to_string_lossy());
    match lookup(Some(&path),name)? {
        Entry::Broadband=>return Ok(()),
        Entry::Other=>return Err("用户电话簿已有同名非 PPPoE 连接，未修改".into()),
        Entry::Missing=>{},
    }
    let entry=properties(device)?;let name_w=wide(name);
    let code=unsafe{RasSetEntryPropertiesW(path.as_ptr(),name_w.as_ptr(),&entry,entry.dwSize,std::ptr::null(),0)};
    if code!=0{return Err(error("创建用户 PPPoE 宽带连接",code));}
    if lookup(Some(&path),name)?==Entry::Broadband {Ok(())}else{Err("系统尚未确认新建 PPPoE 连接".into())}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn existing_broadband_does_not_enumerate_devices_or_write() {
        assert!(ensure_with("existing",||Ok(Entry::Broadband),||panic!("must not enumerate"),|_,_|panic!("must not write")).is_ok());
    }
    #[test] fn existing_other_connection_is_not_overwritten() {
        assert!(ensure_with("vpn",||Ok(Entry::Other),||panic!("must not enumerate"),|_,_|panic!("must not write")).unwrap_err().contains("未修改"));
    }
    #[test] fn missing_pppoe_device_prevents_write() {
        assert!(ensure_with("new",||Ok(Entry::Missing),||Ok(None),|_,_|panic!("must not write")).unwrap_err().contains("适配器"));
    }
    #[test] fn write_failure_remains_visible() {
        assert_eq!(ensure_with("new",||Ok(Entry::Missing),||Ok(Some("WAN Miniport (PPPOE)".into())),|_,_|Err("denied".into())).unwrap_err(),"denied");
    }
    #[test] fn successful_creation_targets_requested_name_and_device() {
        let mut writes=0;
        ensure_with("srun-test",||Ok(Entry::Missing),||Ok(Some("WAN Miniport (PPPOE)".into())),|name,device|{assert_eq!(name,"srun-test");assert_eq!(device,"WAN Miniport (PPPOE)");writes+=1;Ok(())}).unwrap();
        assert_eq!(writes,1);
    }
    #[test] fn connection_created_while_enumerating_is_preserved() {
        let mut lookups=0;
        ensure_with("new",||{lookups+=1;Ok(if lookups==1 {Entry::Missing}else{Entry::Broadband})},||Ok(Some("device".into())),|_,_|panic!("must not overwrite")).unwrap();
    }
    #[test] fn creation_properties_are_broadband_not_a_vpn() {
        let e=properties("WAN Miniport (PPPOE)").unwrap();
        let kind=e.dwType;let protocol=e.dwFramingProtocol;let nets=e.dwfNetProtocols;
        assert_eq!(kind,RASET_Broadband);assert_eq!(protocol,RASFP_Ppp);assert_eq!(nets,RASNP_Ip|RASNP_Ipv6);
        assert_eq!(text(&e.szDeviceType),"PPPoE");assert_eq!(text(&e.szDeviceName),"WAN Miniport (PPPOE)");
        assert!(e.szLocalPhoneNumber.iter().all(|&c|c==0));
    }
    #[test] fn invalid_name_is_rejected_before_system_calls() {
        for name in ["","bad\0name","bad\r\nname"] {
            assert!(ensure_with(name,||panic!("must not query"),||panic!("must not enumerate"),|_,_|panic!("must not write")).is_err());
        }
    }
}
