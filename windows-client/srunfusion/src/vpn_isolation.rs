//! Session-scoped whole-machine isolation. Nothing is persisted in Windows Firewall.
use std::net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr,ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

#[derive(Clone,Debug)]
pub struct Plan {pub target:Ipv4Addr,dns:Vec<IpAddr>,application:PathBuf}
#[derive(Clone,Debug,PartialEq,Eq)]
enum Permit {Loopback,Tunnel(Ipv4Addr),Dns(IpAddr,u8),Dhcp(u16,u16)}
impl Plan {
    pub fn endpoint(host:&str,target:Option<Ipv4Addr>)->Result<Self,String>{
        Ok(Self{target:resolve(host,target)?,dns:Vec::new(),application:PathBuf::new()})
    }
    pub fn prepare(host:&str,target:Option<Ipv4Addr>)->Result<Self,String>{
        let target=resolve(host,target)?;
        Ok(Self{target,dns:dns_servers()?,application:std::env::current_exe().map_err(|e|format!("无法识别 VPN 程序：{e}"))?})
    }
    fn permits(&self,v6:bool)->Vec<Permit>{
        let mut rules=vec![Permit::Loopback];
        if !v6{rules.push(Permit::Tunnel(self.target));}
        for &dns in &self.dns{if dns.is_ipv6()==v6{for protocol in [6,17]{rules.push(Permit::Dns(dns,protocol));}}}
        rules.push(if v6{Permit::Dhcp(546,547)}else{Permit::Dhcp(68,67)});rules
    }
}
fn resolve(host:&str,target:Option<Ipv4Addr>)->Result<Ipv4Addr,String>{
    if let Some(ip)=target{return valid_target(ip).then_some(ip).ok_or_else(||"VPN 服务器 IPv4 无效".into());}
    let host=host.to_owned();let(send,receive)=std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new().name("vpn-isolation-dns".into()).spawn(move||{
        let ip=(host.as_str(),443).to_socket_addrs().ok().and_then(|mut addresses|addresses.find_map(|a|if let SocketAddr::V4(a)=a{valid_target(*a.ip()).then_some(*a.ip())}else{None}));let _=send.send(ip);
    }).map_err(|e|format!("无法启动 VPN 地址解析：{e}"))?;
    receive.recv_timeout(Duration::from_secs(4)).map_err(|_|"VPN 服务器解析超时".to_string())?.ok_or_else(||"无法解析 VPN 服务器 IPv4".into())
}
fn valid_target(ip:Ipv4Addr)->bool{!ip.is_unspecified()&&!ip.is_loopback()&&!ip.is_multicast()&&!ip.is_broadcast()}
fn dns_servers()->Result<Vec<IpAddr>,String>{
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC,AF_INET,AF_INET6};
    let mut size=16*1024u32;let mut buffer=vec![0u64;size as usize/8];
    unsafe{
        let mut result=GetAdaptersAddresses(AF_UNSPEC as u32,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST,std::ptr::null(),buffer.as_mut_ptr().cast(),&mut size);
        if result==111{if size>1024*1024{return Err("系统网卡信息超过隔离计划上限".into());}buffer.resize((size as usize+7)/8,0);result=GetAdaptersAddresses(AF_UNSPEC as u32,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST,std::ptr::null(),buffer.as_mut_ptr().cast(),&mut size);}
        if result!=0{return Err(format!("读取隔离所需DNS失败：{result}"));}
        let mut adapter=buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();let mut servers=Vec::new();
        while !adapter.is_null(){let value=&*adapter;if value.OperStatus==1&&value.IfType!=24{
            let mut dns=value.FirstDnsServerAddress;while !dns.is_null(){let address=(*dns).Address.lpSockaddr;if !address.is_null(){let raw=address.cast::<u8>();let ip=if (*address).sa_family==AF_INET{let mut bytes=[0;4];std::ptr::copy_nonoverlapping(raw.add(4),bytes.as_mut_ptr(),4);Some(IpAddr::V4(Ipv4Addr::from(bytes)))}else if (*address).sa_family==AF_INET6{let mut bytes=[0;16];std::ptr::copy_nonoverlapping(raw.add(8),bytes.as_mut_ptr(),16);Some(IpAddr::V6(Ipv6Addr::from(bytes)))}else{None};if let Some(ip)=ip{if !ip.is_unspecified()&&!ip.is_loopback()&&!servers.contains(&ip){servers.push(ip);}}}dns=(*dns).Next;}
        }adapter=value.Next;}
        if servers.len()>64{return Err("DNS服务器数量超过隔离计划上限".into());}Ok(servers)
    }
}
fn failure(stage:&str,code:u32)->String{if code==5{format!("{stage}失败：整机仅校园内网模式需要以管理员权限运行客户端")}else{format!("{stage}失败：Windows WFP {code:#x}")}}
fn check(stage:&str,code:u32)->Result<(),String>{if code==0{Ok(())}else{Err(failure(stage,code))}}
fn unique_key()->Result<GUID,String>{let mut key=GUID::from_u128(0);let code=unsafe{windows_sys::Win32::System::Com::CoCreateGuid(&mut key)};if code<0{Err(format!("创建隔离会话标识失败：{code:#x}"))}else{Ok(key)}}
pub struct Guard {engine:HANDLE}
// The opaque WFP management handle is owned by exactly one temporary worker/UI slot.
unsafe impl Send for Guard {}
impl Guard {
    #[cfg(test)]pub fn simulated()->Self{Self{engine:std::ptr::null_mut()}}
    fn open()->Result<Self,String>{
        let session=FWPM_SESSION0{flags:FWPM_SESSION_FLAG_DYNAMIC,txnWaitTimeoutInMSec:3000,..Default::default()};let mut engine=std::ptr::null_mut();
        check("打开网络隔离会话",unsafe{FwpmEngineOpen0(std::ptr::null(),10,std::ptr::null(),&session,&mut engine)})?;Ok(Self{engine})
    }
    pub fn close(&mut self)->Result<(),String>{if self.engine.is_null(){return Ok(());}check("解除整机网络隔离",unsafe{FwpmEngineClose0(self.engine)})?;self.engine=std::ptr::null_mut();Ok(())}
    pub fn apply(plan:&Plan)->Result<Self,String>{
        if std::env::var_os("SRUN_TEST_MODE").is_some(){return Err("隔离测试禁止应用整机网络阻断".into());}
        Self::apply_scoped(plan,false)
    }
    fn apply_scoped(plan:&Plan,probe_only:bool)->Result<Self,String>{
        let mut guard=Self::open()?;check("开始网络隔离事务",unsafe{FwpmTransactionBegin0(guard.engine,0)})?;
        let result=(||unsafe{
            let key=guard.sublayer()?;let path:Vec<u16>=plan.application.as_os_str().encode_wide().chain(Some(0)).collect();let mut app=std::ptr::null_mut();
            check("读取 VPN 程序标识",FwpmGetAppIdFromFileName0(path.as_ptr(),&mut app))?;
            let filters:Result<(),String>=(||{for (layer,v6) in [(FWPM_LAYER_ALE_AUTH_CONNECT_V4,false),(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,false),(FWPM_LAYER_ALE_AUTH_CONNECT_V6,true),(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,true)]{
                for permit in plan.permits(v6){guard.filter(key,layer,Some(permit),app,probe_only)?;}guard.filter(key,layer,None,app,probe_only)?;
            }Ok(())})();FwpmFreeMemory0((&mut app as *mut *mut FWP_BYTE_BLOB).cast());filters?;
            check("提交网络隔离事务",FwpmTransactionCommit0(guard.engine))
        })();
        if let Err(error)=result{unsafe{FwpmTransactionAbort0(guard.engine)};let _=guard.close();return Err(error);}Ok(guard)
    }
    unsafe fn sublayer(&self)->Result<GUID,String>{
        let key=unique_key()?;let mut name:Vec<u16>="SrunFusion temporary campus isolation\0".encode_utf16().collect();
        let layer=FWPM_SUBLAYER0{subLayerKey:key,displayData:FWPM_DISPLAY_DATA0{name:name.as_mut_ptr(),description:std::ptr::null_mut()},weight:0x100,..Default::default()};
        check("建立网络隔离子层",FwpmSubLayerAdd0(self.engine,&layer,std::ptr::null_mut()))?;Ok(key)
    }
    unsafe fn filter(&self,key:GUID,layer:GUID,permit:Option<Permit>,app:*mut FWP_BYTE_BLOB,probe_only:bool)->Result<(),String>{
        let mut conditions=Vec::new();let mut v6=FWP_V6_ADDR_AND_MASK::default();
        let value=|field_key:GUID,kind,body|FWPM_FILTER_CONDITION0{fieldKey:field_key,matchType:FWP_MATCH_EQUAL,conditionValue:FWP_CONDITION_VALUE0{r#type:kind,Anonymous:body}};
        let protocol=|p|value(FWPM_CONDITION_IP_PROTOCOL,FWP_UINT8,FWP_CONDITION_VALUE0_0{uint8:p});
        let port=|field,p|value(field,FWP_UINT16,FWP_CONDITION_VALUE0_0{uint16:p});
        if probe_only&&!matches!(permit,Some(Permit::Tunnel(_))){conditions.push(value(FWPM_CONDITION_ALE_APP_ID,FWP_BYTE_BLOB_TYPE,FWP_CONDITION_VALUE0_0{byteBlob:app}));}
        match &permit{
            Some(Permit::Loopback)=>conditions.push(FWPM_FILTER_CONDITION0{fieldKey:FWPM_CONDITION_FLAGS,matchType:FWP_MATCH_FLAGS_ALL_SET,conditionValue:FWP_CONDITION_VALUE0{r#type:FWP_UINT32,Anonymous:FWP_CONDITION_VALUE0_0{uint32:FWP_CONDITION_FLAG_IS_LOOPBACK}}}),
            Some(Permit::Tunnel(ip))=>{conditions.push(value(FWPM_CONDITION_ALE_APP_ID,FWP_BYTE_BLOB_TYPE,FWP_CONDITION_VALUE0_0{byteBlob:app}));conditions.push(value(FWPM_CONDITION_IP_REMOTE_ADDRESS,FWP_UINT32,FWP_CONDITION_VALUE0_0{uint32:u32::from_be_bytes(ip.octets())}));conditions.push(protocol(6));conditions.push(port(FWPM_CONDITION_IP_REMOTE_PORT,443));},
            Some(Permit::Dns(ip,p))=>{let address=match ip{IpAddr::V4(ip)=>value(FWPM_CONDITION_IP_REMOTE_ADDRESS,FWP_UINT32,FWP_CONDITION_VALUE0_0{uint32:u32::from_be_bytes(ip.octets())}),IpAddr::V6(ip)=>{v6.addr=ip.octets();v6.prefixLength=128;value(FWPM_CONDITION_IP_REMOTE_ADDRESS,FWP_V6_ADDR_MASK,FWP_CONDITION_VALUE0_0{v6AddrMask:&mut v6})}};conditions.extend([address,protocol(*p),port(FWPM_CONDITION_IP_REMOTE_PORT,53)]);},
            Some(Permit::Dhcp(local,remote))=>conditions.extend([protocol(17),port(FWPM_CONDITION_IP_LOCAL_PORT,*local),port(FWPM_CONDITION_IP_REMOTE_PORT,*remote)]),None=>{},
        }
        let mut weight=if permit.is_some(){100u64}else{1u64};let mut name:Vec<u16>="SrunFusion temporary campus rule\0".encode_utf16().collect();
        let rule=FWPM_FILTER0{displayData:FWPM_DISPLAY_DATA0{name:name.as_mut_ptr(),description:std::ptr::null_mut()},layerKey:layer,subLayerKey:key,weight:FWP_VALUE0{r#type:FWP_UINT64,Anonymous:FWP_VALUE0_0{uint64:&mut weight}},numFilterConditions:conditions.len()as u32,filterCondition:conditions.as_mut_ptr(),action:FWPM_ACTION0{r#type:if permit.is_some(){FWP_ACTION_PERMIT}else{FWP_ACTION_BLOCK},..Default::default()},..Default::default()};
        check("添加网络隔离规则",FwpmFilterAdd0(self.engine,&rule,std::ptr::null_mut(),std::ptr::null_mut()))
    }
}
use std::os::windows::ffi::OsStrExt;
impl Drop for Guard{fn drop(&mut self){let _=self.close();}}

/// Adds no filters. It checks create-transaction/sublayer permissions and aborts.
pub fn check_permission()->Result<(),String>{
    if std::env::var_os("SRUN_TEST_MODE").is_some(){return Err("隔离测试禁止检查真实系统网络权限".into());}
    let mut guard=Guard::open()?;check("检查隔离事务权限",unsafe{FwpmTransactionBegin0(guard.engine,0)})?;
    let result=unsafe{guard.sublayer()};let aborted=unsafe{FwpmTransactionAbort0(guard.engine)};let closed=guard.close();result?;check("结束隔离权限检查",aborted)?;closed
}
pub fn permission_report(path:&std::path::Path)->Result<(),String>{
    let result=check_permission();let report=serde_json::json!({"permissionGranted":result.is_ok(),"error":result.err(),"filtersApplied":false,"networkChanged":false,"scope":"Empty dynamic WFP transaction; temporary sublayer is aborted, no traffic filter or VPN authentication."});
    std::fs::OpenOptions::new().write(true).create_new(true).open(path).and_then(|mut file|{use std::io::Write;file.write_all(serde_json::to_string_pretty(&report)?.as_bytes())}).map_err(|e|e.to_string())
}

/// Explicit diagnostic: filters are restricted to this executable, never the machine.
/// A separate watchdog owns the dynamic session and removes it after at most 10 s.
pub fn scoped_probe_report(path:&std::path::Path)->Result<(),String>{
    use std::io::Write;
    let mut output=std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|e.to_string())?;
    let mut filters_applied=false;let mut filters_released=false;
    let report=(||->Result<serde_json::Value,String>{
        check_permission()?;let plan=Plan::prepare("",Some(Ipv4Addr::new(203,0,113,7)))?;
        let mut guard=Guard::apply_scoped(&plan,true)?;filters_applied=true;let(done,finish)=std::sync::mpsc::channel();
        let watchdog=std::thread::Builder::new().name("wfp-probe-watchdog".into()).spawn(move||{let _=finish.recv_timeout(Duration::from_secs(10));guard.close()}).map_err(|e|e.to_string())?;
        let started=std::time::Instant::now();
        let measured=(||->Result<_,String>{
            let blocked=std::net::TcpStream::connect_timeout(&"198.51.100.1:443".parse().unwrap(),Duration::from_millis(600)).err().and_then(|e|e.raw_os_error());
            let listener=std::net::TcpListener::bind("127.0.0.1:0").map_err(|e|e.to_string())?;
            let loopback=std::net::TcpStream::connect_timeout(&listener.local_addr().map_err(|e|e.to_string())?,Duration::from_millis(600)).is_ok();Ok((blocked,loopback))
        })();
        let _=done.send(());let restored=watchdog.join().map_err(|_|"隔离探针保护线程异常".to_string())?;
        restored?;filters_released=true;let(blocked,loopback)=measured?;
        let after=std::net::TcpStream::connect_timeout(&"198.51.100.1:443".parse().unwrap(),Duration::from_millis(200)).err().and_then(|e|e.raw_os_error());
        Ok(serde_json::json!({"passed":blocked==Some(10013)&&loopback&&after!=Some(10013),"blockedError":blocked,"loopbackAvailable":loopback,"afterError":after,"elapsedMs":started.elapsed().as_millis(),"filtersApplied":true,"filtersReleased":true}))
    })().unwrap_or_else(|error|serde_json::json!({"passed":false,"error":error,"filtersApplied":filters_applied,"filtersReleased":if !filters_applied||filters_released{Some(true)}else{None},"recovery":"Dynamic session is released by its independent ten-second watchdog or process exit; an unconfirmed close is never reported as successful."}));
    let body=serde_json::json!({"result":report,"scope":"Explicit current-executable-only WFP filters and documentation-reserved target; ten-second independent dynamic-session watchdog. Other programs and VPN sessions are outside these filters. Not whole-machine VPN acceptance."});
    output.write_all(serde_json::to_string_pretty(&body).map_err(|e|e.to_string())?.as_bytes()).map_err(|e|e.to_string())
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn only_tunnel_loopback_current_dns_and_dhcp_are_permitted(){
        let target="203.0.113.7".parse().unwrap();let p=Plan{target,dns:vec!["192.0.2.53".parse().unwrap(),"2001:db8::53".parse().unwrap()],application:PathBuf::from("synthetic.exe")};
        assert_eq!(p.permits(false),vec![Permit::Loopback,Permit::Tunnel(target),Permit::Dns("192.0.2.53".parse().unwrap(),6),Permit::Dns("192.0.2.53".parse().unwrap(),17),Permit::Dhcp(68,67)]);
        assert_eq!(p.permits(true),vec![Permit::Loopback,Permit::Dns("2001:db8::53".parse().unwrap(),6),Permit::Dns("2001:db8::53".parse().unwrap(),17),Permit::Dhcp(546,547)]);
        assert!(p.permits(true).iter().all(|r|!matches!(r,Permit::Tunnel(_))));
    }
    #[test]fn isolation_never_accepts_an_unspecified_or_loopback_vpn_endpoint(){for ip in [Ipv4Addr::UNSPECIFIED,Ipv4Addr::LOCALHOST,Ipv4Addr::BROADCAST,Ipv4Addr::new(239,1,2,3)]{assert!(resolve("not-resolved.invalid",Some(ip)).is_err());}assert!(resolve("not-resolved.invalid",Some(Ipv4Addr::new(203,0,113,7))).is_ok());}
}
