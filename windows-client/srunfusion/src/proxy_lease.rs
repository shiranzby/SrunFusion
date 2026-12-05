//! A reversible, per-user LAN PAC lease. All public calls belong on a worker.
//! This module never changes WinHTTP, routes, DNS or another connection profile.
use serde::{Deserialize, Serialize};
use srun_vpn_core::pac::FallbackPolicy;
use std::{fmt, fs, io::Write, path::PathBuf, sync::{Mutex, OnceLock}, time::{Duration, Instant}};
use windows_sys::Win32::{Foundation::{CloseHandle, FILETIME, GlobalFree}, Networking::WinInet::*, System::Threading::{GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION}};

pub(crate) const JOURNAL_NAME:&str="vpn-proxy-lease-v1.dpapi";
const MAX_PAC:usize=1024*1024;
const KNOWN_FLAGS:u32=PROXY_TYPE_DIRECT|PROXY_TYPE_PROXY|PROXY_TYPE_AUTO_PROXY_URL|PROXY_TYPE_AUTO_DETECT;
const OWNER:&str="srunfusion-vpn-proxy-v2";
const SETTINGS_KEY:&str="Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

#[derive(Clone,PartialEq,Eq,Serialize,Deserialize)]
struct RegistryPac{kind:u32,bytes:Vec<u8>}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
struct Settings {flags:u32,pac:String,server:String,bypass:String,#[serde(default)] registry_pac:Option<RegistryPac>}
impl fmt::Debug for Settings {fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.debug_struct("Settings").field("flags",&self.flags).field("pac_configured",&!self.pac.is_empty()).field("static_configured",&!self.server.is_empty()).finish_non_exhaustive()}}
#[derive(Clone, Debug)]
pub struct LeaseSnapshot {settings:Settings}
#[derive(Clone, Serialize, Deserialize)]
struct Journal {marker:String,pid:u32,born:u64,original:Settings,installed:Settings,applied:bool}
pub struct Lease {journal:Journal,done:bool}
impl fmt::Debug for Lease {fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.debug_struct("ProxyLease").field("owner_pid",&self.journal.pid).field("restored",&self.done).finish_non_exhaustive()}}

fn lock()->std::sync::MutexGuard<'static,()> {static LOCK:OnceLock<Mutex<()>>=OnceLock::new();LOCK.get_or_init(||Mutex::new(())).lock().unwrap_or_else(|e|e.into_inner())}
fn wide(value:&str)->Vec<u16>{value.encode_utf16().chain(Some(0)).collect()}
fn error(stage:&str)->String{format!("{stage}失败：{}",std::io::Error::last_os_error())}
fn journal_path()->PathBuf{crate::cfg::data_dir().join(JOURNAL_NAME)}
fn validate_settings(value:&Settings)->Result<(),String>{
    if value.flags&!KNOWN_FLAGS!=0||[&value.pac,&value.server,&value.bypass].iter().any(|s|s.len()>64*1024||s.contains('\0'))
        ||value.registry_pac.as_ref().is_some_and(|p|!matches!(p.kind,1|2)||p.bytes.len()>128*1024){return Err("系统代理配置超出支持范围，已保留原设置".into());}Ok(())
}
fn validate_pac_url(url:&str)->Result<(),String>{
    let valid=url.strip_prefix("http://127.0.0.1:").and_then(|rest|rest.strip_suffix("/proxy.pac")).and_then(|port|port.parse::<u16>().ok()).is_some_and(|port|port!=0);
    if valid{Ok(())}else{Err("本机 PAC 地址无效，未接管系统代理".into())}
}
fn installed(original:&Settings,url:&str)->Settings {let mut value=original.clone();value.flags=PROXY_TYPE_DIRECT|PROXY_TYPE_AUTO_PROXY_URL;value.pac=url.into();value.registry_pac=Some(RegistryPac{kind:1,bytes:wide(url).iter().flat_map(|v|v.to_le_bytes()).collect()});value}

fn registry_pac()->Result<Option<RegistryPac>,String>{
    let key=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey(SETTINGS_KEY).map_err(|_|"无法读取当前用户 PAC 登记".to_owned())?;
    match key.get_raw_value("AutoConfigURL"){
        Ok(value)=>Ok(Some(RegistryPac{kind:value.vtype as u32,bytes:value.bytes})),
        Err(error)if error.kind()==std::io::ErrorKind::NotFound=>Ok(None),Err(_)=>Err("无法读取当前用户 PAC 登记".into()),
    }
}
fn set_registry_pac(value:&Option<RegistryPac>)->Result<(),String>{
    let key=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey_with_flags(SETTINGS_KEY,winreg::enums::KEY_SET_VALUE).map_err(|_|"无法打开当前用户 PAC 登记供写入".to_owned())?;
    match value{
        Some(value)=>key.set_raw_value("AutoConfigURL",&winreg::RegValue{vtype:match value.kind{1=>winreg::enums::REG_SZ,2=>winreg::enums::REG_EXPAND_SZ,_=>return Err("原 PAC 登记类型不受支持".into())},bytes:value.bytes.clone()}).map_err(|_|"更新当前用户 PAC 登记失败".into()),
        None=>match key.delete_value("AutoConfigURL"){Ok(())=>Ok(()),Err(error)if error.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(_)=>Err("恢复原 PAC 登记失败".into())},
    }
}

trait Backend {
    fn query(&mut self)->Result<Settings,String>;
    fn set(&mut self,settings:&Settings)->Result<(),String>;
    fn notify(&mut self)->Result<(),String>;
}
struct WindowsBackend;
impl Backend for WindowsBackend {
    fn query(&mut self)->Result<Settings,String>{unsafe{
        let mut options=[INTERNET_PER_CONN_OPTIONW::default();4];
        for (slot,kind) in options.iter_mut().zip([INTERNET_PER_CONN_FLAGS,INTERNET_PER_CONN_AUTOCONFIG_URL,INTERNET_PER_CONN_PROXY_SERVER,INTERNET_PER_CONN_PROXY_BYPASS]){slot.dwOption=kind;}
        let mut list=INTERNET_PER_CONN_OPTION_LISTW{dwSize:std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>()as u32,dwOptionCount:4,pOptions:options.as_mut_ptr(),..Default::default()};
        let mut size=list.dwSize;
        let ok=InternetQueryOptionW(std::ptr::null(),INTERNET_OPTION_PER_CONNECTION_OPTION,&mut list as *mut _ as *mut _,&mut size);
        let result=(||{
            if ok==0{return Err(error("读取系统代理"));}
            let string=|pointer:*mut u16|->Result<String,String>{if pointer.is_null(){return Ok(String::new());}let mut len=0;while len<64*1024&&*pointer.add(len)!=0{len+=1;}if len==64*1024{return Err("系统代理字段过长，未接管".into());}String::from_utf16(std::slice::from_raw_parts(pointer,len)).map_err(|_|"系统代理字段编码无效".into())};
            let settings=Settings{flags:options[0].Value.dwValue,pac:string(options[1].Value.pszValue)?,server:string(options[2].Value.pszValue)?,bypass:string(options[3].Value.pszValue)?,registry_pac:registry_pac()?};
            validate_settings(&settings)?;Ok(settings)
        })();
        for option in &options[1..]{let pointer=option.Value.pszValue;if !pointer.is_null(){GlobalFree(pointer as *mut _);}}
        result
    }}
    fn set(&mut self,settings:&Settings)->Result<(),String>{unsafe{
        validate_settings(settings)?;
        let mut url=wide(&settings.pac);
        let mut options=[INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_FLAGS,Value:INTERNET_PER_CONN_OPTIONW_0{dwValue:settings.flags}},INTERNET_PER_CONN_OPTIONW{dwOption:INTERNET_PER_CONN_AUTOCONFIG_URL,Value:INTERNET_PER_CONN_OPTIONW_0{pszValue:url.as_mut_ptr()}}];
        let list=INTERNET_PER_CONN_OPTION_LISTW{dwSize:std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>()as u32,dwOptionCount:2,pOptions:options.as_mut_ptr(),..Default::default()};
        if InternetSetOptionW(std::ptr::null(),INTERNET_OPTION_PER_CONNECTION_OPTION,&list as *const _ as *const _,list.dwSize)==0{return Err(error("应用系统 PAC"));}
        // WinHTTP/Chromium can read AutoConfigURL separately from WinINet's
        // per-connection blob. Lease both views, including an inactive old URL.
        set_registry_pac(&settings.registry_pac)
    }}
    fn notify(&mut self)->Result<(),String>{unsafe{
        if InternetSetOptionW(std::ptr::null(),INTERNET_OPTION_SETTINGS_CHANGED,std::ptr::null(),0)==0{return Err(error("通知系统代理更新"));}
        if InternetSetOptionW(std::ptr::null(),INTERNET_OPTION_REFRESH,std::ptr::null(),0)==0{return Err(error("刷新系统代理"));}Ok(())
    }}
}

trait Storage {fn load(&mut self)->Result<Option<Journal>,String>;fn create(&mut self,journal:&Journal)->Result<(),String>;fn replace(&mut self,journal:&Journal)->Result<(),String>;fn clear(&mut self)->Result<(),String>;}
struct DiskStorage{path:PathBuf}
impl Default for DiskStorage{fn default()->Self{Self{path:journal_path()}}}
impl Storage for DiskStorage {
    fn load(&mut self)->Result<Option<Journal>,String>{
        let content=match fs::read(&self.path){Ok(value)=>value,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err("无法读取代理恢复记录，未接管系统设置".into())};
        if content.len()>2*1024*1024{return Err("代理恢复记录过大，未修改系统设置".into());}
        let encrypted=std::str::from_utf8(&content).map_err(|_|"代理恢复记录编码损坏，未修改系统设置")?;
        let plain=crate::cfg::unprotect(encrypted);if plain.is_empty(){return Err("无法解密当前用户的代理恢复记录，未修改系统设置".into());}
        let journal:Journal=serde_json::from_str(&plain).map_err(|_|"代理恢复记录损坏，未修改系统设置")?;
        validate_journal(&journal)?;Ok(Some(journal))
    }
    fn create(&mut self,journal:&Journal)->Result<(),String>{
        self.persist(journal,false)
    }
    fn replace(&mut self,journal:&Journal)->Result<(),String>{
        let previous=self.load()?.ok_or("代理恢复记录丢失，未修改系统设置")?;
        if !same_owner(&previous,journal){return Err("代理恢复记录已被另一租约替换，未修改系统设置".into());}
        self.persist(journal,true)
    }
    fn clear(&mut self)->Result<(),String>{match fs::remove_file(&self.path){Ok(())=>Ok(()),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(_)=>Err("清理代理恢复记录失败，请重试".into())}}
}
impl DiskStorage {
    fn persist(&mut self,journal:&Journal,replace:bool)->Result<(),String>{
        validate_journal(journal)?;let path=&self.path;
        if let Some(parent)=path.parent(){fs::create_dir_all(parent).map_err(|_|"创建代理恢复目录失败")?;}
        let plain=serde_json::to_string(journal).map_err(|_|"序列化代理恢复记录失败")?;let encrypted=crate::cfg::protect(&plain);if encrypted.is_empty(){return Err("加密代理恢复记录失败，未修改系统设置".into());}
        static SERIAL:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let serial=SERIAL.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        let tmp=path.with_extension(format!("{}.{}.{}.tmp",journal.pid,journal.born,serial));
        let result=(||{
            let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|_|"创建代理恢复临时文件失败")?;
            file.write_all(encrypted.as_bytes()).and_then(|_|file.sync_all()).map_err(|_|"写入代理恢复记录失败")?;drop(file);
            use std::os::windows::ffi::OsStrExt;
            let source=tmp.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();let target=path.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
            let flags=windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH|if replace{windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING}else{0};
            if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(source.as_ptr(),target.as_ptr(),flags)}==0{return Err("代理恢复记录已存在或无法提交，未修改系统设置".into());}
            Ok(())
        })();if result.is_err(){let _=fs::remove_file(tmp);}result
    }
}
fn same_owner(a:&Journal,b:&Journal)->bool{a.marker==b.marker&&a.pid==b.pid&&a.born==b.born&&a.original==b.original&&a.installed==b.installed}
fn validate_journal(journal:&Journal)->Result<(),String>{
    if journal.marker!=OWNER||journal.pid==0||journal.born==0{return Err("代理恢复记录不属于本客户端，未修改系统设置".into());}
    validate_settings(&journal.original)?;validate_settings(&journal.installed)?;validate_pac_url(&journal.installed.pac)?;
    if journal.installed!=installed(&journal.original,&journal.installed.pac){return Err("代理恢复记录校验失败，未修改系统设置".into());}Ok(())
}

fn process_birth(pid:u32)->Result<Option<u64>,String>{unsafe{
    let handle=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid);
    if handle.is_null(){let code=std::io::Error::last_os_error().raw_os_error();return if code==Some(87){Ok(None)}else{Err("无法确认代理租约进程状态，未修改系统设置".into())};}
    let mut code=0;let mut born=FILETIME::default();let mut exit=FILETIME::default();let mut kernel=FILETIME::default();let mut user=FILETIME::default();
    let ok=GetExitCodeProcess(handle,&mut code)!=0&&GetProcessTimes(handle,&mut born,&mut exit,&mut kernel,&mut user)!=0;CloseHandle(handle);
    if !ok{return Err("无法确认代理租约进程时间，未修改系统设置".into());}
    if code!=259{return Ok(None);}Ok(Some(((born.dwHighDateTime as u64)<<32)|born.dwLowDateTime as u64))
}}

/// Captures settings and materializes only the internet fallback, without writes.
pub fn prepare(preserve:bool)->Result<(FallbackPolicy,LeaseSnapshot),String>{
    let _lock=lock();
    if DiskStorage::default().load()?.is_some(){return Err("存在未清理的 VPN 代理租约，请先恢复后再连接".into());}
    let settings=WindowsBackend.query()?;
    let fallback=fallback(&settings,preserve,download_pac)?;
    Ok((fallback,LeaseSnapshot{settings}))
}

/// Read-back for bounded diagnostics; does not expose proxy URLs or credentials.
pub fn unchanged(snapshot:&LeaseSnapshot)->Result<bool,String>{
    let _lock=lock();Ok(WindowsBackend.query()?==snapshot.settings)
}
pub fn installed_matches(pac_url:&str)->Result<bool,String>{let _lock=lock();let settings=WindowsBackend.query()?;Ok(settings.pac==pac_url&&settings.flags==PROXY_TYPE_DIRECT|PROXY_TYPE_AUTO_PROXY_URL)}

pub fn apply(pac_url:&str,snapshot:&LeaseSnapshot)->Result<Lease,String>{
    let _lock=lock();let pid=std::process::id();let born=process_birth(pid)?.ok_or("无法确认当前进程，未接管系统代理")?;
    apply_with(&mut WindowsBackend,&mut DiskStorage::default(),pac_url,snapshot,pid,born)
}
fn apply_with(backend:&mut impl Backend,storage:&mut impl Storage,url:&str,snapshot:&LeaseSnapshot,pid:u32,born:u64)->Result<Lease,String>{
    validate_pac_url(url)?;
    if storage.load()?.is_some(){return Err("已有 VPN 代理租约，未覆盖现有设置".into());}
    if backend.query()?!=snapshot.settings{return Err("连接准备期间系统代理已改变，未接管；请重试连接".into());}
    let mut journal=Journal{marker:OWNER.into(),pid,born,original:snapshot.settings.clone(),installed:installed(&snapshot.settings,url),applied:false};
    storage.create(&journal)?;
    let result:Result<(),String>=(||{backend.set(&journal.installed)?;backend.notify()?;if backend.query()?!=journal.installed{return Err("系统 PAC 应用结果不一致".into());}journal.applied=true;storage.replace(&journal)?;Ok(())})();
    if let Err(failure)=result{
        let rollback=restore_inner(backend,storage,&journal,true).and_then(|notice|match notice{Some(notice)=>Err(notice),None=>Ok(())});
        return Err(match rollback{Ok(())=>format!("{failure}；已恢复原代理设置"),Err(reason)=>format!("{failure}；恢复尚未完成：{reason}")});
    }
    Ok(Lease{journal,done:false})
}

impl Lease {
    /// Restores only our exact snapshot. External edits are never overwritten.
    pub fn restore(&mut self)->Result<(),String>{let _lock=lock();self.restore_using(&mut WindowsBackend,&mut DiskStorage::default())}
    pub fn is_restored(&self)->bool{self.done}
    fn restore_using(&mut self,backend:&mut impl Backend,storage:&mut impl Storage)->Result<(),String>{
        if self.done{return Ok(());}
        let journal=storage.load()?.ok_or("代理恢复记录丢失，未覆盖当前系统设置")?;
        if !same_owner(&journal,&self.journal){return Err("代理租约归属已改变，未覆盖当前系统设置".into());}
        let notice=restore_inner(backend,storage,&journal,!journal.applied)?;
        self.done=true;
        if let Some(notice)=notice{Err(notice)}else{Ok(())}
    }
}
fn restore_with(backend:&mut impl Backend,storage:&mut impl Storage,journal:&Journal)->Result<(),String>{
    match restore_inner(backend,storage,journal,!journal.applied)?{Some(notice)=>Err(notice),None=>Ok(())}
}
fn restore_inner(backend:&mut impl Backend,storage:&mut impl Storage,journal:&Journal,allow_partial:bool)->Result<Option<String>,String>{
    let current=backend.query()?;
    if current==journal.original{backend.notify()?;storage.clear()?;return Ok(None);}
    let partial=allow_partial&&current.server==journal.original.server&&current.bypass==journal.original.bypass
        &&[journal.original.flags,journal.installed.flags].contains(&current.flags)
        &&[&journal.original.pac,&journal.installed.pac].contains(&&current.pac)
        &&[&journal.original.registry_pac,&journal.installed.registry_pac].contains(&&current.registry_pac);
    if current!=journal.installed&&!partial{
        if current.flags&PROXY_TYPE_AUTO_PROXY_URL!=0&&(current.pac==journal.installed.pac||current.registry_pac==journal.installed.registry_pac){
            return Err("系统仍使用本客户端 PAC，但其它代理字段已被更改；为保留新设置暂未覆盖，请在系统中解除本客户端 PAC 后重试清理".into());
        }
        storage.clear()?;return Ok(Some("系统代理已被其它程序或用户更改，已保留新设置；本客户端未覆盖".into()));
    }
    let mut restoring=journal.clone();restoring.applied=false;storage.replace(&restoring)?;
    backend.set(&journal.original)?;backend.notify()?;
    if backend.query()?!=journal.original{return Err("代理恢复结果不一致，保留恢复记录供重试".into());}storage.clear()?;Ok(None)
}

/// On a later launch, recover only a dead owner's journal, including PID reuse.
pub fn recover()->Result<bool,String>{
    let _lock=lock();let mut storage=DiskStorage::default();let Some(journal)=storage.load()? else{return Ok(false)};
    recover_with(&mut WindowsBackend,&mut storage,journal,process_birth)
}
/// Retry cleanup after apply returned an error whose rollback also failed.
/// Unlike startup recovery, this accepts only the calling process's own lease.
pub fn recover_current()->Result<bool,String>{
    let _lock=lock();let mut storage=DiskStorage::default();let Some(journal)=storage.load()? else{return Ok(false)};
    let pid=std::process::id();let born=process_birth(pid)?.ok_or("无法确认当前进程的代理清理归属")?;
    cleanup_current_with(&mut WindowsBackend,&mut storage,journal,pid,born)
}
fn cleanup_current_with(backend:&mut impl Backend,storage:&mut impl Storage,journal:Journal,pid:u32,born:u64)->Result<bool,String>{
    validate_journal(&journal)?;
    if journal.pid!=pid||journal.born!=born{return Err("待清理代理记录不属于当前进程，未修改系统设置".into());}
    restore_with(backend,storage,&journal)?;Ok(true)
}
fn recover_with(backend:&mut impl Backend,storage:&mut impl Storage,journal:Journal,identity:impl FnOnce(u32)->Result<Option<u64>,String>)->Result<bool,String>{
    validate_journal(&journal)?;
    if identity(journal.pid)?==Some(journal.born){return Err("另一个客户端仍持有 VPN 代理租约，未更改系统设置".into());}
    restore_with(backend,storage,&journal)?;Ok(true)
}

fn fallback(settings:&Settings,preserve:bool,fetch:impl FnOnce(&str)->Result<String,String>)->Result<FallbackPolicy,String>{
    if !preserve{return Ok(FallbackPolicy::Direct);}
    if settings.flags&PROXY_TYPE_AUTO_DETECT!=0{return Err("现有代理启用了自动发现（WPAD），暂不能保留该规则；已保留系统设置".into());}
    if settings.flags&PROXY_TYPE_AUTO_PROXY_URL!=0{
        if settings.pac.is_empty(){return Err("现有 PAC 地址为空，未接管系统代理".into());}
        if settings.flags&PROXY_TYPE_PROXY!=0{return Err("现有 PAC 与静态代理同时启用，暂不能完整保留其回退关系；已保留系统设置".into());}
        return fetch(&settings.pac).map(FallbackPolicy::PacScript);
    }
    if settings.flags&PROXY_TYPE_PROXY==0{return Ok(FallbackPolicy::Direct);}
    static_fallback(&settings.server,&settings.bypass).map(FallbackPolicy::PacScript)
}
fn proxy_authority(value:&str,socks:bool)->Result<String,String>{
    if value.is_empty()||value.len()>512||!value.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'.'|b'-'|b':'|b'['|b']')){return Err("现有静态代理地址格式暂不支持，未接管系统代理".into());}
    let (host,port)=if value.starts_with('['){let end=value.find(']').ok_or("现有代理 IPv6 地址无效")?;let host=&value[..=end];let rest=&value[end+1..];if rest.is_empty(){(host,if socks{1080}else{80})}else{(host,rest.strip_prefix(':').and_then(|s|s.parse::<u16>().ok()).ok_or("现有代理端口无效")?)}}
        else if let Some((host,port))=value.rsplit_once(':'){if host.contains(':'){return Err("现有代理 IPv6 地址需要方括号，未接管".into());}(host,port.parse::<u16>().map_err(|_|"现有代理端口无效")?)}else{(value,if socks{1080}else{80})};
    if host.is_empty()||port==0{return Err("现有代理主机或端口为空，未接管".into());}Ok(format!("{} {host}:{port}",if socks{"SOCKS"}else{"PROXY"}))
}
fn static_fallback(server:&str,bypass:&str)->Result<String,String>{
    let mut protocols=std::collections::BTreeMap::new();let mut generic=None;
    for item in server.split(';').map(str::trim).filter(|s|!s.is_empty()){
        if let Some((kind,address))=item.split_once('='){let kind=kind.trim().to_ascii_lowercase();if !["http","https","ftp","socks"].contains(&kind.as_str())||protocols.contains_key(&kind){return Err("现有静态代理协议映射暂不支持，未接管系统代理".into());}protocols.insert(kind.clone(),proxy_authority(address.trim(),kind=="socks")?);}
        else if generic.is_none(){generic=Some(proxy_authority(item,false)?);}else{return Err("现有静态代理配置含多个默认服务器，未接管".into());}
    }
    if protocols.is_empty()&&generic.is_none(){return Err("现有静态代理缺少服务器，未接管".into());}
    if !protocols.is_empty()&&generic.is_some(){return Err("现有静态代理混用了默认及协议映射，未接管".into());}
    let quote=|value:&str|serde_json::to_string(value).unwrap();
    let mut clauses=Vec::new();let mut implicit_loopback=true;
    for item in bypass.split(';').map(str::trim).filter(|s|!s.is_empty()){
        if item.eq_ignore_ascii_case("<-loopback>"){implicit_loopback=false;continue;}
        if item.eq_ignore_ascii_case("<local>"){clauses.push("isPlainHostName(host)".to_owned());continue;}
        if !item.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'.'|b'-'|b'*'|b'?')){return Err("现有代理绕过规则含暂不支持的格式，未接管系统代理".into());}
        clauses.push(format!("shExpMatch(host,{})",quote(&item.to_ascii_lowercase())));
    }
    if implicit_loopback{clauses.push("host === 'localhost' || dnsDomainIs(host,'.localhost') || /^127\\./.test(host) || host === '[::1]' || host === '::1'".into());}
    let mut script="function FindProxyForURL(url,host){host=host.toLowerCase();\n".to_owned();
    if !clauses.is_empty(){script.push_str(&format!("if ({}) return 'DIRECT';\n",clauses.into_iter().map(|s|format!("({s})")).collect::<Vec<_>>().join(" || ")));}
    if let Some(generic)=generic{script.push_str(&format!("return {};\n",quote(&generic)));}
    else{for kind in ["http","https","ftp"]{if let Some(result)=protocols.get(kind){script.push_str(&format!("if (url.toLowerCase().indexOf('{}:')===0) return {};\n",kind,quote(result)));}}script.push_str(&format!("return {};\n",quote(protocols.get("socks").map(String::as_str).unwrap_or("DIRECT"))));}
    script.push('}');Ok(script)
}

struct HttpTarget {host:String,port:u16,path:String,secure:bool}
fn http_target(url:&str)->Result<HttpTarget,String>{
    if url.len()>4096||url.chars().any(|c|c.is_control()||c.is_whitespace())||url.contains('#'){return Err("原 PAC 地址无效，未接管系统代理".into());}
    let (rest,secure)=if let Some(rest)=url.strip_prefix("https://"){(rest,true)}else if let Some(rest)=url.strip_prefix("http://"){(rest,false)}else{return Err("原 PAC 地址仅支持 HTTP/HTTPS，未接管系统代理".into());};
    let split=rest.find(['/', '?']).unwrap_or(rest.len());let authority=&rest[..split];if authority.is_empty()||authority.contains('@'){return Err("原 PAC 主机无效，未接管系统代理".into());}
    let (host,port)=if authority.starts_with('['){let end=authority.find(']').ok_or("原 PAC IPv6 地址无效")?;let suffix=&authority[end+1..];(&authority[1..end],if suffix.is_empty(){if secure{443}else{80}}else{suffix.strip_prefix(':').and_then(|s|s.parse::<u16>().ok()).ok_or("原 PAC 端口无效")?})}
        else if let Some((host,port))=authority.rsplit_once(':'){(host,port.parse::<u16>().map_err(|_|"原 PAC 端口无效")?)}else{(authority,if secure{443}else{80})};
    if host.is_empty()||port==0||host.contains(':')&&!authority.starts_with('['){return Err("原 PAC 主机或端口无效，未接管系统代理".into());}
    let suffix=&rest[split..];let path=if suffix.starts_with('/'){suffix.into()}else{format!("/{suffix}")};Ok(HttpTarget{host:host.into(),port,path,secure})
}
fn download_pac(url:&str)->Result<String,String>{
    use windows_sys::Win32::Networking::WinHttp::*;
    struct Handle(*mut std::ffi::c_void);impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0)};}}
    let target=http_target(url)?;let deadline=Instant::now()+Duration::from_secs(8);
    let timeout=|session:*mut std::ffi::c_void|->Result<(),String>{let remaining=deadline.saturating_duration_since(Instant::now());if remaining.is_zero(){return Err("读取原 PAC 超时，未接管系统代理".into());}let ms=remaining.as_millis().min(2000).max(1)as i32;if unsafe{WinHttpSetTimeouts(session,ms,ms,ms,ms)}==0{return Err(error("设置原 PAC 请求期限"));}Ok(())};
    unsafe{
        let agent=wide("SrunFusion-ProxyPreserve");let session=Handle(WinHttpOpen(agent.as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,std::ptr::null(),std::ptr::null(),0));if session.0.is_null(){return Err(error("初始化原 PAC 请求"));}timeout(session.0)?;
        let host=wide(&target.host);let connection=Handle(WinHttpConnect(session.0,host.as_ptr(),target.port,0));if connection.0.is_null(){return Err(error("连接原 PAC 主机"));}
        let verb=wide("GET");let path=wide(&target.path);let request=Handle(WinHttpOpenRequest(connection.0,verb.as_ptr(),path.as_ptr(),std::ptr::null(),std::ptr::null(),std::ptr::null(),if target.secure{WINHTTP_FLAG_SECURE}else{0}));if request.0.is_null(){return Err(error("建立原 PAC 请求"));}
        let disable=WINHTTP_DISABLE_REDIRECTS|WINHTTP_DISABLE_COOKIES|WINHTTP_DISABLE_AUTHENTICATION;
        if WinHttpSetOption(request.0,WINHTTP_OPTION_DISABLE_FEATURE,&disable as *const _ as *const _,4)==0{return Err(error("限制原 PAC 请求行为"));}
        timeout(request.0)?;if WinHttpSendRequest(request.0,std::ptr::null(),0,std::ptr::null(),0,0,0)==0{return Err(error("发送原 PAC 请求"));}
        timeout(request.0)?;if WinHttpReceiveResponse(request.0,std::ptr::null_mut())==0{return Err(error("接收原 PAC 响应"));}
        let mut status=0u32;let mut size=4u32;if WinHttpQueryHeaders(request.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,std::ptr::null(),&mut status as *mut _ as *mut _,&mut size,std::ptr::null_mut())==0{return Err(error("读取原 PAC 状态"));}
        if status!=200{return Err(format!("原 PAC 返回 HTTP {status}，未接管系统代理"));}
        let mut body=Vec::new();loop{timeout(request.0)?;let mut buffer=[0u8;8192];let mut read=0;if WinHttpReadData(request.0,buffer.as_mut_ptr()as *mut _,buffer.len()as u32,&mut read)==0{return Err(error("读取原 PAC 内容"));}if read==0{break;}if body.len()+read as usize>MAX_PAC{return Err("原 PAC 超过 1 MiB，未接管系统代理".into());}body.extend_from_slice(&buffer[..read as usize]);}
        let text=if body.starts_with(&[0xff,0xfe]){if body.len()%2!=0{return Err("原 PAC UTF-16 长度无效".into());}String::from_utf16(&body[2..].chunks_exact(2).map(|s|u16::from_le_bytes([s[0],s[1]])).collect::<Vec<_>>()).map_err(|_|"原 PAC UTF-16 编码无效")?}
            else{String::from_utf8(body).map_err(|_|"原 PAC 不是受支持的 UTF-8/UTF-16 编码，未接管")?.trim_start_matches('\u{feff}').to_owned()};
        if !text.contains("FindProxyForURL"){return Err("原 PAC 缺少 FindProxyForURL，未接管系统代理".into());}Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]struct MemoryBackend{settings:Settings,writes:usize,notices:usize,fail_write:bool,fail_notify:usize,partial_fail:Option<bool>}
    impl Backend for MemoryBackend{fn query(&mut self)->Result<Settings,String>{Ok(self.settings.clone())}fn set(&mut self,value:&Settings)->Result<(),String>{self.writes+=1;if let Some(flags)=self.partial_fail.take(){if flags{self.settings.flags=value.flags;}else{self.settings.pac=value.pac.clone();}return Err("injected partial failure".into());}if self.fail_write{return Err("injected write failure".into());}self.settings=value.clone();Ok(())}fn notify(&mut self)->Result<(),String>{self.notices+=1;if self.fail_notify>0{self.fail_notify-=1;return Err("injected notice failure".into());}Ok(())}}
    #[derive(Default)]struct MemoryStorage{journal:Option<Journal>,fail_create:bool}
    impl Storage for MemoryStorage{fn load(&mut self)->Result<Option<Journal>,String>{Ok(self.journal.clone())}fn create(&mut self,value:&Journal)->Result<(),String>{if self.fail_create{return Err("injected journal failure".into());}if self.journal.is_some(){return Err("already exists".into());}self.journal=Some(value.clone());Ok(())}fn replace(&mut self,value:&Journal)->Result<(),String>{if !self.journal.as_ref().is_some_and(|old|same_owner(old,value)){return Err("owner mismatch".into());}self.journal=Some(value.clone());Ok(())}fn clear(&mut self)->Result<(),String>{self.journal=None;Ok(())}}
    fn fixture()->(MemoryBackend,MemoryStorage,LeaseSnapshot){let value=Settings{flags:PROXY_TYPE_DIRECT|PROXY_TYPE_PROXY,server:"http=proxy.example:8080;https=secure.example:8443".into(),bypass:"<local>;*.example".into(),pac:"https://disabled.example/private?token=synthetic".into(),registry_pac:Some(RegistryPac{kind:2,bytes:wide("http://disabled.example/%USERPROFILE%/rules.pac").iter().flat_map(|v|v.to_le_bytes()).collect()})};(MemoryBackend{settings:value.clone(),..Default::default()},MemoryStorage::default(),LeaseSnapshot{settings:value})}
    const URL:&str="http://127.0.0.1:18082/proxy.pac";
    #[test]fn apply_restore_and_crash_recovery_preserve_original_fields(){let(mut backend,mut storage,snapshot)=fixture();let lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();assert_eq!(backend.settings,installed(&snapshot.settings,URL));assert_eq!(backend.settings.server,snapshot.settings.server);assert!(storage.journal.is_some());assert!(recover_with(&mut backend,&mut storage,lease.journal,|_|Ok(None)).unwrap());assert_eq!(backend.settings,snapshot.settings);assert!(storage.journal.is_none());}
    #[test]fn journal_failure_and_external_edits_never_write(){let(mut backend,mut storage,snapshot)=fixture();storage.fail_create=true;assert!(apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).is_err());assert_eq!(backend.writes,0);storage.fail_create=false;backend.settings.bypass.push_str(";external");assert!(apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).is_err());assert_eq!(backend.writes,0);}
    #[test]fn failed_notify_rolls_back_but_failed_rollback_keeps_journal(){let(mut backend,mut storage,snapshot)=fixture();backend.fail_notify=1;assert!(apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap_err().contains("已恢复"));assert_eq!(backend.settings,snapshot.settings);assert!(storage.journal.is_none());let(mut backend,mut storage,snapshot)=fixture();backend.fail_notify=2;assert!(apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).is_err());assert!(storage.journal.is_some());let journal=storage.journal.clone().unwrap();restore_with(&mut backend,&mut storage,&journal).unwrap();assert!(storage.journal.is_none());}
    #[test]fn partial_option_write_failure_rolls_back_both_owned_fields(){for flags in [true,false]{let(mut backend,mut storage,snapshot)=fixture();backend.partial_fail=Some(flags);assert!(apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap_err().contains("已恢复"));assert_eq!(backend.settings,snapshot.settings);assert_eq!(backend.writes,2);assert!(storage.journal.is_none());}}
    #[test]fn crash_during_install_or_restore_can_recover_partial_owned_fields(){
        for flags in [true,false]{let(mut backend,mut storage,snapshot)=fixture();let installed=installed(&snapshot.settings,URL);let journal=Journal{marker:OWNER.into(),pid:42,born:123,original:snapshot.settings.clone(),installed:installed.clone(),applied:false};storage.create(&journal).unwrap();if flags{backend.settings.flags=installed.flags;}else{backend.settings.pac=installed.pac;}recover_with(&mut backend,&mut storage,journal,|_|Ok(None)).unwrap();assert_eq!(backend.settings,snapshot.settings);assert!(storage.journal.is_none());}
        let(mut backend,mut storage,snapshot)=fixture();let mut lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();backend.partial_fail=Some(true);assert!(lease.restore_using(&mut backend,&mut storage).is_err());assert!(!lease.is_restored());assert!(!storage.journal.as_ref().unwrap().applied);lease.restore_using(&mut backend,&mut storage).unwrap();assert!(lease.is_restored());assert_eq!(backend.settings,snapshot.settings);
    }
    #[test]fn failed_apply_cleanup_can_be_retried_only_by_its_current_owner(){
        let(mut backend,mut storage,snapshot)=fixture();backend.fail_notify=2;assert!(apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).is_err());let journal=storage.journal.clone().unwrap();assert!(cleanup_current_with(&mut backend,&mut storage,journal.clone(),99,123).is_err());assert!(cleanup_current_with(&mut backend,&mut storage,journal,42,123).unwrap());assert!(storage.journal.is_none());assert_eq!(backend.settings,snapshot.settings);
    }
    #[test]fn restore_refuses_to_overwrite_external_change(){let(mut backend,mut storage,snapshot)=fixture();let mut lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();backend.settings.pac="http://different.example/user.pac".into();backend.settings.registry_pac=None;backend.settings.server="new.example:8888".into();let changed=backend.settings.clone();assert!(lease.restore_using(&mut backend,&mut storage).unwrap_err().contains("保留新设置"));assert!(lease.is_restored());assert_eq!(backend.settings,changed);assert!(storage.journal.is_none());let writes=backend.writes;lease.restore_using(&mut backend,&mut storage).unwrap();assert_eq!(backend.writes,writes);}
    #[test]fn partial_pac_registry_write_is_recoverable_and_external_registry_edit_is_preserved(){
        let(mut backend,mut storage,snapshot)=fixture();let mut lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();
        backend.settings.registry_pac=snapshot.settings.registry_pac.clone();let mut journal=storage.journal.clone().unwrap();journal.applied=false;storage.replace(&journal).unwrap();
        recover_with(&mut backend,&mut storage,journal,|_|Ok(None)).unwrap();assert_eq!(backend.settings,snapshot.settings);
        lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();backend.settings.registry_pac=None;
        let changed=backend.settings.clone();assert!(lease.restore_using(&mut backend,&mut storage).is_err());assert!(!lease.is_restored());assert_eq!(backend.settings,changed);
    }
    #[test]fn external_fields_with_our_pac_still_enabled_remain_pending_without_overwrite(){let(mut backend,mut storage,snapshot)=fixture();let mut lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();backend.settings.bypass.push_str(";user-added.example");let changed=backend.settings.clone();let writes=backend.writes;assert!(lease.restore_using(&mut backend,&mut storage).unwrap_err().contains("系统仍使用本客户端 PAC"));assert!(!lease.is_restored());assert!(storage.journal.is_some());assert_eq!(backend.settings,changed);assert_eq!(backend.writes,writes);backend.settings.flags=PROXY_TYPE_DIRECT;assert!(lease.restore_using(&mut backend,&mut storage).is_err());assert!(lease.is_restored());assert!(storage.journal.is_none());}
    #[test]fn live_owner_and_unverified_owner_are_not_recovered(){let(mut backend,mut storage,snapshot)=fixture();let lease=apply_with(&mut backend,&mut storage,URL,&snapshot,42,123).unwrap();let writes=backend.writes;assert!(recover_with(&mut backend,&mut storage,lease.journal.clone(),|_|Ok(Some(123))).is_err());assert!(recover_with(&mut backend,&mut storage,lease.journal.clone(),|_|Err("denied".into())).is_err());assert_eq!(backend.writes,writes);assert!(storage.journal.is_some());assert!(recover_with(&mut backend,&mut storage,lease.journal,|_|Ok(Some(124))).unwrap());}
    #[test]fn invalid_urls_and_malformed_journal_are_refused(){for value in ["http://localhost:80/proxy.pac","http://127.0.0.1:0/proxy.pac","https://127.0.0.1:80/proxy.pac","http://127.0.0.1:80/proxy.pac?secret=yes","http://127.0.0.1:80@evil/proxy.pac","http://127.0.0.1:80/proxy.pac\r\n"]{assert!(validate_pac_url(value).is_err());}let(_,_,snapshot)=fixture();let journal=Journal{marker:"other".into(),pid:42,born:123,original:snapshot.settings.clone(),installed:installed(&snapshot.settings,URL),applied:false};assert!(validate_journal(&journal).is_err());}
    #[test]fn preserve_pac_static_bypass_and_wpad_boundaries(){let settings=Settings{flags:PROXY_TYPE_AUTO_PROXY_URL,pac:"https://pac.example/rules?token=private".into(),..Default::default()};let result=fallback(&settings,true,|url|{assert!(url.contains("token="));Ok("function FindProxyForURL(){return 'DIRECT';}".into())}).unwrap();assert!(matches!(result,FallbackPolicy::PacScript(_)));let mut wpad=settings;wpad.flags|=PROXY_TYPE_AUTO_DETECT;assert!(fallback(&wpad,true,|_|panic!("must not fetch")).is_err());assert!(matches!(fallback(&wpad,false,|_|panic!("must not fetch")).unwrap(),FallbackPolicy::Direct));let script=static_fallback("http=one.example:8080;https=two.example:8443;socks=three.example:1080","<local>;*.internal;127.0.0.1").unwrap();for token in ["isPlainHostName(host)","shExpMatch(host,\"*.internal\")","PROXY one.example:8080","PROXY two.example:8443","SOCKS three.example:1080"]{assert!(script.contains(token));}assert!(static_fallback("http=user:pass@evil:80","").is_err());assert!(static_fallback("one.example:80","http://unsupported/").is_err());}
    #[test]fn debug_output_never_contains_pac_query_or_proxy_name(){let(_,_,snapshot)=fixture();let debug=format!("{snapshot:?}");assert!(!debug.contains("token")&&!debug.contains("proxy.example"));}
    #[test]fn encrypted_journal_is_atomic_exclusive_and_current_user_readable(){
        let dir=std::env::temp_dir().join(format!("proxy-journal-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));fs::create_dir_all(&dir).unwrap();
        let mut disk=DiskStorage{path:dir.join("lease.dpapi")};let(_,_,snapshot)=fixture();let journal=Journal{marker:OWNER.into(),pid:std::process::id(),born:process_birth(std::process::id()).unwrap().unwrap(),original:snapshot.settings,installed:Settings::default(),applied:false};let journal=Journal{installed:installed(&journal.original,URL),..journal};
        disk.create(&journal).unwrap();let bytes=fs::read_to_string(&disk.path).unwrap();assert!(!bytes.contains("synthetic")&&!bytes.contains("proxy.example")&&!bytes.contains("127.0.0.1"));let read=disk.load().unwrap().unwrap();assert_eq!(read.original,journal.original);assert!(disk.create(&journal).is_err());assert_eq!(fs::read_to_string(&disk.path).unwrap(),bytes);assert_eq!(fs::read_dir(&dir).unwrap().count(),1);disk.clear().unwrap();fs::remove_dir(&dir).unwrap();
    }
    #[test]fn actual_winhttp_download_reads_only_loopback_and_rejects_redirects_or_large_body(){
        use std::io::{Read,Write};
        fn fetch(response:Vec<u8>)->Result<String,String>{let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();let url=format!("http://{}/proxy.pac?synthetic=hidden",listener.local_addr().unwrap());let thread=std::thread::spawn(move||{let(mut stream,_)=listener.accept().unwrap();stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();stream.set_write_timeout(Some(Duration::from_secs(2))).unwrap();let mut request=[0u8;8192];let _=stream.read(&mut request);let _=stream.write_all(&response);});let result=download_pac(&url);thread.join().unwrap();result}
        let script="function FindProxyForURL(url,host){return 'PROXY synthetic.example:80';}";
        let response=format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{script}",script.len()).into_bytes();assert_eq!(fetch(response).unwrap(),script);
        let response=b"HTTP/1.1 302 Found\r\nLocation: https://unrequested.example/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();assert!(fetch(response).unwrap_err().contains("302"));
        let body="x".repeat(MAX_PAC+1);let mut response=format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();response.extend_from_slice(body.as_bytes());assert!(fetch(response).unwrap_err().contains("1 MiB"));
    }
}
