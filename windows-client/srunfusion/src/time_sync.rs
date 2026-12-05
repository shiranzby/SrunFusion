use std::os::windows::process::CommandExt;
// 时间同步：HTTP 取时 / NTP / 手动，注册表或计划任务开机校时
use std::io::{Read, Write};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::Duration;

use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::SetSystemTime;
use windows_sys::Win32::System::Time::{
    SystemTimeToTzSpecificLocalTime, TzSpecificLocalTimeToSystemTime,
};

pub struct TimeCfgRef<'a> {
    pub enabled: bool,
    pub method: &'a str,
    pub ntp: &'a str,
    pub http_url: &'a str,
    pub manual: &'a str,
    pub host: &'a str,
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn unix_to_st(ts: i64) -> SYSTEMTIME {
    let days = ts.div_euclid(86400);
    let sod = ts.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    SYSTEMTIME {
        wYear: year as u16,
        wMonth: m as u16,
        wDayOfWeek: 0,
        wDay: d as u16,
        wHour: (sod / 3600) as u16,
        wMinute: ((sod % 3600) / 60) as u16,
        wSecond: (sod % 60) as u16,
        wMilliseconds: 0,
    }
}

fn parse_http_date(text: &str) -> Option<i64> {
    for line in text.lines() {
        let l = line.trim();
        if !l.to_lowercase().starts_with("date:") {
            continue;
        }
        let parts: Vec<&str> = l[5..].trim().split_whitespace().collect();
        if parts.len() < 5 {
            return None;
        }
        let day: i64 = parts[1].parse().ok()?;
        let mon = match parts[2] {
            "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6,
            "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
            _ => return None,
        };
        let year: i64 = parts[3].parse().ok()?;
        let hms: Vec<&str> = parts[4].split(':').collect();
        if hms.len() < 3 {
            return None;
        }
        let (h, mi, se): (i64, i64, i64) =
            (hms[0].parse().ok()?, hms[1].parse().ok()?, hms[2].parse().ok()?);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let max_day = match mon { 1|3|5|7|8|10|12 => 31, 4|6|9|11 => 30, 2 => if leap { 29 } else { 28 }, _ => return None };
        if !(1970..=9999).contains(&year) || !(1..=max_day).contains(&day) || !(0..=23).contains(&h) || !(0..=59).contains(&mi) || !(0..=59).contains(&se) {
            return None;
        }
        return Some(days_from_civil(year, mon, day) * 86400 + h * 3600 + mi * 60 + se);
    }
    None
}

#[derive(Debug, PartialEq)]
struct HttpTarget { host: String, port: u16, path: String, secure: bool }

fn http_target(input: &str) -> Result<HttpTarget, String> {
    let input=input.trim();
    if input.is_empty() || input.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("取时地址为空或包含非法字符".into());
    }
    let (rest,secure)=if let Some(s)=input.strip_prefix("https://") { (s,true) }
        else if let Some(s)=input.strip_prefix("http://") {(s,false)}
        else if input.contains("://") { return Err("取时地址仅支持 HTTP/HTTPS".into()); }
        else {(input,false)};
    let split=rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority=&rest[..split];
    if authority.contains('@') || authority.is_empty() { return Err("取时地址主机非法".into()); }
    let (host,port)=if let Some((h,p))=authority.rsplit_once(':') {
        if h.contains(':') { return Err("暂不支持 IPv6 取时地址".into()); }
        (h,p.parse::<u16>().map_err(|_|"取时端口非法")?)
    } else {(authority,if secure {443} else {80})};
    if host.is_empty() || port==0 { return Err("取时地址主机或端口非法".into()); }
    let path=rest[split..].split('#').next().unwrap_or("");
    let path=if path.starts_with('/') {path.to_string()} else {format!("/{}",path)};
    Ok(HttpTarget{host:host.into(),port,path,secure})
}

fn http_date(input: &str) -> Result<i64, String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    struct Handle(*mut core::ffi::c_void);
    impl Drop for Handle { fn drop(&mut self) { unsafe { WinHttpCloseHandle(self.0); } } }
    let target=http_target(input)?;
    let wide=|s:&str|s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    let error=|stage:&str|format!("{}失败：{}",stage,std::io::Error::last_os_error());
    unsafe {
        let agent=wide("SrunFusion-TimeSync");
        let session=WinHttpOpen(agent.as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,std::ptr::null(),std::ptr::null(),0);
        if session.is_null(){return Err(error("初始化 HTTP 取时"));}
        let session=Handle(session);
        if WinHttpSetTimeouts(session.0,4000,4000,4000,6000)==0 { return Err(error("设置取时超时")); }
        let host=wide(&target.host);
        let connection=WinHttpConnect(session.0,host.as_ptr(),target.port,0);
        if connection.is_null(){return Err(error("连接取时服务器"));}
        let connection=Handle(connection);
        let verb=wide("GET"); let path=wide(&target.path);
        let request=WinHttpOpenRequest(connection.0,verb.as_ptr(),path.as_ptr(),std::ptr::null(),std::ptr::null(),std::ptr::null(),if target.secure{WINHTTP_FLAG_SECURE}else{0});
        if request.is_null(){return Err(error("建立取时请求"));}
        let request=Handle(request);
        if WinHttpSendRequest(request.0,std::ptr::null(),0,std::ptr::null(),0,0,0)==0 || WinHttpReceiveResponse(request.0,std::ptr::null_mut())==0 {
            return Err(error("HTTP 取时"));
        }
        let mut status=0u32; let mut bytes=4u32;
        if WinHttpQueryHeaders(request.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,std::ptr::null(),&mut status as *mut _ as *mut _,&mut bytes,std::ptr::null_mut())==0 {
            return Err(error("读取取时响应状态"));
        }
        if !(200..300).contains(&status){return Err(format!("取时服务器 HTTP {}",status));}
        let mut bytes=0u32;
        WinHttpQueryHeaders(request.0,WINHTTP_QUERY_RAW_HEADERS_CRLF,std::ptr::null(),std::ptr::null_mut(),&mut bytes,std::ptr::null_mut());
        if bytes==0 || bytes>64*1024 {return Err("取时响应头异常".into());}
        let mut header=vec![0u16;(bytes as usize+1)/2];
        if WinHttpQueryHeaders(request.0,WINHTTP_QUERY_RAW_HEADERS_CRLF,std::ptr::null(),header.as_mut_ptr() as *mut _,&mut bytes,std::ptr::null_mut())==0 {
            return Err(error("读取取时响应头"));
        }
        let text=String::from_utf16_lossy(&header[..bytes as usize/2]);
        parse_http_date(&text).ok_or("无有效 Date 头".into())
    }
}

fn ntp_host(host: &str, auth_host: &str) -> Result<String,String> {
    // NTP 始终使用 UDP 123；认证服务器的 HTTP 端口和页面路径不属于 NTP 地址。
    let source=if !host.trim().is_empty() {host.trim()}
        else if !auth_host.trim().is_empty() {auth_host.trim()} else {"10.1.88.4"};
    http_target(source).map(|target|target.host)
        .map_err(|_|"NTP 服务器地址无效，请填写主机名或 IPv4 地址".to_string())
}

fn sntp(host: &str) -> Result<i64, String> {
    let address=(host,123u16).to_socket_addrs().map_err(|e|e.to_string())?
        .find(|a|a.is_ipv4()).ok_or("NTP 主机没有 IPv4 地址")?;
    sntp_addr(address)
}

fn sntp_addr(address: std::net::SocketAddr) -> Result<i64,String> {
    let s = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(4))).ok();
    s.connect(address).map_err(|e|e.to_string())?;
    let mut req = [0u8; 48];
    req[0] = 0x1B;
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let seconds=(nonce.as_secs()+2_208_988_800) as u32;
    req[40..44].copy_from_slice(&seconds.to_be_bytes());
    req[44..48].copy_from_slice(&((nonce.subsec_nanos() as u64*(1u64<<32)/1_000_000_000) as u32).to_be_bytes());
    s.send(&req).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 48];
    let n = s.recv(&mut buf).map_err(|_| "NTP 无响应（UDP 123 可能被拦截）".to_string())?;
    if n < 48 {
        return Err("响应不完整".into());
    }
    if buf[0]>>6==3 || buf[0]&7!=4 || !(1..=15).contains(&buf[1]) || buf[24..32]!=req[40..48] {
        return Err("NTP 响应未同步、来源请求不符或服务器状态无效".into());
    }
    let secs = u32::from_be_bytes([buf[40], buf[41], buf[42], buf[43]]) as i64;
    if secs < 2_208_988_800 {
        return Err("响应无效".into());
    }
    Ok(secs - 2_208_988_800)
}

pub fn fmt_beijing(ts: i64) -> String {
    let utc = unix_to_st(ts);
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let ok = unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut st) };
    if ok == 0 {
        st = utc;
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

fn parse_manual(text: &str) -> Result<SYSTEMTIME, String> {
    let d: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.len() != 14 {
        return Err("格式应为 yyyymmddhhmmss（14 位）".into());
    }
    let n = |a: usize, b: usize| d[a..b].parse::<u16>().unwrap_or(0);
    let st = SYSTEMTIME {
        wYear: n(0, 4),
        wMonth: n(4, 6),
        wDayOfWeek: 0,
        wDay: n(6, 8),
        wHour: n(8, 10),
        wMinute: n(10, 12),
        wSecond: n(12, 14),
        wMilliseconds: 0,
    };
    let year=st.wYear as u32;
    let leap=year%4==0 && (year%100!=0 || year%400==0);
    let days=match st.wMonth {1|3|5|7|8|10|12=>31,4|6|9|11=>30,2=>if leap{29}else{28},_=>0};
    if st.wYear<1601 || st.wYear>9999 || st.wDay<1 || st.wDay>days || st.wHour>23 || st.wMinute>59 || st.wSecond>59 {
        return Err("数值超出范围".into());
    }
    Ok(st)
}

fn enable_privilege() {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            return;
        }
        let mut luid = std::mem::zeroed();
        let name: Vec<u16> = "SeSystemtimePrivilege\0".encode_utf16().collect();
        if LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) == 0 {
            windows_sys::Win32::Foundation::CloseHandle(token);
            return;
        }
        let mut tp: TOKEN_PRIVILEGES = std::mem::zeroed();
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        windows_sys::Win32::Foundation::CloseHandle(token);
    }
}

pub fn sync(c: &TimeCfgRef) -> Result<String, String> {
    if !c.enabled {
        return Err("时间同步未启用".into());
    }
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止修改系统时间".into());
    }
    if !c.manual.trim().is_empty() {
        let local = parse_manual(c.manual)?;
        let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
        let ok = unsafe { TzSpecificLocalTimeToSystemTime(std::ptr::null(), &local, &mut utc) };
        if ok == 0 {
            return Err("本地时间转换失败".into());
        }
        unsafe {
            enable_privilege();
            if SetSystemTime(&utc) == 0 {
                return Err(system_io_failure("设置系统时间",&std::io::Error::last_os_error()));
            }
        }
        return Ok(format!(
            "已设为北京时间 {:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
        ));
    }
    let (ts, via) = if c.method == "ntp" {
        let host=ntp_host(c.ntp,c.host)?;
        (sntp(&host)?, format!("NTP {}", host))
    } else {
        let h = if c.http_url.trim().is_empty() {
            c.host.to_string()
        } else {
            c.http_url.trim().to_string()
        };
        (http_date(&h)?, format!("HTTP {}", h))
    };
    unsafe {
        enable_privilege();
        if SetSystemTime(&unix_to_st(ts)) == 0 {
            return Err(system_io_failure("设置系统时间",&std::io::Error::last_os_error()));
        }
    }
    Ok(format!("已通过 {} 同步，北京时间 {}", via, fmt_beijing(ts)))
}

/// 开机校时：写注册表或计划任务
pub fn set_hook(kind: &str) -> Result<String, String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止修改校时启动项".into());
    }
    if !matches!(kind, "none" | "" | "registry" | "task") {
        return Err("未知开机校时方式".into());
    }
    let exe = std::env::current_exe().map_err(|e| system_io_failure("获取程序路径",&e))?;
    let cmd = format!("\"{}\" --sync-time", exe.display());
    let root = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let run = root
        .create_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
        .map(|(key, _)| key)
        .map_err(|e| system_io_failure("打开开机校时注册表",&e))?;
    set_hook_in(kind,&cmd,&run,schtasks)
}

fn set_hook_in(
    kind: &str, cmd: &str, run: &winreg::RegKey,
    mut task_command: impl FnMut(&[&str]) -> (i32,String),
) -> Result<String,String> {
    // 先建立目标方式，再清理旧方式。安装失败时不先破坏用户已有的开机校时。

    match kind {
        "registry" => {
            crate::system_settings::validate_run_command(cmd)?;
            run.set_value("SrunFusion-TimeSync", &cmd).map_err(|e| system_io_failure("写入开机校时注册表",&e))?;
            crate::system_settings::verify_run_value(run,"SrunFusion-TimeSync",Some(cmd))?;
            remove_task(&mut task_command)?;
            Ok("已写入注册表".into())
        }
        "task" => {
            let (rc, out) = task_command(&[
                "/Create", "/TN", "SrunFusion-TimeSync", "/TR", &cmd,
                "/SC", "ONLOGON", "/RL", "HIGHEST", "/F",
            ]);
            if rc == 0 {
                remove_run_value(&run)?;
                Ok("已创建计划任务".into())
            } else {
                Err(command_failure("创建开机校时任务",rc,&out))
            }
        }
        _ => {
            remove_run_value(&run)?;
            remove_task(&mut task_command)?;
            Ok("已关闭开机校时".into())
        },
    }
}

fn remove_run_value(run: &winreg::RegKey) -> Result<(), String> {
    match run.delete_value("SrunFusion-TimeSync") {
        Ok(()) => {},
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(system_io_failure("清理开机校时注册表",&e)),
    }
    crate::system_settings::verify_run_value(run,"SrunFusion-TimeSync",None)
}

fn remove_task(task_command: &mut impl FnMut(&[&str]) -> (i32,String)) -> Result<(), String> {
    let (exists, detail) = task_command(&["/Query", "/TN", "SrunFusion-TimeSync"]);
    if exists != 0 {
        let lower=detail.to_lowercase();
        if lower.contains("cannot find") || lower.contains("does not exist") || detail.contains("找不到指定") || detail.contains("不存在") {
            return Ok(());
        }
        return Err(command_failure("查询开机校时任务，未确认关闭",exists,&detail));
    }
    let (rc, out) = task_command(&["/Delete", "/TN", "SrunFusion-TimeSync", "/F"]);
    if rc == 0 { Ok(()) } else { Err(command_failure("清理开机校时任务",rc,&out)) }
}

fn schtasks(args: &[&str]) -> (i32, String) {
    use std::process::Command;
    let mut c = Command::new("schtasks");
    c.args(args);
    c.creation_flags(0x0800_0000);
    match c.output() {
        Ok(o) => {
            let mut s = decode_command_output_with_codepage(&o.stdout,1);
            s.push_str(&decode_command_output_with_codepage(&o.stderr,1));
            (o.status.code().unwrap_or(-1), s)
        }
        Err(e) => (-1, system_io_failure("启动任务计划程序",&e)),
    }
}

pub(crate) fn decode_command_output_with_codepage(bytes: &[u8], codepage: u32) -> String {
    if bytes.starts_with(&[0xff,0xfe]) {
        return String::from_utf16_lossy(&bytes[2..].chunks_exact(2)
            .map(|pair|u16::from_le_bytes([pair[0],pair[1]])).collect::<Vec<_>>());
    }
    if let Ok(text)=std::str::from_utf8(bytes) {return text.trim_start_matches('\u{feff}').to_string();}
    // schtasks 的重定向输出通常是系统 OEM 代码页；不能按 UTF-8 lossy 破坏中文。
    use windows_sys::Win32::Globalization::MultiByteToWideChar;
    if bytes.is_empty() {return String::new();}
    unsafe {
        let size=MultiByteToWideChar(codepage,0,bytes.as_ptr(),bytes.len() as i32,std::ptr::null_mut(),0);
        if size==0 {return "系统命令输出无法解码".into();}
        let mut wide=vec![0u16;size as usize];
        let n=MultiByteToWideChar(codepage,0,bytes.as_ptr(),bytes.len() as i32,wide.as_mut_ptr(),size);
        if n==0 {return "系统命令输出无法解码".into();}
        String::from_utf16_lossy(&wide[..n as usize])
    }
}

fn command_failure(action: &str, code: i32, detail: &str) -> String {
    crate::log(&format!("[校时系统设置] {}失败，code={}，detail={}",action,code,detail.trim()));
    let lower=detail.to_lowercase();
    if matches!(code,5|740|1314) || code as u32==0x80070005
        || ["access is denied","access denied","permission denied","requires elevation","elevation required","0x80070005"].iter().any(|s|lower.contains(s))
        || ["拒绝访问","访问被拒绝","需要提升","需要管理员","权限不足"].iter().any(|s|detail.contains(s)) {
        return format!("{}失败：请使用管理员权限运行",action);
    }
    if lower.contains("invalid argument") || lower.contains("invalid option") || lower.contains("invalid parameter") || detail.contains("参数错误") || detail.contains("参数无效") {
        return format!("{}失败：任务参数无效，请检查设置",action);
    }
    if lower.contains("rpc server is unavailable") || detail.contains("RPC 服务器不可用") || detail.contains("服务尚未启动") {
        return format!("{}失败：任务计划程序服务不可用",action);
    }
    format!("{}失败（系统返回码 {}），请查看日志了解详细原因",action,code)
}

fn system_io_failure(action: &str, error: &std::io::Error) -> String {
    crate::log(&format!("[校时系统设置] {}失败：{}",action,error));
    if error.kind()==std::io::ErrorKind::PermissionDenied || matches!(error.raw_os_error(),Some(5|740|1314)) {
        return format!("{}失败：请使用管理员权限运行",action);
    }
    match error.kind() {
        std::io::ErrorKind::NotFound=>format!("{}失败：找不到系统文件或注册表项",action),
        std::io::ErrorKind::InvalidInput=>format!("{}失败：参数无效",action),
        _=>format!("{}失败（系统错误 {}），请查看日志了解详细原因",action,error.raw_os_error().map(|code|code.to_string()).unwrap_or_else(||"未知".into())),
    }
}

pub fn is_admin_required(message: &str) -> bool {
    message.contains("请使用管理员权限运行")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "Run only with scripts/verify-registration.ps1; temporarily writes actual startup registration"]
    fn live_startup_registration_roundtrip() {
        assert_eq!(std::env::var("SRUN_LIVE_REGISTRATION").as_deref(),Ok("1"));
        assert!(std::env::var_os("SRUN_TEST_MODE").is_none());
        let directory=std::path::PathBuf::from(std::env::var_os("SRUN_REGISTRATION_AUDIT_DIR").expect("guarded runner required"));
        assert!(directory.is_absolute()&&directory.is_dir());
        use windows_sys::Win32::{Foundation::{CloseHandle,GetLastError,HANDLE,ERROR_ALREADY_EXISTS},System::Threading::CreateMutexW};
        struct MutexGuard(HANDLE);impl Drop for MutexGuard{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
        let name:Vec<u16>="Local\\SrunFusion_SingleInstance".encode_utf16().chain(Some(0)).collect();
        let(handle,exists)=unsafe{let h=CreateMutexW(std::ptr::null(),0,name.as_ptr());(h,GetLastError()==ERROR_ALREADY_EXISTS)};
        assert!(!handle.is_null());let _instance=MutexGuard(handle);assert!(!exists,"normal client is running; refusing registration test");
        let root=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let run=root.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run").unwrap();
        for name in ["SrunFusion","SrunFusion-TimeSync"]{assert!(run.get_raw_value(name).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"existing startup entry; refusing overwrite");}
        remove_task(&mut |args|{assert_eq!(args[0],"/Query","existing time task; refusing overwrite");schtasks(args)}).expect("task absence must be confirmed before writes");
        let exe=std::env::current_exe().unwrap();let command=format!("\"{}\" --sync-time",exe.display());let auto=format!("\"{}\" --autostart",exe.display());
        crate::system_settings::validate_run_command(&auto).unwrap();crate::system_settings::validate_run_command(&command).unwrap();
        std::fs::write(directory.join("registration-plan.json"),serde_json::to_vec_pretty(&serde_json::json!({"pid":std::process::id(),"executable":exe,"autostart":auto,"time":command,"initiallyAbsent":true})).unwrap()).unwrap();
        crate::system_settings::set_autostart(true).unwrap();assert_eq!(run.get_value::<String,_>("SrunFusion").unwrap(),auto);
        if std::env::var_os("SRUN_REGISTRATION_TIMEOUT_DRILL").is_some(){
            std::fs::write(directory.join("timeout-ready"),b"registration_read_back").unwrap();
            std::thread::sleep(Duration::from_secs(60));panic!("guarded runner must stop this timeout drill");
        }
        crate::system_settings::set_autostart(false).unwrap();assert!(run.get_raw_value("SrunFusion").is_err());
        set_hook("registry").unwrap();assert_eq!(run.get_value::<String,_>("SrunFusion-TimeSync").unwrap(),command);
        let task_outcome=match set_hook("task"){
            Ok(_)=>{
                let(code,xml)=schtasks(&["/Query","/TN","SrunFusion-TimeSync","/XML"]);assert_eq!(code,0);
                let current=xml.split("<Command>").nth(1).and_then(|s|s.split("</Command>").next()).unwrap();
                assert!(current.trim_matches('"').eq_ignore_ascii_case(&exe.to_string_lossy()));
                assert!(xml.contains("<Arguments>--sync-time</Arguments>")&&xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
                assert!(run.get_raw_value("SrunFusion-TimeSync").is_err());"created_and_read_back"
            },
            Err(error)=>{assert!(is_admin_required(&error),"unexpected task error: {error}");assert_eq!(run.get_value::<String,_>("SrunFusion-TimeSync").unwrap(),command);"permission_denied_previous_registry_preserved"},
        };
        set_hook("none").unwrap();set_hook("none").unwrap();crate::system_settings::set_autostart(false).unwrap();
        for name in ["SrunFusion","SrunFusion-TimeSync"]{assert!(run.get_raw_value(name).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));}
        remove_task(&mut |args|{assert_eq!(args[0],"/Query");schtasks(args)}).unwrap();
        std::fs::write(directory.join("registration-result.json"),serde_json::to_vec_pretty(&serde_json::json!({"autostartRoundTrip":true,"registryTimeRoundTrip":true,"taskOutcome":task_outcome,"idempotentDisable":true,"restored":true,"commandUtf16Units":auto.encode_utf16().count(),"scope":"Real production registration functions in an isolated test harness; no clock adjustment, DNS change, logon, or school authentication"})).unwrap()).unwrap();
    }

    #[test]
    fn disabled_sync_stops_before_network_or_system_calls() {
        let cfg = TimeCfgRef {
            enabled: false,
            method: "http",
            ntp: "must-not-resolve.invalid",
            http_url: "http://must-not-resolve.invalid",
            manual: "20261031120000",
            host: "must-not-resolve.invalid",
        };
        // 在 TEST_MODE 进程中也必须首先报告用户关闭的功能，而非测试隔离错误。
        assert_eq!(sync(&cfg).unwrap_err(), "时间同步未启用");
    }

    #[test]
    fn default_ntp_and_http_target_preserve_the_promised_parameters() {
        assert_eq!(ntp_host("  ","10.1.88.4").unwrap(),"10.1.88.4");
        assert_eq!(http_target("https://time.example:8443/date?a=1#fragment").unwrap(),HttpTarget {host:"time.example".into(),port:8443,path:"/date?a=1".into(),secure:true});
        assert_eq!(http_target("127.0.0.1:1234").unwrap().path,"/");
        assert!(http_target("ftp://time.example/").is_err());
        assert!(http_target("http://time.example/\r\nInjected:x").is_err());
    }

    #[test]
    fn manual_date_rejects_invalid_calendar_and_clock_values() {
        for date in ["20260230120000","20261031126000","20261031120060","20261031240000","20230229120000"] {
            assert!(parse_manual(date).is_err(),"{}",date);
        }
        assert!(parse_manual("20240229125959").is_ok());
    }

    #[test]
    fn ntp_source_prefers_explicit_then_authentication_host_then_local_default() {
        assert_eq!(ntp_host("time.example","auth.example:8080").unwrap(),"time.example");
        assert_eq!(ntp_host("","auth.example:8080").unwrap(),"auth.example");
        assert_eq!(ntp_host("  ","https://auth.example:8443/login").unwrap(),"auth.example");
        assert_eq!(ntp_host("","").unwrap(),"10.1.88.4");
        assert_eq!(ntp_host("","10.1.88.4:8080/cgi-bin/").unwrap(),"10.1.88.4");
        assert!(ntp_host("bad\r\nhost","10.1.88.4").is_err());
    }

    #[test]
    fn feedback_decodes_chinese_console_output_instead_of_replacement_glyphs() {
        // CP936 的“错误: 拒绝访问。”，与当前测试机语言/代码页无关。
        let bytes=[0xb4,0xed,0xce,0xf3,0x3a,0x20,0xbe,0xdc,0xbe,0xf8,0xb7,0xc3,0xce,0xca,0xa1,0xa3];
        assert_eq!(decode_command_output_with_codepage(&bytes,936),"错误: 拒绝访问。");
        assert_eq!(decode_command_output_with_codepage("错误: 参数无效。".as_bytes(),936),"错误: 参数无效。");
        let mut utf16=vec![0xff,0xfe];
        utf16.extend("错误: 拒绝访问。".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_command_output_with_codepage(&utf16,936),"错误: 拒绝访问。");
    }

    #[test]
    fn feedback_requests_administrator_only_for_permission_failures() {
        assert!(command_failure("创建任务",1,"ERROR: Access is denied.").contains("请使用管理员权限运行"));
        assert!(command_failure("删除任务",1,"错误: 拒绝访问。").contains("请使用管理员权限运行"));
        assert!(!command_failure("创建任务",1,"ERROR: Invalid argument/option.").contains("管理员"));
        assert!(!command_failure("查询任务",1,"The RPC server is unavailable.").contains("管理员"));
        assert!(!command_failure("创建任务",1,"unexpected synthetic failure").contains("管理员"));
        assert!(is_admin_required(&system_io_failure("写入注册表",&std::io::Error::from_raw_os_error(5))));
        assert!(!is_admin_required(&system_io_failure("写入注册表",&std::io::Error::from_raw_os_error(87))));
        assert!(is_admin_required(&command_failure("创建任务",0x80070005u32 as i32,"")));
        assert!(!is_admin_required("没有足够信息判断错误"));
    }

    #[test]
    fn winhttp_reads_date_from_exact_loopback_port_path_without_setting_clock() {
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address=listener.local_addr().unwrap();
        let thread=std::thread::spawn(move||{
            let (mut stream,_)=listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut request=Vec::new();let mut block=[0u8;512];
            while !request.windows(4).any(|w|w==b"\r\n\r\n") {let n=stream.read(&mut block).unwrap();if n==0{break;}request.extend_from_slice(&block[..n]);}
            assert!(String::from_utf8_lossy(&request).starts_with("GET /date?synthetic=1 HTTP/1.1"));
            stream.write_all(b"HTTP/1.1 200 OK\r\nDate: Sat, 31 Oct 2026 12:00:00 GMT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        assert_eq!(http_date(&format!("http://{}/date?synthetic=1",address)).unwrap(),days_from_civil(2026,10,31)*86400+12*3600);
        thread.join().unwrap();
    }

    #[test]
    fn ntp_reads_only_matching_loopback_response_without_setting_clock() {
        let server=UdpSocket::bind("127.0.0.1:0").unwrap();let address=server.local_addr().unwrap();
        server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let worker=std::thread::spawn(move||{
            let mut req=[0u8;48];let (size,peer)=server.recv_from(&mut req).unwrap();assert_eq!(size,48);
            let mut response=[0u8;48];response[0]=0x1c;response[1]=1;
            response[24..32].copy_from_slice(&req[40..48]);response[40..44].copy_from_slice(&(2_208_988_800u32+1_700_000_000u32).to_be_bytes());
            server.send_to(&response,peer).unwrap();
        });
        assert_eq!(sntp_addr(address).unwrap(),1_700_000_000);worker.join().unwrap();
    }

    #[test]
    fn time_hook_uses_real_unique_registry_backend_and_captures_task_commands() {
        let root=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let path=format!("Software\\SrunFusion-TimeHook-Test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
        let (run,_)=root.create_subkey(&path).unwrap();
        struct Cleanup(String);
        impl Drop for Cleanup { fn drop(&mut self) { let _=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(&self.0); } }
        let _cleanup=Cleanup(path.clone());let cmd="\"C:\\Synthetic App\\SrunFusion.exe\" --sync-time";
        let mut commands=Vec::new();
        let long=format!("\"C:\\{}\\SrunFusion.exe\" --sync-time","nested\\".repeat(50));
        assert!(set_hook_in("registry",&long,&run,|args|{commands.push(args.iter().map(|s|s.to_string()).collect::<Vec<_>>());(0,String::new())}).is_err());
        assert!(run.get_value::<String,_>("SrunFusion-TimeSync").is_err()&&commands.is_empty());
        set_hook_in("registry",cmd,&run,|args|{commands.push(args.iter().map(|s|s.to_string()).collect::<Vec<_>>());(0,String::new())}).unwrap();
        assert_eq!(run.get_value::<String,_>("SrunFusion-TimeSync").unwrap(),cmd);
        assert_eq!(commands[0],vec!["/Query","/TN","SrunFusion-TimeSync"]);
        assert_eq!(commands[1],vec!["/Delete","/TN","SrunFusion-TimeSync","/F"]);
        commands.clear();
        set_hook_in("task",cmd,&run,|args|{commands.push(args.iter().map(|s|s.to_string()).collect::<Vec<_>>());(0,String::new())}).unwrap();
        assert_eq!(commands[0],vec!["/Create","/TN","SrunFusion-TimeSync","/TR",cmd,"/SC","ONLOGON","/RL","HIGHEST","/F"]);
        assert!(run.get_value::<String,_>("SrunFusion-TimeSync").is_err());
        run.set_value("SrunFusion-TimeSync",&cmd).unwrap();
        assert!(set_hook_in("task",cmd,&run,|_|(1,"synthetic access denied".into())).is_err());
        assert_eq!(run.get_value::<String,_>("SrunFusion-TimeSync").unwrap(),cmd);
        set_hook_in("none",cmd,&run,|_|(1,"The system cannot find the file specified.".into())).unwrap();
        assert!(run.get_value::<String,_>("SrunFusion-TimeSync").is_err());
        assert!(set_hook_in("none",cmd,&run,|_|(1,"synthetic access denied".into())).is_err());
        println!("time-hook real HKCU backend verified at unique test key {} (cleanup on drop)",path);
    }
}
