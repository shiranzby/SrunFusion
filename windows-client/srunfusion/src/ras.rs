//! PPPoE 电话簿解析、系统命令和真实连接确认。
use std::os::windows::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn wide(value: &str) -> Vec<u16> { value.encode_utf16().chain(Some(0)).collect() }
fn from_wide(value: &[u16]) -> String {
    String::from_utf16_lossy(&value[..value.iter().position(|&v|v==0).unwrap_or(value.len())])
}

pub fn error_text(code: i32) -> String {
    match code {
        628 => "拨号端口在连接过程中断开（628），请稍后重试；仍失败时检查线路或服务器状态".into(),
        691 => "用户名或密码错误（691）".into(),
        623 => "找不到宽带连接（623），请先在系统中创建该连接".into(),
        651 => "调制解调器报告错误（651）".into(),
        678 => "对方无应答（678），请检查网线/交换机".into(),
        720 => "PPP 控制协议协商失败（720）".into(),
        756 => "该连接正在拨号（756），请稍后重试".into(),
        814 => "找不到宽带设备（814），网卡未就绪".into(),
        868 => "无法解析服务器名称（868）".into(),
        _ => format!("拨号失败（错误码 {}）", code),
    }
}

fn select_entry(requested: &str, candidates: &[String]) -> Result<String,String> {
    let requested=requested.trim();
    if requested.contains('\0') {return Err("宽带连接名称不能包含空字符".into());}
    if !requested.is_empty() {return Ok(requested.into());}
    // rasdial 的现有设置只保存连接名称；相同名字的多电话簿按 Windows 默认优先级解析。
    let mut names=Vec::new();
    for name in candidates {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !names.iter().any(|existing: &String| existing.eq_ignore_ascii_case(trimmed)) {
            names.push(trimmed.to_string());
        }
    }
    match names.as_slice() {
        [entry] if !entry.trim().is_empty()=>Ok(entry.clone()),
        []=>Err("未找到 PPPoE 宽带连接，请先在 Windows 创建宽带连接，或在高级设置填写已有连接名".into()),
        _=>Err("存在多个 PPPoE 宽带连接，请在高级设置明确填写要使用的连接名".into()),
    }
}

/// 空名称仅自动选择唯一 PPPoE 条目；从不把空参数交给 rasdial。
pub fn resolve_entry(requested: &str) -> Result<String,String> {
    if !requested.trim().is_empty() {
        let entry=select_entry(requested,&[])?;
        if std::env::var_os("SRUN_TEST_MODE").is_none() {crate::ras_entry::ensure_entry(&entry)?;}
        return Ok(entry);
    }
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        let list=std::env::var("SRUN_TEST_RAS_ENTRIES").map_err(|_|"隔离测试未提供宽带连接列表".to_string())?;
        let names=list.split(';').map(str::trim).filter(|v|!v.is_empty()).map(String::from).collect::<Vec<_>>();
        if names.is_empty() {
            return crate::ras_entry::ensure_entry("srun-pppoe")
                .map(|_|"srun-pppoe".to_string())
                .map_err(|e|format!("未找到 PPPoE 宽带连接；{}",e));
        }
        return select_entry(requested,&names);
    }
    let names=broadband_entries()?;
    if names.is_empty() {
        crate::ras_entry::ensure_entry("srun-pppoe")?;
        Ok("srun-pppoe".into())
    } else {select_entry(requested,&names)}
}

fn broadband_entries() -> Result<Vec<String>,String> {
    use windows_sys::Win32::NetworkManagement::Rras::{RASENTRYNAMEW,RASENTRYW,RasEnumEntriesW,RasGetEntryPropertiesW,RASET_Broadband};
    unsafe {
        let size=std::mem::size_of::<RASENTRYNAMEW>();
        let mut rows=vec![RASENTRYNAMEW::default();8];
        let mut count=0; let mut bytes=(rows.len()*size) as u32;
        let mut rc=603;
        for _ in 0..3 {
            rows[0].dwSize=size as u32;
            rc=RasEnumEntriesW(std::ptr::null(),std::ptr::null(),rows.as_mut_ptr(),&mut bytes,&mut count);
            if rc!=603 {break;}
            let len=(bytes as usize).div_ceil(size).max(1);
            if len>4096 {return Err("宽带电话簿条目数量异常".into());}
            rows.resize(len,RASENTRYNAMEW::default());
            bytes=(rows.len()*size) as u32;
        }
        if rc!=0 {return Err(format!("读取宽带连接列表失败（{}）",rc));}
        let mut out=Vec::new();
        for row in rows.iter().take(count as usize) {
            let name=from_wide(&row.szEntryName); if name.is_empty(){continue;}
            let name_w=wide(&name); let phonebook=wide(&from_wide(&row.szPhonebookPath));
            let pbk=if phonebook.len()==1 {std::ptr::null()}else{phonebook.as_ptr()};
            let prop_size=std::mem::size_of::<RASENTRYW>();
            // RASENTRY can be followed by alternate numbers; keep aligned storage for the full response.
            let mut properties=vec![RASENTRYW::default();1];
            let mut property_bytes=prop_size as u32;
            let mut code=603;
            for _ in 0..3 {
                properties[0].dwSize=prop_size as u32;
                code=RasGetEntryPropertiesW(pbk,name_w.as_ptr(),properties.as_mut_ptr(),&mut property_bytes,std::ptr::null_mut(),std::ptr::null_mut());
                if code!=603 {break;}
                let len=(property_bytes as usize).div_ceil(prop_size).max(1);
                if len>1024 {return Err("宽带连接属性大小异常".into());}
                properties.resize(len,RASENTRYW::default());
                property_bytes=(properties.len()*prop_size) as u32;
            }
            if code!=0 {return Err(format!("读取宽带连接类型失败（{}），请明确填写连接名",code));}
            if properties[0].dwType==RASET_Broadband {out.push(name);}
        }
        Ok(out)
    }
}

/// 与旧版 SRunEncodeAccountV4D 一致：按本地日内秒更新 S4 用户名，域名与密码原样保留。
fn encode_s4(user: &str, seconds: u32) -> Result<String,String> {
    if seconds>=86400 {return Err("PPPoE 认证时间无效".into());}
    if user.chars().any(char::is_control) {return Err("PPPoE 账号不能包含控制字符".into());}
    if user.chars().count()>256 {return Err("PPPoE 账号过长".into());}
    let (account,domain)=match user.split_once('@') {
        Some((account,rest))=>(account,format!("@{}",rest)),
        None=>(user,String::new()),
    };
    if account.is_empty() {return Err("请先填写账号".into());}
    if domain.chars().any(|c|c as u32>255) {return Err("PPPoE 认证域名包含不支持的字符".into());}
    let hash=account.chars().map(|c|c as u64).sum::<u64>()+seconds as u64;
    let shifted=account.chars().map(|c|format!("{:02x}",c as u32+4)).collect::<String>();
    let encoded=format!("{{S4}}{:x}\r\n{}{}",hash,shifted,domain);
    if encoded.encode_utf16().count()>256 {return Err("PPPoE 编码账号过长，请检查账号和身份域名".into());}
    Ok(encoded)
}

fn local_seconds() -> u32 {
    unsafe {
        let mut now=std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut now);
        now.wHour as u32*3600+now.wMinute as u32*60+now.wSecond as u32
    }
}

fn dial_command(entry: &str, user: &str, pwd: &str, seconds: u32) -> Result<Command,String> {
    if entry.trim().is_empty() {return Err("未指定宽带连接，未执行拨号".into());}
    let mut cmd=Command::new("rasdial");
    let encoded=encode_s4(user,seconds)?;
    cmd.args([entry,encoded.as_str()]);
    if !pwd.is_empty() {cmd.arg(pwd);}
    cmd.creation_flags(0x0800_0000);
    Ok(cmd)
}

fn dial_with(entry: &str, user: &str, pwd: &str,
    run: impl FnMut(Command,Duration)->Result<Output,String>,
    confirm: impl FnMut(&str)->Result<bool,String>) -> Result<String,String> {
    dial_with_clock(entry,user,pwd,local_seconds,run,confirm,std::thread::sleep)
}

fn dial_with_clock(entry: &str, user: &str, pwd: &str,
    mut now: impl FnMut()->u32,
    mut run: impl FnMut(Command,Duration)->Result<Output,String>,
    mut confirm: impl FnMut(&str)->Result<bool,String>,
    mut pause: impl FnMut(Duration)) -> Result<String,String> {
    let mut attempt=1;
    loop {
        // S4 含本地日内秒；重试必须重新取时和构造参数，不能复用上一次编码。
        let cmd=dial_command(entry,user,pwd,now())?;
        let output=run(cmd,Duration::from_secs(45)).map_err(|e|format!("无法调用 rasdial：{}",e))?;
        if !output.status.success() {
            let code=output.status.code().unwrap_or(-1);
            if matches!(code,628|756) && attempt<3 {
                let delay=Duration::from_secs(attempt);
                crate::log(&format!("[RAS] phase=dial retry={} code={} delay_ms={}",attempt,code,delay.as_millis()));
                pause(delay);
                attempt+=1;
                continue;
            }
            return Err(error_text(code));
        }
        return if confirm(entry)? {Ok("已连接".into())}
            else {Err("拨号命令已结束，但系统未确认指定宽带连接在线，请检查连接名或宽带设置".into())};
    }
}

pub fn dial(entry: &str, user: &str, pwd: &str) -> Result<String,String> {
    if let Ok(sim)=std::env::var("SRUN_SIM_RAS") {
        return match sim.as_str() {
            "ok"=>Ok("已连接".into()),
            "timeout"=>Err("拨号超时：服务器无响应".into()),
            v if v.starts_with("err:")=>Err(error_text(v[4..].parse().unwrap_or(0))),
            _=>Err(format!("未知的模拟指令：{}",sim)),
        };
    }
    if std::env::var_os("SRUN_TEST_MODE").is_some() {return Err("隔离测试未启用真实拨号".into());}
    let entry=resolve_entry(entry)?;
    dial_with(&entry,user,pwd,|cmd,timeout|bounded_output(cmd,timeout,"dial"),connected)
}

pub fn connected(entry: &str) -> Result<bool,String> {
    if let Ok(sim)=std::env::var("SRUN_SIM_RAS") {return Ok(sim=="ok");}
    if entry.trim().is_empty() {return Ok(false);}
    if std::env::var_os("SRUN_TEST_MODE").is_some() {return Err("隔离测试未启用真实拨号状态查询".into());}
    use windows_sys::Win32::NetworkManagement::Rras::{RASCONNW,RASCONNSTATUSW,RasEnumConnectionsW,RasGetConnectStatusW,RASCS_Connected};
    unsafe {
        let size=std::mem::size_of::<RASCONNW>();
        let mut rows=vec![RASCONNW::default();8];
        let mut bytes=(rows.len()*size) as u32;let mut count=0;let mut rc=603;
        for _ in 0..3 {
            rows[0].dwSize=size as u32;
            rc=RasEnumConnectionsW(rows.as_mut_ptr(),&mut bytes,&mut count);
            if rc!=603 {break;}
            let len=(bytes as usize).div_ceil(size).max(1);
            if len>4096{return Err("拨号会话数量异常".into());}
            rows.resize(len,RASCONNW::default());bytes=(rows.len()*size) as u32;
        }
        if rc!=0 {return Err(format!("读取拨号状态失败（{}）",rc));}
        for row in rows.iter().take(count as usize) {
            if !from_wide(&row.szEntryName).eq_ignore_ascii_case(entry) {continue;}
            let mut status=RASCONNSTATUSW::default();status.dwSize=std::mem::size_of::<RASCONNSTATUSW>() as u32;
            let code=RasGetConnectStatusW(row.hrasconn,&mut status);
            if code==6 {return Ok(false);}
            if code!=0 {return Err(format!("确认拨号状态失败（{}）",code));}
            return Ok(status.rasconnstate==RASCS_Connected && status.dwError==0);
        }
        Ok(false)
    }
}

pub fn disconnect(entry: &str) -> Result<String,String> {
    if std::env::var_os("SRUN_SIM_RAS").is_some(){return Ok("已断开".into());}
    if std::env::var_os("SRUN_TEST_MODE").is_some(){return Err("隔离测试未启用真实下线".into());}
    let entry=resolve_entry(entry)?;
    let mut cmd=Command::new("rasdial");cmd.args([&entry,"/disconnect"]).creation_flags(0x0800_0000);
    let output=bounded_output(cmd,Duration::from_secs(20),"disconnect")?;
    if !output.status.success(){return Err("拨号下线失败，连接状态保留".into());}
    if connected(&entry)? {Err("拨号下线尚未完成，连接状态保留".into())}else{Ok("已断开".into())}
}

fn bounded_output(mut cmd: Command, timeout: Duration, phase: &str) -> Result<Output,String> {
    use std::io::Read;
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null());
    let started=Instant::now();
    crate::log(&format!("[RAS] phase={} started",phase));
    let mut child=cmd.spawn().map_err(|e|format!("系统命令启动失败：{}",e))?;
    let mut stdout=child.stdout.take().ok_or("系统命令标准输出未创建")?;
    let mut stderr=child.stderr.take().ok_or("系统命令标准错误未创建")?;
    let out=std::thread::spawn(move||{let mut v=Vec::new();let _=stdout.read_to_end(&mut v);v});
    let err=std::thread::spawn(move||{let mut v=Vec::new();let _=stderr.read_to_end(&mut v);v});
    let status=loop {
        match child.try_wait() {
            Ok(Some(status))=>break Ok(status),
            Ok(None) if started.elapsed()<timeout=>std::thread::sleep(Duration::from_millis(30)),
            Ok(None)=>{let _=child.kill();let _=child.wait();break Err("操作超时，已停止本次系统命令".into());},
            Err(e)=>{let _=child.kill();let _=child.wait();break Err(e.to_string());},
        }
    };
    let stdout=out.join().unwrap_or_default();let stderr=err.join().unwrap_or_default();
    crate::log(&format!("[RAS] phase={} exitcode={:?} elapsed_ms={}",phase,status.as_ref().ok().and_then(|s|s.code()),started.elapsed().as_millis()));
    Ok(Output{status:status?,stdout,stderr})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::ExitStatusExt;
    fn output(code:u32)->Output {Output{status:std::process::ExitStatus::from_raw(code),stdout:Vec::new(),stderr:Vec::new()}}
    #[test] fn empty_name_resolves_only_one_explicit_broadband_candidate() {
        assert_eq!(select_entry("",&["srun-pppoe".into()]).unwrap(),"srun-pppoe");
        assert!(select_entry("",&[]).unwrap_err().contains("未找到"));
        assert!(select_entry(" ",&["a".into(),"b".into()]).unwrap_err().contains("多个"));
    }
    #[test] fn explicit_name_stays_bound_to_selected_entry() {
        assert_eq!(select_entry(" chosen ",&["other".into()]).unwrap(),"chosen");
        assert!(select_entry("bad\0name",&[]).is_err());
    }
    #[test] fn same_name_in_multiple_phonebooks_remains_one_actionable_target() {
        assert_eq!(select_entry("",&["srun-pppoe".into(),"srun-pppoe".into()]).unwrap(),"srun-pppoe");
    }
    #[test] fn blank_command_never_runs_query_instead_of_dialing() {
        assert!(dial_with(" ","account","secret",|_,_|panic!("must not execute"),|_|panic!("must not query")).is_err());
    }
    #[test] fn zero_process_exit_without_real_connection_is_not_success() {
        assert!(dial_with("chosen","account","secret",|_,_|Ok(output(0)),|entry|{assert_eq!(entry,"chosen");Ok(false)}).unwrap_err().contains("未确认"));
    }
    #[test] fn process_success_requires_exact_entry_confirmation() {
        assert_eq!(dial_with("chosen","account","secret",|cmd,_|{
            let args=cmd.get_args().map(|x|x.to_string_lossy().into_owned()).collect::<Vec<_>>();
            assert_eq!((args[0].as_str(),args[2].as_str()),("chosen","secret"));
            assert!(args[1].starts_with("{S4}") && args[1].ends_with("\r\n65676773797278"));
            Ok(output(0))
        },|entry|{assert_eq!(entry,"chosen");Ok(true)}).unwrap(),"已连接");
    }
    #[test] fn failed_process_never_checks_online_or_exposes_output_credentials() {
        let error=dial_with("chosen","account","secret",|_,_|{let mut o=output(691);o.stdout=b"account secret".to_vec();Ok(o)},|_|panic!("failed dial cannot pass")).unwrap_err();
        assert!(error.contains("691") && !error.contains("secret") && !error.contains("account"));
    }
    #[test] fn transient_628_retries_with_fresh_s4_then_confirms_exact_entry() {
        let mut seconds=[86399,0].into_iter();
        let mut codes=[628,0].into_iter();
        let mut arguments=Vec::new();
        let mut pauses=Vec::new();
        let mut confirmations=0;
        let result=dial_with_clock("chosen","12345678@stu.nchu.edu.cn","synthetic-secret",
            ||seconds.next().expect("only two attempts"),
            |cmd,timeout|{
                assert_eq!(cmd.get_program(),"rasdial");
                assert_eq!(timeout,Duration::from_secs(45));
                arguments.push(cmd.get_args().map(|v|v.to_string_lossy().into_owned()).collect::<Vec<_>>());
                Ok(output(codes.next().expect("only two attempts")))
            },
            |entry|{assert_eq!(entry,"chosen");confirmations+=1;Ok(true)},
            |delay|pauses.push(delay));
        assert_eq!(result.unwrap(),"已连接");
        assert_eq!(confirmations,1);
        assert_eq!(pauses,[Duration::from_secs(1)]);
        assert_eq!(arguments.len(),2);
        for (args,time) in arguments.iter().zip([86399,0]) {
            assert_eq!(args.len(),3);
            assert_eq!(args[0],"chosen");
            assert_eq!(args[1],encode_s4("12345678@stu.nchu.edu.cn",time).unwrap());
            assert_eq!(args[2],"synthetic-secret");
        }
        assert_ne!(arguments[0][1],arguments[1][1],"midnight retry must regenerate S4");
    }
    #[test] fn repeated_628_stops_after_three_attempts_without_false_confirmation() {
        let mut calls=0;
        let mut pauses=Vec::new();
        let error=dial_with_clock("chosen","account","secret",||0,
            |_,_|{calls+=1;Ok(output(628))},
            |_|panic!("failed attempts cannot be confirmed"),
            |delay|pauses.push(delay)).unwrap_err();
        assert_eq!(calls,3);
        assert_eq!(pauses,[Duration::from_secs(1),Duration::from_secs(2)]);
        assert!(error.contains("628") && error.contains("稍后重试") && !error.contains("密码"));
    }
    #[test] fn permanent_691_is_returned_immediately_without_retry() {
        let mut calls=0;
        let error=dial_with_clock("chosen","account","secret",||0,
            |_,_|{calls+=1;Ok(output(691))},
            |_|panic!("failed attempts cannot be confirmed"),
            |_|panic!("credential rejection must not wait or retry")).unwrap_err();
        assert_eq!(calls,1);
        assert_eq!(error,error_text(691));
    }
    #[test] fn only_transient_statuses_retry_and_last_failure_is_preserved() {
        let mut codes=[756,628,691].into_iter();
        let mut calls=0;
        let mut waits=0;
        let error=dial_with_clock("chosen","account","secret",||0,
            |_,_|{calls+=1;Ok(output(codes.next().expect("only three attempts")))},
            |_|panic!("failed attempts cannot be confirmed"),
            |_|waits+=1).unwrap_err();
        assert_eq!((calls,waits),(3,2));
        assert_eq!(error,error_text(691));
    }
    #[test] fn command_timeout_is_not_retried_as_a_transient_ras_code() {
        let mut calls=0;
        let error=dial_with_clock("chosen","account","secret",||0,
            |_,_|{calls+=1;Err("操作超时".into())},
            |_|panic!("timed out dial cannot be confirmed"),
            |_|panic!("command failure is not a numeric RAS result")).unwrap_err();
        assert_eq!(calls,1);
        assert_eq!(error,"无法调用 rasdial：操作超时");
    }
    #[test] fn unknown_confirmation_remains_error() {
        assert_eq!(dial_with("chosen","account","secret",|_,_|Ok(output(0)),|_|Err("state unavailable".into())).unwrap_err(),"state unavailable");
    }
    #[test] fn owned_local_command_failure_returns_real_exit_code() {
        let mut cmd=Command::new("cmd.exe");cmd.args(["/d","/c","exit 623"]).creation_flags(0x0800_0000);
        let output=bounded_output(cmd,Duration::from_secs(3),"test").unwrap();
        assert_eq!(output.status.code(),Some(623));
    }
    #[test] fn dial_command_encodes_legacy_s4_before_starting_rasdial() {
        let command=dial_command("chosen","12345678@stu.nchu.edu.cn","S ynthetic!\"\\pwd",45296).unwrap();
        let args=command.get_args().map(|x|x.to_string_lossy().into_owned()).collect::<Vec<_>>();
        assert_eq!(args.len(),3);
        assert!(args[1].starts_with("{S4}"),"PPPoE requires S4 rather than a plaintext username");
        assert!(args[1].contains("\r\n35363738393a3b3c@stu.nchu.edu.cn"));
        assert_eq!(args[2],"S ynthetic!\"\\pwd");
    }
    #[test] fn unusable_s4_accounts_never_reach_rasdial() {
        assert!(dial_command("chosen","@stu.nchu.edu.cn","secret",0).is_err());
        assert!(dial_command("chosen","account\r\n@x","secret",0).is_err());
    }

    #[test] fn s4_fixed_vectors_match_independent_legacy_python() {
        assert_eq!(encode_s4("12345678@stu.nchu.edu.cn",0).unwrap(),"{S4}1a4\r\n35363738393a3b3c@stu.nchu.edu.cn");
        assert_eq!(encode_s4("12345678@stu.nchu.edu.cn",45296).unwrap(),"{S4}b294\r\n35363738393a3b3c@stu.nchu.edu.cn");
        assert_eq!(encode_s4("synthetic@nchu.edu.cn",86399).unwrap(),"{S4}1555a\r\n777d72786c69786d67@nchu.edu.cn");
        assert_eq!(encode_s4("abc@custom.example",1).unwrap(),"{S4}127\r\n656667@custom.example");
        assert_eq!(encode_s4("é@x",42).unwrap(),"{S4}113\r\ned@x");
        assert_eq!(encode_s4("😀@x",42).unwrap(),"{S4}1f62a\r\n1f604@x");
    }
    #[test] fn s4_rejects_invalid_time_and_overlong_wire_username() {
        assert!(encode_s4("account",86400).is_err());
        assert!(encode_s4(&"a".repeat(128),0).is_err());
    }

}
