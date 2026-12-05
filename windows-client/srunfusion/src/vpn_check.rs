//! Explicit live diagnostic in the shipped executable. Uses the same coordinator
//! as the UI; stdin carries credentials/OTP, stdout carries only redacted events.
use std::{io::{BufRead,Read,Write},net::{Ipv4Addr,SocketAddr},path::Path,time::{Duration,Instant}};
use serde::Deserialize;
use serde_json::{json,Value};
use srun_vpn_core::runtime::{Command,EventKind,Options};

const LEASE:Duration=Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {username:String,password:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {#[serde(default)] code:Option<String>,#[serde(default)] disconnect:bool,#[serde(default)] resend:bool}

fn emit(value:Value){println!("{value}");let _=std::io::stdout().flush();}
fn read_frame(reader:&mut impl BufRead)->Result<Option<String>,String>{
    let mut bytes=Vec::new();let mut limited=(&mut *reader).take(8193);
    let count=limited.read_until(b'\n',&mut bytes).map_err(|_|"诊断输入读取失败")?;
    if count==0{return Ok(None);}
    if count>8192{return Err("诊断输入过长".into());}
    String::from_utf8(bytes).map(Some).map_err(|_|"诊断输入不是 UTF-8".into())
}
fn input_reader()->std::io::Result<std::sync::mpsc::Receiver<Result<String,String>>>{
    let (send,receive)=std::sync::mpsc::sync_channel(4);
    std::thread::Builder::new().name("vpn-check-input".into()).spawn(move||{
        let mut reader=std::io::BufReader::new(std::io::stdin());
        loop{match read_frame(&mut reader){
            Ok(Some(frame))=>{if send.send(Ok(frame)).is_err(){break;}},
            Ok(None)=>break,Err(error)=>{let _=send.send(Err(error));break;},
        }}
    })?;Ok(receive)
}
fn save(path:&Path,report:&Value)->Result<(),String>{
    std::fs::write(path,serde_json::to_vec_pretty(report).unwrap()).map_err(|_|"诊断报告保存失败".into())
}
fn record(report:&mut Value,row:Value){emit(row.clone());report["events"].as_array_mut().unwrap().push(row);}

pub fn run(path:&Path,source:Ipv4Addr,plan:bool)->Result<(),String>{
    if std::env::var_os("SRUN_TEST_MODE").is_some(){return Err("隔离自检禁止执行真实 VPN 诊断".into());}
    if source.is_unspecified()||source.is_loopback()||source.is_link_local()||source.is_multicast()||source.is_broadcast(){return Err("请指定实际联网网卡的单播 IPv4".into());}
    let matches=crate::netstat::list_adapters().into_iter().filter(|adapter|adapter.ipv4==source.to_string()).count();
    if matches!=1{return Err("诊断源地址必须唯一属于当前网卡".into());}
    let (_,snapshot)=crate::proxy_lease::prepare(true)?;
    // Reserve the report destination before authentication or system changes.
    drop(std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|"诊断报告路径已存在或不可写")?);
    let mut report=json!({"mode":"fusion-production-vpn-curl-check","source":source.to_string(),
        "leaseSeconds":10,"credentialsPersisted":false,"systemProxyApplied":false,"connected":false,
        "proxyRestored":false,"logoutConfirmed":false,"events":[],"curl":[],"passed":false});
    if plan{
        report["mode"]=json!("fusion-vpn-read-only-plan");report["proxyRestored"]=json!(crate::proxy_lease::unchanged(&snapshot)?);
        save(path,&report)?;emit(json!({"event":"plan_ready","source":source.to_string(),"leaseSeconds":10}));return Ok(());
    }
    save(path,&report)?;
    let result=session(path,source,&mut report);
    match crate::proxy_lease::unchanged(&snapshot){Ok(value)=>report["proxyRestored"]=json!(value),Err(error)=>report["proxyReadbackError"]=json!(error)}
    if let Err(error)=&result{report["error"]=json!(error);}
    let checks=report["curl"].as_array().unwrap();
    let success=|name:&str|checks.iter().any(|row|row["target"]==name&&row["success"]==true);
    let pages=success("campus")&&(success("bilibili")||success("bilibili-icon"));
    report["passed"]=json!(result.is_ok()&&pages&&report["connected"]==true&&report["proxyRestored"]==true
        &&report["logoutConfirmed"]==true&&report["cleanupPending"]==false);
    save(path,&report)?;
    emit(json!({"event":"finished","passed":report["passed"],"proxyRestored":report["proxyRestored"],"logoutConfirmed":report["logoutConfirmed"],"connected":report["connected"]}));
    if report["passed"]==true{Ok(())}else{Err("VPN 诊断未完整通过，请查看脱敏报告".into())}
}

/// Verify real system application and OS PAC resolution without a school login.
/// The only temporary proxy has an owned lease, restored before returning.
pub fn proxy_only(path:&Path)->Result<(),String>{
    drop(std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|"代理诊断报告路径已存在或不可写")?);
    let (fallback,snapshot)=crate::proxy_lease::prepare(true)?;
    let address=SocketAddr::from((Ipv4Addr::LOCALHOST,18082));
    let pac=srun_vpn_core::pac::PacServer::start(address,&Default::default(),&["nchu.edu.cn".into()],&fallback).map_err(|_|"本机测试 PAC 启动失败")?;
    let mut lease=crate::proxy_lease::apply(&pac.url,&snapshot)?;
    let (send,receive)=std::sync::mpsc::sync_channel(1);let url=pac.url.clone();
    let worker=std::thread::Builder::new().name("proxy-only-resolution".into()).spawn(move||{let _=send.send(crate::curl_check::inspect_routes(&url,address));});
    let routes=if worker.is_ok(){receive.recv_timeout(Duration::from_secs(3)).unwrap_or_else(|_|json!([{"resolved":false,"error":"系统 PAC 解析超过三秒，已恢复原配置"}]))}else{json!([{"resolved":false,"error":"系统 PAC 解析任务启动失败"}])};
    let per_connection_matches=crate::proxy_lease::installed_matches(&pac.url);
    let restored=lease.restore();let unchanged=crate::proxy_lease::unchanged(&snapshot)?;
    let report=json!({"mode":"real-proxy-lease-os-resolution-only","schoolAuthentication":false,"routes":routes,"perConnectionMatches":per_connection_matches.unwrap_or(false),"restoreSucceeded":restored.is_ok(),"proxyRestored":unchanged});
    save(path,&report)?;emit(report.clone());
    if restored.is_ok()&&unchanged&&report["routes"].as_array().unwrap().iter().all(|row|row["resolved"]==true){Ok(())}else{Err("系统代理解析检查未通过".into())}
}

fn session(path:&Path,source:Ipv4Addr,report:&mut Value)->Result<(),String>{
    let receive=input_reader().map_err(|_|"诊断输入任务启动失败")?;
    emit(json!({"event":"credentials_required"}));
    let frame=receive.recv_timeout(Duration::from_secs(120)).map_err(|_|"诊断凭据输入已超时")??;
    let credentials:Credentials=serde_json::from_str(&frame).map_err(|_|"诊断凭据格式无效")?;
    let mut options=Options::new("vpn.nchu.edu.cn",credentials.username,credentials.password,source);
    options.proxy_bind=SocketAddr::from((Ipv4Addr::LOCALHOST,18082));options.lease=Some(LEASE);
    let mut client=crate::vpn_client::Client::spawn().map_err(|_|"VPN 后台启动失败")?;
    client.connect(options,true)?;
    let started=Instant::now();let mut connected_at=None;let mut stopping_at=None;let mut retry_at=Instant::now();
    let mut last_stats=None;let mut saw_terminal=false;let mut probes=None;
    loop{
        for event in client.poll(){
            let row=match event{
                EventKind::Connecting{stage}=>json!({"event":"stage","message":stage}),
                EventKind::WaitingCode{resend_after,delivery_reported}=>json!({"event":"code_required","resendAfter":resend_after,"deliveryReported":delivery_reported}),
                EventKind::Connected{virtual_ip,proxy_address,pac_url,policy_limited}=>{
                    report["connected"]=json!(true);report["systemProxyApplied"]=json!(true);connected_at=Some(Instant::now());
                    // This branch runs locally on the confirmed event. No model,
                    // window automation, or subsequent remote command triggers it.
                    probes=Some(crate::curl_check::start(pac_url,proxy_address,source,path));
                    json!({"event":"connected_curl_started","virtualIp":virtual_ip.to_string(),"policyLimited":policy_limited})
                },
                EventKind::Stats(stats)=>{last_stats=Some(json!({"received":stats.bytes_received,"sent":stats.bytes_sent,"activeConnections":stats.active_connections,"seconds":stats.connected_seconds,"pac":{"requests":stats.pac.requests,"served":stats.pac.served,"rejected":stats.pac.rejected,"writeErrors":stats.pac.write_errors,"requestForms":stats.pac.request_forms,"bodyBytes":stats.pac.body_bytes}}));continue;},
                EventKind::Failed{message,cleanup_pending}=>{saw_terminal=true;if cleanup_pending{stopping_at.get_or_insert(Instant::now());}json!({"event":"failed","message":message,"cleanupPending":cleanup_pending})},
                EventKind::Disconnected{logout_confirmed}=>{saw_terminal=true;report["logoutConfirmed"]=json!(logout_confirmed);json!({"event":"disconnected","logoutConfirmed":logout_confirmed})},
            };
            record(report,row);let _=save(path,report);
        }
        if let Some(probes)=&probes{while let Ok(row)=probes.try_recv(){
            emit(json!({"event":"curl_result","result":row}));report["curl"].as_array_mut().unwrap().push(row);let _=save(path,report);
        }}
        if saw_terminal&&!client.active(){break;}
        let now=Instant::now();
        match receive.try_recv(){
            Ok(Ok(frame))=>match serde_json::from_str::<Input>(&frame){
                Ok(Input{disconnect:true,..})=>{let _=client.disconnect();stopping_at.get_or_insert(now);},
                Ok(Input{code:Some(code),..})=>{if let Err(error)=client.command(Command::SubmitCode(code)){record(report,json!({"event":"input_error","message":error}));}},
                Ok(Input{resend:true,..})=>{if let Err(error)=client.command(Command::ResendCode){record(report,json!({"event":"input_error","message":error}));}},
                _=>record(report,json!({"event":"input_error","message":"诊断命令无效"})),
            },
            Ok(Err(_))|Err(std::sync::mpsc::TryRecvError::Disconnected)=>{if stopping_at.is_none(){let _=client.disconnect();stopping_at=Some(now);}},
            Err(std::sync::mpsc::TryRecvError::Empty)=>{},
        }
        if stopping_at.is_none()&&(connected_at.is_some_and(|at:Instant|now.duration_since(at)>=LEASE)||started.elapsed()>Duration::from_secs(300)){
            let _=client.disconnect();stopping_at=Some(now);retry_at=now+Duration::from_secs(5);
        }
        if let Some(stop)=stopping_at{
            if !client.active(){break;}
            if now.duration_since(stop)>=Duration::from_secs(20){
                report["cleanupPending"]=json!(true);report["logoutConfirmed"]=json!(client.logout_confirmed());
                return Err("诊断清理超过截止时间；恢复记录已保留，不能认定完全断开".into());
            }
            if now>=retry_at{let _=client.disconnect();retry_at=now+Duration::from_secs(5);}
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // A completed school failure can still have a confirmed logout. Read the
    // coordinator's actual cleanup result instead of inferring it from UI text.
    report["logoutConfirmed"]=json!(client.logout_confirmed());report["cleanupPending"]=json!(client.active());
    report["stats"]=last_stats.unwrap_or(Value::Null);report["elapsedMs"]=json!(started.elapsed().as_millis()as u64);
    if let Some(at)=connected_at{
        report["afterConnectedMs"]=json!(at.elapsed().as_millis()as u64);
        if let Some(probes)=probes{while at.elapsed()<Duration::from_secs(8){
            match probes.recv_timeout(Duration::from_millis(20)){Ok(row)=>report["curl"].as_array_mut().unwrap().push(row),Err(std::sync::mpsc::RecvTimeoutError::Disconnected)=>break,_=>{}}
        }}
    }
    Ok(())
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn framed_input_is_bounded_and_keeps_leading_zero(){
        let mut reader=std::io::Cursor::new(b"{\"code\":\"001234\"}\n".to_vec());
        let value:Input=serde_json::from_str(&read_frame(&mut reader).unwrap().unwrap()).unwrap();assert_eq!(value.code.as_deref(),Some("001234"));
        let mut too_long=std::io::Cursor::new(vec![b'a';8193]);assert!(read_frame(&mut too_long).is_err());
        assert!(serde_json::from_str::<Input>("{\"password\":\"unused\"}").is_err());
        assert!(serde_json::from_str::<Credentials>("{\"username\":\"synthetic\",\"password\":\"synthetic\",\"code\":\"001234\"}").is_err());
    }
}
