//! Explicit diagnostic only. Windows evaluates the installed PAC for each URL;
//! curl receives that decision because curl itself does not execute Windows PAC.
use std::{ffi::c_void,io::Read,net::{Ipv4Addr,SocketAddr},os::windows::process::CommandExt,
    path::{Path,PathBuf},process::{Command,Stdio},sync::mpsc::{self,Receiver},time::{Duration,Instant}};
use serde_json::{json,Value};
use windows_sys::Win32::{Foundation::GlobalFree,Networking::WinHttp::*};

pub const TARGETS:[(&str,&str);3]=[
    ("campus","http://jwc-publish2.jwc.nchu.edu.cn/"),
    ("bilibili","https://www.bilibili.com/"),
    ("bilibili-icon","https://www.bilibili.com/favicon.ico"),
];
const MAX_BODY:u64=2*1024*1024;
struct Handle(*mut c_void);
impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0);}}}
struct IeConfig(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG);
impl Drop for IeConfig{fn drop(&mut self){unsafe{for p in [self.0.lpszAutoConfigUrl,self.0.lpszProxy,self.0.lpszProxyBypass]{if !p.is_null(){GlobalFree(p.cast());}}}}}
struct ProxyInfo(WINHTTP_PROXY_INFO);
impl Drop for ProxyInfo{fn drop(&mut self){unsafe{for p in [self.0.lpszProxy,self.0.lpszProxyBypass]{if !p.is_null(){GlobalFree(p.cast());}}}}}
struct BodyFile(PathBuf);
impl Drop for BodyFile{fn drop(&mut self){let _=std::fs::remove_file(&self.0);}}
fn wide(value:&str)->Vec<u16>{value.encode_utf16().chain(Some(0)).collect()}
fn win_error(stage:&str)->String{format!("{stage}失败（{}）",unsafe{windows_sys::Win32::Foundation::GetLastError()})}
unsafe fn read_wide(p:*const u16)->Result<String,String>{
    if p.is_null(){return Ok(String::new());}let mut len=0;
    while len<64*1024&&*p.add(len)!=0{len+=1;}
    if len==64*1024{return Err("系统代理字段过长".into());}
    String::from_utf16(std::slice::from_raw_parts(p,len)).map_err(|_|"系统代理字段编码无效".into())
}
#[derive(PartialEq,Eq)]
enum Route{Direct,Proxy(String)}
impl Route{
    fn label(&self,vpn:SocketAddr)->&'static str{match self{
        Self::Direct=>"direct",Self::Proxy(value)if value==&vpn.to_string()=>"vpn-loopback-proxy",Self::Proxy(_)=>"original-proxy",
    }}
}
fn parse_route(access:u32,value:&str,url:&str)->Result<Route,String>{
    if access==WINHTTP_ACCESS_TYPE_NO_PROXY{return Ok(Route::Direct);}
    if access!=WINHTTP_ACCESS_TYPE_NAMED_PROXY{return Err("Windows 未返回明确分流结果".into());}
    let protocol=if url.starts_with("https:"){"https="}else{"http="};
    let choices=value.split(';').map(str::trim).filter(|v|!v.is_empty()).collect::<Vec<_>>();
    let proxy=choices.iter().find_map(|v|v.strip_prefix(protocol))
        .or_else(||choices.iter().find(|v|!v.contains('=')).copied()).ok_or("Windows 分流未返回 HTTP 代理")?;
    // The API returns a host:port, not a PAC directive or a credential-bearing URL.
    if proxy.is_empty()||proxy.len()>1024||proxy.contains(['@','/','\\'])||proxy.chars().any(|c|c.is_whitespace()||c.is_control()){
        return Err("Windows 返回了不支持的代理结果".into());
    }
    Ok(Route::Proxy(proxy.into()))
}
fn resolve_pac(url:&str,pac:&str)->Result<Route,String>{unsafe{
    let agent=wide("SrunFusion-CurlCheck");
    let session=WinHttpOpen(agent.as_ptr(),WINHTTP_ACCESS_TYPE_NO_PROXY,std::ptr::null(),std::ptr::null(),0);
    if session.is_null(){return Err(win_error("初始化系统分流解析"));}let session=Handle(session);
    if WinHttpSetTimeouts(session.0,1000,1000,1000,1500)==0{return Err(win_error("设置系统分流超时"));}
    let pac=wide(pac);let url_wide=wide(url);
    let mut options=WINHTTP_AUTOPROXY_OPTIONS{dwFlags:WINHTTP_AUTOPROXY_CONFIG_URL,lpszAutoConfigUrl:pac.as_ptr(),..Default::default()};
    for attempt in 0..3{
        let mut info=ProxyInfo(WINHTTP_PROXY_INFO::default());
        if WinHttpGetProxyForUrl(session.0,url_wide.as_ptr(),&mut options,&mut info.0)!=0{return parse_route(info.0.dwAccessType,&read_wide(info.0.lpszProxy)?,url);}
        let code=windows_sys::Win32::Foundation::GetLastError();
        if code!=ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT||attempt==2{return Err(format!("执行系统 PAC失败（{code}）"));}
        options.dwFlags|=WINHTTP_AUTOPROXY_NO_CACHE_CLIENT|WINHTTP_AUTOPROXY_NO_CACHE_SVC;
        std::thread::sleep(Duration::from_millis(100));
    }
    unreachable!()
}}
fn system_route(url:&str,expected_pac:&str)->Result<Route,String>{unsafe{
    let mut config=IeConfig(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default());
    if WinHttpGetIEProxyConfigForCurrentUser(&mut config.0)==0{return Err(win_error("读取已应用系统 PAC"));}
    let pac=read_wide(config.0.lpszAutoConfigUrl)?;
    if pac!=expected_pac||config.0.fAutoDetect!=0{return Err(format!("实际系统代理与本次 VPN 租约不一致（PAC 一致={}，返回 PAC={}，回环={}，自动检测={}，静态代理={}）",pac==expected_pac,!pac.is_empty(),pac.starts_with("http://127.0.0.1:"),config.0.fAutoDetect!=0,!config.0.lpszProxy.is_null()));}
    resolve_pac(url,&pac)
}}
pub fn inspect_routes(pac:&str,vpn:SocketAddr)->Value{
    std::thread::scope(|scope|{
        let workers=TARGETS.iter().map(|(name,url)|scope.spawn(move||match system_route(url,pac){
            Ok(route)=>json!({"target":name,"route":route.label(vpn),"resolved":true}),
            Err(error)=>json!({"target":name,"resolved":false,"error":error}),
        })).collect::<Vec<_>>();
        Value::Array(workers.into_iter().map(|worker|worker.join().unwrap_or_else(|_|json!({"resolved":false,"error":"系统 PAC 解析任务异常"}))).collect())
    })
}
fn title(body:&[u8])->Option<String>{
    let lower=body.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
    let start=lower.windows(6).position(|v|v==b"<title")?;
    let start=start+lower[start..].iter().position(|b|*b==b'>')?+1;
    let len=lower[start..].windows(8).position(|v|v==b"</title>")?;
    Some(String::from_utf8_lossy(&body[start..start+len]).chars().filter(|c|!c.is_control()).take(160).collect::<String>().trim().into())
}
fn curl(name:&str,url:&str,route:&Route,source:Ipv4Addr,path:&Path,end:Instant)->Result<Value,String>{
    // create_new prevents an unrelated evidence file from being overwritten.
    drop(std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|_|"curl 临时正文文件已存在或不可写")?);
    let file=BodyFile(path.into());let started=Instant::now();
    let mut command=Command::new("curl.exe");
    command.args(["--disable","-4","--silent","--show-error","--compressed","--connect-timeout","2","--max-time","5",
        "--max-filesize","2097152","--header","Cache-Control: no-cache","--user-agent",concat!("Mozilla/5.0 SrunFusion/", env!("CARGO_PKG_VERSION"))]);
    match route{
        Route::Direct=>{command.args(["--proxy","","--noproxy","*","--interface",&source.to_string()]);},
        Route::Proxy(proxy)=>{command.args(["--proxy",&format!("http://{proxy}"),"--noproxy",""]);},
    }
    command.arg("--output").arg(&file.0).args(["--write-out",
        "{\"httpStatus\":\"%{http_code}\",\"bodyBytes\":%{size_download},\"localIp\":\"%{local_ip}\",\"remoteIp\":\"%{remote_ip}\",\"transferSeconds\":%{time_total}}",url]);
    let mut child=command.creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|"无法启动系统 curl.exe")?;
    let status=loop{
        match child.try_wait(){
            Ok(Some(status))=>break status,
            Ok(None)if Instant::now()<end=>std::thread::sleep(Duration::from_millis(10)),
            result=>{let _=child.kill();let _=child.wait();return Err(if result.is_err(){"curl 进程状态读取失败"}else{"curl 检测已达到总截止时间"}.into());},
        }
    };
    let mut metadata=String::new();
    if let Some(stdout)=child.stdout.take(){stdout.take(8192).read_to_string(&mut metadata).map_err(|_|"curl 结果读取失败")?;}
    let mut result:Value=serde_json::from_str(&metadata).map_err(|_|"curl 未返回完整检测结果")?;
    result["httpStatus"]=json!(result["httpStatus"].as_str().and_then(|v|v.parse::<u32>().ok()).ok_or("curl 未返回 HTTP 状态")?);
    result["exitCode"]=json!(status.code());result["elapsedMs"]=json!(started.elapsed().as_millis()as u64);
    let body=std::fs::File::open(&file.0).and_then(|f|{let mut body=Vec::new();f.take(MAX_BODY+1).read_to_end(&mut body)?;Ok(body)}).map_err(|_|"curl 正文读取失败")?;
    if body.len()as u64>MAX_BODY{return Err("curl 正文超过大小限制".into());}
    let page_title=title(&body);let challenge=page_title.as_ref().is_some_and(|value|value.contains("验证码")||value.to_ascii_lowercase().contains("captcha"));
    let content_ok=match name{
        "campus"=>crate::connectivity::campus_status(&body)==crate::connectivity::Status::Reachable,
        "bilibili"=>!challenge&&page_title.as_ref().is_some_and(|value|value.to_ascii_lowercase().contains("bilibili")||value.contains("哔哩哔哩")),
        "bilibili-icon"=>body.starts_with(&[0,0,1,0])&&body.len()>100,
        "local-pac"=>body.windows(15).any(|part|part==b"FindProxyForURL"),
        _=>!body.is_empty(),
    };
    use sha1::Digest;
    result["bodySha1"]=json!(hex::encode(sha1::Sha1::digest(&body)));result["title"]=json!(page_title);result["challengePage"]=json!(challenge);
    result["contentConfirmed"]=json!(content_ok);
    result["success"]=json!(status.success()&&result["httpStatus"]==200&&content_ok);
    Ok(result)
}

/// Starts only after the production coordinator confirms system PAC is applied.
/// All workers have independent deadlines; the caller keeps polling cleanup.
pub fn start(pac:String,vpn:SocketAddr,source:Ipv4Addr,report:&Path)->Receiver<Value>{
    let (send,receive)=mpsc::channel();let connected=Instant::now();
    let report=report.to_path_buf();let failure=send.clone();
    let coordinator=std::thread::Builder::new().name("curl-start".into()).spawn(move||{
      let local=curl("local-pac",&pac,&Route::Direct,Ipv4Addr::LOCALHOST,&report.with_extension("pac.body.tmp"),connected+Duration::from_secs(2));
      let row=match local{Ok(mut result)=>{result["target"]=json!("local-pac");result},Err(error)=>json!({"target":"local-pac","success":false,"error":error})};let _=send.send(row);
      for (name,url) in TARGETS{
        let task_send=send.clone();let pac=pac.clone();let path=report.with_extension(format!("{name}.body.tmp"));
        let task=std::thread::Builder::new().name(format!("curl-{name}")).spawn(move||{
            let started=Instant::now();let mut row=json!({"target":name,"url":url,"success":false,"startedAfterConnectedMs":started.duration_since(connected).as_millis()as u64});
            let result=system_route(url,&pac).and_then(|route|{
                row["systemPacEvaluated"]=json!(true);row["route"]=json!(route.label(vpn));
                if name=="campus"&&route!=Route::Proxy(vpn.to_string()){return Err("校内目标未选择本次 VPN 代理".into());}
                curl(name,url,&route,source,&path,connected+Duration::from_secs(7))
            });
            match result{Ok(data)=>row.as_object_mut().unwrap().extend(data.as_object().unwrap().clone()),Err(error)=>row["error"]=json!(error)}
            row["totalElapsedMs"]=json!(started.elapsed().as_millis()as u64);let _=task_send.send(row);
        });
        if task.is_err(){let _=send.send(json!({"target":name,"url":url,"success":false,"error":"无法启动 curl 检测任务"}));}
      }
    });
    if coordinator.is_err(){let _=failure.send(json!({"target":"local-pac","success":false,"error":"curl 检测协调任务启动失败"}));}
    receive
}

#[cfg(test)]mod tests{
    use super::*;use std::io::{Read,Write};
    #[test]fn windows_evaluates_generated_pac_and_curl_reads_the_selected_proxy(){
        let listener=std::net::TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();let address=listener.local_addr().unwrap();
        let pac=srun_vpn_core::pac::PacServer::start(address,&Default::default(),&["example.edu".into()],&Default::default()).unwrap();
        let campus=resolve_pac("http://app.example.edu/",&pac.url).unwrap();
        assert!(campus==Route::Proxy(address.to_string()));assert!(resolve_pac("https://www.example.com/",&pac.url).unwrap()==Route::Direct);
        let server=std::thread::spawn(move||{let(mut socket,_)=listener.accept().unwrap();socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();let mut request=[0u8;4096];let count=socket.read(&mut request).unwrap();assert!(request[..count].starts_with(b"GET http://app.example.edu/ HTTP/1.1\r\n"));let body="<title>登录</title>";write!(socket,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();});
        let path=std::env::temp_dir().join(format!("srun-curl-{}.tmp",std::process::id()));
        let result=curl("campus","http://app.example.edu/",&campus,Ipv4Addr::LOCALHOST,&path,Instant::now()+Duration::from_secs(5)).unwrap();server.join().unwrap();
        assert_eq!(result["success"],true);assert_eq!(result["title"],"登录");assert!(!path.exists());
    }
    #[test]fn ambiguous_or_credential_bearing_proxy_results_are_rejected(){
        assert!(parse_route(WINHTTP_ACCESS_TYPE_NAMED_PROXY,"user:pass@proxy:80","http://example.com/").is_err());
        assert!(parse_route(WINHTTP_ACCESS_TYPE_NAMED_PROXY,"PROXY 127.0.0.1:80","http://example.com/").is_err());
        assert!(parse_route(WINHTTP_ACCESS_TYPE_NAMED_PROXY,"http=127.0.0.1:80;https=127.0.0.1:81","https://example.com/").unwrap()==Route::Proxy("127.0.0.1:81".into()));
    }
    #[test]fn curl_connection_failure_preserves_the_zero_status_and_exit_code(){
        // Reserve a non-listening port until curl finishes; another parallel listener must not acquire it.
        let reserved=socket2::Socket::new(socket2::Domain::IPV4,socket2::Type::STREAM,Some(socket2::Protocol::TCP)).unwrap();
        reserved.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST,0)).into()).unwrap();let address=reserved.local_addr().unwrap().as_socket().unwrap();
        let path=std::env::temp_dir().join(format!("srun-curl-failure-{}.tmp",std::process::id()));
        let result=curl("campus","http://synthetic.invalid/",&Route::Proxy(address.to_string()),Ipv4Addr::LOCALHOST,&path,Instant::now()+Duration::from_secs(5)).unwrap();
        assert_eq!(result["httpStatus"],0);assert_eq!(result["success"],false);assert!(result["exitCode"].as_i64().unwrap()>0);assert!(!path.exists());
    }
}
