//! Bounded read-only HTTP checks. Results never change authentication state.
use std::{ffi::c_void,net::{IpAddr,SocketAddr},time::{Duration,Instant}};
use windows_sys::Win32::Networking::WinHttp::*;

#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Status {Reachable,Restricted,Unconfirmed,Failed(String),Unavailable}
#[derive(Clone,Debug)]
pub struct Probe {pub status:Status,pub elapsed_ms:u64}
impl Probe {
    pub fn label(&self)->String{match &self.status{
        Status::Reachable=>format!("可访问 · {} ms",self.elapsed_ms),
        Status::Restricted=>"访问受限".into(),Status::Unconfirmed=>"已响应，登录页尚未确认".into(),
        Status::Failed(reason)=>reason.clone(),Status::Unavailable=>"连接处理中，尚未检测".into(),
    }}
}
#[derive(Clone,Debug)]
pub struct Report {pub completed_at:String,pub campus:Probe,pub internet:Probe}
#[derive(Clone,Debug)]
pub enum CampusRoute {System,Direct,Proxy(SocketAddr),Unavailable}
#[derive(Clone,Copy)]
struct Target<'a>{host:&'a str,port:u16,path:&'a str,secure:bool}
struct Handle(*mut c_void);
impl Drop for Handle{fn drop(&mut self){unsafe{WinHttpCloseHandle(self.0);}}}
fn wide(text:&str)->Vec<u16>{text.encode_utf16().chain(Some(0)).collect()}
fn http_error()->String{let code=unsafe{windows_sys::Win32::Foundation::GetLastError()};match code{
    12002=>"检测超时".into(),12007=>"域名解析失败".into(),12029|12030|12031=>"连接未成功，请检查当前网络".into(),
    12175=>"HTTPS 证书验证失败".into(),_=>format!("请求失败（{code}）"),
}}
struct Response {
    status: u32,
    location: Option<String>,
    body: Vec<u8>,
    source: Option<IpAddr>,
}
fn request(target:Target<'_>,route:&CampusRoute)->Result<(u32,Vec<u8>),String>{
    request_source(target,route,false).map(|response|(response.status,response.body))
}
fn request_source(target:Target<'_>,route:&CampusRoute,inspect_access:bool)->Result<Response,String>{
    if target.host.is_empty()||target.host.chars().any(|c|c.is_whitespace()||c.is_control())||!target.path.starts_with('/')||target.path.chars().any(char::is_control){return Err("检测地址无效".into());}
    let proxy=match route{CampusRoute::Proxy(address) if address.ip().is_loopback()=>Some(wide(&address.to_string())),CampusRoute::Proxy(_)=>return Err("检测仅支持本机校园代理".into()),CampusRoute::Unavailable=>return Err("连接处理中".into()),_=>None};
    if (cfg!(test)||std::env::var_os("SRUN_TEST_MODE").is_some())&&target.host!="127.0.0.1"&&proxy.is_none(){return Err("离线自检不发送真实检测请求".into());}
    unsafe{
        let agent=wide("SrunFusion-Connectivity");
        let session=WinHttpOpen(agent.as_ptr(),if proxy.is_some(){WINHTTP_ACCESS_TYPE_NAMED_PROXY}else if matches!(route,CampusRoute::Direct){WINHTTP_ACCESS_TYPE_NO_PROXY}else{WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY},proxy.as_ref().map_or(std::ptr::null(),|p|p.as_ptr()),std::ptr::null(),0);
        if session.is_null(){return Err(http_error());}let session=Handle(session);
        if WinHttpSetTimeouts(session.0,1500,2000,2000,2500)==0{return Err(http_error());}
        let host=wide(target.host);let connection=WinHttpConnect(session.0,host.as_ptr(),target.port,0);
        if connection.is_null(){return Err(http_error());}let connection=Handle(connection);
        let method=wide("GET");let path=wide(target.path);
        let request=WinHttpOpenRequest(connection.0,method.as_ptr(),path.as_ptr(),std::ptr::null(),std::ptr::null(),std::ptr::null(),if target.secure{WINHTTP_FLAG_SECURE}else{0});
        if request.is_null(){return Err(http_error());}let request=Handle(request);
        let redirects=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if WinHttpSetOption(request.0,WINHTTP_OPTION_REDIRECT_POLICY,&redirects as *const _ as *const _,4)==0{return Err(http_error());}
        if inspect_access {
            let features=WINHTTP_DISABLE_AUTHENTICATION|WINHTTP_DISABLE_COOKIES;
            if WinHttpSetOption(request.0,WINHTTP_OPTION_DISABLE_FEATURE,(&features as *const u32).cast(),4)==0{return Err(http_error());}
        }
        let headers=wide("Cache-Control: no-cache\r\nPragma: no-cache\r\n");
        if WinHttpSendRequest(request.0,headers.as_ptr(),u32::MAX,std::ptr::null(),0,0,0)==0||WinHttpReceiveResponse(request.0,std::ptr::null_mut())==0{return Err(http_error());}
        let mut status=0u32;let mut size=4u32;
        if WinHttpQueryHeaders(request.0,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,std::ptr::null(),&mut status as *mut _ as *mut _,&mut size,std::ptr::null_mut())==0{return Err(http_error());}
        let redirect=matches!(status,301|302|303|307|308);
        if !(status==200||status==204||inspect_access&&(redirect||status==403)){return Err(format!("服务器返回 HTTP {status}"));}
        let location=if redirect{redirect_location(request.0)}else{None};
        let mut info:WINHTTP_CONNECTION_INFO=std::mem::zeroed();let mut size=std::mem::size_of_val(&info)as u32;info.cbSize=size;
        let source=if WinHttpQueryOption(request.0,WINHTTP_OPTION_CONNECTION_INFO,(&mut info as *mut WINHTTP_CONNECTION_INFO).cast(),&mut size)!=0{
            let bytes=(&info.LocalAddress as *const _ as *const u8).add(if info.LocalAddress.ss_family==2{4}else{8});
            match info.LocalAddress.ss_family{2=>{let mut ip=[0;4];std::ptr::copy_nonoverlapping(bytes,ip.as_mut_ptr(),4);Some(std::net::IpAddr::V4(ip.into()))},23=>{let mut ip=[0;16];std::ptr::copy_nonoverlapping(bytes,ip.as_mut_ptr(),16);Some(std::net::IpAddr::V6(ip.into()))},_=>None}
        }else{None};
        let mut body=Vec::new();
        if status==200 {
            let end=Instant::now()+Duration::from_secs(5);let mut chunk=[0u8;4096];
            loop {if Instant::now()>=end{return Err("检测读取超时".into());}let mut count=0;
                if WinHttpReadData(request.0,chunk.as_mut_ptr().cast(),chunk.len()as u32,&mut count)==0{return Err(http_error());}
                if count==0{break;}if body.len()+count as usize>64*1024{return Err("检测响应超过大小上限".into());}body.extend_from_slice(&chunk[..count as usize]);
            }
        }
        Ok(Response{status,location,body,source})
    }
}
unsafe fn redirect_location(request:*mut c_void)->Option<String>{
    let mut buffer=[0u16;4096];
    let mut size=std::mem::size_of_val(&buffer)as u32;
    let mut index=0u32;
    if WinHttpQueryHeaders(request,WINHTTP_QUERY_LOCATION,std::ptr::null(),buffer.as_mut_ptr().cast(),&mut size,&mut index)==0{return None;}
    let length=buffer.iter().position(|unit|*unit==0)?;
    // Multiple Location fields make the response ambiguous even though we never follow them.
    size=0;
    let extra=WinHttpQueryHeaders(request,WINHTTP_QUERY_LOCATION,std::ptr::null(),std::ptr::null_mut(),&mut size,&mut index);
    if extra!=0||windows_sys::Win32::Foundation::GetLastError()!=ERROR_WINHTTP_HEADER_NOT_FOUND{return None;}
    String::from_utf16(&buffer[..length]).ok()
}
fn contains(body:&[u8],needle:&[u8])->bool{body.windows(needle.len()).any(|part|part==needle)}
pub(crate) fn campus_status(body:&[u8])->Status{
    if restricted_page(body){return Status::Restricted;}
    let lower=body.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
    let title=lower.windows(6).position(|v|v==b"<title").and_then(|start|lower[start..].iter().position(|b|*b==b'>').map(|n|start+n+1))
        .and_then(|start|lower[start..].windows(8).position(|v|v==b"</title>").map(|n|&body[start..start+n]));
    match title{Some(title)if contains(title,"登录".as_bytes())||contains(title,b"\xb5\xc7\xc2\xbc")||contains(title,"教务".as_bytes())=>Status::Reachable,_=>Status::Unconfirmed}
}
fn probe(target:Target<'_>,route:&CampusRoute,campus:bool)->Probe{
    let started=Instant::now();let status=if matches!(route,CampusRoute::Unavailable){Status::Unavailable}else{match request(target,route){
        Ok((_,body))if campus=>campus_status(&body),Ok((_,body))if !body.is_empty()=>Status::Reachable,Ok(_)=>Status::Unconfirmed,Err(reason)=>Status::Failed(reason),
    }};Probe{status,elapsed_ms:started.elapsed().as_millis().min(u64::MAX as u128)as u64}
}
pub fn check(campus_route:CampusRoute)->Report{
    let campus=probe(Target{host:"jwc-publish2.jwc.nchu.edu.cn",port:80,path:"/",secure:false},&campus_route,true);
    let internet=probe(Target{host:"www.bilibili.com",port:443,path:"/favicon.ico",secure:true},&CampusRoute::System,false);
    Report{completed_at:crate::event_log::local_time(),campus,internet}
}
#[derive(Clone, Copy)]
enum DirectPage { Academic, Student, Portal }

type DirectResult=Result<(Status,Option<IpAddr>),String>;

/// Use a protected resource to confirm the PC's direct path. The access portal
/// can still answer before school login, so it only helps explain failures.
pub fn direct_campus()->(Status,Option<IpAddr>){
    if cfg!(test)||std::env::var_os("SRUN_TEST_MODE").is_some(){return(Status::Unconfirmed,None);}
    let academic=direct_probe("jwc-publish2.jwc.nchu.edu.cn",DirectPage::Academic);
    if let Some(source)=verified_source(&academic){return(Status::Reachable,Some(source));}
    let student=direct_probe("xgc-sys.xgc.nchu.edu.cn",DirectPage::Student);
    if let Some(source)=verified_source(&student){return(Status::Reachable,Some(source));}
    let portal=direct_probe("10.1.88.4",DirectPage::Portal);
    let portal_accessible=verified_source(&portal).is_some()||ping_campus().is_ok();
    direct_failure(&academic,&student,portal_accessible)
}
fn direct_probe(host:&str,page:DirectPage)->DirectResult{
    request_source(Target{host,port:80,path:"/",secure:false},&CampusRoute::Direct,true)
        .map(|response|(classify_direct(&response,page),response.source))
}
fn verified_source(result:&DirectResult)->Option<IpAddr>{
    match result {
        Ok((Status::Reachable,Some(source)))if !source.is_unspecified()&&!source.is_loopback()=>Some(*source),
        _=>None,
    }
}
fn direct_failure(academic:&DirectResult,student:&DirectResult,portal_accessible:bool)->(Status,Option<IpAddr>){
    if [academic,student].into_iter().any(|result|matches!(result,Ok((Status::Restricted,_)))){
        return(Status::Restricted,None);
    }
    let detail=|result:&DirectResult|match result{
        Ok((Status::Reachable,_))=>"已响应，未确认本机源地址".to_owned(),
        Ok(_)=>"已响应，未确认业务页".to_owned(),
        Err(error)=>error.clone(),
    };
    let summary=if portal_accessible{"校园认证入口可达，校内业务未确认可用"}else{"本机校园资源未确认可达"};
    (Status::Failed(format!("{summary}（教务：{}；学工：{}）",detail(academic),detail(student))),None)
}
fn classify_direct(response:&Response,page:DirectPage)->Status{
    match (page,response.status){
        (_,403)=>Status::Restricted,
        (DirectPage::Academic,200)=>environment_status(&response.body),
        (DirectPage::Student,200)=>business_status(&response.body),
        (DirectPage::Student,302)if response.location.as_deref().is_some_and(school_sign_in)=>Status::Reachable,
        (DirectPage::Portal,200)=>portal_status(&response.body),
        (DirectPage::Portal,302)if response.location.as_deref()==Some("/index_1.html")=>Status::Reachable,
        _=>Status::Unconfirmed,
    }
}
fn school_sign_in(location:&str)->bool{
    if !location.bytes().all(|byte|byte.is_ascii_graphic())||location.contains(['#','\\']){return false;}
    let url=location.split_once('?').map_or(location,|(url,_)|url);
    let Some((origin,path))=url.rsplit_once('/')else{return false;};
    origin.eq_ignore_ascii_case("http://passport.nchu.edu.cn")&&path=="loging.aspx"
}
fn restricted_page(body:&[u8])->bool{
    contains(body,"访问受限".as_bytes())||contains(body,"该业务仅限校园网内访问".as_bytes())
        ||contains(body,b"\xb7\xc3\xce\xca\xca\xdc\xcf\xde")
        ||contains(body,b"\xb8\xc3\xd2\xb5\xce\xf1\xbd\xf6\xcf\xde\xd0\xa3\xd4\xb0\xcd\xf8\xc4\xda\xb7\xc3\xce\xca")
        ||String::from_utf8_lossy(body).to_ascii_lowercase().contains("access denied")
}
fn business_status(body:&[u8])->Status{
    if restricted_page(body){return Status::Restricted;}
    let lower=body.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
    // Generic HTTP 200/login pages can belong to an ISP captive portal.
    let school=contains(body,"学工".as_bytes())||contains(body,"学生工作".as_bytes())
        ||contains(body,b"\xd1\xa7\xb9\xa4")||contains(body,b"\xd1\xa7\xc9\xfa\xb9\xa4\xd7\xf7")
        ||contains(&lower,b"xgc-sys.xgc.nchu.edu.cn");
    if school&&contains(&lower,b"<title")&&(contains(&lower,b"<form")||contains(&lower,b"<input")||contains(&lower,b"<script")){Status::Reachable}else{Status::Unconfirmed}
}
fn portal_status(body:&[u8])->Status{
    if restricted_page(body){return Status::Restricted;}
    let lower=body.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
    if (contains(&lower,b"srun_portal")||contains(&lower,b"srun portal")||contains(&lower,b"srun-login"))
        &&(contains(&lower,b"<form")||contains(&lower,b"<input")||contains(&lower,b"<script")){Status::Reachable}else{Status::Unconfirmed}
}

fn ping_campus()->Result<std::net::Ipv4Addr,String>{
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,NetworkManagement::IpHelper::{IcmpCreateFile,IcmpCloseHandle,IcmpSendEcho2Ex,ICMP_ECHO_REPLY}};
    let target=std::net::Ipv4Addr::new(10,1,88,4);
    // UDP connect only selects a route/source; it sends no packet.
    let socket=std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED,0)).map_err(|_|"无法准备本机源地址")?;
    socket.connect((target,80)).map_err(|_|"当前没有可用路由")?;
    let source=match socket.local_addr().map_err(|_|"未取得本机源地址")?.ip(){std::net::IpAddr::V4(ip)if !ip.is_unspecified()=>ip,_=>return Err("未取得本机 IPv4".into())};
    struct Icmp(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Icmp{fn drop(&mut self){unsafe{IcmpCloseHandle(self.0);}}}
    unsafe{
        let raw=IcmpCreateFile();if raw==INVALID_HANDLE_VALUE||raw.is_null(){return Err("无法启动 Ping 检查".into());}let handle=Icmp(raw);
        let payload=b"SrunFusion probe";let mut buffer=[0u64;32];
        let count=IcmpSendEcho2Ex(handle.0,std::ptr::null_mut(),None,std::ptr::null(),u32::from_ne_bytes(source.octets()),u32::from_ne_bytes(target.octets()),payload.as_ptr().cast(),payload.len()as u16,std::ptr::null(),buffer.as_mut_ptr().cast(),std::mem::size_of_val(&buffer)as u32,1000);
        if count==0{return Err("未收到回应".into());}
        let reply=std::ptr::read_unaligned(buffer.as_ptr().cast::<ICMP_ECHO_REPLY>());
        if reply.Status==0&&reply.Address==u32::from_ne_bytes(target.octets()){Ok(source)}else{Err(format!("未确认目标回应（{}）",reply.Status))}
    }
}
fn environment_status(body:&[u8])->Status{
    let status=campus_status(body);
    if status==Status::Reachable&&!(contains(body,b"jwc-publish2.jwc.nchu.edu.cn")&&contains(body,b"userAccount")&&contains(body,b"loginForm")){Status::Unconfirmed}else{status}
}

#[cfg(test)]mod tests{
    use super::*;use std::io::{Read,Write};
    #[test]fn business_restrictions_override_login_markup_in_utf8_and_gbk(){
        for text in ["该业务仅限校园网内访问","访问受限"]{let body=format!("<title>学工登录</title><form>{text}</form>");assert_eq!(business_status(body.as_bytes()),Status::Restricted);assert_eq!(campus_status(body.as_bytes()),Status::Restricted);}
        assert_eq!(business_status(b"<title>xgc-sys.xgc.nchu.edu.cn</title><form>\xb8\xc3\xd2\xb5\xce\xf1\xbd\xf6\xcf\xde\xd0\xa3\xd4\xb0\xcd\xf8\xc4\xda\xb7\xc3\xce\xca</form>"),Status::Restricted);
        assert_eq!(business_status(b"<title>login</title>\xb7\xc3\xce\xca\xca\xdc\xcf\xde"),Status::Restricted);
    }
    #[test]fn business_success_requires_specific_content_and_never_just_a_login_title(){
        for body in [b"".as_slice(),b"<title>login</title><form></form>","<title>登录</title><input>".as_bytes(),b"xgc-sys.xgc.nchu.edu.cn"]{assert_eq!(business_status(body),Status::Unconfirmed);assert_eq!(portal_status(body),Status::Unconfirmed);}
        assert_eq!(business_status("<title>学生工作管理系统</title><form><input name='username'></form>".as_bytes()),Status::Reachable);
        assert_eq!(business_status(b"<title>\xd1\xa7\xb9\xa4</title><script src='app.js'></script>"),Status::Reachable);
        assert_eq!(portal_status(b"<title>Srun Portal</title><script src='/srun_portal.js'></script>"),Status::Reachable);
    }
    #[test]
    fn portal_reachability_cannot_replace_a_confirmed_business_page() {
        let named_source:IpAddr="192.168.6.153".parse().unwrap();
        for source in [None,Some("0.0.0.0".parse().unwrap()),Some("127.0.0.1".parse().unwrap())] {
            assert_eq!(verified_source(&Ok((Status::Reachable,source))),None);
        }
        assert_eq!(verified_source(&Ok((Status::Reachable,Some(named_source)))),Some(named_source));
        let timeout=Err("检测超时".into());
        let missing=Ok((Status::Unconfirmed,Some(named_source)));
        let denied=Ok((Status::Restricted,Some(named_source)));
        assert_eq!(direct_failure(&timeout,&denied,true),(Status::Restricted,None));
        let (Status::Failed(message),None)=direct_failure(&missing,&timeout,true)else{panic!("门户可达时业务未经确认")};
        assert!(message.contains("校园认证入口可达，校内业务未确认可用"));
        assert!(message.contains("教务：已响应，未确认业务页"));
        assert!(message.contains("学工：检测超时"));
    }
    fn loopback_direct(status:u32,headers:&str,body:&[u8],page:DirectPage)->(Status,Option<IpAddr>){
        let listener=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();
        let address=listener.local_addr().unwrap();
        let mut response=format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",body.len()).into_bytes();
        response.extend_from_slice(body);
        let server=std::thread::spawn(move||{
            let(mut stream,_)=listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut request=[0;4096];let length=stream.read(&mut request).unwrap();
            assert!(request[..length].starts_with(b"GET / HTTP/1.1"));
            stream.write_all(&response).unwrap();
        });
        let result=request_source(Target{host:"127.0.0.1",port:address.port(),path:"/",secure:false},&CampusRoute::Direct,true);
        server.join().unwrap();
        let response=result.unwrap();
        (classify_direct(&response,page),response.source)
    }
    #[test]
    fn direct_academic_check_requires_the_login_page_fingerprint() {
        let source=Some("127.0.0.1".parse().unwrap());
        let login=b"<title>\xb5\xc7\xc2\xbc</title><form id='loginForm' action='http://jwc-publish2.jwc.nchu.edu.cn/'><input name='userAccount'>";
        assert_eq!(loopback_direct(200,"",login,DirectPage::Academic),(Status::Reachable,source));
        let utf8="<title>登录</title><form id='loginForm' action='http://jwc-publish2.jwc.nchu.edu.cn/'><input name='userAccount'>";
        assert_eq!(loopback_direct(200,"Content-Type: text/html; charset=utf-8\r\n",utf8.as_bytes(),DirectPage::Academic),(Status::Reachable,source));
        assert_eq!(loopback_direct(200,"",b"<title>\xb5\xc7\xc2\xbc</title><form id='loginForm'>",DirectPage::Academic),(Status::Unconfirmed,source));
        assert_eq!(loopback_direct(403,"","该业务仅限校园网内访问".as_bytes(),DirectPage::Academic),(Status::Restricted,source));
        assert_eq!(environment_status("<title>登录</title>访问受限 jwc-publish2.jwc.nchu.edu.cn userAccount loginForm".as_bytes()),Status::Restricted);
    }
    #[test]
    fn direct_student_check_inspects_only_the_observed_passport_redirect() {
        let source=Some("127.0.0.1".parse().unwrap());
        let approved="Location: http://passport.nchu.edu.cn/loging.aspx?service=synthetic\r\n";
        assert_eq!(loopback_direct(302,approved,b"",DirectPage::Student),(Status::Reachable,source));
        for location in [
            "http://passport.nchu.edu.cn.invalid/loging.aspx","http://passport.nchu.edu.cn@127.0.0.1/loging.aspx",
            "https://passport.nchu.edu.cn/loging.aspx","http://passport.nchu.edu.cn:80/loging.aspx",
            "http://passport.nchu.edu.cn/wrong-path","http://passport.nchu.edu.cn/loging.aspx/extra","/loging.aspx",
        ] {
            assert!(!school_sign_in(location),"{location}");
        }
        assert_eq!(loopback_direct(302,"Location: /unknown\r\n",b"",DirectPage::Student),(Status::Unconfirmed,source));
        assert_eq!(loopback_direct(302,&format!("{approved}Location: /other\r\n"),b"",DirectPage::Student),(Status::Unconfirmed,source));
        assert_eq!(loopback_direct(302,"Location: /index_1.html\r\n",b"",DirectPage::Portal),(Status::Reachable,source));
    }
    #[test]fn restricted_or_unknown_page_is_not_reported_as_campus_success(){assert_eq!(campus_status("<title>登录</title>访问受限".as_bytes()),Status::Restricted);assert_eq!(campus_status(b"<title>portal</title>"),Status::Unconfirmed);assert_eq!(campus_status("<title> 登录 </title>".as_bytes()),Status::Reachable);assert_eq!(campus_status(b"<title>\xb5\xc7\xc2\xbc</title>"),Status::Reachable);}
    #[test]fn actual_winhttp_proxy_request_stays_on_loopback_and_rejects_redirects(){
        for code in [200,302]{let listener=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();let address=listener.local_addr().unwrap();
            let server=std::thread::spawn(move||{let(mut socket,_)=listener.accept().unwrap();socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();let mut data=[0u8;4096];let size=socket.read(&mut data).unwrap();let text=String::from_utf8_lossy(&data[..size]);assert!(text.starts_with("GET http://synthetic.invalid/ HTTP/1.1\r\n"));let body="<title>登录</title>";write!(socket,"HTTP/1.1 {code} Test\r\nContent-Length: {}\r\nLocation: https://never-contact.invalid/\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();});
            let result=request(Target{host:"synthetic.invalid",port:80,path:"/",secure:false},&CampusRoute::Proxy(address));server.join().unwrap();if code==200{assert_eq!(campus_status(&result.unwrap().1),Status::Reachable);}else{assert!(result.unwrap_err().contains("302"));}
        }
    }
    #[test]fn isolated_check_cannot_query_real_campus_or_internet(){let report=check(CampusRoute::Unavailable);assert_eq!(report.campus.status,Status::Unavailable);assert!(matches!(report.internet.status,Status::Failed(_)));}
}
