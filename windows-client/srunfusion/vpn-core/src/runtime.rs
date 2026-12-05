//! UI-facing, operation-numbered worker. Secrets never implement Debug.
use crate::{net::{self,Cancellation},pac::{FallbackPolicy,PacServer},policy::{self,Policy},server::{AuthClient,ServerProbeError},tunnel::L3Tunnel};
use std::io;
use std::collections::VecDeque;
use std::net::{Ipv4Addr,SocketAddr,TcpListener,ToSocketAddrs};
use std::sync::{atomic::{AtomicBool,AtomicU64,AtomicU8,AtomicUsize,Ordering},mpsc::{self,Receiver,Sender,TryRecvError},Arc,Mutex};
use std::time::{Duration,Instant};

pub struct Options {
    pub host:String,
    pub username:String,
    pub password:String,
    pub source:Ipv4Addr,
    pub target:Option<Ipv4Addr>,
    pub proxy_bind:SocketAddr,
    /// None is continuous product mode. Offline/live test harnesses pass 10 s.
    pub lease:Option<Duration>,
    pub fallback_policy:FallbackPolicy,
    /// Explicit, visibly limited validation targets; never installed by default.
    pub resource_fallback:Option<policy::FallbackPolicy>,
    pub campus_suffixes:Vec<String>,
}
impl Options {
    pub fn new(host:impl Into<String>,username:impl Into<String>,password:impl Into<String>,source:Ipv4Addr)->Self {
        let host=host.into();
        let campus_suffixes=host.strip_prefix("vpn.").map(|value|vec![value.to_owned()]).unwrap_or_default();
        Self {host,username:username.into(),password:password.into(),source,target:None,proxy_bind:SocketAddr::from((Ipv4Addr::LOCALHOST,0)),lease:None,fallback_policy:FallbackPolicy::Direct,resource_fallback:None,campus_suffixes}
    }
    fn validate(&self)->Result<(),String> {
        if self.host.is_empty()||self.host.len()>253||!self.host.bytes().all(|byte|byte.is_ascii_alphanumeric()||matches!(byte,b'.'|b'-')) {return Err("VPN 服务器地址格式无效，请填写主机名".into());}
        if self.username.is_empty()||self.password.is_empty(){return Err("请填写 VPN 账号和密码".into());}
        if self.username.len()>4096||self.password.len()>4096{return Err("VPN 账号或密码过长".into());}
        if self.source.is_unspecified()||self.source.is_multicast()||self.source.is_broadcast(){return Err("尚未取得 VPN 出口 IPv4 地址".into());}
        if !self.proxy_bind.ip().is_loopback(){return Err("本机 VPN 代理只能监听回环地址".into());}
        if self.lease.is_some_and(|value|value.is_zero()){return Err("VPN 测试租约不能为零".into());}
        Ok(())
    }
}

pub enum Command {Connect(Options),SubmitCode(String),ResendCode,Disconnect,Stop}
#[derive(Debug,Clone,Default)]
pub struct Stats {pub bytes_received:u64,pub bytes_sent:u64,pub download_bytes_per_second:u64,pub upload_bytes_per_second:u64,pub connected_seconds:u64,pub active_connections:u32,pub pac:crate::pac::Stats}
#[derive(Debug,Clone)]
pub enum EventKind {
    Connecting {stage:String},
    WaitingCode {resend_after:u32,delivery_reported:bool},
    Connected {virtual_ip:Ipv4Addr,proxy_address:SocketAddr,pac_url:String,policy_limited:bool},
    Stats(Stats),
    Disconnected {logout_confirmed:bool},
    Failed {message:String,cleanup_pending:bool},
}
#[derive(Debug,Clone)]
pub struct Event {pub operation:u64,pub kind:EventKind}
struct Envelope {operation:u64,command:Command}
struct Shared {generation:AtomicU64,phase:AtomicU8,pending:AtomicUsize,active:Mutex<Option<Cancellation>>,send_lock:Mutex<()>}
#[derive(Default)]
struct EventQueue {rows:Mutex<VecDeque<Event>>,closed:AtomicBool}
struct EventOutput(Arc<EventQueue>);
impl EventOutput {
    fn send(&self,event:Event) {
        let mut rows=self.0.rows.lock().unwrap();
        rows.retain(|row|row.operation>=event.operation && !(row.operation==event.operation&&matches!(&row.kind,EventKind::Stats(_))));
        if rows.len()>=64 {rows.pop_front();}
        rows.push_back(event);
    }
}
impl Drop for EventOutput {fn drop(&mut self){self.0.closed.store(true,Ordering::Release);}}
pub struct Runtime {commands:Sender<Envelope>,events:Arc<EventQueue>,shared:Arc<Shared>}

impl Runtime {
    pub fn spawn()->io::Result<Self> {
        let (commands,receive)=mpsc::channel();let output=Arc::new(EventQueue::default());let events=EventOutput(output.clone());
        let shared=Arc::new(Shared {generation:AtomicU64::new(0),phase:AtomicU8::new(0),pending:AtomicUsize::new(0),active:Mutex::new(None),send_lock:Mutex::new(())});
        let owned=shared.clone();std::thread::Builder::new().name("school-vpn".into()).spawn(move||worker(receive,events,owned))?;
        Ok(Self {commands,events:output,shared})
    }
    /// Connect/Disconnect/Stop each advance the operation. SMS commands retain
    /// the active operation. UI should ignore events from any older operation.
    pub fn send(&self,command:Command)->Result<u64,String> {
        let _serialize=self.shared.send_lock.lock().unwrap();
        match &command {
            Command::SubmitCode(value) if !valid_code(value)=>return Err("请输入完整的六位数字验证码".into()),
            Command::SubmitCode(_)|Command::ResendCode if self.shared.phase.load(Ordering::Acquire)!=2=>return Err("当前没有等待中的验证码验证".into()),
            _=>{},
        }
        self.shared.pending.fetch_update(Ordering::AcqRel,Ordering::Acquire,|value|(value<16).then_some(value+1)).map_err(|_|"VPN 操作队列已满，请稍后重试")?;
        let sms=matches!(&command,Command::SubmitCode(_)|Command::ResendCode);
        if sms&&self.shared.phase.compare_exchange(2,4,Ordering::AcqRel,Ordering::Acquire).is_err(){self.shared.pending.fetch_sub(1,Ordering::AcqRel);return Err("验证码请求正在处理，请稍候".into());}
        let advances=matches!(&command,Command::Connect(_)|Command::Disconnect|Command::Stop);
        let operation=if advances {self.shared.generation.fetch_add(1,Ordering::AcqRel)+1}else{self.shared.generation.load(Ordering::Acquire)};
        if advances {if let Some(active)=self.shared.active.lock().unwrap().as_ref(){active.cancel();}}
        if self.commands.send(Envelope {operation,command}).is_err(){self.shared.pending.fetch_sub(1,Ordering::AcqRel);if sms{let _=self.shared.phase.compare_exchange(4,2,Ordering::AcqRel,Ordering::Acquire);}return Err("VPN 后台已经停止".into());}
        Ok(operation)
    }
    pub fn try_recv(&self)->Result<Event,TryRecvError>{
        self.events.rows.lock().unwrap().pop_front().ok_or_else(||if self.events.closed.load(Ordering::Acquire){TryRecvError::Disconnected}else{TryRecvError::Empty})
    }
    pub fn current_operation(&self)->u64 {self.shared.generation.load(Ordering::Acquire)}
}
impl Drop for Runtime {
    fn drop(&mut self){let _=self.send(Command::Stop);if let Some(active)=self.shared.active.lock().unwrap().as_ref(){active.cancel();}}
}
fn valid_code(value:&str)->bool {value.len()==6&&value.bytes().all(|byte|byte.is_ascii_digit())}
fn emit(events:&EventOutput,operation:u64,kind:EventKind){events.send(Event {operation,kind});}
fn stage(events:&EventOutput,operation:u64,message:&str){emit(events,operation,EventKind::Connecting {stage:message.into()});}
fn terminal_failure(events:&EventOutput,operation:u64,message:impl Into<String>,logout_confirmed:bool){
    emit(events,operation,EventKind::Failed{message:message.into(),cleanup_pending:!logout_confirmed});
    emit(events,operation,EventKind::Disconnected{logout_confirmed});
}
fn next(receive:&Receiver<Envelope>,shared:&Shared,wait:Duration)->Result<Envelope,mpsc::RecvTimeoutError>{let value=receive.recv_timeout(wait)?;shared.pending.fetch_sub(1,Ordering::AcqRel);Ok(value)}

fn worker(receive:Receiver<Envelope>,events:EventOutput,shared:Arc<Shared>) {
    let mut last_logout=true;
    let mut deferred=None;
    let mut retry_client=None;
    loop {
        let envelope=if let Some(value)=deferred.take(){value}else{let Ok(value)=receive.recv() else {break;};shared.pending.fetch_sub(1,Ordering::AcqRel);value};
        if envelope.operation!=shared.generation.load(Ordering::Acquire){continue;}
        match envelope.command {
            Command::Connect(options)=>{
                if let Err(message)=options.validate(){terminal_failure(&events,envelope.operation,message,last_logout);continue;}
                if !last_logout {terminal_failure(&events,envelope.operation,"上次学校会话尚未确认注销，请先重试断开",false);continue;}
                let cancel=Cancellation::new();cancel.set_deadline(Some(Instant::now()+Duration::from_secs(30)));
                {
                    let mut active=shared.active.lock().unwrap();
                    if envelope.operation!=shared.generation.load(Ordering::Acquire){continue;}
                    *active=Some(cancel.clone());
                }
                shared.phase.store(1,Ordering::Release);
                let outcome=net::with_cancel(&cancel,||session(options,envelope.operation,&receive,&events,&shared,&cancel,&mut deferred));
                last_logout=outcome.0;retry_client=outcome.1;
                shared.phase.store(0,Ordering::Release);*shared.active.lock().unwrap()=None;
            }
            Command::Disconnect=>{
                if let Some(client)=retry_client.as_mut(){stage(&events,envelope.operation,"正在重试学校注销");last_logout=logout(client);if last_logout{retry_client=None;}else{emit(&events,envelope.operation,EventKind::Failed {message:"学校仍未确认注销，可再次重试".into(),cleanup_pending:true});}}
                emit(&events,envelope.operation,EventKind::Disconnected {logout_confirmed:last_logout});
            }
            Command::Stop=>{emit(&events,envelope.operation,EventKind::Disconnected {logout_confirmed:last_logout});break;}
            _=>{},
        }
    }
}

fn resolve(host:&str,target:Option<Ipv4Addr>,cancel:&Cancellation)->Result<Ipv4Addr,String> {
    if let Some(target)=target {if !target.is_unspecified()&&!target.is_multicast()&&!target.is_broadcast(){return Ok(target);}return Err("VPN 服务器 IPv4 无效".into());}
    let host=host.to_owned();let (send,receive)=mpsc::sync_channel(1);
    std::thread::spawn(move||{let result=(host.as_str(),443).to_socket_addrs().map(|mut addresses|addresses.find_map(|address|if let SocketAddr::V4(address)=address{Some(*address.ip())}else{None}));let _=send.send(result);});
    let end=Instant::now()+Duration::from_secs(4);
    loop {cancel.check().map_err(|_|"VPN 连接已取消")?;if Instant::now()>=end{return Err("VPN 服务器解析超时".into());}match receive.recv_timeout(Duration::from_millis(50)){Ok(Ok(Some(address)))=>return Ok(address),Ok(_)=>return Err("无法解析 VPN 服务器 IPv4".into()),Err(mpsc::RecvTimeoutError::Disconnected)=>return Err("VPN 地址解析失败".into()),_=>{}}}
}

fn password_request_error(error:ServerProbeError,target:Ipv4Addr,source:Ipv4Addr)->String{
    // Classify internal details without copying remote text, URLs or credentials.
    let reason=match error{
        ServerProbeError::Io(detail)=>{let lower=detail.to_ascii_lowercase();
            if ["10060","timed out","timeout","超时"].iter().any(|text|lower.contains(*text)){"学校 VPN 认证请求超时"}
            else if ["10061","refused","拒绝"].iter().any(|text|lower.contains(*text)){"学校 VPN 服务器拒绝连接"}
            else if ["10049","source interface not found","address not available","cannot assign requested address","地址在其上下文中无效"].iter().any(|text|lower.contains(*text)){"学校 VPN 所选出口地址已失效，请重新选择网络"}
            else{"学校 VPN 服务器连接失败"}
        },
        ServerProbeError::Tls(_)=>"学校 VPN TLS 握手或证书验证失败",
        ServerProbeError::Http(_)=>"学校 VPN 服务器返回异常 HTTP 响应",
        ServerProbeError::Xml(_)=>"学校 VPN 认证响应解析失败",
        ServerProbeError::Crypto(_)=>"学校 VPN 密码加密参数异常",
        ServerProbeError::Auth(_)=>"学校 VPN 认证初始化信息不完整",
        ServerProbeError::InvalidTarget=>"学校 VPN 目标地址无效",
    };
    format!("{reason}（服务器 {target}:443，出口 {source}）")
}

fn session(options:Options,operation:u64,receive:&Receiver<Envelope>,events:&EventOutput,shared:&Shared,cancel:&Cancellation,deferred:&mut Option<Envelope>)->(bool,Option<AuthClient>) {
    stage(events,operation,"正在连接学校 VPN");
    let target=match resolve(&options.host,options.target,cancel){Ok(value)=>value,Err(message)=>{if operation==shared.generation.load(Ordering::Acquire){terminal_failure(events,operation,message,true);}return (true,None);}};
    let mut client=AuthClient::new(options.host,target,options.source);
    let mut cleanup_close_error=None;
    let mut authenticated=false;
    let result=(||->Result<(),String>{
        let (_,_,login)=client.login_password(&options.username,&options.password).map_err(|error|password_request_error(error,target,options.source))?;
        authenticated=login.is_authenticated();
        cancel.check().map_err(|_|"VPN 连接已取消")?;
        if login.error_code.as_deref()==Some("1")&&login.next_service.as_deref()==Some("auth/sms") {
            let (config,count)=client.sms_config().map_err(|_|"学校验证码接口初始化失败")?;
            if config.error_code.as_deref()!=Some("1")||count!=1{return Err("学校验证码绑定信息异常，请检查统一身份认证账户".into());}
            let request=client.request_sms(None).map_err(|_|"验证码请求失败，请检查网络")?;
            if !matches!(request.error_code.as_deref(),Some("1")|Some("20212")){return Err("学校拒绝了验证码发送请求".into());}
            let mut delivery=request.error_code.as_deref()==Some("1");
            let mut resend_at=Instant::now()+Duration::from_secs(60);
            cancel.set_deadline(None);shared.phase.store(2,Ordering::Release);
            emit(events,operation,EventKind::WaitingCode {resend_after:60,delivery_reported:delivery});
            while !authenticated {
                cancel.check().map_err(|_|"VPN 验证已取消")?;
                let envelope=match next(receive,shared,Duration::from_millis(100)){Ok(value)=>value,Err(mpsc::RecvTimeoutError::Timeout)=>continue,Err(_)=>return Err("VPN 后台命令通道已关闭".into())};
                if envelope.operation!=operation {
                    *deferred=Some(envelope);
                    return Err("VPN 操作已被新请求替代".into());
                }
                match envelope.command {
                    Command::SubmitCode(code)=>{
                        if !valid_code(&code){continue;}
                        cancel.set_deadline(Some(Instant::now()+Duration::from_secs(15)));
                        let reply=client.submit_sms(&code,None).map_err(|_|"验证码验证请求失败，请重试")?;
                        authenticated=reply.is_authenticated();
                        cancel.set_deadline(None);
                        if !authenticated {
                            shared.phase.store(2,Ordering::Release);
                            emit(events,operation,EventKind::Failed {message:"验证码未通过，请输入服务号最新通知中的六位数字".into(),cleanup_pending:false});
                            emit(events,operation,EventKind::WaitingCode {resend_after:resend_at.saturating_duration_since(Instant::now()).as_secs().min(u32::MAX as u64) as u32,delivery_reported:delivery});
                        }
                    }
                    Command::ResendCode=>{
                        if Instant::now()<resend_at {shared.phase.store(2,Ordering::Release);emit(events,operation,EventKind::WaitingCode {resend_after:resend_at.saturating_duration_since(Instant::now()).as_secs().max(1) as u32,delivery_reported:delivery});continue;}
                        cancel.set_deadline(Some(Instant::now()+Duration::from_secs(15)));
                        let reply=client.request_sms(None).map_err(|_|"重新发送验证码失败，请检查网络")?;
                        cancel.set_deadline(None);
                        if !matches!(reply.error_code.as_deref(),Some("1")|Some("20212")){return Err("学校拒绝了验证码重发请求".into());}
                        delivery=reply.error_code.as_deref()==Some("1");resend_at=Instant::now()+Duration::from_secs(60);
                        shared.phase.store(2,Ordering::Release);
                        emit(events,operation,EventKind::WaitingCode {resend_after:60,delivery_reported:delivery});
                    }
                    _=>return Err("VPN 验证已取消".into()),
                }
            }
        }
        if !authenticated{return Err("VPN 账号或密码未通过学校验证".into());}
        shared.phase.store(1,Ordering::Release);stage(events,operation,"正在读取校园资源并建立隧道");
        cancel.set_deadline(Some(Instant::now()+Duration::from_secs(30)));
        let (material,configuration,resources)=client.session_material().map_err(|_|"学校 VPN 资源配置读取失败")?;
        let mut policy=Policy::from_xml(&configuration,&resources,options.resource_fallback.as_ref())?;
        policy.proxy.dns_suffixes=options.campus_suffixes.clone();
        cancel.check().map_err(|_|"VPN 连接已取消")?;
        cancel.set_deadline(options.lease.map(|lease|Instant::now()+lease));
        let mut tunnel=L3Tunnel::connect_with_cancel(target,options.source,material,cancel.clone()).map_err(|_|"VPN 隧道建立失败")?;
        let transport=(||->Result<(),String>{
            let (reader,writer)=tunnel.data_channels().map_err(|_|"VPN 数据通道建立失败")?;
            let listener=TcpListener::bind(options.proxy_bind).map_err(|_|"本机 VPN 代理端口无法使用")?;
            let proxy_address=listener.local_addr().map_err(|_|"无法读取本机代理端口")?;
            let pac=PacServer::start(proxy_address,&policy,&options.campus_suffixes,&options.fallback_policy).map_err(|_|"无法启动本机分流规则入口")?;
            let virtual_ip=Ipv4Addr::from(tunnel.reply.virtual_ip);let started=Instant::now();let mut sampled=Instant::now();let mut prior=(0u64,0u64);
            shared.phase.store(3,Ordering::Release);
            crate::multiplex::serve_proxy_controlled(reader,writer,virtual_ip,Ipv4Addr::from(tunnel.reply.lan_ip),listener,cancel.deadline(),&policy.proxy,cancel,
                |_|{emit(events,operation,EventKind::Connected {virtual_ip,proxy_address,pac_url:pac.url.clone(),policy_limited:policy.limited});Ok(())},
                |report|{
                    if cancel.is_cancelled(){return Ok(());}
                    tunnel.poll_control()?;
                    if sampled.elapsed()>=Duration::from_secs(1){let received=report.bytes_to_browser as u64;let sent=report.bytes_to_tunnel as u64;let elapsed=sampled.elapsed().as_secs_f64();emit(events,operation,EventKind::Stats(Stats {bytes_received:received,bytes_sent:sent,download_bytes_per_second:((received-prior.0) as f64/elapsed) as u64,upload_bytes_per_second:((sent-prior.1) as f64/elapsed) as u64,connected_seconds:started.elapsed().as_secs(),active_connections:report.active_connections.min(u32::MAX as usize) as u32,pac:pac.stats()}));prior=(received,sent);sampled=Instant::now();}
                    Ok(())
                }).map_err(|_|"VPN 数据或控制通道中断")?;
            drop(pac);Ok(())
        })();
        if let Err(error)=tunnel.close(){cleanup_close_error=Some(error.kind());}
        drop(tunnel);transport
    })();
    // Cancellation shuts down the tunnel first. Logout uses a fresh, bounded,
    // source-pinned request so an old cancelled token cannot suppress cleanup.
    cancel.cancel();
    let confirmed=cleanup_authenticated(authenticated,||logout(&mut client));
    if operation==shared.generation.load(Ordering::Acquire) {
        if let Err(message)=result {emit(events,operation,EventKind::Failed {message,cleanup_pending:!confirmed});}
        if !confirmed {emit(events,operation,EventKind::Failed {message:"本机隧道已关闭，但学校尚未确认注销，请重试断开".into(),cleanup_pending:true});}
        else if cleanup_close_error.is_some(){stage(events,operation,"控制关闭帧未确认发送；学校注销已确认");}
    }
    emit(events,operation,EventKind::Disconnected {logout_confirmed:confirmed});(confirmed,(!confirmed).then_some(client))
}

fn cleanup_authenticated(authenticated:bool,logout:impl FnOnce()->bool)->bool {!authenticated||logout()}
fn logout(client:&mut AuthClient)->bool {
    let cleanup=Cancellation::new();cleanup.set_deadline(Some(Instant::now()+Duration::from_secs(4)));
    let reply=net::with_cancel(&cleanup,||client.logout());cleanup.cancel();
    reply.as_ref().is_ok_and(|reply|reply.error_code.as_deref()==Some("1"))
}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn cancelling_before_final_authentication_never_waits_for_school_logout(){
        assert!(cleanup_authenticated(false,||panic!("A password/SMS challenge is not an authenticated VPN session")));
        let mut calls=0;assert!(!cleanup_authenticated(true,||{calls+=1;false}));assert_eq!(calls,1);
    }
    #[test]fn only_one_sms_command_can_be_pending_and_cancellation_remains_available(){
        let(commands,receive)=mpsc::channel();let events=Arc::new(EventQueue::default());
        let shared=Arc::new(Shared{generation:AtomicU64::new(7),phase:AtomicU8::new(2),pending:AtomicUsize::new(0),active:Mutex::new(None),send_lock:Mutex::new(())});
        let runtime=Runtime{commands,events,shared:shared.clone()};
        assert_eq!(runtime.send(Command::SubmitCode("000123".into())).unwrap(),7);
        assert!(runtime.send(Command::SubmitCode("000123".into())).is_err());assert!(runtime.send(Command::ResendCode).is_err());
        assert_eq!(shared.pending.load(Ordering::Acquire),1);assert!(matches!(receive.try_recv().unwrap().command,Command::SubmitCode(_)));
        shared.pending.fetch_sub(1,Ordering::AcqRel);shared.phase.store(2,Ordering::Release);
        assert_eq!(runtime.send(Command::ResendCode).unwrap(),7);assert!(runtime.send(Command::SubmitCode("000123".into())).is_err());
        assert_eq!(runtime.send(Command::Disconnect).unwrap(),8);
    }
    #[test] fn events_are_bounded_and_keep_only_the_latest_stats() {
        let queue=Arc::new(EventQueue::default());let output=EventOutput(queue.clone());
        for n in 0..500 {emit(&output,1,EventKind::Stats(Stats{bytes_received:n,..Stats::default()}));}
        assert_eq!(queue.rows.lock().unwrap().len(),1);
        for _ in 0..100 {stage(&output,1,"stage");}
        assert_eq!(queue.rows.lock().unwrap().len(),64);
        emit(&output,2,EventKind::Disconnected{logout_confirmed:true});assert_eq!(queue.rows.lock().unwrap().len(),1);
        drop(output);assert!(queue.closed.load(Ordering::Acquire));
    }
    #[test] fn otp_preserves_leading_zero_and_rejects_whitespace() {assert!(valid_code("000000"));for value in ["00000","000000 ","00a000","１２３４５６"]{assert!(!valid_code(value));}}
    #[test] fn validation_rejects_missing_source_without_network() {let options=Options::new("vpn.example.edu","synthetic","synthetic",Ipv4Addr::UNSPECIFIED);assert!(options.validate().is_err());}
    #[test] fn idle_disconnect_is_numbered_and_stop_finishes_without_network() {
        let runtime=Runtime::spawn().unwrap();let operation=runtime.send(Command::Disconnect).unwrap();let end=Instant::now()+Duration::from_secs(2);
        loop {if let Ok(event)=runtime.try_recv(){assert_eq!(event.operation,operation);assert!(matches!(event.kind,EventKind::Disconnected {logout_confirmed:true}));break;}assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(5));}
        assert!(runtime.send(Command::SubmitCode("000123".into())).is_err());runtime.send(Command::Stop).unwrap();
    }
    #[test] fn invalid_connect_reports_error_on_current_operation_without_network() {
        let runtime=Runtime::spawn().unwrap();let operation=runtime.send(Command::Connect(Options::new("vpn.example.edu","", "",Ipv4Addr::LOCALHOST))).unwrap();let end=Instant::now()+Duration::from_secs(2);
        let mut failed=false;
        loop {if let Ok(event)=runtime.try_recv(){assert_eq!(event.operation,operation);match event.kind{EventKind::Failed{cleanup_pending:false,..}=>failed=true,EventKind::Disconnected{logout_confirmed:true}=>{assert!(failed);break;},other=>panic!("unexpected {other:?}")}}assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(5));}
    }
    #[test] fn rejected_target_resolution_ends_with_disconnected_without_network() {
        let runtime=Runtime::spawn().unwrap();let mut options=Options::new("vpn.example.edu","synthetic","synthetic",Ipv4Addr::LOCALHOST);options.target=Some(Ipv4Addr::UNSPECIFIED);
        let operation=runtime.send(Command::Connect(options)).unwrap();let end=Instant::now()+Duration::from_secs(2);let mut failed=false;
        loop{if let Ok(event)=runtime.try_recv(){assert_eq!(event.operation,operation);match event.kind{EventKind::Connecting{..}=>{},EventKind::Failed{cleanup_pending:false,..}=>failed=true,EventKind::Disconnected{logout_confirmed:true}=>{assert!(failed);break;},other=>panic!("unexpected {other:?}")}}assert!(Instant::now()<end);std::thread::sleep(Duration::from_millis(5));}
    }
    #[test] fn retained_logout_failure_always_has_an_explicit_terminal_event() {
        let queue=Arc::new(EventQueue::default());let output=EventOutput(queue.clone());terminal_failure(&output,4,"cleanup required",false);
        let rows=queue.rows.lock().unwrap();assert_eq!(rows.len(),2);assert!(matches!(rows[0].kind,EventKind::Failed{cleanup_pending:true,..}));assert!(matches!(rows[1].kind,EventKind::Disconnected{logout_confirmed:false}));
    }
}
