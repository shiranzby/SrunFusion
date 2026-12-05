//! UI-owned coordinator. Blocking proxy transactions run on one temporary worker.
use crate::proxy_lease::{self,Lease,LeaseSnapshot};
use srun_vpn_core::runtime::{Command,Event,EventKind,Options,Runtime};
use std::sync::mpsc::{self,Receiver,SyncSender};
use crate::vpn_isolation::{self,Guard,Plan};

enum Reply {
    Prepared(Result<(Options,LeaseSnapshot,Plan),String>),
    Applied(Result<Lease,String>),
    Restored {lease:Option<Lease>,released:bool,result:Result<(),String>},
    Isolation {guard:Option<Guard>,result:Result<bool,String>},
}
pub struct Client {
    core:Runtime,operation:u64,send:SyncSender<Reply>,receive:Receiver<Reply>,
    working:bool,preparing:bool,core_running:bool,want_off:bool,
    snapshot:Option<LeaseSnapshot>,lease:Option<Lease>,journal_pending:bool,
    logout_confirmed:bool,error:Option<String>,connected:Option<EventKind>,
    terminal:bool,events:Vec<EventKind>,
    isolation:Option<Guard>,isolation_plan:Option<Plan>,desired_isolation:bool,online:bool,
    mode_result:Option<Result<bool,String>>,confirmed_isolation:bool,
}
impl Client {
    pub fn spawn()->std::io::Result<Self> {
        let(send,receive)=mpsc::sync_channel(1);
        Ok(Self{core:Runtime::spawn()?,operation:0,send,receive,working:false,preparing:false,
            core_running:false,want_off:false,snapshot:None,lease:None,journal_pending:false,
            logout_confirmed:true,error:None,connected:None,terminal:false,events:Vec::new(),
            isolation:None,isolation_plan:None,desired_isolation:false,online:false,mode_result:None,confirmed_isolation:false})
    }
    pub fn active(&self)->bool {self.working||self.core_running||self.lease.is_some()||self.isolation.is_some()||self.journal_pending||!self.logout_confirmed}
    pub fn needs_local_cleanup(&self)->bool {self.working||self.core_running||self.lease.is_some()||self.isolation.is_some()||self.journal_pending}
    pub fn logout_confirmed(&self)->bool {self.logout_confirmed&&!self.core_running}
    pub fn operation(&self)->u64{self.operation}
    pub fn connect(&mut self,options:Options,preserve:bool)->Result<(),String>{self.connect_with_mode(options,preserve,false)}
    pub fn internet_only(&self)->bool{self.confirmed_isolation}
    pub fn take_mode_result(&mut self)->Option<Result<bool,String>>{self.mode_result.take()}
    pub fn connect_with_mode(&mut self,mut options:Options,preserve:bool,only_campus:bool)->Result<(),String> {
        if self.active(){return Err("请先完成当前 VPN 连接或网络清理".into());}
        self.want_off=false;self.error=None;self.terminal=false;self.connected=None;self.online=false;
        self.desired_isolation=only_campus;self.mode_result=None;
        let send=self.send.clone();
        std::thread::Builder::new().name("vpn-network-prepare".into()).spawn(move||{
            let result=(||{if only_campus{vpn_isolation::check_permission()?;}let plan=Plan::endpoint(&options.host,options.target)?;
                options.target=Some(plan.target);proxy_lease::recover()?;let(fallback,snapshot)=proxy_lease::prepare(preserve)?;
                options.fallback_policy=fallback;Ok((options,snapshot,plan))})();
            let _=send.send(Reply::Prepared(result));
        }).map_err(|e|format!("无法准备 VPN 网络任务：{e}"))?;
        self.working=true;self.preparing=true;
        self.events.push(EventKind::Connecting{stage:"正在准备当前网络与分流规则".into()});Ok(())
    }
    pub fn set_internet_only(&mut self,only_campus:bool)->Result<(),String>{
        if self.working||self.want_off||!self.online{return Err("请等待 VPN 已连接后再切换互联网模式".into());}
        self.mode_result=None;if only_campus==self.internet_only(){self.mode_result=Some(Ok(only_campus));return Ok(());}
        self.change_isolation(only_campus)
    }
    fn change_isolation(&mut self,enable:bool)->Result<(),String>{
        let target=if enable{Some(self.isolation_plan.clone().ok_or("VPN 隔离计划缺失，请重新连接")?.target)}else{None};
        let slot=std::sync::Arc::new(std::sync::Mutex::new(self.isolation.take()));let owned=slot.clone();let send=self.send.clone();
        let worker=std::thread::Builder::new().name("vpn-internet-mode".into()).spawn(move||{
            let mut guard=owned.lock().unwrap().take();
            let result=if enable{Plan::prepare("",target).and_then(|current|Guard::apply(&current)).map(|value|{guard=Some(value);true})}
                else{match guard.as_mut().map(Guard::close).transpose(){Ok(_)=>{guard=None;Ok(false)},Err(error)=>Err(error)}};
            let _=send.send(Reply::Isolation{guard,result});
        });
        if let Err(error)=worker{self.isolation=slot.lock().unwrap().take();return Err(format!("无法启动互联网模式切换：{error}"));}
        self.working=true;Ok(())
    }
    pub fn command(&mut self,command:Command)->Result<(),String> {
        self.core.send(command).map(|operation|self.operation=operation)
    }
    pub fn disconnect(&mut self)->Result<(),String> {
        self.want_off=true;self.error=None;self.connected=None;
        if !self.working {self.advance_cleanup()?;}
        Ok(())
    }
    fn advance_cleanup(&mut self)->Result<(),String> {
        if self.working{return Ok(());}
        if self.isolation.is_some(){self.change_isolation(false)?;}
        else if self.lease.is_some()||self.journal_pending {
            let lease=self.lease.take();let send=self.send.clone();
            // Keep the lease in a shared slot until the worker is successfully started.
            let slot=std::sync::Arc::new(std::sync::Mutex::new(lease));let owned=slot.clone();
            let task=std::thread::Builder::new().name("vpn-network-restore".into()).spawn(move||{
                let mut lease=owned.lock().unwrap().take();
                let result=if let Some(value)=lease.as_mut(){value.restore()}else{proxy_lease::recover_current().map(|_|())};
                let released=lease.as_ref().map_or(result.is_ok(),|value|value.is_restored());
                let _=send.send(Reply::Restored{lease,released,result});
            });
            if let Err(error)=task{self.lease=slot.lock().unwrap().take();return Err(format!("无法启动网络恢复任务：{error}"));}
            self.working=true;
            self.events.push(EventKind::Connecting{stage:"正在恢复原来的代理设置".into()});
        } else if self.core_running||!self.logout_confirmed {
            self.operation=self.core.send(Command::Disconnect)?;
            self.core_running=true;self.terminal=false;
        } else {self.finish();}
        Ok(())
    }
    fn finish(&mut self) {
        self.snapshot=None;self.connected=None;self.terminal=false;self.isolation_plan=None;self.online=false;
        let failed=self.error.is_some();
        if let Some(message)=self.error.take(){self.events.push(EventKind::Failed{message,cleanup_pending:!self.logout_confirmed});}
        if !self.logout_confirmed {self.events.push(EventKind::Failed{message:"本机网络已恢复，学校尚未确认注销，请重试断开".into(),cleanup_pending:true});}
        else if !failed{self.events.push(EventKind::Disconnected{logout_confirmed:true});}
    }
    fn reply(&mut self,reply:Reply) {
        self.working=false;
        match reply {
            Reply::Prepared(result)=>{
                self.preparing=false;
                if self.want_off{self.finish();return;}
                match result {
                    Ok((options,snapshot,plan))=>match self.core.send(Command::Connect(options)){
                        Ok(operation)=>{self.operation=operation;self.snapshot=Some(snapshot);self.isolation_plan=Some(plan);self.core_running=true;},
                        Err(message)=>self.events.push(EventKind::Failed{message,cleanup_pending:false}),
                    },
                    Err(message)=>self.events.push(EventKind::Failed{message,cleanup_pending:false}),
                }
            }
            Reply::Applied(result)=>{
                match result {
                    Ok(lease)=>{self.lease=Some(lease);self.journal_pending=false;
                        if !self.want_off&&!self.terminal{
                            if self.desired_isolation{if let Err(message)=self.change_isolation(true){self.error=Some(message);self.want_off=true;}else{return;}}
                            else if let Some(event)=self.connected.take(){self.online=true;self.events.push(event);return;}
                        }
                    },
                    Err(message)=>{self.error=Some(format!("校园分流未能应用：{message}"));self.journal_pending=true;self.want_off=true;},
                }
                if let Err(message)=self.advance_cleanup(){self.events.push(EventKind::Failed{message,cleanup_pending:true});}
            }
            Reply::Restored{lease,released,result}=>{
                if released {
                    self.lease=None;self.journal_pending=false;
                    if let Err(message)=result{self.error.get_or_insert(message);}
                    if let Err(message)=self.advance_cleanup(){self.events.push(EventKind::Failed{message,cleanup_pending:true});}
                } else {
                    self.lease=lease;self.journal_pending=true;
                    self.events.push(EventKind::Failed{message:result.err().unwrap_or_else(||"网络仍待恢复，请重试断开".into()),cleanup_pending:true});
                }
            }
            Reply::Isolation{guard,result}=>{
                self.isolation=guard;
                self.confirmed_isolation=self.isolation.is_some();let failed=result.is_err();
                if self.want_off||self.terminal{
                    if failed&&self.isolation.is_some(){self.events.push(EventKind::Failed{message:result.unwrap_err(),cleanup_pending:true});return;}
                    if let Err(message)=self.advance_cleanup(){self.events.push(EventKind::Failed{message,cleanup_pending:true});}return;
                }
                self.mode_result=Some(result.clone());
                if self.connected.is_some(){
                    if let Err(message)=result{self.error=Some(format!("整机校园隔离未能应用：{message}"));self.want_off=true;if let Err(cleanup_err)=self.advance_cleanup(){self.events.push(EventKind::Failed{message:cleanup_err,cleanup_pending:true});}}
                    else if let Some(event)=self.connected.take(){self.online=true;self.events.push(event);}
                }
            }
        }
    }
    fn core_event(&mut self,event:Event) {
        if event.operation!=self.operation{return;}
        match event.kind {
            connected@EventKind::Connected{..}=>{
                let EventKind::Connected{ref pac_url,..}=connected else{unreachable!()};
                if self.want_off{let _=self.advance_cleanup();return;}
                let Some(snapshot)=self.snapshot.clone()else{
                    self.error=Some("分流设置快照缺失，连接已取消".into());self.want_off=true;
                    if let Err(message)=self.advance_cleanup(){self.events.push(EventKind::Failed{message,cleanup_pending:true});}return;
                };
                let url=pac_url.clone();let send=self.send.clone();
                match std::thread::Builder::new().name("vpn-network-apply".into()).spawn(move||{let _=send.send(Reply::Applied(proxy_lease::apply(&url,&snapshot)));}){
                    Ok(_)=>{self.connected=Some(connected);self.working=true;self.events.push(EventKind::Connecting{stage:"隧道已建立，正在应用校园分流".into()});},
                    Err(error)=>{self.error=Some(format!("无法启动分流应用任务：{error}"));self.want_off=true;if let Err(cleanup_err)=self.advance_cleanup(){self.events.push(EventKind::Failed{message:cleanup_err,cleanup_pending:true});}},
                }
            }
            EventKind::Disconnected{logout_confirmed}=>{
                self.core_running=false;self.logout_confirmed=logout_confirmed;self.terminal=true;self.online=false;
                if !self.working {
                    if self.lease.is_some()||self.isolation.is_some()||self.journal_pending{if let Err(message)=self.advance_cleanup(){self.events.push(EventKind::Failed{message,cleanup_pending:true});}}
                    else{self.finish();}
                }
            }
            EventKind::Failed{message,cleanup_pending}=>{
                if !self.want_off{self.error=Some(message.clone());self.events.push(EventKind::Failed{message,cleanup_pending});}
            }
            waiting@EventKind::WaitingCode{..}=>{self.error=None;if !self.want_off{self.events.push(waiting);}},
            stats@EventKind::Stats(_)=>{if !self.want_off&&self.lease.is_some(){self.events.push(stats);}},
            stage@EventKind::Connecting{..}=>{if !self.want_off{self.events.push(stage);}},
        }
    }
    pub fn poll(&mut self)->Vec<EventKind> {
        while let Ok(reply)=self.receive.try_recv(){self.reply(reply);}
        while let Ok(event)=self.core.try_recv(){self.core_event(event);}
        std::mem::take(&mut self.events)
    }
}

#[cfg(test)] mod tests {
    use super::*;
    fn connected_event()->EventKind{EventKind::Connected{virtual_ip:"10.0.0.2".parse().unwrap(),proxy_address:"127.0.0.1:18082".parse().unwrap(),pac_url:"http://127.0.0.1:18083/proxy.pac".into(),policy_limited:false}}
    #[test]fn connected_is_published_only_after_requested_isolation_is_confirmed(){
        let mut client=Client::spawn().unwrap();client.working=true;client.core_running=true;client.connected=Some(connected_event());client.desired_isolation=true;
        assert!(client.poll().is_empty());assert!(!client.internet_only());
        client.reply(Reply::Isolation{guard:Some(Guard::simulated()),result:Ok(true)});
        assert!(client.online&&client.internet_only());assert!(matches!(client.take_mode_result(),Some(Ok(true))));
        assert!(client.poll().iter().any(|e|matches!(e,EventKind::Connected{..})));
    }
    #[test]fn failed_live_mode_change_preserves_the_current_connection_and_confirmed_mode(){
        let mut client=Client::spawn().unwrap();client.online=true;client.core_running=true;client.working=true;client.confirmed_isolation=true;
        client.reply(Reply::Isolation{guard:Some(Guard::simulated()),result:Err("synthetic close failure".into())});
        assert!(client.online&&client.internet_only()&&client.needs_local_cleanup());assert!(client.poll().is_empty());
        assert!(matches!(client.take_mode_result(),Some(Err(_))));
    }
    #[test]fn mode_change_rejects_a_waiting_code_session_or_missing_plan_without_mutating_mode(){
        let mut client=Client::spawn().unwrap();client.core_running=true;
        assert!(client.set_internet_only(true).is_err());client.online=true;
        assert!(client.set_internet_only(true).is_err());assert!(!client.internet_only()&&!client.working);
    }
    #[test]fn late_isolation_after_cancel_is_released_before_finishing_and_cannot_reconnect(){
        let mut client=Client::spawn().unwrap();client.want_off=true;client.working=true;client.terminal=true;
        client.isolation_plan=Some(Plan::endpoint("unused.invalid",Some("203.0.113.7".parse().unwrap())).unwrap());
        client.reply(Reply::Isolation{guard:Some(Guard::simulated()),result:Ok(true)});
        assert!(client.working&&client.needs_local_cleanup());
        let end=std::time::Instant::now()+std::time::Duration::from_secs(2);let mut events=Vec::new();
        while client.active()&&std::time::Instant::now()<end{events.extend(client.poll());std::thread::sleep(std::time::Duration::from_millis(1));}
        assert!(!client.active()&&!client.internet_only());assert!(client.take_mode_result().is_none());
        assert!(!events.iter().any(|e|matches!(e,EventKind::Connected{..})));
    }
    #[test]fn failed_initial_isolation_unwinds_instead_of_publishing_connected(){
        let mut client=Client::spawn().unwrap();client.working=true;client.connected=Some(connected_event());
        client.reply(Reply::Isolation{guard:None,result:Err("synthetic access denied".into())});
        assert!(!client.online&&!client.internet_only());assert!(client.want_off);assert!(!client.poll().iter().any(|e|matches!(e,EventKind::Connected{..})));
    }
    #[test]fn late_events_cannot_revive_an_old_connection(){let mut client=Client::spawn().unwrap();client.operation=2;client.core_event(Event{operation:1,kind:EventKind::Disconnected{logout_confirmed:false}});assert!(!client.active());assert!(client.poll().is_empty());}
    #[test]fn remote_logout_failure_alone_cannot_hold_a_restored_local_process_open(){let mut client=Client::spawn().unwrap();client.operation=7;client.core_event(Event{operation:7,kind:EventKind::Disconnected{logout_confirmed:false}});assert!(client.active());assert!(!client.needs_local_cleanup());client.journal_pending=true;assert!(client.needs_local_cleanup());}
    #[test]fn cancellation_waits_for_read_only_preparation_without_connecting(){let mut client=Client::spawn().unwrap();client.working=true;client.preparing=true;client.disconnect().unwrap();assert!(client.active());client.reply(Reply::Prepared(Err("unused synthetic failure".into())));assert!(!client.active());assert!(matches!(client.poll().last(),Some(EventKind::Disconnected{logout_confirmed:true})));}
    #[test]fn failed_restore_keeps_the_process_and_retry_while_terminal_is_deferred(){let mut client=Client::spawn().unwrap();client.operation=1;client.working=true;client.core_running=true;client.journal_pending=true;client.core_event(Event{operation:1,kind:EventKind::Disconnected{logout_confirmed:true}});assert!(client.active());assert!(client.poll().is_empty());client.reply(Reply::Restored{lease:None,released:false,result:Err("synthetic restore failure".into())});assert!(client.active());assert!(matches!(client.poll().last(),Some(EventKind::Failed{cleanup_pending:true,..})));}
    #[test]fn unconfirmed_school_logout_never_becomes_offline_success(){let mut client=Client::spawn().unwrap();client.operation=7;client.core_event(Event{operation:7,kind:EventKind::Disconnected{logout_confirmed:false}});assert!(client.active());assert!(client.poll().iter().all(|event|!matches!(event,EventKind::Disconnected{logout_confirmed:true})));}
    #[test]fn a_failed_connection_preserves_the_confirmed_cleanup_result(){let mut client=Client::spawn().unwrap();client.operation=4;client.core_running=true;assert!(!client.logout_confirmed());client.core_event(Event{operation:4,kind:EventKind::Failed{message:"synthetic policy failure".into(),cleanup_pending:false}});client.core_event(Event{operation:4,kind:EventKind::Disconnected{logout_confirmed:true}});assert!(!client.active());assert!(client.logout_confirmed());assert!(client.poll().iter().any(|event|matches!(event,EventKind::Failed{cleanup_pending:false,..})));}
}
