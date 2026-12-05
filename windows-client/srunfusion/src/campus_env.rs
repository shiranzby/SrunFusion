//! Topology-triggered intranet discovery. No internet checks or session ownership.
use std::{net::IpAddr,sync::{Mutex,OnceLock,mpsc},time::Instant};
#[derive(Clone,Debug)]
pub struct Snapshot{pub key:String,pub status:crate::connectivity::Status,pub source:Option<IpAddr>,pub checked:Option<Instant>,pub checking:bool}
impl Default for Snapshot{fn default()->Self{Self{key:String::new(),status:crate::connectivity::Status::Unconfirmed,source:None,checked:None,checking:false}}}
impl Snapshot{
    pub fn direct(&self)->bool{!self.checking&&self.status==crate::connectivity::Status::Reachable&&self.source.is_some_and(|source|!source.is_unspecified()&&!source.is_loopback())&&self.checked.is_some_and(|at|at.elapsed().as_secs()<600)}
    pub fn should_wait_for_vpn(&self)->bool{self.checking&&self.checked.is_none()}
}
pub fn snapshot()->&'static Mutex<Snapshot>{static VALUE:OnceLock<Mutex<Snapshot>>=OnceLock::new();VALUE.get_or_init(||Mutex::new(Snapshot::default()))}
pub fn network_key(adapters:&[crate::netstat::Adapter])->String{
    let mut entries=adapters.iter().map(|a|format!("{}:{}:{}",a.guid,a.ipv4,a.ssid.as_deref().unwrap_or(""))).collect::<Vec<_>>();entries.sort_unstable();entries.join("|")
}
pub fn discover()->(crate::connectivity::Status,Option<IpAddr>){
    // Direct HTTP bypasses PAC; PPPoE/RAS and an upstream router are both valid.
    // This proves resource reachability, never ownership of an authenticated account.
    crate::connectivity::direct_campus()
}
#[derive(Default)]
pub struct Detector{key:String,pending:Option<mpsc::Receiver<Snapshot>>}
impl Detector{pub fn poll(&mut self,key:String){
    if self.key!=key{self.key=key.clone();*snapshot().lock().unwrap()=Snapshot{key:key.clone(),checking:!key.is_empty(),..Default::default()};}
    if let Some(receive)=&self.pending{match receive.try_recv(){Ok(result)=>{self.pending=None;if result.key==self.key{let mut current=snapshot().lock().unwrap();if current.checked<=result.checked{*current=result;}}},Err(mpsc::TryRecvError::Disconnected)=>{self.pending=None;},_=>{}}}
    let current=snapshot().lock().unwrap().clone();
    if !key.is_empty()&&(current.checked.is_none()||current.checked.is_some_and(|at|at.elapsed().as_secs()>=300))&&self.pending.is_none(){
        let(send,receive)=mpsc::sync_channel(1);let owned=key.clone();
        match std::thread::Builder::new().name("campus-environment".into()).spawn(move||{let(status,source)=discover();let _=send.send(Snapshot{key:owned,status,source,checked:Some(Instant::now()),checking:false});}){
            Ok(_)=>self.pending=Some(receive),Err(error)=>{*snapshot().lock().unwrap()=Snapshot{key,status:crate::connectivity::Status::Failed(error.to_string()),checked:Some(Instant::now()),..Default::default()};}
        }
    }
}}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn unspecified_or_loopback_sources_never_confirm_the_environment(){
        for ip in ["0.0.0.0","::","127.0.0.1","::1"]{let s=Snapshot{status:crate::connectivity::Status::Reachable,source:Some(ip.parse().unwrap()),checked:Some(Instant::now()),..Default::default()};assert!(!s.direct());}
    }
    #[test]fn private_addresses_ipv6_or_http_responses_alone_never_confirm_campus(){
        let mut s=Snapshot{key:"router".into(),source:Some("192.168.6.2".parse().unwrap()),checked:Some(Instant::now()),..Default::default()};assert!(!s.direct());s.status=crate::connectivity::Status::Restricted;assert!(!s.direct());s.status=crate::connectivity::Status::Reachable;assert!(s.direct());s.checking=true;assert!(!s.direct());s.checked=None;assert!(s.should_wait_for_vpn());s.checking=false;assert!(!s.should_wait_for_vpn());s.checked=Some(Instant::now()-std::time::Duration::from_secs(601));assert!(!s.direct());
    }
}
