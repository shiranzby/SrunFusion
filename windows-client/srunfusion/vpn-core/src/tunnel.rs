//! L3 control/RX/TX lifecycle. Product leases are optional; probes retain 10 s.
use crate::{legacy_tls::LegacyTlsStream,net::Cancellation,ControlReply,Request,RequestType};
use std::io::{self,Read,Write};
use std::net::Ipv4Addr;
use std::time::{Duration,Instant};

pub struct Material {pub context32:[u8;32],pub session16:[u8;16],pub eigenvalue:Vec<u8>,pub certificate_pin:[u8;32]}
pub struct L3Tunnel {
    control:LegacyTlsStream, target:Ipv4Addr, source:Ipv4Addr, material:Material,
    cancel:Cancellation, pub reply:ControlReply, close_sent:bool,
    control_buffer:Vec<u8>, last_heartbeat:Instant, last_control_poll:Instant,
}
impl L3Tunnel {
    pub fn connect(target:Ipv4Addr,source:Ipv4Addr,material:Material)->io::Result<Self> {
        let cancel=Cancellation::new();cancel.set_deadline(Some(Instant::now()+Duration::from_secs(10)));
        crate::net::with_cancel(&cancel,||Self::connect_with_cancel(target,source,material,cancel.clone()))
    }
    pub fn connect_with_cancel(target:Ipv4Addr,source:Ipv4Addr,material:Material,cancel:Cancellation)->io::Result<Self> {
        let mut replies=Vec::new();
        for attempt in 0..2 {
            cancel.check()?;
            let tcp=crate::server::connect_bound(target,443,source).map_err(io::Error::other)?;
            let mut control=LegacyTlsStream::connect(tcp,&material.eigenvalue,material.certificate_pin)?;
            control.write_all(&Request {kind:if attempt==0 {RequestType::ControlConnect}else{RequestType::ControlReconnect} as u32,context32:material.context32,session16:material.session16,reserved8:[0;8],lan_ip:u32::MAX}.encode())?;
            let mut bytes=[0;36]; control.read_exact(&mut bytes)?;
            let reply=ControlReply::decode(&bytes).map_err(io::Error::other)?;replies.push(reply.code);
            if reply.code==0 {
                let address=Ipv4Addr::from(reply.virtual_ip);if address.is_unspecified()||address.is_multicast(){return Err(io::Error::other("invalid assigned L3 address"));}
                let now=Instant::now();
                return Ok(Self {control,target,source,material,cancel,reply,close_sent:false,control_buffer:Vec::new(),last_heartbeat:now,last_control_poll:now});
            }
            if reply.code!=3 {break;}
        }
        Err(io::Error::new(io::ErrorKind::PermissionDenied,format!("L3 control response {replies:?}")))
    }
    pub fn deadline(&self)->Instant {self.cancel.deadline().unwrap_or_else(||Instant::now()+Duration::from_secs(365*24*60*60))}
    pub fn tls_version(&self)->String {self.control.negotiated_version()}
    pub fn tls_cipher(&self)->String {self.control.negotiated_cipher()}
    fn request(&self,kind:RequestType,lan_ip:u32)->Request {Request {kind:kind as u32,context32:self.material.context32,session16:self.material.session16,reserved8:[0;8],lan_ip}}
    fn channel(&self,kind:RequestType,expected:u32)->io::Result<LegacyTlsStream> {
        self.cancel.check()?;
        let tcp=crate::server::connect_bound(self.target,443,self.source).map_err(io::Error::other)?;
        let mut stream=LegacyTlsStream::connect(tcp,&self.material.eigenvalue,self.material.certificate_pin)?;
        stream.write_all(&self.request(kind,u32::from_be_bytes(self.reply.virtual_ip)).encode())?;
        let mut bytes=[0;36];stream.read_exact(&mut bytes)?;
        let code=u32::from_le_bytes(bytes[..4].try_into().unwrap());if code!=expected {return Err(io::Error::new(io::ErrorKind::PermissionDenied,format!("L3 data response {code}")));}Ok(stream)
    }
    pub fn data_channels(&self)->io::Result<(LegacyTlsStream,LegacyTlsStream)> {Ok((self.channel(RequestType::TcpReadConnect,1)?,self.channel(RequestType::TcpWriteConnect,2)?))}
    /// Audited Windows control type 3, with a zero generic-command address tail.
    /// This is not the unrelated TIMQ camouflage protocol used by Linux clients.
    pub fn poll_control(&mut self)->io::Result<()> {
        self.cancel.check()?;
        let heartbeat_due=self.last_heartbeat.elapsed()>=Duration::from_secs(30);
        if !heartbeat_due && self.last_control_poll.elapsed()<Duration::from_millis(100) {
            return Ok(());
        }
        self.last_control_poll=Instant::now();
        if heartbeat_due {
            self.control.get_ref().set_write_timeout(Some(Duration::from_millis(250)))?;
            self.control.get_ref().set_read_timeout(Some(Duration::from_millis(250)))?;
            self.control.write_all(&self.request(RequestType::ControlHeartbeat,0).encode())?;self.control.flush()?;self.last_heartbeat=Instant::now();
        }
        self.control.get_ref().set_read_timeout(Some(Duration::from_millis(1)))?;
        let mut bytes=[0;512];
        match self.control.read(&mut bytes) {
            Ok(0)=>return Err(io::Error::new(io::ErrorKind::UnexpectedEof,"VPN control channel closed")),
            Ok(count)=>self.control_buffer.extend_from_slice(&bytes[..count]),
            Err(error) if matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted)=>{},
            Err(error)=>return Err(error),
        }
        while self.control_buffer.len()>=36 {
            let command=u32::from_le_bytes(self.control_buffer[..4].try_into().unwrap());self.control_buffer.drain(..36);
            if let Some(message)=control_failure(command){return Err(io::Error::new(io::ErrorKind::ConnectionAborted,message));}
        }
        Ok(())
    }
    /// Success means local frame write/flush completed, not server ACK.
    pub fn close(&mut self)->io::Result<()> {
        if self.close_sent {return Ok(());}
        self.control.get_ref().set_read_timeout(Some(Duration::from_millis(200)))?;
        self.control.get_ref().set_write_timeout(Some(Duration::from_millis(200)))?;
        self.control.write_all(&self.request(RequestType::ControlClose,0).encode())?;self.control.flush()?;self.close_sent=true;Ok(())
    }
}
fn control_failure(command:u32)->Option<&'static str> {match command {3=>Some("学校 VPN 要求重新连接"),8=>Some("学校 VPN 已关闭当前服务"),14=>Some("当前 VPN 会话已被学校下线"),_=>None}}
impl Drop for L3Tunnel {fn drop(&mut self){let _=self.close();}}
impl crate::tcp_probe::TimedRead for LegacyTlsStream {fn read_timeout(&mut self,value:Duration)->io::Result<()>{self.get_ref().set_read_timeout(Some(value))}}
impl crate::tcp_probe::TimedWrite for LegacyTlsStream {fn write_timeout(&mut self,value:Duration)->io::Result<()>{self.get_ref().set_write_timeout(Some(value))}}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn audited_control_rejections_are_distinct_from_heartbeat() {assert!(control_failure(3).is_some());assert!(control_failure(8).is_some());assert!(control_failure(14).is_some());assert!(control_failure(15).is_none());assert!(control_failure(99).is_none());}
}

