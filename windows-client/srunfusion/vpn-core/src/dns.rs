//! Bounded A resolver on the existing authenticated IPv4 tunnel, never OS DNS.
use smoltcp::{iface::{SocketHandle,SocketSet},socket::udp,wire::IpAddress};
use std::{collections::VecDeque,io,net::Ipv4Addr,time::{Duration,Instant}};

const MAX_PENDING:usize=16;
const MAX_CACHE:usize=64;
struct Query {id:u16,host:String,bytes:Vec<u8>,started:Instant,sent:Option<Instant>,attempt:usize}
struct Cached {host:String,result:Result<Ipv4Addr,()>,expires:Instant}
pub(crate) struct Resolver {handle:SocketHandle,servers:Vec<Ipv4Addr>,pending:Vec<Query>,cache:VecDeque<Cached>,next_id:u16}
impl Resolver {
    pub fn new(sockets:&mut SocketSet<'static>,address:Ipv4Addr,servers:&[Ipv4Addr],port:u16)->io::Result<Self>{
        let packet_buffer=||udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY;8],vec![0;4096]);
        let mut socket=udp::Socket::new(packet_buffer(),packet_buffer());
        socket.bind((IpAddress::Ipv4(address),port)).map_err(io::Error::other)?;
        Ok(Self{handle:sockets.add(socket),servers:servers.iter().copied().take(2).collect(),pending:Vec::new(),cache:VecDeque::new(),next_id:port})
    }
    pub fn resolve(&mut self,host:&str,now:Instant)->Result<Option<Ipv4Addr>,()>{
        self.cache.retain(|entry|entry.expires>now);
        if let Some(entry)=self.cache.iter().find(|entry|entry.host==host){return entry.result.map(Some);}
        if self.pending.iter().any(|query|query.host==host){return Ok(None);}
        if self.servers.is_empty()||self.pending.len()>=MAX_PENDING{return Err(());}
        self.next_id=self.next_id.wrapping_add(1);
        while self.pending.iter().any(|query|query.id==self.next_id){self.next_id=self.next_id.wrapping_add(1);}
        let bytes=question(host,self.next_id).ok_or(())?;
        self.pending.push(Query{id:self.next_id,host:host.into(),bytes,started:now,sent:None,attempt:0});Ok(None)
    }
    fn remember(&mut self,host:String,result:Result<Ipv4Addr,()>,ttl:u32,now:Instant){
        if self.cache.len()>=MAX_CACHE{self.cache.pop_front();}
        self.cache.push_back(Cached{host,result,expires:now+Duration::from_secs(ttl.clamp(1,300)as u64)});
    }
    pub fn poll(&mut self,sockets:&mut SocketSet<'static>,now:Instant){
        let socket=sockets.get_mut::<udp::Socket>(self.handle);
        for _ in 0..8 {
            let mut bytes=[0u8;512];
            let Ok((count,meta))=socket.recv_slice(&mut bytes)else{break;};
            if meta.endpoint.port!=53||!self.servers.iter().any(|server|meta.endpoint.addr==IpAddress::Ipv4(*server))||count<12{continue;}
            let id=u16::from_be_bytes([bytes[0],bytes[1]]);
            let Some(index)=self.pending.iter().position(|query|query.id==id)else{continue;};
            let query=&self.pending[index];
            if query.sent.is_none()||meta.endpoint.addr!=IpAddress::Ipv4(self.servers[query.attempt.min(self.servers.len()-1)]){continue;}
            if let Some((result,ttl))=answer(&bytes[..count],id,&query.host){let query=self.pending.remove(index);self.remember(query.host,result,ttl,now);}
        }
        let mut expired=Vec::new();
        for (index,query) in self.pending.iter_mut().enumerate(){
            if now.duration_since(query.started)>=Duration::from_secs(4){expired.push(index);continue;}
            if query.sent.is_some_and(|sent|now.duration_since(sent)>=Duration::from_secs(1)) {query.attempt=(query.attempt+1)%self.servers.len();query.sent=None;}
            if query.sent.is_none()&&socket.can_send()&&socket.send_slice(&query.bytes,(IpAddress::Ipv4(self.servers[query.attempt]),53)).is_ok(){query.sent=Some(now);}
        }
        for index in expired.into_iter().rev(){let query=self.pending.remove(index);self.remember(query.host,Err(()),5,now);}
    }
}
fn question(host:&str,id:u16)->Option<Vec<u8>>{
    if crate::policy::canonical_domain(host).as_deref()!=Some(host)||host.contains('*'){return None;}
    let mut out=vec![0;12];out[..2].copy_from_slice(&id.to_be_bytes());out[2]=1;out[5]=1;
    for label in host.split('.') {if label.is_empty()||label.len()>63{return None;}out.push(label.len()as u8);out.extend_from_slice(label.as_bytes());}
    out.extend_from_slice(&[0,0,1,0,1]);Some(out)
}
fn number(bytes:&[u8],at:usize)->Option<u16>{Some(u16::from_be_bytes(bytes.get(at..at+2)?.try_into().ok()?))}
fn name(bytes:&[u8],position:&mut usize)->Option<String>{
    let mut at=*position;let mut jumped=false;let mut labels=Vec::new();let mut length=0;
    for _ in 0..64 {
        let size=*bytes.get(at)?as usize;
        if size&0xc0==0xc0 {let target=(((size&0x3f)<<8)|*bytes.get(at+1)?as usize)as usize;if target>=at{return None;}if !jumped{*position=at+2;jumped=true;}at=target;continue;}
        if size&0xc0!=0{return None;}at+=1;if size==0 {if !jumped{*position=at;}return Some(labels.join("."));}
        let label=bytes.get(at..at+size)?;if !label.iter().all(|value|value.is_ascii_alphanumeric()||*value==b'-'){return None;}
        length+=size+1;if length>254{return None;}labels.push(std::str::from_utf8(label).ok()?.to_ascii_lowercase());at+=size;
    }None
}
fn answer(bytes:&[u8],id:u16,host:&str)->Option<(Result<Ipv4Addr,()>,u32)>{
    if bytes.len()<12||number(bytes,0)?!=id{return None;}
    let flags=number(bytes,2)?;if flags&0xf800!=0x8000||number(bytes,4)?!=1{return None;}
    let mut at=12;if name(bytes,&mut at)?!=host||number(bytes,at)?!=1||number(bytes,at+2)?!=1{return None;}at+=4;
    if flags&0x0200!=0||flags&15!=0{return Some((Err(()),5));}
    let count=number(bytes,6)?as usize;if count>64{return None;}
    let mut addresses=Vec::new();let mut aliases=Vec::new();
    for _ in 0..count {
        let owner=name(bytes,&mut at)?;let kind=number(bytes,at)?;let class=number(bytes,at+2)?;
        let ttl=u32::from_be_bytes(bytes.get(at+4..at+8)?.try_into().ok()?);let size=number(bytes,at+8)?as usize;at+=10;
        let data=bytes.get(at..at+size)?;
        if class==1&&kind==1&&size==4 {addresses.push((owner,Ipv4Addr::new(data[0],data[1],data[2],data[3]),ttl));}
        else if class==1&&kind==5 {let mut end=at;let alias=name(bytes,&mut end)?;if end>at+size{return None;}aliases.push((owner,alias,ttl));}
        at+=size;
    }
    let mut current=host;let mut ttl=300;
    for _ in 0..8 {
        if let Some((_,address,expires))=addresses.iter().find(|(owner,address,_)|owner==current&&!address.is_unspecified()&&!address.is_multicast()&&!address.is_broadcast()) {return Some((Ok(*address),ttl.min(*expires)));}
        let Some((_,alias,expires))=aliases.iter().find(|(owner,_,_)|owner==current)else{return Some((Err(()),5));};current=alias;ttl=ttl.min(*expires);
    }Some((Err(()),5))
}

#[cfg(test)] mod tests {
    use super::*;
    fn response(host:&str,id:u16,address:[u8;4])->Vec<u8>{let mut out=question(host,id).unwrap();out[2]=0x81;out[3]=0x80;out[7]=1;out.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,60,0,4]);out.extend_from_slice(&address);out}
    #[test]fn validates_question_id_owner_and_compressed_names(){let bytes=response("portal.example.edu",42,[10,2,3,4]);assert_eq!(answer(&bytes,42,"portal.example.edu"),Some((Ok(Ipv4Addr::new(10,2,3,4)),60)));assert!(answer(&bytes,43,"portal.example.edu").is_none());assert!(answer(&bytes,42,"other.example.edu").is_none());let mut bad=bytes.clone();let at=question("portal.example.edu",42).unwrap().len();bad[at+1]=at as u8;assert!(answer(&bad,42,"portal.example.edu").is_none());}
    #[test]fn truncation_and_negative_answers_never_return_an_address(){let mut bytes=response("portal.example.edu",42,[10,2,3,4]);bytes[2]|=2;assert_eq!(answer(&bytes,42,"portal.example.edu"),Some((Err(()),5)));bytes[2]&=!2;bytes[3]|=3;assert_eq!(answer(&bytes,42,"portal.example.edu"),Some((Err(()),5)));assert!(question("*.example.edu",42).is_none());}
    #[test]fn follows_only_the_requested_cname_chain_and_uses_its_shortest_ttl(){let mut bytes=question("portal.example.edu",42).unwrap();bytes[2]=0x81;bytes[3]=0x80;bytes[7]=2;bytes.extend_from_slice(&[0xc0,0x0c,0,5,0,1,0,0,0,20,0,8]);let alias_at=bytes.len();bytes.extend_from_slice(&[5,b'l',b'o',b'g',b'i',b'n',0xc0,19]);bytes.extend_from_slice(&[0xc0,alias_at as u8,0,1,0,1,0,0,0,60,0,4,10,2,3,4]);assert_eq!(answer(&bytes,42,"portal.example.edu"),Some((Ok(Ipv4Addr::new(10,2,3,4)),20)));let mut unrelated=question("portal.example.edu",42).unwrap();unrelated[2]=0x81;unrelated[3]=0x80;unrelated[7]=1;unrelated.extend_from_slice(&[5,b'l',b'o',b'g',b'i',b'n',0xc0,19,0,1,0,1,0,0,0,60,0,4,10,9,9,9]);assert_eq!(answer(&unrelated,42,"portal.example.edu"),Some((Err(()),5)));}
    #[test]fn requests_and_cache_are_bounded_and_timeout_without_os_dns(){let mut sockets=SocketSet::new(vec![]);let mut resolver=Resolver::new(&mut sockets,Ipv4Addr::new(192,0,2,1),&[Ipv4Addr::new(10,1,1,1)],53000).unwrap();let now=Instant::now();for n in 0..16{assert_eq!(resolver.resolve(&format!("host{n}.example.edu"),now),Ok(None));}assert!(resolver.resolve("overflow.example.edu",now).is_err());resolver.poll(&mut sockets,now+Duration::from_secs(5));assert!(resolver.pending.is_empty());for n in 0..80{resolver.remember(format!("host{n}.example.edu"),Ok(Ipv4Addr::LOCALHOST),300,now);}assert_eq!(resolver.cache.len(),64);}
}
