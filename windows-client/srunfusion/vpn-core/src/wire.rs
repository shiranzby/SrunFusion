//! TLS transport payload bytes, grouped by the actual local IPv4 address.
//! IP/TCP headers and retransmissions are outside this measurement.
use std::{io::{self,Read,Write},net::{IpAddr,Ipv4Addr,TcpStream},sync::{Arc,Mutex,OnceLock}};

#[derive(Default,Debug)]
struct Counter(Mutex<(u64,u64)>);
type Registry=Vec<(Ipv4Addr,Arc<Counter>)>;
fn registry()->&'static Mutex<Registry>{static VALUE:OnceLock<Mutex<Registry>>=OnceLock::new();VALUE.get_or_init(||Mutex::new(Vec::new()))}
fn counter(source:Ipv4Addr)->Option<Arc<Counter>>{
    let mut rows=registry().lock().unwrap();
    if let Some((_,counter))=rows.iter().find(|(ip,_)|*ip==source){return Some(counter.clone());}
    if rows.len()>=8{return None;}
    let value=Arc::new(Counter::default());rows.push((source,value.clone()));Some(value)
}
pub fn totals(source:Ipv4Addr)->Option<(u64,u64)>{
    let rows=registry().lock().unwrap();
    rows.iter().find(|(ip,_)|*ip==source).map(|(_,value)|*value.0.lock().unwrap()).or_else(||(rows.len()<8).then_some((0,0)))
}
#[derive(Debug)]
pub(crate) struct MeasuredStream {socket:TcpStream,counter:Option<Arc<Counter>>}
impl MeasuredStream {pub fn new(socket:TcpStream)->Self{
    let source=socket.local_addr().ok().and_then(|address|if let IpAddr::V4(ip)=address.ip(){Some(ip)}else{None});
    Self{socket,counter:source.and_then(counter)}
}}
impl std::ops::Deref for MeasuredStream{type Target=TcpStream;fn deref(&self)->&TcpStream{&self.socket}}
impl Read for MeasuredStream{fn read(&mut self,data:&mut[u8])->io::Result<usize>{
    let count=self.socket.read(data)?;if let Some(value)=&self.counter{let mut totals=value.0.lock().unwrap();totals.0=totals.0.saturating_add(count as u64);}Ok(count)
}}
impl Write for MeasuredStream{
    fn write(&mut self,data:&[u8])->io::Result<usize>{let count=self.socket.write(data)?;if let Some(value)=&self.counter{let mut totals=value.0.lock().unwrap();totals.1=totals.1.saturating_add(count as u64);}Ok(count)}
    fn flush(&mut self)->io::Result<()>{self.socket.flush()}
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn transport_counts_returned_bytes_and_retains_totals_after_close(){
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();
        let worker=std::thread::spawn(move||{let(mut peer,_)=listener.accept().unwrap();let mut request=[0;7];peer.read_exact(&mut request).unwrap();assert_eq!(&request,b"request");peer.write_all(b"reply").unwrap();});
        let count=Arc::new(Counter::default());let mut stream=MeasuredStream{socket:TcpStream::connect(address).unwrap(),counter:Some(count.clone())};
        stream.write_all(b"request").unwrap();let mut reply=[0;5];stream.read_exact(&mut reply).unwrap();assert_eq!(&reply,b"reply");drop(stream);worker.join().unwrap();assert_eq!(*count.0.lock().unwrap(),(5,7));
    }
}
