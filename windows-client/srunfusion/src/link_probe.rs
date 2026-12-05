//! 只读外网健康探测：每个请求同时固定源 IPv4 与发送接口，不回退到默认出口。
use std::io::{Read,Write};
use std::net::{Ipv4Addr,SocketAddrV4,TcpStream,ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool,Ordering};
use std::time::{Duration,Instant};
use socket2::{Domain,Protocol,Socket,Type};

const HOST: &str="www.msftconnecttest.com";
const PATH: &str="/connecttest.txt";
const MARKER: &[u8]=b"Microsoft Connect Test";
const IO_TIMEOUT: Duration=Duration::from_secs(2);
const TOTAL_TIMEOUT: Duration=Duration::from_secs(4);
const MAX_RESPONSE: usize=8192;
static DNS_BUSY: AtomicBool=AtomicBool::new(false);

pub fn internet(source: &str, if_index: u32) -> Result<bool,String> {
    if cfg!(test) || std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止访问实际外网探测地址".into());
    }
    let source=source.parse::<Ipv4Addr>().map_err(|_|"外网探测源 IPv4 无效".to_string())?;
    validate_source(source,if_index)?;
    let deadline=Instant::now()+TOTAL_TIMEOUT;
    // DNS 只选择目的地址，成功解析不代表指定线路联网。最多一个未完成的解析线程。
    if DNS_BUSY.swap(true,Ordering::AcqRel) {return Err("外网探测域名解析仍在进行".into());}
    let (send,recv)=std::sync::mpsc::sync_channel(1);
    let spawned=std::thread::Builder::new().name("srun-probe-dns".into()).spawn(move||{
        let result=(HOST,80).to_socket_addrs().map_err(|e|format!("外网探测域名解析失败：{}",e))
            .and_then(|mut rows|rows.find_map(|v|if let std::net::SocketAddr::V4(ip)=v {Some(ip)}else{None})
                .ok_or_else(||"外网探测地址没有 IPv4".to_string()));
        DNS_BUSY.store(false,Ordering::Release);
        let _=send.send(result);
    });
    if let Err(e)=spawned {
        DNS_BUSY.store(false,Ordering::Release);
        return Err(format!("无法启动外网探测域名解析：{}",e));
    }
    let endpoint=recv.recv_timeout(IO_TIMEOUT).map_err(|_|"外网探测域名解析超时".to_string())??;
    probe_until(source,if_index,endpoint,HOST,PATH,deadline)
}

pub fn probe_ipv4(source: Ipv4Addr, if_index: u32, endpoint: SocketAddrV4,
    host: &str, path: &str) -> Result<bool,String> {
    probe_until(source,if_index,endpoint,host,path,Instant::now()+TOTAL_TIMEOUT)
}

fn validate_source(source: Ipv4Addr, if_index: u32) -> Result<(),String> {
    if if_index==0 || if_index>0x00ff_ffff {return Err("外网探测发送接口索引无效".into());}
    if source.is_unspecified() || source.is_multicast() || source.is_broadcast() {
        return Err("外网探测必须指定单播源 IPv4".into());
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration,String> {
    deadline.checked_duration_since(Instant::now()).filter(|d|!d.is_zero())
        .map(|d|d.min(IO_TIMEOUT)).ok_or_else(||"外网探测超时".to_string())
}

fn probe_until(source: Ipv4Addr, if_index: u32, endpoint: SocketAddrV4,
    host: &str, path: &str, deadline: Instant) -> Result<bool,String> {
    validate_source(source,if_index)?;
    if (cfg!(test) || std::env::var_os("SRUN_TEST_MODE").is_some())
        && (!source.is_loopback() || !endpoint.ip().is_loopback()) {
        return Err("隔离测试外网探测仅允许显式回环源地址和目的地址".into());
    }
    if host.is_empty() || host.chars().any(|c|c.is_control()||c.is_whitespace())
        || !path.starts_with('/') || path.chars().any(|c|c.is_control()||c.is_whitespace()) {
        return Err("外网探测地址格式无效".into());
    }
    if endpoint.port()==0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() || endpoint.ip().is_broadcast() {
        return Err("外网探测目的 IPv4 无效".into());
    }
    let socket=Socket::new(Domain::IPV4,Type::STREAM,Some(Protocol::TCP)).map_err(|e|e.to_string())?;
    set_interface(&socket,if_index)?;
    socket.bind(&SocketAddrV4::new(source,0).into()).map_err(|e|format!("外网探测绑定源地址失败：{}",e))?;
    socket.connect_timeout(&endpoint.into(),remaining(deadline)?).map_err(|e|format!("指定接口外网探测连接失败：{}",e))?;
    let mut stream: TcpStream=socket.into();
    stream.set_write_timeout(Some(remaining(deadline)?)).map_err(|e|e.to_string())?;
    let request=format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: SrunFusion\r\n\r\n",path,host);
    stream.write_all(request.as_bytes()).map_err(|e|format!("外网探测发送失败：{}",e))?;
    let mut response=Vec::new();
    let mut chunk=[0u8;512];
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?)).map_err(|e|e.to_string())?;
        let count=stream.read(&mut chunk).map_err(|e|format!("外网探测读取失败：{}",e))?;
        if count==0 {break;}
        response.extend_from_slice(&chunk[..count]);
        if response.len()>MAX_RESPONSE {return Ok(false);}
        if let Some((header,body))=split_response(&response) {
            if !status_ok(header) {return Ok(false);}
            if let Some(length)=content_length(header) {
                if body.len()>=length {break;}
            }
        }
    }
    Ok(marker_matches(&response))
}

fn set_interface(socket: &Socket, if_index: u32) -> Result<(),String> {
    use windows_sys::Win32::Networking::WinSock::{setsockopt,WSAGetLastError,IPPROTO_IP,IP_UNICAST_IF,SOCKET_ERROR};
    // IP_UNICAST_IF 输入是网络字节序；不能传 0，否则会重新选择默认出口。
    let index=if_index.to_be();
    let code=unsafe {setsockopt(socket.as_raw_socket() as usize,IPPROTO_IP,IP_UNICAST_IF,
        (&index as *const u32).cast(),std::mem::size_of::<u32>() as i32)};
    if code==SOCKET_ERROR {
        let error=std::io::Error::from_raw_os_error(unsafe {WSAGetLastError()});
        return Err(format!("外网探测固定发送接口失败：{}",error));
    }
    Ok(())
}

fn split_response(response: &[u8]) -> Option<(&str,&[u8])> {
    let index=response.windows(4).position(|v|v==b"\r\n\r\n")?;
    Some((std::str::from_utf8(&response[..index]).ok()?,&response[index+4..]))
}

fn status_ok(header: &str) -> bool {
    let mut words=header.lines().next().unwrap_or("").split_ascii_whitespace();
    matches!(words.next(),Some("HTTP/1.0"|"HTTP/1.1")) && words.next()==Some("200")
}

fn content_length(header: &str) -> Option<usize> {
    header.lines().skip(1).find_map(|line|{
        let (name,value)=line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {value.trim().parse().ok()} else {None}
    })
}

fn marker_matches(response: &[u8]) -> bool {
    let Some((header,body))=split_response(response) else {return false};
    if !status_ok(header) || body!=MARKER {return false;}
    for line in header.lines().skip(1) {
        let Some((name,value))=line.split_once(':') else {return false};
        if name.eq_ignore_ascii_case("transfer-encoding") {return false;}
        if name.eq_ignore_ascii_case("content-length") && value.trim().parse::<usize>().ok()!=Some(body.len()) {return false;}
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn loopback_index() -> u32 {
        let mut index=0;
        let result=unsafe {windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface(
            u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),&mut index)};
        assert_eq!(result,0);assert_ne!(index,0);index
    }

    fn serve(response: &'static [u8]) -> (SocketAddrV4,std::thread::JoinHandle<()>) {
        let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
        let std::net::SocketAddr::V4(endpoint)=listener.local_addr().unwrap() else {unreachable!()};
        let thread=std::thread::spawn(move||{
            let (mut socket,peer)=listener.accept().unwrap();
            assert_eq!(peer.ip(),Ipv4Addr::LOCALHOST);
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buffer=[0;512];
            let count=socket.read(&mut buffer).unwrap();
            assert!(buffer[..count].starts_with(b"GET /connecttest.txt HTTP/1.1\r\n"));
            socket.write_all(response).unwrap();
        });
        (endpoint,thread)
    }

    #[test] fn actual_loopback_requires_success_and_exact_connectivity_marker() {
        for (response,expected) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nMicrosoft Connect Test"[..],true),
            (&b"HTTP/1.1 302 Found\r\nLocation: http://portal/\r\nContent-Length: 0\r\n\r\n"[..],false),
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nportal"[..],false)] {
            let (endpoint,server)=serve(response);
            assert_eq!(probe_ipv4(Ipv4Addr::LOCALHOST,loopback_index(),endpoint,HOST,PATH).unwrap(),expected);
            server.join().unwrap();
        }
    }

    #[test] fn socket_option_retains_the_requested_loopback_interface() {
        let socket=Socket::new(Domain::IPV4,Type::STREAM,Some(Protocol::TCP)).unwrap();
        let index=loopback_index();set_interface(&socket,index).unwrap();
        let mut stored=0u32;let mut length=std::mem::size_of::<u32>() as i32;
        let result=unsafe {windows_sys::Win32::Networking::WinSock::getsockopt(socket.as_raw_socket() as usize,
            windows_sys::Win32::Networking::WinSock::IPPROTO_IP,windows_sys::Win32::Networking::WinSock::IP_UNICAST_IF,
            (&mut stored as *mut u32).cast(),&mut length)};
        assert_eq!(result,0);assert_eq!(stored,index);
    }

    #[test] fn unspecified_interface_or_source_never_falls_back_to_default_route() {
        let endpoint=SocketAddrV4::new(Ipv4Addr::LOCALHOST,80);
        assert!(probe_ipv4(Ipv4Addr::LOCALHOST,0,endpoint,HOST,PATH).is_err());
        assert!(probe_ipv4(Ipv4Addr::LOCALHOST,u32::MAX,endpoint,HOST,PATH).is_err());
        assert!(probe_ipv4(Ipv4Addr::UNSPECIFIED,loopback_index(),endpoint,HOST,PATH).is_err());
        assert!(probe_ipv4(Ipv4Addr::new(192,0,2,250),loopback_index(),endpoint,HOST,PATH).is_err());
        assert!(probe_ipv4(Ipv4Addr::LOCALHOST,loopback_index(),SocketAddrV4::new(Ipv4Addr::new(192,0,2,1),80),HOST,PATH).is_err());
    }

    #[test] fn slow_response_stops_at_the_supplied_total_deadline() {
        let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
        let std::net::SocketAddr::V4(endpoint)=listener.local_addr().unwrap() else {unreachable!()};
        let server=std::thread::spawn(move||{
            let (mut socket,_)=listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buffer=[0;512];assert!(socket.read(&mut buffer).unwrap()>0);
            assert_eq!(socket.read(&mut buffer).unwrap(),0);
        });
        let started=Instant::now();
        assert!(probe_until(Ipv4Addr::LOCALHOST,loopback_index(),endpoint,HOST,PATH,
            started+Duration::from_millis(150)).is_err());
        assert!(started.elapsed()<Duration::from_secs(1));
        server.join().unwrap();
    }

    #[test] fn malformed_or_nonliteral_success_response_is_not_internet() {
        assert!(!marker_matches(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nMicrosoft Connect Test"));
        assert!(!marker_matches(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nMicrosoft Connect Test"));
        assert!(!marker_matches(b"HTTP/1.1 500 Error\r\n\r\nMicrosoft Connect Test"));
        assert!(!marker_matches(b"Microsoft Connect Test"));
    }

    #[test] fn unit_tests_cannot_probe_the_real_internet() {
        assert!(internet("127.0.0.1",loopback_index()).unwrap_err().contains("隔离测试"));
    }
}
