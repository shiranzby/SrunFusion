//! Loopback HTTP proxy over one shared pair of authenticated L3 channels.
//! Only explicit IPv4 prefixes and hostname overrides can enter the tunnel.

use crate::tcp_probe::{TimedRead, TimedWrite};
use crate::user_tcp::{interface, take_packet, timestamp, PacketDevice, QUEUE_LIMIT, TCP_BUFFER};
use rsa::rand_core::{OsRng, RngCore};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Duration as SmolDuration;
use smoltcp::wire::{IpAddress, Ipv4Cidr};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const HEADER_LIMIT: usize = 16 * 1024;
const BRIDGE_LIMIT: usize = 16;
const BUFFER_LIMIT: usize = 64 * 1024;

#[derive(Default, Clone)]
pub struct ProxyConfig {
    pub allowed_networks: Vec<Ipv4Cidr>,
    /// Explicit mappings avoid host DNS changes and unbounded OS resolution.
    pub host_overrides: HashMap<String, Ipv4Addr>,
    /// Empty keeps the old explicit-prefix test contract; parsed school policy
    /// always supplies port ranges as well as prefixes.
    pub allowed_ports: Vec<(Ipv4Cidr, u16, u16)>,
    pub domain_ports: Vec<(String,u16,u16)>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_suffixes: Vec<String>,
}
impl ProxyConfig {
    pub(crate) fn domain_matches(pattern:&str,host:&str)->bool {if let Some(suffix)=pattern.strip_prefix("*."){host==suffix||host.ends_with(&format!(".{suffix}"))}else{pattern==host}}
    fn may_resolve(&self,host:&str)->bool {self.domain_ports.iter().any(|(pattern,_,_)|Self::domain_matches(pattern,host))||self.dns_suffixes.iter().any(|suffix|Self::domain_matches(&format!("*.{suffix}"),host))}
    fn permits(&self,host:&str,target:Ipv4Addr,port:u16)->bool {
        self.domain_ports.iter().any(|(pattern,start,end)|Self::domain_matches(pattern,host)&&port>=*start&&port<=*end)
        ||(self.allowed_networks.iter().any(|network|network.contains_addr(&target))&&(self.allowed_ports.is_empty()||self.allowed_ports.iter().any(|(network,start,end)|network.contains_addr(&target)&&port>=*start&&port<=*end)))
    }
}

#[derive(Debug, Default, Clone)]
pub struct ProxyReport {
    pub listening_address: String,
    pub accepted: usize,
    pub connected: usize,
    pub active_connections: usize,
    pub completed: usize,
    pub rejected: usize,
    pub failed: usize,
    pub bytes_to_tunnel: usize,
    pub bytes_to_browser: usize,
    pub deadline_reached: bool,
}

struct Request {
    host: String,
    port: u16,
    connect: bool,
    forwarded: Vec<u8>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn authority(value: &str, default_port: u16) -> io::Result<(String, u16)> {
    if value.is_empty()
        || value.bytes().any(|byte| byte <= 32 || byte >= 127)
        || value.contains(['@', '[', ']', '/', '\\', '#', '?'])
    {
        return Err(invalid("invalid proxy authority"));
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| invalid("invalid proxy port"))?,
        ),
        None => (value, default_port),
    };
    if host.is_empty() || host.contains(':') {
        return Err(invalid("only IPv4 proxy targets are supported"));
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn parse_request(bytes: &[u8]) -> io::Result<Option<Request>> {
    let Some(header_end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
        return if bytes.len() > HEADER_LIMIT {
            Err(invalid("proxy request header exceeds limit"))
        } else {
            Ok(None)
        };
    };
    if header_end + 4 > HEADER_LIMIT {
        return Err(invalid("proxy request header exceeds limit"));
    }
    let header = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| invalid("proxy request is not ASCII"))?;
    let mut lines = header.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let parts = first.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 3 || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1") {
        return Err(invalid("invalid proxy request line"));
    }
    if !parts[0].bytes().all(|byte| byte.is_ascii_uppercase())
        || !parts[1].bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(invalid("invalid proxy request characters"));
    }
    let connect = parts[0] == "CONNECT";
    let (host, port, path) = if connect {
        let (host, port) = authority(parts[1], 443)?;
        (host, port, String::new())
    } else {
        let target = parts[1]
            .strip_prefix("http://")
            .ok_or_else(|| invalid("HTTP absolute URI required"))?;
        let split = target.find(['/', '?']).unwrap_or(target.len());
        let (host, port) = authority(&target[..split], 80)?;
        let path = match target.get(split..) {
            Some("") | None => "/".to_owned(),
            Some(path) if path.starts_with('?') => format!("/{path}"),
            Some(path) => path.to_owned(),
        };
        if path.contains('#') {
            return Err(invalid("URI fragments are not allowed"));
        }
        (host, port, path)
    };
    let mut forwarded = Vec::new();
    if !connect {
        forwarded.extend_from_slice(format!("{} {path} HTTP/1.1\r\n", parts[0]).as_bytes());
        let mut content_length = None;
        let mut transfer_encoding = false;
        for line in lines {
            if line.bytes().any(|byte| byte < 32 && byte != b'\t') {
                return Err(invalid("invalid proxy header control character"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("invalid proxy header"))?;
            if name.eq_ignore_ascii_case("content-length") {
                let length = value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| invalid("invalid content length"))?;
                if content_length
                    .replace(length)
                    .is_some_and(|old| old != length)
                {
                    return Err(invalid("conflicting request lengths"));
                }
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if transfer_encoding || !value.trim().eq_ignore_ascii_case("chunked") {
                    return Err(invalid("unsupported request encoding"));
                }
                transfer_encoding = true;
            }
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("keep-alive")
                || name.to_ascii_lowercase().starts_with("proxy-")
            {
                continue;
            }
            forwarded.extend_from_slice(line.as_bytes());
            forwarded.extend_from_slice(b"\r\n");
        }
        if transfer_encoding && content_length.is_some() {
            return Err(invalid("ambiguous request framing"));
        }
        let host_header = if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        forwarded.extend_from_slice(
            format!("Host: {host_header}\r\nConnection: close\r\n\r\n").as_bytes(),
        );
    }
    forwarded.extend_from_slice(&bytes[header_end + 4..]);
    Ok(Some(Request {
        host,
        port,
        connect,
        forwarded,
    }))
}

struct Bridge {
    local: TcpStream,
    header: Vec<u8>,
    socket: Option<SocketHandle>,
    pending_to_tunnel: Vec<u8>,
    pending_to_browser: Vec<u8>,
    connect_method: bool,
    established: bool,
    local_eof: bool,
    remote_eof: bool,
    remove: bool,
    request:Option<Request>,
    created:Instant,
}

impl Bridge {
    fn new(local: TcpStream) -> io::Result<Self> {
        local.set_nonblocking(true)?;
        local.set_nodelay(true)?;
        Ok(Self {
            local,
            header: Vec::new(),
            socket: None,
            pending_to_tunnel: Vec::new(),
            pending_to_browser: Vec::new(),
            connect_method: false,
            established: false,
            local_eof: false,
            remote_eof: false,
            remove: false,
            request:None,created:Instant::now(),
        })
    }

    fn reject(&mut self, status: &str) {
        self.pending_to_browser =
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .into_bytes();
        self.remote_eof = true;
    }
}

/// Serve a loopback-only allowlisted proxy for the remainder of a ten-second lease.
/// `on_ready` is called after bind so the caller can start its browser probe.
pub fn serve_proxy<R: TimedRead, W: TimedWrite>(
    reader: R,
    writer: W,
    virtual_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    listen_address: SocketAddr,
    deadline: Instant,
    config: &ProxyConfig,
    on_ready: impl FnOnce(SocketAddr),
) -> io::Result<ProxyReport> {
    if !listen_address.ip().is_loopback() {
        return Err(invalid("proxy must bind loopback"));
    }
    let listener = TcpListener::bind(listen_address)?;
    serve_proxy_listener(
        reader, writer, virtual_ip, gateway, listener, deadline, config, on_ready,
    )
}

pub fn serve_proxy_listener<R: TimedRead, W: TimedWrite>(
    reader: R,
    writer: W,
    virtual_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    listener: TcpListener,
    deadline: Instant,
    config: &ProxyConfig,
    on_ready: impl FnOnce(SocketAddr),
) -> io::Result<ProxyReport> {
    let cancel=crate::net::Cancellation::new();
    serve_proxy_controlled(reader,writer,virtual_ip,gateway,listener,
        Some(deadline.min(Instant::now()+Duration::from_secs(10))),config,&cancel,
        |address|{on_ready(address);Ok(())},|_|Ok(()))
}

/// Product runtime: no implicit ten-second cap. Cancellation is checked on
/// every bounded poll; tests can still provide an absolute protective lease.
pub fn serve_proxy_controlled<R: TimedRead, W: TimedWrite>(
    mut reader:R, mut writer:W, virtual_ip:Ipv4Addr, gateway:Ipv4Addr,
    listener:TcpListener, deadline:Option<Instant>, config:&ProxyConfig,
    cancel:&crate::net::Cancellation,
    on_ready:impl FnOnce(SocketAddr)->io::Result<()>,
    mut on_tick:impl FnMut(&ProxyReport)->io::Result<()>,
) -> io::Result<ProxyReport> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(invalid("proxy must bind loopback"));
    }
    let deadline = deadline.unwrap_or_else(||Instant::now()+Duration::from_secs(365*24*60*60));
    if deadline <= Instant::now() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    listener.set_nonblocking(true)?;
    let listening_address = listener.local_addr()?;
    let mut report = ProxyReport {
        listening_address: listening_address.to_string(),
        ..ProxyReport::default()
    };
    let mut device = PacketDevice::default();
    let mut interface = interface(&mut device, virtual_ip, gateway);
    let mut sockets = SocketSet::new(vec![]);
    let mut resolver=crate::dns::Resolver::new(&mut sockets,virtual_ip,&config.dns_servers,53000+(OsRng.next_u32()%10000)as u16)?;
    let mut bridges = Vec::<Bridge>::new();
    let mut wire_buffer = Vec::new();
    let started = Instant::now();
    let mut next_port = 49152 + (OsRng.next_u32() % 8192) as u16;
    on_ready(listening_address)?;
    'serve: while Instant::now() < deadline {
        if cancel.is_cancelled() {break;}
        on_tick(&report)?;
        resolver.poll(&mut sockets,Instant::now());
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    report.accepted += 1;
                    let mut bridge = Bridge::new(stream)?;
                    if bridges.len() >= BRIDGE_LIMIT {
                        let _ = bridge.local.write(
                            b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        report.rejected += 1;
                    } else {
                        bridges.push(bridge);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        for bridge in &mut bridges {
            if bridge.socket.is_none() && !bridge.remote_eof && bridge.request.is_none() {
                let mut bytes = [0u8; 8192];
                match bridge.local.read(&mut bytes) {
                    Ok(0) => bridge.remove = true,
                    Ok(count) => {
                        bridge.header.extend_from_slice(&bytes[..count]);
                        match parse_request(&bridge.header) {
                            Ok(Some(request)) => {
                                bridge.request=Some(request);bridge.header.clear();
                            }
                            Ok(None) => {}
                            Err(_) => {bridge.reject("400 Bad Request");report.rejected+=1;}
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {bridge.remove=true;report.failed+=1;}
                }
            }
            if bridge.socket.is_none()&&!bridge.remote_eof {
                if let Some(request)=bridge.request.as_ref() {
                                let mut target =
                                    request.host.parse::<Ipv4Addr>().ok().or_else(|| {
                                        config.host_overrides.get(&request.host).copied()
                                    });
                                let mut resolving=false;let mut dns_failed=false;
                                if target.is_none()&&config.may_resolve(&request.host){match resolver.resolve(&request.host,Instant::now()){Ok(value)=>{target=value;resolving=target.is_none();},Err(())=>{dns_failed=true;}}}
                                let permitted=target.filter(|target|config.permits(&request.host,*target,request.port));
                                if dns_failed {bridge.reject("502 Bad Gateway");report.failed+=1;} else if let Some(target) = permitted {
                                    let request=bridge.request.take().unwrap();
                                    let mut socket = tcp::Socket::new(
                                        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
                                        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
                                    );
                                    socket.set_ack_delay(None);
                                    socket.set_nagle_enabled(false);
                                    socket.set_timeout(Some(SmolDuration::from_secs(10)));
                                    if socket
                                        .connect(
                                            interface.context(),
                                            (IpAddress::Ipv4(target), request.port),
                                            (IpAddress::Ipv4(virtual_ip), next_port),
                                        )
                                        .is_err()
                                    {
                                        bridge.reject("502 Bad Gateway");
                                        report.failed += 1;
                                    } else {
                                        next_port = if next_port == 65535 {
                                            49152
                                        } else {
                                            next_port + 1
                                        };
                                        bridge.socket = Some(sockets.add(socket));
                                        bridge.connect_method = request.connect;
                                        bridge.pending_to_tunnel = request.forwarded;
                                        bridge.header.clear();
                                    }
                                } else if !resolving {
                                    bridge.reject("403 Forbidden");
                                    report.rejected += 1;
                                }
                }
                if !bridge.remote_eof&&bridge.created.elapsed()>=Duration::from_secs(8){bridge.reject("504 Gateway Timeout");report.failed+=1;}
            }
            if let Some(handle) = bridge.socket {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                if !bridge.established
                    && matches!(
                        socket.state(),
                        tcp::State::Established | tcp::State::CloseWait
                    )
                {
                    bridge.established = true;
                    report.connected += 1;
                    if bridge.connect_method {
                        bridge
                            .pending_to_browser
                            .extend_from_slice(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    }
                }
                if socket.state() == tcp::State::Closed && !bridge.remote_eof {
                    if !bridge.established {
                        bridge.reject("502 Bad Gateway");
                        report.failed += 1;
                    }
                    bridge.remote_eof = true;
                }
                if bridge.established {
                    if !bridge.local_eof
                        && !bridge.remote_eof
                        && bridge.pending_to_tunnel.len() < BUFFER_LIMIT
                    {
                        let mut bytes = [0u8; 8192];
                        let capacity = bytes
                            .len()
                            .min(BUFFER_LIMIT - bridge.pending_to_tunnel.len());
                        match bridge.local.read(&mut bytes[..capacity]) {
                            Ok(0) => bridge.local_eof = true,
                            Ok(count) => {
                                bridge.pending_to_tunnel.extend_from_slice(&bytes[..count])
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                bridge.remove = true;
                                report.failed += 1;
                            }
                        }
                    }
                    if socket.can_send() && !bridge.pending_to_tunnel.is_empty() {
                        if let Ok(count) = socket.send_slice(&bridge.pending_to_tunnel) {
                            bridge.pending_to_tunnel.drain(..count);
                            report.bytes_to_tunnel += count;
                        }
                    }
                    if bridge.local_eof && bridge.pending_to_tunnel.is_empty() {
                        socket.close();
                    }
                    if socket.can_recv() && bridge.pending_to_browser.len() < BUFFER_LIMIT {
                        let mut bytes = [0u8; 8192];
                        let capacity = bytes
                            .len()
                            .min(BUFFER_LIMIT - bridge.pending_to_browser.len());
                        if let Ok(count) = socket.recv_slice(&mut bytes[..capacity]) {
                            bridge.pending_to_browser.extend_from_slice(&bytes[..count]);
                        }
                    }
                    if !socket.may_recv() {
                        bridge.remote_eof = true;
                    }
                }
            }
            if !bridge.pending_to_browser.is_empty() {
                match bridge.local.write(&bridge.pending_to_browser) {
                    Ok(count) => {
                        bridge.pending_to_browser.drain(..count);
                        report.bytes_to_browser += count;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        bridge.remove = true;
                        report.failed += 1;
                    }
                }
            }
            if bridge.remote_eof && bridge.pending_to_browser.is_empty() {
                let _ = bridge.local.shutdown(Shutdown::Both);
                bridge.remove = true;
                if bridge.established {
                    report.completed += 1;
                }
            }
        }
        bridges.retain_mut(|bridge| {
            if bridge.remove {
                if let Some(handle) = bridge.socket.take() {
                    sockets.remove(handle);
                }
                false
            } else {
                true
            }
        });
        report.active_connections=bridges.iter().filter(|bridge|bridge.established&&!bridge.remote_eof).count();
        interface.poll(timestamp(started), &mut device, &mut sockets);
        while let Some(packet) = device.outgoing.pop_front() {
            let mut position = 0;
            while position < packet.len() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break 'serve;
                }
                writer.write_timeout(remaining.min(Duration::from_millis(250)))?;
                match writer.write(&packet[position..]) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(count) => position += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        writer.write_timeout(remaining.min(Duration::from_millis(250)))?;
        writer.flush()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        reader.read_timeout(remaining.min(Duration::from_millis(10)))?;
        let mut bytes = [0u8; 8192];
        match reader.read(&mut bytes) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                wire_buffer.extend_from_slice(&bytes[..count]);
                if wire_buffer.len() > 65535 + bytes.len() {
                    return Err(invalid("raw IPv4 buffer exceeds limit"));
                }
                while let Some(packet) = take_packet(&mut wire_buffer)? {
                    if device.incoming.len() >= QUEUE_LIMIT {
                        interface.poll(timestamp(started), &mut device, &mut sockets);
                    }
                    if device.incoming.len() < QUEUE_LIMIT {
                        device.incoming.push_back(packet);
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
        interface.poll(timestamp(started), &mut device, &mut sockets);
    }
    report.deadline_reached = Instant::now()>=deadline;
    for bridge in &mut bridges {
        let _ = bridge.local.shutdown(Shutdown::Both);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::iface::Interface;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
    const RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nlogin!";

    struct Peer {
        device: PacketDevice,
        interface: Interface,
        sockets: SocketSet<'static>,
        servers: Vec<(SocketHandle, Vec<u8>, bool)>,
        input: Vec<u8>,
        output: VecDeque<u8>,
        started: Instant,
        requests: Vec<Vec<u8>>,
        dns:SocketHandle,
        dns_requests:Vec<Vec<u8>>,
    }

    impl Peer {
        fn new() -> Self {
            let mut device = PacketDevice::default();
            let interface = interface(&mut device, REMOTE, LOCAL);
            let mut sockets = SocketSet::new(vec![]);
            let udp_buffer=||smoltcp::socket::udp::PacketBuffer::new(vec![smoltcp::socket::udp::PacketMetadata::EMPTY;4],vec![0;2048]);
            let mut dns=smoltcp::socket::udp::Socket::new(udp_buffer(),udp_buffer());dns.bind(53).unwrap();let dns=sockets.add(dns);
            let mut servers = Vec::new();
            for _ in 0..8 {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
                    tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
                );
                socket.set_ack_delay(None);
                socket.set_nagle_enabled(false);
                socket.listen(80).unwrap();
                servers.push((sockets.add(socket), Vec::new(), false));
            }
            Self {
                device,
                interface,
                sockets,
                servers,
                input: Vec::new(),
                output: VecDeque::new(),
                started: Instant::now(),
                requests: Vec::new(),
                dns,dns_requests:Vec::new(),
            }
        }

        fn poll(&mut self) -> io::Result<()> {
            while let Some(packet) = take_packet(&mut self.input)? {
                self.device.incoming.push_back(packet);
            }
            let now = timestamp(self.started);
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
            let dns=self.sockets.get_mut::<smoltcp::socket::udp::Socket>(self.dns);
            if let Ok((query,meta))=dns.recv(){let mut answer=query.to_vec();self.dns_requests.push(answer.clone());answer[2]=0x81;answer[3]=0x80;answer[7]=1;answer.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,60,0,4]);answer.extend_from_slice(&REMOTE.octets());dns.send_slice(&answer,meta.endpoint).unwrap();}
            for (handle, request, answered) in &mut self.servers {
                let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
                if socket.can_recv() {
                    let mut bytes = [0u8; 8192];
                    let count = socket.recv_slice(&mut bytes).unwrap();
                    request.extend_from_slice(&bytes[..count]);
                }
                if !*answered
                    && request.windows(4).any(|part| part == b"\r\n\r\n")
                    && socket.can_send()
                {
                    socket.send_slice(RESPONSE).unwrap();
                    socket.close();
                    self.requests.push(request.clone());
                    *answered = true;
                }
            }
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
            while let Some(packet) = self.device.outgoing.pop_front() {
                self.output.extend(packet);
            }
            Ok(())
        }
    }

    struct FakeRead(Rc<RefCell<Peer>>);
    struct FakeWrite(Rc<RefCell<Peer>>);
    impl TimedRead for FakeRead {
        fn read_timeout(&mut self, _remaining: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    impl Read for FakeRead {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let mut peer = self.0.borrow_mut();
            peer.poll()?;
            let count = bytes.len().min(127).min(peer.output.len());
            if count == 0 {
                drop(peer);
                std::thread::sleep(Duration::from_millis(1));
                return Err(io::ErrorKind::TimedOut.into());
            }
            for byte in &mut bytes[..count] {
                *byte = peer.output.pop_front().unwrap();
            }
            Ok(count)
        }
    }
    impl TimedWrite for FakeWrite {
        fn write_timeout(&mut self, _remaining: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    impl Write for FakeWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut peer = self.0.borrow_mut();
            let count = bytes.len().min(19);
            peer.input.extend_from_slice(&bytes[..count]);
            peer.poll()?;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.borrow_mut().poll()
        }
    }

    fn config() -> ProxyConfig {
        ProxyConfig {
            allowed_networks: vec![Ipv4Cidr::new(REMOTE, 32)],
            host_overrides: HashMap::from([("jwc.example.test".into(), REMOTE)]),
            allowed_ports: vec![],
            ..ProxyConfig::default()
        }
    }

    fn client(address: SocketAddr, index: usize) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut response = Vec::new();
        if index == 3 {
            stream
                .write_all(
                    b"CONNECT jwc.example.test:80 HTTP/1.1\r\nHost: jwc.example.test:80\r\n\r\n",
                )
                .unwrap();
            loop {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                response.extend_from_slice(&byte);
                if response.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(response.starts_with(b"HTTP/1.1 200 Connection Established"));
            response.clear();
            stream
                .write_all(b"GET /connected HTTP/1.1\r\nHost: jwc.example.test\r\n\r\n")
                .unwrap();
        } else {
            let request = format!("GET http://jwc.example.test/resource-{index}.js HTTP/1.1\r\nHost: jwc.example.test\r\nProxy-Connection: keep-alive\r\n\r\n");
            stream.write_all(request.as_bytes()).unwrap();
        }
        stream.read_to_end(&mut response).unwrap();
        response
    }

    #[test]
    fn localhost_proxy_multiplexes_http_resources_and_connect_on_one_l3_pair() {
        let peer = Rc::new(RefCell::new(Peer::new()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut clients = Vec::new();
        let report = serve_proxy_listener(
            FakeRead(peer.clone()),
            FakeWrite(peer.clone()),
            LOCAL,
            LOCAL,
            listener,
            Instant::now() + Duration::from_secs(1),
            &config(),
            |address| {
                for index in 0..4 {
                    clients.push(std::thread::spawn(move || client(address, index)));
                }
            },
        )
        .unwrap();
        for client in clients {
            assert_eq!(client.join().unwrap(), RESPONSE);
        }
        assert_eq!(report.accepted, 4);
        assert_eq!(report.connected, 4);
        assert_eq!(report.completed, 4);
        assert_eq!(report.failed, 0);
        assert_eq!(peer.borrow().requests.len(), 4);
        for request in &peer.borrow().requests {
            assert!(!request.windows(7).any(|part| part == b"http://"));
            assert!(!request.windows(16).any(|part| part == b"Proxy-Connection"));
        }
    }

    #[test]
    fn published_domain_resolves_only_inside_the_l3_channels_and_keeps_port_policy() {
        let peer=Rc::new(RefCell::new(Peer::new()));let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();let mut clients=Vec::new();
        let policy=crate::policy::Policy::from_xml(br#"<Config><Dns dnsserver="198.51.100.7"/></Config>"#,br#"<Resource><Rc id="1" host="jwc.example.test" port="80"/></Resource>"#,None).unwrap();
        assert!(policy.proxy.host_overrides.is_empty());assert!(policy.proxy.allowed_networks.is_empty());assert!(!policy.limited);
        let report=serve_proxy_listener(FakeRead(peer.clone()),FakeWrite(peer.clone()),LOCAL,LOCAL,listener,Instant::now()+Duration::from_secs(1),&policy.proxy,|address|{
            clients.push(std::thread::spawn(move||client(address,0)));
            clients.push(std::thread::spawn(move||{let mut stream=TcpStream::connect(address).unwrap();stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();stream.write_all(b"CONNECT jwc.example.test:443 HTTP/1.1\r\nHost: jwc.example.test:443\r\n\r\n").unwrap();let mut response=Vec::new();stream.read_to_end(&mut response).unwrap();response}));
        }).unwrap();
        let responses=clients.into_iter().map(|client|client.join().unwrap()).collect::<Vec<_>>();assert_eq!(responses[0],RESPONSE);assert!(responses[1].starts_with(b"HTTP/1.1 403"));
        assert_eq!(report.connected,1);assert_eq!(report.rejected,1);assert_eq!(peer.borrow().dns_requests.len(),1);assert_eq!(peer.borrow().requests.len(),1);
    }

    #[test]
    fn request_parser_rewrites_absolute_uri_and_rejects_ambiguous_targets() {
        let request = parse_request(
            b"GET http://jwc.example.test/path?q=1 HTTP/1.1\r\nHost: wrong.test\r\n\r\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(request.host, "jwc.example.test");
        assert!(request.forwarded.starts_with(b"GET /path?q=1 HTTP/1.1\r\n"));
        assert!(!request
            .forwarded
            .windows(10)
            .any(|part| part == b"wrong.test"));
        for bad in [
            b"GET http://user@jwc.example.test/ HTTP/1.1\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: jwc.example.test\r\n\r\n".as_slice(),
            b"GET http://jwc.example.test/ HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
        ] { assert!(parse_request(bad).is_err()); }
    }

    #[test]
    fn proxy_rejects_nonallowlisted_target_without_l3_connect() {
        let peer = Rc::new(RefCell::new(Peer::new()));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = None;
        let report = serve_proxy_listener(
            FakeRead(peer.clone()),
            FakeWrite(peer.clone()),
            LOCAL,
            LOCAL,
            listener,
            Instant::now() + Duration::from_millis(150),
            &config(),
            |address| {
                client = Some(std::thread::spawn(move || {
                    let mut stream = TcpStream::connect(address).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    stream
                        .write_all(b"GET http://203.0.113.8/ HTTP/1.1\r\nHost: 203.0.113.8\r\n\r\n")
                        .unwrap();
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).unwrap();
                    response
                }));
            },
        )
        .unwrap();
        assert!(client
            .unwrap()
            .join()
            .unwrap()
            .starts_with(b"HTTP/1.1 403 Forbidden"));
        assert_eq!(report.rejected, 1);
        assert_eq!(report.connected, 0);
        assert!(peer.borrow().requests.is_empty());
    }
}
