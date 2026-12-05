//! 按连接分配到已认证线路的轻量本地代理。
//!
//! 代理默认不启动，也不修改系统代理、路由或接口跃点。启用后仅接收显式配置
//! 到本地 HTTP CONNECT/SOCKS5 端口的 TCP 流；每条上游连接固定一条认证线路。
//! 这能覆盖多连接下载，不能把单条 TCP 拆成多路。

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, IPPROTO_IP, IP_UNICAST_IF, SOCKET_ERROR,
};

use crate::netstat;
use crate::session::{Mode, SessionState};

const DEFAULT_MAX_CONNECTIONS: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HEADER: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ChainKind { Http, Socks5 }

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChainProxy {
    kind: ChainKind,
    host: String,
    port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathInfo {
    pub mode: Mode,
    pub source: Ipv4Addr,
}

fn paths() -> &'static Mutex<Vec<PathInfo>> {
    static PATHS: OnceLock<Mutex<Vec<PathInfo>>> = OnceLock::new();
    PATHS.get_or_init(|| Mutex::new(Vec::new()))
}

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

fn chain_proxy() -> &'static Mutex<Option<ChainProxy>> {
    static CHAIN: OnceLock<Mutex<Option<ChainProxy>>> = OnceLock::new();
    CHAIN.get_or_init(|| Mutex::new(None))
}

/// 解析显式上游链：`http://host:port`、`socks5://host:port` 或 `system`。
fn parse_chain(spec: &str) -> Result<Option<ChainProxy>, String> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("none") { return Ok(None); }
    if spec.eq_ignore_ascii_case("system") { return read_system_proxy(); }
    let (kind, rest) = if let Some(v) = spec.strip_prefix("http://") {
        (ChainKind::Http, v)
    } else if let Some(v) = spec.strip_prefix("socks5://") {
        (ChainKind::Socks5, v)
    } else if let Some(v) = spec.strip_prefix("socks://") {
        (ChainKind::Socks5, v)
    } else {
        return Err("链式代理必须是 none、system、http://host:port 或 socks5://host:port".into());
    };
    let (host, port) = split_target(rest)?;
    Ok(Some(ChainProxy { kind, host, port }))
}

fn read_system_proxy() -> Result<Option<ChainProxy>, String> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
        .map_err(|e| format!("读取 Windows 系统代理失败：{}", e))?;
    let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
    if enabled == 0 {
        return Ok(None);
    }
    let server: String = key.get_value("ProxyServer").unwrap_or_default();
    if server.trim().is_empty() {
        let pac: String = key.get_value("AutoConfigURL").unwrap_or_default();
        if !pac.trim().is_empty() {
            return Err("系统代理使用 PAC；当前只读保留系统设置，暂不执行 PAC 脚本".into());
        }
        return Ok(None);
    }
    // Windows ProxyServer 支持 `http=...;https=...;socks=...`，优先 HTTPS/HTTP，
    // 因为本代理只需要 CONNECT；SOCKS 作为没有 HTTP 入口时的回退。
    let mut plain = None;
    let mut socks = None;
    for item in server.split(';').map(str::trim).filter(|v| !v.is_empty()) {
        if let Some((name, value)) = item.split_once('=') {
            match name.trim().to_ascii_lowercase().as_str() {
                "https" | "http" if plain.is_none() => plain = Some(value.trim()),
                "socks" | "socks5" if socks.is_none() => socks = Some(value.trim()),
                _ => {}
            }
        } else if plain.is_none() {
            plain = Some(item);
        }
    }
    if let Some(value) = plain {
        let (host, port) = split_target(value)?;
        return Ok(Some(ChainProxy { kind: ChainKind::Http, host, port }));
    }
    if let Some(value) = socks {
        let (host, port) = split_target(value)?;
        return Ok(Some(ChainProxy { kind: ChainKind::Socks5, host, port }));
    }
    Err("系统代理 ProxyServer 格式无法解析".into())
}

/// 从两个认证会话发布可用源地址；只复制 UI 快照，不做系统网络查询。
pub fn update_from_sessions(sessions: &[SessionState; 2]) {
    let mut next = Vec::new();
    for mode in [Mode::Pppoe, Mode::Dhcp] {
        let session = &sessions[mode.index()];
        if !session.connected { continue; }
        let Ok(source) = session.stats.ipv4.parse::<Ipv4Addr>() else { continue; };
        if source.is_unspecified() || source.is_loopback() || source.is_multicast() {
            continue;
        }
        next.push(PathInfo { mode, source });
    }
    if let Ok(mut current) = paths().lock() {
        if *current != next { *current = next; }
    }
}

#[cfg(test)]
fn snapshot_paths() -> Vec<PathInfo> {
    paths().lock().map(|v| v.clone()).unwrap_or_default()
}

pub struct Handle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    #[cfg(test)]
    address: SocketAddr,
}

#[cfg(test)]
#[derive(Default)]
struct WorkerGate { open: AtomicBool, spawned: AtomicUsize, finished: AtomicUsize }
#[cfg(test)]
static WORKER_GATE: Mutex<Option<Arc<WorkerGate>>> = Mutex::new(None);
#[cfg(test)]
struct WorkerFinished(Option<Arc<WorkerGate>>);
#[cfg(test)]
impl Drop for WorkerFinished {
    fn drop(&mut self) { if let Some(gate) = &self.0 { gate.finished.fetch_add(1, Ordering::Release); } }
}

struct ConnectionSlot(Arc<AtomicUsize>);
impl ConnectionSlot {
    fn reserve(active: &Arc<AtomicUsize>) -> Option<Self> {
        active.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            if count < DEFAULT_MAX_CONNECTIONS { Some(count + 1) } else { None }
        }).ok().map(|_| Self(active.clone()))
    }
}
impl Drop for ConnectionSlot {
    fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}

pub fn start(value: &str) -> Result<Handle, String> {
    start_with_chain(value, None)
}

pub fn start_with_chain(value: &str, chain_spec: Option<&str>) -> Result<Handle, String> {
    let addr: SocketAddr = value.parse().map_err(|_| "代理监听地址无效，请使用 127.0.0.1:10800 形式".to_string())?;
    if !addr.ip().is_loopback() {
        return Err("代理只允许监听本机回环地址，避免意外暴露校园网凭据和流量".into());
    }
    let chain = chain_spec.map(parse_chain).transpose()?.flatten();
    if let Ok(mut current) = chain_proxy().lock() { *current = chain; }
    let listener = TcpListener::bind(addr).map_err(|e| format!("代理监听失败：{}", e))?;
    listener.set_nonblocking(true).map_err(|e| format!("代理设置非阻塞失败：{}", e))?;
    #[cfg(test)]
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    #[cfg(test)]
    let worker_gate = WORKER_GATE.lock().unwrap().clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let thread = thread::Builder::new().name("srun-proxy-listener".into()).spawn(move || {
        let active = Arc::new(AtomicUsize::new(0));
        while !stop_thread.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let Some(slot) = ConnectionSlot::reserve(&active) else {
                        let _ = reject(&stream, "代理连接数已达上限");
                        continue;
                    };
                    #[cfg(test)]
                    let gate = worker_gate.clone();
                    let spawned = thread::Builder::new().name("srun-proxy-flow".into()).spawn(move || {
                        #[cfg(test)]
                        let _finished = WorkerFinished(gate.clone());
                        let _slot = slot;
                        #[cfg(test)]
                        if let Some(gate) = gate { while !gate.open.load(Ordering::Acquire) { thread::sleep(Duration::from_millis(1)); } }
                        let _ = serve_client(stream);
                    });
                    #[cfg(test)]
                    if spawned.is_ok() { if let Some(gate) = &worker_gate { gate.spawned.fetch_add(1, Ordering::Release); } }
                    #[cfg(not(test))]
                    let _ = spawned;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }).map_err(|e| format!("代理监听线程启动失败：{}", e))?;
    Ok(Handle { stop, thread: Some(thread), #[cfg(test)] address })
}

fn serve_client(mut client: TcpStream) -> Result<(), String> {
    let _ = client.set_nonblocking(false);
    client.set_read_timeout(Some(CONNECT_TIMEOUT)).ok();
    client.set_write_timeout(Some(CONNECT_TIMEOUT)).ok();
    let mut first = [0u8; 1];
    client.read_exact(&mut first).map_err(|e| e.to_string())?;
    let (target, http) = match first[0] {
        0x05 => (socks5_handshake(&mut client)?, false),
        _ => (http_connect_handshake(&mut client, first[0])?, true),
    };
    let upstream = connect_target(&target).map_err(|error| {
        if http { let _ = write!(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"); }
        error
    })?;
    if http {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").map_err(|e| e.to_string())?;
    } else {
        client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).map_err(|e| e.to_string())?;
    }
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);
    relay(client, upstream);
    Ok(())
}

fn reject(stream: &TcpStream, message: &str) -> io::Result<()> {
    let mut stream = stream.try_clone()?;
    let _ = message;
    stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nX-Srun-Proxy: busy\r\n\r\n")
}

fn socks5_handshake(stream: &mut TcpStream) -> Result<(String, u16), String> {
    let mut count = [0u8; 1];
    stream.read_exact(&mut count).map_err(|e| e.to_string())?;
    let mut methods = vec![0u8; count[0] as usize];
    stream.read_exact(&mut methods).map_err(|e| e.to_string())?;
    if !methods.contains(&0) {
        stream.write_all(&[0x05, 0xff]).ok();
        return Err("SOCKS5 只支持无认证模式".into());
    }
    stream.write_all(&[0x05, 0x00]).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[0] != 5 || head[1] != 1 { return Err("SOCKS5 只支持 CONNECT".into()); }
    let host = match head[3] {
        1 => {
            let mut ip = [0u8; 4]; stream.read_exact(&mut ip).map_err(|e| e.to_string())?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let mut len = [0u8; 1]; stream.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut name = vec![0u8; len[0] as usize]; stream.read_exact(&mut name).map_err(|e| e.to_string())?;
            let host = String::from_utf8(name).map_err(|_| "SOCKS5 域名不是 UTF-8".to_string())?;
            if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err("SOCKS5 域名包含无效空白或控制字符".into());
            }
            host
        }
        4 => {
            let mut ip = [0u8; 16]; stream.read_exact(&mut ip).map_err(|e| e.to_string())?;
            return Err("代理当前只绑定 IPv4 认证线路，暂不接受 IPv6 目标".into());
        }
        _ => return Err("SOCKS5 地址类型无效".into()),
    };
    let mut port = [0u8; 2]; stream.read_exact(&mut port).map_err(|e| e.to_string())?;
    Ok((host, u16::from_be_bytes(port)))
}

fn http_connect_handshake(stream: &mut TcpStream, first: u8) -> Result<(String, u16), String> {
    let mut request = vec![first];
    let mut tail = [0u8; 512];
    while request.len() < MAX_HEADER {
        let n = stream.read(&mut tail).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        request.extend_from_slice(&tail[..n]);
        if request.windows(4).any(|v| v == b"\r\n\r\n") { break; }
    }
    let text = String::from_utf8(request).map_err(|_| "HTTP 代理请求不是 UTF-8".to_string())?;
    let line = text.lines().next().ok_or_else(|| "HTTP 代理请求为空".to_string())?;
    let mut fields = line.split_ascii_whitespace();
    if fields.next() != Some("CONNECT") { return Err("HTTP 代理只支持 CONNECT".into()); }
    let target = fields.next().ok_or_else(|| "HTTP CONNECT 缺少目标".to_string())?;
    split_target(target)
}

fn split_target(target: &str) -> Result<(String, u16), String> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(|| "目标地址无效".to_string())?;
        return Ok((host.into(), port.parse().map_err(|_| "目标端口无效".to_string())?));
    }
    let (host, port) = target.rsplit_once(':').ok_or_else(|| "目标地址缺少端口".to_string())?;
    if host.is_empty() { return Err("目标主机为空".into()); }
    Ok((host.into(), port.parse().map_err(|_| "目标端口无效".to_string())?))
}

fn connect_target(target: &(String, u16)) -> Result<TcpStream, String> {
    let candidates = paths().lock().map_err(|_| "代理路径状态损坏".to_string())?.clone();
    if candidates.is_empty() { return Err("没有已认证的可用线路".into()); }
    let chain = chain_proxy().lock().map_err(|_| "链式代理状态损坏".to_string())?.clone();
    let start = NEXT_PATH.fetch_add(1, Ordering::Relaxed) as usize;
    let mut last_error = "没有可用线路".to_string();
    for offset in 0..candidates.len() {
        let path = &candidates[(start + offset) % candidates.len()];
        let Some(if_index) = netstat::if_index_for_ipv4(&path.source.to_string()) else {
            last_error = format!("{} 线路未找到接口索引", path.mode.as_str());
            continue;
        };
        match connect_bound(target, path.source, if_index, chain.as_ref()) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn connect_bound(target: &(String, u16), source: Ipv4Addr, if_index: u32, chain: Option<&ChainProxy>) -> Result<TcpStream, String> {
    if let Some(chain) = chain {
        let proxy_endpoint = format!("{}:{}", chain.host, chain.port).to_socket_addrs()
            .map_err(|e| format!("链式代理解析失败：{}", e))?
            .find_map(|addr| match addr { SocketAddr::V4(v4) => Some(v4), _ => None })
            .ok_or_else(|| "链式代理没有 IPv4 地址".to_string())?;
        let mut stream = connect_bound_endpoint(proxy_endpoint, source, if_index)?;
        let _ = stream.set_read_timeout(Some(CONNECT_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONNECT_TIMEOUT));
        match chain.kind {
            ChainKind::Http => http_chain_connect(&mut stream, target)?,
            ChainKind::Socks5 => socks_chain_connect(&mut stream, target)?,
        }
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        return Ok(stream);
    }
    let endpoint = format!("{}:{}", target.0, target.1).to_socket_addrs()
        .map_err(|e| format!("目标解析失败：{}", e))?
        .find_map(|addr| match addr { SocketAddr::V4(v4) => Some(v4), _ => None })
        .ok_or_else(|| "目标没有 IPv4 地址".to_string())?;
    connect_bound_endpoint(endpoint, source, if_index)
}

fn connect_bound_endpoint(endpoint: SocketAddrV4, source: Ipv4Addr, if_index: u32) -> Result<TcpStream, String> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).map_err(|e| e.to_string())?;
    set_interface(&socket, if_index)?;
    socket.bind(&SocketAddrV4::new(source, 0).into()).map_err(|e| format!("绑定线路源地址失败：{}", e))?;
    socket.connect_timeout(&endpoint.into(), CONNECT_TIMEOUT).map_err(|e| format!("线路连接失败：{}", e))?;
    Ok(socket.into())
}

fn http_chain_connect(stream: &mut TcpStream, target: &(String, u16)) -> Result<(), String> {
    write!(stream, "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\nConnection: keep-alive\r\n\r\n", target.0, target.1, target.0, target.1)
        .map_err(|e| e.to_string())?;
    let response = read_header(stream)?;
    let status = response.lines().next().unwrap_or("").split_ascii_whitespace().nth(1).unwrap_or("");
    if status != "200" { return Err(format!("链式 HTTP 代理返回 {}", status)); }
    Ok(())
}

fn socks_chain_connect(stream: &mut TcpStream, target: &(String, u16)) -> Result<(), String> {
    stream.write_all(&[0x05, 0x01, 0x00]).map_err(|e| e.to_string())?;
    let mut selected = [0u8; 2]; stream.read_exact(&mut selected).map_err(|e| e.to_string())?;
    if selected != [0x05, 0x00] { return Err("链式 SOCKS5 代理不接受无认证连接".into()); }
    let host = target.0.as_bytes();
    if host.len() > 255 { return Err("链式 SOCKS5 目标域名过长".into()); }
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host); request.extend_from_slice(&target.1.to_be_bytes());
    stream.write_all(&request).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4]; stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0 { return Err(format!("链式 SOCKS5 连接失败，错误码 {}", head[1])); }
    let remaining = match head[3] { 1 => 4, 3 => { let mut n=[0u8;1]; stream.read_exact(&mut n).map_err(|e|e.to_string())?; n[0] as usize }, 4 => 16, _ => return Err("链式 SOCKS5 返回地址类型无效".into()) } + 2;
    let mut discard = vec![0u8; remaining]; stream.read_exact(&mut discard).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_header(stream: &mut TcpStream) -> Result<String, String> {
    let mut bytes = Vec::new(); let mut chunk = [0u8; 512];
    while bytes.len() < MAX_HEADER {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.windows(4).any(|v| v == b"\r\n\r\n") { break; }
    }
    String::from_utf8(bytes).map_err(|_| "链式代理响应不是 UTF-8".into())
}

fn set_interface(socket: &Socket, if_index: u32) -> Result<(), String> {
    let value = if_index.to_be();
    let result = unsafe { setsockopt(socket.as_raw_socket() as usize, IPPROTO_IP, IP_UNICAST_IF, (&value as *const u32).cast(), 4) };
    if result == SOCKET_ERROR {
        return Err(format!("绑定发送接口失败：{}", io::Error::from_raw_os_error(unsafe { WSAGetLastError() })));
    }
    Ok(())
}

fn relay(mut client: TcpStream, mut upstream: TcpStream) {
    let Ok(mut client_read) = client.try_clone() else { return; };
    let Ok(mut upstream_write) = upstream.try_clone() else { return; };
    let left = thread::spawn(move || { let _ = io::copy(&mut client_read, &mut upstream_write); let _ = upstream_write.shutdown(std::net::Shutdown::Write); });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = left.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_reserves_capacity_before_workers_run_and_recovers_after_release() {
        struct OpenGate(Arc<WorkerGate>);
        impl Drop for OpenGate { fn drop(&mut self) { self.0.open.store(true, Ordering::Release); *WORKER_GATE.lock().unwrap() = None; } }
        let gate = Arc::new(WorkerGate::default());
        *WORKER_GATE.lock().unwrap() = Some(gate.clone());
        let _open_gate = OpenGate(gate.clone());
        let proxy = start("127.0.0.1:0").unwrap();
        let mut clients = Vec::new();
        for _ in 0..=DEFAULT_MAX_CONNECTIONS { clients.push(TcpStream::connect(proxy.address).unwrap()); }
        let extra = clients.last_mut().unwrap();
        extra.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut reply = [0u8; 512];
        let count = extra.read(&mut reply).expect("the 65th connection must be rejected before any worker can start");
        let reply = String::from_utf8_lossy(&reply[..count]);
        assert!(reply.starts_with("HTTP/1.1 503") && reply.contains("X-Srun-Proxy: busy"), "{reply}");
        assert_eq!(gate.spawned.load(Ordering::Acquire), DEFAULT_MAX_CONNECTIONS);
        gate.open.store(true, Ordering::Release);
        drop(clients);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while gate.finished.load(Ordering::Acquire) != DEFAULT_MAX_CONNECTIONS {
            assert!(std::time::Instant::now() < deadline, "original workers did not release their slots");
            thread::sleep(Duration::from_millis(5));
        }
        let client = TcpStream::connect(proxy.address).unwrap();
        drop(client);
        while gate.finished.load(Ordering::Acquire) != DEFAULT_MAX_CONNECTIONS + 1 {
            assert!(std::time::Instant::now() < deadline, "released capacity did not accept and finish the next worker");
            thread::sleep(Duration::from_millis(5));
        }
        drop(proxy);
        assert_eq!(gate.spawned.load(Ordering::Acquire), DEFAULT_MAX_CONNECTIONS + 1);
    }

    #[test]
    fn unstarted_worker_releases_its_reserved_connection_slot() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut slots: Vec<_> = (0..DEFAULT_MAX_CONNECTIONS).map(|_| ConnectionSlot::reserve(&active).unwrap()).collect();
        assert!(ConnectionSlot::reserve(&active).is_none());
        assert_eq!(active.load(Ordering::Acquire), DEFAULT_MAX_CONNECTIONS);
        let slot = slots.pop().unwrap();
        let unstarted_worker = move || drop(slot);
        // std::thread drops the owned worker closure when spawning fails.
        drop(unstarted_worker);
        assert_eq!(active.load(Ordering::Acquire), DEFAULT_MAX_CONNECTIONS - 1);
        let slot = ConnectionSlot::reserve(&active).unwrap();
        drop(slot); drop(slots);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn target_parser_requires_a_port_and_accepts_ipv4_and_bracketed_host() {
        assert_eq!(split_target("127.0.0.1:443").unwrap(), ("127.0.0.1".into(), 443));
        assert_eq!(split_target("[::1]:80").unwrap(), ("::1".into(), 80));
        assert!(split_target("example.com").is_err());
    }

    #[test]
    fn explicit_chain_parser_preserves_protocol_and_endpoint() {
        assert_eq!(parse_chain("http://127.0.0.1:7890").unwrap(), Some(ChainProxy { kind: ChainKind::Http, host: "127.0.0.1".into(), port: 7890 }));
        assert_eq!(parse_chain("socks5://127.0.0.1:7891").unwrap(), Some(ChainProxy { kind: ChainKind::Socks5, host: "127.0.0.1".into(), port: 7891 }));
        assert_eq!(parse_chain("none").unwrap(), None);
    }

    #[test]
    fn published_paths_contain_only_connected_non_loopback_ipv4_sessions() {
        let mut sessions = [SessionState::new(), SessionState::new()];
        sessions[Mode::Pppoe.index()].connected = true;
        sessions[Mode::Pppoe.index()].stats.ipv4 = "198.51.100.20".into();
        sessions[Mode::Dhcp.index()].connected = true;
        sessions[Mode::Dhcp.index()].stats.ipv4 = "127.0.0.1".into();
        update_from_sessions(&sessions);
        assert_eq!(snapshot_paths(), vec![PathInfo { mode: Mode::Pppoe, source: "198.51.100.20".parse().unwrap() }]);
    }

    #[test]
    fn socks5_handshake_rejects_crlf_and_control_bytes_in_domain() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let mut domain = b"evil.com\r\nX-Inject: 1".to_vec();
            let mut req = vec![0x01, 0x00];
            s.write_all(&req).unwrap();
            let mut ack = [0u8; 2];
            s.read_exact(&mut ack).unwrap();
            req.clear();
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, domain.len() as u8]);
            req.append(&mut domain);
            req.extend_from_slice(&80u16.to_be_bytes());
            s.write_all(&req).unwrap();
        });
        let (mut server, _) = listener.accept().unwrap();
        let err = socks5_handshake(&mut server).unwrap_err();
        assert!(err.contains("无效"), "unexpected error: {err}");
        client.join().unwrap();
    }
}
