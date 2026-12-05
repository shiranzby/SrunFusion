//! Source/interface pinned sockets and cancellation shared by every session channel.
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::cell::RefCell;
use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex};
use std::time::{Duration, Instant};

struct Inner {
    cancelled: AtomicBool,
    deadline: Mutex<Option<Instant>>,
    sockets: Mutex<Vec<TcpStream>>,
}

#[derive(Clone)]
pub struct Cancellation(Arc<Inner>);

impl Default for Cancellation { fn default() -> Self { Self::new() } }
impl Cancellation {
    pub fn new() -> Self {
        let value = Self(Arc::new(Inner { cancelled: AtomicBool::new(false), deadline: Mutex::new(None), sockets: Mutex::new(Vec::new()) }));
        let weak = Arc::downgrade(&value.0);
        std::thread::spawn(move || loop {
            let Some(inner) = weak.upgrade() else { break };
            if inner.cancelled.load(Ordering::Acquire) { break; }
            let expired = inner.deadline.lock().unwrap().is_some_and(|end| Instant::now() >= end);
            if expired { Cancellation(inner).cancel(); break; }
            drop(inner);
            std::thread::sleep(Duration::from_millis(20));
        });
        value
    }
    pub fn set_deadline(&self, deadline: Option<Instant>) { *self.0.deadline.lock().unwrap() = deadline; }
    pub fn deadline(&self) -> Option<Instant> { *self.0.deadline.lock().unwrap() }
    pub fn is_cancelled(&self) -> bool { self.0.cancelled.load(Ordering::Acquire) }
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        for socket in self.0.sockets.lock().unwrap().iter() { let _ = socket.shutdown(Shutdown::Both); }
    }
    pub fn check(&self) -> io::Result<()> {
        if self.deadline().is_some_and(|end| Instant::now() >= end) {
            self.cancel();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "VPN session lease expired"));
        }
        if self.is_cancelled() { Err(io::Error::new(io::ErrorKind::Interrupted, "VPN operation cancelled")) } else { Ok(()) }
    }
    pub fn register(&self, socket: &TcpStream) -> io::Result<()> {
        self.check()?;
        let mut sockets = self.0.sockets.lock().unwrap();
        if self.is_cancelled() { let _ = socket.shutdown(Shutdown::Both); return Err(io::ErrorKind::Interrupted.into()); }
        // A session opens a small fixed set of channels. Refuse unbounded accumulation.
        if sockets.len() >= 64 { return Err(io::Error::other("VPN socket registry full")); }
        sockets.push(socket.try_clone()?);
        Ok(())
    }
    fn unregister(&self,address:SocketAddr) {
        self.0.sockets.lock().unwrap().retain(|socket|{
            if socket.local_addr().ok()==Some(address) {let _=socket.shutdown(Shutdown::Both);false}else{true}
        });
    }
}

/// API exchanges are short lived. Remove their cancellation clone when the
/// exchange ends, rather than keeping every SMS request alive until logout.
pub struct ConnectionGuard {cancel:Option<Cancellation>,address:Option<SocketAddr>}
pub fn connection_guard(socket:&TcpStream)->ConnectionGuard {ConnectionGuard{cancel:current(),address:socket.local_addr().ok()}}
impl Drop for ConnectionGuard {fn drop(&mut self){if let(Some(cancel),Some(address))=(&self.cancel,self.address){cancel.unregister(address);}}}

thread_local! { static CURRENT: RefCell<Option<Cancellation>> = const { RefCell::new(None) }; }
pub fn with_cancel<T>(cancel: &Cancellation, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<Cancellation>);
    impl Drop for Restore { fn drop(&mut self) { CURRENT.with(|slot| *slot.borrow_mut() = self.0.take()); } }
    let _restore = Restore(CURRENT.with(|slot| slot.replace(Some(cancel.clone()))));
    run()
}
pub fn current() -> Option<Cancellation> { CURRENT.with(|slot| slot.borrow().clone()) }

pub fn connect(target: Ipv4Addr, port: u16, source: Ipv4Addr, timeout: Duration) -> io::Result<TcpStream> {
    let cancel = current();
    if let Some(value) = &cancel { value.check()?; }
    let deadline = cancel.as_ref().and_then(Cancellation::deadline).unwrap_or_else(|| Instant::now()+timeout).min(Instant::now()+timeout);
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    pin_interface(&socket, source)?;
    socket.bind(&SockAddr::from(SocketAddr::new(source.into(), 0)))?;
    // Register BEFORE connecting. Nonblocking polling also notices cancellation
    // while the socket has not connected and shutdown() cannot wake it yet.
    if let Some(value) = &cancel { value.register(&socket.try_clone()?.into())?; }
    socket.set_nonblocking(true)?;
    let destination = SockAddr::from(SocketAddr::new(target.into(), port));
    let local_address=socket.local_addr()?.as_socket();
    let result=(||->io::Result<()> {match socket.connect(&destination) {
        Ok(()) => {},
        Err(error) if error.kind()==io::ErrorKind::WouldBlock || matches!(error.raw_os_error(), Some(36 | 10035 | 10036 | 10037 | 115)) => wait_connected(&socket,cancel.as_ref(),deadline)?,
        Err(error) => return Err(error),
    } Ok(())})();
    if let Err(error)=result {if let(Some(cancel),Some(address))=(&cancel,local_address){cancel.unregister(address);}return Err(error);}
    socket.set_nonblocking(false)?;
    let remaining=deadline.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).ok_or(io::ErrorKind::TimedOut)?;
    socket.set_read_timeout(Some(remaining))?;
    socket.set_write_timeout(Some(remaining))?;
    Ok(socket.into())
}

#[cfg(windows)]
fn wait_connected(socket:&Socket,cancel:Option<&Cancellation>,deadline:Instant)->io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{WSAPoll,WSAPOLLFD,WSAGetLastError,POLLOUT,POLLERR,POLLHUP,POLLNVAL,SOCKET_ERROR};
    loop {
        if let Some(value)=cancel{value.check()?;}
        let remaining=deadline.checked_duration_since(Instant::now()).ok_or(io::ErrorKind::TimedOut)?;
        let mut descriptor=WSAPOLLFD{fd:socket.as_raw_socket()as usize,events:POLLOUT,revents:0};
        let status=unsafe{WSAPoll(&mut descriptor,1,remaining.as_millis().clamp(1,50)as i32)};
        if status==SOCKET_ERROR{let error=io::Error::from_raw_os_error(unsafe{WSAGetLastError()});if error.kind()==io::ErrorKind::Interrupted{continue;}return Err(error);}
        if let Some(error)=socket.take_error()?{return Err(error);}
        if descriptor.revents&(POLLERR|POLLHUP|POLLNVAL)!=0{return Err(io::ErrorKind::ConnectionAborted.into());}
        // Windows can expose a peer address while connect is still pending.
        // Only writable readiness plus SO_ERROR=0 confirms a usable stream.
        if status>0&&descriptor.revents&POLLOUT!=0{return Ok(());}
    }
}
#[cfg(unix)]
fn wait_connected(socket: &Socket, cancel: Option<&Cancellation>, deadline: Instant) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    loop {
        if let Some(value) = cancel {
            value.check()?;
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        let mut descriptor = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let timeout_ms = remaining.as_millis().clamp(1, 50) as libc::c_int;
        let status = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if status < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if let Some(error) = socket.take_error()? {
            return Err(error);
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if status > 0 && descriptor.revents & libc::POLLOUT != 0 {
            return Ok(());
        }
    }
}
#[cfg(not(any(windows, unix)))]
fn wait_connected(_socket:&Socket,_cancel:Option<&Cancellation>,_deadline:Instant)->io::Result<()> {Err(io::ErrorKind::Unsupported.into())}

#[cfg(windows)]
fn pin_interface(socket: &Socket, source: Ipv4Addr) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_DNS_SERVER};
    use windows_sys::Win32::Networking::WinSock::{setsockopt, WSAGetLastError, AF_INET, IPPROTO_IP, IP_UNICAST_IF, SOCKET_ERROR};
    let mut size=16384u32;
    let mut storage=vec![0u64; (size as usize+7)/8];
    let flags=GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER;
    let mut result=unsafe {GetAdaptersAddresses(AF_INET as u32, flags, std::ptr::null(), storage.as_mut_ptr().cast(), &mut size)};
    if result==111 && size<=1024*1024 { storage.resize((size as usize+7)/8,0); result=unsafe {GetAdaptersAddresses(AF_INET as u32,flags,std::ptr::null(),storage.as_mut_ptr().cast(),&mut size)}; }
    if result!=0 {return Err(io::Error::from_raw_os_error(result as i32));}
    let mut current=storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut found=None;
    unsafe {
        while !current.is_null() {
            let adapter=&*current;
            if adapter.OperStatus==1 {
                let mut address=adapter.FirstUnicastAddress;
                while !address.is_null() {
                    let raw=(*address).Address.lpSockaddr;
                    if !raw.is_null() && (*raw).sa_family==AF_INET {
                        let bytes=std::slice::from_raw_parts(raw.cast::<u8>().add(4),4);
                        if bytes==source.octets() {found=Some(adapter.Anonymous1.Anonymous.IfIndex); break;}
                    }
                    address=(*address).Next;
                }
                if found.is_some() { break; }
            }
            current=adapter.Next;
        }
    }
    let index=found.filter(|index| *index!=0).ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable,"VPN source interface not found"))?.to_be();
    if unsafe {setsockopt(socket.as_raw_socket() as usize,IPPROTO_IP,IP_UNICAST_IF,(&index as *const u32).cast(),4)}==SOCKET_ERROR {return Err(io::Error::from_raw_os_error(unsafe {WSAGetLastError()}));}
    Ok(())
}
#[cfg(target_os = "macos")]
fn pin_interface(socket: &Socket, source: Ipv4Addr) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = IfAddrsGuard(addrs);
    let mut current = addrs;
    let mut found_index: Option<u32> = None;
    unsafe {
        while !current.is_null() {
            let entry = &*current;
            let is_up = (entry.ifa_flags as i32 & libc::IFF_UP) != 0;
            if is_up && !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
                if i32::from((*entry.ifa_addr).sa_family) == libc::AF_INET {
                    let sockaddr = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    let addr_bytes = sockaddr.sin_addr.s_addr.to_ne_bytes();
                    if addr_bytes == source.octets() {
                        let idx = libc::if_nametoindex(entry.ifa_name);
                        if idx != 0 {
                            found_index = Some(idx);
                            break;
                        }
                    }
                }
            }
            current = entry.ifa_next;
        }
    }
    let index = found_index
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "VPN source interface not found"))?;
    let opt = index as libc::c_uint;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&opt as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(any(windows, target_os = "macos")))]
fn pin_interface(_socket: &Socket, _source: Ipv4Addr)->io::Result<()> {Err(io::Error::new(io::ErrorKind::Unsupported,"Interface pinning required"))}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_shuts_registered_socket_and_rejects_late_registration() {
        let listener=std::net::TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
        let local=TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer,_)=listener.accept().unwrap();
        let token=Cancellation::new(); token.register(&local).unwrap(); token.cancel();
        peer.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut byte=[0];
        use std::io::Read;
        assert!(matches!(peer.read(&mut byte),Ok(0)|Err(_)));
        assert!(token.register(&local).is_err());
    }
    #[test]
    fn deadline_and_nested_context_restore_are_explicit() {
        let first=Cancellation::new(); let second=Cancellation::new();
        with_cancel(&first,|| {with_cancel(&second,|| {second.cancel(); assert!(current().unwrap().check().is_err());}); assert!(current().unwrap().check().is_ok());});
        assert!(current().is_none());
        first.set_deadline(Some(Instant::now()-Duration::from_secs(1)));
        assert_eq!(first.check().unwrap_err().kind(),io::ErrorKind::TimedOut);
    }
    #[test]
    fn short_lived_api_requests_release_the_socket_registry() {
        let token=Cancellation::new();
        for _ in 0..80 {
            let listener=std::net::TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
            let local=TcpStream::connect(listener.local_addr().unwrap()).unwrap();let (_peer,_)=listener.accept().unwrap();
            with_cancel(&token,||{token.register(&local).unwrap();let _registration=connection_guard(&local);assert_eq!(token.0.sockets.lock().unwrap().len(),1);});
            assert!(token.0.sockets.lock().unwrap().is_empty());
        }
    }
    #[test]
    fn refused_connections_are_not_published_as_usable_streams() {
        let listener=std::net::TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();let address=listener.local_addr().unwrap();drop(listener);
        for _ in 0..8 {
            let token=Cancellation::new();let result=with_cancel(&token,||connect(Ipv4Addr::LOCALHOST,address.port(),Ipv4Addr::LOCALHOST,Duration::from_secs(3)));
            assert!(result.is_err());assert_eq!(result.unwrap_err().kind(),io::ErrorKind::ConnectionRefused);token.cancel();
        }
    }
}
