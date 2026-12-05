//! Explicit Windows Wintun operations. Merely compiling/importing this module
//! loads no DLL, installs no driver, and creates no adapter.
//!
//! ABI source: https://git.zx2c4.com/wintun/tree/api/wintun.h (0.14 API).
//! Adapter/session handles and receive buffers are paired by RAII. An event
//! returned by WintunGetReadWaitEvent is borrowed and is never CloseHandle'd.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ops::Deref;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, Prefix};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::time::Duration;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_NO_MORE_ITEMS,
    HANDLE, HMODULE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

pub const MIN_RING_CAPACITY: u32 = 0x20000;
pub const MAX_RING_CAPACITY: u32 = 0x4000000;
pub const MAX_PACKET_SIZE: usize = 0xffff;

type Handle = *mut c_void;
type CreateAdapterFn = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Handle;
type CloseAdapterFn = unsafe extern "system" fn(Handle);
type GetAdapterLuidFn = unsafe extern "system" fn(Handle, *mut NET_LUID_LH);
type StartSessionFn = unsafe extern "system" fn(Handle, u32) -> Handle;
type EndSessionFn = unsafe extern "system" fn(Handle);
type GetReadWaitEventFn = unsafe extern "system" fn(Handle) -> HANDLE;
type ReceivePacketFn = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type ReleaseReceivePacketFn = unsafe extern "system" fn(Handle, *const u8);
type AllocateSendPacketFn = unsafe extern "system" fn(Handle, u32) -> *mut u8;
type SendPacketFn = unsafe extern "system" fn(Handle, *const u8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WintunError {
    pub operation: &'static str,
    /// The return value of an API returning WIN32_ERROR, or immediate GetLastError.
    pub win32_code: Option<u32>,
    pub detail: &'static str,
}

impl std::fmt::Display for WintunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.operation, self.detail)?;
        if let Some(code) = self.win32_code {
            write!(f, " (win32={code})")?;
        }
        Ok(())
    }
}

impl std::error::Error for WintunError {}

fn invalid(operation: &'static str, detail: &'static str) -> WintunError {
    WintunError {
        operation,
        win32_code: None,
        detail,
    }
}

fn last_error(operation: &'static str, detail: &'static str) -> WintunError {
    WintunError {
        operation,
        win32_code: Some(unsafe { GetLastError() }),
        detail,
    }
}

fn adapter_string(value: &str, operation: &'static str) -> Result<Vec<u16>, WintunError> {
    let mut wide = value.encode_utf16().collect::<Vec<_>>();
    if wide.is_empty() || wide.len() > 127 || wide.contains(&0) {
        return Err(invalid(
            operation,
            "adapter name/type must be 1..127 UTF-16 units without NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

struct Library(HMODULE);

impl Library {
    fn unload(mut self) -> Result<(), WintunError> {
        let module = std::mem::replace(&mut self.0, ptr::null_mut());
        if !module.is_null() && unsafe { FreeLibrary(module) } == 0 {
            return Err(last_error(
                "FreeLibrary/Wintun",
                "unloading the Wintun DLL failed",
            ));
        }
        Ok(())
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // Best-effort fallback: Drop cannot return FreeLibrary's error.
            unsafe { FreeLibrary(self.0) };
        }
    }
}

struct Api {
    _library: Library,
    create_adapter: CreateAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    start_session: StartSessionFn,
    end_session: EndSessionFn,
    get_read_wait_event: GetReadWaitEventFn,
    receive_packet: ReceivePacketFn,
    release_receive_packet: ReleaseReceivePacketFn,
    allocate_send_packet: AllocateSendPacketFn,
    send_packet: SendPacketFn,
}

// The module and its immutable function table remain loaded while any handle
// owns this Arc. Wintun's packet APIs are documented as thread-safe.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

#[derive(Clone)]
pub struct Wintun {
    api: Arc<Api>,
}

impl Wintun {
    /// Load one explicit, absolute local DLL path. Dependency search is confined
    /// to that DLL's directory and System32; the current directory is not searched.
    /// This loads code but does not create an adapter or start a driver session.
    pub fn load(path: &Path) -> Result<Self, WintunError> {
        if !path.is_absolute()
            || !matches!(path.components().next(), Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        {
            return Err(invalid(
                "LoadLibraryExW",
                "requires an absolute local drive path; UNC paths are excluded",
            ));
        }
        let path = path.canonicalize().map_err(|error| WintunError {
            operation: "LoadLibraryExW/path",
            win32_code: error.raw_os_error().map(|code| code as u32),
            detail: "DLL path cannot be resolved",
        })?;
        if !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        {
            return Err(invalid(
                "LoadLibraryExW/path",
                "resolved DLL path is not on a local drive",
            ));
        }
        let mut wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
        if wide.contains(&0) {
            return Err(invalid("LoadLibraryExW", "DLL path contains NUL"));
        }
        wide.push(0);
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(last_error(
                "LoadLibraryExW",
                "loading the explicit Wintun DLL failed",
            ));
        }
        let library = Library(module);
        macro_rules! resolve {
            ($name:literal, $kind:ty) => {{
                let pointer = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }
                    .ok_or_else(|| {
                        last_error(
                            concat!("GetProcAddress/", $name),
                            "required Wintun export is missing",
                        )
                    })?;
                // Every concrete signature follows wintun.h's WINAPI typedef.
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(pointer)
                }
            }};
        }
        Ok(Self {
            api: Arc::new(Api {
                create_adapter: resolve!("WintunCreateAdapter", CreateAdapterFn),
                close_adapter: resolve!("WintunCloseAdapter", CloseAdapterFn),
                get_adapter_luid: resolve!("WintunGetAdapterLUID", GetAdapterLuidFn),
                start_session: resolve!("WintunStartSession", StartSessionFn),
                end_session: resolve!("WintunEndSession", EndSessionFn),
                get_read_wait_event: resolve!("WintunGetReadWaitEvent", GetReadWaitEventFn),
                receive_packet: resolve!("WintunReceivePacket", ReceivePacketFn),
                release_receive_packet: resolve!(
                    "WintunReleaseReceivePacket",
                    ReleaseReceivePacketFn
                ),
                allocate_send_packet: resolve!("WintunAllocateSendPacket", AllocateSendPacketFn),
                send_packet: resolve!("WintunSendPacket", SendPacketFn),
                _library: library,
            }),
        })
    }

    /// Explicit system write: this may install the signed Wintun driver and
    /// creates an adapter. CloseAdapter removes this newly created adapter.
    pub fn create_adapter(
        &self,
        name: &str,
        tunnel_type: &str,
        requested_guid: Option<&GUID>,
    ) -> Result<Adapter, WintunError> {
        let name = adapter_string(name, "WintunCreateAdapter/name")?;
        let tunnel_type = adapter_string(tunnel_type, "WintunCreateAdapter/type")?;
        let raw = unsafe {
            (self.api.create_adapter)(
                name.as_ptr(),
                tunnel_type.as_ptr(),
                requested_guid.map_or(ptr::null(), |guid| guid),
            )
        };
        let handle = NonNull::new(raw).ok_or_else(|| {
            last_error(
                "WintunCreateAdapter",
                "adapter creation failed; elevation may be required",
            )
        })?;
        Ok(Adapter {
            inner: Arc::new(AdapterInner {
                api: self.api.clone(),
                handle,
            }),
        })
    }

    /// Optional observable unload after dropping every Adapter/Session/clone.
    /// The fallback Drop path is best-effort because destructors cannot fail.
    pub fn unload(self) -> Result<(), WintunError> {
        let api = Arc::try_unwrap(self.api).map_err(|_| {
            invalid(
                "FreeLibrary/Wintun",
                "DLL remains referenced by an adapter, session or loader clone",
            )
        })?;
        api._library.unload()
    }
}

struct AdapterInner {
    api: Arc<Api>,
    handle: NonNull<c_void>,
}

// The adapter is immutable after creation; final CloseAdapter runs only after
// all Sessions (which retain an Arc) and Adapter clones have been dropped.
unsafe impl Send for AdapterInner {}
unsafe impl Sync for AdapterInner {}

impl Drop for AdapterInner {
    fn drop(&mut self) {
        unsafe { (self.api.close_adapter)(self.handle.as_ptr()) };
    }
}

#[derive(Clone)]
pub struct Adapter {
    inner: Arc<AdapterInner>,
}

impl Adapter {
    pub fn luid(&self) -> u64 {
        let mut luid = NET_LUID_LH { Value: 0 };
        unsafe { (self.inner.api.get_adapter_luid)(self.inner.handle.as_ptr(), &mut luid) };
        unsafe { luid.Value }
    }

    pub fn interface_index(&self) -> Result<u32, WintunError> {
        let luid = NET_LUID_LH { Value: self.luid() };
        let mut index = 0;
        let code = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        if code != 0 {
            return Err(WintunError {
                operation: "ConvertInterfaceLuidToIndex",
                win32_code: Some(code),
                detail: "LUID did not resolve to an interface index",
            });
        }
        Ok(index)
    }

    pub fn start_session(&self, capacity: u32) -> Result<Session, WintunError> {
        if !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity)
            || !capacity.is_power_of_two()
        {
            return Err(invalid(
                "WintunStartSession",
                "capacity must be a power of two in 128 KiB..64 MiB",
            ));
        }
        let raw = unsafe { (self.inner.api.start_session)(self.inner.handle.as_ptr(), capacity) };
        let handle = NonNull::new(raw)
            .ok_or_else(|| last_error("WintunStartSession", "ring/session creation failed"))?;
        Ok(Session {
            inner: Arc::new(SessionInner {
                adapter: self.inner.clone(),
                handle,
            }),
        })
    }

    /// Releases this clone. Final cleanup occurs after all sessions/clones end.
    /// WintunCloseAdapter returns void; verify OS removal separately if needed.
    pub fn close(self) {
        drop(self);
    }
}

struct SessionInner {
    adapter: Arc<AdapterInner>,
    handle: NonNull<c_void>,
}

// Receive/release and allocate/send are thread-safe per the official API.
// Buffer leases borrow Session, so final EndSession cannot race a live lease.
unsafe impl Send for SessionInner {}
unsafe impl Sync for SessionInner {}

impl Drop for SessionInner {
    fn drop(&mut self) {
        unsafe { (self.adapter.api.end_session)(self.handle.as_ptr()) };
    }
}

#[derive(Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
}

impl Session {
    pub fn read_wait_event(&self) -> Result<ReadWaitEvent<'_>, WintunError> {
        let handle =
            unsafe { (self.inner.adapter.api.get_read_wait_event)(self.inner.handle.as_ptr()) };
        if handle.is_null() {
            return Err(last_error(
                "WintunGetReadWaitEvent",
                "session returned a null read event",
            ));
        }
        Ok(ReadWaitEvent {
            handle,
            _session: self,
        })
    }

    /// None means ERROR_NO_MORE_ITEMS, not a broken connection. Wait on the
    /// borrowed read event and retry. Other failures retain their Win32 cause.
    pub fn receive_packet(&self) -> Result<Option<ReceivedPacket<'_>>, WintunError> {
        let mut length = 0;
        let pointer = unsafe {
            (self.inner.adapter.api.receive_packet)(self.inner.handle.as_ptr(), &mut length)
        };
        let Some(pointer) = NonNull::new(pointer) else {
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(None);
            }
            return Err(WintunError {
                operation: "WintunReceivePacket",
                win32_code: Some(code),
                detail: if code == ERROR_HANDLE_EOF {
                    "adapter/session is terminating"
                } else {
                    "receive failed (possibly a corrupt ring)"
                },
            });
        };
        let packet = ReceivedPacket {
            session: self,
            pointer,
            length: length as usize,
        };
        if packet.length == 0 || packet.length > MAX_PACKET_SIZE {
            // Packet is released by Drop even when returned length is invalid.
            return Err(invalid(
                "WintunReceivePacket",
                "driver returned an invalid packet length",
            ));
        }
        Ok(Some(packet))
    }

    /// Copies a complete packet, then pairs AllocateSendPacket with SendPacket
    /// without exposing an uncommitted ring allocation that could be leaked.
    /// Success means queued to Wintun, not remote delivery confirmation.
    pub fn send_packet(&self, bytes: &[u8]) -> Result<(), WintunError> {
        if bytes.is_empty() || bytes.len() > MAX_PACKET_SIZE {
            return Err(invalid(
                "WintunAllocateSendPacket",
                "packet must contain 1..65535 bytes",
            ));
        }
        let pointer = unsafe {
            (self.inner.adapter.api.allocate_send_packet)(
                self.inner.handle.as_ptr(),
                bytes.len() as u32,
            )
        };
        let Some(pointer) = NonNull::new(pointer) else {
            let code = unsafe { GetLastError() };
            return Err(WintunError {
                operation: "WintunAllocateSendPacket",
                win32_code: Some(code),
                detail: match code {
                    ERROR_BUFFER_OVERFLOW => "send ring is full; retry after bounded backoff",
                    ERROR_HANDLE_EOF => "adapter/session is terminating",
                    _ => "send allocation failed",
                },
            });
        };
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), pointer.as_ptr(), bytes.len());
            (self.inner.adapter.api.send_packet)(self.inner.handle.as_ptr(), pointer.as_ptr());
        }
        Ok(())
    }

    /// Releases this clone. Final EndSession is ordered before CloseAdapter.
    pub fn end(self) {
        drop(self);
    }
}

pub struct ReadWaitEvent<'session> {
    handle: HANDLE,
    _session: &'session Session,
}

impl ReadWaitEvent<'_> {
    /// Borrowed handle: never pass it to CloseHandle.
    pub fn as_raw_handle(&self) -> HANDLE {
        self.handle
    }

    pub fn wait(&self, timeout: Duration) -> Result<bool, WintunError> {
        let milliseconds = timeout
            .as_nanos()
            .div_ceil(1_000_000)
            .min(u128::from(u32::MAX - 1)) as u32;
        match unsafe { WaitForSingleObject(self.handle, milliseconds) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            WAIT_FAILED => Err(last_error(
                "WaitForSingleObject/WintunRead",
                "waiting for the read event failed",
            )),
            _ => Err(invalid(
                "WaitForSingleObject/WintunRead",
                "unexpected event wait result",
            )),
        }
    }
}

pub struct ReceivedPacket<'session> {
    session: &'session Session,
    pointer: NonNull<u8>,
    length: usize,
}

impl Deref for ReceivedPacket<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // The driver owns this lease until ReleaseReceivePacket; the lifetime
        // keeps the Session alive, and Wintun guarantees this size of buffer.
        unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.length) }
    }
}

impl ReceivedPacket<'_> {
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for ReceivedPacket<'_> {
    fn drop(&mut self) {
        unsafe {
            (self.session.inner.adapter.api.release_receive_packet)(
                self.session.inner.handle.as_ptr(),
                self.pointer.as_ptr(),
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    static EVENTS: Mutex<Vec<&str>> = Mutex::new(Vec::new());
    static PACKET: [u8; 20] = [0x45; 20];
    static SEND_SIZE: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "system" fn create(_: *const u16, _: *const u16, _: *const GUID) -> Handle {
        EVENTS.lock().unwrap().push("create");
        NonNull::<u8>::dangling().as_ptr().cast()
    }
    unsafe extern "system" fn close(_: Handle) {
        EVENTS.lock().unwrap().push("close");
    }
    unsafe extern "system" fn luid(_: Handle, result: *mut NET_LUID_LH) {
        unsafe {
            *result = NET_LUID_LH { Value: 1234 };
        }
    }
    unsafe extern "system" fn start(_: Handle, _: u32) -> Handle {
        EVENTS.lock().unwrap().push("start");
        NonNull::<u8>::dangling().as_ptr().cast()
    }
    unsafe extern "system" fn end(_: Handle) {
        EVENTS.lock().unwrap().push("end");
    }
    unsafe extern "system" fn event(_: Handle) -> HANDLE {
        NonNull::<u8>::dangling().as_ptr().cast()
    }
    unsafe extern "system" fn receive(_: Handle, size: *mut u32) -> *mut u8 {
        unsafe {
            *size = PACKET.len() as u32;
        }
        PACKET.as_ptr().cast_mut()
    }
    unsafe extern "system" fn release(_: Handle, _: *const u8) {
        EVENTS.lock().unwrap().push("release");
    }
    unsafe extern "system" fn allocate(_: Handle, size: u32) -> *mut u8 {
        SEND_SIZE.store(size as usize, Ordering::SeqCst);
        Box::into_raw(vec![0u8; size as usize].into_boxed_slice()).cast()
    }
    unsafe extern "system" fn send(_: Handle, packet: *const u8) {
        let size = SEND_SIZE.load(Ordering::SeqCst);
        let bytes =
            unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(packet.cast_mut(), size)) };
        assert_eq!(&*bytes, &[0x45; 20]);
        EVENTS.lock().unwrap().push("send");
    }

    fn mock() -> Wintun {
        Wintun {
            api: Arc::new(Api {
                _library: Library(ptr::null_mut()),
                create_adapter: create,
                close_adapter: close,
                get_adapter_luid: luid,
                start_session: start,
                end_session: end,
                get_read_wait_event: event,
                receive_packet: receive,
                release_receive_packet: release,
                allocate_send_packet: allocate,
                send_packet: send,
            }),
        }
    }

    #[test]
    fn mock_ffi_pairs_buffers_and_orders_session_before_adapter_cleanup() {
        EVENTS.lock().unwrap().clear();
        let wintun = mock();
        let weak_api = Arc::downgrade(&wintun.api);
        let adapter = wintun.create_adapter("prototype", "test", None).unwrap();
        assert_eq!(adapter.luid(), 1234);
        assert!(adapter.start_session(MIN_RING_CAPACITY + 1).is_err());
        let session = adapter.start_session(MIN_RING_CAPACITY).unwrap();
        let packet = session.receive_packet().unwrap().unwrap();
        assert_eq!(&*packet, &[0x45; 20]);
        packet.release();
        session.send_packet(&[0x45; 20]).unwrap();
        assert!(session.send_packet(&[]).is_err());
        assert!(!session.read_wait_event().unwrap().as_raw_handle().is_null());
        adapter.close();
        drop(wintun);
        assert!(weak_api.upgrade().is_some());
        session.end();
        assert!(weak_api.upgrade().is_none());
        assert_eq!(
            *EVENTS.lock().unwrap(),
            ["create", "start", "release", "send", "end", "close"]
        );
    }

    #[test]
    fn invalid_inputs_never_load_or_create_anything() {
        assert!(Wintun::load(Path::new("wintun.dll")).is_err());
        assert!(Wintun::load(Path::new(r"\\server\share\wintun.dll")).is_err());
        assert!(adapter_string("", "test").is_err());
        assert!(adapter_string("bad\0name", "test").is_err());
        assert!(adapter_string(&"x".repeat(128), "test").is_err());
        assert_eq!(std::mem::size_of::<NET_LUID_LH>(), 8);
        assert_eq!(std::mem::size_of::<GUID>(), 16);
    }
}
