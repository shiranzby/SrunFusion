//! Scoped TLS 1.1 compatibility for the L3IP channel.
//! Public OpenSSL 3 APIs, memory BIOs, and a leaf certificate pin established by
//! the normal Schannel connection. No application bytes are sent before the pin.

use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

type Ptr = *mut c_void;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(path: *const u16, file: Ptr, flags: u32) -> Ptr;
    fn GetProcAddress(module: Ptr, name: *const c_char) -> Ptr;
    fn FreeLibrary(module: Ptr) -> i32;
}

#[cfg(windows)]
struct Module(Ptr);
#[cfg(windows)]
impl Module {
    fn load(path: &Path) -> io::Result<Self> {
        let path = path.canonicalize()?;
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        // Only the selected library directory and normal Windows search roots.
        let handle = unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), 0x100 | 0x1000) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
    fn symbol(&self, name: &CStr) -> Ptr {
        unsafe { GetProcAddress(self.0, name.as_ptr()) }
    }
}
#[cfg(windows)]
impl Drop for Module {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

#[cfg(target_os = "macos")]
struct Module(Ptr);
#[cfg(target_os = "macos")]
impl Module {
    fn load(path: &Path) -> io::Result<Self> {
        use std::ffi::CString;
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let raw = canonical.to_string_lossy();
        let cstr = CString::new(raw.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid dylib path"))?;
        let handle = unsafe { libc::dlopen(cstr.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe {
                let ptr = libc::dlerror();
                if ptr.is_null() {
                    "dlopen failed".to_string()
                } else {
                    CStr::from_ptr(ptr).to_string_lossy().into_owned()
                }
            };
            return Err(io::Error::new(io::ErrorKind::NotFound, err));
        }
        Ok(Self(handle))
    }
    fn symbol(&self, name: &CStr) -> Ptr {
        unsafe { libc::dlsym(self.0, name.as_ptr()) }
    }
}
#[cfg(target_os = "macos")]
impl Drop for Module {
    fn drop(&mut self) {
        unsafe { libc::dlclose(self.0) };
    }
}

macro_rules! symbol {
    ($module:expr, $name:literal, $ty:ty) => {{
        let cname = unsafe { CStr::from_bytes_with_nul_unchecked(concat!($name, "\0").as_bytes()) };
        let address = $module.symbol(cname);
        if address.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                concat!("OpenSSL symbol ", $name),
            ));
        }
        unsafe { std::mem::transmute::<Ptr, $ty>(address) }
    }};
}

struct Api {
    _ssl_module: Module,
    _crypto_module: Module,
    method: unsafe extern "C" fn() -> Ptr,
    ctx_new: unsafe extern "C" fn(Ptr) -> Ptr,
    ctx_free: unsafe extern "C" fn(Ptr),
    ctx_cipher: unsafe extern "C" fn(Ptr, *const c_char) -> c_int,
    ctx_security: unsafe extern "C" fn(Ptr, c_int),
    ctx_ctrl: unsafe extern "C" fn(Ptr, c_int, c_long, Ptr) -> c_long,
    ctx_options: unsafe extern "C" fn(Ptr, u64) -> u64,
    ssl_new: unsafe extern "C" fn(Ptr) -> Ptr,
    ssl_free: unsafe extern "C" fn(Ptr),
    ssl_state: unsafe extern "C" fn(Ptr),
    ssl_bio: unsafe extern "C" fn(Ptr, Ptr, Ptr),
    handshake: unsafe extern "C" fn(Ptr) -> c_int,
    ssl_error: unsafe extern "C" fn(Ptr, c_int) -> c_int,
    ssl_read: unsafe extern "C" fn(Ptr, Ptr, c_int) -> c_int,
    ssl_write: unsafe extern "C" fn(Ptr, *const c_void, c_int) -> c_int,
    peer: unsafe extern "C" fn(Ptr) -> Ptr,
    version: unsafe extern "C" fn(Ptr) -> *const c_char,
    cipher: unsafe extern "C" fn(Ptr) -> Ptr,
    cipher_name: unsafe extern "C" fn(Ptr) -> *const c_char,
    cipher_find: unsafe extern "C" fn(Ptr, *const u8) -> Ptr,
    session_new: unsafe extern "C" fn() -> Ptr,
    session_free: unsafe extern "C" fn(Ptr),
    session_id: unsafe extern "C" fn(Ptr, *const u8, c_uint) -> c_int,
    session_version: unsafe extern "C" fn(Ptr, c_int) -> c_int,
    session_cipher: unsafe extern "C" fn(Ptr, Ptr) -> c_int,
    session_key: unsafe extern "C" fn(Ptr, *const u8, usize) -> c_int,
    set_session: unsafe extern "C" fn(Ptr, Ptr) -> c_int,
    get_session: unsafe extern "C" fn(Ptr) -> Ptr,
    get_session_id: unsafe extern "C" fn(Ptr, *mut c_uint) -> *const u8,
    bio_method: unsafe extern "C" fn() -> Ptr,
    bio_new: unsafe extern "C" fn(Ptr) -> Ptr,
    bio_free: unsafe extern "C" fn(Ptr) -> c_int,
    bio_pending: unsafe extern "C" fn(Ptr) -> usize,
    bio_read: unsafe extern "C" fn(Ptr, Ptr, c_int) -> c_int,
    bio_write: unsafe extern "C" fn(Ptr, *const c_void, c_int) -> c_int,
    error_get: unsafe extern "C" fn() -> c_ulong,
    error_string: unsafe extern "C" fn(c_ulong, *mut c_char, usize),
    x509_free: unsafe extern "C" fn(Ptr),
    x509_der: unsafe extern "C" fn(Ptr, *mut *mut u8) -> c_int,
}

impl Api {
    #[cfg(all(windows, target_arch = "aarch64"))]
    const CRYPTO_LIB: &'static str = "libcrypto-3-arm64.dll";
    #[cfg(all(windows, not(target_arch = "aarch64")))]
    const CRYPTO_LIB: &'static str = "libcrypto-3-x64.dll";
    #[cfg(all(windows, target_arch = "aarch64"))]
    const SSL_LIB: &'static str = "libssl-3-arm64.dll";
    #[cfg(all(windows, not(target_arch = "aarch64")))]
    const SSL_LIB: &'static str = "libssl-3-x64.dll";
    #[cfg(target_os = "macos")]
    const CRYPTO_LIB: &'static str = "libcrypto.3.dylib";
    #[cfg(target_os = "macos")]
    const SSL_LIB: &'static str = "libssl.3.dylib";

    fn load(directory: &Path) -> io::Result<Self> {
        let crypto = Module::load(&directory.join(Self::CRYPTO_LIB))?;
        let ssl = Module::load(&directory.join(Self::SSL_LIB))?;
        Ok(Self {
            method: symbol!(ssl, "TLS_client_method", unsafe extern "C" fn() -> Ptr),
            ctx_new: symbol!(ssl, "SSL_CTX_new", unsafe extern "C" fn(Ptr) -> Ptr),
            ctx_free: symbol!(ssl, "SSL_CTX_free", unsafe extern "C" fn(Ptr)),
            ctx_cipher: symbol!(
                ssl,
                "SSL_CTX_set_cipher_list",
                unsafe extern "C" fn(Ptr, *const c_char) -> c_int
            ),
            ctx_security: symbol!(
                ssl,
                "SSL_CTX_set_security_level",
                unsafe extern "C" fn(Ptr, c_int)
            ),
            ctx_ctrl: symbol!(
                ssl,
                "SSL_CTX_ctrl",
                unsafe extern "C" fn(Ptr, c_int, c_long, Ptr) -> c_long
            ),
            ctx_options: symbol!(
                ssl,
                "SSL_CTX_set_options",
                unsafe extern "C" fn(Ptr, u64) -> u64
            ),
            ssl_new: symbol!(ssl, "SSL_new", unsafe extern "C" fn(Ptr) -> Ptr),
            ssl_free: symbol!(ssl, "SSL_free", unsafe extern "C" fn(Ptr)),
            ssl_state: symbol!(ssl, "SSL_set_connect_state", unsafe extern "C" fn(Ptr)),
            ssl_bio: symbol!(ssl, "SSL_set_bio", unsafe extern "C" fn(Ptr, Ptr, Ptr)),
            handshake: symbol!(ssl, "SSL_do_handshake", unsafe extern "C" fn(Ptr) -> c_int),
            ssl_error: symbol!(
                ssl,
                "SSL_get_error",
                unsafe extern "C" fn(Ptr, c_int) -> c_int
            ),
            ssl_read: symbol!(
                ssl,
                "SSL_read",
                unsafe extern "C" fn(Ptr, Ptr, c_int) -> c_int
            ),
            ssl_write: symbol!(
                ssl,
                "SSL_write",
                unsafe extern "C" fn(Ptr, *const c_void, c_int) -> c_int
            ),
            peer: symbol!(
                ssl,
                "SSL_get1_peer_certificate",
                unsafe extern "C" fn(Ptr) -> Ptr
            ),
            version: symbol!(
                ssl,
                "SSL_get_version",
                unsafe extern "C" fn(Ptr) -> *const c_char
            ),
            cipher: symbol!(
                ssl,
                "SSL_get_current_cipher",
                unsafe extern "C" fn(Ptr) -> Ptr
            ),
            cipher_name: symbol!(
                ssl,
                "SSL_CIPHER_get_name",
                unsafe extern "C" fn(Ptr) -> *const c_char
            ),
            cipher_find: symbol!(
                ssl,
                "SSL_CIPHER_find",
                unsafe extern "C" fn(Ptr, *const u8) -> Ptr
            ),
            session_new: symbol!(ssl, "SSL_SESSION_new", unsafe extern "C" fn() -> Ptr),
            session_free: symbol!(ssl, "SSL_SESSION_free", unsafe extern "C" fn(Ptr)),
            session_id: symbol!(
                ssl,
                "SSL_SESSION_set1_id",
                unsafe extern "C" fn(Ptr, *const u8, c_uint) -> c_int
            ),
            session_version: symbol!(
                ssl,
                "SSL_SESSION_set_protocol_version",
                unsafe extern "C" fn(Ptr, c_int) -> c_int
            ),
            session_cipher: symbol!(
                ssl,
                "SSL_SESSION_set_cipher",
                unsafe extern "C" fn(Ptr, Ptr) -> c_int
            ),
            session_key: symbol!(
                ssl,
                "SSL_SESSION_set1_master_key",
                unsafe extern "C" fn(Ptr, *const u8, usize) -> c_int
            ),
            set_session: symbol!(
                ssl,
                "SSL_set_session",
                unsafe extern "C" fn(Ptr, Ptr) -> c_int
            ),
            get_session: symbol!(ssl, "SSL_get_session", unsafe extern "C" fn(Ptr) -> Ptr),
            get_session_id: symbol!(
                ssl,
                "SSL_SESSION_get_id",
                unsafe extern "C" fn(Ptr, *mut c_uint) -> *const u8
            ),
            bio_method: symbol!(crypto, "BIO_s_mem", unsafe extern "C" fn() -> Ptr),
            bio_new: symbol!(crypto, "BIO_new", unsafe extern "C" fn(Ptr) -> Ptr),
            bio_free: symbol!(crypto, "BIO_free", unsafe extern "C" fn(Ptr) -> c_int),
            bio_pending: symbol!(
                crypto,
                "BIO_ctrl_pending",
                unsafe extern "C" fn(Ptr) -> usize
            ),
            bio_read: symbol!(
                crypto,
                "BIO_read",
                unsafe extern "C" fn(Ptr, Ptr, c_int) -> c_int
            ),
            bio_write: symbol!(
                crypto,
                "BIO_write",
                unsafe extern "C" fn(Ptr, *const c_void, c_int) -> c_int
            ),
            error_get: symbol!(crypto, "ERR_get_error", unsafe extern "C" fn() -> c_ulong),
            error_string: symbol!(
                crypto,
                "ERR_error_string_n",
                unsafe extern "C" fn(c_ulong, *mut c_char, usize)
            ),
            x509_free: symbol!(crypto, "X509_free", unsafe extern "C" fn(Ptr)),
            x509_der: symbol!(
                crypto,
                "i2d_X509",
                unsafe extern "C" fn(Ptr, *mut *mut u8) -> c_int
            ),
            _ssl_module: ssl,
            _crypto_module: crypto,
        })
    }

    fn error(&self, label: &str) -> io::Error {
        let mut message = label.to_owned();
        for _ in 0..4 {
            let code = unsafe { (self.error_get)() };
            if code == 0 {
                break;
            }
            let mut bytes = [0i8; 256];
            unsafe { (self.error_string)(code, bytes.as_mut_ptr(), bytes.len()) };
            message.push_str(": ");
            message.push_str(&unsafe { CStr::from_ptr(bytes.as_ptr()) }.to_string_lossy());
        }
        io::Error::other(message)
    }
}

struct State {
    api: Api,
    ctx: Ptr,
    ssl: Ptr,
    input: Ptr,
    output: Ptr,
    bios_attached: bool,
}
impl State {
    fn new(session_id: &[u8], directory: &Path) -> io::Result<Self> {
        if session_id.len() > 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "L3 TLS session id must be at most 32 bytes",
            ));
        }
        let api = Api::load(directory)?;
        let mut value = Self {
            api,
            ctx: ptr::null_mut(),
            ssl: ptr::null_mut(),
            input: ptr::null_mut(),
            output: ptr::null_mut(),
            bios_attached: false,
        };
        unsafe {
            value.ctx = (value.api.ctx_new)((value.api.method)());
            if value.ctx.is_null() {
                return Err(value.api.error("SSL_CTX_new"));
            }
            (value.api.ctx_security)(value.ctx, 0);
            if (value.api.ctx_ctrl)(value.ctx, 123, 0x0302, ptr::null_mut()) != 1
                || (value.api.ctx_ctrl)(value.ctx, 124, 0x0302, ptr::null_mut()) != 1
                || (value.api.ctx_cipher)(value.ctx, c"AES128-SHA:@SECLEVEL=0".as_ptr()) != 1
            {
                return Err(value
                    .api
                    .error("TLS 1.1/AES128 compatibility configuration"));
            }
            (value.api.ctx_options)(value.ctx, 0x4000); // SSL_OP_NO_TICKET
            value.ssl = (value.api.ssl_new)(value.ctx);
            if value.ssl.is_null() {
                return Err(value.api.error("SSL_new"));
            }
            value.input = (value.api.bio_new)((value.api.bio_method)());
            value.output = (value.api.bio_new)((value.api.bio_method)());
            if value.input.is_null() || value.output.is_null() {
                return Err(value.api.error("BIO_new"));
            }
            (value.api.ssl_bio)(value.ssl, value.input, value.output);
            value.bios_attached = true;
            (value.api.ssl_state)(value.ssl);
            if session_id.is_empty() {
                return Ok(value);
            }
            let session = (value.api.session_new)();
            if session.is_null() {
                return Err(value.api.error("SSL_SESSION_new"));
            }
            let cipher = (value.api.cipher_find)(value.ssl, [0u8, 0x2f].as_ptr());
            let mut padded_id = [0u8; 32];
            padded_id[..session_id.len()].copy_from_slice(session_id);
            let success = !cipher.is_null()
                && (value.api.session_id)(session, padded_id.as_ptr(), 32) == 1
                && (value.api.session_version)(session, 0x0302) == 1
                && (value.api.session_cipher)(session, cipher) == 1
                && (value.api.session_key)(session, [0u8; 48].as_ptr(), 48) == 1
                && (value.api.set_session)(value.ssl, session) == 1;
            (value.api.session_free)(session);
            if !success {
                return Err(value.api.error("custom L3IP session id"));
            }
        }
        Ok(value)
    }

    fn outgoing(&mut self) -> io::Result<Vec<u8>> {
        let pending = unsafe { (self.api.bio_pending)(self.output) };
        if pending > 256 * 1024 {
            return Err(io::Error::other("TLS output limit"));
        }
        let mut bytes = vec![0; pending];
        if pending != 0 {
            let read = unsafe {
                (self.api.bio_read)(self.output, bytes.as_mut_ptr().cast(), pending as c_int)
            };
            if read <= 0 {
                return Err(self.api.error("TLS output BIO"));
            }
            bytes.truncate(read as usize);
        }
        Ok(bytes)
    }

    fn incoming(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "L3 TLS socket closed",
            ));
        }
        let written = unsafe {
            (self.api.bio_write)(self.input, bytes.as_ptr().cast(), bytes.len() as c_int)
        };
        if written != bytes.len() as c_int {
            return Err(self.api.error("TLS input BIO"));
        }
        Ok(())
    }

    fn verify_pin(&self, expected: [u8; 32]) -> io::Result<()> {
        unsafe {
            let certificate = (self.api.peer)(self.ssl);
            if certificate.is_null() {
                return Err(self.api.error("TLS peer certificate missing"));
            }
            let size = (self.api.x509_der)(certificate, ptr::null_mut());
            if size <= 0 || size > 128 * 1024 {
                (self.api.x509_free)(certificate);
                return Err(io::Error::other("TLS peer certificate length invalid"));
            }
            let mut der = vec![0u8; size as usize];
            let mut at = der.as_mut_ptr();
            let result = (self.api.x509_der)(certificate, &mut at);
            (self.api.x509_free)(certificate);
            if result != size {
                return Err(self.api.error("TLS peer certificate DER"));
            }
            let actual: [u8; 32] = Sha256::digest(&der).into();
            if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "L3 certificate differs from Schannel-verified certificate",
                ));
            }
        }
        Ok(())
    }
}
impl Drop for State {
    fn drop(&mut self) {
        unsafe {
            if !self.ssl.is_null() {
                (self.api.ssl_free)(self.ssl);
            }
            if !self.bios_attached {
                if !self.input.is_null() {
                    (self.api.bio_free)(self.input);
                }
                if !self.output.is_null() {
                    (self.api.bio_free)(self.output);
                }
            }
            if !self.ctx.is_null() {
                (self.api.ctx_free)(self.ctx);
            }
        }
    }
}

pub struct LegacyTlsStream {
    state: State,
    socket: crate::wire::MeasuredStream,
}
// The SSL object is exclusively accessed via &mut self and may be moved to one
// worker thread. No Sync implementation or shared concurrent SSL access.
unsafe impl Send for LegacyTlsStream {}

impl LegacyTlsStream {
    pub fn default_openssl_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(directory)=std::env::current_exe().ok().and_then(|path|path.parent().map(Path::to_path_buf)) {
                for candidate in [directory.join("vpn-runtime"),directory] {
                    if candidate.join(Api::SSL_LIB).is_file()&&candidate.join(Api::CRYPTO_LIB).is_file(){return candidate;}
                }
            }
            return std::env::var_os("EASYCONNECT_OPENSSL_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("vpn-runtime"));
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(dir) = std::env::var_os("EASYCONNECT_OPENSSL_DIR").map(PathBuf::from) {
                if dir.join(Api::SSL_LIB).is_file() && dir.join(Api::CRYPTO_LIB).is_file() {
                    return dir;
                }
            }
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Some(exe_dir) = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
            {
                if let Some(contents) = exe_dir.parent() {
                    candidates.push(contents.join("Frameworks"));
                }
                candidates.push(exe_dir.join("vpn-runtime"));
                candidates.push(exe_dir);
            }
            candidates.push(PathBuf::from("/opt/homebrew/opt/openssl@3/lib"));
            candidates.push(PathBuf::from("/usr/local/opt/openssl@3/lib"));
            candidates.push(PathBuf::from("/opt/local/lib"));
            for candidate in candidates {
                if candidate.join(Api::SSL_LIB).is_file() && candidate.join(Api::CRYPTO_LIB).is_file() {
                    return candidate;
                }
            }
            PathBuf::from("/opt/homebrew/opt/openssl@3/lib")
        }
    }

    #[cfg(test)]
    fn test_openssl_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(dir) = std::env::var_os("EASYCONNECT_OPENSSL_DIR").map(PathBuf::from) {
                if dir.join(Api::SSL_LIB).is_file() && dir.join(Api::CRYPTO_LIB).is_file() {
                    return dir;
                }
            }
            let outputs_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .join("outputs");
            if let Ok(entries) = std::fs::read_dir(&outputs_dir) {
                let mut candidates: Vec<PathBuf> = entries
                    .filter_map(|entry| entry.ok().map(|item| item.path().join("vpn-runtime")))
                    .filter(|dir| {
                        dir.join(Api::SSL_LIB).is_file()
                            && dir.join(Api::CRYPTO_LIB).is_file()
                    })
                    .collect();
                candidates.sort();
                if let Some(latest) = candidates.pop() {
                    return latest;
                }
            }
        }
        Self::default_openssl_dir()
    }

    pub fn connect(
        socket: TcpStream,
        session_id: &[u8],
        expected_der_sha256: [u8; 32],
    ) -> io::Result<Self> {
        Self::connect_with_dir(
            socket,
            session_id,
            expected_der_sha256,
            &Self::default_openssl_dir(),
        )
    }

    /// Ordinary TLS 1.1 hello for the configuration/token connection.
    pub fn connect_portal(socket: TcpStream, expected_der_sha256: [u8; 32]) -> io::Result<Self> {
        Self::connect_with_dir(
            socket,
            &[],
            expected_der_sha256,
            &Self::default_openssl_dir(),
        )
    }

    /// Token context used by the public EasyConnect reimplementations. The
    /// source session ID and returned context must remain in process memory.
    pub fn session_context32(&self) -> io::Result<[u8; 32]> {
        unsafe {
            let session = (self.state.api.get_session)(self.state.ssl);
            if session.is_null() {
                return Err(self.state.api.error("TLS session missing"));
            }
            let mut size = 0u32;
            let bytes = (self.state.api.get_session_id)(session, &mut size);
            if bytes.is_null() || !(16..=32).contains(&size) {
                return Err(io::Error::other(
                    "TLS ServerHello session id must be 16..32 bytes",
                ));
            }
            let id = std::slice::from_raw_parts(bytes, size as usize);
            let mut context = [0u8; 32];
            const HEX: &[u8; 16] = b"0123456789abcdef";
            for index in 0..31 {
                let byte = id[index / 2];
                context[index] =
                    HEX[usize::from(if index % 2 == 0 { byte >> 4 } else { byte & 15 })];
            }
            Ok(context)
        }
    }

    pub fn connect_with_dir(
        socket: TcpStream,
        session_id: &[u8],
        expected_der_sha256: [u8; 32],
        openssl_dir: &Path,
    ) -> io::Result<Self> {
        let state = State::new(session_id, openssl_dir)?;
        let previous_read = socket.read_timeout()?;
        let previous_write = socket.write_timeout()?;
        let mut value = Self { state, socket:crate::wire::MeasuredStream::new(socket) };
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "L3 TLS handshake deadline")
                })?;
            value.socket.set_read_timeout(Some(remaining))?;
            value.socket.set_write_timeout(Some(remaining))?;
            let result = unsafe { (value.state.api.handshake)(value.state.ssl) };
            let error = unsafe { (value.state.api.ssl_error)(value.state.ssl, result) };
            value.flush_output()?;
            if result == 1 {
                break;
            }
            if error == 2 {
                value.read_input()?;
            } else if error != 3 {
                return Err(value.state.api.error("L3 TLS handshake"));
            }
        }
        value.state.verify_pin(expected_der_sha256)?;
        value.socket.set_read_timeout(previous_read)?;
        value.socket.set_write_timeout(previous_write)?;
        Ok(value)
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.socket
    }

    pub fn negotiated_version(&self) -> String {
        unsafe { CStr::from_ptr((self.state.api.version)(self.state.ssl)) }
            .to_string_lossy()
            .into_owned()
    }

    pub fn negotiated_cipher(&self) -> String {
        unsafe {
            CStr::from_ptr((self.state.api.cipher_name)((self.state.api.cipher)(
                self.state.ssl,
            )))
        }
        .to_string_lossy()
        .into_owned()
    }

    fn flush_output(&mut self) -> io::Result<()> {
        self.socket.write_all(&self.state.outgoing()?)
    }

    fn read_input(&mut self) -> io::Result<()> {
        let mut data = [0u8; 16 * 1024];
        let count = self.socket.read(&mut data)?;
        self.state.incoming(&data[..count])
    }
}

impl Read for LegacyTlsStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            let result = unsafe {
                (self.state.api.ssl_read)(
                    self.state.ssl,
                    buffer.as_mut_ptr().cast(),
                    buffer.len().min(c_int::MAX as usize) as c_int,
                )
            };
            let error = unsafe { (self.state.api.ssl_error)(self.state.ssl, result) };
            self.flush_output()?;
            if result > 0 {
                return Ok(result as usize);
            }
            match error {
                2 => self.read_input()?,
                3 => {}
                6 => return Ok(0),
                _ => return Err(self.state.api.error("L3 TLS read")),
            }
        }
    }
}
impl Write for LegacyTlsStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            let result = unsafe {
                (self.state.api.ssl_write)(
                    self.state.ssl,
                    buffer.as_ptr().cast(),
                    buffer.len().min(16 * 1024) as c_int,
                )
            };
            let error = unsafe { (self.state.api.ssl_error)(self.state.ssl, result) };
            self.flush_output()?;
            if result > 0 {
                return Ok(result as usize);
            }
            match error {
                2 => self.read_input()?,
                3 => {}
                _ => return Err(self.state.api.error("L3 TLS write")),
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flush_output()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCompatibilityReport {
    pub tls_version: String,
    pub cipher: String,
    pub schannel_verified: bool,
    pub pin_matched: bool,
    pub wrong_pin_rejected: bool,
}

/// Unauthenticated compatibility check: no HTTP request, credentials, token, or
/// L3 admission request is transmitted on any of these connections.
pub fn run_tls_compat(
    host: &str,
    target: Ipv4Addr,
    source: Ipv4Addr,
) -> io::Result<TlsCompatibilityReport> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    fn bound(target: Ipv4Addr, source: Ipv4Addr) -> io::Result<TcpStream> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_read_timeout(Some(Duration::from_secs(6)))?;
        socket.set_write_timeout(Some(Duration::from_secs(6)))?;
        socket.bind(&SockAddr::from(SocketAddr::new(IpAddr::V4(source), 0)))?;
        socket.connect_timeout(
            &SockAddr::from(SocketAddr::new(IpAddr::V4(target), 443)),
            Duration::from_secs(6),
        )?;
        Ok(socket.into())
    }
    let verified = native_tls::TlsConnector::new()
        .map_err(io::Error::other)?
        .connect(host, bound(target, source)?)
        .map_err(io::Error::other)?;
    let der = verified
        .peer_certificate()
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("Schannel peer certificate missing"))?
        .to_der()
        .map_err(io::Error::other)?;
    let expected: [u8; 32] = Sha256::digest(der).into();
    drop(verified);
    let legacy = LegacyTlsStream::connect(bound(target, source)?, b"L3IP", expected)?;
    let mut report = TlsCompatibilityReport {
        tls_version: legacy.negotiated_version(),
        cipher: legacy.negotiated_cipher(),
        schannel_verified: true,
        pin_matched: true,
        wrong_pin_rejected: false,
    };
    drop(legacy);
    let mut wrong_pin = expected;
    wrong_pin[0] ^= 1;
    match LegacyTlsStream::connect(bound(target, source)?, b"L3IP", wrong_pin) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            report.wrong_pin_rejected = true;
        }
        Err(error) => return Err(error),
        Ok(_) => return Err(io::Error::other("wrong TLS certificate pin was accepted")),
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portal_hello_has_no_custom_session_id() {
        let mut state = State::new(&[], &LegacyTlsStream::test_openssl_dir()).unwrap();
        let result = unsafe { (state.api.handshake)(state.ssl) };
        assert_eq!(unsafe { (state.api.ssl_error)(state.ssl, result) }, 2);
        let hello = state.outgoing().unwrap();
        assert_eq!(hello[43], 0);
    }
    #[test]
    fn public_session_apis_emit_custom_id_in_first_client_hello() {
        let mut state = State::new(b"L3IP", &LegacyTlsStream::test_openssl_dir()).unwrap();
        let result = unsafe { (state.api.handshake)(state.ssl) };
        assert_eq!(unsafe { (state.api.ssl_error)(state.ssl, result) }, 2);
        let hello = state.outgoing().unwrap();
        assert_eq!(hello[0], 22);
        assert_eq!(hello[43], 32);
        assert_eq!(
            &hello[44..76],
            &[
                b'L', b'3', b'I', b'P', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
    }
}
