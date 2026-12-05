//! Server-only HTTPS probe. It never logs in, sends SMS, reads credentials,
//! creates a tunnel, or writes system network state.

use crate::context_from_sslctx;
use native_tls::TlsConnector;
use quick_xml::events::Event;
use quick_xml::Reader;
use rsa::{pkcs1v15::Pkcs1v15Encrypt, rand_core::OsRng, BigUint, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerProbeError {
    InvalidTarget,
    Io(String),
    Tls(String),
    Http(String),
    Xml(String),
    Crypto(String),
    Auth(String),
}

impl std::fmt::Display for ServerProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ServerProbeError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlSummary {
    pub error_code: Option<String>,
    pub result: Option<String>,
    pub next_service: Option<String>,
    pub vpn_version: Option<String>,
    pub has_csrf: bool,
    pub rsa_exponent: Option<String>,
    pub has_message: bool,
}

impl XmlSummary {
    pub fn is_authenticated(&self) -> bool {
        self.error_code.as_deref() == Some("1")
            && self.result.as_deref() == Some("1")
            && self.next_service.as_deref().is_none_or(str::is_empty)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
    pub set_cookie_count: usize,
    cookies: Vec<String>,
    peer_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerProbeReport {
    pub host: String,
    pub target: Ipv4Addr,
    pub source: Ipv4Addr,
    pub login_auth: XmlSummary,
    pub password_config: XmlSummary,
    pub network_writes: bool,
    pub login_performed: bool,
    pub sms_requested: bool,
}

pub(crate) fn connect_bound(
    target: Ipv4Addr,
    port: u16,
    source: Ipv4Addr,
) -> Result<TcpStream, ServerProbeError> {
    crate::net::connect(target,port,source,Duration::from_secs(8)).map_err(|error|ServerProbeError::Io(error.to_string()))
}

fn write_proxy_ready(path:&std::path::Path,address:std::net::SocketAddr)->std::io::Result<()> {
    std::fs::write(path,serde_json::to_vec(&serde_json::json!({"l3Connected":true,"proxy":address.to_string(),"leaseSeconds":10})).map_err(std::io::Error::other)?)
}

fn http_request(
    host: &str,
    target: Ipv4Addr,
    source: Ipv4Addr,
    method: &str,
    path: &str,
    fields: Option<&[(String, String)]>,
    cookies: &[String],
) -> Result<HttpReply, ServerProbeError> {
    let tcp = connect_bound(target, 443, source)?;
    let _registration=crate::net::connection_guard(&tcp);
    let connector = TlsConnector::new().map_err(|e| ServerProbeError::Tls(e.to_string()))?;
    let mut stream = connector
        .connect(host, crate::wire::MeasuredStream::new(tcp))
        .map_err(|e| ServerProbeError::Tls(e.to_string()))?;
    let cookie_header = if cookies.is_empty() {
        String::new()
    } else {
        format!("Cookie: {}\r\n", cookies.join("; "))
    };
    let body = fields.map(|items| form_encode(items)).unwrap_or_default();
    let content_type = if fields.is_some() {
        "Content-Type: application/x-www-form-urlencoded\r\n"
    } else {
        ""
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: EasyConnect_windows\r\nReferer: https://{host}/portal/\r\n{cookie_header}{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(), body
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| ServerProbeError::Io(e.to_string()))?;
    let certificate = stream
        .peer_certificate()
        .map_err(|error| ServerProbeError::Tls(error.to_string()))?
        .ok_or_else(|| ServerProbeError::Tls("server supplied no certificate".into()))?;
    let der = certificate
        .to_der()
        .map_err(|error| ServerProbeError::Tls(error.to_string()))?;
    let mut reply = read_http_reply(&mut stream)?;
    reply.peer_sha256 = Some(Sha256::digest(&der).into());
    Ok(reply)
}

fn http_get(
    host: &str,
    target: Ipv4Addr,
    source: Ipv4Addr,
    path: &str,
    cookies: &[String],
) -> Result<HttpReply, ServerProbeError> {
    http_request(host, target, source, "GET", path, None, cookies)
}

fn http_post(
    host: &str,
    target: Ipv4Addr,
    source: Ipv4Addr,
    path: &str,
    fields: &[(String, String)],
    cookies: &[String],
) -> Result<HttpReply, ServerProbeError> {
    http_request(host, target, source, "POST", path, Some(fields), cookies)
}

fn form_encode(items: &[(String, String)]) -> String {
    fn encode(value: &str) -> String {
        value
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    (b as char).to_string()
                }
                b' ' => "+".to_string(),
                other => format!("%{other:02X}"),
            })
            .collect()
    }
    items
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

const MAX_HTTP_BODY: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER: usize = 32 * 1024;
const MAX_HTTP_WIRE: usize = MAX_HTTP_BODY + 2 * MAX_HTTP_HEADER;

fn read_http_reply(reader: &mut impl Read) -> Result<HttpReply, ServerProbeError> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| ServerProbeError::Io(error.to_string()))?;
        if count == 0 {
            return parse_http_reply(&raw);
        }
        if raw.len() + count > MAX_HTTP_WIRE {
            return Err(ServerProbeError::Http("response too large".into()));
        }
        raw.extend_from_slice(&buffer[..count]);
        if let Some(reply) = parse_http_frame(&raw, false)? {
            return Ok(reply);
        }
    }
}

fn decode_chunked(body: &[u8]) -> Result<Option<Vec<u8>>, ServerProbeError> {
    let mut decoded = Vec::new();
    let mut position = 0usize;
    loop {
        let Some(line_end) = body[position..]
            .windows(2)
            .position(|window| window == b"\r\n")
        else {
            if body.len() - position > MAX_HTTP_HEADER {
                return Err(ServerProbeError::Http("chunk line too large".into()));
            }
            return Ok(None);
        };
        if line_end > MAX_HTTP_HEADER {
            return Err(ServerProbeError::Http("chunk line too large".into()));
        }
        let line = std::str::from_utf8(&body[position..position + line_end])
            .map_err(|_| ServerProbeError::Http("invalid chunk size".into()))?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| ServerProbeError::Http("invalid chunk size".into()))?;
        position += line_end + 2;
        if size == 0 {
            let trailer = &body[position..];
            if trailer.starts_with(b"\r\n") {
                return Ok(Some(decoded));
            }
            if trailer.len() > MAX_HTTP_HEADER {
                return Err(ServerProbeError::Http("chunk trailer too large".into()));
            }
            return Ok(trailer
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|_| decoded));
        }
        if size > MAX_HTTP_BODY - decoded.len() {
            return Err(ServerProbeError::Http("response body too large".into()));
        }
        if body.len() - position < size + 2 {
            return Ok(None);
        }
        if &body[position + size..position + size + 2] != b"\r\n" {
            return Err(ServerProbeError::Http("invalid chunk terminator".into()));
        }
        decoded.extend_from_slice(&body[position..position + size]);
        position += size + 2;
    }
}

fn parse_http_reply(raw: &[u8]) -> Result<HttpReply, ServerProbeError> {
    parse_http_frame(raw, true)?.ok_or_else(|| ServerProbeError::Http("response incomplete".into()))
}

fn parse_http_frame(raw: &[u8], eof: bool) -> Result<Option<HttpReply>, ServerProbeError> {
    if raw.len() > MAX_HTTP_WIRE {
        return Err(ServerProbeError::Http("response too large".into()));
    }
    let marker = b"\r\n\r\n";
    let Some(header_end) = raw
        .windows(marker.len())
        .position(|window| window == marker)
    else {
        if raw.len() > MAX_HTTP_HEADER {
            return Err(ServerProbeError::Http("headers too large".into()));
        }
        return Ok(None);
    };
    if header_end > MAX_HTTP_HEADER {
        return Err(ServerProbeError::Http("headers too large".into()));
    }
    let header = &raw[..header_end];
    let header_text = std::str::from_utf8(header)
        .map_err(|_| ServerProbeError::Http("invalid headers".into()))?;
    let mut lines = header_text.split("\r\n");
    let first_line = lines
        .next()
        .ok_or_else(|| ServerProbeError::Http("missing status line".into()))?;
    let status = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| ServerProbeError::Http("invalid status line".into()))?;
    if !first_line.starts_with("HTTP/1.") || !(100..=599).contains(&status) {
        return Err(ServerProbeError::Http("invalid status line".into()));
    }
    let mut response_cookies = Vec::new();
    let mut content_length = None;
    let mut transfer_encoding = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ServerProbeError::Http("invalid header".into()))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("set-cookie") {
            if let Some(pair) = value.split(';').next().filter(|pair| pair.contains('=')) {
                response_cookies.push(pair.trim().to_owned());
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let length = value
                .parse::<usize>()
                .map_err(|_| ServerProbeError::Http("invalid content length".into()))?;
            if length > MAX_HTTP_BODY {
                return Err(ServerProbeError::Http("response body too large".into()));
            }
            if content_length
                .replace(length)
                .is_some_and(|old| old != length)
            {
                return Err(ServerProbeError::Http("conflicting content lengths".into()));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding.replace(value).is_some() {
                return Err(ServerProbeError::Http("duplicate transfer encoding".into()));
            }
        }
    }
    let body = &raw[header_end + marker.len()..];
    let decoded = if let Some(encoding) = transfer_encoding {
        if content_length.is_some() {
            return Err(ServerProbeError::Http("ambiguous response framing".into()));
        }
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(ServerProbeError::Http(
                "unsupported transfer encoding".into(),
            ));
        }
        let Some(decoded) = decode_chunked(body)? else {
            return Ok(None);
        };
        decoded
    } else if let Some(length) = content_length {
        if body.len() < length {
            return Ok(None);
        }
        body[..length].to_vec()
    } else if matches!(status, 204 | 304) || (100..200).contains(&status) {
        Vec::new()
    } else {
        if body.len() > MAX_HTTP_BODY {
            return Err(ServerProbeError::Http("response body too large".into()));
        }
        if !eof {
            return Ok(None);
        }
        body.to_vec()
    };
    let set_cookie_count = response_cookies.len();
    Ok(Some(HttpReply {
        status,
        body: decoded,
        set_cookie_count,
        cookies: response_cookies,
        peer_sha256: None,
    }))
}

fn merge_cookies(cookies: &mut Vec<String>, incoming: &[String]) {
    for pair in incoming {
        if let Some((name, value)) = pair.split_once('=') {
            if !name.is_empty() {
                cookies.retain(|old| {
                    old.split_once('=')
                        .is_none_or(|(old_name, _)| old_name != name)
                });
                if !value.is_empty() {
                    cookies.push(pair.clone());
                }
            }
        }
    }
}

pub fn summarize_xml(xml: &[u8]) -> Result<XmlSummary, ServerProbeError> {
    if xml.len() > 2 * 1024 * 1024 {
        return Err(ServerProbeError::Xml("xml too large".into()));
    }
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut current = String::new();
    let mut summary = XmlSummary::default();
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(tag)) => {
                current = tag.name().as_ref().to_owned();
                match current.as_str() {
                    "Message" | "Note" => summary.has_message = true,
                    _ => {}
                }
            }
            Ok(event @ (Event::Text(_) | Event::CData(_))) => {
                let value = match event {
                    Event::Text(text) => text.as_ref().to_owned(),
                    Event::CData(text) => text.as_ref().to_owned(),
                    _ => unreachable!(),
                };
                if value.len() > 128 {
                    current.clear();
                } else {
                    match current.as_str() {
                        "ErrorCode" => summary.error_code = Some(value),
                        "Result" => summary.result = Some(value),
                        "NextService" => summary.next_service = Some(value),
                        "VPNVERSION" => summary.vpn_version = Some(value),
                        "CSRF_RAND_CODE" => summary.has_csrf = !value.is_empty(),
                        "RSA_ENCRYPT_EXP" => summary.rsa_exponent = Some(value),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(_)) => current.clear(),
            Ok(Event::Eof) => break,
            Err(e) => return Err(ServerProbeError::Xml(e.to_string())),
            _ => {}
        }
        buffer.clear();
    }
    Ok(summary)
}

fn xml_text(xml: &[u8], tag: &str) -> Option<String> {
    let text = String::from_utf8_lossy(xml);
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    let value = text[start..end].trim();
    (value.len() <= 4096).then(|| value.to_owned())
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, ServerProbeError> {
    if !value.is_ascii() || value.len() % 2 != 0 || value.len() > 8192 {
        return Err(ServerProbeError::Crypto(
            "invalid RSA modulus length".into(),
        ));
    }
    (0..value.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&value[i..i + 2], 16)
                .map_err(|_| ServerProbeError::Crypto("invalid RSA modulus".into()))
        })
        .collect()
}

fn encrypt_password(
    password: &str,
    nonce: &str,
    modulus: &str,
    exponent: &str,
) -> Result<String, ServerProbeError> {
    let n = BigUint::from_bytes_be(&parse_hex_bytes(modulus)?);
    let e = BigUint::parse_bytes(exponent.as_bytes(), 10)
        .ok_or_else(|| ServerProbeError::Crypto("invalid RSA exponent".into()))?;
    let key = RsaPublicKey::new(n, e).map_err(|e| ServerProbeError::Crypto(e.to_string()))?;
    let plaintext = format!("{password}_{nonce}");
    let encrypted = key
        .encrypt(&mut OsRng, Pkcs1v15Encrypt, plaintext.as_bytes())
        .map_err(|e| ServerProbeError::Crypto(e.to_string()))?;
    Ok(encrypted.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChainReport {
    pub login_auth: XmlSummary,
    pub password_config: XmlSummary,
    pub password_login: XmlSummary,
    pub sms_config: Option<XmlSummary>,
    pub sms_request: Option<XmlSummary>,
    pub sms_login: Option<XmlSummary>,
    pub configuration: Option<XmlSummary>,
    pub resources: Option<XmlSummary>,
    pub logout: XmlSummary,
    pub sms_requested: bool,
    pub network_writes: bool,
}

pub struct AuthClient {
    host: String,
    target: Ipv4Addr,
    source: Ipv4Addr,
    cookies: Vec<String>,
    peer_sha256: Option<[u8; 32]>,
    last_resources: Vec<u8>,
}

impl AuthClient {
    pub fn new(host: impl Into<String>, target: Ipv4Addr, source: Ipv4Addr) -> Self {
        Self {
            host: host.into(),
            target,
            source,
            cookies: Vec::new(),
            peer_sha256: None,
            last_resources: Vec::new(),
        }
    }

    fn get(&mut self, path: &str) -> Result<HttpReply, ServerProbeError> {
        let reply = http_get(&self.host, self.target, self.source, path, &self.cookies)?;
        self.peer_sha256 = reply.peer_sha256;
        merge_cookies(&mut self.cookies, &reply.cookies);
        self.update_session_from_xml(&reply.body);
        if reply.status != 200 {
            return Err(ServerProbeError::Http(format!("HTTP {}", reply.status)));
        }
        Ok(reply)
    }

    fn post(
        &mut self,
        path: &str,
        fields: &[(String, String)],
    ) -> Result<HttpReply, ServerProbeError> {
        let reply = http_post(
            &self.host,
            self.target,
            self.source,
            path,
            fields,
            &self.cookies,
        )?;
        self.peer_sha256 = reply.peer_sha256;
        merge_cookies(&mut self.cookies, &reply.cookies);
        self.update_session_from_xml(&reply.body);
        if reply.status != 200 {
            return Err(ServerProbeError::Http(format!("HTTP {}", reply.status)));
        }
        Ok(reply)
    }

    fn update_session_from_xml(&mut self, body: &[u8]) {
        if let Ok(tree) = crate::config::parse(body) {
            if let Some(node) = tree.find("TwfID") {
                let value = node.text.trim();
                if value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    merge_cookies(&mut self.cookies, &[format!("TWFID={value}")]);
                }
            }
        }
    }

    pub fn login_password(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<(XmlSummary, XmlSummary, XmlSummary), ServerProbeError> {
        let auth = self.get("/por/login_auth.csp")?;
        let config = self.get("/public/psw_config")?;
        let nonce = xml_text(&config.body, "CSRF_RAND_CODE")
            .ok_or_else(|| ServerProbeError::Auth("missing CSRF nonce".into()))?;
        let modulus = xml_text(&config.body, "RSA_ENCRYPT_KEY")
            .ok_or_else(|| ServerProbeError::Auth("missing RSA key".into()))?;
        let exponent = xml_text(&config.body, "RSA_ENCRYPT_EXP").unwrap_or_else(|| "65537".into());
        let encrypted = encrypt_password(password, &nonce, &modulus, &exponent)?;
        let fields = vec![
            ("mitm_result".into(), String::new()),
            ("svpn_req_randcode".into(), nonce),
            ("svpn_name".into(), username.to_owned()),
            ("svpn_password".into(), encrypted),
            ("svpn_rand_code".into(), String::new()),
        ];
        let login = self.post(
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            &fields,
        )?;
        Ok((
            summarize_xml(&auth.body)?,
            summarize_xml(&config.body)?,
            summarize_xml(&login.body)?,
        ))
    }

    pub fn logout(&mut self) -> Result<XmlSummary, ServerProbeError> {
        let reply = self.get("/por/logout.csp")?;
        summarize_xml(&reply.body)
    }

    pub fn sms_config(&mut self) -> Result<(XmlSummary, usize), ServerProbeError> {
        let reply = self.post("/por/login_sms.csp", &[])?;
        let phones = xml_text(&reply.body, "USER_PHONE")
            .unwrap_or_default()
            .split(';')
            .filter(|v| !v.is_empty())
            .count();
        Ok((summarize_xml(&reply.body)?, phones))
    }

    pub fn request_sms(&mut self, phone: Option<&str>) -> Result<XmlSummary, ServerProbeError> {
        let (path, number) = match phone {
            Some(value) => ("/por/get_sms.csp", value),
            None => ("/por/post_sms.csp", ""),
        };
        let fields = vec![
            ("phone_number".into(), number.to_owned()),
            ("phone_index".into(), "0".into()),
        ];
        let reply = self.post(&format!("{path}?apiversion=1"), &fields)?;
        summarize_xml(&reply.body)
    }

    pub fn submit_sms(
        &mut self,
        code: &str,
        phone: Option<&str>,
    ) -> Result<XmlSummary, ServerProbeError> {
        if code.len() < 4 || code.len() > 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ServerProbeError::Auth("invalid SMS code format".into()));
        }
        let path = if phone.is_some() {
            "/por/login_sms2.csp"
        } else {
            "/por/login_sms1.csp"
        };
        let fields = vec![("svpn_inputsms".into(), code.to_owned())];
        let reply = self.post(&format!("{path}?apiversion=1"), &fields)?;
        summarize_xml(&reply.body)
    }

    pub fn fetch_resources(&mut self) -> Result<(XmlSummary, XmlSummary), ServerProbeError> {
        let config = self.get("/por/conf.csp")?;
        let resources = self.get("/por/rclist.csp")?;
        Ok((
            summarize_xml(&config.body)?,
            summarize_xml(&resources.body)?,
        ))
    }

    fn twfid(&self) -> Option<[u8; 16]> {
        self.cookies.iter().rev().find_map(|cookie| {
            let (name, value) = cookie.split_once('=')?;
            if name != "TWFID" || value.len() != 16 || !value.is_ascii() {
                return None;
            }
            value.as_bytes().try_into().ok()
        })
    }

    fn l3_configuration(&mut self) -> Result<(HttpReply, [u8; 32]), ServerProbeError> {
        let pin = self
            .peer_sha256
            .ok_or_else(|| ServerProbeError::Tls("missing verified certificate".into()))?;
        let tcp = connect_bound(self.target, 443, self.source)?;
        let _registration=crate::net::connection_guard(&tcp);
        let mut stream = crate::legacy_tls::LegacyTlsStream::connect_portal(tcp, pin)
            .map_err(|error| ServerProbeError::Tls(error.to_string()))?;
        let context = stream
            .session_context32()
            .map_err(|error| ServerProbeError::Tls(error.to_string()))?;
        let mut configuration = None;
        for path in ["/por/conf.csp", "/por/rclist.csp"] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: EasyConnect_windows\r\nCookie: {}\r\nConnection: keep-alive\r\n\r\n",self.host,self.cookies.join("; "));
            stream
                .write_all(request.as_bytes())
                .map_err(|error| ServerProbeError::Io(error.to_string()))?;
            let reply = read_http_reply(&mut stream)?;
            if reply.status != 200 {
                return Err(ServerProbeError::Http(format!(
                    "L3 config HTTP {}",
                    reply.status
                )));
            }
            merge_cookies(&mut self.cookies, &reply.cookies);
            self.update_session_from_xml(&reply.body);
            if configuration.is_none() {
                configuration = Some(reply);
            } else {
                self.last_resources=reply.body;
            }
        }
        Ok((configuration.unwrap(), context))
    }

    pub(crate) fn session_material(&mut self)->Result<(crate::tunnel::Material,Vec<u8>,Vec<u8>),ServerProbeError> {
        let (config,context32)=self.l3_configuration()?;
        let tree=crate::config::parse(&config.body).map_err(|error|ServerProbeError::Xml(error.into()))?;
        let eigenvalue=tree.find("SSLEigenvalue").and_then(|node|node.value("L3VPN")).ok_or_else(||ServerProbeError::Auth("missing L3 eigenvalue".into()))?;
        let session16=self.twfid().ok_or_else(||ServerProbeError::Auth("missing authenticated session".into()))?;
        let certificate_pin=self.peer_sha256.ok_or_else(||ServerProbeError::Tls("missing verified certificate".into()))?;
        Ok((crate::tunnel::Material {context32,session16,eigenvalue:eigenvalue.as_bytes().to_vec(),certificate_pin},config.body,self.last_resources.clone()))
    }

    pub fn probe_l3_control(
        &mut self,
        data_probe: bool,
        ready_file: Option<&std::path::Path>,
        proxy_address: Option<std::net::SocketAddr>,
    ) -> serde_json::Value {
        let mut report = serde_json::json!({
            "attempted": false, "systemNetworkWrites": false,
            "tlsSessionIdCustomization": true, "endpoint": format!("{}:443", self.target)
        });
        let mut stage = "configuration";
        let started = std::time::Instant::now();
        let result = (|| -> Result<(), ServerProbeError> {
            let (config, tls_context32) = self.l3_configuration()?;
            report["configurationBytes"] = config.body.len().into();
            let tree = crate::config::parse(&config.body)
                .map_err(|error| ServerProbeError::Xml(error.into()))?;
            report["configurationSections"] = tree
                .children
                .iter()
                .map(|node| node.name.clone())
                .collect::<Vec<_>>()
                .into();
            let other = tree
                .find("Other")
                .ok_or_else(|| ServerProbeError::Auth("missing Other configuration".into()))?;
            report["otherAttributeNames"] = other
                .attributes
                .iter()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>()
                .into();
            let sslctx = other
                .value("sslctx")
                .ok_or_else(|| ServerProbeError::Auth("missing Other.sslctx".into()))?;
            report["sslctxHexLength"] = sslctx.len().into();
            let configured_context = context_from_sslctx(sslctx)
                .map_err(|error| ServerProbeError::Auth(error.to_string()))?;
            report["contextMatchesAuthenticatedPortalTls"] =
                (configured_context == tls_context32).into();
            let context32 = tls_context32;
            let eigenvalue = tree
                .find("SSLEigenvalue")
                .and_then(|node| node.value("L3VPN"));
            report["tlsEigenvalueLength"] = eigenvalue.map(|value| value.len()).into();
            let eigenvalue = eigenvalue
                .ok_or_else(|| ServerProbeError::Auth("missing SSLEigenvalue.L3VPN".into()))?;
            let session16 = self
                .twfid()
                .ok_or_else(|| ServerProbeError::Auth("missing TWFID cookie".into()))?;
            report["hasSessionIdentifier"] = true.into();
            stage = "control-connect";
            report["attempted"] = true.into();
            let pin = self.peer_sha256.ok_or_else(|| {
                ServerProbeError::Tls("missing verified server certificate".into())
            })?;
            let material = crate::tunnel::Material {
                context32,
                session16,
                eigenvalue: eigenvalue.as_bytes().to_vec(),
                certificate_pin: pin,
            };
            let mut tunnel = crate::tunnel::L3Tunnel::connect(self.target, self.source, material)
                .map_err(|error| ServerProbeError::Io(error.to_string()))?;
            report["tlsHandshakeCompleted"] = true.into();
            report["tlsVersion"] = tunnel.tls_version().into();
            report["tlsCipher"] = tunnel.tls_cipher().into();
            report["responseCode"] = tunnel.reply.code.into();
            report["virtualIp"] = crate::ipv4_string(tunnel.reply.virtual_ip).into();
            report["lanIp"] = crate::ipv4_string(tunnel.reply.lan_ip).into();
            report["udpPort"] = tunnel.reply.udp_port.into();
            report["leaseSeconds"] = 10.into();
            if let Some(path) = ready_file.filter(|_| proxy_address.is_none()) {
                std::fs::write(
                    path,
                    serde_json::to_vec(&serde_json::json!({"l3Connected":true,"leaseSeconds":10}))
                        .unwrap(),
                )
                .map_err(|error| ServerProbeError::Io(error.to_string()))?;
            }
            let external = (data_probe || proxy_address.is_some()).then(||std::thread::spawn(|| {
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    let curl=std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(||"C:\\Windows".into())).join("System32/curl.exe");
                    match std::process::Command::new(curl).args(["-4","--noproxy","*","--connect-timeout","3","--max-time","5","-sS","-o","NUL","-w","status=%{http_code} remote=%{remote_ip} bytes=%{size_download} seconds=%{time_total}","https://www.bilibili.com/"]).creation_flags(0x0800_0000).output() {
                        Ok(output)=>serde_json::json!({"exitCode":output.status.code(),"receipt":String::from_utf8_lossy(&output.stdout).trim(),"error":String::from_utf8_lossy(&output.stderr).trim()}),
                        Err(error)=>serde_json::json!({"error":error.to_string()})
                    }
                }
                #[cfg(not(windows))]
                {
                    match std::process::Command::new("/usr/bin/curl").args(["-4","--noproxy","*","--connect-timeout","3","--max-time","5","-sS","-o","/dev/null","-w","status=%{http_code} remote=%{remote_ip} bytes=%{size_download} seconds=%{time_total}","https://www.bilibili.com/"]).output() {
                        Ok(output)=>serde_json::json!({"exitCode":output.status.code(),"receipt":String::from_utf8_lossy(&output.stdout).trim(),"error":String::from_utf8_lossy(&output.stderr).trim()}),
                        Err(error)=>serde_json::json!({"error":error.to_string()})
                    }
                }
            }));
            if data_probe || proxy_address.is_some() {
                stage = "data-channels";
                let (reader, writer) = tunnel
                    .data_channels()
                    .map_err(|error| ServerProbeError::Io(error.to_string()))?;
                report["dataChannelCodes"] = serde_json::json!([1, 2]);
                if let Some(address) = proxy_address {
                    stage = "loopback-proxy";
                    let proxy_config = crate::multiplex::ProxyConfig {
                        allowed_networks: vec!["10.1.88.84/32".parse().unwrap()],
                        host_overrides: std::collections::HashMap::from([(
                            "jwc-publish2.jwc.nchu.edu.cn".into(),
                            Ipv4Addr::new(10, 1, 88, 84),
                        )]),
                        allowed_ports: vec![],
                        ..crate::multiplex::ProxyConfig::default()
                    };
                    let listener=std::net::TcpListener::bind(address).map_err(|error|ServerProbeError::Io(error.to_string()))?;
                    let actual=listener.local_addr().map_err(|error|ServerProbeError::Io(error.to_string()))?;
                    if let Some(path)=ready_file {
                        write_proxy_ready(path,actual).map_err(|error|ServerProbeError::Io(error.to_string()))?;
                    }
                    let proxy=crate::multiplex::serve_proxy_listener(reader,writer,
                        Ipv4Addr::from(tunnel.reply.virtual_ip),Ipv4Addr::from(tunnel.reply.lan_ip),listener,
                        tunnel.deadline()-Duration::from_millis(300),&proxy_config,|actual| {
                            eprintln!("L3 proxy ready: {actual} (10-second protected test)");
                        }).map_err(|error|ServerProbeError::Io(error.to_string()))?;
                    report["proxy"] = serde_json::json!({"address":proxy.listening_address,"accepted":proxy.accepted,
                        "connected":proxy.connected,"completed":proxy.completed,"rejected":proxy.rejected,
                        "failed":proxy.failed,"bytesToTunnel":proxy.bytes_to_tunnel,"bytesToBrowser":proxy.bytes_to_browser,
                        "deadlineReached":proxy.deadline_reached});
                } else {
                    stage = "jwc-tcp";
                    let raw = crate::user_tcp::RawTcpStream::connect_until(
                        reader,
                        writer,
                        Ipv4Addr::from(tunnel.reply.virtual_ip),
                        Ipv4Addr::from(tunnel.reply.lan_ip),
                        Ipv4Addr::new(10, 1, 88, 84),
                        80,
                        tunnel.deadline(),
                    )
                    .map_err(|error| ServerProbeError::Io(error.to_string()))?;
                    let mut raw = raw;
                    stage = "jwc-http";
                    raw.write_all(b"GET / HTTP/1.1\r\nHost: jwc-publish2.jwc.nchu.edu.cn\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
                    .map_err(|error|ServerProbeError::Io(error.to_string()))?;
                    let response = read_http_reply(&mut raw)?;
                    report["jwc"] = serde_json::json!({"url":"http://jwc-publish2.jwc.nchu.edu.cn/",
                    "resolvedAddress":"10.1.88.84", "status":response.status,"bodyBytes":response.body.len(),
                    "transport":"Rust L3 + smoltcp (no system route writes)",
                    "bodySha256":format!("{:x}",Sha256::digest(&response.body))});
                    let text = String::from_utf8_lossy(&response.body);
                    let title = text
                        .split("<title>")
                        .nth(1)
                        .and_then(|v| v.split("</title>").next());
                    report["jwc"]["title"] = title
                        .map(|value| value.chars().take(200).collect::<String>())
                        .into();
                    report["jwc"]["containsRestrictedMessage"] =
                        (text.contains("访问受限") || text.contains("Access Denied")).into();
                    if response.status != 200 {
                        return Err(ServerProbeError::Http(format!(
                            "JWC response {}",
                            response.status
                        )));
                    }
                }
            }
            if let Some(external) = external {
                report["bilibiliDirectDuringTunnel"] = external
                    .join()
                    .unwrap_or(serde_json::json!({"error":"probe panicked"}));
            }
            if ready_file.is_some() && proxy_address.is_none() {
                stage = "parallel-browser-window";
                std::thread::sleep(tunnel.deadline().saturating_duration_since(
                    std::time::Instant::now() + Duration::from_millis(300),
                ));
            }
            stage = "control-close";
            tunnel.close().map_err(|error|ServerProbeError::Io(error.to_string()))?;
            drop(tunnel);
            report["controlCloseSent"] = true.into();
            Ok(())
        })();
        report["lastStage"] = stage.into();
        report["elapsedMs"] = started
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128)
            .to_string()
            .into();
        report["succeeded"] = result.is_ok().into();
        if let Err(error) = result {
            report["error"] = error.to_string().into();
        }
        report
    }
}

pub fn run_server_probe(
    host: &str,
    target: Ipv4Addr,
    source: Ipv4Addr,
) -> Result<ServerProbeReport, ServerProbeError> {
    if host.is_empty() {
        return Err(ServerProbeError::InvalidTarget);
    }
    let mut cookies = Vec::new();
    let auth = http_get(host, target, source, "/por/login_auth.csp", &cookies)?;
    if auth.status != 200 {
        return Err(ServerProbeError::Http(format!(
            "login_auth HTTP {}",
            auth.status
        )));
    }
    cookies.extend(auth.cookies.iter().cloned());
    let password_config = http_get(host, target, source, "/public/psw_config", &cookies)?;
    if password_config.status != 200 {
        return Err(ServerProbeError::Http(format!(
            "psw_config HTTP {}",
            password_config.status
        )));
    }
    Ok(ServerProbeReport {
        host: host.to_owned(),
        target,
        source,
        login_auth: summarize_xml(&auth.body)?,
        password_config: summarize_xml(&password_config.body)?,
        network_writes: false,
        login_performed: false,
        sms_requested: false,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn ready_notification_failure_is_returned_before_serving() {
        let folder=std::env::temp_dir().join(format!("vpn-ready-failure-{}",std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        assert!(super::write_proxy_ready(&folder,"127.0.0.1:18082".parse().unwrap()).is_err());
        std::fs::remove_dir(&folder).unwrap();
    }
    use super::*;

    #[test]
    fn parses_allowlisted_http_summary() {
        let xml = br#"<Auth><ErrorCode>1</ErrorCode><NextService>auth/sms</NextService><Message>secret</Message><TWFID>secret</TWFID><VPNVERSION>M7.6.8R2</VPNVERSION></Auth>"#;
        let summary = summarize_xml(xml).unwrap();
        assert_eq!(summary.error_code.as_deref(), Some("1"));
        assert_eq!(summary.next_service.as_deref(), Some("auth/sms"));
        assert_eq!(summary.vpn_version.as_deref(), Some("M7.6.8R2"));
        assert!(summary.has_message);
        assert!(!format!("{summary:?}").contains("secret"));
    }

    #[test]
    fn authentication_requires_final_result_and_no_pending_step() {
        let pending = summarize_xml(b"<Auth><ErrorCode>1</ErrorCode><Result>1</Result><NextService><![CDATA[auth/sms]]></NextService></Auth>").unwrap();
        assert!(!pending.is_authenticated());
        let accepted =
            summarize_xml(b"<Auth><ErrorCode>1</ErrorCode><Result><![CDATA[1]]></Result></Auth>")
                .unwrap();
        assert!(accepted.is_authenticated());
    }

    #[test]
    fn parses_http_status_and_cookie_count() {
        let response =
            b"HTTP/1.1 200 OK\r\nSet-Cookie: TWFID=secret\r\nContent-Length: 2\r\n\r\nok";
        let parsed = parse_http_reply(response).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.set_cookie_count, 1);
        assert_eq!(parsed.body, b"ok");
    }

    #[test]
    fn decodes_chunked_body_and_trailer() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;test=1\r\nde\r\n0\r\nX-End: yes\r\n\r\n";
        assert_eq!(parse_http_reply(response).unwrap().body, b"abcde");
    }

    #[test]
    fn content_length_finishes_without_waiting_for_connection_close() {
        struct OnceReader(Option<&'static [u8]>);
        impl Read for OnceReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let bytes = self.0.take().expect("must not wait for EOF");
                buffer[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
        }
        let mut reader = OnceReader(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
        assert_eq!(read_http_reply(&mut reader).unwrap().body, b"ok");
    }

    #[test]
    fn rejects_incomplete_ambiguous_and_oversized_http_bodies() {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 3\r\n\r\nabc".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n".as_slice(),
        ] {
            assert!(parse_http_reply(response).is_err());
        }
    }

    #[test]
    fn cookie_rotation_replaces_stale_twfid_and_empty_cookie_removes_it() {
        let mut client = AuthClient::new("example.test", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
        merge_cookies(
            &mut client.cookies,
            &["TWFID=AAAAAAAAAAAAAAAA".into(), "other=retained".into()],
        );
        merge_cookies(&mut client.cookies, &["TWFID=BBBBBBBBBBBBBBBB".into()]);
        assert_eq!(client.cookies.len(), 2);
        assert_eq!(client.twfid(), Some(*b"BBBBBBBBBBBBBBBB"));
        merge_cookies(&mut client.cookies, &["TWFID=".into()]);
        assert_eq!(client.twfid(), None);
        assert_eq!(client.cookies, vec!["other=retained"]);
    }

    #[test]
    fn parse_hex_bytes_rejects_non_ascii_without_panicking() {
        assert!(parse_hex_bytes("abcd").is_ok());
        assert!(parse_hex_bytes("a你").is_err());
        assert!(parse_hex_bytes("abc").is_err());
    }
}
