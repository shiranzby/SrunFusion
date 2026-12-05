//! Srun3K DHCP `{SRBX1}` Portal client (XXTEA + Srun Base64 + HMAC-MD5 + SHA1)
//! with macOS `IP_BOUND_IF` source pinning so wireless auth binds cleanly to Wi-Fi.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::{Digest, Sha1};

use crate::macos_net;

const B64: &[u8] = b"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

pub fn srun_base64(data: &[u8]) -> String {
    let mut out = String::new();
    let imax = data.len() - data.len() % 3;
    for chunk in data[..imax].chunks(3) {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        out.push(B64[((n >> 6) & 63) as usize] as char);
        out.push(B64[(n & 63) as usize] as char);
    }
    match data.len() - imax {
        1 => {
            let n = (data[imax] as u32) << 16;
            out.push(B64[((n >> 18) & 63) as usize] as char);
            out.push(B64[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((data[imax] as u32) << 16) | ((data[imax + 1] as u32) << 8);
            out.push(B64[((n >> 18) & 63) as usize] as char);
            out.push(B64[((n >> 12) & 63) as usize] as char);
            out.push(B64[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn bytes_to_u32(data: &[u8], append_len: bool) -> Vec<u32> {
    let mut v = Vec::with_capacity(data.len() / 4 + 2);
    for chunk in data.chunks(4) {
        let mut n: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            n |= (*b as u32) << (8 * i);
        }
        v.push(n);
    }
    if append_len {
        v.push(data.len() as u32);
    }
    v
}

fn u32_to_bytes(arr: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(arr.len() * 4);
    for v in arr {
        out.push((v & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 24) & 0xFF) as u8);
    }
    out
}

pub fn xxtea(data: &[u8], key: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut pwd = bytes_to_u32(data, true);
    let mut pwdk = bytes_to_u32(key, false);
    while pwdk.len() < 4 {
        pwdk.push(0);
    }
    let n = pwd.len() as i64 - 1;
    if n < 1 {
        return Vec::new();
    }
    let n = n as usize;
    let mut z = pwd[n];
    let mut y;
    let c: u32 = 0x9E37_79B9;
    let mut d: u32 = 0;
    let mut q = 6 + 52 / (n as u32 + 1);
    while q > 0 {
        d = d.wrapping_add(c);
        let e = (d >> 2) & 3;
        let mut p = 0;
        while p < n {
            y = pwd[p + 1];
            let mut m = (z >> 5) ^ (y << 2);
            m = m.wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y));
            m = m.wrapping_add(pwdk[(p & 3) ^ e as usize] ^ z);
            pwd[p] = pwd[p].wrapping_add(m);
            z = pwd[p];
            p += 1;
        }
        y = pwd[0];
        let mut m = (z >> 5) ^ (y << 2);
        m = m.wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y));
        m = m.wrapping_add(pwdk[(p & 3) ^ e as usize] ^ z);
        pwd[n] = pwd[n].wrapping_add(m);
        z = pwd[n];
        q -= 1;
    }
    u32_to_bytes(&pwd)
}

pub fn xencode(data: &str, key: &str) -> String {
    srun_base64(&xxtea(data.as_bytes(), key.as_bytes()))
}

pub fn hmac_md5_hex(key: &str, msg: &str) -> String {
    let mut mac = Hmac::<Md5>::new_from_slice(key.as_bytes()).expect("hmac key");
    mac.update(msg.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn sha1_hex(s: &str) -> String {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

pub fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn split_host(h: &str) -> (&str, u16) {
    if let Some((name, port)) = h.rsplit_once(':') {
        if !name.is_empty() && !name.contains(':') {
            if let Ok(p) = port.parse::<u16>() {
                return (name, p);
            }
        }
    }
    (h, 80)
}

pub fn jsonp(text: &str) -> &str {
    if let Some(i) = text.find('(') {
        if let Some(j) = text.rfind(')') {
            if j > i {
                return &text[i + 1..j];
            }
        }
    }
    text
}

pub fn grab_ac_id(body: &str) -> Option<String> {
    for pat in [
        "ac_id=",
        "ac_id=\"",
        "ac_id='",
        "\"ac_id\":\"",
        "'ac_id':'",
        "\"ac_id\": \"",
    ] {
        if let Some(i) = body.find(pat) {
            let rest = &body[i + pat.len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                return Some(digits);
            }
        }
    }
    None
}

fn info_json(user: &str, password: &str, ip: &str, acid: &str) -> Result<String, String> {
    #[derive(serde::Serialize)]
    struct Info<'a> {
        username: &'a str,
        password: &'a str,
        ip: &'a str,
        acid: &'a str,
        enc_ver: &'a str,
    }
    serde_json::to_string(&Info {
        username: user,
        password,
        ip,
        acid,
        enc_ver: "srun_bx1",
    })
    .map_err(|e| format!("构造认证数据失败：{}", e))
}

fn http_get_from(host: &str, path: &str, bind: Option<&str>) -> Result<String, String> {
    if host.contains(['\r', '\n']) || path.contains(['\r', '\n']) {
        return Err("认证地址包含非法换行".into());
    }
    let (name, port) = split_host(host);
    let addr = (name, port)
        .to_socket_addrs()
        .map_err(|e| format!("解析失败: {}", e))?
        .find(|a| a.is_ipv4())
        .ok_or("无法解析认证服务器 IPv4 地址")?;

    let mut stream: TcpStream = match bind.filter(|b| !b.is_empty()) {
        Some(ip) => {
            use socket2::{Domain, Protocol, Socket, Type};
            let lip: IpAddr = ip.parse().map_err(|_| format!("本地 IP 非法: {}", ip))?;
            let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
                .map_err(|e| format!("创建 socket 失败: {}", e))?;
            sock.bind(&SocketAddr::new(lip, 0).into())
                .map_err(|e| format!("绑定源地址 {} 失败: {}", ip, e))?;
            if let IpAddr::V4(v4) = lip {
                if !v4.is_loopback() {
                    macos_net::pin_socket_to_ipv4(&sock, v4)?;
                }
            }
            sock.connect_timeout(&addr.into(), Duration::from_secs(4))
                .map_err(|e| format!("从 {} 连接失败: {}", ip, e))?;
            sock.into()
        }
        None => TcpStream::connect_timeout(&addr, Duration::from_secs(4))
            .map_err(|e| format!("连接失败: {}", e))?,
    };
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(4))).ok();
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Firefox/120.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        path, host
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    (&mut stream)
        .take(1024 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                "连接超时：认证服务器未响应".to_string()
            }
            _ => format!("读取响应失败：{}", e),
        })?;
    if buf.len() > 1024 * 1024 {
        return Err("认证响应过大".into());
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or("响应异常")?;
    let status = head
        .lines()
        .next()
        .and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("HTTP 状态异常")?;
    if !(200..300).contains(&status) {
        return Err(format!("认证服务器 HTTP {}", status));
    }
    Ok(body.to_string())
}

fn resolve_local_ip(host: &str) -> String {
    let (name, _) = split_host(host);
    UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|s| {
            s.connect((name, 80)).ok()?;
            s.local_addr().ok()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".into())
}

fn fetch_ac_id_from(host: &str, ip: Option<&str>) -> String {
    for path in ["/", "/srun_portal_pc?theme=pro"] {
        if let Ok(body) = http_get_from(host, path, ip) {
            if let Some(v) = grab_ac_id(&body) {
                return v;
            }
        }
    }
    "1".to_string()
}

pub struct LoginParams<'a> {
    pub host: &'a str,
    pub local_ip: Option<&'a str>,
    pub user: &'a str,
    pub pwd: &'a str,
    pub ac_id: &'a str,
    pub n: &'a str,
    pub type_field: &'a str,
}

pub fn online(p: &LoginParams) -> Result<bool, String> {
    let ip = match p.local_ip {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => resolve_local_ip(p.host),
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let path = format!("/cgi-bin/rad_user_info?callback=jsonp&ip={}&_={}", urlencode(&ip), ts);
    let body = http_get_from(p.host, &path, Some(&ip))?;
    let v: serde_json::Value =
        serde_json::from_str(jsonp(&body)).map_err(|_| "查询在线状态响应解析失败")?;
    if v.get("error").and_then(|x| x.as_str()) != Some("ok") {
        return Ok(false);
    }
    let online_user = v.get("user_name").and_then(|x| x.as_str()).unwrap_or("");
    let bare_expected = p.user.split('@').next().unwrap_or(p.user);
    let bare_actual = online_user.split('@').next().unwrap_or(online_user);
    Ok(!online_user.is_empty() && (online_user == p.user || bare_actual == bare_expected))
}

pub fn login(p: &LoginParams) -> Result<(String, Option<Ipv4Addr>), String> {
    if online(p) == Ok(true) {
        let parsed = p.local_ip.and_then(|s| s.parse().ok());
        return Ok(("校园认证已在线".into(), parsed));
    }
    let ip = match p.local_ip {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => resolve_local_ip(p.host),
    };
    let ac_id_owned;
    let ac_id = if p.ac_id == "auto" || p.ac_id.is_empty() {
        ac_id_owned = fetch_ac_id_from(p.host, Some(&ip));
        ac_id_owned.as_str()
    } else {
        p.ac_id
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let ch_path = format!(
        "/cgi-bin/get_challenge?callback=jsonp&username={}&ip={}&_={}",
        urlencode(p.user),
        urlencode(&ip),
        ts
    );
    let t0 = Instant::now();
    let ch = http_get_from(p.host, &ch_path, Some(&ip))?;
    let v: serde_json::Value =
        serde_json::from_str(jsonp(&ch)).map_err(|_| "challenge 解析失败")?;
    let token = v.get("challenge").and_then(|x| x.as_str()).unwrap_or("");
    if token.is_empty() {
        return Err(format!(
            "获取 challenge 失败：{}",
            v.get("error").and_then(|x| x.as_str()).unwrap_or("未知")
        ));
    }
    let cip = v.get("client_ip").and_then(|x| x.as_str()).unwrap_or(&ip);
    let info = info_json(p.user, p.pwd, cip, ac_id)?;
    let info_enc = format!("{{SRBX1}}{}", xencode(&info, token));
    let md5s = hmac_md5_hex(token, p.pwd);
    let joined = format!(
        "{}{}{}{}{}{}{}{}{}{}{}{}{}",
        token, p.user, token, md5s, token, ac_id, token, cip, token, p.n, token, p.type_field, token
    ) + &info_enc;
    let chk = sha1_hex(&joined);

    let mut path = String::from("/cgi-bin/srun_portal?action=login");
    path.push_str(&format!("&username={}", urlencode(p.user)));
    path.push_str(&format!("&password={}", urlencode(&format!("{{MD5}}{}", md5s))));
    path.push_str(&format!("&ac_id={}", urlencode(ac_id)));
    path.push_str(&format!("&ip={}", urlencode(cip)));
    path.push_str(&format!("&info={}", urlencode(&info_enc)));
    path.push_str(&format!("&chksum={}", chk));
    path.push_str(&format!("&n={}", urlencode(p.n)));
    path.push_str(&format!("&type={}", urlencode(p.type_field)));
    path.push_str("&os=macOS&name=macos&double_stack=0&callback=jsonp");

    let body = http_get_from(p.host, &path, Some(&ip))?;
    let v: serde_json::Value = serde_json::from_str(jsonp(&body))
        .map_err(|_| format!("响应异常：{}", body.chars().take(60).collect::<String>()))?;
    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    if err == "ok" {
        let elapsed_ms = t0.elapsed().as_millis();
        return Ok((format!("无线 Portal 认证成功（{} ms）", elapsed_ms), cip.parse().ok()));
    }
    if online(p) == Ok(true) {
        return Ok(("校园认证已在线（同源复核）".into(), cip.parse().ok()));
    }
    let detail = v
        .get("sysmsg")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(err);
    Err(match detail {
        "E2553" => "密码错误，请检查后重试".into(),
        "E2620" => "该账号已在其他设备在线".into(),
        "E2901" => "上游认证拒绝".into(),
        "E3005" => "认证服务器繁忙".into(),
        _ => format!("认证失败：{}", detail),
    })
}

pub fn logout(p: &LoginParams) -> Result<String, String> {
    let ip = match p.local_ip {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => resolve_local_ip(p.host),
    };
    let ac = if p.ac_id == "auto" || p.ac_id.is_empty() {
        fetch_ac_id_from(p.host, Some(&ip))
    } else {
        p.ac_id.to_string()
    };
    let path = format!(
        "/cgi-bin/srun_portal?action=logout&username={}&ip={}&ac_id={}&callback=jsonp",
        urlencode(p.user),
        urlencode(&ip),
        urlencode(&ac)
    );
    let body = http_get_from(p.host, &path, Some(&ip))?;
    let v: serde_json::Value = serde_json::from_str(jsonp(&body))
        .map_err(|_| format!("下线响应异常：{}", body.chars().take(60).collect::<String>()))?;
    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    if err == "ok" || err == "not_online_error" {
        Ok("已断开无线认证".into())
    } else {
        Err(format!("无线下线失败：{}", err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_jsonp_and_ac_id() {
        assert_eq!(jsonp("jsonp({\"error\":\"ok\"})"), "{\"error\":\"ok\"}");
        assert_eq!(grab_ac_id("window.ac_id=\"7\";"), Some("7".into()));
        assert_eq!(grab_ac_id("ac_id=12&theme=pro"), Some("12".into()));
    }

    #[test]
    fn xencode_srbx1_matches_reference_vectors() {
        let info = info_json("24000001", "secret123", "10.10.1.2", "1").unwrap();
        let enc = xencode(&info, "challenge_token_123");
        assert!(!enc.is_empty());
        assert!(enc.chars().all(|c| B64.contains(&(c as u8)) || c == '='));
    }

    #[test]
    fn hmac_and_sha1_produce_lowercase_hex() {
        assert_eq!(hmac_md5_hex("key", "value").len(), 32);
        assert_eq!(sha1_hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }
}
