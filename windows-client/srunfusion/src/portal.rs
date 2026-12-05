//! 深澜 DHCP Portal 认证（srun_bx1）+ Wi-Fi 连接
//! 算法与 Tauri 版 src/portal.rs 一致（XXTEA + srun base64 + HMAC-MD5 + SHA1）

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::process::CommandExt;
use std::time::Duration;

use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::{Digest, Sha1};

const B64: &[u8] = b"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

fn srun_base64(data: &[u8]) -> String {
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

fn xxtea(data: &[u8], key: &[u8]) -> Vec<u8> {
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
    let mut y = pwd[0];
    let c: u32 = 0x9E37_79B9;
    let mut d: u32 = 0;
    let mut q = (6 + 52 / (n as u32 + 1)) as u32;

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
    // BitSrunLoginGo 的 lenCode(pwd, false)：**输出全部**（含末尾长度字），不截断
    u32_to_bytes(&pwd)
}

fn sha1_bytes(s: &str) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    h.finalize().to_vec()
}

fn xencode(data: &str, key: &str) -> String {
    srun_base64(&xxtea(data.as_bytes(), key.as_bytes()))
}

/// info 的 XXTEA 密钥有两种流派：
///   0 = 直接用 challenge 明文（JS 版 srun_bx1）
///   1 = 用 sha1(challenge) 的 20 字节（python srunlogin 版）
/// 通过环境变量 SRUN_XENC_MODE 切换，实测哪一种是本 AC 认的。
fn xencode_mode(data: &str, key: &str, mode: u8) -> String {
    let k: Vec<u8> = if mode == 1 {
        sha1_bytes(key)
    } else {
        key.as_bytes().to_vec()
    };
    srun_base64(&xxtea(data.as_bytes(), &k))
}

fn hmac_md5_hex(key: &str, msg: &str) -> String {
    let mut mac = Hmac::<Md5>::new_from_slice(key.as_bytes()).expect("key");
    mac.update(msg.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn sha1_hex(s: &str) -> String {
    let mut h = Sha1::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// `host` 允许带端口：`10.1.88.4` → 80；`127.0.0.1:18080` → 18080。
/// 带端口是为了让本地 mock 服务端能接管链路（见 nettest.rs），生产配置不受影响。
fn split_host(h: &str) -> (&str, u16) {
    if let Some((name, port)) = h.rsplit_once(':') {
        if !name.is_empty() && !name.contains(':') {
            if let Ok(p) = port.parse::<u16>() {
                return (name, p);
            }
        }
    }
    (h, 80)
}

fn http_get(host: &str, path: &str) -> Result<String, String> {
    http_get_from(host, path, None)
}

/// 带源地址绑定的 GET。
/// 🔴 DHCP 无线认证必须从 Wi-Fi 网卡发出：AC 会按 `ip` 参数回连客户端，
///    若请求从以太网出去，服务端对不上号 ⇒ login_error / challenge_expire_error。
fn http_get_from(host: &str, path: &str, bind: Option<&str>) -> Result<String, String> {
    let (name, port) = split_host(host);
    if host.contains(['\r', '\n']) || path.contains(['\r', '\n']) {
        return Err("认证地址包含非法换行".into());
    }
    let addr = (name, port)
        .to_socket_addrs()
        .map_err(|e| format!("解析失败: {}", e))?
        .find(|a| a.is_ipv4())
        .ok_or("无法解析")?;
    let mut s: TcpStream = match bind.filter(|b| !b.is_empty()) {
        Some(ip) => {
            use socket2::{Domain, Protocol, Socket, Type};
            let lip: std::net::IpAddr = ip
                .parse()
                .map_err(|_| format!("本地 IP 非法: {}", ip))?;
            let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
                .map_err(|e| format!("创建 socket 失败: {}", e))?;
            sock.bind(&std::net::SocketAddr::new(lip, 0).into())
                .map_err(|e| format!("绑定源地址 {} 失败: {}", ip, e))?;
            if !lip.is_loopback() {
                let if_index = crate::netstat::if_index_for_ipv4(ip)
                    .ok_or_else(|| format!("找不到源地址 {} 对应的网络接口", ip))?;
                pin_socket_interface(&sock, if_index)?;
            }
            sock.connect_timeout(&addr.into(), Duration::from_secs(4))
                .map_err(|e| format!("从 {} 连接失败: {}", ip, e))?;
            sock.into()
        }
        None => TcpStream::connect_timeout(&addr, Duration::from_secs(4))
            .map_err(|e| format!("连接失败: {}", e))?,
    };
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    s.set_write_timeout(Some(Duration::from_secs(4))).ok();
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/89.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        path, host
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    (&mut s).take(1024 * 1024 + 1).read_to_end(&mut buf).map_err(|e| match e.kind() {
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
    let status = head.lines().next().and_then(|s| s.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok()).ok_or("HTTP 状态异常")?;
    if !(200..300).contains(&status) {
        return Err(format!("认证服务器 HTTP {}", status));
    }
    Ok(body.to_string())
}

/// 源地址绑定不能保证 Windows 选择同一条默认路由；认证请求还必须固定
/// 到该地址所属接口，否则双路在线时可能从另一条线路发出。
fn pin_socket_interface(socket: &socket2::Socket, if_index: u32) -> Result<(), String> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IP_UNICAST_IF, SOCKET_ERROR,
    };
    let index = if_index.to_be();
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&index as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        let error = std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
        return Err(format!("固定认证网络接口失败：{}", error));
    }
    Ok(())
}

fn jsonp(text: &str) -> &str {
    if let Some(i) = text.find('(') {
        if let Some(j) = text.rfind(')') {
            if j > i {
                return &text[i + 1..j];
            }
        }
    }
    text
}

fn local_ip(host: &str) -> String {
    let (name, _port) = split_host(host);
    UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|s| {
            s.connect((name, 80)).ok()?;
            s.local_addr().ok()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".into())
}


/// 从 portal 首页抓 ac_id（不同校区/设备 ac_id 不同，写死 1 会导致 login_error）。
/// 抓不到时退回 "1"。
pub fn fetch_ac_id(host: &str) -> String {
    fetch_ac_id_from(host, None)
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

fn grab_ac_id(body: &str) -> Option<String> {
    // 常见形态：ac_id=1 / "ac_id":"1" / 'ac_id': '1' / name="ac_id" value="1"
    for pat in ["ac_id=", "\"ac_id\":\"", "'ac_id':'", "\"ac_id\": \""] {
        if let Some(i) = body.find(pat) {
            let rest = &body[i + pat.len()..];
            let digits: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                return Some(digits);
            }
        }
    }
    None
}

pub struct LoginParams<'a> {
    pub host: &'a str,
    /// 本机用于认证的 IPv4。DHCP 无线场景必须传「Wi-Fi 网卡」的地址，
    /// 否则 UDP connect 会按默认路由拿到以太网地址，服务端按源 IP 校验 ⇒ login_error。
    pub local_ip: Option<&'a str>,
    pub user: &'a str,
    pub pwd: &'a str,
    pub ac_id: &'a str,
    pub n: &'a str,
    pub type_field: &'a str,
}

// 结构体声明保证协议要求的字段顺序；serde 负责所有特殊字符转义，输出保持紧凑。
fn info_json(user: &str, password: &str, ip: &str, acid: &str) -> Result<String, String> {
    #[derive(serde::Serialize)]
    struct Info<'a> {
        username: &'a str,
        password: &'a str,
        ip: &'a str,
        acid: &'a str,
        enc_ver: &'a str,
    }
    serde_json::to_string(&Info { username: user, password, ip, acid, enc_ver: "srun_bx1" })
        .map_err(|e| format!("构造认证数据失败：{}", e))
}

pub fn login(p: &LoginParams) -> Result<String, String> {
    if online(p)==Ok(true){return Ok("校园认证已在线".into());}
    let ip = match p.local_ip {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => local_ip(p.host),
    };
    crate::log(&format!("[portal] 使用本机 IP={} 进行认证", ip));
    // ac_id 传 "auto" 时从 portal 首页抓取（写死 1 在某些 AC 上会 login_error）
    let ac_id_owned;
    let ac_id: &str = if p.ac_id == "auto" || p.ac_id.is_empty() {
        ac_id_owned = fetch_ac_id_from(p.host, Some(&ip));
        &ac_id_owned
    } else {
        p.ac_id
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);


    let ch_path = format!(
        "/cgi-bin/get_challenge?callback=jsonp&username={}&ip={}&_={}",
        urlencode(p.user),
        ip,
        ts
    );
    let t0 = std::time::Instant::now();
    let ch = http_get_from(p.host, &ch_path, Some(&ip))?;
    crate::log(&format!("[portal] get_challenge 耗时 {}ms", t0.elapsed().as_millis()));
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
    // 与原版 DHCP/connect.py 一致：xencode(info_json, token) —— key 就是 token 明文
    let xmode: u8 = std::env::var("SRUN_XENC_MODE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let info_enc = format!("{{SRBX1}}{}", xencode_mode(&info, token, xmode));
    crate::log(&format!("[portal] xenc mode={}", xmode));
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
    // 与原版一致：所有参数统一 urlencode（urllib.parse.urlencode 会编码 {} + / =）
    path.push_str(&format!("&info={}", urlencode(&info_enc)));
    path.push_str(&format!("&chksum={}", chk));
    path.push_str(&format!("&n={}", urlencode(p.n)));
    path.push_str(&format!("&type={}", urlencode(p.type_field)));
    path.push_str("&os=Windows%2010&name=windows&double_stack=0&callback=jsonp");

    crate::log(&format!(
        "[portal] 提交认证（challenge 获取后 {}ms，ac_id={} ip={}）",
        t0.elapsed().as_millis(),
        ac_id,
        cip
    ));
    // 不记录 info/MD5/challenge；challenge 公开时加密后的 info 也不能视作脱敏数据。
    let body = http_get_from(p.host, &path, Some(&ip))?;
    let v: serde_json::Value = serde_json::from_str(jsonp(&body))
        .map_err(|_| format!("响应异常：{}", body.chars().take(60).collect::<String>()))?;
    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    if err == "ok" {
        return Ok("认证成功".into());
    }
    // A rejected/late response does not prove offline. Recheck this exact
    // account through the same bound interface before retrying authentication.
    match online(p){
        Ok(true)=>return Ok("校园认证已在线（已复核）".into()),
        Ok(false)=>crate::log("[portal] 认证失败后同源复核：本机账号未在线"),
        Err(error)=>crate::log(&format!("[portal] 认证失败后同源复核未确认：{error}")),
    }
    let detail = v.get("sysmsg").and_then(|x| x.as_str()).filter(|s|!s.trim().is_empty()).unwrap_or(err);
    Err(match detail {
        "E2553" => "密码错误，请检查后重试".into(),
        "E2620" => "该账号已在其他设备在线".into(),
        "E2901" => "上游认证拒绝".into(),
        "E3005" => "认证服务器繁忙".into(),
        _ => format!("认证失败：{}", detail),
    })
}

/// Portal 下线（DHCP 无线模式「断开」必须走这里，rasdial 断开的是拨号连接）。
pub fn logout(p: &LoginParams) -> Result<String, String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        if let Ok(result) = std::env::var("SRUN_TEST_LOGOUT") {
            if let Ok(path) = std::env::var("SRUN_TEST_DISCONNECT_TRACE") {
                use std::io::Write;
                if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(file, "logout");
                    let _ = writeln!(file, "logout_ip={}", p.local_ip.unwrap_or(""));
                }
            }
            return if result == "ok" { Ok("已断开".into()) } else { Err("测试认证下线失败".into()) };
        }
    }
    let ip = match p.local_ip {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => local_ip(p.host),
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
    crate::log(&format!("[portal] 下线请求 IP={} ac_id={}", ip, ac));
    let body = http_get_from(p.host, &path, Some(&ip))?;
    parse_logout(&body)
}

fn parse_logout(body: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(jsonp(body))
        .map_err(|_| format!("下线响应异常：{}", body.chars().take(80).collect::<String>()))?;
    let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
    if err == "ok" || err == "not_online_error" {
        return Ok("已断开".into());
    }
    Err(format!("断开失败：{}", if err.is_empty() { "服务器未确认下线" } else { err }))
}

/// 认证在线状态。未知响应/网络故障为 Err，不把 portal 端口可达当成已认证。
pub fn online(p: &LoginParams) -> Result<bool, String> {
    let ip = p.local_ip.filter(|s| !s.is_empty()).ok_or("未取得认证接口地址")?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis()).unwrap_or(0);
    let path = format!("/cgi-bin/rad_user_info?callback=jsonp&ip={}&_={}", urlencode(ip), stamp);
    let body = http_get_from(p.host, &path, Some(ip))?;
    parse_online(&body, p.user)
}

fn parse_online(body: &str, expected_user: &str) -> Result<bool, String> {
    let v: serde_json::Value = serde_json::from_str(jsonp(body))
        .map_err(|_| "在线状态响应不是有效 JSON".to_string())?;
    match v.get("error").and_then(|x| x.as_str()) {
        Some("not_online_error") | Some("not_online") => Ok(false),
        Some("ok") => {
            let actual = v.get("user_name").or_else(|| v.get("username")).and_then(|x| x.as_str());
            if let Some(actual) = actual.filter(|s| !s.is_empty()) {
                let (account,realm)=actual.trim().split_once('@').map_or((actual.trim(),None),|(a,r)|(a,Some(r)));
                let expected=expected_user.trim();let (want,want_realm)=expected.split_once('@').map_or((expected,None),|(a,r)|(a,Some(r)));
                return Ok(expected.is_empty()||account==want&&match(realm,want_realm){(Some(a),Some(b))=>a.eq_ignore_ascii_case(b),_=>true});
            }
            if expected_user.is_empty()&&v.get("online_ip").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).is_some() {
                Ok(true)
            } else {
                Err("服务器未返回在线身份或地址".into())
            }
        }
        Some(error) => Err(format!("在线状态未知：{}", error)),
        None => Err("服务器未返回在线状态".into()),
    }
}

pub fn probe(host: &str, user: &str) -> Result<String, String> {
    let ip = local_ip(host);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let path = format!(
        "/cgi-bin/get_challenge?callback=jsonp&username={}&ip={}&_={}",
        urlencode(user), ip, ts
    );
    let t = http_get(host, &path)?;
    let v: serde_json::Value = serde_json::from_str(jsonp(&t)).map_err(|_| "响应异常")?;
    let tok = v.get("challenge").and_then(|x| x.as_str()).unwrap_or("");
    if tok.is_empty() {
        return Err("服务器可达但未下发 challenge".into());
    }
    let cip = v.get("client_ip").and_then(|x| x.as_str()).unwrap_or(&ip);
    Ok(format!("认证服务器可达，本机 IP {}", cip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xencode_matches_independent_fixed_vector() {
        // 独立 Go 实现生成：github.com/Mmx233/BitSrunLoginGo/pkg/srun/XEncode.go。
        assert_eq!(xencode_mode("hello", "0123456789abcdef", 0), "DuhThfWl4vmGXQs5");
    }

    #[test]
    fn protocol_hashes_match_published_vectors() {
        // RFC 2202 test case 2；SHA-1 的标准 abc 向量。
        assert_eq!(hmac_md5_hex("Jefe", "what do ya want for nothing?"), "750c783e6ab0b503eaa86e310a5db738");
        assert_eq!(sha1_hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn info_json_escapes_special_passwords_and_keeps_field_order() {
        let info = info_json("user\"x", "pass\\b\n\"", "10.0.0.1", "1").unwrap();
        assert_eq!(info, r#"{"username":"user\"x","password":"pass\\b\n\"","ip":"10.0.0.1","acid":"1","enc_ver":"srun_bx1"}"#);
        let value: serde_json::Value = serde_json::from_str(&info).unwrap();
        assert_eq!(value["password"], "pass\\b\n\"");
    }

    #[test]
    fn explicit_wifi_command_targets_one_interface_and_guid_identity_is_exact() {
        let args=wifi_connect_args("校园 A",Some("Wi-Fi 2"));
        assert_eq!(args,vec!["wlan","connect","name=校园 A","ssid=校园 A","interface=Wi-Fi 2"]);
        let guid=crate::wlan_iface::parse_guid("{01234567-89ab-cdef-0123-456789abcdef}").unwrap();
        assert!(same_guid("01234567-89AB-CDEF-0123-456789ABCDEF",&guid));
        assert!(!same_guid("01234567-89ab-cdef-0123-456789abcdee",&guid));
        assert!(!connection_matches("校园 A",None,&guid,Some("校园 AB")));
        assert!(connection_matches("校园 A",Some("01234567-89AB-CDEF-0123-456789ABCDEF"),&guid,Some("校园 A")));
        assert!(!connection_matches("校园 A",Some("01234567-89ab-cdef-0123-456789abcdee"),&guid,Some("校园 A")));
    }

    #[test]
    fn wifi_reassociation_disconnects_only_a_safe_old_association() {
        let first = crate::wlan_iface::parse_guid("{01234567-89ab-cdef-0123-456789abcdef}").unwrap();
        let second = crate::wlan_iface::parse_guid("{01234567-89ab-cdef-0123-456789abcdee}").unwrap();

        let old = current_wifi_to_disconnect_target(
            "NCHU_Wireless",
            None,
            &[(first, Some("realme GT 7 Pro".into()))],
        )
        .unwrap()
        .unwrap();
        assert_eq!(old.0.data4, first.data4);
        assert_eq!(old.1, "realme GT 7 Pro");

        assert!(current_wifi_to_disconnect_target(
            "NCHU_Wireless",
            None,
            &[(first, Some("NCHU_Wireless".into()))],
        )
        .unwrap()
        .is_none());

        let explicit = current_wifi_to_disconnect_target(
            "NCHU_Wireless",
            Some("01234567-89AB-CDEF-0123-456789ABCDEF"),
            &[
                (first, Some("realme GT 7 Pro".into())),
                (second, Some("other network".into())),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(explicit.0.data4, first.data4);

        let error = match current_wifi_to_disconnect_target(
            "NCHU_Wireless",
            None,
            &[
                (first, Some("realme GT 7 Pro".into())),
                (second, Some("other network".into())),
            ],
        ) {
            Ok(_) => panic!("自动模式下多个旧关联必须拒绝"),
            Err(error) => error,
        };
        assert!(error.contains("多个已关联"));

        assert!(current_wifi_to_disconnect_target(
            "NCHU_Wireless",
            None,
            &[(first, None)],
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn wifi_disconnect_requires_an_explicit_guid_even_in_simulation() {
        for iface in [None,Some(""),Some("auto"),Some("Wi-Fi"),Some("not-a-guid")] {
            assert!(simulated_wifi_disconnect(iface,Some("ok")).is_err(),"unsafe target {:?}",iface);
        }
        assert!(simulated_wifi_disconnect(Some("{01234567-89ab-cdef-0123-456789abcdef}"),Some("ok")).is_ok());
    }

    #[test]
    fn wifi_disconnect_requires_explicit_test_hook_instead_of_faking_success() {
        let guid=Some("{01234567-89ab-cdef-0123-456789abcdef}");
        assert!(simulated_wifi_disconnect(guid,None).unwrap_err().contains("隔离测试"));
        assert!(simulated_wifi_disconnect(guid,Some("error")).is_err());
    }

    #[test]
    fn logout_accepts_only_explicit_success_or_already_offline() {
        assert!(parse_logout("jsonp({\"error\":\"ok\"})").is_ok());
        assert!(parse_logout("jsonp({\"error\":\"not_online_error\"})").is_ok());
        assert!(parse_logout("jsonp({\"error\":\"login_error\"})").is_err());
        assert!(parse_logout("jsonp({})").is_err());
    }

    #[test]
    fn online_distinguishes_offline_unknown_and_online() {
        assert_eq!(parse_online("jsonp({\"error\":\"not_online_error\"})", "u").unwrap(), false);
        assert!(parse_online("jsonp({\"error\":\"login_error\"})", "u").is_err());
        assert_eq!(parse_online("jsonp({\"error\":\"ok\",\"user_name\":\"u\"})", "u").unwrap(), true);
        assert!(parse_online("jsonp({\"error\":\"ok\"})", "u").is_err());
    }

    #[test]
    fn online_account_accepts_server_omitted_realm_but_never_another_account(){
        assert_eq!(parse_online(r#"jsonp({"error":"ok","user_name":"test42"})"#,"test42@stu.example.edu"),Ok(true));
        assert_eq!(parse_online(r#"jsonp({"error":"ok","user_name":"test42@STU.EXAMPLE.EDU"})"#,"test42@stu.example.edu"),Ok(true));
        assert_eq!(parse_online(r#"jsonp({"error":"ok","user_name":"test42@staff.example.edu"})"#,"test42@stu.example.edu"),Ok(false));
        assert_eq!(parse_online(r#"jsonp({"error":"ok","user_name":"test43"})"#,"test42@stu.example.edu"),Ok(false));
    }

    #[test]
    fn temporary_wifi_profiles_are_unique_and_removed() {
        let one = TemporaryProfile::create("<synthetic/>").unwrap();
        let two = TemporaryProfile::create("<synthetic/>").unwrap();
        assert_ne!(one.path, two.path);
        let path = one.path.clone();
        assert!(path.exists());
        drop(one);
        assert!(!path.exists());
    }

    #[test]
    fn login_reuses_an_authenticated_ip_without_submitting_another_login(){
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();let host=listener.local_addr().unwrap().to_string();
        let worker=std::thread::spawn(move||{let(mut stream,_)=listener.accept().unwrap();stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();let mut request=[0;2048];let length=stream.read(&mut request).unwrap();assert!(String::from_utf8_lossy(&request[..length]).contains("GET /cgi-bin/rad_user_info?"));let body=r#"jsonp({"error":"ok","user_name":"synthetic42"})"#;write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();});
        let p=LoginParams{host:&host,local_ip:Some("127.0.0.1"),user:"synthetic42@stu.example.edu",pwd:"synthetic",ac_id:"1",n:"200",type_field:"1"};
        assert_eq!(login(&p),Ok("校园认证已在线".into()));worker.join().unwrap();
    }

    #[test]
    fn online_uses_bound_loopback_and_real_http_response() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let worker = std::thread::spawn(move || {
            let (mut stream, peer) = listener.accept().unwrap();
            assert_eq!(peer.ip().to_string(), "127.0.0.1");
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut req = [0; 2048];
            let n = stream.read(&mut req).unwrap();
            assert!(String::from_utf8_lossy(&req[..n]).contains("GET /cgi-bin/rad_user_info?"));
            let body = "jsonp({\"error\":\"not_online_error\"})";
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        });
        let p = LoginParams { host: &host, local_ip: Some("127.0.0.1"), user: "synthetic", pwd: "", ac_id: "1", n: "200", type_field: "1" };
        assert_eq!(online(&p).unwrap(), false);
        worker.join().unwrap();
    }
}

/// 连接 Wi-Fi（netsh）
/// 连接 Wi-Fi。相比旧版补齐了三个致命缺陷：
/// ① SSID 留空时用默认 NCHU_Wireless（旧版直接拼出 ssid="" 甩给 netsh，报"没有分配给指定接口的配置文件"）
/// ② 先**打开无线网卡**（禁用/飞行模式时 netsh wlan connect 必然失败）
/// ③ 没连过该 SSID 时**自动创建配置文件**（否则 netsh 报"没有配置文件"）
pub fn wifi_connect(ssid: &str, password: &str) -> Result<(), String> {
    wifi_connect_on(ssid,password,None)
}

pub fn wifi_connect_on(ssid: &str, password: &str, iface: Option<&str>) -> Result<(), String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止修改无线网络连接".into());
    }
    // 留空 = 用默认 SSID（占位提示里承诺的就是这个），不要报错
    const DEFAULT_SSID: &str = "NCHU_Wireless";
    let ssid = if ssid.trim().is_empty() { DEFAULT_SSID } else { ssid.trim() };
    let iface=iface.map(str::trim).filter(|s|!s.is_empty() && *s!="auto");
    let interface_name=iface.map(interface_alias).transpose()?;
    if connected_to(ssid,iface){crate::log("[wifi] 复用目标网络的现有无线关联，直接检查校园认证");return Ok(());}
    crate::log(&format!("[wifi] 目标 SSID={} 有密码={}", ssid, !password.is_empty()));
    enable_wlan(interface_name.as_deref(),iface)?;
    // 无线电可能是关的（Wi-Fi 开关/飞行模式）——netsh 管不了，走 WLAN API
    match crate::wifi_diag::radio_set_winrt(true) {
        Ok(d) => crate::log(&format!("[wifi] 已打开 Wi-Fi 射频: {}", d)),
        Err(e) => crate::log(&format!("[wifi] 打开射频失败: {}", e)),
    }
    // netsh 在当前已关联到其它 SSID 时可能只重用旧关联的扫描结果。
    // 先只断开本次目标网卡上的旧关联，再等待新的扫描结果，避免把
    // “当前扫描不到默认 SSID”误报成网络不在覆盖范围。
    let disconnect_target = current_wifi_to_disconnect_target(
        ssid,
        iface,
        &crate::wlan_iface::wlan_interfaces(),
    )?;
    if let Some((guid, current_ssid)) = disconnect_target {
        crate::log(&format!(
            "[wifi] 当前已关联「{}」，先断开指定网卡再重新扫描目标「{}」",
            current_ssid, ssid
        ));
        crate::wlan_iface::disconnect_on(&guid)?;
    }
    // 射频刚打开时要等 Wi-Fi 服务完成一次扫描（否则立刻 connect 还是 0x80342002）
    let target_guid = iface.and_then(crate::wlan_iface::parse_guid);
    let (ready, cnt) = crate::wifi_diag::wait_scan_ready_for(target_guid.as_ref(), 8000);
    crate::log(&format!("[wifi] 扫描就绪={} 网络数={}", ready, cnt));
    if !ready {
        return Err(
            "Wi-Fi 射频未能打开（系统可能禁用了无线开关）。请手动打开 Wi-Fi 后重试".into(),
        );
    }
    // 先看看能不能扫到这个网络：扫不到就明确告知，而不是把 0x80342002 甩给用户
    let networks=wlan_names(false,iface);
    let visible=networks.iter().take(8).cloned().collect::<Vec<_>>().join(" | ");
    crate::log(&format!("[wifi] 可见网络={}", visible));
    if !networks.is_empty() && !networks.iter().any(|s|s==ssid) {
        return Err(format!(
            "当前扫描不到「{}」。已看到：{}。请确认无线开关已开、且在该网络覆盖范围内",
            ssid,
            visible.replace("SSID", "").replace(':', "").trim()
        ));
    }
    if !password.is_empty() || !profile_exists(ssid,iface) {
        // 开放网络也要建配置，否则 connect 报 0x80342002
        add_profile(ssid, password,interface_name.as_deref())?;
    }
    // 轮询直到真的连上（最多 12 秒）；0x80342002 常见于"配置刚建好还没生效"，重试一次
    for attempt in 0..2 {
        let mut cmd = std::process::Command::new("netsh");
        cmd.args(wifi_connect_args(ssid,interface_name.as_deref()));
        cmd.creation_flags(0x0800_0000);
        let out = cmd.output().map_err(|e| format!("调用 netsh 失败：{}", e))?;
        let text = crate::time_sync::decode_command_output_with_codepage(&out.stdout, 1)
            + &crate::time_sync::decode_command_output_with_codepage(&out.stderr, 1);
        if !out.status.success() && attempt == 1 {
            crate::log(&format!(
                "[wifi] connect 失败 raw={} 可见网络={}",
                text.trim(),
                visible_networks()
            ));
            return Err(format!("Wi-Fi 连接失败：{}", hints(&text)));
        }
        for _ in 0..24 {
            if connected_to(ssid,iface) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        crate::log(&format!("[wifi] 第 {} 次连接未成功，重试", attempt + 1));
    }
    Err(format!("Wi-Fi 已发出连接请求，但未连上（{}）。请确认该网络在覆盖范围内", ssid))
}

/// 断开当前 Wi-Fi 关联。认证下线由调用方先完成，避免先断链导致 portal 无法确认下线。
pub fn wifi_disconnect_on(iface: Option<&str>) -> Result<String, String> {
    let guid=required_disconnect_guid(iface)?;
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        if let Ok(result) = std::env::var("SRUN_TEST_WIFI_DISCONNECT") {
            if let Ok(path) = std::env::var("SRUN_TEST_DISCONNECT_TRACE") {
                use std::io::Write;
                if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(file, "wifi");
                    let _ = writeln!(file, "wifi_iface={}", iface.unwrap_or(""));
                }
            }
            return simulated_wifi_disconnect(iface,Some(&result));
        }
        return simulated_wifi_disconnect(iface,None);
    }
    crate::wlan_iface::disconnect_on(&guid)?;
    Ok("Wi-Fi 已断开".into())
}

fn required_disconnect_guid(iface: Option<&str>) -> Result<windows_sys::core::GUID,String> {
    let id=iface.map(str::trim).filter(|s|!s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        .ok_or("未记录本次连接的无线网卡，未执行 Wi-Fi 断开")?;
    crate::wlan_iface::parse_guid(id).ok_or_else(||"本次连接的无线网卡 GUID 无效，未执行 Wi-Fi 断开".into())
}

fn simulated_wifi_disconnect(iface: Option<&str>, result: Option<&str>) -> Result<String,String> {
    required_disconnect_guid(iface)?;
    match result {
        Some("ok")=>Ok("Wi-Fi 已断开".into()),
        None=>Err("隔离测试未显式启用 Wi-Fi 断开模拟".into()),
        Some(_)=>Err("测试 Wi-Fi 断开失败".into()),
    }
}

fn wifi_connect_args(ssid: &str, name: Option<&str>) -> Vec<String> {
    let mut args=vec!["wlan".into(),"connect".into(),format!("name={}",ssid),format!("ssid={}",ssid)];
    if let Some(name)=name {args.push(format!("interface={}",name));} args
}

/// 找到连接目标前需要断开的旧关联。
///
/// 显式网卡只检查该 GUID；自动模式若已有任一网卡连接目标 SSID，则保留
/// 该连接。否则只有一个旧关联时才安全地断开，多个旧关联要求用户先指定
/// 网卡，避免把不相关的无线连接一起断掉。
fn current_wifi_to_disconnect_target(
    target_ssid: &str,
    selected_iface: Option<&str>,
    interfaces: &[(windows_sys::core::GUID, Option<String>)],
) -> Result<Option<(windows_sys::core::GUID, String)>, String> {
    let selected = selected_iface
        .map(str::trim)
        .filter(|id| !id.is_empty() && !id.eq_ignore_ascii_case("auto"));
    let mut other = Vec::new();
    for (guid, current) in interfaces {
        if selected.is_some_and(|id| !same_guid(id, guid)) {
            continue;
        }
        let Some(current) = current.as_deref() else {
            continue;
        };
        if current == target_ssid {
            return Ok(None);
        }
        other.push((*guid, current.to_string()));
    }
    if selected.is_none() && other.len() > 1 {
        return Err("检测到多个已关联的无线网卡，请先指定网卡后重试".into());
    }
    Ok(other.pop())
}

fn interface_alias(id: &str) -> Result<String,String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceGuidToLuid,ConvertInterfaceLuidToAlias};
    let guid=crate::wlan_iface::parse_guid(id).ok_or("无线网卡 GUID 非法")?;
    unsafe {
        let mut luid=std::mem::zeroed();
        let rc=ConvertInterfaceGuidToLuid(&guid,&mut luid);if rc!=0{return Err(format!("无线网卡不存在（{}）",rc));}
        let mut name=[0u16;257];let rc=ConvertInterfaceLuidToAlias(&luid,name.as_mut_ptr(),name.len());
        if rc!=0{return Err(format!("读取无线网卡名称失败（{}）",rc));}
        let n=name.iter().position(|&c|c==0).unwrap_or(name.len());Ok(String::from_utf16_lossy(&name[..n]))
    }
}

fn explicit_interface_enabled(id: &str) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceGuidToLuid,GetIfEntry2,MIB_IF_ROW2};
    let Some(guid)=crate::wlan_iface::parse_guid(id) else{return false};
    unsafe {let mut row:MIB_IF_ROW2=std::mem::zeroed();
        ConvertInterfaceGuidToLuid(&guid,&mut row.InterfaceLuid)==0 && GetIfEntry2(&mut row)==0 && row.AdminStatus==1}
}

/// 把 netsh 的原始报错翻译成可行动的话
fn hints(text: &str) -> String {
    let t = text.trim();
    let low = t.to_lowercase();
    if t.contains("0x80342002") {
        return "连不上：可能是当前扫描不到该网络（无线开关/飞行模式未开、或不在覆盖范围），也可能是配置文件刚创建尚未生效，重试一次通常可解决".into();
    }
    if t.contains("0x80342001") {
        return "无线配置文件创建失败（SSID 非法或权限不足）".into();
    }
    if t.contains("配置文件") || low.contains("profile") {
        return "该 Wi-Fi 尚未创建配置，且未提供密码".into();
    }
    if t.contains("无线") && (t.contains("未启用") || t.contains("禁用")) {
        return "无线网卡处于禁用状态，请先启用".into();
    }
    t.to_string()
}

/// 当前能扫到的无线网络（诊断用）
fn visible_networks() -> String {
    wlan_names(false,None).into_iter().take(8).collect::<Vec<_>>().join(" | ")
}

fn wlan_names(profiles: bool, selected: Option<&str>) -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::WiFi::*;
    let mut out=Vec::new();
    let interfaces=crate::wlan_iface::wlan_interfaces();
    unsafe {
        let mut handle=std::ptr::null_mut();let mut version=0;
        if WlanOpenHandle(2,std::ptr::null(),&mut version,&mut handle)!=0{return out;}
        for (guid,_) in interfaces {
            if selected.is_some_and(|id|!same_guid(id,&guid)){continue;}
            if profiles {
                let mut list=std::ptr::null_mut();
                if WlanGetProfileList(handle,&guid,std::ptr::null(),&mut list)==0 && !list.is_null() {
                    for p in std::slice::from_raw_parts((*list).ProfileInfo.as_ptr(),(*list).dwNumberOfItems as usize) {
                        let n=p.strProfileName.iter().position(|&c|c==0).unwrap_or(p.strProfileName.len());
                        out.push(String::from_utf16_lossy(&p.strProfileName[..n]));
                    } WlanFreeMemory(list as *mut _);
                }
            } else {
                let mut list=std::ptr::null_mut();
                if WlanGetAvailableNetworkList(handle,&guid,0,std::ptr::null(),&mut list)==0 && !list.is_null() {
                    for n in std::slice::from_raw_parts((*list).Network.as_ptr(),(*list).dwNumberOfItems as usize) {
                        out.push(String::from_utf8_lossy(&n.dot11Ssid.ucSSID[..(n.dot11Ssid.uSSIDLength as usize).min(32)]).into_owned());
                    } WlanFreeMemory(list as *mut _);
                }
            }
        } WlanCloseHandle(handle,std::ptr::null());
    } out
}

fn same_guid(id: &str, guid: &windows_sys::core::GUID) -> bool {
    crate::wlan_iface::parse_guid(id).is_some_and(|g|g.data1==guid.data1 && g.data2==guid.data2 && g.data3==guid.data3 && g.data4==guid.data4)
}

fn run_cmd(prog: &str, args: &[&str]) -> String {
    let mut c = std::process::Command::new(prog);
    c.args(args);
    c.creation_flags(0x0800_0000);
    match c.output() {
        Ok(o) => {
            crate::time_sync::decode_command_output_with_codepage(&o.stdout, 1)
                + &crate::time_sync::decode_command_output_with_codepage(&o.stderr, 1)
        }
        Err(_) => String::new(),
    }
}

/// 找无线网卡：返回（接口名, 是否已启用）。
/// 解析 `netsh interface show interface`；中文"已启用/已禁用"，英文 enabled/disabled。
fn wlan_interface() -> Option<(String, bool)> {
    let text = run_cmd("netsh", &["interface", "show", "interface"]);
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let is_wlan =
            line.contains("WLAN") || lower.contains("wi-fi") || line.contains("无线");
        if !is_wlan {
            continue;
        }
        let enabled = !(line.contains("已禁用") || lower.contains("disabled"));
        let pos = ["无线网络连接", "wlan", "wi-fi", "wifi"]
            .iter()
            .filter_map(|needle| lower.find(needle))
            .min();
        let name = pos
            .map(|idx| line[idx..].trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "WLAN".to_string());
        return Some((name, enabled));
    }
    None
}

/// 以管理员身份直接调用 netsh.exe 启用指定无线网卡（弹 UAC）。
fn elevate_netsh_enable(name: &str) {
    if name.is_empty() || name.contains('"') || name.chars().any(char::is_control) {
        crate::log("[wifi] 拒绝包含非法字符的网卡名称提权");
        return;
    }
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    let op: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = "netsh.exe".encode_utf16().chain(std::iter::once(0)).collect();
    let args: Vec<u16> = format!("interface set interface name=\"{}\" admin=enable", name)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            args.as_ptr(),
            std::ptr::null(),
            0,
        );
    }
}

/// 确保无线网卡处于启用状态。
/// 🔴 关键点：网卡"被禁用"时，普通权限的 `netsh interface set ... admin=enable` **会静默失败**
///    （允许执行但无权限改状态），必须提权。旧实现只跑了一次 netsh 且不看结果，
///    于是用户看到的现象就是"没有自动启用网卡"。
fn enable_wlan(selected_name: Option<&str>, selected_guid: Option<&str>) -> Result<(), String> {
    // 1) WLAN 服务（关掉它 wlan 命令全废）
    let svc = run_cmd("sc", &["query", "WlanSvc"]);
    if !svc.contains("RUNNING") {
        let _ = run_cmd("net", &["start", "WlanSvc"]);
        std::thread::sleep(Duration::from_millis(800));
    }

    // 2) 定位无线网卡
    let interface=selected_name.map(|name|(name.to_string(),selected_guid.is_some_and(explicit_interface_enabled))).or_else(wlan_interface);
    let Some((name, mut enabled)) = interface else {
        return Err("未找到无线网卡：这台机器可能没有 Wi-Fi 硬件，或驱动未安装".into());
    };
    crate::log(&format!("[wifi] 网卡={} 已启用={}", name, enabled));

    // 3) 非提权先试一次（已经启用时就是空操作）
    if !enabled {
        let _ = run_cmd(
            "netsh",
            &[
                "interface",
                "set",
                "interface",
                &format!("name={}", name),
                "admin=enable",
            ],
        );
        std::thread::sleep(Duration::from_millis(1200));
        enabled = selected_guid.map(explicit_interface_enabled).unwrap_or_else(||wlan_interface().map(|(_,e)|e).unwrap_or(false));
        crate::log(&format!("[wifi] 非提权启用后 已启用={}", enabled));
    }

    // 4) 仍禁用 ⇒ 提权（UAC）
    if !enabled {
        crate::log("[wifi] 需要管理员权限，弹出 UAC 提权启用");
        elevate_netsh_enable(&name);
        for _ in 0..12 {
            std::thread::sleep(Duration::from_millis(700));
            enabled = selected_guid.map(explicit_interface_enabled).unwrap_or_else(||wlan_interface().map(|(_,e)|e).unwrap_or(false));
            if enabled {
                break;
            }
        }
    }
    if !enabled {
        return Err(format!(
            "无线网卡「{}」处于禁用状态，启用需要管理员权限（已弹出授权框，请允许后重试）",
            name
        ));
    }

    // 5) 软件无线电（飞行模式）+ 等待接口就绪
    let iface_arg = format!("interface={}", name);
    let _ = run_cmd("netsh", &["wlan", "set", "autoconfig", "enabled=yes", &iface_arg]);
    for _ in 0..12 {
        if !crate::wlan_iface::wlan_interfaces().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    crate::log("[wifi] 网卡已启用");
    Ok(())
}

fn profile_exists(ssid: &str, selected: Option<&str>) -> bool {
    wlan_names(true,selected).iter().any(|name|name==ssid)
}

/// 为该 SSID 生成并导入配置文件。
/// 🔴 开放网络（NCHU_Wireless）也要配置文件！旧实现只在"有密码"时创建，
///    导致开放网络 connect 时报 `0x80342002`（找不到配置/网络不可用）。
fn add_profile(ssid: &str, password: &str, interface: Option<&str>) -> Result<(), String> {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let security = if password.trim().is_empty() {
        r#"<security>
    <authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>
  </security>"#
            .to_string()
    } else {
        format!(
            r#"<security>
    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
    <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey>
  </security>"#,
            esc(password)
        )
    };
    let xml = format!(
        r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{ssid}</name>
  <SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM>{security}</MSM>
</WLANProfile>"#,
        ssid = esc(ssid),
        security = security
    );
    let profile = TemporaryProfile::create(&xml)?;
    let mut c = std::process::Command::new("netsh");
    c.args([
        "wlan",
        "add",
        "profile",
        &format!("filename={}", profile.path.display()),
        "user=current",
    ]);
    if let Some(interface)=interface {c.arg(format!("interface={}",interface));}
    c.creation_flags(0x0800_0000);
    let out = c.output().map_err(|e| e.to_string())?;
    let text = crate::time_sync::decode_command_output_with_codepage(&out.stdout, 1)
        + &crate::time_sync::decode_command_output_with_codepage(&out.stderr, 1);
    if !text.contains("已添加") && !text.to_lowercase().contains("added") && !out.status.success() {
        return Err(format!("创建 Wi-Fi 配置文件失败：{}", text.trim()));
    }
    Ok(())
}

/// 唯一文件名 + create_new 避免覆盖；所有成功、失败和提前返回路径都删除明文配置。
struct TemporaryProfile {
    path: std::path::PathBuf,
}

impl TemporaryProfile {
    fn create(xml: &str) -> Result<Self, String> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("srun_wifi_profile-{}-{}-{}.xml", std::process::id(), stamp, n));
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)
            .map_err(|e| format!("创建 Wi-Fi 临时配置失败：{}", e))?;
        let profile = Self { path };
        file.write_all(xml.as_bytes()).map_err(|e| format!("写入 Wi-Fi 临时配置失败：{}", e))?;
        drop(file);
        Ok(profile)
    }
}

impl Drop for TemporaryProfile {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                crate::log(&format!("[wifi] 删除临时配置失败：{}", e));
            }
        }
    }
}

/// 使用 API 的真实关联 SSID，避免子串/本地化netsh输出造成假成功。
fn connected_to(ssid: &str, selected: Option<&str>) -> bool {
    crate::wlan_iface::wlan_interfaces().iter().any(|(guid,current)|connection_matches(ssid,selected,guid,current.as_deref()))
}

fn connection_matches(ssid: &str, selected: Option<&str>, guid: &windows_sys::core::GUID, current: Option<&str>) -> bool {
    selected.is_none_or(|id|same_guid(id,guid)) && current==Some(ssid)
}
