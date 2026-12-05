//! Campus intranet / internet probe (direct TCP/HTTP without PAC side effects).

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reachability {
    Reachable,
    Unconfirmed,
}

#[derive(Clone, Debug)]
pub struct EnvStatus {
    pub internet_label: String,
    pub internet_ok: bool,
    pub campus_label: String,
    pub campus_ok: bool,
    pub upstream_campus: bool,
    pub source_ip: Option<IpAddr>,
}

impl Default for EnvStatus {
    fn default() -> Self {
        Self {
            internet_label: "检测中...".into(),
            internet_ok: false,
            campus_label: "未检测".into(),
            campus_ok: false,
            upstream_campus: false,
            source_ip: None,
        }
    }
}

fn tcp_http_head(host: &str, port: u16, path: &str, timeout: Duration) -> Option<(u16, IpAddr)> {
    let addr = (host, port).to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let local = stream.local_addr().ok()?.ip();
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let req = format!("HEAD {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, host);
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).ok()?;
    let first = String::from_utf8_lossy(&buf[..n]).lines().next()?.to_string();
    let code = first.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    Some((code, local))
}

pub fn probe_environment(vpn_connected: bool) -> EnvStatus {
    let mut st = EnvStatus::default();
    if let Some((code, src)) = tcp_http_head("www.baidu.com", 80, "/", Duration::from_secs(2)) {
        st.internet_ok = (200..400).contains(&code);
        st.internet_label = if st.internet_ok {
            "当前系统网络已通".into()
        } else {
            format!("公网受限 (HTTP {})", code)
        };
        st.source_ip = Some(src);
    } else if let Some((_, src)) = tcp_http_head("connect.rom.miui.com", 80, "/generate_204", Duration::from_secs(2)) {
        st.internet_ok = true;
        st.internet_label = "当前系统网络已通".into();
        st.source_ip = Some(src);
    } else {
        st.internet_ok = false;
        st.internet_label = "未连接公网".into();
    }

    if let Some((code, src)) = tcp_http_head("jwc.nchu.edu.cn", 80, "/", Duration::from_secs(2)) {
        st.campus_ok = (200..400).contains(&code);
        st.source_ip.get_or_insert(src);
    } else if let Some((code, src)) = tcp_http_head("10.1.88.4", 80, "/", Duration::from_secs(2)) {
        st.campus_ok = (200..400).contains(&code);
        st.source_ip.get_or_insert(src);
    }

    if st.campus_ok && !vpn_connected {
        st.upstream_campus = !st.source_ip.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified());
        st.campus_label = "已接入校园内网（直连）".into();
    } else if vpn_connected {
        st.campus_label = "校园网通道可用（校外 VPN）".into();
    } else {
        st.campus_label = "未接入校园资源".into();
    }
    st
}
