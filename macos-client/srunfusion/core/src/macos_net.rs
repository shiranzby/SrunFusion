//! macOS networking integration:
//! - Zero-subprocess `getifaddrs` enumeration (IPv4, IPv6, byte counters via `AF_LINK` `if_data`)
//! - `IP_BOUND_IF` socket pinning for dual-homed Wi-Fi/Wired portal auth
//! - `scutil --nc` PPPoE session control + `networksetup` Wi-Fi & PAC lease crash recovery

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
#[cfg(target_os = "macos")]
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Default, Serialize)]
pub struct NetAdapter {
    pub bsd_name: String,
    pub kind: String, // "wired" | "wifi" | "ppp" | "other"
    pub is_up: bool,
    pub ipv4: String,
    pub ipv6: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub ssid: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ServiceProxyBackup {
    pub service: String,
    pub pac_enabled: bool,
    pub pac_url: String,
    pub web_enabled: bool,
    pub web_host: String,
    pub web_port: u16,
    pub https_enabled: bool,
    pub https_host: String,
    pub https_port: u16,
    pub socks_enabled: bool,
    pub socks_host: String,
    pub socks_port: u16,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PacLeaseRecord {
    pub active_pac_url: String,
    pub services: Vec<ServiceProxyBackup>,
}

pub fn pin_socket_to_ipv4(_socket: &socket2::Socket, _source: Ipv4Addr) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
            return Err("无法读取 macOS 网络接口列表".into());
        }
        let mut current = addrs;
        let mut found_idx = None;
        unsafe {
            while !current.is_null() {
                let entry = &*current;
                let up = (entry.ifa_flags as i32 & libc::IFF_UP) != 0;
                if up && !entry.ifa_addr.is_null() && !entry.ifa_name.is_null() {
                    if i32::from((*entry.ifa_addr).sa_family) == libc::AF_INET {
                        let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                        if sin.sin_addr.s_addr.to_ne_bytes() == _source.octets() {
                            let idx = libc::if_nametoindex(entry.ifa_name);
                            if idx != 0 {
                                found_idx = Some(idx);
                                break;
                            }
                        }
                    }
                }
                current = entry.ifa_next;
            }
            libc::freeifaddrs(addrs);
        }
        let idx = found_idx.ok_or_else(|| format!("找不到源地址 {} 对应的 macOS 接口", _source))?;
        let opt = idx as libc::c_uint;
        let rc = unsafe {
            libc::setsockopt(
                _socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                (&opt as *const libc::c_uint).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!("IP_BOUND_IF 绑定接口失败: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

pub fn list_adapters() -> Vec<NetAdapter> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        let wifi_iface = detect_wifi_bsd_name();
        let wifi_ssid = wifi_iface.as_deref().and_then(current_wifi_ssid);

        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut addrs) } != 0 || addrs.is_null() {
            return Vec::new();
        }
        let mut map: HashMap<String, NetAdapter> = HashMap::new();
        let mut cur = addrs;
        unsafe {
            while !cur.is_null() {
                let entry = &*cur;
                if !entry.ifa_name.is_null() {
                    let name = CStr::from_ptr(entry.ifa_name).to_string_lossy().into_owned();
                    let flags = entry.ifa_flags as i32;
                    if (flags & libc::IFF_LOOPBACK) == 0 && !name.starts_with("utun") && !name.starts_with("awdl") && !name.starts_with("llw") {
                        let adapter = map.entry(name.clone()).or_insert_with(|| {
                            let kind = if name.starts_with("ppp") {
                                "ppp"
                            } else if wifi_iface.as_deref() == Some(name.as_str()) {
                                "wifi"
                            } else if name.starts_with("en") {
                                "wired"
                            } else {
                                "other"
                            };
                            NetAdapter {
                                bsd_name: name.clone(),
                                kind: kind.into(),
                                is_up: (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0,
                                ssid: if kind == "wifi" { wifi_ssid.clone() } else { None },
                                ..Default::default()
                            }
                        });
                        adapter.is_up |= (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
                        if !entry.ifa_addr.is_null() {
                            let fam = i32::from((*entry.ifa_addr).sa_family);
                            if fam == libc::AF_INET {
                                let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                                if adapter.ipv4.is_empty() && !ip.is_link_local() && !ip.is_unspecified() {
                                    adapter.ipv4 = ip.to_string();
                                }
                            } else if fam == libc::AF_INET6 {
                                let sin6 = &*(entry.ifa_addr as *const libc::sockaddr_in6);
                                let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                                // Prefer non-link-local global/ULA IPv6 for display
                                if adapter.ipv6.is_empty() && !ip6.is_unicast_link_local() && !ip6.is_loopback() && !ip6.is_unspecified() {
                                    adapter.ipv6 = ip6.to_string();
                                }
                            } else if fam == libc::AF_LINK && !entry.ifa_data.is_null() {
                                let data = &*(entry.ifa_data as *const libc::if_data);
                                adapter.rx_bytes = u64::from(data.ifi_ibytes);
                                adapter.tx_bytes = u64::from(data.ifi_obytes);
                            }
                        }
                    }
                }
                cur = entry.ifa_next;
            }
            libc::freeifaddrs(addrs);
        }
        let mut rows: Vec<NetAdapter> = map.into_values().collect();
        rows.sort_by(|a, b| a.bsd_name.cmp(&b.bsd_name));
        rows
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

pub fn default_source_ipv4() -> Option<Ipv4Addr> {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.1.88.4:80").is_ok() {
            if let Ok(std::net::SocketAddr::V4(v4)) = sock.local_addr() {
                if !v4.ip().is_unspecified() && !v4.ip().is_loopback() {
                    return Some(*v4.ip());
                }
            }
        }
    }
    list_adapters()
        .into_iter()
        .find(|a| !a.ipv4.is_empty() && a.is_up)
        .and_then(|a| a.ipv4.parse().ok())
}

#[cfg(target_os = "macos")]
pub fn detect_wifi_bsd_name() -> Option<String> {
    let out = Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut is_wifi_block = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(port) = t.strip_prefix("Hardware Port:") {
            let p = port.trim().to_ascii_lowercase();
            is_wifi_block = p.contains("wi-fi") || p.contains("airport");
        } else if is_wifi_block {
            if let Some(dev) = t.strip_prefix("Device:") {
                let d = dev.trim();
                if !d.is_empty() {
                    return Some(d.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub fn detect_wifi_bsd_name() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
pub fn current_wifi_ssid(bsd_iface: &str) -> Option<String> {
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getairportnetwork", bsd_iface])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for prefix in ["Current Wi-Fi Network:", "Current AirPort Network:"] {
            if let Some(rest) = text.trim().strip_prefix(prefix) {
                let ssid = rest.trim();
                if !ssid.is_empty() && !ssid.contains("not associated") {
                    return Some(ssid.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
pub fn current_wifi_ssid(_bsd_iface: &str) -> Option<String> {
    None
}

pub fn connect_wifi(bsd_iface: &str, ssid: &str, password: &str) -> Result<(), String> {
    let mut args = vec!["-setairportnetwork", bsd_iface, ssid];
    if !password.is_empty() {
        args.push(password);
    }
    let out = Command::new("/usr/sbin/networksetup")
        .args(&args)
        .output()
        .map_err(|e| format!("调用 networksetup 连接 Wi-Fi 失败: {}", e))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if msg.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            msg
        });
    }
    Ok(())
}

pub fn list_pppoe_services() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = Command::new("/usr/bin/scutil").args(["--nc", "list"]).output() else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut names = Vec::new();
        for line in text.lines() {
            if line.contains("PPP:") || line.contains("PPPoE") {
                if let Some(first_q) = line.find('"') {
                    if let Some(end_q) = line[first_q + 1..].find('"') {
                        let name = &line[first_q + 1..first_q + 1 + end_q];
                        if !name.is_empty() && !names.iter().any(|n| n == name) {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
        names
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

pub fn pppoe_service_status(service: &str) -> String {
    if service.trim().is_empty() {
        return "Disconnected".into();
    }
    let Ok(out) = Command::new("/usr/bin/scutil")
        .args(["--nc", "status", service])
        .output()
    else {
        return "Unknown".into();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("Disconnected")
        .trim()
        .to_string()
}

pub fn dial_pppoe(service: &str, encoded_user: &str, password: &str) -> Result<String, String> {
    let target = if service.trim().is_empty() {
        let services = list_pppoe_services();
        match services.as_slice() {
            [only] => only.clone(),
            [] => {
                return Err(
                    "macOS 系统中尚未创建 PPPoE 宽带服务，请先在「系统设置 → 网络 → 添加服务 → PPPoE」创建宽带连接（推荐命名 srun-pppoe），并在高级设置填写名称".into(),
                )
            }
            _ => {
                return Err(format!(
                    "检测到多个 PPPoE 服务 ({})，请在高级设置明确填写连接名",
                    services.join(", ")
                ))
            }
        }
    } else {
        service.trim().to_string()
    };

    // Update PPPoE account & secret cleanly before dialing via scutil --nc start.
    // Note: scutil also supports `--user` / `--password` overrides safely without persisting S4 encoded username if passed at dial time,
    // and we still call `--user` / `--password` so the time-dependent {S4} token is always fresh!
    let out = Command::new("/usr/bin/scutil")
        .args([
            "--nc",
            "start",
            &target,
            "--user",
            encoded_user,
            "--password",
            password,
        ])
        .output()
        .map_err(|e| format!("调用 scutil 启动 PPPoE 失败: {}", e))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !err.is_empty() { err } else { stdout };
        return Err(if detail.is_empty() {
            format!("PPPoE 服务 `{}` 拨号失败（请检查服务名或系统网络权限）", target)
        } else {
            format!("PPPoE 拨号失败: {}", detail)
        });
    }
    Ok(target)
}

pub fn disconnect_pppoe(service: &str) -> Result<(), String> {
    let target = if service.trim().is_empty() {
        let list = list_pppoe_services();
        if let Some(first) = list.first() {
            first.clone()
        } else {
            return Ok(());
        }
    } else {
        service.trim().to_string()
    };
    let _ = Command::new("/usr/bin/scutil")
        .args(["--nc", "stop", &target])
        .output();
    Ok(())
}

// ── PAC Proxy Lease & Crash Recovery ──

fn list_active_network_services() -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1) // header line
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*'))
        .map(String::from)
        .collect()
}

fn parse_networksetup_kv(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

fn read_service_proxy(service: &str) -> ServiceProxyBackup {
    let mut b = ServiceProxyBackup {
        service: service.to_string(),
        ..Default::default()
    };
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getautoproxyurl", service])
        .output()
    {
        let kv = parse_networksetup_kv(&String::from_utf8_lossy(&out.stdout));
        b.pac_enabled = kv.get("enabled").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
        b.pac_url = kv
            .get("url")
            .filter(|v| !v.eq_ignore_ascii_case("(null)"))
            .cloned()
            .unwrap_or_default();
    }
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getwebproxy", service])
        .output()
    {
        let kv = parse_networksetup_kv(&String::from_utf8_lossy(&out.stdout));
        b.web_enabled = kv.get("enabled").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
        b.web_host = kv.get("server").cloned().unwrap_or_default();
        b.web_port = kv.get("port").and_then(|p| p.parse().ok()).unwrap_or(0);
    }
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getsecurewebproxy", service])
        .output()
    {
        let kv = parse_networksetup_kv(&String::from_utf8_lossy(&out.stdout));
        b.https_enabled = kv.get("enabled").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
        b.https_host = kv.get("server").cloned().unwrap_or_default();
        b.https_port = kv.get("port").and_then(|p| p.parse().ok()).unwrap_or(0);
    }
    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .args(["-getsocksfirewallproxy", service])
        .output()
    {
        let kv = parse_networksetup_kv(&String::from_utf8_lossy(&out.stdout));
        b.socks_enabled = kv.get("enabled").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
        b.socks_host = kv.get("server").cloned().unwrap_or_default();
        b.socks_port = kv.get("port").and_then(|p| p.parse().ok()).unwrap_or(0);
    }
    b
}

pub fn derive_fallback_policy(backups: &[ServiceProxyBackup]) -> srun_vpn_core::pac::FallbackPolicy {
    for b in backups {
        if b.socks_enabled && !b.socks_host.is_empty() && b.socks_port > 0 {
            return srun_vpn_core::pac::FallbackPolicy::Proxy(format!(
                "SOCKS5 {}:{}; SOCKS {}:{}; DIRECT",
                b.socks_host, b.socks_port, b.socks_host, b.socks_port
            ));
        }
        if b.https_enabled && !b.https_host.is_empty() && b.https_port > 0 {
            return srun_vpn_core::pac::FallbackPolicy::Proxy(format!(
                "PROXY {}:{}",
                b.https_host, b.https_port
            ));
        }
        if b.web_enabled && !b.web_host.is_empty() && b.web_port > 0 {
            return srun_vpn_core::pac::FallbackPolicy::Proxy(format!(
                "PROXY {}:{}",
                b.web_host, b.web_port
            ));
        }
    }
    srun_vpn_core::pac::FallbackPolicy::Direct
}

pub fn lease_path(data_dir: &Path) -> PathBuf {
    data_dir.join("proxy_lease.json")
}

pub fn install_pac_lease(data_dir: &Path, pac_url: &str) -> Result<srun_vpn_core::pac::FallbackPolicy, String> {
    let lp = lease_path(data_dir);
    // Recover any stale lease first so we capture the user's true prior state
    if lp.exists() {
        let _ = restore_pac_lease(data_dir);
    }
    let services: Vec<ServiceProxyBackup> = list_active_network_services()
        .into_iter()
        .map(|s| read_service_proxy(&s))
        .collect();
    let fallback = derive_fallback_policy(&services);
    let record = PacLeaseRecord {
        active_pac_url: pac_url.to_string(),
        services: services.clone(),
    };
    if let Ok(json) = serde_json::to_vec_pretty(&record) {
        let _ = fs::write(&lp, json);
    }
    for svc in &services {
        let _ = Command::new("/usr/sbin/networksetup")
            .args(["-setautoproxyurl", &svc.service, pac_url])
            .output();
        let _ = Command::new("/usr/sbin/networksetup")
            .args(["-setautoproxystate", &svc.service, "on"])
            .output();
    }
    Ok(fallback)
}

pub fn restore_pac_lease(data_dir: &Path) -> Result<bool, String> {
    let lp = lease_path(data_dir);
    if !lp.exists() {
        return Ok(false);
    }
    let bytes = fs::read(&lp).map_err(|e| format!("读取代理租约备份失败: {}", e))?;
    let record: PacLeaseRecord =
        serde_json::from_slice(&bytes).map_err(|e| format!("解析代理租约备份失败: {}", e))?;
    for svc in &record.services {
        if svc.pac_enabled && !svc.pac_url.is_empty() && !svc.pac_url.contains("127.0.0.1") {
            let _ = Command::new("/usr/sbin/networksetup")
                .args(["-setautoproxyurl", &svc.service, &svc.pac_url])
                .output();
            let _ = Command::new("/usr/sbin/networksetup")
                .args(["-setautoproxystate", &svc.service, "on"])
                .output();
        } else {
            let _ = Command::new("/usr/sbin/networksetup")
                .args(["-setautoproxystate", &svc.service, "off"])
                .output();
        }
    }
    let _ = fs::remove_file(&lp);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_policy_preserves_prior_socks_or_http_proxy() {
        let backups = vec![ServiceProxyBackup {
            service: "Wi-Fi".into(),
            socks_enabled: true,
            socks_host: "127.0.0.1".into(),
            socks_port: 7890,
            ..Default::default()
        }];
        let policy = derive_fallback_policy(&backups);
        assert!(matches!(
            policy,
            srun_vpn_core::pac::FallbackPolicy::Proxy(ref s) if s.contains("SOCKS5 127.0.0.1:7890")
        ));
    }

    #[test]
    fn kv_parser_handles_networksetup_output() {
        let sample = "Enabled: Yes\nURL: http://127.0.0.1:8080/proxy.pac\n";
        let kv = parse_networksetup_kv(sample);
        assert_eq!(kv.get("enabled").map(String::as_str), Some("Yes"));
        assert_eq!(
            kv.get("url").map(String::as_str),
            Some("http://127.0.0.1:8080/proxy.pac")
        );
    }
}
