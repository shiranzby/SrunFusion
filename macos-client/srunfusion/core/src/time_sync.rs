//! Campus time sync (SNTP UDP/123 & HTTP Date header) computing process-local
//! clock offset without requiring root privileges to mutate macOS system clock.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NTP_EPOCH_OFFSET: i64 = 2_208_988_800;

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn parse_http_date(text: &str) -> Option<i64> {
    for line in text.lines() {
        let l = line.trim();
        if !l.to_ascii_lowercase().starts_with("date:") {
            continue;
        }
        let parts: Vec<&str> = l[5..].trim().split_whitespace().collect();
        if parts.len() < 5 {
            return None;
        }
        let day: i64 = parts[1].parse().ok()?;
        let mon = match parts[2] {
            "Jan" => 1,
            "Feb" => 2,
            "Mar" => 3,
            "Apr" => 4,
            "May" => 5,
            "Jun" => 6,
            "Jul" => 7,
            "Aug" => 8,
            "Sep" => 9,
            "Oct" => 10,
            "Nov" => 11,
            "Dec" => 12,
            _ => return None,
        };
        let year: i64 = parts[3].parse().ok()?;
        let hms: Vec<&str> = parts[4].split(':').collect();
        if hms.len() < 3 {
            return None;
        }
        let (h, mi, se): (i64, i64, i64) = (
            hms[0].parse().ok()?,
            hms[1].parse().ok()?,
            hms[2].parse().ok()?,
        );
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let max_day = match mon {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if leap {
                    29
                } else {
                    28
                }
            }
            _ => return None,
        };
        if !(1970..=9999).contains(&year)
            || !(1..=max_day).contains(&day)
            || !(0..=23).contains(&h)
            || !(0..=59).contains(&mi)
            || !(0..=59).contains(&se)
        {
            return None;
        }
        return Some(days_from_civil(year, mon, day) * 86400 + h * 3600 + mi * 60 + se);
    }
    None
}

pub fn fetch_http_unix(input: &str) -> Result<i64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("HTTP 校时地址为空".into());
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p.parse::<u16>().map_err(|_| "HTTP 校时端口非法")?)
    } else {
        (authority, 80u16)
    };
    let path = {
        let p = &rest[split..];
        if p.is_empty() { "/" } else { p }
    };
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("解析 HTTP 校时地址失败: {}", e))?
        .next()
        .ok_or("未找到 HTTP 校时地址")?;
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let req = format!("HEAD {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, authority);
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf[..n]);
    parse_http_date(&text).ok_or_else(|| "响应缺少标准 Date 头部".into())
}

pub fn fetch_ntp_unix(server: &str) -> Result<i64, String> {
    let host = server.trim();
    if host.is_empty() {
        return Err("NTP 服务器为空".into());
    }
    let addr = if host.contains(':') {
        host.to_socket_addrs()
    } else {
        (host, 123).to_socket_addrs()
    }
    .map_err(|e| format!("解析 NTP 地址失败: {}", e))?
    .next()
    .ok_or("未找到 NTP 地址")?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let mut packet = [0u8; 48];
    packet[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
    sock.send_to(&packet, addr).map_err(|e| e.to_string())?;
    let (n, _) = sock.recv_from(&mut packet).map_err(|e| e.to_string())?;
    if n < 48 {
        return Err("NTP 响应过短".into());
    }
    let secs = u32::from_be_bytes([packet[40], packet[41], packet[42], packet[43]]) as i64;
    if secs < NTP_EPOCH_OFFSET {
        return Err("NTP 返回时间戳无效".into());
    }
    Ok(secs - NTP_EPOCH_OFFSET)
}

pub fn sync_offset(method: &str, http_url: &str, ntp_server: &str, portal_host: &str) -> Result<(i64, String), String> {
    let now_local = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let (remote_unix, via) = match method {
        "ntp" => {
            let target = if ntp_server.trim().is_empty() { "ntp.ntsc.ac.cn" } else { ntp_server.trim() };
            (fetch_ntp_unix(target)?, format!("NTP({})", target))
        }
        "http" | "" => {
            let fallback_url = format!("http://{}/", if portal_host.trim().is_empty() { "10.1.88.4" } else { portal_host.trim() });
            let url = if http_url.trim().is_empty() { fallback_url.as_str() } else { http_url.trim() };
            (fetch_http_unix(url)?, format!("HTTP({})", url))
        }
        _ => return Ok((0, "未启用自动校时".into())),
    };
    let offset = remote_unix - now_local;
    Ok((offset, format!("已同步校园时间偏移 {:+} 秒 [{}]", offset, via)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc1123_date_header() {
        let headers = "HTTP/1.1 200 OK\r\nDate: Sat, 05 Dec 2026 01:02:03 GMT\r\n";
        let ts = parse_http_date(headers).unwrap();
        assert_eq!(ts, 1_796_432_523);
    }
}
