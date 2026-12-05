//! 网络状态采样：本机 IPv4 / IPv6 + 累计收发字节。
//!
//! IPv4/IPv6 取第一条非回环、非链路本地的单播地址；
//! 字节数仅取选中接口的 GetIfTable2 计数，不汇总 VPN/底层/其它接口。

use std::ffi::c_void;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIfTable2, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

#[derive(Default, Clone)]
pub struct Sample {
    /// 选中接口的稳定 GUID（小写、不含大括号）；用于把速率/流量绑定到同一接口。
    pub iface_id: String,
    pub ipv4: String,
    pub ipv6: String,
    pub rx: u64,
    pub tx: u64,
}

fn fmt_v4(a: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

fn fmt_v6(a: &[u8; 16]) -> String {
    // 压缩成 :: 形式（简易实现：按 16 位分组去掉连续 0）
    let seg: Vec<u16> = (0..8)
        .map(|i| ((a[i * 2] as u16) << 8) | a[i * 2 + 1] as u16)
        .collect();
    let mut best_start = 8;
    let mut best_len = 0;
    let mut i = 0;
    while i < 8 {
        if seg[i] == 0 {
            let s = i;
            while i < 8 && seg[i] == 0 {
                i += 1;
            }
            if i - s > best_len {
                best_len = i - s;
                best_start = s;
            }
        } else {
            i += 1;
        }
    }
    if best_len < 2 {
        return seg
            .iter()
            .map(|v| format!("{:x}", v))
            .collect::<Vec<_>>()
            .join(":");
    }
    let head = seg[..best_start]
        .iter()
        .map(|v| format!("{:x}", v))
        .collect::<Vec<_>>()
        .join(":");
    let tail = seg[best_start + best_len..]
        .iter()
        .map(|v| format!("{:x}", v))
        .collect::<Vec<_>>()
        .join(":");
    format!("{}::{}", head, tail)
}

pub fn sample() -> Sample {
    sample_with_ssid(None)
}

/// 按配置选择接口并采样。显式 GUID 优先于 SSID 自动选择。
pub fn sample_for_config(c: &crate::cfg::Config) -> Sample {
    let ssid = if c.app.mode == "dhcp" {
        Some(if c.wifi.ssid.trim().is_empty() { "NCHU_Wireless" } else { c.wifi.ssid.as_str() })
    } else { None };
    let iface = (!c.network.iface.trim().is_empty() && c.network.iface.trim() != "auto")
        .then_some(c.network.iface.as_str());
    sample_for_iface(ssid, iface)
}

pub fn sample_for_iface(want_ssid: Option<&str>, iface: Option<&str>) -> Sample {
    sample_impl(want_ssid, iface)
}

/// Physical Ethernet only. VMware, Wintun and vendor VPNs are not cable links.
pub fn physical_ethernet(adapters:&[Adapter])->Option<&Adapter>{
    unsafe{let mut table=std::ptr::null_mut();if GetIfTable2(&mut table)!=0||table.is_null(){return None;}
        let rows=std::slice::from_raw_parts((*table).Table.as_ptr(),(*table).NumEntries as usize);
        let found=adapters.iter().find(|a|!a.is_wlan&&rows.iter().any(|r|r.Type==6&&r.OperStatus==1&&r.InterfaceAndOperStatusFlags._bitfield&1!=0&&guid_text(&r.InterfaceGuid)==normalize_guid(&a.guid)));
        FreeMibTable(table.cast());found
    }
}

/// 在代理工作线程中把已选源 IPv4 映射到 Windows 接口索引。
/// 该查询不写系统网络；找不到接口时由代理放弃该路径并尝试其它路径。
pub fn if_index_for_ipv4(source: &str) -> Option<u32> {
    let wanted = source.parse::<std::net::Ipv4Addr>().ok()?.octets();
    unsafe {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null::<c_void>(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if rc == 111 {
            buf = vec![0u8; size as usize];
            rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null::<c_void>(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
        }
        if rc != 0 { return None; }
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let ad = &*p;
            if ad.OperStatus == 1 {
                let mut u = ad.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = &*u;
                    let sa = ua.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let base = sa as *const u8;
                        let mut addr = [0u8; 4];
                        std::ptr::copy_nonoverlapping(base.add(4), addr.as_mut_ptr(), 4);
                        if addr == wanted {
                            let index = ad.Anonymous1.Anonymous.IfIndex;
                            return (index != 0).then_some(index);
                        }
                    }
                    u = ua.Next;
                }
            }
            p = ad.Next;
        }
    }
    None
}

/// 按 SSID 选网卡：DHCP 无线时必须取「连到目标 SSID 的那块无线网卡」的地址。
/// 一块可用网卡（供「高级设置 → 网络 → 网卡」选择）
#[derive(Clone, Default)]
pub struct Adapter {
    pub name: String,
    pub guid: String,
    pub is_wlan: bool,
    pub ssid: Option<String>,
    pub ipv4: String,
}

/// 枚举可用于认证的网卡（跳过回环/无地址/APIPA）
pub fn list_adapters() -> Vec<Adapter> {
    let mut out: Vec<Adapter> = Vec::new();
    unsafe {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null::<c_void>(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if rc == 111 {
            buf = vec![0u8; size as usize];
            rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null::<c_void>(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
        }
        if rc != 0 {
            return out;
        }
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let ad = &*p;
            if ad.IfType != 24 && ad.OperStatus == 1 {
                let mut v4 = String::new();
                let mut u = ad.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = &*u;
                    let sa = ua.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let base = sa as *const u8;
                        let mut a = [0u8; 4];
                        std::ptr::copy_nonoverlapping(base.add(4), a.as_mut_ptr(), 4);
                        let apipa = a[0] == 169 && a[1] == 254;
                        if a != [127, 0, 0, 1] && !apipa {
                            v4 = fmt_v4(&a);
                            break;
                        }
                    }
                    u = ua.Next;
                }
                if !v4.is_empty() {
                    let guid_s = if ad.AdapterName.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(ad.AdapterName as *const i8)
                            .to_string_lossy()
                            .to_string()
                    };
                    let guid = crate::wlan_iface::parse_guid(&guid_s);
                    let ssid = if ad.IfType == 71 {
                        guid.as_ref().and_then(crate::wlan_iface::wlan_ssid_of)
                    } else { None };
                    let name = if ad.FriendlyName.is_null() {
                        guid_s.clone()
                    } else {
                        let mut n = 0usize;
                        let pw = ad.FriendlyName as *const u16;
                        while n < 256 && *pw.add(n) != 0 {
                            n += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(pw, n))
                    };
                    out.push(Adapter {
                        name,
                        guid: guid_s,
                        is_wlan: ad.IfType == 71,
                        ssid,
                        ipv4: v4,
                    });
                }
            }
            p = ad.Next;
        }
    }
    out
}

/// 自动挑选用于无线认证的网卡。
/// 规则：① 无线且 SSID 匹配 ② 无线 ③ 名字含 WLAN / Wi-Fi / WiFi / 无线 ④ 任意有地址的网卡。
/// 加 ③ 是为了覆盖「无线网卡驱动把 IfType 报成非 71」以及未连接时的场景。
pub fn auto_pick(ssid: &str) -> Option<Adapter> {
    let list = list_adapters();
    auto_pick_from(&list, ssid)
}

/// 纯选择函数：绘制/命中层使用后台快照，不触发 WLAN/网卡枚举 IO。
pub fn auto_pick_from(list: &[Adapter], ssid: &str) -> Option<Adapter> {
    let want = ssid.trim();
    if !want.is_empty() {
        if let Some(a) = list
            .iter()
            .find(|a| a.is_wlan && a.ssid.as_deref() == Some(want))
        {
            return Some(a.clone());
        }
    }
    const KEYS: [&str; 4] = ["WLAN", "WI-FI", "WIFI", "无线"];
    if let Some(a) = list.iter().find(|a| {
        let up = a.name.to_uppercase();
        a.is_wlan || KEYS.iter().any(|k| up.contains(k))
    }) {
        return Some(a.clone());
    }
    list.iter().find(|a| !a.ipv4.is_empty()).cloned()
}

pub fn sample_with_ssid(want_ssid: Option<&str>) -> Sample {
    sample_for_iface(want_ssid, None)
}

fn normalize_guid(s: &str) -> String {
    s.trim().trim_start_matches('{').trim_end_matches('}').to_ascii_lowercase()
}

fn guid_text(g: &windows_sys::core::GUID) -> String {
    format!("{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3],
        g.data4[4], g.data4[5], g.data4[6], g.data4[7])
}

type Candidate = (bool, Option<String>, String, String, bool, String, bool);

fn pick_candidate<'a>(cands: &'a [Candidate], wanted_ssid: Option<&str>, wanted_iface: Option<&str>) -> Option<&'a Candidate> {
    if let Some(id) = wanted_iface.map(normalize_guid).filter(|s| !s.is_empty()) {
        return cands.iter().find(|c| normalize_guid(&c.5) == id);
    }
    if let Some(want) = wanted_ssid.map(str::trim).filter(|s| !s.is_empty()) {
        return cands.iter().find(|c| c.0 && c.1.as_deref() == Some(want));
    }
    cands.iter().find(|c| c.6 && !c.2.is_empty())
        .or_else(|| cands.iter().find(|c| c.4 && !c.2.is_empty()))
        .or_else(|| cands.iter().find(|c| c.0))
        .or_else(|| cands.first())
}

#[derive(Default)]
struct SelectionLog { recent:std::collections::VecDeque<(String,Option<String>)> }
impl SelectionLog {
    fn changed(&mut self,ssid:Option<&str>,iface:Option<&str>,description:Option<&str>)->bool{
        let key=if let Some(id)=iface.map(normalize_guid).filter(|id|!id.is_empty()){format!("iface:{id}")}
            else if let Some(ssid)=ssid.map(str::trim).filter(|ssid|!ssid.is_empty()){format!("ssid:{ssid}")}else{String::new()};
        let mut entry=self.recent.iter().position(|entry|entry.0==key).and_then(|index|self.recent.remove(index)).unwrap_or((key,None));
        let changed=description.is_some()&&entry.1.as_deref()!=description;
        if entry.1.as_deref()!=description{entry.1=description.map(str::to_owned);}
        if self.recent.len()==8{self.recent.pop_front();}
        self.recent.push_back(entry);changed
    }
}

fn sample_impl(want_ssid: Option<&str>, wanted_iface: Option<&str>) -> Sample {
    let mut out = Sample::default();
    unsafe {
        // ── IP 地址 ──
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null::<c_void>(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if rc == 111 {
            // ERROR_BUFFER_OVERFLOW：按需扩容再试一次
            buf = vec![0u8; size as usize];
            rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null::<c_void>(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
        }
        if rc == 0 {
            // 候选： (是否无线, 该网卡当前 SSID, IPv4, IPv6)
            let mut cands: Vec<Candidate> = Vec::new();
            let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !p.is_null() {
                let ad = &*p;
                // 断开的接口可能保留旧IP；不能把旧地址当成当前认证链路。
                if ad.OperStatus == 1 {
                    let is_wlan = ad.IfType == 71; // IF_TYPE_IEEE80211
                    // AdapterName 是 "{GUID}" 形式的 ANSI 串
                    let guid_s = if ad.AdapterName.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(ad.AdapterName as *const i8).to_string_lossy().to_string()
                    };
                    let guid = crate::wlan_iface::parse_guid(&guid_s);
                    let ssid = if is_wlan {
                        guid.as_ref().and_then(crate::wlan_iface::wlan_ssid_of)
                    } else { None };
                    let mut v4 = String::new();
                    let mut v6 = String::new();
                    let mut u = ad.FirstUnicastAddress;
                    while !u.is_null() {
                        let ua = &*u;
                        let sa = ua.Address.lpSockaddr;
                        if !sa.is_null() {
                            let fam = (*sa).sa_family;
                            let base = sa as *const u8;
                            if fam == AF_INET {
                                let mut a = [0u8; 4];
                                std::ptr::copy_nonoverlapping(base.add(4), a.as_mut_ptr(), 4);
                                // 跳过回环与 APIPA（169.254.x.x 链路本地，未拿到 DHCP 地址时系统会挂这个）
                                let apipa = a[0] == 169 && a[1] == 254;
                                if v4.is_empty() && a != [127, 0, 0, 1] && !apipa {
                                    v4 = fmt_v4(&a);
                                }
                            } else if fam == AF_INET6 {
                                let mut a = [0u8; 16];
                                std::ptr::copy_nonoverlapping(base.add(8), a.as_mut_ptr(), 16);
                                // 跳过链路本地 fe80:: 与回环 ::
                                let link_local = a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
                                let loopback = a.iter().all(|&b| b == 0)
                                    || (a[..15].iter().all(|&b| b == 0) && a[15] == 1);
                                if v6.is_empty() && !link_local && !loopback {
                                    v6 = fmt_v6(&a);
                                }
                            }
                        }
                        u = ua.Next;
                    }
                    if !v4.is_empty() || !v6.is_empty() {
                        let has_gw = !ad.FirstGatewayAddress.is_null();
                        cands.push((is_wlan, ssid, v4, v6, has_gw, guid_s, ad.IfType == 23));
                    }
                }
                p = ad.Next;
            }

            // 选择优先级：① 无线且 SSID 匹配 ② 任一无线 ③ 任意有地址的网卡
            let pick = pick_candidate(&cands, want_ssid, wanted_iface);
            if let Some(c) = pick {
                out.ipv4 = c.2.clone();
                out.ipv6 = c.3.clone();
                out.iface_id = normalize_guid(&c.5);
            }
            // Independent default/configured/physical queries must not overwrite each other's last selection.
            static LAST:std::sync::OnceLock<std::sync::Mutex<SelectionLog>>=std::sync::OnceLock::new();
            let desc=pick.map(|c|format!("iface={} wlan={} ssid={:?} ipv4={} ipv6={}",c.5,c.0,c.1,c.2,c.3));
            let changed=LAST.get_or_init(||std::sync::Mutex::new(SelectionLog::default())).lock().unwrap().changed(want_ssid,wanted_iface,desc.as_deref());
            if changed{if let Some(desc)=desc{crate::log(&format!("[net] 选中网卡 {desc}"));}}
        }

        // ── 收发字节 ──
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) == 0 && !table.is_null() {
            let t = &*table;
            let n = t.NumEntries as usize;
            let rows = std::slice::from_raw_parts(t.Table.as_ptr(), n);
            for r in rows {
                if out.iface_id.is_empty() || r.Type == 24 || guid_text(&r.InterfaceGuid) != out.iface_id {
                    continue; // 回环
                }
                out.rx = r.InOctets;
                out.tx = r.OutOctets;
                break;
            }
            FreeMibTable(table as *const c_void);
        }
    }
    out
}

/// 字节数 → 人类可读（B/KB/MB/GB）
pub fn human(n: f64) -> String {
    const K: f64 = 1024.0;
    if n < K {
        format!("{:.0} B", n)
    } else if n < K * K {
        format!("{:.1} KB", n / K)
    } else if n < K * K * K {
        format!("{:.1} MB", n / (K * K))
    } else {
        format!("{:.2} GB", n / (K * K * K))
    }
}

/// 秒 → 1天2时3分4秒
pub fn human_dur(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{}天{}时{}分", d, h, m)
    } else if h > 0 {
        format!("{}时{}分{}秒", h, m, s)
    } else if m > 0 {
        format!("{}分{}秒", m, s)
    } else {
        format!("{}秒", s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_interleaved_sampling_queries_do_not_repeat_selection_logs(){
        let mut log=SelectionLog::default();let mut emitted=0;
        for _ in 0..100{
            emitted+=log.changed(None,None,Some("PPP 10.0.0.1"))as usize;
            emitted+=log.changed(None,Some("{WIFI}"),Some("Wi-Fi hotspot 192.0.2.1"))as usize;
        }assert_eq!(emitted,2,"two stable samplers are not200 network changes");
        assert!(!log.changed(Some("ignored by explicit GUID"),Some(" wifi "),Some("Wi-Fi hotspot 192.0.2.1")));
        assert!(log.changed(None,None,Some("PPP 10.0.0.2")),"real address changes must still be logged");
        assert!(!log.changed(None,None,None));assert!(log.changed(None,None,Some("PPP 10.0.0.2")),"reappearance after a missing adapter is observable");
    }
    #[test]
    fn selection_log_history_is_bounded_without_evicting_active_queries(){
        let mut log=SelectionLog::default();assert!(log.changed(None,None,Some("stable default")));
        for number in 0..1000{
            assert!(log.changed(Some(&format!("campus-{number}")),None,Some("new query")));
            assert!(!log.changed(None,None,Some("stable default")));assert!(log.recent.len()<=8);
        }
        assert!(log.changed(Some(" campus-final "),None,Some("Wi-Fi address")));
        assert!(!log.changed(Some("campus-final"),Some("{}"),Some("Wi-Fi address")));
    }

    fn candidates() -> Vec<Candidate> {
        vec![
            (false, None, "10.1.0.1".into(), "".into(), true, "{ethernet}".into(), false),
            (true, Some("campus".into()), "10.2.0.1".into(), "".into(), true, "{wifi}".into(), false),
            (false, None, "10.3.0.1".into(), "".into(), false, "{ppp}".into(), true),
        ]
    }

    #[test]
    fn explicit_interface_and_ssid_do_not_fall_back_to_other_networks() {
        let c = candidates();
        assert_eq!(pick_candidate(&c, Some("campus"), None).unwrap().2, "10.2.0.1");
        assert_eq!(pick_candidate(&c, Some("campus"), Some("ETHERNET")).unwrap().2, "10.1.0.1");
        assert!(pick_candidate(&c, Some("missing"), None).is_none());
        assert!(pick_candidate(&c, Some("campus"), Some("missing")).is_none());
    }

    #[test]
    fn auto_pppoe_prefers_the_ppp_interface_over_underlying_ethernet() {
        let c = candidates();
        assert_eq!(pick_candidate(&c, None, None).unwrap().2, "10.3.0.1");
    }

    #[test]
    fn cached_adapter_selection_preserves_ssid_and_driver_name_fallback() {
        let ethernet=Adapter {name:"Ethernet".into(),guid:"ethernet".into(),ipv4:"10.1.0.1".into(),..Default::default()};
        let wifi=Adapter {name:"Wi-Fi".into(),guid:"wifi".into(),ipv4:"10.2.0.1".into(),is_wlan:true,ssid:Some("campus".into())};
        let legacy=Adapter {name:"Wireless WiFi adapter".into(),guid:"legacy".into(),ipv4:"10.3.0.1".into(),..Default::default()};
        assert_eq!(auto_pick_from(&[ethernet.clone(),wifi],"campus").unwrap().guid,"wifi");
        assert_eq!(auto_pick_from(&[ethernet,legacy],"").unwrap().guid,"legacy");
        assert!(auto_pick_from(&[],"campus").is_none());
    }
}
