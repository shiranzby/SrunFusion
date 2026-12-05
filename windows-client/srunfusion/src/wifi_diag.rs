//! WLAN 诊断：直接用 Windows WLAN API（wlanapi.dll）读真实状态。
//!
//! 用途：`SrunFusion.exe --wifi-diag` 把结果**边测边写**到
//! `%TEMP%\srun_wifi_diag.txt`，避免某一步卡住导致什么都拿不到。
//!
//! 为什么不用 netsh：netsh 的报错是本地化文本 + 十六进制码，
//! `wlan connect` 的 0x80342002 既可能是"没配置"也可能是"扫不到"，无法区分。
//! 用 API 可以明确回答：① 有几个无线接口 ② 无线电开没开 ③ 扫到哪些 SSID ④ 各自有没有配置。

use std::io::Write;

use windows_sys::Win32::NetworkManagement::WiFi::{
    wlan_intf_opcode_radio_state, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
    WlanGetAvailableNetworkList, WlanOpenHandle, WlanQueryInterface, WlanScan,
    WLAN_AVAILABLE_NETWORK_LIST, WLAN_INTERFACE_INFO_LIST,
};

fn wide_to_string(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

fn state_text(s: i32) -> &'static str {
    match s {
        1 => "已连接",
        2 => "已断开",
        3 => "正在关联",
        4 => "正在发现",
        5 => "正在认证",
        6 => "正在四次握手",
        7 => "暂时断开",
        _ => "未知",
    }
}

/// 生成诊断报告，逐行写入 out（每行 flush，卡住也能留下已测部分）
pub fn write_report(out: &mut dyn Write) {
    macro_rules! line {
        ($($a:tt)*) => {{
            let _ = writeln!(out, $($a)*);
            let _ = out.flush();
        }};
    }

    unsafe {
        let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        let mut neg: u32 = 0;
        let rc = WlanOpenHandle(2, std::ptr::null(), &mut neg, &mut h);
        line!("=== WLAN 诊断 ===");
        line!("WlanOpenHandle rc={} negotiated={}", rc, neg);
        if rc != 0 {
            line!("（WLAN 服务未启动或权限不足）");
            return;
        }

        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let e = WlanEnumInterfaces(h, std::ptr::null(), &mut list);
        line!("WlanEnumInterfaces rc={} ptr_null={}", e, list.is_null());
        if e != 0 || list.is_null() {
            WlanCloseHandle(h, std::ptr::null());
            return;
        }

        let n = (*list).dwNumberOfItems as usize;
        line!("无线接口数量: {}", n);
        let arr = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);

        for (idx, it) in arr.iter().enumerate() {
            line!(
                "\n[接口 {}] {} 状态={}",
                idx,
                wide_to_string(&it.strInterfaceDescription),
                state_text(it.isState)
            );

            // ① 无线电：只查询，不设置，避免动坏驱动状态
            let mut sz: u32 = 0;
            let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut vt: i32 = 0;
            let q = WlanQueryInterface(
                h,
                &it.InterfaceGuid,
                wlan_intf_opcode_radio_state,
                std::ptr::null(),
                &mut sz,
                &mut data,
                &mut vt,
            );
            line!("  无线电查询 rc={} size={}", q, sz);
            if q == 0 && !data.is_null() {
                if sz >= 16 {
                    let phys = *(data as *const u32) as usize;
                    line!("  PHY 数量={}", phys);
                    let base = data as *const u8;
                    for p in 0..phys.min(4) {
                        let off = 4 + p * 12;
                        if off + 12 > sz as usize {
                            break;
                        }
                        let sw = *(base.add(off + 4) as *const i32);
                        let hw = *(base.add(off + 8) as *const i32);
                        line!("    PHY{} 软件={} 硬件={}（1=开 2=关）", p, sw, hw);
                    }
                }
                WlanFreeMemory(data);
            } else if !data.is_null() {
                WlanFreeMemory(data);
            }

            // ② 可见网络
            let mut net: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
            let g = WlanGetAvailableNetworkList(h, &it.InterfaceGuid, 0, std::ptr::null(), &mut net);
            line!("  扫描 rc={}", g);
            if g != 0 || net.is_null() {
                continue;
            }
            let cnt = (*net).dwNumberOfItems as usize;
            line!("  扫描到 {} 个网络:", cnt);
            let na = std::slice::from_raw_parts((*net).Network.as_ptr(), cnt);
            for w in na {
                let len = (w.dot11Ssid.uSSIDLength as usize).min(32);
                let ssid = String::from_utf8_lossy(&w.dot11Ssid.ucSSID[..len]).to_string();
                let prof = wide_to_string(&w.strProfileName);
                line!(
                    "    - SSID={:?} 信号={}% 可连接={} 加密={} 配置={:?} flags=0x{:x}",
                    ssid,
                    w.wlanSignalQuality,
                    w.bNetworkConnectable,
                    w.bSecurityEnabled,
                    prof,
                    w.dwFlags
                );
            }
            WlanFreeMemory(net as *mut core::ffi::c_void);
        }

        WlanFreeMemory(list as *mut core::ffi::c_void);
        WlanCloseHandle(h, std::ptr::null());
        line!("\n=== 诊断结束 ===");
    }
}

/// 打开/关闭软件无线电（Wi-Fi 开关 / 飞行模式）。
/// 🔴 关键：WlanSetInterface 的 radio_state 必须传 **sizeof(WLAN_RADIO_STATE)** 大小的缓冲
/// （本机 772 字节 = 4 + 64×12），我之前只传 16 字节被拒 ERROR_INVALID_PARAMETER(87)。
pub fn radio_set(on: bool) -> Result<(), String> {
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WlanSetInterface, WLAN_RADIO_STATE,
    };
    unsafe {
        let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
        let mut neg: u32 = 0;
        if WlanOpenHandle(2, std::ptr::null(), &mut neg, &mut h) != 0 {
            return Err("WlanOpenHandle 失败".into());
        }
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(h, std::ptr::null(), &mut list) != 0 || list.is_null() {
            WlanCloseHandle(h, std::ptr::null());
            return Err("WlanEnumInterfaces 失败".into());
        }
        let n = (*list).dwNumberOfItems as usize;
        let arr = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);
        let Some(it) = arr.first() else {
            WlanFreeMemory(list as *mut core::ffi::c_void);
            WlanCloseHandle(h, std::ptr::null());
            return Err("没有无线接口".into());
        };
        let guid = it.InterfaceGuid;

        // 读当前状态
        let mut sz: u32 = 0;
        let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut vt: i32 = 0;
        let q = WlanQueryInterface(
            h,
            &guid,
            wlan_intf_opcode_radio_state,
            std::ptr::null(),
            &mut sz,
            &mut data,
            &mut vt,
        );
        if q != 0 || data.is_null() || sz < 16 {
            if !data.is_null() {
                WlanFreeMemory(data);
            }
            WlanFreeMemory(list as *mut core::ffi::c_void);
            WlanCloseHandle(h, std::ptr::null());
            return Err(format!("读取无线电状态失败 rc={}", q));
        }

        // 复制到自有缓冲（WLAN_RADIO_STATE 固定 772 字节），只把"软件"置为目标值
        let total = std::mem::size_of::<WLAN_RADIO_STATE>() as u32;
        let mut buf = vec![0u8; total as usize];
        std::ptr::copy_nonoverlapping(data as *const u8, buf.as_mut_ptr(), (sz as usize).min(total as usize));
        WlanFreeMemory(data);
        let phys = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let target: i32 = if on { 1 } else { 2 };
        for p in 0..phys.min(64) {
            let off = 4 + p * 12;
            buf[off + 4..off + 8].copy_from_slice(&target.to_ne_bytes());
        }

        let rc = WlanSetInterface(
            h,
            &guid,
            wlan_intf_opcode_radio_state,
            total,
            buf.as_ptr() as *const core::ffi::c_void,
            std::ptr::null(),
        );
        WlanFreeMemory(list as *mut core::ffi::c_void);
        WlanCloseHandle(h, std::ptr::null());
        crate::log(&format!("[wifi] WlanSetInterface radio on={} rc={}", on, rc));
        if rc == 0 { Ok(()) } else { Err(format!("设置无线电失败 rc={}", rc)) }
    }
}


/// 用 **WinRT Radio Manager** 真正打开/关闭 Wi-Fi 射频开关。
/// WlanSetInterface(wlan_intf_opcode_radio_state) 在 Windows 10+ 会返回 87（有意不支持），
/// 官方推荐的替代就是 Windows.Devices.Radios.Radio —— 这也是唯一能在程序里真正打开
/// "Wi-Fi 开关（软件无线电）"的受支持接口。
pub fn radio_set_winrt(on: bool) -> Result<String, String> {
    use windows::Devices::Radios::{Radio, RadioKind, RadioState};
    let radios = Radio::GetRadiosAsync()
        .map_err(|e| format!("GetRadiosAsync 调用失败: {e}"))?
        .get()
        .map_err(|e| format!("枚举无线电失败: {e}"))?;
    let want = if on { RadioState::On } else { RadioState::Off };
    let mut names: Vec<String> = Vec::new();
    for r in radios {
        let kind = r.Kind().unwrap_or_default();
        let name = r.Name().map(|h| h.to_string()).unwrap_or_default();
        if kind == RadioKind::WiFi {
            let before = r.State().map(|s| format!("{s:?}")).unwrap_or_default();
            r.SetStateAsync(want)
                .map_err(|e| format!("SetStateAsync 调用失败: {e}"))?
                .get()
                .map_err(|e| format!("设置状态失败: {e}"))?;
            let after = r.State().map(|s| format!("{s:?}")).unwrap_or_default();
            crate::log(&format!(
                "[radio] WiFi 无线电 {} {} -> {}", name, before, after
            ));
            names.push(format!("{}（{} -> {}）", name, before, after));
        }
    }
    if names.is_empty() {
        return Err("没有找到 Wi-Fi 类型的无线电设备".into());
    }
    Ok(names.join(", "))
}


/// 等扫描可用（射频刚打开后需要 1~4 秒才出结果）。
/// 返回 (是否就绪, 就绪时扫到的网络数量)
pub fn wait_scan_ready(max_ms: u64) -> (bool, usize) {
    wait_scan_ready_for(None, max_ms)
}

pub fn wait_scan_ready_for(
    target_guid: Option<&windows_sys::core::GUID>,
    max_ms: u64,
) -> (bool, usize) {
    let step = 500u64;
    let mut waited = 0u64;
    let mut scan_requested = false;
    while waited <= max_ms {
        unsafe {
            let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
            let mut neg: u32 = 0;
            if WlanOpenHandle(2, std::ptr::null(), &mut neg, &mut h) == 0 {
                let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
                if WlanEnumInterfaces(h, std::ptr::null(), &mut list) == 0 && !list.is_null() {
                    let n = (*list).dwNumberOfItems as usize;
                    if n > 0 {
                        let arr = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);
                        let chosen = target_guid
                            .and_then(|want| {
                                arr.iter().find(|it| {
                                    it.InterfaceGuid.data1 == want.data1
                                        && it.InterfaceGuid.data2 == want.data2
                                        && it.InterfaceGuid.data3 == want.data3
                                        && it.InterfaceGuid.data4 == want.data4
                                })
                            })
                            .unwrap_or(&arr[0]);
                        let guid = chosen.InterfaceGuid;
                        let mut net: *mut WLAN_AVAILABLE_NETWORK_LIST = std::ptr::null_mut();
                        let rc = WlanGetAvailableNetworkList(
                            h,
                            &guid,
                            0,
                            std::ptr::null(),
                            &mut net,
                        );
                        let cnt = if rc == 0 && !net.is_null() {
                            let c = (*net).dwNumberOfItems as usize;
                            WlanFreeMemory(net as *mut core::ffi::c_void);
                            Some(c)
                        } else {
                            None
                        };
                        if matches!(cnt, None | Some(0)) && !scan_requested && waited + step <= max_ms {
                            let _ = WlanScan(h, &guid, std::ptr::null(), std::ptr::null(), std::ptr::null());
                            scan_requested = true;
                        }
                        WlanFreeMemory(list as *mut core::ffi::c_void);
                        if let Some(c) = cnt {
                            if c > 0 || waited + step > max_ms || scan_requested && waited > 0 {
                                WlanCloseHandle(h, std::ptr::null());
                                return (true, c);
                            }
                        }
                    } else {
                        WlanFreeMemory(list as *mut core::ffi::c_void);
                    }
                }
                WlanCloseHandle(h, std::ptr::null());
            }
        }
        if waited + step > max_ms {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(step));
        waited += step;
    }
    (false, 0)
}

/// 供 CLI 调用：写文件，最多等 10 秒（扫描通常 1~4 秒）
pub fn run_to_file() -> String {
    let path = std::env::temp_dir().join("srun_wifi_diag.txt");
    let p2 = path.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok(mut f) = std::fs::File::create(&p2) {
            write_report(&mut f);
        }
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
    std::fs::read_to_string(&path).unwrap_or_else(|_| "(诊断文件未生成)".into())
}
