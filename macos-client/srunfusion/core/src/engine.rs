//! Unified macOS SrunFusion background engine orchestrating Campus PPPoE/Portal auth,
//! VPN bridge, PAC lease recovery, 1s traffic counters, and UI state snapshots.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::campus_env::{self, EnvStatus};
use crate::config::{self, Config};
use crate::event_log::{Level, LogEntry, LogStore, Source};
use crate::macos_net::{self, NetAdapter};
use crate::portal::{self, LoginParams};
use crate::s4;
use crate::time_sync;
use crate::traffic::{ScopeMetrics, TrafficTracker};
use crate::vpn_bridge::{VpnController, VpnState};

#[derive(Clone, Debug, Default, Serialize)]
pub struct CampusState {
    pub wired_connected: bool,
    pub wired_ip: String,
    pub wired_status: String,
    pub wired_uptime_secs: u64,
    pub wifi_connected: bool,
    pub wifi_ssid: String,
    pub wifi_ip: String,
    pub wifi_status: String,
    pub wifi_uptime_secs: u64,
    pub busy: bool,
    pub status_message: String,
    pub last_error: String,
    pub time_offset_secs: i64,
    pub time_sync_note: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct UiSnapshot {
    pub version: &'static str,
    pub config: Config,
    pub campus: CampusState,
    pub vpn: VpnState,
    pub env: EnvSummary,
    pub adapters: Vec<NetAdapter>,
    pub pppoe_services: Vec<String>,
    pub traffic_wired: ScopeMetrics,
    pub traffic_wifi: ScopeMetrics,
    pub traffic_vpn: ScopeMetrics,
    pub logs: Vec<LogEntry>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EnvSummary {
    pub internet_label: String,
    pub internet_ok: bool,
    pub campus_label: String,
    pub campus_ok: bool,
    pub upstream_campus: bool,
    pub local_ipv4: String,
    pub local_ipv6: String,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum EngineCommand {
    CampusConnect {
        mode: String,
        username: String,
        password: String,
        identity: String,
        domain: String,
    },
    CampusDisconnect {
        mode: String,
        username: String,
        identity: String,
        domain: String,
    },
    VpnConnect {
        server: String,
        username: String,
        password: String,
        keep_public_network: bool,
    },
    VpnSubmitCode {
        code: String,
    },
    VpnResendCode,
    VpnDisconnect,
    SyncTimeNow,
    ProbeEnvNow,
    SaveConfig {
        config: Config,
    },
    ExportSanitizedLogs {
        path: String,
    },
    ClearVpnError,
}

struct SharedState {
    data_dir: PathBuf,
    config: Config,
    campus: CampusState,
    env: EnvStatus,
    adapters: Vec<NetAdapter>,
    pppoe_services: Vec<String>,
    wired_tracker: TrafficTracker,
    wifi_tracker: TrafficTracker,
    vpn_tracker: TrafficTracker,
    wired_since: Option<Instant>,
    wifi_since: Option<Instant>,
    logs: LogStore,
    vpn: VpnController,
    last_env_probe: Option<Instant>,
    probing_env: bool,
}

pub struct EngineRuntime {
    shared: Arc<Mutex<SharedState>>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl EngineRuntime {
    pub fn start(data_dir: PathBuf) -> Self {
        let mut logs = LogStore::new();
        logs.push(
            Source::App,
            Level::Info,
            &format!("=== 启动 SrunFusion macOS v{} ===", crate::VERSION),
        );
        if macos_net::restore_pac_lease(&data_dir).unwrap_or(false) {
            logs.push(
                Source::Vpn,
                Level::Warning,
                "[proxy] 检测到上次异常退出遗留的系统 PAC 租约，已自动恢复",
            );
        }
        let cfg = config::load(&data_dir);
        let vpn = VpnController::new().unwrap_or_else(|e| {
            logs.push(Source::Vpn, Level::Error, &e);
            VpnController::new().expect("vpn fallback")
        });
        let adapters = macos_net::list_adapters();
        let pppoe_services = macos_net::list_pppoe_services();
        let shared = Arc::new(Mutex::new(SharedState {
            data_dir,
            config: cfg,
            campus: CampusState {
                wired_status: "未连接".into(),
                wifi_status: "未连接".into(),
                status_message: "未连接".into(),
                ..Default::default()
            },
            env: EnvStatus::default(),
            adapters,
            pppoe_services,
            wired_tracker: TrafficTracker::new(),
            wifi_tracker: TrafficTracker::new(),
            vpn_tracker: TrafficTracker::new(),
            wired_since: None,
            wifi_since: None,
            logs,
            vpn,
            last_env_probe: None,
            probing_env: false,
        }));

        let stop_flag = Arc::new(AtomicBool::new(false));
        let bg_shared = Arc::clone(&shared);
        let bg_stop = Arc::clone(&stop_flag);
        let worker = std::thread::Builder::new()
            .name("srunfusion-macos-tick".into())
            .spawn(move || {
                tick_loop(bg_shared, bg_stop);
            })
            .ok();

        Self {
            shared,
            stop_flag,
            worker,
        }
    }

    pub fn snapshot_json(&self) -> String {
        let guard = self.shared.lock().unwrap();
        let now = Instant::now();
        let ipv4 = guard
            .adapters
            .iter()
            .find(|a| !a.ipv4.is_empty())
            .map(|a| a.ipv4.clone())
            .unwrap_or_else(|| "—".into());
        let ipv6 = guard
            .adapters
            .iter()
            .find(|a| !a.ipv6.is_empty())
            .map(|a| a.ipv6.clone())
            .unwrap_or_else(|| "—".into());
        let snap = UiSnapshot {
            version: crate::VERSION,
            config: guard.config.clone(),
            campus: guard.campus.clone(),
            vpn: guard.vpn.state.clone(),
            env: EnvSummary {
                internet_label: guard.env.internet_label.clone(),
                internet_ok: guard.env.internet_ok,
                campus_label: guard.env.campus_label.clone(),
                campus_ok: guard.env.campus_ok,
                upstream_campus: guard.env.upstream_campus,
                local_ipv4: ipv4,
                local_ipv6: ipv6,
            },
            adapters: guard.adapters.clone(),
            pppoe_services: guard.pppoe_services.clone(),
            traffic_wired: guard.wired_tracker.snapshot(now),
            traffic_wifi: guard.wifi_tracker.snapshot(now),
            traffic_vpn: guard.vpn_tracker.snapshot(now),
            logs: guard.logs.entries(),
        };
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into())
    }

    pub fn dispatch_json(&self, raw: &str) -> (bool, String) {
        let cmd: EngineCommand = match serde_json::from_str(raw) {
            Ok(c) => c,
            Err(e) => return (false, format!("命令解析失败: {}", e)),
        };
        match cmd {
            EngineCommand::SaveConfig { config } => {
                let mut g = self.shared.lock().unwrap();
                let dir = g.data_dir.clone();
                if let Err(e) = config::save(&dir, &config) {
                    g.logs.push(Source::App, Level::Error, &e);
                    return (false, e);
                }
                g.config = config;
                g.logs.push(Source::App, Level::Success, "高级设置已保存");
                (true, "设置已保存".into())
            }
            EngineCommand::ExportSanitizedLogs { path } => {
                let g = self.shared.lock().unwrap();
                let content = g.logs.export_sanitized_text();
                match std::fs::write(&path, content) {
                    Ok(()) => (true, format!("已导出脱敏日志到 {}", path)),
                    Err(e) => (false, format!("导出日志失败: {}", e)),
                }
            }
            EngineCommand::ClearVpnError => {
                let mut g = self.shared.lock().unwrap();
                if g.vpn.state.phase == "error" {
                    g.vpn.state.phase = "disconnected".into();
                    g.vpn.state.stage_message = "未连接".into();
                }
                (true, "已清除错误状态".into())
            }
            EngineCommand::SyncTimeNow => {
                let (method, http_url, ntp, host) = {
                    let g = self.shared.lock().unwrap();
                    (
                        g.config.time.method.clone(),
                        g.config.time.http_url.clone(),
                        g.config.time.ntp.clone(),
                        g.config.auth.server.clone(),
                    )
                };
                let shared = Arc::clone(&self.shared);
                std::thread::spawn(move || {
                    match time_sync::sync_offset(&method, &http_url, &ntp, &host) {
                        Ok((offset, note)) => {
                            let mut g = shared.lock().unwrap();
                            g.campus.time_offset_secs = offset;
                            g.campus.time_sync_note = note.clone();
                            g.logs.push(Source::App, Level::Success, &format!("[time] {}", note));
                        }
                        Err(e) => {
                            let mut g = shared.lock().unwrap();
                            g.campus.time_sync_note = e.clone();
                            g.logs.push(Source::App, Level::Warning, &format!("[time] 校时失败: {}", e));
                        }
                    }
                });
                (true, "正在同步校园时间...".into())
            }
            EngineCommand::ProbeEnvNow => {
                trigger_env_probe(Arc::clone(&self.shared));
                (true, "已触发网络环境探测".into())
            }
            EngineCommand::CampusConnect {
                mode,
                username,
                password,
                identity,
                domain,
            } => {
                let full_user = compose_user(&username, &identity, &domain);
                let (server, pppoe_conn, time_cfg, wifi_ssid, data_dir) = {
                    let mut g = self.shared.lock().unwrap();
                    if g.campus.busy {
                        return (false, "认证操作正在进行中，请稍候".into());
                    }
                    g.campus.busy = true;
                    g.campus.last_error.clear();
                    g.campus.status_message = "正在认证校园网...".into();
                    g.config.auth.username = username.clone();
                    g.config.app.mode = mode.clone();
                    g.config.app.identity = identity.clone();
                    g.config.app.domain = domain.clone();
                    let _ = config::save(&g.data_dir, &g.config);
                    (
                        g.config.auth.server.clone(),
                        g.config.pppoe.connection_name.clone(),
                        g.config.time.clone(),
                        g.config.wifi.ssid.clone(),
                        g.data_dir.clone(),
                    )
                };
                let _ = data_dir;
                let shared = Arc::clone(&self.shared);
                std::thread::spawn(move || {
                    if mode == "pppoe" {
                        let mut offset = { shared.lock().unwrap().campus.time_offset_secs };
                        if time_cfg.enabled {
                            if let Ok((off, note)) = time_sync::sync_offset(&time_cfg.method, &time_cfg.http_url, &time_cfg.ntp, &server) {
                                offset = off;
                                let mut g = shared.lock().unwrap();
                                g.campus.time_offset_secs = off;
                                g.campus.time_sync_note = note;
                            }
                        } else {
                            offset = time_cfg.manual_offset_secs;
                        }
                        let secs = s4::local_day_seconds(offset);
                        let outcome = s4::encode_s4(&full_user, secs)
                            .and_then(|encoded| macos_net::dial_pppoe(&pppoe_conn, &encoded, &password));
                        let mut g = shared.lock().unwrap();
                        g.campus.busy = false;
                        match outcome {
                            Ok(svc) => {
                                g.campus.wired_connected = true;
                                g.campus.wired_status = format!("PPPoE 已发起 ({})", svc);
                                g.campus.status_message = "有线 PPPoE 已连接".into();
                                g.wired_since = Some(Instant::now());
                                g.logs.push(Source::Wired, Level::Success, &format!("PPPoE 拨号成功 service={}", svc));
                            }
                            Err(e) => {
                                g.campus.last_error = e.clone();
                                g.campus.status_message = e.clone();
                                g.logs.push(Source::Wired, Level::Error, &e);
                            }
                        }
                    } else {
                        // Wireless DHCP + Portal
                        if !wifi_ssid.trim().is_empty() {
                            if let Some(wifi_dev) = macos_net::detect_wifi_bsd_name() {
                                let cur = macos_net::current_wifi_ssid(&wifi_dev);
                                if cur.as_deref() != Some(wifi_ssid.trim()) {
                                    let _ = macos_net::connect_wifi(&wifi_dev, wifi_ssid.trim(), "");
                                }
                            }
                        }
                        let wifi_ip = macos_net::list_adapters()
                            .into_iter()
                            .find(|a| a.kind == "wifi" && !a.ipv4.is_empty())
                            .map(|a| a.ipv4);
                        let params = LoginParams {
                            host: &server,
                            local_ip: wifi_ip.as_deref(),
                            user: &full_user,
                            pwd: &password,
                            ac_id: "auto",
                            n: "200",
                            type_field: "1",
                        };
                        let outcome = portal::login(&params);
                        let mut g = shared.lock().unwrap();
                        g.campus.busy = false;
                        match outcome {
                            Ok((msg, ip_opt)) => {
                                g.campus.wifi_connected = true;
                                if let Some(ip) = ip_opt {
                                    g.campus.wifi_ip = ip.to_string();
                                }
                                g.campus.wifi_status = msg.clone();
                                g.campus.status_message = msg.clone();
                                g.wifi_since = Some(Instant::now());
                                g.logs.push(Source::Wireless, Level::Success, &msg);
                            }
                            Err(e) => {
                                g.campus.last_error = e.clone();
                                g.campus.status_message = e.clone();
                                g.logs.push(Source::Wireless, Level::Error, &e);
                            }
                        }
                    }
                });
                (true, "正在连接校园网...".into())
            }
            EngineCommand::CampusDisconnect {
                mode,
                username,
                identity,
                domain,
            } => {
                let full_user = compose_user(&username, &identity, &domain);
                let (server, pppoe_conn, wifi_ip) = {
                    let mut g = self.shared.lock().unwrap();
                    g.campus.busy = true;
                    g.campus.status_message = "正在断开校园网...".into();
                    (
                        g.config.auth.server.clone(),
                        g.config.pppoe.connection_name.clone(),
                        g.adapters
                            .iter()
                            .find(|a| a.kind == "wifi" && !a.ipv4.is_empty())
                            .map(|a| a.ipv4.clone()),
                    )
                };
                let shared = Arc::clone(&self.shared);
                std::thread::spawn(move || {
                    if mode == "pppoe" {
                        let _ = macos_net::disconnect_pppoe(&pppoe_conn);
                        let mut g = shared.lock().unwrap();
                        g.campus.busy = false;
                        g.campus.wired_connected = false;
                        g.campus.wired_status = "未连接".into();
                        g.campus.status_message = "已断开有线 PPPoE".into();
                        g.wired_since = None;
                        g.logs.push(Source::Wired, Level::Info, "已断开 PPPoE 连接");
                    } else {
                        let params = LoginParams {
                            host: &server,
                            local_ip: wifi_ip.as_deref(),
                            user: &full_user,
                            pwd: "",
                            ac_id: "auto",
                            n: "200",
                            type_field: "1",
                        };
                        let res = portal::logout(&params);
                        let mut g = shared.lock().unwrap();
                        g.campus.busy = false;
                        g.campus.wifi_connected = false;
                        g.wifi_since = None;
                        match res {
                            Ok(msg) => {
                                g.campus.wifi_status = "未连接".into();
                                g.campus.status_message = msg.clone();
                                g.logs.push(Source::Wireless, Level::Info, &msg);
                            }
                            Err(e) => {
                                g.campus.last_error = e.clone();
                                g.campus.status_message = e.clone();
                                g.logs.push(Source::Wireless, Level::Warning, &e);
                            }
                        }
                    }
                });
                (true, "正在断开...".into())
            }
            EngineCommand::VpnConnect {
                server,
                username,
                password,
                keep_public_network,
            } => {
                let mut g = self.shared.lock().unwrap();
                let dir = g.data_dir.clone();
                g.config.vpn.server = server.clone();
                g.config.vpn.username = username.clone();
                g.config.vpn.keep_public_network = keep_public_network;
                let _ = config::save(&dir, &g.config);
                let preserve = g.config.vpn.preserve_proxy;
                match g
                    .vpn
                    .connect(&server, &username, &password, keep_public_network, preserve, &dir)
                {
                    Ok(()) => {
                        g.logs.push(Source::Vpn, Level::Info, &format!("[vpn] 正在连接 {}", server));
                        (true, "正在发起 VPN 连接...".into())
                    }
                    Err(e) => {
                        g.vpn.state.phase = "error".into();
                        g.vpn.state.stage_message = e.clone();
                        g.logs.push(Source::Vpn, Level::Error, &e);
                        (false, e)
                    }
                }
            }
            EngineCommand::VpnSubmitCode { code } => {
                let mut g = self.shared.lock().unwrap();
                match g.vpn.submit_code(&code) {
                    Ok(()) => (true, "已提交验证码".into()),
                    Err(e) => (false, e),
                }
            }
            EngineCommand::VpnResendCode => {
                let mut g = self.shared.lock().unwrap();
                match g.vpn.resend_code() {
                    Ok(()) => (true, "已请求重发验证码".into()),
                    Err(e) => (false, e),
                }
            }
            EngineCommand::VpnDisconnect => {
                let mut g = self.shared.lock().unwrap();
                let dir = g.data_dir.clone();
                g.vpn.disconnect(&dir);
                g.logs.push(Source::Vpn, Level::Info, "[vpn] 用户请求断开 VPN");
                (true, "正在断开 VPN...".into())
            }
        }
    }
}

impl Drop for EngineRuntime {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        {
            let mut g = self.shared.lock().unwrap();
            let dir = g.data_dir.clone();
            g.vpn.disconnect(&dir);
            let _ = macos_net::restore_pac_lease(&dir);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

pub fn compose_user(username: &str, identity: &str, custom_domain: &str) -> String {
    let base = username.trim();
    if base.is_empty() || base.contains('@') {
        return base.to_string();
    }
    let suffix = if !custom_domain.trim().is_empty() {
        custom_domain.trim().trim_start_matches('@')
    } else {
        match identity {
            "teacher" => "teacher",
            "other" => "",
            _ => "nchu",
        }
    };
    if suffix.is_empty() {
        base.to_string()
    } else {
        format!("{}@{}", base, suffix)
    }
}

fn trigger_env_probe(shared: Arc<Mutex<SharedState>>) {
    let (should_spawn, vpn_up) = {
        let mut g = shared.lock().unwrap();
        if g.probing_env {
            return;
        }
        g.probing_env = true;
        (true, g.vpn.state.phase == "connected")
    };
    if should_spawn {
        std::thread::spawn(move || {
            let st = campus_env::probe_environment(vpn_up);
            let mut g = shared.lock().unwrap();
            g.env = st;
            g.last_env_probe = Some(Instant::now());
            g.probing_env = false;
        });
    }
}

fn tick_loop(shared: Arc<Mutex<SharedState>>, stop_flag: Arc<AtomicBool>) {
    let mut tick_count: u64 = 0;
    while !stop_flag.load(Ordering::Acquire) {
        let adapters = macos_net::list_adapters();
        let pppoe_services = if tick_count % 5 == 0 {
            Some(macos_net::list_pppoe_services())
        } else {
            None
        };
        let now = Instant::now();
        let should_probe_env;
        {
            let mut g = shared.lock().unwrap();
            g.adapters = adapters;
            if let Some(svcs) = pppoe_services {
                g.pppoe_services = svcs;
            }
            let dir = g.data_dir.clone();
            let apply_pac = g.config.vpn.keep_public_network && g.config.vpn.preserve_proxy;
            let (vpn_logs, _) = g.vpn.poll(&dir, apply_pac);
            for (lvl, msg) in vpn_logs {
                g.logs.push(Source::Vpn, lvl, &msg);
            }

            // Sample wired/ppp interface
            let wired = g
                .adapters
                .iter()
                .find(|a| a.kind == "ppp" && a.is_up)
                .or_else(|| g.adapters.iter().find(|a| a.kind == "wired" && a.is_up))
                .cloned();
            if let Some(w) = wired {
                g.campus.wired_ip = w.ipv4.clone();
                if w.kind == "ppp" {
                    g.campus.wired_connected = true;
                    g.campus.wired_status = "PPPoE 已连接".into();
                    g.wired_since.get_or_insert(now);
                } else if !w.ipv4.is_empty() && !g.campus.wired_connected {
                    g.campus.wired_status = if g.env.campus_ok {
                        "上游校园网可用".into()
                    } else {
                        "物理已插线".into()
                    };
                    g.wired_since.get_or_insert(now);
                }
                g.wired_tracker.observe(&w.bsd_name, w.rx_bytes, w.tx_bytes, now);
            } else {
                g.wired_tracker.observe_unavailable();
                if !g.campus.busy {
                    g.campus.wired_status = "未连接".into();
                    g.campus.wired_ip.clear();
                    g.wired_since = None;
                }
            }
            g.campus.wired_uptime_secs = g.wired_since.map(|t| now.saturating_duration_since(t).as_secs()).unwrap_or(0);

            // Sample wifi interface
            let wifi = g.adapters.iter().find(|a| a.kind == "wifi" && a.is_up).cloned();
            if let Some(w) = wifi {
                g.campus.wifi_ip = w.ipv4.clone();
                g.campus.wifi_ssid = w.ssid.clone().unwrap_or_default();
                g.wifi_tracker.observe(&w.bsd_name, w.rx_bytes, w.tx_bytes, now);
                if g.campus.wifi_connected {
                    g.wifi_since.get_or_insert(now);
                }
            } else {
                g.wifi_tracker.observe_unavailable();
                if !g.campus.busy && !g.campus.wifi_connected {
                    g.campus.wifi_status = "未连接".into();
                    g.campus.wifi_ip.clear();
                    g.campus.wifi_ssid.clear();
                    g.wifi_since = None;
                }
            }
            g.campus.wifi_uptime_secs = g.wifi_since.map(|t| now.saturating_duration_since(t).as_secs()).unwrap_or(0);

            // Sample VPN byte totals from userspace tunnel counters
            if g.vpn.state.phase == "connected" {
                let rx = g.vpn.state.bytes_rx;
                let tx = g.vpn.state.bytes_tx;
                g.vpn_tracker.observe("vpn-tunnel", rx, tx, now);
            } else {
                g.vpn_tracker.observe_unavailable();
            }

            should_probe_env = !g.probing_env
                && (g.last_env_probe.is_none()
                    || g.last_env_probe.is_some_and(|t| t.elapsed().as_secs() >= 45));
        }
        if should_probe_env {
            trigger_env_probe(Arc::clone(&shared));
        }
        tick_count = tick_count.wrapping_add(1);
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composes_domain_identities_correctly() {
        assert_eq!(compose_user("24000001", "student", ""), "24000001@nchu");
        assert_eq!(compose_user("10086", "teacher", ""), "10086@teacher");
        assert_eq!(compose_user("24000001@vip", "student", ""), "24000001@vip");
        assert_eq!(compose_user("24000001", "student", "custom"), "24000001@custom");
    }
}
