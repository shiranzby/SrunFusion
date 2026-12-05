//! macOS bridge to `srun_vpn_core::runtime::Runtime` + OpenSSL 3 dylib availability check
//! + PAC fallback lease lifecycle.

use serde::Serialize;
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize)]
pub struct VpnState {
    pub phase: String, // "disconnected" | "connecting" | "waiting_code" | "connected" | "error"
    pub stage_message: String,
    pub virtual_ip: String,
    pub pac_url: String,
    pub proxy_address: String,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub connected_seconds: u64,
    pub active_connections: u32,
    pub openssl_available: bool,
    pub openssl_hint: String,
    pub waiting_code: bool,
    pub resend_after: u32,
    pub pac_installed: bool,
}

pub fn check_openssl3() -> (bool, String) {
    #[cfg(target_os = "macos")]
    {
        let dir = srun_vpn_core::legacy_tls::LegacyTlsStream::default_openssl_dir();
        let has_ssl = dir.join("libssl.3.dylib").is_file();
        let has_crypto = dir.join("libcrypto.3.dylib").is_file();
        if has_ssl && has_crypto {
            return (true, format!("OpenSSL 3 就绪 ({})", dir.display()));
        }
        return (
            false,
            "未检测到 OpenSSL 3 动态库，校外 VPN 需要 `brew install openssl@3`".into(),
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        (false, "仅 macOS 运行环境支持 OpenSSL 3 检测".into())
    }
}

#[cfg(any(windows, target_os = "macos"))]
pub struct VpnController {
    runtime: srun_vpn_core::runtime::Runtime,
    active_op: u64,
    pub state: VpnState,
}

#[cfg(any(windows, target_os = "macos"))]
impl VpnController {
    pub fn new() -> Result<Self, String> {
        let runtime = srun_vpn_core::runtime::Runtime::spawn()
            .map_err(|e| format!("初始化 VPN 后台线程失败: {}", e))?;
        let (ok, hint) = check_openssl3();
        Ok(Self {
            runtime,
            active_op: 0,
            state: VpnState {
                phase: "disconnected".into(),
                stage_message: "未连接".into(),
                openssl_available: ok,
                openssl_hint: hint,
                ..Default::default()
            },
        })
    }

    pub fn connect(
        &mut self,
        server: &str,
        username: &str,
        password: &str,
        keep_public_network: bool,
        preserve_proxy: bool,
        data_dir: &Path,
    ) -> Result<(), String> {
        let source = crate::macos_net::default_source_ipv4()
            .ok_or_else(|| "未检测到可用的本机 IPv4 出口地址，请先连接 Wi-Fi 或有线网络".to_string())?;
        let mut opts = srun_vpn_core::runtime::Options::new(server, username, password, source);
        if keep_public_network && preserve_proxy {
            let pac_preview = "http://127.0.0.1:0/proxy.pac";
            if let Ok(fallback) = crate::macos_net::install_pac_lease(data_dir, pac_preview) {
                opts.fallback_policy = fallback;
            }
        }
        let op = self.runtime.send(srun_vpn_core::runtime::Command::Connect(opts))?;
        self.active_op = op;
        self.state.phase = "connecting".into();
        self.state.stage_message = "正在发起校园 VPN 认证...".into();
        self.state.waiting_code = false;
        Ok(())
    }

    pub fn submit_code(&mut self, code: &str) -> Result<(), String> {
        self.runtime
            .send(srun_vpn_core::runtime::Command::SubmitCode(code.trim().to_string()))?;
        self.state.stage_message = "正在提交短信验证码...".into();
        Ok(())
    }

    pub fn resend_code(&mut self) -> Result<(), String> {
        self.runtime.send(srun_vpn_core::runtime::Command::ResendCode)?;
        self.state.stage_message = "已请求重发短信验证码".into();
        Ok(())
    }

    pub fn disconnect(&mut self, data_dir: &Path) {
        let _ = self.runtime.send(srun_vpn_core::runtime::Command::Disconnect);
        let _ = crate::macos_net::restore_pac_lease(data_dir);
        self.state.pac_installed = false;
        self.state.waiting_code = false;
        self.state.phase = "disconnected".into();
        self.state.stage_message = "正在断开 VPN...".into();
    }

    /// Poll pending events from `srun-vpn-core` and return `(log_messages, became_connected_pac_url)`
    pub fn poll(&mut self, data_dir: &Path, apply_system_pac: bool) -> (Vec<(crate::event_log::Level, String)>, Option<String>) {
        let mut logs = Vec::new();
        let mut pac_installed_url = None;
        while let Ok(ev) = self.runtime.try_recv() {
            if ev.operation < self.active_op {
                continue;
            }
            match ev.kind {
                srun_vpn_core::runtime::EventKind::Connecting { stage } => {
                    self.state.phase = "connecting".into();
                    self.state.stage_message = stage.clone();
                    self.state.waiting_code = false;
                    logs.push((crate::event_log::Level::Info, format!("[vpn] {}", stage)));
                }
                srun_vpn_core::runtime::EventKind::WaitingCode {
                    resend_after,
                    delivery_reported,
                } => {
                    self.state.phase = "waiting_code".into();
                    self.state.waiting_code = true;
                    self.state.resend_after = resend_after;
                    self.state.stage_message = if delivery_reported {
                        "需要短信二次验证，请填写收到的 6 位验证码".into()
                    } else {
                        "需要短信验证码验证".into()
                    };
                    logs.push((crate::event_log::Level::Warning, "[vpn] 等待短信验证码".into()));
                }
                srun_vpn_core::runtime::EventKind::Connected {
                    virtual_ip,
                    proxy_address,
                    pac_url,
                    policy_limited: _,
                } => {
                    self.state.phase = "connected".into();
                    self.state.waiting_code = false;
                    self.state.virtual_ip = virtual_ip.to_string();
                    self.state.proxy_address = proxy_address.to_string();
                    self.state.pac_url = pac_url.clone();
                    self.state.stage_message = format!("VPN 已连接 (虚拟 IP {})", virtual_ip);
                    if apply_system_pac {
                        if let Err(e) = crate::macos_net::install_pac_lease(data_dir, &pac_url) {
                            logs.push((crate::event_log::Level::Warning, format!("[vpn] 系统 PAC 应用失败: {}", e)));
                        } else {
                            self.state.pac_installed = true;
                            pac_installed_url = Some(pac_url.clone());
                        }
                    }
                    logs.push((
                        crate::event_log::Level::Success,
                        format!("[vpn] 隧道连接成功 IP={} PAC={}", virtual_ip, proxy_address),
                    ));
                }
                srun_vpn_core::runtime::EventKind::Stats(st) => {
                    self.state.bytes_rx = st.bytes_received;
                    self.state.bytes_tx = st.bytes_sent;
                    self.state.rx_bps = st.download_bytes_per_second;
                    self.state.tx_bps = st.upload_bytes_per_second;
                    self.state.connected_seconds = st.connected_seconds;
                    self.state.active_connections = st.active_connections;
                }
                srun_vpn_core::runtime::EventKind::Disconnected { logout_confirmed } => {
                    self.state.phase = "disconnected".into();
                    self.state.waiting_code = false;
                    self.state.virtual_ip.clear();
                    self.state.proxy_address.clear();
                    self.state.pac_url.clear();
                    self.state.rx_bps = 0;
                    self.state.tx_bps = 0;
                    self.state.connected_seconds = 0;
                    self.state.active_connections = 0;
                    if self.state.pac_installed {
                        let _ = crate::macos_net::restore_pac_lease(data_dir);
                        self.state.pac_installed = false;
                    }
                    self.state.stage_message = if logout_confirmed {
                        "VPN 已安全注销".into()
                    } else {
                        "VPN 已断开（未确认服务端注销）".into()
                    };
                    logs.push((crate::event_log::Level::Info, format!("[vpn] {}", self.state.stage_message)));
                }
                srun_vpn_core::runtime::EventKind::Failed { message, cleanup_pending: _ } => {
                    self.state.phase = "error".into();
                    self.state.waiting_code = false;
                    self.state.stage_message = message.clone();
                    if self.state.pac_installed {
                        let _ = crate::macos_net::restore_pac_lease(data_dir);
                        self.state.pac_installed = false;
                    }
                    logs.push((crate::event_log::Level::Error, format!("[vpn] {}", message)));
                }
            }
        }
        (logs, pac_installed_url)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub struct VpnController {
    pub state: VpnState,
}

#[cfg(not(any(windows, target_os = "macos")))]
impl VpnController {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            state: VpnState {
                phase: "disconnected".into(),
                stage_message: "未连接".into(),
                ..Default::default()
            },
        })
    }
    pub fn connect(&mut self, _: &str, _: &str, _: &str, _: bool, _: bool, _: &Path) -> Result<(), String> {
        Err("当前宿主系统不支持 macOS VPN 运行时".into())
    }
    pub fn submit_code(&mut self, _: &str) -> Result<(), String> {
        Err("不支持".into())
    }
    pub fn resend_code(&mut self) -> Result<(), String> {
        Err("不支持".into())
    }
    pub fn disconnect(&mut self, _data_dir: &Path) {}
    pub fn poll(&mut self, _data_dir: &Path, _apply_system_pac: bool) -> (Vec<(crate::event_log::Level, String)>, Option<String>) {
        (Vec::new(), None)
    }
}
