//! 有线与无线各自持有认证、重试和统计状态；页面选择不释放另一会话。
use std::time::Instant;

use crate::{cfg::Config, reconnect::Retry, traffic::Meter};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Pppoe,
    Dhcp,
}

impl Mode {
    pub fn from_str(value: &str) -> Self {
        if value == "dhcp" { Self::Dhcp } else { Self::Pppoe }
    }

    pub fn as_str(self) -> &'static str {
        match self { Self::Pppoe => "pppoe", Self::Dhcp => "dhcp" }
    }

    pub fn index(self) -> usize {
        match self { Self::Pppoe => 0, Self::Dhcp => 1 }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrafficStats {
    pub ipv4: String,
    pub ipv6: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub used_rx: u64,
    pub used_tx: u64,
    pub up_secs: u64,
}

pub struct SessionState {
    pub status: String,
    pub connected: bool,
    pub manual_off: bool,
    pub link_paused: bool,
    pub authenticated_ip: String,
    pub wifi_cleanup_pending: bool,
    pub busy: bool,
    pub connected_at: Option<Instant>,
    pub op_seq: u64,
    pub retry: Retry,
    pub last_probe: u64,
    pub active_cfg: Option<Config>,
    pub active_password: String,
    pub session_active: bool,
    pub exit_after_disconnect: bool,
    pub meter: Meter,
    pub network_epoch: u64,
    pub last_sample: u64,
    pub stats: TrafficStats,
}

impl SessionState {
    pub fn new() -> Self {
        Self {
            status: "未连接".into(),
            connected: false,
            manual_off: false,
            link_paused: false,
            authenticated_ip: String::new(),
            wifi_cleanup_pending: false,
            busy: false,
            connected_at: None,
            op_seq: 0,
            retry: Retry::default(),
            last_probe: 0,
            active_cfg: None,
            active_password: String::new(),
            session_active: false,
            exit_after_disconnect: false,
            meter: Meter::default(),
            network_epoch: 0,
            last_sample: 0,
            stats: TrafficStats::default(),
        }
    }
}

impl Default for SessionState {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn stopping_one_mode_keeps_the_other_modes_session_and_retry() {
        let now = Instant::now();
        let mut sessions = [SessionState::new(), SessionState::new()];
        for mode in [Mode::Pppoe, Mode::Dhcp] {
            let slot = &mut sessions[mode.index()];
            let mut cfg = Config::default();
            cfg.app.mode = mode.as_str().into();
            slot.active_cfg = Some(cfg);
            slot.active_password = format!("Synthetic-{}-only", mode.as_str());
            slot.session_active = true;
            slot.op_seq = 7;
            slot.retry.start();
            slot.retry.schedule(now);
        }
        let wired = &mut sessions[Mode::Pppoe.index()];
        wired.retry.stop();
        wired.manual_off = true;
        wired.op_seq += 1;
        wired.active_cfg = None;
        wired.active_password.clear();
        wired.session_active = false;

        let wireless = &mut sessions[Mode::Dhcp.index()];
        assert!(wireless.retry.take_due(now + Duration::from_secs(5)));
        assert!(wireless.session_active && !wireless.manual_off);
        assert_eq!(wireless.op_seq, 7);
        assert_eq!(wireless.active_cfg.as_ref().unwrap().app.mode, "dhcp");
        assert_eq!(wireless.active_password, "Synthetic-dhcp-only");
        assert!(!sessions[Mode::Pppoe.index()].retry.desired);
    }

    #[test]
    fn resetting_wired_accounting_does_not_change_wireless_accounting() {
        let now = Instant::now();
        let mut sessions = [SessionState::new(), SessionState::new()];
        for (mode, iface, initial, increment) in [
            (Mode::Pppoe, "synthetic-ppp", 100, 80),
            (Mode::Dhcp, "synthetic-wifi", 10_000, 600),
        ] {
            let slot = &mut sessions[mode.index()];
            slot.meter.sample(iface, initial, initial, now);
            let rates = slot.meter.sample(iface, initial + increment, initial + increment / 2,
                now + Duration::from_secs(2));
            slot.stats.rx_bps = rates.0;
            slot.stats.tx_bps = rates.1;
            slot.stats.used_rx = slot.meter.received;
            slot.stats.used_tx = slot.meter.sent;
            slot.stats.ipv4 = if mode == Mode::Pppoe { "192.0.2.10" } else { "198.51.100.20" }.into();
        }
        sessions[Mode::Pppoe.index()] = SessionState::new();

        let wireless = &sessions[Mode::Dhcp.index()];
        assert_eq!((wireless.meter.received, wireless.meter.sent), (600, 300));
        assert_eq!((wireless.stats.rx_bps, wireless.stats.tx_bps), (300.0, 150.0));
        assert_eq!((wireless.stats.used_rx, wireless.stats.used_tx), (600, 300));
        assert_eq!(wireless.stats.ipv4, "198.51.100.20");
        assert_eq!(sessions[Mode::Pppoe.index()].stats, TrafficStats::default());
    }
}
