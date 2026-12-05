//! Interface traffic sampling, 60-second history ring buffer, and session peak/average metrics.

use serde::Serialize;
use std::collections::VecDeque;
use std::time::Instant;

#[derive(Clone, Debug, Default, Serialize)]
pub struct SpeedPoint {
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ScopeMetrics {
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub peak_rx_bps: f64,
    pub peak_tx_bps: f64,
    pub avg_rx_bps: f64,
    pub avg_tx_bps: f64,
    pub session_rx_bytes: u64,
    pub session_tx_bytes: u64,
    pub history_60s: Vec<SpeedPoint>,
}

struct CounterBaseline {
    iface: String,
    rx: u64,
    tx: u64,
    at: Instant,
    session_start: Instant,
}

pub struct TrafficTracker {
    baseline: Option<CounterBaseline>,
    session_rx_bytes: u64,
    session_tx_bytes: u64,
    peak_rx_bps: f64,
    peak_tx_bps: f64,
    latest_rx_bps: f64,
    latest_tx_bps: f64,
    history: VecDeque<SpeedPoint>,
}

impl Default for TrafficTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficTracker {
    pub fn new() -> Self {
        Self {
            baseline: None,
            session_rx_bytes: 0,
            session_tx_bytes: 0,
            peak_rx_bps: 0.0,
            peak_tx_bps: 0.0,
            latest_rx_bps: 0.0,
            latest_tx_bps: 0.0,
            history: VecDeque::from(vec![SpeedPoint::default(); 60]),
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn observe(&mut self, iface: &str, rx: u64, tx: u64, now: Instant) {
        if iface.is_empty() {
            self.latest_rx_bps = 0.0;
            self.latest_tx_bps = 0.0;
            self.push_history(SpeedPoint::default());
            return;
        }
        let Some(prev) = &mut self.baseline else {
            self.baseline = Some(CounterBaseline {
                iface: iface.to_string(),
                rx,
                tx,
                at: now,
                session_start: now,
            });
            self.push_history(SpeedPoint::default());
            return;
        };

        if prev.iface != iface || rx < prev.rx || tx < prev.tx {
            // Interface switched or counter wrapped/reset: re-baseline without polluting spikes.
            *prev = CounterBaseline {
                iface: iface.to_string(),
                rx,
                tx,
                at: now,
                session_start: if prev.iface == iface { prev.session_start } else { now },
            };
            self.latest_rx_bps = 0.0;
            self.latest_tx_bps = 0.0;
            self.push_history(SpeedPoint::default());
            return;
        }

        let dt = now.saturating_duration_since(prev.at).as_secs_f64();
        if dt <= 0.01 {
            return;
        }
        let dr = rx - prev.rx;
        let ds = tx - prev.tx;
        prev.rx = rx;
        prev.tx = tx;
        prev.at = now;

        let rx_bps = dr as f64 / dt;
        let tx_bps = ds as f64 / dt;
        self.session_rx_bytes = self.session_rx_bytes.saturating_add(dr);
        self.session_tx_bytes = self.session_tx_bytes.saturating_add(ds);
        self.latest_rx_bps = rx_bps;
        self.latest_tx_bps = tx_bps;
        if rx_bps > self.peak_rx_bps {
            self.peak_rx_bps = rx_bps;
        }
        if tx_bps > self.peak_tx_bps {
            self.peak_tx_bps = tx_bps;
        }
        self.push_history(SpeedPoint {
            rx_bps: Some(rx_bps),
            tx_bps: Some(tx_bps),
        });
    }

    pub fn observe_unavailable(&mut self) {
        self.baseline = None;
        self.latest_rx_bps = 0.0;
        self.latest_tx_bps = 0.0;
        self.push_history(SpeedPoint::default());
    }

    fn push_history(&mut self, point: SpeedPoint) {
        while self.history.len() >= 60 {
            self.history.pop_front();
        }
        self.history.push_back(point);
    }

    pub fn snapshot(&self, now: Instant) -> ScopeMetrics {
        let total_elapsed = self
            .baseline
            .as_ref()
            .map(|b| now.saturating_duration_since(b.session_start).as_secs_f64())
            .unwrap_or(0.0);
        let avg_rx_bps = if total_elapsed > 0.5 {
            self.session_rx_bytes as f64 / total_elapsed
        } else {
            0.0
        };
        let avg_tx_bps = if total_elapsed > 0.5 {
            self.session_tx_bytes as f64 / total_elapsed
        } else {
            0.0
        };
        ScopeMetrics {
            rx_bps: self.latest_rx_bps,
            tx_bps: self.latest_tx_bps,
            peak_rx_bps: self.peak_rx_bps,
            peak_tx_bps: self.peak_tx_bps,
            avg_rx_bps,
            avg_tx_bps,
            session_rx_bytes: self.session_rx_bytes,
            session_tx_bytes: self.session_tx_bytes,
            history_60s: self.history.iter().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn tracker_computes_rates_peaks_and_resets_cleanly_on_iface_change() {
        let mut tracker = TrafficTracker::new();
        let t0 = Instant::now();
        tracker.observe("en0", 1_000, 500, t0);
        let t1 = t0 + Duration::from_secs(2);
        tracker.observe("en0", 5_000, 1_500, t1);
        let snap = tracker.snapshot(t1);
        assert_eq!(snap.session_rx_bytes, 4_000);
        assert_eq!(snap.session_tx_bytes, 1_000);
        assert!((snap.rx_bps - 2_000.0).abs() < 1.0);
        assert!((snap.tx_bps - 500.0).abs() < 1.0);
        assert_eq!(snap.history_60s.len(), 60);

        // Counter decrease / interface reset must not create a negative/wrap spike
        let t2 = t1 + Duration::from_secs(1);
        tracker.observe("en0", 100, 50, t2);
        let snap2 = tracker.snapshot(t2);
        assert_eq!(snap2.session_rx_bytes, 4_000);
        assert_eq!(snap2.rx_bps, 0.0);
    }
}
