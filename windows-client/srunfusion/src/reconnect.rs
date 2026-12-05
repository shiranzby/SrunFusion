//! 重试意愿与已连接状态分开：连接失败后仍可等待下一次尝试。
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Retry {
    pub desired: bool,
    pub attempt: u32,
    failures: u32,
    pub due: Option<Instant>,
}

pub fn delay(_attempt: u32) -> Duration {
    Duration::from_secs(3)
}

impl Retry {
    pub fn start(&mut self) { self.desired = true; self.success(); }
    pub fn stop(&mut self) { *self = Self::default(); }
    pub fn success(&mut self) { self.attempt = 0; self.failures = 0; self.due = None; }
    pub fn schedule(&mut self, now: Instant) {
        if self.desired && self.due.is_none() {
            self.attempt = self.attempt.saturating_add(1);
            self.due = Some(now + delay(self.attempt));
        }
    }
    /// 仅传入新的探测样本；未知结果不当成在线或离线。
    pub fn observe(&mut self, online: Option<bool>, now: Instant) {
        match online {
            Some(true) => self.success(),
            Some(false) => {
                self.failures = self.failures.saturating_add(1);
                if self.failures >= 3 { self.schedule(now); }
            }
            None => {}
        }
    }
    pub fn take_due(&mut self, now: Instant) -> bool {
        if self.desired && self.due.is_some_and(|due| now >= due) {
            self.due = None;
            true
        } else { false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retries_wait_and_continue_after_failure() {
        let now = Instant::now();
        let mut r = Retry::default();
        r.start(); r.schedule(now);
        assert!(!r.take_due(now + Duration::from_secs(2)));
        assert!(r.take_due(now + Duration::from_secs(3)));
        r.schedule(now + Duration::from_secs(3));
        assert!(!r.take_due(now + Duration::from_secs(5)));
        assert!(r.take_due(now + Duration::from_secs(6)));
        assert_eq!((1..=7).map(|n| delay(n).as_secs()).collect::<Vec<_>>(), [3,3,3,3,3,3,3]);
    }
    #[test]
    fn only_fresh_failures_schedule_and_manual_stop_cancels() {
        let now = Instant::now();
        let mut r = Retry::default(); r.start();
        r.observe(Some(false), now); r.observe(None, now); r.observe(Some(false), now);
        assert!(r.due.is_none());
        r.observe(Some(false), now); assert!(r.due.is_some());
        r.stop(); assert!(!r.take_due(now + Duration::from_secs(90)));
    }
    #[test]
    fn online_recovery_cancels_pending_retry() {
        let now=Instant::now(); let mut r=Retry::default(); r.start();
        for _ in 0..3 { r.observe(Some(false),now); }
        assert!(r.due.is_some());
        r.observe(Some(true),now);
        assert!(r.due.is_none()); assert!(!r.take_due(now+Duration::from_secs(60)));
    }
}
