//! Bounded 500-entry event log ring buffer with strict credential redaction.

use serde::Serialize;
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ENTRIES: usize = 500;
const MAX_MESSAGE_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Source {
    App,
    Wired,
    Wireless,
    Vpn,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::App => "应用",
            Self::Wired => "有线",
            Self::Wireless => "无线",
            Self::Vpn => "VPN",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Level {
    Info,
    Success,
    Error,
    Warning,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub id: u64,
    pub time: String,
    pub source: &'static str,
    pub level: &'static str,
    pub message: String,
}

pub struct LogStore {
    next_id: u64,
    rows: VecDeque<LogEntry>,
}

impl Default for LogStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LogStore {
    pub fn new() -> Self {
        Self {
            next_id: 0,
            rows: VecDeque::with_capacity(MAX_ENTRIES),
        }
    }

    pub fn push(&mut self, source: Source, level: Level, message: &str) {
        self.next_id = self.next_id.saturating_add(1);
        if self.rows.len() >= MAX_ENTRIES {
            self.rows.pop_front();
        }
        let mut msg = redact(message);
        if msg.len() > MAX_MESSAGE_BYTES {
            let mut end = MAX_MESSAGE_BYTES;
            while !msg.is_char_boundary(end) {
                end -= 1;
            }
            msg.truncate(end);
            msg.push_str("...");
        }
        self.rows.push_back(LogEntry {
            id: self.next_id,
            time: local_hms(),
            source: source.label(),
            level: level.label(),
            message: msg,
        });
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.rows.iter().cloned().collect()
    }

    pub fn export_sanitized_text(&self) -> String {
        let mut out = String::from("# SrunFusion macOS v1.0.0 脱敏连接日志\n");
        for e in &self.rows {
            out.push_str(&format!(
                "[{}] [{}] [{}] {}\n",
                e.time,
                e.source,
                e.level,
                redact(&e.message)
            ));
        }
        out
    }
}

fn local_hms() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    #[cfg(unix)]
    {
        let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
        let t = now as libc::time_t;
        unsafe {
            if !libc::localtime_r(&t, tm.as_mut_ptr()).is_null() {
                let l = tm.assume_init();
                return format!("{:02}:{:02}:{:02}", l.tm_hour, l.tm_min, l.tm_sec);
            }
        }
    }
    let cst = (now + 8 * 3600).rem_euclid(86400);
    format!("{:02}:{:02}:{:02}", cst / 3600, (cst % 3600) / 60, cst % 60)
}

pub fn redact(message: &str) -> String {
    let flat = message.replace(['\r', '\n', '\t'], " ");
    let lower = flat.to_ascii_lowercase();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for key in [
        "password",
        "password_enc",
        "pwd",
        "cookie",
        "svpncookie",
        "twfid",
        "authorization",
        "token",
        "nonce",
        "sslctx",
        "sessionid",
        "username",
        "user",
        "账号",
        "学号",
        "工号",
        "验证码",
        "密码",
    ] {
        let mut offset = 0;
        while let Some(found) = lower[offset..].find(key) {
            let begin = offset + found;
            offset = begin + key.len();
            if begin > 0 && key.is_ascii() && lower.as_bytes()[begin - 1].is_ascii_alphanumeric() {
                continue;
            }
            let mut val = offset;
            while let Some(&b) = flat.as_bytes().get(val) {
                if matches!(b, b' ' | b'"' | b'\'') {
                    val += 1;
                } else {
                    break;
                }
            }
            let sep = if matches!(flat.as_bytes().get(val), Some(b'=') | Some(b':')) {
                1
            } else if flat[val..].starts_with('：') {
                '：'.len_utf8()
            } else {
                continue;
            };
            val += sep;
            while matches!(flat.as_bytes().get(val), Some(b' ')) {
                val += 1;
            }
            let quote = flat.as_bytes().get(val).copied().filter(|c| matches!(c, b'"' | b'\''));
            if quote.is_some() {
                val += 1;
            }
            let mut end = val;
            while let Some(&b) = flat.as_bytes().get(end) {
                if let Some(q) = quote {
                    if b == q {
                        break;
                    }
                } else if matches!(b, b' ' | b'&' | b';' | b',' | b')' | b']' | b'}') {
                    break;
                }
                end += 1;
            }
            if end > val && flat.is_char_boundary(val) && flat.is_char_boundary(end) {
                spans.push((val, end));
            }
        }
    }
    if spans.is_empty() {
        return flat;
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    let mut out = String::with_capacity(flat.len());
    let mut cursor = 0;
    for (s, e) in merged {
        out.push_str(&flat[cursor..s]);
        out.push_str("***");
        cursor = e;
    }
    out.push_str(&flat[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_sensitive_tokens_and_passwords() {
        let input = "auth failed username=24000123 password=mysecret token=\"tok_abc\"";
        let out = redact(input);
        assert!(!out.contains("24000123"));
        assert!(!out.contains("mysecret"));
        assert!(!out.contains("tok_abc"));
        assert!(out.contains("***"));
    }
}
