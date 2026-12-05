//! S4 PPPoE username encoder identical to Windows `ras::encode_s4` and router `srun_encode_s4`.

pub fn encode_s4(user: &str, seconds: u32) -> Result<String, String> {
    if seconds >= 86400 {
        return Err("PPPoE 认证时间无效".into());
    }
    if user.chars().any(char::is_control) {
        return Err("PPPoE 账号不能包含控制字符".into());
    }
    if user.chars().count() > 256 {
        return Err("PPPoE 账号过长".into());
    }
    let (account, domain) = match user.split_once('@') {
        Some((account, rest)) => (account, format!("@{}", rest)),
        None => (user, String::new()),
    };
    if account.is_empty() {
        return Err("请先填写账号".into());
    }
    if domain.chars().any(|c| c as u32 > 255) {
        return Err("PPPoE 认证域名包含不支持的字符".into());
    }
    let hash = account.chars().map(|c| c as u64).sum::<u64>() + seconds as u64;
    let shifted = account
        .chars()
        .map(|c| format!("{:02x}", c as u32 + 4))
        .collect::<String>();
    let encoded = format!("{{S4}}{:x}\r\n{}{}", hash, shifted, domain);
    if encoded.encode_utf16().count() > 256 {
        return Err("PPPoE 编码账号过长，请检查账号和身份域名".into());
    }
    Ok(encoded)
}

pub fn local_day_seconds(offset_seconds: i64) -> u32 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
        + offset_seconds;
    // Use libc localtime_r for exact local timezone seconds of day
    #[cfg(unix)]
    {
        let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
        let time_val = now as libc::time_t;
        unsafe {
            if !libc::localtime_r(&time_val, tm.as_mut_ptr()).is_null() {
                let t = tm.assume_init();
                let secs = (t.tm_hour as i64) * 3600 + (t.tm_min as i64) * 60 + (t.tm_sec as i64);
                return secs.clamp(0, 86399) as u32;
            }
        }
    }
    // Fallback to UTC+8 Beijing time on non-unix hosts (for cross-platform unit tests)
    let cst = now + 8 * 3600;
    cst.rem_euclid(86400) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_s4_identically_to_windows_and_router() {
        let out = encode_s4("100001@nchu", 3600).unwrap();
        // ASCII sum of "100001" = 49 + 48*4 + 49 = 290; 290 + 3600 = 3890 = 0xf32
        // '1' (0x31+4=0x35), '0' (0x30+4=0x34)
        assert_eq!(out, "{S4}f32\r\n353434343435@nchu");
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert!(encode_s4("", 100).is_err());
        assert!(encode_s4("100001", 86400).is_err());
        assert!(encode_s4("100\n001", 100).is_err());
    }
}
