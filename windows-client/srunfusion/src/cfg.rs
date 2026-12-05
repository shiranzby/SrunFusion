use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

fn d_server() -> String {
    "10.1.88.4".into()
}
fn d_conn() -> String {
    "srun-pppoe".into()
}
fn d_true() -> bool {
    true
}
fn d_title() -> String {
    "深澜校园网".into()
}
fn d_mode() -> String {
    "pppoe".into()
}
fn d_theme() -> String {
    "system".into()
}
fn d_style() -> String {
    "acrylic".into()
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Auth {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password_enc: String,
    #[serde(default = "d_server")]
    pub server: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Pppoe {
    #[serde(default = "d_conn")]
    pub connection_name: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Network {
    /// 指定用于认证的网卡（GUID 或 "auto"）。空/auto = 按 SSID 自动匹配。
    #[serde(default)]
    pub iface: String,
    #[serde(default)]
    pub dns1: String,
    #[serde(default)]
    pub dns2: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AppCfg {
    /// 关闭窗口时隐藏到托盘（不退出进程）
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default = "d_true")]
    pub auto_reconnect: bool,
    #[serde(default = "d_true")]
    pub remember_password: bool,
    #[serde(default)]
    pub silent_start: bool,
    /// 开机自启动（写入 HKCU\Run 的意愿值）
    #[serde(default)]
    pub boot: bool,
    /// 退出应用后仍保持拨号连接（不主动断开 rasdial 会话）
    #[serde(default)]
    pub keep_alive: bool,
    /// 认证成功后退出进程，不主动断开连接。
    #[serde(default)]
    pub exit_after_connect: bool,
    #[serde(default = "d_theme")]
    pub theme: String,
    #[serde(default = "d_title")]
    pub title: String,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "d_mode")]
    pub mode: String,
    #[serde(default)]
    pub portal_url: String,
    #[serde(default)]
    pub portal_name: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WallpaperText {
    #[default]
    Black,
    White,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Appearance {
    #[serde(default = "d_mode_none")]
    pub bg_mode: String,
    #[serde(default)]
    pub bg_image: String,
    #[serde(default)]
    pub wallpaper_text: WallpaperText,
    /// 自定义软件图标路径（空 = 用内置资源图标）
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub crop_mode: String,
    #[serde(default)]
    pub crop: Vec<f32>,
    #[serde(default)]
    pub blur: f32,
    #[serde(default)]
    pub veil: f32,
    #[serde(default = "d_style")]
    pub style: String,
    #[serde(default = "d_true")]
    pub pierce: bool,
    #[serde(default)]
    pub sheet_blur: f32,
    #[serde(default = "d_sheet_alpha")]
    pub sheet_alpha: f32,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn d_mode_none() -> String {
    "none".into()
}

fn d_sheet_alpha() -> f32 { 0.55 }

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Wifi {
    #[serde(default)]
    pub ssid: String,
    #[serde(default, serialize_with = "serialize_wifi_password", deserialize_with = "deserialize_wifi_password")]
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// 内存保持明文以便编辑；磁盘使用带版本前缀的 DPAPI 串。历史明文在下一次保存时迁移。
const WIFI_PASSWORD_PREFIX: &str = "dpapi:v1:";

fn serialize_wifi_password<S: serde::Serializer>(plain: &String, serializer: S) -> Result<S::Ok, S::Error> {
    if plain.is_empty() {
        return serializer.serialize_str("");
    }
    let encrypted = protect(plain);
    if encrypted.is_empty() {
        return Err(serde::ser::Error::custom("Wi-Fi 密码加密失败，配置未保存"));
    }
    serializer.serialize_str(&format!("{}{}", WIFI_PASSWORD_PREFIX, encrypted))
}

fn deserialize_wifi_password<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let stored = String::deserialize(deserializer)?;
    if let Some(encrypted) = stored.strip_prefix(WIFI_PASSWORD_PREFIX) {
        // 换用户/机器后只清空无法解密的密码，保留其它配置供用户重新填写。
        return Ok(unprotect(encrypted));
    }
    Ok(stored)
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct TimeCfg {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_http")]
    pub method: String,
    #[serde(default)]
    pub ntp: String,
    #[serde(default)]
    pub manual: String,
    #[serde(default = "d_interval")]
    pub interval: u64,
    #[serde(default)]
    pub apply: String,
    #[serde(default)]
    pub http_url: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn d_http() -> String {
    "http".into()
}
fn d_interval() -> u64 {
    24
}

/// Saved intent whose system application has not yet been confirmed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemPending {
    pub boot: bool,
    pub time: bool,
    pub dns: bool,
}
impl SystemPending {
    pub fn any(self) -> bool { self.boot || self.time || self.dns }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub pppoe: Pppoe,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub app: AppCfg,
    #[serde(default)]
    pub appearance: Appearance,
    #[serde(default)]
    pub wifi: Wifi,
    #[serde(default)]
    pub time: TimeCfg,
    #[serde(default)]
    pub vpn: Vpn,
    #[serde(default)]
    pub chart: crate::hourly::ChartPrefs,
    #[serde(default)]
    pub system_pending: SystemPending,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// VPN 凭据与校园认证独立；内存中的明文只交给连接任务。
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Vpn {
    pub server: String,
    pub username: String,
    pub password_enc: String,
    pub remember_password: bool,
    pub auto_connect: bool,
    pub auto_reconnect: bool,
    pub source_iface: String,
    pub proxy_port: u16,
    pub preserve_proxy: bool,
    #[serde(default)]
    pub internet_only_campus: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl Default for Vpn {
    fn default() -> Self {
        Self {
            server: "vpn.nchu.edu.cn".into(), username: String::new(),
            password_enc: String::new(), remember_password: true, auto_connect: false,
            auto_reconnect: true, source_iface: "auto".into(), proxy_port: 18082,
            preserve_proxy: true, internet_only_campus:false, extra: Map::new(),
        }
    }
}

impl Vpn {
    pub fn validate(&self) -> Result<(), String> {
        let host = self.server.trim();
        let valid_label = |label: &str| !label.is_empty() && label.len() <= 63
            && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
        if host.is_empty() || host.len() > 253 || !host.split('.').all(valid_label) {
            return Err("VPN 服务器地址应为域名或 IPv4 地址，不含协议、路径或端口".into());
        }
        if self.proxy_port == 0 {
            return Err("VPN 本机代理端口不能为 0".into());
        }
        Ok(())
    }

    pub fn set_password(&mut self, password: &str) -> Result<(), String> {
        if !self.remember_password || password.is_empty() {
            self.password_enc.clear();
            return Ok(());
        }
        if unprotect(&self.password_enc)==password{return Ok(());}
        let encrypted = protect(password);
        if encrypted.is_empty() {
            return Err("VPN 密码加密失败，未保存".into());
        }
        self.password_enc = encrypted;
        Ok(())
    }
}



// ───────────────────────────────────────────────────────────────────────────
// 各分区的 Default 必须手写。
// 原因：derive(Default) 会给出空串/false，而 serde 的 `default = "d_xxx"`
// 只在“反序列化缺字段”时生效 —— 两套默认值会打架。
// 直接后果（已实测踩中）：首次启动时 title="" 导致标题栏空白、
// style="" 导致无材质、mode="" 导致拨号走错分支、server/连接名为空导致拨不通。
// 现在 d_* 是唯一来源，serde 与 Default 结果一致。
// ───────────────────────────────────────────────────────────────────────────
/// 用 DPAPI（当前用户作用域）加密密码，hex 后存进 config。
/// 配置文件被拷到别的机器/别的用户下无法解密 —— 比明文强，且无需自带密钥。
#[cfg(windows)]
pub fn protect(plain: &str) -> String {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    unsafe {
        let data = plain.as_bytes();
        let mut inp = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &mut inp,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        );
        if ok == 0 || out.pbData.is_null() {
            return String::new();
        }
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize);
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        let _ = windows_sys::Win32::Foundation::LocalFree(out.pbData as *mut core::ffi::c_void);
        hex
    }
}

/// 解密 protect() 的结果；失败返回空串
#[cfg(windows)]
pub fn unprotect(hex: &str) -> String {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let bytes = match hex::decode(hex) {
        Ok(bytes) => bytes,
        Err(_) => return String::new(),
    };
    if bytes.is_empty() {
        return String::new();
    }
    unsafe {
        let mut inp = CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &mut inp,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        );
        if ok == 0 || out.pbData.is_null() {
            return String::new();
        }
        let s = std::slice::from_raw_parts(out.pbData, out.cbData as usize);
        let text = String::from_utf8_lossy(s).to_string();
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        let _ = windows_sys::Win32::Foundation::LocalFree(out.pbData as *mut core::ffi::c_void);
        text
    }
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            username: String::new(),
            password_enc: String::new(),
            server: d_server(),
            extra: Map::new(),
        }
    }
}

impl Default for Pppoe {
    fn default() -> Self {
        Self {
            connection_name: d_conn(),
            extra: Map::new(),
        }
    }
}

impl Default for Network {
    fn default() -> Self {
        Self {
            iface: String::new(),
            dns1: String::new(),
            dns2: String::new(),
            extra: Map::new(),
        }
    }
}

impl Default for AppCfg {
    fn default() -> Self {
        Self {
            close_to_tray: false,
            auto_connect: false,
            start_minimized: false,
            auto_reconnect: d_true(),
            remember_password: d_true(),
            silent_start: false,
            boot: false,
            keep_alive: false,
            exit_after_connect: false,
            theme: d_theme(),
            title: d_title(),
            identity: String::new(),
            domain: String::new(),
            mode: d_mode(),
            portal_url: String::new(),
            portal_name: String::new(),
            extra: Map::new(),
        }
    }
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            bg_mode: d_mode_none(),
            bg_image: String::new(),
            wallpaper_text: WallpaperText::default(),
            icon: String::new(),
            crop_mode: String::new(),
            crop: Vec::new(),
            blur: 0.0,
            veil: 0.0,
            style: d_style(),
            pierce: d_true(),
            sheet_blur: 0.0,
            // 0 现在是"全透"，默认给 0.55 避免新装就全透明
            sheet_alpha: d_sheet_alpha(),
            extra: Map::new(),
        }
    }
}

impl Default for Wifi {
    fn default() -> Self {
        Self {
            ssid: String::new(),
            password: String::new(),
            extra: Map::new(),
        }
    }
}

impl Default for TimeCfg {
    fn default() -> Self {
        Self {
            enabled: d_true(),
            method: d_http(),
            ntp: String::new(),
            manual: String::new(),
            interval: d_interval(),
            apply: String::new(),
            http_url: String::new(),
            extra: Map::new(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            auth: Auth::default(),
            pppoe: Pppoe::default(),
            network: Network::default(),
            app: AppCfg::default(),
            appearance: Appearance::default(),
            wifi: Wifi::default(),
            time: TimeCfg::default(),
            vpn: Vpn::default(),
            chart: crate::hourly::ChartPrefs::default(),
            system_pending: SystemPending::default(),
            extra: Map::new(),
        }
    }
}

pub fn data_dir() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let profile = |name| std::env::var_os(name).map(PathBuf::from)
            .filter(|path| path.is_absolute()).map(|path| path.join("SrunFusion"));
        let primary = profile("APPDATA").unwrap_or_else(|| {
            std::env::current_exe().ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from(".")).join("fusion-data")
        });
        // The standard offline harness supplies a temporary APPDATA only.
        let local_env = if std::env::var_os("SRUN_TEST_MODE").is_some() {
            "SRUN_TEST_LOCALAPPDATA"
        } else {
            "LOCALAPPDATA"
        };
        let Some(local) = profile(local_env).filter(|path| *path != primary) else {
            return primary;
        };
        select_data_dir(primary, local)
    }).clone()
}

fn select_data_dir(primary: PathBuf, local: PathBuf) -> PathBuf {
    let journal = primary.join(crate::proxy_lease::JOURNAL_NAME).try_exists();
    // A known lease in the original directory must be recovered using its original journal.
    if matches!(journal, Ok(true)) { return primary; }
    let marker = local.join("data-origin-v1.txt");
    let origin = primary.as_os_str().as_encoded_bytes();
    if fs::read(&marker).is_ok_and(|value| value == origin) { return local; }
    let Err(primary_error) = check_data_writable(&primary) else { return primary; };
    if journal.is_err() { return primary; }

    let migrate = || -> Result<(), String> {
        check_data_writable(&local).map_err(|e| format!("本地数据目录无法写入：{e}"))?;
        for name in ["config.json", crate::hourly::FILE_NAME] {
            match fs::read(primary.join(name)) {
                Ok(bytes) => seed_data_file(&local.join(name), &bytes)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    if local.join(name).try_exists().map_err(|e| e.to_string())? {
                        return Err(format!("本地目录已有 {name}，无法确认归属"));
                    }
                }
                Err(error) => return Err(format!("读取原目录的 {name} 失败：{error}")),
            }
        }
        seed_data_file(&marker, origin)
    };
    match migrate() {
        Ok(()) => {
            crate::log(&format!("[配置] 原目录无法写入（{primary_error}），已使用本地数据目录 {}", local.display()));
            local
        }
        Err(error) => {
            crate::log(&format!("[配置] 原目录无法写入（{primary_error}），切换本地数据目录失败：{error}"));
            primary
        }
    }
}

fn check_data_writable(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    let (temp, file) = create_data_temp(&path.join("data.json"))?;
    drop(file);
    fs::remove_file(temp)
}

fn seed_data_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    match fs::read(path) {
        // An interrupted migration can resume if the previously copied bytes match.
        Ok(value) if value == bytes => return Ok(()),
        Ok(_) => return Err(format!("本地目录已有不同的 {}，原文件已保留", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("读取 {} 失败：{e}", path.display())),
    }
    let temp = stage_data_file(path, "迁移数据", bytes)?;
    move_file_atomic(&temp, path, false).map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!("保存迁移副本失败（{}）：{e}", path.display())
    })
}

pub fn cfg_path() -> PathBuf {
    data_dir().join("config.json")
}

pub fn cfg_path_dbg() -> std::path::PathBuf {
    cfg_path()
}

pub(crate) fn replace_file_atomic(source: &Path, target: &Path) -> io::Result<()> {
    move_file_atomic(source, target, true)
}

fn move_file_atomic(source: &Path, target: &Path, replace: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe {
            MoveFileExW(
                source.as_ptr(),
                target.as_ptr(),
                MOVEFILE_WRITE_THROUGH | if replace { MOVEFILE_REPLACE_EXISTING } else { 0 },
            )
        } == 0
        {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        if replace {
            fs::rename(source, target)
        } else {
            fs::hard_link(source, target)?;
            fs::remove_file(source)
        }
    }
}

fn create_data_temp(path: &Path) -> io::Result<(PathBuf, fs::File)> {
    static NEXT_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let serial = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos()).unwrap_or(0);
    let tmp = path.with_extension(format!("json.{}-{stamp}-{serial}.tmp", std::process::id()));
    let file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    Ok((tmp, file))
}

pub(crate) fn stage_data_file(path: &Path, label: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("创建{label}目录失败（{}）：{e}", dir.display()))?;
    }
    let (temp, mut file) = create_data_temp(path)
        .map_err(|e| format!("创建{label}临时文件失败（{}）：{e}", path.display()))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(format!("写入{label}临时文件失败（{}）：{error}", path.display()));
    }
    Ok(temp)
}

pub fn load_cfg() -> Config {
    match load_cfg_result() {
        Ok(c) => c,
        Err(e) => {
            crate::log(&format!("[配置] {}", e));
            Config::default()
        }
    }
}

pub fn load_cfg_result() -> Result<Config, String> {
    let path = cfg_path();
    let mut c = match fs::read_to_string(&path) {
        Ok(s) => serde_json::from_str::<Config>(&s)
            .map_err(|e| format!("配置解析失败，原文件已保留（{}）：{}", path.display(), e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(format!("读取配置失败（{}）：{}", path.display(), e)),
    };
    // 兼容历史配置：旧版本可能已把空 style 写进文件
    if c.appearance.style.is_empty() {
        c.appearance.style = d_style();
    }
    c.chart=c.chart.normalized();
    Ok(c)
}

/// 原子保存：先写 .tmp，再替换正式文件。
/// 直接覆盖有风险——写到一半断电/崩溃会留下被截断的 JSON，下次启动配置全丢。
pub fn save_cfg(cfg: &Config) -> Result<(), String> {
    save_cfg_at(cfg, &cfg_path())
}

fn save_cfg_at(cfg: &Config, p: &Path) -> Result<(), String> {
    match fs::read_to_string(p) {
        Ok(old) => {
            serde_json::from_str::<Config>(&old).map_err(|e| {
                format!("原配置无法解析，已阻止覆盖；请先修复 {}：{}", p.display(), e)
            })?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(format!("读取原配置失败，未覆盖（{}）：{e}", p.display())),
    }
    cfg.vpn.validate()?;
    let mut stored = cfg.clone();
    if !stored.app.remember_password { stored.auth.password_enc.clear(); }
    if !stored.vpn.remember_password { stored.vpn.password_enc.clear(); }
    let s = serde_json::to_string_pretty(&stored).map_err(|e| e.to_string())?;
    let tmp = stage_data_file(p, "配置", s.as_bytes())?;
    // Windows 使用可替换目标的原子重命名；失败时保留完整临时副本，不退化为截断复制。
    replace_file_atomic(&tmp, p)
        .map_err(|e| format!("替换配置失败：{}；新配置保留于 {}", e, tmp.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]fn old_configuration_gets_chart_defaults_and_preferences_roundtrip_independently(){
        let mut old:Config=serde_json::from_str(r#"{"auth":{"username":"synthetic-campus"},"future":{"keep":true}}"#).unwrap();
        assert!(old.chart==crate::hourly::ChartPrefs::default());let original=old.clone();old.chart=crate::hourly::ChartPrefs{hourly:false,layers:4,metric:2,..Default::default()};
        let restored:Config=serde_json::from_slice(&serde_json::to_vec(&old).unwrap()).unwrap();assert!(restored==old);old.chart=original.chart;assert!(old==original);
        assert!(crate::hourly::ChartPrefs{hourly:true,layers:255,metric:255,..Default::default()}.normalized()==crate::hourly::ChartPrefs{hourly:true,layers:7,metric:2,..Default::default()});
    }

    #[test]
    fn vpn_defaults_migrate_without_reusing_campus_credentials() {
        let old: Config = serde_json::from_str(r#"{"auth":{"username":"campus-demo","password_enc":"campus-encrypted"},"future":{"retain":true}}"#).unwrap();
        assert!(old.vpn == Vpn::default());
        assert!(old.vpn.username.is_empty() && old.vpn.password_enc.is_empty());
        assert_eq!(serde_json::to_value(&old).unwrap()["future"]["retain"], true);
        assert!(serde_json::from_str::<Config>("{}").unwrap().vpn == Config::default().vpn);
    }

    #[test]
    fn vpn_validation_and_dpapi_password_do_not_persist_plaintext() {
        let mut vpn = Vpn::default();
        vpn.set_password("synthetic-vpn-password.").unwrap();
        assert_eq!(unprotect(&vpn.password_enc), "synthetic-vpn-password.");
        assert!(!serde_json::to_string(&vpn).unwrap().contains("synthetic-vpn-password"));
        vpn.remember_password = false;
        vpn.set_password("another-synthetic").unwrap();
        assert!(vpn.password_enc.is_empty());
        for host in ["https://vpn.nchu.edu.cn", "vpn.nchu.edu.cn/", "vpn.nchu.edu.cn:443", "a\r\nCookie:secret", "-a.example"] {
            vpn.server=host.into(); assert!(vpn.validate().is_err(), "{host}");
        }
    }
    #[test]fn unchanged_vpn_password_keeps_the_existing_dpapi_blob(){let mut vpn=Vpn::default();vpn.set_password("synthetic-unchanged-password.").unwrap();let first=vpn.password_enc.clone();vpn.set_password("synthetic-unchanged-password.").unwrap();assert!(vpn.password_enc==first,"相同密码不能重新加密并触发配置重写");vpn.set_password("synthetic-new-password.").unwrap();assert!(vpn.password_enc!=first);}

    #[test]
    fn exit_after_connect_defaults_off_and_roundtrips_without_changing_exit_options() {
        let old: Config = serde_json::from_str(r#"{"app":{"keep_alive":false,"close_to_tray":true}}"#).unwrap();
        let value = serde_json::to_value(&old).unwrap();
        assert_eq!(value["app"]["exit_after_connect"], Value::Bool(false));
        let configured: Config = serde_json::from_str(r#"{"app":{"exit_after_connect":true,"keep_alive":false,"close_to_tray":true}}"#).unwrap();
        let loaded: Config = serde_json::from_str(&serde_json::to_string(&configured).unwrap()).unwrap();
        let value = serde_json::to_value(&loaded).unwrap();
        assert_eq!(value["app"]["exit_after_connect"], Value::Bool(true));
        assert!(!loaded.app.keep_alive && loaded.app.close_to_tray);
    }

    fn fixture() -> PathBuf {
        static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("srun-cfg-test-{}-{}", std::process::id(), n));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn wifi_password_migrates_plaintext_and_roundtrips_dpapi() {
        let c: Config = serde_json::from_str(r#"{"wifi":{"password":"SyntheticWifi!\\b\""},"future":{"retained":true}}"#).unwrap();
        let saved = serde_json::to_string(&c).unwrap();
        assert!(!saved.contains("SyntheticWifi"));
        assert!(saved.contains(WIFI_PASSWORD_PREFIX));
        let loaded: Config = serde_json::from_str(&saved).unwrap();
        assert_eq!(loaded.wifi.password, c.wifi.password);
        assert_eq!(loaded.extra["future"]["retained"], true);
    }

    #[test]
    fn failed_replace_preserves_temporary_copy_and_returns_error() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

        let dir = fixture();
        let path = dir.join("config.json");
        save_cfg_at(&Config::default(), &path).unwrap();
        let locked = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
        let original = fs::read(&path).unwrap();
        assert!(save_cfg_at(&Config::default(), &path).is_err());
        let kept = fs::read_dir(&dir).unwrap().filter_map(Result::ok)
            .find(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tmp")).unwrap();
        let _: Config = serde_json::from_str(&fs::read_to_string(kept.path()).unwrap()).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        drop(locked);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn replace_existing_configuration_without_leaving_temp_files() {
        let dir = fixture();
        let path = dir.join("config.json");
        let mut cfg = Config::default();
        save_cfg_at(&cfg, &path).unwrap();
        cfg.app.title = "Synthetic changed title".into();
        save_cfg_at(&cfg, &path).unwrap();
        let loaded: Config = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded.app.title, cfg.app.title);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invalid_hex_never_panics() {
        assert!(unprotect("a中").is_empty());
        assert!(unprotect("zz00").is_empty());
    }

    #[test]
    fn partial_appearance_uses_the_same_defaults_as_a_fresh_configuration() {
        let c: Config = serde_json::from_str(r#"{"appearance":{}}"#).unwrap();
        assert_eq!(c.appearance.sheet_alpha, Config::default().appearance.sheet_alpha);
        assert_eq!(c.appearance.style, Config::default().appearance.style);
        assert_eq!(c.appearance.wallpaper_text, WallpaperText::Black);
    }

    #[test]
    fn malformed_existing_configuration_is_never_overwritten_by_defaults() {
        let dir = fixture();
        let path = dir.join("config.json");
        fs::write(&path, "{truncated-original").unwrap();
        assert!(save_cfg_at(&Config::default(), &path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{truncated-original");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}

