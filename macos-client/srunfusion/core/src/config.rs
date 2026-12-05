//! Persistent configuration stored atomically under `~/Library/Application Support/SrunFusion/config.json`.
//! Plaintext passwords are never serialized to disk; macOS Keychain stores secrets separately.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn d_server() -> String {
    "10.1.88.4".into()
}
fn d_vpn_server() -> String {
    "vpn.nchu.edu.cn".into()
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
    "dhcp".into()
}
fn d_theme() -> String {
    "system".into()
}
fn d_style() -> String {
    "acrylic".into()
}
fn d_mode_none() -> String {
    "none".into()
}
fn d_sheet_alpha() -> f32 {
    0.72
}
fn d_http() -> String {
    "http".into()
}
fn d_ntp() -> String {
    "ntp.ntsc.ac.cn".into()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthCfg {
    pub username: String,
    #[serde(default = "d_server")]
    pub server: String,
}
impl Default for AuthCfg {
    fn default() -> Self {
        Self {
            username: String::new(),
            server: d_server(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PppoeCfg {
    #[serde(default = "d_conn")]
    pub connection_name: String,
}
impl Default for PppoeCfg {
    fn default() -> Self {
        Self {
            connection_name: d_conn(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkCfg {
    pub iface: String,
    pub dns1: String,
    pub dns2: String,
}
impl Default for NetworkCfg {
    fn default() -> Self {
        Self {
            iface: "auto".into(),
            dns1: String::new(),
            dns2: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WifiCfg {
    pub ssid: String,
}
impl Default for WifiCfg {
    fn default() -> Self {
        Self {
            ssid: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppCfg {
    #[serde(default = "d_true")]
    pub close_to_tray: bool,
    pub auto_connect: bool,
    pub start_minimized: bool,
    #[serde(default = "d_true")]
    pub auto_reconnect: bool,
    #[serde(default = "d_true")]
    pub remember_password: bool,
    pub silent_start: bool,
    pub boot: bool,
    pub keep_alive: bool,
    #[serde(default = "d_theme")]
    pub theme: String,
    #[serde(default = "d_title")]
    pub title: String,
    pub identity: String,
    pub domain: String,
    #[serde(default = "d_mode")]
    pub mode: String,
}
impl Default for AppCfg {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            auto_connect: false,
            start_minimized: false,
            auto_reconnect: true,
            remember_password: true,
            silent_start: false,
            boot: false,
            keep_alive: false,
            theme: d_theme(),
            title: d_title(),
            identity: "student".into(),
            domain: String::new(),
            mode: d_mode(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppearanceCfg {
    #[serde(default = "d_mode_none")]
    pub bg_mode: String,
    pub bg_image: String,
    pub wallpaper_text: String, // "black" | "white"
    pub blur: f32,
    pub veil: f32,
    #[serde(default = "d_style")]
    pub style: String,
    #[serde(default = "d_sheet_alpha")]
    pub sheet_alpha: f32,
}
impl Default for AppearanceCfg {
    fn default() -> Self {
        Self {
            bg_mode: d_mode_none(),
            bg_image: String::new(),
            wallpaper_text: "black".into(),
            blur: 0.25,
            veil: 0.25,
            style: d_style(),
            sheet_alpha: d_sheet_alpha(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TimeCfg {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_http")]
    pub method: String,
    #[serde(default = "d_ntp")]
    pub ntp: String,
    pub http_url: String,
    pub manual_offset_secs: i64,
}
impl Default for TimeCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            method: d_http(),
            ntp: d_ntp(),
            http_url: "http://10.1.88.4/".into(),
            manual_offset_secs: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnCfg {
    #[serde(default = "d_vpn_server")]
    pub server: String,
    pub username: String,
    #[serde(default = "d_true")]
    pub remember_password: bool,
    pub auto_connect: bool,
    pub keep_public_network: bool, // true = PAC split mode; false = campus intranet only
    pub preserve_proxy: bool,
    pub source_iface: String,
}
impl Default for VpnCfg {
    fn default() -> Self {
        Self {
            server: d_vpn_server(),
            username: String::new(),
            remember_password: true,
            auto_connect: false,
            keep_public_network: true,
            preserve_proxy: true,
            source_iface: "auto".into(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub auth: AuthCfg,
    pub pppoe: PppoeCfg,
    pub network: NetworkCfg,
    pub wifi: WifiCfg,
    pub app: AppCfg,
    pub appearance: AppearanceCfg,
    pub time: TimeCfg,
    pub vpn: VpnCfg,
}

pub fn default_data_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("SRUNFUSION_DATA_DIR") {
        return PathBuf::from(override_dir);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("SrunFusion");
    }
    std::env::temp_dir().join("SrunFusion")
}

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.json")
}

pub fn load(data_dir: &Path) -> Config {
    let path = config_path(data_dir);
    let Ok(bytes) = fs::read(&path) else {
        return Config::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save(data_dir: &Path, cfg: &Config) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("创建配置目录失败: {}", e))?;
    let path = config_path(data_dir);
    let tmp = data_dir.join("config.json.tmp");
    let data = serde_json::to_vec_pretty(cfg).map_err(|e| format!("序列化配置失败: {}", e))?;
    let mut file = fs::File::create(&tmp).map_err(|e| format!("写入临时配置失败: {}", e))?;
    file.write_all(&data).map_err(|e| format!("写入配置失败: {}", e))?;
    file.sync_all().ok();
    fs::rename(&tmp, &path).map_err(|e| format!("保存配置失败: {}", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_config_atomically() {
        let dir = std::env::temp_dir().join(format!("srunfusion-cfg-test-{}", std::process::id()));
        let mut cfg = Config::default();
        cfg.auth.username = "20240001".into();
        cfg.vpn.keep_public_network = false;
        save(&dir, &cfg).unwrap();
        let loaded = load(&dir);
        assert_eq!(loaded, cfg);
        let _ = fs::remove_dir_all(&dir);
    }
}
