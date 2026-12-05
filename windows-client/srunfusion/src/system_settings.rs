//! 可选的系统设置写入边界。
//!
//! 这些函数只在主程序明确调用时写入系统；协议/离线自检不会触发它们。

use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;

use crate::cfg::Config;

const RUN_PATH: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const AUTOSTART_VALUE: &str = "SrunFusion";

pub fn pending_changes(before: &Config, after: &Config) -> crate::cfg::SystemPending {
    crate::cfg::SystemPending {
        boot: before.system_pending.boot || before.app.boot != after.app.boot,
        time: before.system_pending.time || before.time.apply != after.time.apply,
        dns: before.system_pending.dns || before.network.dns1 != after.network.dns1
            || before.network.dns2 != after.network.dns2
            || (before.network.iface != after.network.iface
                && (!after.network.dns1.is_empty() || !after.network.dns2.is_empty())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Setting { Boot, Time, Dns }

pub fn apply_pending(cfg: &Config) -> (crate::cfg::SystemPending, Vec<String>) {
    apply_with(cfg.system_pending, |setting| match setting {
        Setting::Boot => set_autostart(cfg.app.boot),
        Setting::Time => apply_time_hook(&cfg.time.apply),
        Setting::Dns => apply_dns(cfg),
    })
}

fn apply_with(mut pending: crate::cfg::SystemPending,
    mut execute: impl FnMut(Setting) -> Result<String, String>,
) -> (crate::cfg::SystemPending, Vec<String>) {
    let mut errors = Vec::new();
    for (setting, flag) in [(Setting::Boot, &mut pending.boot),
        (Setting::Time, &mut pending.time), (Setting::Dns, &mut pending.dns)] {
        if *flag {
            match execute(setting) { Ok(_) => *flag = false, Err(error) => errors.push(error) }
        }
    }
    (pending, errors)
}

pub fn set_autostart(enabled: bool) -> Result<String, String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止修改开机自启动".into());
    }
    let run = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .create_subkey(RUN_PATH)
        .map(|(key, _)| key)
        .map_err(|e| format!("打开自启动注册表失败：{}", e))?;
    let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败：{}", e))?;
    set_autostart_in(&run, enabled, &exe)
}

fn set_autostart_in(run: &winreg::RegKey, enabled: bool, exe: &std::path::Path) -> Result<String, String> {
    if enabled {
        let cmd = format!("\"{}\" --autostart", exe.display());
        validate_run_command(&cmd)?;
        run.set_value(AUTOSTART_VALUE, &cmd)
            .map_err(|e| format!("写入自启动失败：{}", e))?;
        verify_run_value(run,AUTOSTART_VALUE,Some(&cmd))?;
        Ok("已开启开机自启动".into())
    } else {
        match run.delete_value(AUTOSTART_VALUE) {
            Ok(()) => {},
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(format!("清除自启动失败：{}", e)),
        }
        verify_run_value(run,AUTOSTART_VALUE,None)?;
        Ok("已关闭开机自启动".into())
    }
}

pub(crate) fn validate_run_command(command:&str)->Result<(),String>{
    if command.encode_utf16().count()>260{Err("启动命令超过Windows的260字符限制，请将程序移到较短路径后保存重试".into())}else{Ok(())}
}

pub(crate) fn verify_run_value(run:&winreg::RegKey,name:&str,expected:Option<&str>)->Result<(),String>{
    match (expected,run.get_raw_value(name)){
        (None,Err(e))if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        (Some(value),Ok(raw))if raw.vtype==winreg::enums::REG_SZ&&run.get_value::<String,_>(name).is_ok_and(|saved|saved==value)=>Ok(()),
        (_,Err(error))=>Err(format!("启动登记读回失败：{error}")),
        _=>Err("启动登记与保存的设置不一致，请重新保存；未继续清理其它启动方式".into()),
    }
}

pub fn apply_time_hook(kind: &str) -> Result<String, String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        if std::env::var("SRUN_TEST_TIME_HOOK_ERROR").as_deref()==Ok("permission") {
            return Err("写入开机校时失败：请使用管理员权限运行".into());
        }
        return Err("隔离测试禁止修改开机校时".into());
    }
    crate::time_sync::set_hook(kind)
}

fn run_netsh(args: &[String]) -> Result<(), String> {
    let mut c = Command::new("netsh");
    c.args(args).creation_flags(0x0800_0000);
    let out = c.output().map_err(|e| format!("调用 netsh 失败：{}", e))?;
    if !out.status.success() {
        let mut detail = crate::time_sync::decode_command_output_with_codepage(&out.stdout, 1);
        detail.push_str(&crate::time_sync::decode_command_output_with_codepage(&out.stderr, 1));
        return Err(format!("{}", detail.trim()));
    }
    Ok(())
}

/// 把显式 DNS 应用到选定接口。两个地址都为空时才恢复 DHCP DNS；调用方应避免
/// 在普通连接流程中把默认空值解释成恢复操作。
pub fn apply_dns(cfg: &Config) -> Result<String, String> {
    if std::env::var_os("SRUN_TEST_MODE").is_some() {
        return Err("隔离测试禁止修改系统 DNS".into());
    }
    dns_commands("__validated_only__", cfg.network.dns1.trim(), cfg.network.dns2.trim())?;
    let selected = crate::netstat::sample_for_config(cfg);
    let adapter = crate::netstat::list_adapters().into_iter()
        .find(|a| a.guid.trim_matches(['{', '}']).eq_ignore_ascii_case(&selected.iface_id))
        .ok_or("找不到可应用 DNS 的认证网卡")?;
    apply_dns_to_adapter(cfg, &adapter.name, run_netsh)
}

fn apply_dns_to_adapter(
    cfg: &Config, adapter: &str,
    mut execute: impl FnMut(&[String]) -> Result<(), String>,
) -> Result<String, String> {
    let d1=cfg.network.dns1.trim(); let d2=cfg.network.dns2.trim();
    for args in dns_commands(adapter, d1, d2)? { execute(&args)?; }
    if d1.is_empty() && d2.is_empty() { return Ok(format!("已恢复 {} 的自动 DNS", adapter)); }
    Ok(format!("已应用 {} 的 DNS（{}{}）", adapter, d1, if d2.is_empty() { "".into() } else { format!(", {}", d2) }))
}

fn dns_commands(adapter: &str, d1: &str, d2: &str) -> Result<Vec<Vec<String>>, String> {
    let name = format!("name={}", adapter);
    if d1.is_empty() && d2.is_empty() {
        return Ok(vec![vec!["interface".into(), "ipv4".into(), "set".into(), "dns".into(), name, "source=dhcp".into()]]);
    }
    let parse = |s: &str| s.parse::<Ipv4Addr>().map_err(|_| format!("DNS 地址非法：{}", s));
    let first = parse(d1)?;
    let second = if d2.is_empty() { None } else { Some(parse(d2)?) };
    let mut commands = vec![vec![
        "interface".into(), "ipv4".into(), "set".into(), "dns".into(), name.clone(),
        "source=static".into(), format!("address={}", first), "register=primary".into(), "validate=no".into(),
    ]];
    if let Some(second) = second {
        commands.push(vec![
            "interface".into(), "ipv4".into(), "add".into(), "dns".into(), name,
            format!("address={}", second), "index=2".into(), "validate=no".into(),
        ]);
    }
    Ok(commands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]fn run_command_limit_counts_windows_utf16_units(){
        assert!(validate_run_command(&"x".repeat(260)).is_ok());assert!(validate_run_command(&"x".repeat(261)).is_err());
        assert!(validate_run_command(&"😀".repeat(130)).is_ok());assert!(validate_run_command(&format!("{}x","😀".repeat(130))).is_err());
    }

    #[test]
    fn failed_application_retries_same_saved_value_after_restart() {
        let before = Config::default();
        let mut saved = before.clone();
        saved.app.boot = !before.app.boot;
        saved.time.apply = "test-hook".into();
        saved.system_pending = pending_changes(&before, &saved);
        let mut calls = Vec::new();
        let (pending, errors) = apply_with(saved.system_pending, |setting| {
            calls.push(setting);
            if setting == Setting::Boot { Err("synthetic denied".into()) } else { Ok("applied".into()) }
        });
        assert_eq!(calls, vec![Setting::Boot, Setting::Time]);
        assert_eq!(errors, vec!["synthetic denied"]);
        saved.system_pending = pending;
        let restarted: Config = serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
        let retry = pending_changes(&restarted, &restarted);
        assert!(retry.boot && !retry.time && !retry.dns);
        calls.clear();
        let (pending, errors) = apply_with(retry, |setting| { calls.push(setting); Ok("applied".into()) });
        assert_eq!(calls, vec![Setting::Boot]);
        assert!(!pending.any() && errors.is_empty());
        let legacy: Config = serde_json::from_str("{}").unwrap();
        assert!(!legacy.system_pending.any());
    }

    #[test]
    fn dns_plan_rejects_invalid_second_server_before_any_write() {
        assert!(dns_commands("Synthetic adapter", "1.1.1.1", "not-an-address").is_err());
        assert!(dns_commands("Synthetic adapter", "", "8.8.8.8").is_err());
        assert!(dns_commands("Synthetic adapter", "1.1.1.1 & calc", "").is_err());
    }

    #[test]
    fn dns_auto_and_static_have_explicit_distinct_plans() {
        let automatic = dns_commands("Synthetic adapter", "", "").unwrap();
        assert!(automatic[0].iter().any(|s| s == "source=dhcp"));
        let manual = dns_commands("Synthetic adapter", "1.1.1.1", "8.8.8.8").unwrap();
        assert_eq!(manual.len(), 2);
        assert!(manual[0].iter().any(|s| s == "source=static"));
        assert!(manual[1].iter().any(|s| s == "index=2"));
    }

    #[test]
    fn real_autostart_registry_backend_writes_exact_command_then_deletes_only_its_value() {
        let root=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let path=format!("Software\\SrunFusion-Autostart-Test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
        let (key,_)=root.create_subkey(&path).unwrap();
        struct Cleanup(String);
        impl Drop for Cleanup { fn drop(&mut self) { let _=winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(&self.0); } }
        let _cleanup=Cleanup(path.clone());
        key.set_value("unrelated",&"retain").unwrap();
        let exe=std::path::Path::new("C:\\Synthetic App\\SrunFusion.exe");
        set_autostart_in(&key,true,exe).unwrap();
        assert_eq!(key.get_value::<String,_>(AUTOSTART_VALUE).unwrap(),"\"C:\\Synthetic App\\SrunFusion.exe\" --autostart");
        let long=std::path::PathBuf::from(format!("C:\\{}\\SrunFusion.exe","nested\\".repeat(50)));
        assert!(set_autostart_in(&key,true,&long).is_err(),"Windows Run cannot execute an oversized command");
        assert_eq!(key.get_value::<String,_>(AUTOSTART_VALUE).unwrap(),"\"C:\\Synthetic App\\SrunFusion.exe\" --autostart");
        set_autostart_in(&key,false,exe).unwrap();
        assert!(key.get_value::<String,_>(AUTOSTART_VALUE).is_err());
        assert_eq!(key.get_value::<String,_>("unrelated").unwrap(),"retain");
        set_autostart_in(&key,false,exe).unwrap();
        println!("autostart real HKCU backend verified at unique test key {} (cleanup on drop)",path);
    }

    #[test]
    fn dns_executor_calls_exact_commands_and_stops_on_failure() {
        let mut cfg=Config::default(); cfg.network.dns1="1.1.1.1".into(); cfg.network.dns2="8.8.8.8".into();
        let mut calls=Vec::new();
        apply_dns_to_adapter(&cfg,"Synthetic adapter",|args|{calls.push(args.to_vec());Ok(())}).unwrap();
        assert_eq!(calls[0],vec!["interface","ipv4","set","dns","name=Synthetic adapter","source=static","address=1.1.1.1","register=primary","validate=no"]);
        assert_eq!(calls[1],vec!["interface","ipv4","add","dns","name=Synthetic adapter","address=8.8.8.8","index=2","validate=no"]);
        let mut attempts=0;
        assert!(apply_dns_to_adapter(&cfg,"Synthetic adapter",|_|{attempts+=1;Err("synthetic access denied".into())}).unwrap_err().contains("access denied"));
        assert_eq!(attempts,1);
        cfg.network.dns1.clear();cfg.network.dns2.clear();calls.clear();
        apply_dns_to_adapter(&cfg,"Synthetic adapter",|args|{calls.push(args.to_vec());Ok(())}).unwrap();
        assert_eq!(calls[0],vec!["interface","ipv4","set","dns","name=Synthetic adapter","source=dhcp"]);
    }
}

