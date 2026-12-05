//! Bounded session log shared by the window, tray and export action.
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const MAX_ENTRIES: usize = 500;
const MAX_MESSAGE_BYTES: usize = 1024;
const MAX_FILE_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source { App, Wired, Wireless, Vpn }
impl Source {
    pub fn label(self) -> &'static str { match self { Self::App=>"应用", Self::Wired=>"有线", Self::Wireless=>"无线", Self::Vpn=>"VPN" } }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Level { #[default] Info, Success, Error, Warning }
impl Level {
    pub const ALL: [Self;4] = [Self::Info,Self::Success,Self::Error,Self::Warning];
    pub fn label(self) -> &'static str { match self { Self::Info=>"info", Self::Success=>"success", Self::Error=>"error", Self::Warning=>"warning" } }
    pub fn filter_label(index:usize)-> &'static str {index.checked_sub(1).and_then(|i|Self::ALL.get(i)).map_or("全部",|level|level.label())}
    pub fn from_legacy(message:&str)->Self {
        let lower=message.to_ascii_lowercase();
        if lower.contains("panic")||lower.contains("失败")||lower.contains("error") {Self::Error}
        else if lower.contains("超时")||lower.contains("警告")||lower.contains("warning") {Self::Warning}
        else if !(lower.contains("未成功")||lower.contains("尚未")||lower.contains("等待")||lower.contains("待确认"))
            && (lower.contains("[success]")||lower.contains("认证成功")||lower.contains("连接成功")||lower.contains("保存成功")||lower.contains("检测通过")||lower.contains("复检通过")||lower.contains("清理完成")) {Self::Success}
        else {Self::Info}
    }
}
#[derive(Clone, Debug)]
pub struct Entry { pub id:u64, pub time:String, pub source:Source, pub level:Level, pub message:String }
#[derive(Default)]
struct Store { next:u64, rows:VecDeque<Entry> }
impl Store {
    fn push(&mut self, source:Source, level:Level, message:&str) -> Entry {
        self.next=self.next.saturating_add(1);
        let entry=Entry {id:self.next,time:local_time(),source,level,message:redact(message)};
        if self.rows.len()==MAX_ENTRIES { self.rows.pop_front(); }
        self.rows.push_back(entry.clone()); entry
    }
    fn retained_text(&self)->String {
        let mut bytes=0;let mut start=self.rows.len();
        for entry in self.rows.iter().rev(){
            let size=entry.time.len()+entry.source.label().len()+entry.level.label().len()+entry.message.len()+4;
            if bytes+size>MAX_FILE_BYTES as usize/2{break;}
            bytes+=size;start-=1;
        }
        self.rows.iter().skip(start).map(|e|format_entry(e)+"\n").collect()
    }
}
fn store() -> &'static Mutex<Store> { static STORE:OnceLock<Mutex<Store>>=OnceLock::new(); STORE.get_or_init(||Mutex::new(Store::default())) }
pub(crate) fn local_time() -> String {
    let mut t=unsafe{std::mem::zeroed::<windows_sys::Win32::Foundation::SYSTEMTIME>()};
    unsafe{windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t)};
    format!("{:02}:{:02}:{:02}",t.wHour,t.wMinute,t.wSecond)
}

/// Redact named fields before either the memory or disk boundary.
pub fn redact(message:&str) -> String {
    let flattened=message.replace(['\r','\n','\t']," ");
    let lower=flattened.to_ascii_lowercase();
    let mut spans=Vec::new();
    for key in ["password", "password_enc", "pwd", "cookie", "svpncookie", "twfid", "authorization", "token", "nonce", "sslctx", "sessionid", "username", "user", "账号", "学号", "工号", "验证码", "手机号", "密码"] {
        let mut offset=0;
        while let Some(found)=lower[offset..].find(key) {
            let begin=offset+found;
            offset=begin+key.len();
            if begin>0 && key.is_ascii() && lower.as_bytes()[begin-1].is_ascii_alphanumeric() { continue; }
            let mut value=offset;
            while let Some(c)=flattened.as_bytes().get(value) { if matches!(c,b' '|b'"'|b'\'') {value+=1;} else {break;} }
            let separator=if matches!(flattened.as_bytes().get(value),Some(b'=')|Some(b':')) {1}
                else if flattened[value..].starts_with('：') {3} else {continue;};
            value+=separator;
            while matches!(flattened.as_bytes().get(value),Some(b' ')) {value+=1;}
            let quote=flattened.as_bytes().get(value).copied().filter(|c|matches!(c,b'"'|b'\''));
            if quote.is_some(){value+=1;}
            let mut end=value;
            while let Some(&c)=flattened.as_bytes().get(end) {
                if quote.is_some() && c==b'\\' { end=(end+2).min(flattened.len()); continue; }
                if quote==Some(c) || (quote.is_none() && matches!(c,b' '|b','|b';'|b'&'|b'}')) {break;} end+=1;
            }
            if quote.is_none() && matches!(key,"cookie"|"svpncookie"|"twfid"|"authorization") {end=flattened.len();}
            if end>value {spans.push((value,end));}
        }
    }
    spans.sort_unstable();
    let mut merged:Vec<(usize,usize)>=Vec::new();
    for (start,end) in spans {
        if let Some((_,last_end))=merged.last_mut().filter(|(_,le)| start <= *le) {
            *last_end = (*last_end).max(end);
        } else {
            merged.push((start,end));
        }
    }
    let mut clean=String::new(); let mut position=0;
    for (start,end) in merged { clean.push_str(&flattened[position..start]); clean.push_str("[已隐藏]"); position=end; }
    clean.push_str(&flattened[position..]);
    if clean.len()>MAX_MESSAGE_BYTES { let mut end=MAX_MESSAGE_BYTES; while !clean.is_char_boundary(end){end-=1;} clean.truncate(end); clean.push('…'); }
    clean
}

pub fn format_entry(entry:&Entry)->String {
    format!("{}\t{}\t{}\t{}",entry.time,entry.source.label(),entry.level.label(),entry.message)
}
pub fn entries()->Vec<Entry> { store().lock().unwrap_or_else(|e|e.into_inner()).rows.iter().cloned().collect() }
pub fn entries_after(revision:u64)->Option<(u64,Vec<Entry>)> {
    let lock=store().lock().unwrap_or_else(|e|e.into_inner());
    (lock.next!=revision).then(||(lock.next,lock.rows.iter().cloned().collect()))
}
pub fn filtered(source:Option<Source>,level:Option<Level>,query:&str)->Vec<Entry> {
    let query=query.to_lowercase(); entries().into_iter().filter(|e|source.map_or(true,|s|s==e.source)
        &&level.map_or(true,|l|l==e.level)&&format_entry(e).to_lowercase().contains(&query)).collect()
}
pub fn record(source:Source,level:Level,message:&str) {
    let mut lock=store().lock().unwrap_or_else(|e|e.into_inner());
    let row=lock.push(source,level,message);
    let path=crate::log_path();
    let line=format_entry(&row);
    if fs::metadata(&path).is_ok_and(|m|m.len()+line.len()as u64+1>MAX_FILE_BYTES) {
        let text=lock.retained_text();
        let _=fs::write(&path,text);
    } else if let Ok(mut file)=fs::OpenOptions::new().create(true).append(true).open(path) {let _=writeln!(file,"{line}");}
}
pub fn record_legacy(message:&str) {
    let lower=message.to_ascii_lowercase();
    let source=if lower.contains("[vpn")||lower.contains("easyconnect") {Source::Vpn}
        else if lower.contains("[dhcp")||lower.contains("[wifi")||lower.contains("[wlan")||lower.contains("[portal") {Source::Wireless}
        else if lower.contains("[pppoe")||lower.contains("[ras") {Source::Wired} else {Source::App};
    record(source,Level::from_legacy(message),message)
}
pub fn export_to(path:&Path)->Result<(),String> {
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|format!("创建日志导出失败：{e}"))?;
    write_export(&mut file)
}
fn write_export(file:&mut fs::File)->Result<(),String>{
    file.write_all("时间\t来源\t级别\t信息\n".as_bytes()).map_err(|e|e.to_string())?;
    for mut row in entries(){row.message=redact(&row.message);writeln!(file,"{}",format_entry(&row)).map_err(|e|e.to_string())?;}
    file.sync_all().map_err(|e|e.to_string())
}
/// The system Save dialog has already confirmed any overwrite. Replace only after a full durable write.
pub fn export_selected(path:&Path)->Result<(),String>{
    use std::os::windows::ffi::OsStrExt;
    let parent=path.parent().ok_or("日志保存目录无效")?;
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let temp=parent.join(format!(".srun-log-{}-{stamp}.tmp",std::process::id()));
    let result=(||{
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|e|format!("创建日志导出失败：{e}"))?;
        write_export(&mut file)?;drop(file);
        let source:Vec<u16>=temp.as_os_str().encode_wide().chain(Some(0)).collect();let target:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(source.as_ptr(),target.as_ptr(),0x1|0x8)}==0{return Err(format!("保存日志失败：{}",std::io::Error::last_os_error()));}Ok(())
    })();
    if result.is_err(){let _=fs::remove_file(temp);}result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_export_replaces_only_after_complete_redacted_write(){
        let path=std::env::temp_dir().join(format!("selected-log-export-{}.txt",std::process::id()));
        fs::write(&path,b"old chosen file").unwrap();
        record(Source::App,Level::Info,"selected-export password=synthetic-private");export_selected(&path).unwrap();
        let text=fs::read_to_string(&path).unwrap();assert!(text.starts_with("时间\t来源\t级别\t信息\n")&&text.contains("selected-export")&&!text.contains("synthetic-private"));
        let directory=path.with_extension("dir");fs::create_dir(&directory).unwrap();assert!(export_selected(&directory).is_err());assert!(directory.is_dir());
        fs::remove_file(path).unwrap();fs::remove_dir(directory).unwrap();
    }
    #[test]
    fn recent_session_retains_exactly_five_hundred_records() {
        let mut store=Store::default();
        for index in 0..507 {store.push(Source::App,Level::Info,&format!("synthetic record {index}"));}
        assert_eq!(store.rows.len(),500);
        assert_eq!(store.rows.front().unwrap().id,8);
        assert_eq!(store.rows.back().unwrap().id,507);
    }
    #[test]
    fn rotation_of_full_length_messages_leaves_room_and_keeps_newest_in_order() {
        let mut store=Store::default();
        for index in 0..MAX_ENTRIES {store.push(Source::Vpn,Level::Warning,&format!("record-{index:04} {}","测".repeat(600)));}
        let text=store.retained_text();
        assert!(text.len()<=MAX_FILE_BYTES as usize/2,"retained {} bytes",text.len());
        assert!(text.contains("record-0499")&&!text.contains("record-0000"));
        let ids:Vec<_>=text.lines().map(|line|line.split("record-").nth(1).unwrap()[..4].parse::<usize>().unwrap()).collect();
        assert!(ids.windows(2).all(|pair|pair[0]+1==pair[1]));
        assert!(text.len()+format_entry(store.rows.back().unwrap()).len()+1<MAX_FILE_BYTES as usize);
    }
    #[test]
    fn all_four_levels_keep_the_same_labels_in_filters_search_and_exports() {
        let mut store=Store::default();
        for (index,level) in Level::ALL.into_iter().enumerate() {
            assert_eq!(Level::filter_label(index+1),level.label());
            let row=store.push(Source::Vpn,level,"同一条合成消息");
            assert_eq!(format_entry(&row).split('\t').nth(2),Some(level.label()));
        }
        assert_eq!(Level::filter_label(0),"全部");
        assert_eq!(Level::filter_label(99),"全部");
        assert_eq!(Level::ALL.map(|l|l.label()),["info","success","error","warning"]);
    }
    #[test]
    fn success_classification_requires_a_completed_operation() {
        for message in ["[连接] 开始连接","正在清理","认证尚未成功","状态未知","等待认证成功","服务器下线待确认"] {
            assert_eq!(Level::from_legacy(message),Level::Info,"{message}");
        }
        for message in ["认证成功","连接成功","设置保存成功","校园资源检测通过","[success] logout confirmed"] {
            assert_eq!(Level::from_legacy(message),Level::Success,"{message}");
        }
        assert_eq!(Level::from_legacy("认证成功，但清理失败"),Level::Error);
        assert_eq!(Level::from_legacy("连接成功后检测超时"),Level::Warning);
    }
    #[test]
    fn real_export_preserves_four_level_labels_and_redacts_private_values() {
        let path=std::env::temp_dir().join(format!("log-badge-export-{}.txt",std::process::id()));
        for level in Level::ALL {record(Source::Vpn,level,"badge-export-fixture username=synthetic-private password=hidden-value");}
        export_to(&path).unwrap();
        let text=fs::read_to_string(&path).unwrap();
        assert!(!text.contains("synthetic-private")&&!text.contains("hidden-value"));
        for level in Level::ALL {
            assert!(text.lines().any(|line|line.split('\t').nth(2)==Some(level.label())));
            let rows=filtered(Some(Source::Vpn),Some(level),"badge-export-fixture");
            assert_eq!(rows.len(),1);assert_eq!(rows[0].level,level);
        }
        assert!(export_to(&path).is_err(),"导出不能覆盖已有文件");
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn store_is_bounded_with_stable_ids_and_no_secrets() {
        let mut store=Store::default();
        for _ in 0..MAX_ENTRIES+7 {store.push(Source::Vpn,Level::Info,"username=synthetic password='one two.' Cookie=private");}
        assert_eq!(store.rows.len(),MAX_ENTRIES); assert_eq!(store.rows.front().unwrap().id,8);
        assert_eq!(store.rows.back().unwrap().id,(MAX_ENTRIES+7)as u64);
        for e in &store.rows {assert!(!e.message.contains("synthetic"));assert!(!e.message.contains("one two"));assert!(!e.message.contains("private"));}
    }
    #[test]
    fn redaction_handles_json_chinese_and_long_unicode_without_panicking() {
        let clean=redact(r#"{"username":"demo","password":"secret with spaces.","cookie":"abc"} 验证码：000123"#);
        assert!(!clean.contains("demo")&&!clean.contains("secret")&&!clean.contains("abc")&&!clean.contains("000123"));
        assert!(!redact("Cookie: first=secret; second=also-secret").contains("secret"));
        let clean=redact("账号=synthetic 密码=secret; 验证码=000123&nonce=temporary");
        for value in ["synthetic","secret","000123","temporary"]{assert!(!clean.contains(value));}
        let long=redact(&"中文很长".repeat(2000)); assert!(long.len()<=MAX_MESSAGE_BYTES+3); assert!(long.ends_with('…'));
    }
}
