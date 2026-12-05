//! Persist only explicitly created copies; legacy files never acquire ownership by location.
use std::{fs, io::{Read,Write}, path::{Component,Path,PathBuf}};
use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
use serde::{Deserialize,Serialize};
use windows_sys::Win32::Storage::FileSystem::*;

const LIMIT:usize=256*1024;
#[derive(Deserialize,Serialize)]
struct Owned { path:PathBuf,id:[u64;3] }

fn identity(file:&fs::File)->std::io::Result<[u64;3]>{
    let mut info=BY_HANDLE_FILE_INFORMATION::default();
    if unsafe{GetFileInformationByHandle(file.as_raw_handle(),&mut info)}==0{return Err(std::io::Error::last_os_error());}
    if info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)!=0{return Err(std::io::Error::other("资源已变为目录或重解析点"));}
    if info.nFileIndexHigh==0&&info.nFileIndexLow==0{return Err(std::io::Error::other("当前文件系统未提供可靠文件身份"));}
    Ok([info.dwVolumeSerialNumber as u64,((info.nFileIndexHigh as u64)<<32)|info.nFileIndexLow as u64,
        ((info.ftCreationTime.dwHighDateTime as u64)<<32)|info.ftCreationTime.dwLowDateTime as u64])
}
fn read_bounded(path:&Path)->std::io::Result<Vec<u8>>{
    let mut bytes=Vec::new();fs::File::open(path)?.take((LIMIT+1)as u64).read_to_end(&mut bytes)?;
    if bytes.len()>LIMIT{return Err(std::io::Error::other("图片归属或恢复配置超过读取上限"));}Ok(bytes)
}
fn relative_asset(path:&Path)->bool{
    let parts:Vec<_>=path.components().collect();
    matches!(parts.as_slice(),[Component::Normal(kind),Component::Normal(_)] if *kind=="bg"||*kind=="icon")
}

#[derive(Default)]
pub struct Copies { owned:Vec<Owned>,root:Option<PathBuf>,fault:Option<String>,dirty:bool }
impl Copies {
    pub fn load(root:&Path)->Self{
        let mut copies=Self{root:Some(root.to_path_buf()),..Self::default()};
        let result=(||->Result<(),String>{
            fs::create_dir_all(root).map_err(|e|e.to_string())?;
            copies.root=Some(fs::canonicalize(root).map_err(|e|e.to_string())?);
            match read_bounded(&root.join("owned-assets.json")){
                Ok(bytes)=>{let(version,owned):(u8,Vec<Owned>)=serde_json::from_slice(&bytes).map_err(|e|e.to_string())?;
                    if version!=1||owned.len()>512||owned.iter().any(|item|!relative_asset(&item.path)){return Err("图片归属记录格式无效".into());}copies.owned=owned;},
                Err(error)if error.kind()==std::io::ErrorKind::NotFound=>{},Err(error)=>return Err(error.to_string()),
            }copies.dirty=root.join("owned-assets.json.tmp").exists();Ok(())
        })();
        copies.fault=result.err();copies
    }
    fn persist(&self)->Result<(),String>{
        let Some(root)=&self.root else{return Ok(());};let path=root.join("owned-assets.json");
        if self.owned.is_empty(){
            for name in ["owned-assets.json","owned-assets.json.tmp"]{match fs::remove_file(root.join(name)){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.to_string())}}return Ok(());
        }
        let bytes=serde_json::to_vec(&(1u8,&self.owned)).map_err(|e|e.to_string())?;
        if bytes.len()>LIMIT{return Err("图片归属记录已达上限，请先清理被占用的副本".into());}
        let temporary=root.join("owned-assets.json.tmp");
        let mut file=fs::OpenOptions::new().write(true).create(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&temporary).map_err(|e|e.to_string())?;
        identity(&file).map_err(|e|e.to_string())?;file.set_len(0).map_err(|e|e.to_string())?;
        file.write_all(&bytes).and_then(|_|file.sync_all()).map_err(|e|e.to_string())?;drop(file);
        fs::rename(temporary,path).map_err(|e|e.to_string())
    }
    fn commit(&mut self)->Result<(),String>{let result=self.persist();self.dirty=result.is_err();result}
    pub fn error(&self)->Option<&str>{self.fault.as_deref()}
    pub fn copy(&mut self,source:&Path,directory:&Path)->Result<String,String>{
        if let Some(error)=&self.fault{return Err(format!("图片归属记录无法读取，请修复后重启：{error}"));}
        if self.owned.len()>=512{return Err("图片副本已达上限，请先解除文件占用后重试".into());}
        let name=source.file_name().ok_or("资源文件名无效")?;
        let mut input=fs::File::open(source).map_err(|e|format!("读取资源失败：{e}"))?;
        fs::create_dir_all(directory).map_err(|e|format!("创建资源目录失败：{e}"))?;
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let serial=NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        let destination=fs::canonicalize(directory).map_err(|e|e.to_string())?.join(format!("{stamp}-{serial}-{}",name.to_string_lossy()));
        let tracked=if let Some(root)=&self.root{
            let relative=destination.strip_prefix(root).map_err(|_|"资源副本必须位于当前配置目录")?;
            if !relative_asset(relative){return Err("资源副本必须位于图标或背景目录".into());}relative.to_path_buf()
        }else{destination.clone()};
        let mut output=fs::OpenOptions::new().write(true).create_new(true).open(&destination)
            .map_err(|e|format!("创建资源副本失败：{e}"))?;
        let id=identity(&output).map_err(|e|format!("读取副本身份失败：{e}"))?;
        self.owned.push(Owned{path:tracked,id});
        // The durable record precedes image bytes, so an interrupted large copy remains reclaimable.
        self.commit().map_err(|e|format!("记录资源副本归属失败：{e}"))?;
        let result=std::io::copy(&mut input,&mut output);drop(output);
        result.map_err(|e|format!("保存资源副本失败：{e}"))?;
        Ok(destination.to_string_lossy().into_owned())
    }

    /// Retain failed removals for the next attempt, including shutdown.
    pub fn cleanup(&mut self,keep:&[&str])->usize{
        if self.fault.is_some(){return 1;}
        let mut protected:Vec<PathBuf>=keep.iter().map(PathBuf::from).collect();
        if let Some(root)=&self.root{
            // Failed atomic saves intentionally retain a recovery config; its images are still referenced.
            let result=(||->std::io::Result<()>{
                let mut configs=0;for entry in fs::read_dir(root)?{
                    let entry=entry?;let name=entry.file_name();let name=name.to_string_lossy();
                    if name!="config.json"&&!(name.starts_with("config.json.")&&name.ends_with(".tmp")){continue;}
                    configs+=1;if configs>512{return Err(std::io::Error::other("恢复配置数量超过上限"));}
                    let bytes=read_bounded(&entry.path())?;
                    let config:crate::cfg::Config=serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
                    protected.extend([config.appearance.icon,config.appearance.bg_image].into_iter().filter(|path|!path.is_empty()).map(PathBuf::from));
                    if protected.len()>1024{return Err(std::io::Error::other("恢复图片引用超过上限"));}
                }Ok(())
            })();if result.is_err(){return 1;}
        }
        let keep_ids:Vec<_>=protected.iter().filter_map(|path|fs::File::open(path).ok().and_then(|file|identity(&file).ok())).collect();
        let mut failed=0;
        let before=self.owned.len();
        self.owned.retain(|owned|{
            let path=self.root.as_ref().map_or_else(||owned.path.clone(),|root|root.join(&owned.path));
            if protected.iter().any(|value|path==*value||path.to_string_lossy().eq_ignore_ascii_case(&value.to_string_lossy()))||keep_ids.contains(&owned.id){return true;}
            let remove=(||->std::io::Result<()>{
                let file=fs::OpenOptions::new().access_mode(DELETE|FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
                if identity(&file)?!=owned.id{return Ok(());}
                let disposition=FILE_DISPOSITION_INFO{DeleteFile:true};
                if unsafe{SetFileInformationByHandle(file.as_raw_handle(),FileDispositionInfo,&disposition as *const _ as _,std::mem::size_of_val(&disposition)as u32)}==0{return Err(std::io::Error::last_os_error());}Ok(())
            })();
            match remove{
                Ok(())=>false,
                Err(e)if e.kind()==std::io::ErrorKind::NotFound=>false,
                Err(_)=>{failed+=1;true},
            }
        });if (self.owned.len()!=before||self.dirty)&&self.commit().is_err(){failed+=1;}failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(name:&str)->PathBuf{
        let root=std::env::temp_dir().join(format!("fusion-persistent-{name}-{}",std::process::id()));
        fs::create_dir_all(root.join("bg")).unwrap();fs::write(root.join("source.bmp"),b"synthetic source").unwrap();root
    }
    fn finish(root:PathBuf){
        assert!(root.canonicalize().unwrap().starts_with(std::env::temp_dir().canonicalize().unwrap()));
        assert!(root.file_name().unwrap().to_string_lossy().starts_with("fusion-persistent-"));fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn restart_reclaims_abandoned_and_replaced_saved_copies_but_preserves_references(){
        let root=fixture("restart");let source=root.join("source.bmp");let legacy=root.join("bg/legacy.bmp");fs::write(&legacy,b"legacy").unwrap();
        let mut first=Copies::load(&root);let saved=first.copy(&source,&root.join("bg")).unwrap();let abandoned=first.copy(&source,&root.join("bg")).unwrap();
        fs::write(root.join("config.json"),serde_json::to_vec(&serde_json::json!({"appearance":{"bg_image":saved}})).unwrap()).unwrap();drop(first);
        let mut next=Copies::load(&root);assert_eq!(next.cleanup(&[]),0);assert!(Path::new(&saved).exists());assert!(!Path::new(&abandoned).exists());
        let replacement=next.copy(&source,&root.join("bg")).unwrap();fs::write(root.join("config.json"),serde_json::to_vec(&serde_json::json!({"appearance":{"bg_image":replacement}})).unwrap()).unwrap();
        assert_eq!(next.cleanup(&[]),0);assert!(!Path::new(&saved).exists());assert!(Path::new(&replacement).exists());
        fs::write(root.join("config.json"),b"{}").unwrap();assert_eq!(next.cleanup(&[]),0);assert!(!root.join("owned-assets.json").exists());
        assert_eq!(fs::read(source).unwrap(),b"synthetic source");assert_eq!(fs::read(legacy).unwrap(),b"legacy");finish(root);
    }
    #[test]
    fn recovery_configs_and_invalid_config_protect_files_until_resolved(){
        let root=fixture("recovery");let mut copies=Copies::load(&root);let path=copies.copy(&root.join("source.bmp"),&root.join("bg")).unwrap();drop(copies);
        let pending=root.join("config.json.123-456-0.tmp");fs::write(&pending,serde_json::to_vec(&serde_json::json!({"appearance":{"icon":path}})).unwrap()).unwrap();
        let mut next=Copies::load(&root);assert_eq!(next.cleanup(&[]),0);assert!(Path::new(&path).exists());fs::remove_file(pending).unwrap();
        for bytes in [b"{damaged".as_slice(),br#"{"app":{"auto_connect":"invalid type"}}"#.as_slice()]{
            fs::write(root.join("config.json"),bytes).unwrap();assert_eq!(next.cleanup(&[]),1);assert!(Path::new(&path).exists());
        }
        fs::write(root.join("config.json"),b"{}").unwrap();assert_eq!(next.cleanup(&[]),0);assert!(!Path::new(&path).exists());finish(root);
    }
    #[test]
    fn replacement_file_at_an_owned_path_is_never_deleted(){
        let root=fixture("replacement");let source=root.join("source.bmp");let mut copies=Copies::load(&root);let path=copies.copy(&source,&root.join("bg")).unwrap();drop(copies);
        fs::rename(&path,root.join("displaced.bmp")).unwrap();fs::write(&path,b"externally replaced").unwrap();
        let mut next=Copies::load(&root);assert_eq!(next.cleanup(&[]),0);assert!(next.owned.is_empty());assert_eq!(fs::read(path).unwrap(),b"externally replaced");finish(root);
    }
    #[test]
    fn corrupt_or_escaping_ledger_never_grants_deletion_or_new_copy_ownership(){
        let root=fixture("invalid");let source=root.join("source.bmp");
        for bytes in [b"{broken".as_slice(),br#"[1,[{"path":"../source.bmp","id":[1,2,3]}]]"#.as_slice()]{
            fs::write(root.join("owned-assets.json"),bytes).unwrap();let mut copies=Copies::load(&root);
            assert_eq!(copies.cleanup(&[]),1);assert!(copies.copy(&source,&root.join("bg")).is_err());assert_eq!(fs::read(&source).unwrap(),b"synthetic source");
        }finish(root);
    }
    #[test]
    fn locked_copy_is_retried_by_the_next_instance(){
        let root=fixture("locked-restart");let mut copies=Copies::load(&root);let path=copies.copy(&root.join("source.bmp"),&root.join("bg")).unwrap();
        let locked=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();drop(copies);
        let mut next=Copies::load(&root);assert_eq!(next.cleanup(&[]),1);assert!(root.join("owned-assets.json").exists());
        drop(locked);assert_eq!(next.cleanup(&[]),0);assert!(!Path::new(&path).exists());assert!(!root.join("owned-assets.json").exists());finish(root);
    }
    #[test]
    fn failed_ledger_update_never_copies_image_bytes_and_can_retry_after_unlock(){
        let root=fixture("ledger-lock");let source=root.join("source.bmp");let mut copies=Copies::load(&root);let saved=copies.copy(&source,&root.join("bg")).unwrap();
        let lock=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(root.join("owned-assets.json")).unwrap();
        assert!(copies.copy(&source,&root.join("bg")).is_err());let failed=copies.owned.last().unwrap();let empty=root.join(&failed.path);assert_eq!(fs::metadata(&empty).unwrap().len(),0);
        assert_eq!(copies.cleanup(&[&saved]),1);assert!(!empty.exists());drop(lock);assert_eq!(copies.cleanup(&[&saved]),0);
        let mut reloaded=Copies::load(&root);assert_eq!(reloaded.owned.len(),1);assert_eq!(reloaded.cleanup(&[]),0);finish(root);
    }
    #[test]
    fn copies_do_not_overwrite_sources_or_unowned_files(){
        let root=std::env::temp_dir().join(format!("fusion-assets-{}",std::process::id()));fs::create_dir_all(&root).unwrap();
        let source=root.join("source.bmp");let old=root.join("old.bmp");fs::write(&source,b"original").unwrap();fs::write(&old,b"unowned").unwrap();
        let mut copies=Copies::default();let first=copies.copy(&source,&root).unwrap();let second=copies.copy(&source,&root).unwrap();
        assert_ne!(first,second);assert_eq!(copies.cleanup(&[&first]),0);
        assert!(Path::new(&first).exists());assert!(!Path::new(&second).exists());
        assert_eq!(fs::read(&source).unwrap(),b"original");assert_eq!(fs::read(&old).unwrap(),b"unowned");
        assert_eq!(copies.cleanup(&[]),0);assert!(copies.owned.is_empty());
        fs::remove_file(source).unwrap();fs::remove_file(old).unwrap();fs::remove_dir(root).unwrap();
    }
    #[test]
    fn locked_copy_remains_owned_until_cleanup_can_retry(){
        use std::os::windows::fs::OpenOptionsExt;
        let root=std::env::temp_dir().join(format!("fusion-assets-lock-{}",std::process::id()));fs::create_dir_all(&root).unwrap();
        let source=root.join("source.bmp");fs::write(&source,b"source").unwrap();
        let mut copies=Copies::default();let path=copies.copy(&source,&root).unwrap();
        let locked=fs::OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
        assert_eq!(copies.cleanup(&[]),1);assert!(Path::new(&path).exists());
        drop(locked);assert_eq!(copies.cleanup(&[]),0);assert!(!Path::new(&path).exists());
        fs::remove_file(source).unwrap();fs::remove_dir(root).unwrap();
    }
}
