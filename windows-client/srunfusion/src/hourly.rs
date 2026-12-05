//! Bounded minute/hour records from the same continuous counters.
use serde::{Deserialize,Serialize};
use std::{fs,io::{self,Read},path::Path,time::{Instant,SystemTime,UNIX_EPOCH}};
pub(crate) const FILE_NAME:&str="traffic-hours.json";
const LIMIT:usize=256*1024;
pub fn current_seconds()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
pub fn current_hour()->u64{current_seconds()/3600}

#[derive(Clone,Copy,PartialEq,Serialize,Deserialize)]
#[serde(default)]
pub struct ChartPrefs {pub hourly:bool,pub minutes:bool,pub include_vpn:bool,pub layers:u8,pub metric:u8}
impl Default for ChartPrefs{fn default()->Self{Self{hourly:false,minutes:false,include_vpn:false,layers:7,metric:0}}}
impl ChartPrefs{
    pub fn normalized(self)->Self{Self{minutes:self.minutes&&!self.hourly,layers:self.layers&7,metric:self.metric.min(2),..self}}
    pub fn aggregated(self)->bool{self.hourly||self.minutes}
}
#[derive(Clone,Default,Serialize,Deserialize)]
pub struct Direct{pub received:u64,pub sent:u64,pub peak_rx:Option<f64>,pub peak_tx:Option<f64>}
#[derive(Clone,Default,Serialize,Deserialize)]
#[serde(default)]
pub struct Hour {pub hour:u64,pub received:u64,pub sent:u64,pub observed_us:u64,pub peak_rx:Option<f64>,pub peak_tx:Option<f64>,#[serde(skip_serializing_if="Option::is_none")]pub direct:Option<Direct>}
impl Hour {
    pub fn mean(&self,upload:bool)->Option<f64>{(self.observed_us>0).then(||if upload{self.sent}else{self.received}as f64*1_000_000.0/self.observed_us as f64)}
    pub fn total(&self)->u64{self.received.saturating_add(self.sent)}
    pub fn displayed(&self,include_vpn:bool)->Option<Self>{
        let mut value=self.clone();if !include_vpn{let direct=self.direct.as_ref()?;value.received=direct.received;value.sent=direct.sent;value.peak_rx=direct.peak_rx;value.peak_tx=direct.peak_tx;}Some(value)
    }
}
struct Baseline {source:crate::traffic::Source,revision:u64,rx:u64,tx:u64,vpn:Option<(u64,u64)>,at:Instant,second:u64}
#[derive(Serialize,Deserialize)]
#[serde(default)]
pub struct Ledger {
    version:u8,pub routes:[Vec<Hour>;3],pub minutes:[Vec<Hour>;3],
    #[serde(skip)] previous:[Option<Baseline>;3],
    #[serde(skip)] pub now_hour:u64,#[serde(skip)]pub now_minute:u64,
    #[serde(skip)]dirty:bool,#[serde(skip)]last_attempt:Option<Instant>,
    #[serde(skip)]read_pending:bool,
}
impl Default for Ledger {fn default()->Self{Self{version:1,routes:std::array::from_fn(|_|Vec::new()),minutes:std::array::from_fn(|_|Vec::new()),previous:std::array::from_fn(|_|None),now_hour:current_hour(),now_minute:current_seconds()/60,dirty:false,last_attempt:None,read_pending:false}}}
fn add(route:&mut Vec<Hour>,stamp:u64,down:u64,up:u64,seconds:f64,micros:u64,direct:Option<(u64,u64)>){
    let slot=match route.binary_search_by_key(&stamp,|bucket|bucket.hour){Ok(slot)=>slot,Err(slot)=>{route.insert(slot,Hour{hour:stamp,direct:direct.map(|_|Direct::default()),..Default::default()});slot}};
    let bucket=&mut route[slot];bucket.received=bucket.received.saturating_add(down);bucket.sent=bucket.sent.saturating_add(up);bucket.observed_us=bucket.observed_us.saturating_add(micros);
    for(peak,bytes)in[(&mut bucket.peak_rx,down),(&mut bucket.peak_tx,up)]{let value=bytes as f64/seconds;*peak=Some(peak.map_or(value,|old|old.max(value)));}
    match (bucket.direct.as_mut(),direct){
        (Some(value),Some((down,up)))=>{value.received=value.received.saturating_add(down);value.sent=value.sent.saturating_add(up);
            for(peak,bytes)in[(&mut value.peak_rx,down),(&mut value.peak_tx,up)]{let rate=bytes as f64/seconds;*peak=Some(peak.map_or(rate,|old|old.max(rate)));}},
        (_,None)=>bucket.direct=None,_=>{}
    }
}
impl Ledger {
    pub fn trim(&mut self,hour:u64){
        for route in &mut self.routes{let before=route.len();route.retain(|bucket|bucket.hour>=hour.saturating_sub(23)&&bucket.hour<=hour);self.dirty|=before!=route.len();}
        self.now_hour=hour;
    }
    fn trim_minutes(&mut self,minute:u64){
        for route in &mut self.minutes{let before=route.len();route.retain(|bucket|bucket.hour>=minute.saturating_sub(59)&&bucket.hour<=minute);self.dirty|=before!=route.len();}self.now_minute=minute;
    }
    pub fn observe(&mut self,index:usize,hour:u64,now:Instant,source:Option<crate::traffic::Source>,revision:u64,totals:(Option<u64>,Option<u64>)){
        self.observe_at(index,hour*3600,now,source,revision,totals,Some((0,0)));
    }
    pub fn observe_at(&mut self,index:usize,second:u64,now:Instant,source:Option<crate::traffic::Source>,revision:u64,totals:(Option<u64>,Option<u64>),vpn:Option<(u64,u64)>){
        let hour=second/3600;let minute=second/60;
        if hour<self.now_hour||minute<self.now_minute{self.previous=std::array::from_fn(|_|None);}
        if hour!=self.now_hour{self.trim(hour);}if minute!=self.now_minute{self.trim_minutes(minute);}
        let Some(previous)=self.previous.get_mut(index)else{return};
        let (Some(source),Some(rx),Some(tx))=(source,totals.0,totals.1)else{*previous=None;return};
        if previous.as_ref().is_some_and(|old|old.source==source&&old.revision==revision){return;}
        let old=previous.replace(Baseline{source,revision,rx,tx,vpn,at:now,second});
        let Some(old)=old.filter(|old|previous.as_ref().is_some_and(|new|old.source==new.source)&&rx>=old.rx&&tx>=old.tx)else{return};
        let elapsed=now.saturating_duration_since(old.at);let micros=elapsed.as_micros()as u64;
        if micros==0||elapsed.as_secs_f64()>5.0{return;}
        let down=rx-old.rx;let up=tx-old.tx;
        let direct=old.vpn.zip(vpn).and_then(|(old,new)|(new.0>=old.0&&new.1>=old.1).then(||(down.saturating_sub(new.0-old.0),up.saturating_sub(new.1-old.1))));
        if old.second/3600==hour{add(&mut self.routes[index],hour,down,up,elapsed.as_secs_f64(),micros,direct);}
        if old.second/60==minute{add(&mut self.minutes[index],minute,down,up,elapsed.as_secs_f64(),micros,direct);}
        self.dirty=true;
    }
    pub fn bucket(&self,route:usize,hour:u64)->Option<&Hour>{self.routes.get(route)?.iter().find(|bucket|bucket.hour==hour)}
    pub fn display_bucket(&self,route:usize,stamp:u64,minutes:bool,include_vpn:bool)->Option<Hour>{
        let rows=if minutes{&self.minutes}else{&self.routes};rows.get(route)?.iter().find(|b|b.hour==stamp)?.displayed(include_vpn||route==2)
    }
    fn validate(&self)->Result<(),String>{
        let invalid=|routes:&[Vec<Hour>;3],limit:usize|routes.iter().any(|route|route.len()>limit||route.windows(2).any(|pair|pair[0].hour>=pair[1].hour)||route.iter().any(|b|[b.peak_rx,b.peak_tx,b.direct.as_ref().and_then(|d|d.peak_rx),b.direct.as_ref().and_then(|d|d.peak_tx)].into_iter().flatten().any(|value|!value.is_finite()||value<0.0)));
        if self.version!=1||invalid(&self.routes,24)||invalid(&self.minutes,60){return Err("流量记录格式或数量超出限制，原文件已保留".into())}Ok(())
    }
    fn read(path:&Path)->Result<Option<Self>,String>{
        let file=match fs::File::open(path){
            Ok(file)=>file,
            Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
            Err(e)=>return Err(format!("打开流量记录失败：{e}")),
        };
        let mut bytes=Vec::new();
        file.take(LIMIT as u64+1).read_to_end(&mut bytes).map_err(|e|format!("读取流量记录失败：{e}"))?;
        if bytes.len()>LIMIT{return Err("流量记录超过256KiB，原文件已保留".into())}
        let value:Self=serde_json::from_slice(&bytes).map_err(|e|format!("流量记录无法解析，原文件已保留：{e}"))?;value.validate()?;Ok(Some(value))
    }
    pub fn load(path:&Path)->Result<Self,String>{
        let mut value=Self::read(path)?.unwrap_or_default();
        let second=current_seconds();value.trim(second/3600);value.trim_minutes(second/60);Ok(value)
    }
    pub fn retry_startup_read(&mut self){self.read_pending=true;self.last_attempt=Some(Instant::now());}
    pub fn flush(&mut self,path:&Path,now:Instant,force:bool)->Result<bool,String>{
        if (!self.dirty&&!self.read_pending)||!force&&self.last_attempt.is_some_and(|at|now.saturating_duration_since(at).as_secs()<60){return Ok(false)}
        self.last_attempt=Some(now);
        let saved=Self::read(path)?;
        if self.read_pending{
            if let Some(mut saved)=saved{
                // Preserve prior buckets when a file that was locked during startup becomes readable.
                saved.trim(self.now_hour);saved.trim_minutes(self.now_minute);
                for (current,previous) in self.routes.iter_mut().zip(saved.routes){merge_buckets(current,previous);}
                for (current,previous) in self.minutes.iter_mut().zip(saved.minutes){merge_buckets(current,previous);}
            }
            self.read_pending=false;
            if !self.dirty{return Ok(true);}
        }
        self.validate()?;
        let bytes=serde_json::to_vec(self).map_err(|e|e.to_string())?;if bytes.len()>LIMIT{return Err("流量记录超过保存上限".into())}
        let temp=crate::cfg::stage_data_file(path,"流量记录",&bytes)?;
        crate::cfg::replace_file_atomic(&temp,path).map_err(|e|{
            let _=fs::remove_file(&temp);
            format!("替换流量记录失败，原文件已保留：{e}")
        })?;
        self.dirty=false;Ok(true)
    }
}

fn merge_buckets(current:&mut Vec<Hour>,previous:Vec<Hour>){
    let peak=|a:Option<f64>,b:Option<f64>|match (a,b){(Some(a),Some(b))=>Some(a.max(b)),_=>a.or(b)};
    for old in previous{
        let index=match current.binary_search_by_key(&old.hour,|bucket|bucket.hour){
            Ok(index)=>index,
            Err(index)=>{current.insert(index,old);continue;},
        };
        let new=&mut current[index];
        new.received=new.received.saturating_add(old.received);
        new.sent=new.sent.saturating_add(old.sent);
        new.observed_us=new.observed_us.saturating_add(old.observed_us);
        new.peak_rx=peak(new.peak_rx,old.peak_rx);new.peak_tx=peak(new.peak_tx,old.peak_tx);
        new.direct=new.direct.take().zip(old.direct).map(|(new,old)|Direct{
            received:new.received.saturating_add(old.received),sent:new.sent.saturating_add(old.sent),
            peak_rx:peak(new.peak_rx,old.peak_rx),peak_tx:peak(new.peak_tx,old.peak_tx),
        });
    }
}

#[cfg(test)]mod tests{
    use super::*;use std::time::Duration;
    #[test]fn minute_and_hour_histories_collect_both_accounting_scopes_without_view_switches(){
        let t=Instant::now();let mut l=Ledger::default();let source=Some(crate::traffic::Source::Wifi("one".into(),"wifi".into()));
        for tick in 0..180{l.observe_at(0,360000+tick,t+Duration::from_secs(tick),source.clone(),tick,(Some(tick*1000),Some(tick*100)),Some((tick*600,tick*50)));}
        assert_eq!(l.routes[0].len(),1);assert_eq!(l.minutes[0].len(),3);
        let raw=l.display_bucket(0,100,false,true).unwrap();let direct=l.display_bucket(0,100,false,false).unwrap();assert_eq!(raw.received,179000);assert_eq!(direct.received,71600);assert_eq!(direct.peak_rx,Some(400.0));assert_eq!(direct.mean(false),Some(400.0));
        let minute=l.display_bucket(0,6002,true,false).unwrap();assert_eq!(minute.received,59*400);assert_eq!(minute.sent,59*50);
        let restored:Ledger=serde_json::from_slice(&serde_json::to_vec(&l).unwrap()).unwrap();assert_eq!(restored.minutes[0].len(),3);assert_eq!(restored.display_bucket(0,100,false,false).unwrap().received,71600);
    }
    #[test]fn legacy_hour_records_remain_available_without_claiming_vpn_was_measured(){
        let legacy=r#"{"version":1,"routes":[[{"hour":100,"received":10,"sent":2,"observed_us":1000000,"peak_rx":10.0,"peak_tx":2.0}],[],[]]}"#;
        let l:Ledger=serde_json::from_str(legacy).unwrap();assert!(l.display_bucket(0,100,false,false).is_none());assert_eq!(l.display_bucket(0,100,false,true).unwrap().received,10);assert!(l.minutes.iter().all(|r|r.is_empty()));
    }
    fn sample(ledger:&mut Ledger,index:usize,hour:u64,t:Instant,revision:u64,bytes:u64,source:&str){ledger.observe(index,hour,t,Some(crate::traffic::Source::Wifi(source.into(),"network".into())),revision,(Some(bytes),Some(bytes/2)));}
    #[test]fn distinct_samples_count_bytes_once_and_keep_peak_and_time_weighted_mean(){
        let t=Instant::now();let mut ledger=Ledger::default();sample(&mut ledger,0,100,t,1,100,"a");sample(&mut ledger,0,100,t+Duration::from_secs(2),2,300,"a");sample(&mut ledger,0,100,t+Duration::from_secs(3),2,300,"a");sample(&mut ledger,0,100,t+Duration::from_secs(4),3,400,"a");
        let b=ledger.bucket(0,100).unwrap();assert_eq!((b.received,b.sent,b.observed_us),(300,150,4_000_000));assert_eq!(b.mean(false),Some(75.0));assert_eq!(b.mean(true),Some(37.5));assert_eq!(b.peak_rx,Some(100.0));assert!(ledger.routes[1].is_empty());
    }
    #[test]fn resets_disconnects_and_long_gaps_do_not_fill_unobserved_traffic(){
        let t=Instant::now();let mut ledger=Ledger::default();sample(&mut ledger,1,100,t,1,100,"a");sample(&mut ledger,1,100,t+Duration::from_secs(1),2,200,"a");sample(&mut ledger,1,100,t+Duration::from_secs(2),3,9999,"b");sample(&mut ledger,1,100,t+Duration::from_secs(3),4,0,"b");sample(&mut ledger,1,101,t+Duration::from_secs(3600),5,5000,"b");assert!(ledger.bucket(1,101).is_none());assert_eq!(ledger.bucket(1,100).unwrap().received,100);
        sample(&mut ledger,1,101,t+Duration::from_secs(3601),6,5100,"b");assert_eq!(ledger.bucket(1,101).unwrap().received,100);ledger.observe(1,101,t,None,0,(None,None));sample(&mut ledger,1,101,t+Duration::from_secs(3602),7,9999,"b");assert_eq!(ledger.bucket(1,101).unwrap().received,100);
    }
    #[test]fn each_route_keeps_only_24_hours_and_sampling_can_resume_across_sessions(){
        let t=Instant::now();let mut ledger=Ledger::default();for hour in 100..200{for route in 0..3{sample(&mut ledger,route,hour,t+Duration::from_secs(hour*10),hour*2,0,"a");sample(&mut ledger,route,hour,t+Duration::from_secs(hour*10+1),hour*2+1,100,"a");}}
        assert!(ledger.routes.iter().all(|route|route.len()==24));assert_eq!(ledger.routes[0][0].hour,176);assert!(ledger.bucket(0,100).is_none());ledger.validate().unwrap();assert!(serde_json::to_vec(&ledger).unwrap().len()<LIMIT);
    }
    #[test]fn bounded_atomic_cache_roundtrip_preserves_malformed_originals(){
        let root=std::env::temp_dir().join(format!("fusion-hourly-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));fs::create_dir_all(&root).unwrap();let path=root.join("hours.json");let t=Instant::now();let h=current_hour();let mut ledger=Ledger::default();sample(&mut ledger,0,h,t,1,0,"a");sample(&mut ledger,0,h,t+Duration::from_secs(1),2,200,"a");assert!(ledger.flush(&path,t,true).unwrap());assert_eq!(Ledger::load(&path).unwrap().bucket(0,h).unwrap().received,200);assert!(!ledger.flush(&path,t,true).unwrap());
        fs::write(&path,b"{broken").unwrap();sample(&mut ledger,0,h,t+Duration::from_secs(2),3,400,"a");assert!(ledger.flush(&path,t,true).is_err());assert_eq!(fs::read(&path).unwrap(),b"{broken");fs::write(&path,vec![0u8;LIMIT+1]).unwrap();assert!(Ledger::load(&path).is_err());fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn unlocking_startup_history_merges_each_bucket_once_despite_a_failed_replace() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

        let root = std::env::temp_dir().join(format!("fusion-hourly-lock-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join(FILE_NAME);
        let legacy_temp = path.with_extension("json.tmp");
        fs::create_dir(&legacy_temp).unwrap();
        let t = Instant::now();
        let second = current_seconds() / 60 * 60;
        let source = Some(crate::traffic::Source::Wifi("test".into(), "test".into()));
        let mut previous = Ledger::default();
        previous.observe_at(0, second, t, source.clone(), 1, (Some(0), Some(0)), Some((0, 0)));
        previous.observe_at(0, second + 1, t + Duration::from_secs(1), source.clone(), 2, (Some(250), Some(50)), Some((50, 10)));
        assert!(previous.flush(&path, t, true).unwrap());
        let original = fs::read(&path).unwrap();

        let exclusive = fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        assert!(Ledger::load(&path).is_err());
        let mut live = Ledger::default();
        live.retry_startup_read();
        live.observe_at(0, second + 2, t, source.clone(), 1, (Some(10), Some(0)), Some((0, 0)));
        live.observe_at(0, second + 3, t + Duration::from_secs(1), source, 2, (Some(110), Some(20)), Some((20, 10)));
        assert!(live.flush(&path, t, true).is_err());
        assert_eq!(live.routes[0][0].received, 100);
        drop(exclusive);

        let reader = fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
        assert!(live.flush(&path, t, true).unwrap_err().contains("替换"));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(live.routes[0][0].received, 350);
        drop(reader);
        assert!(live.flush(&path, t, true).unwrap());

        let saved = Ledger::load(&path).unwrap();
        for bucket in [&saved.routes[0][0], &saved.minutes[0][0]] {
            assert_eq!((bucket.received, bucket.sent, bucket.observed_us), (350, 70, 2_000_000));
            assert_eq!(bucket.peak_rx, Some(250.0));
            assert_eq!(bucket.direct.as_ref().unwrap().received, 280);
        }
        assert!(legacy_temp.is_dir());
        fs::remove_file(path).unwrap();
        fs::remove_dir(legacy_temp).unwrap();
        fs::remove_dir(root).unwrap();
    }
    #[test]fn crossing_an_hour_or_clock_rollback_never_attributes_unknown_bytes_to_an_hour(){
        let mut ledger=Ledger::default();let t=Instant::now();sample(&mut ledger,0,100,t,1,0,"a");sample(&mut ledger,0,100,t+Duration::from_secs(1),2,100,"a");
        sample(&mut ledger,0,101,t+Duration::from_secs(2),3,1000,"a");assert!(ledger.bucket(0,101).is_none());sample(&mut ledger,0,101,t+Duration::from_secs(3),4,1100,"a");assert_eq!(ledger.bucket(0,101).unwrap().received,100);
        sample(&mut ledger,0,100,t+Duration::from_secs(4),5,1200,"a");assert!(ledger.bucket(0,101).is_none());assert_eq!(ledger.bucket(0,100).unwrap().received,100);
    }
}
