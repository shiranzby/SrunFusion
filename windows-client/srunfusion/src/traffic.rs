//! 会话内只累计当前认证接口；接口重建或计数器归零时重新建立基线。
use std::time::Instant;

#[derive(Default)]
pub struct Meter {
    previous: Option<(String, u64, u64, Instant)>,
    pub received: u64,
    pub sent: u64,
}

impl Meter {
    pub fn reset(&mut self) { *self = Self::default(); }
    pub fn sample(&mut self, iface: &str, rx: u64, tx: u64, now: Instant) -> (f64, f64) {
        let mut rates = (0.0, 0.0);
        if let Some((id, old_rx, old_tx, then)) = &self.previous {
            if id == iface && rx >= *old_rx && tx >= *old_tx {
                let dt = now.saturating_duration_since(*then).as_secs_f64();
                if dt > 0.0 {
                    let dr = rx - old_rx;
                    let dt_bytes = tx - old_tx;
                    self.received = self.received.saturating_add(dr);
                    self.sent = self.sent.saturating_add(dt_bytes);
                    rates = (dr as f64 / dt, dt_bytes as f64 / dt);
                }
            }
        }
        self.previous = Some((iface.to_string(), rx, tx, now));
        rates
    }
}

pub type Point=(Option<f64>,Option<f64>);
#[derive(Default)]
pub struct DirectMeter{previous:Option<(Source,u64,u64,Option<(u64,u64)>,Instant)>,pub received:u64,pub sent:u64,pub available:bool}
impl DirectMeter{
    pub fn reset(&mut self){*self=Self::default();}
    pub fn sample(&mut self,source:Source,rx:u64,tx:u64,vpn:Option<(u64,u64)>,now:Instant)->Point{
        let old=self.previous.replace((source.clone(),rx,tx,vpn,now));
        let Some((id,old_rx,old_tx,Some(old_vpn),at))=old else{self.available=vpn.is_some();return (None,None)};
        let Some(vpn)=vpn else{self.available=false;return (None,None)};
        let elapsed=now.saturating_duration_since(at).as_secs_f64();
        if id!=source||rx<old_rx||tx<old_tx||vpn.0<old_vpn.0||vpn.1<old_vpn.1||elapsed<=0.0{self.received=0;self.sent=0;self.available=true;return (None,None)}
        let down=(rx-old_rx).saturating_sub(vpn.0-old_vpn.0);let up=(tx-old_tx).saturating_sub(vpn.1-old_vpn.1);
        self.received=self.received.saturating_add(down);self.sent=self.sent.saturating_add(up);self.available=true;(Some(down as f64/elapsed),Some(up as f64/elapsed))
    }
}
#[derive(Clone,PartialEq)]
pub enum Source {
    Wifi(String,String),
    Wired(Option<Instant>,String),
    Vpn(Option<Instant>),
}
/// One slot per elapsed second; missing samples stay missing, never repeated.
#[derive(Default)]
pub struct History { points:Vec<Point>,bucket:Option<Instant>,source:Option<Source>,revision:Option<u64>,fresh_at:Option<Instant> }
impl History {
    pub fn clear(&mut self){self.points.clear();self.bucket=None;self.source=None;self.revision=None;self.fresh_at=None;}
    pub fn observe(&mut self,now:Instant,source:Option<Source>,revision:u64,point:Point){
        if source.is_some()&&self.source!=source{self.clear();self.source=source.clone();}
        if self.source.is_none(){return;}
        let steps=self.bucket.map_or(1,|at|now.saturating_duration_since(at).as_secs());
        if steps>0{
            let count=steps.min(60)as usize;let remove=(self.points.len()+count).saturating_sub(60);
            self.points.drain(..remove);
            self.points.reserve_exact(60-self.points.len());
            self.points.extend(std::iter::repeat_n((None,None),count));
            self.bucket=Some(self.bucket.map_or(now,|at|at+std::time::Duration::from_secs(steps)));
        }
        if source.is_none(){self.revision=None;self.fresh_at=None;return;}
        if self.revision!=Some(revision){
            // A measured rate covers the interval since the previous counter sample.
            // Fill only short scheduling gaps with that interval average; an old
            // revision or a long unobserved interval must never become a fake zero.
            let elapsed=self.fresh_at.map(|at|now.saturating_duration_since(at).as_secs_f64());
            let span=elapsed.filter(|seconds|*seconds<=3.0).map_or(1,|seconds|seconds.ceil().max(1.0)as usize);
            let length=self.points.len();for(index,value)in self.points.iter_mut().enumerate().skip(length.saturating_sub(span)){if index+1==length||*value==(None,None){*value=point;}}
            self.revision=Some(revision);self.fresh_at=Some(now);
        }
    }
}
impl std::ops::Deref for History {type Target=[Point];fn deref(&self)->&Self::Target{&self.points}}
impl From<Vec<Point>> for History {fn from(mut points:Vec<Point>)->Self{if points.len()>60{points.drain(..points.len()-60);}Self{points,..Self::default()}}}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]fn live_window_scrolls_for_three_minutes_without_clearing_or_dropping_real_zeroes(){
        let t=Instant::now();let mut h=History::default();let source=Some(Source::Wifi("iface".into(),"same-network".into()));
        for second in 0..180{h.observe(t+Duration::from_secs(second),source.clone(),second,(Some(0.0),Some(second as f64)));assert_eq!(h.len(),(second+1).min(60)as usize);}
        assert_eq!(h[0],(Some(0.0),Some(120.0)));assert_eq!(h[59],(Some(0.0),Some(179.0)));assert!(h.iter().all(|p|p.0==Some(0.0)));
    }
    #[test]fn a_fresh_interval_rate_fills_only_short_sampler_scheduling_gaps(){
        let t=Instant::now();let mut h=History::default();let source=Some(Source::Vpn(Some(t)));
        h.observe(t,source.clone(),1,(Some(8.0),Some(0.0)));h.observe(t+Duration::from_secs(1),source.clone(),1,(Some(8.0),Some(0.0)));
        assert_eq!(h[1],(None,None));h.observe(t+Duration::from_millis(2100),source.clone(),2,(Some(0.0),Some(0.0)));
        assert!(h.iter().all(|p|p.0.is_some()));h.observe(t+Duration::from_secs(12),source,3,(Some(1.0),Some(0.0)));assert!(h[3..12].iter().all(|p|p.0.is_none()));
    }
    #[test]fn vpn_exclusion_keeps_wire_overhead_and_never_adds_tunnel_bytes(){
        let t=Instant::now();let mut m=DirectMeter::default();let source=Source::Wifi("one".into(),"hotspot".into());
        m.sample(source.clone(),100,50,Some((10,10)),t);
        assert_eq!(m.sample(source.clone(),1100,550,Some((610,210)),t+Duration::from_secs(1)),(Some(400.0),Some(300.0)));assert_eq!((m.received,m.sent),(400,300));
        assert_eq!(m.sample(source,1100,550,Some((610,210)),t+Duration::from_secs(2)),(Some(0.0),Some(0.0)));
        assert_eq!(m.sample(Source::Wifi("two".into(),"other".into()),9999,9999,Some((0,0)),t+Duration::from_secs(3)),(None,None));assert_eq!((m.received,m.sent),(0,0));
    }
    #[test]
    fn cumulative_not_last_interval_and_interface_switch_resets_baseline() {
        let t = Instant::now(); let mut m = Meter::default();
        m.sample("a", 100, 20, t);
        assert_eq!(m.sample("a", 160, 30, t + Duration::from_secs(2)), (30.0, 5.0));
        m.sample("a", 200, 45, t + Duration::from_secs(3));
        assert_eq!((m.received,m.sent), (100,25));
        assert_eq!(m.sample("b", 10000, 10000, t + Duration::from_secs(4)), (0.0,0.0));
        assert_eq!((m.received,m.sent), (100,25));
        m.sample("b", 0, 0, t + Duration::from_secs(5));
        assert_eq!((m.received,m.sent), (100,25));
    }
    #[test]fn history_uses_elapsed_seconds_and_does_not_repeat_a_stale_sample(){
        let t=Instant::now();let mut history=History::default();
        history.observe(t,Some(Source::Vpn(Some(t))),1,(Some(10.0),Some(1.0)));
        history.observe(t+Duration::from_secs(10),Some(Source::Vpn(Some(t))),1,(Some(10.0),Some(1.0)));
        assert_eq!(history.len(),11);assert_eq!(history[0],(Some(10.0),Some(1.0)));assert!(history[1..].iter().all(|point|*point==(None,None)));
        history.observe(t+Duration::from_millis(10900),Some(Source::Vpn(Some(t))),2,(Some(20.0),Some(2.0)));
        assert_eq!(history.len(),11);assert_eq!(history[10],(Some(20.0),Some(2.0)));
        history.observe(t+Duration::from_secs(11),Some(Source::Vpn(Some(t))),2,(Some(20.0),Some(2.0)));
        assert_eq!(history.len(),12);assert_eq!(history[11],(None,None));
    }
    #[test]fn history_coalesces_fast_updates_and_keeps_a_bounded_minute(){
        let t=Instant::now();let mut history=History::default();
        for revision in 0..10{history.observe(t+Duration::from_millis(revision*90),Some(Source::Vpn(Some(t))),revision,(Some(revision as f64),Some(0.0)));}
        assert_eq!(history.len(),1);assert_eq!(history[0].0,Some(9.0));
        history.observe(t+Duration::from_secs(10000),Some(Source::Vpn(Some(t))),10,(Some(100.0),None));
        assert_eq!(history.len(),60);assert!(history[..59].iter().all(|point|*point==(None,None)));assert_eq!(history[59].0,Some(100.0));assert!(history.points.capacity()<=60);
    }
    #[test]fn history_never_mixes_networks_sessions_or_scopes(){
        let t=Instant::now();let mut history=History::default();
        let sources=[Source::Wifi("same-guid".into(),"first-network".into()),Source::Wifi("same-guid".into(),"second-network".into()),Source::Wired(Some(t),"192.0.2.8".into()),Source::Wired(Some(t+Duration::from_secs(1)),"192.0.2.8".into()),Source::Vpn(Some(t)),Source::Vpn(Some(t+Duration::from_secs(1)))];
        for (index,source)in sources.into_iter().enumerate(){history.observe(t+Duration::from_secs(index as u64),Some(source),1,(Some(index as f64),None));assert_eq!(history.len(),1);assert_eq!(history[0].0,Some(index as f64));}
        history.observe(t+Duration::from_secs(10),None,0,(None,None));assert!(!history.is_empty());assert_eq!(history.last(),Some(&(None,None)));
    }
}
