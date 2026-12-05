//! 融合客户端视图快照。绘制和命中不枚举网卡、不访问网络或磁盘。
use crate::{gfx::Gfx, login::{palette, R}, text_edit::TextEdit};
use crate::event_log::Level;
use std::time::{Duration, Instant};

const UI: &str = "Segoe UI Variable Text";
pub(crate) const ICON: &str = "Segoe Fluent Icons";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Page { #[default] Campus, Vpn, Monitor, Logs }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Input { #[default] None, Username, Password, Code, Search }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Choice { Source, Level, Scope, ChartPeriod, ChartMetric, InternetAccess }
pub fn choice_labels(choice:Choice)->&'static [&'static str] {match choice {
    Choice::Source=>&["全部来源","有线","无线","VPN","应用"],
    Choice::Level=>&["全部级别","info","success","error","warning"],
    Choice::Scope=>&["WiFi","有线","VPN 隧道"],
    Choice::ChartPeriod=>&["近24小时 · 小时流量","近60秒 · 实时速度","近60分钟 · 分钟流量"],
    Choice::ChartMetric=>&["速度：峰值","速度：平均","速度：峰值 + 平均"],
    Choice::InternetAccess=>&["保持公网与校园内网","仅校园内网（整机隔离）"],
}}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Campus(crate::login::Hit),
    Navigate(Page), Settings, Logs, Username, Password, Code, Eye, Remember, Auto,
    Connect, SubmitCode, ResendCode, Cancel, Disconnect, Resource, Portal,
    CampusPath, InternetPath, InternetKeep, InternetOnly,
    LogSource, LogLevel, LogSearch, LogRow(usize), LogTable, LogCopy, LogExport, LogFolder, LogFollow,
    Scope, IncludeVpn, ChartPeriod, ChartMetric, ChartFlow, ChartDown, ChartUp, ChartPlot, Min, Max, Close,
    Choose(Choice,usize), CloseChoices,
}

#[derive(Clone, Debug, Default)]
pub enum VpnState {
    #[default] Offline,
    Connecting(String), WaitingCode { resend_at: Option<Instant>, delivery_reported: bool },
    Connected { address: String, proxy: String, pac: String, policy_limited: bool },
    Disconnecting, Failed { message: String, cleanup_pending: bool },
}
impl VpnState {
    pub fn active(&self)->bool { matches!(self,Self::Connected{..}|Self::WaitingCode{..}|Self::Connecting(_)|Self::Disconnecting|Self::Failed{cleanup_pending:true,..}) }
    pub fn connected(&self)->bool { matches!(self,Self::Connected{..}) }
    pub fn status(&self)->&str { match self {
        Self::Offline=>"未连接",Self::Connecting(stage)=>stage,Self::WaitingCode{..}=>"等待验证",
        Self::Connected{..}=>"已连接",Self::Disconnecting=>"正在断开",Self::Failed{message,..}=>message,
    }}
}

#[derive(Clone, Default)]
pub struct LineSnapshot { pub label:String, pub state:String, pub address:String, pub seconds:Option<u64>, pub online:bool }
#[derive(Clone, Default)]
pub struct PhysicalSnapshot { pub sample:crate::netstat::Sample, pub ssid:String, pub sample_id:u64 }

#[derive(Clone,Debug)]
pub struct VpnConnection {pub server:String,pub source:std::net::Ipv4Addr,pub network:String,pub preserve_proxy:bool}

pub struct FusionUi {
    pub page:Page, pub return_page:Page, pub focus:Input,
    pub page_scroll:[i32;4],pub page_drag:Option<i32>,
    pub tab_focus:Option<Action>,pub keyboard_focus:bool,
    pub username:String,pub password:String,pub code:String,pub search:String,
    pub username_edit:TextEdit,pub password_edit:TextEdit,pub code_edit:TextEdit,pub search_edit:TextEdit,
    pub pwd_shown:bool,pub caret_on:bool,pub remember:bool,pub auto:bool,pub internet_only_campus:bool,
    pub vpn:VpnState,pub vpn_sample_id:u64,pub connected_at:Option<Instant>,pub rx:Option<u64>,pub tx:Option<u64>,
    pub rx_bps:Option<f64>,pub tx_bps:Option<f64>,pub message:String,
    pub lines:[LineSnapshot;3],pub wifi:PhysicalSnapshot,pub wifi_meter:crate::traffic::Meter,
    pub campus_authenticated:bool,pub connection:Option<VpnConnection>,
    pub wifi_last_sample:u64,pub wifi_at:Option<Instant>,pub wifi_rx_bps:Option<f64>,pub wifi_tx_bps:Option<f64>,
    pub trend:crate::traffic::History,pub scope:usize,pub scope_user_selected:bool,
    pub hourly:crate::hourly::Ledger,pub chart:crate::hourly::ChartPrefs,pub hour_hover:Option<u64>,pub hour_pin:Option<u64>,pub chart_notice:String,pub history_error:String,
    pub log_source:usize,pub log_level:usize,pub log_selected:Option<u64>,pub log_follow:bool,
    pub log_revision:u64,pub log_scroll:usize,pub log_entries:Vec<LogLine>,pub log_drag:Option<i32>,
    pub log_detail_scroll:f32,pub log_notice:String,pub log_notice_error:bool,pub log_export_path:Option<std::path::PathBuf>,
    pub choices:Option<(Choice,usize)>,
    pub chrome_hover:Option<Action>,
    pub reconnect_secs:Option<u64>,pub vpn_remote_pending:bool,
    pub wired_traffic:(Option<f64>,Option<f64>,Option<u64>,Option<u64>),
    pub direct_meters:[crate::traffic::DirectMeter;2],pub direct_traffic:[(Option<f64>,Option<f64>,Option<u64>,Option<u64>);2],pub wired_direct_revision:u64,
    pub ethernet:PhysicalSnapshot,pub ethernet_meter:crate::traffic::Meter,pub ethernet_direct:crate::traffic::DirectMeter,pub ethernet_at:Option<Instant>,pub ethernet_traffic:(Option<f64>,Option<f64>,Option<u64>,Option<u64>),pub ethernet_raw:(Option<f64>,Option<f64>,Option<u64>,Option<u64>),
    pub environment:crate::campus_env::Snapshot,pub source_ipv4:String,pub source_ipv6:String,pub source_network:String,pub vpn_started:Option<Instant>,
}
#[derive(Clone,Default)]
pub struct LogLine { pub id:u64,pub time:String,pub source:String,pub level:Level,pub message:String }

impl Default for FusionUi { fn default()->Self {Self {
    page:Page::Campus,return_page:Page::Campus,focus:Input::None,tab_focus:None,keyboard_focus:false,
    page_scroll:[0;4],page_drag:None,
    username:String::new(),password:String::new(),code:String::new(),search:String::new(),
    username_edit:TextEdit::default(),password_edit:TextEdit::default(),code_edit:TextEdit::default(),search_edit:TextEdit::default(),
    pwd_shown:false,caret_on:true,remember:true,auto:false,internet_only_campus:false,vpn:VpnState::Offline,vpn_sample_id:0,connected_at:None,
    rx:None,tx:None,rx_bps:None,tx_bps:None,message:String::new(),lines:std::array::from_fn(|i|LineSnapshot{label:["有线 PPPoE","无线 Wi-Fi","学校 VPN"][i].into(),state:"未连接".into(),..LineSnapshot::default()}),
    wifi:PhysicalSnapshot::default(),wifi_meter:crate::traffic::Meter::default(),wifi_last_sample:0,wifi_at:None,
    wifi_rx_bps:None,wifi_tx_bps:None,campus_authenticated:false,connection:None,trend:crate::traffic::History::default(),scope:0,scope_user_selected:false,log_source:0,log_level:0,log_selected:None,
    hourly:crate::hourly::Ledger::default(),chart:crate::hourly::ChartPrefs::default(),hour_hover:None,hour_pin:None,chart_notice:String::new(),history_error:String::new(),
    log_follow:true,log_revision:0,log_scroll:0,log_entries:Vec::new(),log_drag:None,
    log_detail_scroll:0.0,log_notice:String::new(),log_notice_error:false,log_export_path:None,
    choices:None,
    chrome_hover:None,
    reconnect_secs:None,vpn_remote_pending:false,wired_traffic:(None,None,None,None),
    direct_meters:std::array::from_fn(|_|Default::default()),direct_traffic:[(None,None,None,None);2],wired_direct_revision:0,
    ethernet:Default::default(),ethernet_meter:Default::default(),ethernet_direct:Default::default(),ethernet_at:None,ethernet_traffic:(None,None,None,None),ethernet_raw:(None,None,None,None),environment:Default::default(),source_ipv4:String::new(),source_ipv6:String::new(),source_network:String::new(),vpn_started:None,
}}}
impl FusionUi {
    pub fn focus_action(&mut self,action:Action,keyboard:bool){
        self.end_drag();self.tab_focus=Some(action);self.keyboard_focus=keyboard;self.caret_on=true;
        self.focus=match action{Action::Username=>Input::Username,Action::Password=>Input::Password,Action::Code=>Input::Code,Action::LogSearch=>Input::Search,_=>Input::None};
    }
    pub fn input_visible(&self)->bool{match self.focus{
        Input::Username|Input::Password=>self.page==Page::Vpn&&!self.vpn.active(),
        Input::Code=>self.page==Page::Vpn&&matches!(self.vpn,VpnState::WaitingCode{..}),
        Input::Search=>self.page==Page::Logs,Input::None=>false,
    }}
    pub fn reconcile_focus(&mut self){
        if self.focus!=Input::None&&!self.input_visible(){self.end_drag();self.focus=Input::None;self.tab_focus=None;self.keyboard_focus=false;}
    }
    pub fn campus_path(&self)->&'static str{if self.vpn.connected()||self.environment.direct(){"已连接校园内网"}else{"当前未连接校园内网"}}
    pub fn internet_path(&self)->&'static str{if self.internet_only_campus{if self.vpn.connected(){"公网已阻断，仅保留校园 VPN 所需连接"}else{"连接后仅校园内网（需管理员权限）"}}else if !self.vpn.connected(){"当前系统网络"}else{match self.connection.as_ref().map(|c|c.preserve_proxy){Some(true)=>"沿用连接前的网络与代理规则",Some(false)=>"当前网络直连",None=>"连接出口待确认"}}}
    pub fn vpn_server(&self)->&str{self.connection.as_ref().map_or("—",|c|c.server.as_str())}
    pub fn vpn_network(&self)->&str{self.connection.as_ref().map_or("出口信息待确认",|c|c.network.as_str())}
    pub fn end_vpn_session(&mut self){self.connection=None;self.connected_at=None;self.rx=None;self.tx=None;self.rx_bps=None;self.tx_bps=None;if self.scope==2{self.trend.clear();}}
    pub fn vpn_short_status(&self)->&'static str{match self.vpn{
        VpnState::Connected{..}=>"已连接",VpnState::WaitingCode{..}=>"待验证",VpnState::Connecting(_)=>"连接中",
        VpnState::Disconnecting=>"断开中",VpnState::Failed{cleanup_pending:true,..}=>if self.vpn_remote_pending{"注销未确认"}else{"待清理"},
        _ if self.reconnect_secs.is_some()=>"待重连",VpnState::Failed{..}=>"连接失败",_=>"未连接",
    }}
    pub fn scoped_traffic(&self)->(Option<f64>,Option<f64>,Option<u64>,Option<u64>){
        if self.scope<2&&!self.chart.include_vpn{return self.direct_traffic[self.scope];}
        match self.scope{2=>(self.rx_bps,self.tx_bps,self.rx,self.tx),1=>self.wired_traffic,_=>(self.wifi_rx_bps,self.wifi_tx_bps,self.wifi_at.map(|_|self.wifi_meter.received),self.wifi_at.map(|_|self.wifi_meter.sent))}
    }
    pub fn footer_traffic(&self)->(Option<f64>,Option<f64>,Option<u64>,Option<u64>){
        let wifi=(self.wifi_rx_bps,self.wifi_tx_bps,self.wifi_at.map(|_|self.wifi_meter.received),self.wifi_at.map(|_|self.wifi_meter.sent));
        let wired=if self.ethernet_at.is_some(){self.ethernet_raw}else{self.wired_traffic};
        let rate=|a:Option<f64>,b:Option<f64>|if a.is_some()||b.is_some(){Some(a.unwrap_or(0.0)+b.unwrap_or(0.0))}else{None};
        let total=|a:Option<u64>,b:Option<u64>|if a.is_some()||b.is_some(){Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0)))}else{None};
        (rate(wifi.0,wired.0),rate(wifi.1,wired.1),total(wifi.2,wired.2),total(wifi.3,wired.3))
    }
    pub fn vpn_traffic_summary(&self)->String{if self.vpn.connected(){format!("下载 {}  ·  上传 {}  ·  本次 {} / {}",speed(self.rx_bps),speed(self.tx_bps),amount(self.rx),amount(self.tx))}else{"隧道未连接，暂无本次流量".into()}}
    pub fn action_enabled(&self,action:Action)->bool{match action{
        Action::SubmitCode=>self.code.len()==6,Action::ResendCode=>self.resend_secs()==0,
        Action::LogCopy=>self.log_selected.is_some_and(|id|self.log_entries.iter().any(|e|e.id==id)),
        Action::LogFolder=>self.log_export_path.is_some(),
        Action::CampusPath=>self.page==Page::Vpn&&self.vpn.connected(),
        Action::InternetPath|Action::InternetKeep|Action::InternetOnly=>self.page==Page::Vpn&&(self.vpn.connected()||!self.vpn.active()),
        Action::ChartFlow|Action::ChartMetric|Action::ChartPlot=>self.page==Page::Monitor&&self.chart.aggregated(),
        Action::IncludeVpn=>self.page==Page::Monitor&&self.scope<2,
        Action::Disconnect=>self.vpn.active(),_=>true,
    }}
    pub fn focus_order(&self)->Vec<Action>{
        use Action::*;
        let mut order=match self.page{
            Page::Logs=>vec![LogCopy,LogExport,LogSource,LogLevel,LogSearch,LogFollow,LogTable,LogFolder],
            Page::Monitor=>vec![Scope,IncludeVpn,ChartPeriod,ChartMetric,ChartPlot,ChartFlow,ChartDown,ChartUp,Resource,Portal,Disconnect],
            Page::Campus=>Vec::new(),
            Page::Vpn=>match &self.vpn{
                VpnState::WaitingCode{..}=>vec![Code,ResendCode,SubmitCode,Cancel],
                VpnState::Connected{..}=>vec![CampusPath,InternetKeep,InternetOnly,Resource,Portal,Disconnect],
                VpnState::Connecting(_)=>vec![Cancel],VpnState::Disconnecting=>Vec::new(),
                VpnState::Failed{cleanup_pending:true,..}=>vec![Disconnect],
                _=>{let mut v=vec![Username,Password,Eye,Remember,Auto,InternetKeep,InternetOnly,Connect];if self.reconnect_secs.is_some(){v.push(Cancel);}v},
            },
        };
        order.extend(nav_actions());
        order.retain(|action|self.action_enabled(*action));order
    }
    pub fn next_focus(&mut self,reverse:bool){
        let order=self.focus_order();if order.is_empty(){self.focus=Input::None;self.tab_focus=None;return;}
        let previous=self.tab_focus.or_else(||match self.focus{Input::Username=>Some(Action::Username),Input::Password=>Some(Action::Password),Input::Code=>Some(Action::Code),Input::Search=>Some(Action::LogSearch),_=>None});
        let next=match previous.and_then(|action|order.iter().position(|value|*value==action)){
            Some(index)=>if reverse{(index+order.len()-1)%order.len()}else{(index+1)%order.len()},None=>if reverse{order.len()-1}else{0},
        };self.focus_action(order[next],true);
    }
    pub fn select_log(&mut self,step:i32,visible:usize){
        let entries=self.filter_logs();if entries.is_empty(){self.log_selected=None;return;}
        let current=self.log_selected.and_then(|id|entries.iter().position(|entry|entry.id==id));
        let index=if step==i32::MIN{0}else if step==i32::MAX{entries.len()-1}else{current.map_or(if step<0{entries.len()-1}else{0},|index|(index as i64+step as i64).clamp(0,entries.len()as i64-1)as usize)};
        let count=entries.len();let id=entries[index].id;
        let start=log_start(count,visible,self.log_scroll);
        if index<start{self.log_scroll=count.saturating_sub(visible+index);}else if index>=start+visible{self.log_scroll=count-1-index;}
        self.log_selected=Some(id);self.log_follow=false;self.log_detail_scroll=0.0;
        if self.log_notice.starts_with("所选记录已超出最近"){self.log_notice.clear();}
    }
    pub fn replace_logs(&mut self,entries:Vec<LogLine>,visible:usize){
        let anchor=if self.log_follow{None}else{let rows=self.filter_logs();rows.get(log_start(rows.len(),visible,self.log_scroll)).map(|row|row.id)};
        self.log_entries=entries;
        let rows=self.filter_logs();let total=rows.len();
        self.log_scroll=if self.log_follow{0}else{anchor.and_then(|id|rows.iter().position(|row|row.id>=id)).map_or(total.saturating_sub(visible),|index|total.saturating_sub(visible+index))};
        if self.log_selected.is_some_and(|id|!self.log_entries.iter().any(|row|row.id==id)){
            self.log_selected=None;self.log_detail_scroll=0.0;
            self.log_notice="所选记录已超出最近 500 条，请重新选择；已导出的日志保留".into();self.log_notice_error=false;
        }
    }
    pub fn open_choices(&mut self,choice:Choice) {
        self.choices=if self.choices.is_some_and(|(current,_)|current==choice){None}else{
            Some((choice,match choice{Choice::Source=>self.log_source,Choice::Level=>self.log_level,Choice::Scope=>self.scope,Choice::ChartPeriod=>if self.chart.minutes{2}else{usize::from(!self.chart.hourly)},Choice::ChartMetric=>self.chart.metric.min(2)as usize,Choice::InternetAccess=>usize::from(self.internet_only_campus)}))
        };
        self.focus=Input::None;
        self.tab_focus=Some(match choice{Choice::Source=>Action::LogSource,Choice::Level=>Action::LogLevel,Choice::Scope=>Action::Scope,Choice::ChartPeriod=>Action::ChartPeriod,Choice::ChartMetric=>Action::ChartMetric,Choice::InternetAccess=>Action::InternetPath});
    }
    pub fn choose(&mut self,choice:Choice,index:usize) {
        if index>=choice_labels(choice).len(){return;}
        match choice {
            Choice::Source=>{self.log_source=index;self.log_scroll=0;},
            Choice::Level=>{self.log_level=index;self.log_scroll=0;},
            Choice::Scope=>{self.scope_user_selected=true;if self.scope!=index{self.scope=index;self.trend.clear();self.hour_hover=None;self.hour_pin=None;}},
            Choice::ChartPeriod=>{self.chart.hourly=index==0;self.chart.minutes=index==2;self.hour_hover=None;self.hour_pin=None;},
            Choice::ChartMetric=>self.chart.metric=index as u8,
            Choice::InternetAccess=>self.internet_only_campus=index==1,
        }
        self.choices=None;
    }
    pub fn insert_code(&mut self,piece:&str)->Result<(),&'static str> {
        let piece=piece.trim();
        if piece.is_empty()||!piece.bytes().all(|c|c.is_ascii_digit())||piece.len()>6 {
            return Err("请输入六位纯数字验证码，未修改原输入");
        }
        if piece.len()==6 {
            self.code_edit.select_all(&self.code);
        } else if piece.len()==1&&self.code.len()==6&&self.code_edit.selection().is_none()&&self.code_edit.caret<6 {
            self.code_edit.anchor=Some(self.code_edit.caret+1);
        }
        let selected=self.code_edit.selection().map_or(0,|(a,b)|b-a);
        if self.code.len()-selected+piece.len()>6{return Err("验证码最多六位，请选择要替换的数字");}
        self.code_edit.insert(&mut self.code,piece);self.caret_on=true;Ok(())
    }
    pub fn edit(&mut self, f:impl FnOnce(&mut TextEdit,&mut String)) {match self.focus {
        Input::Username=>f(&mut self.username_edit,&mut self.username),Input::Password=>f(&mut self.password_edit,&mut self.password),
        Input::Code=>f(&mut self.code_edit,&mut self.code),Input::Search=>f(&mut self.search_edit,&mut self.search),Input::None=>{},
    } self.caret_on=true;}
    pub fn input(&self)->Option<(&str,&TextEdit)> {Some(match self.focus {
        Input::Username=>(&self.username,&self.username_edit),Input::Password=>(&self.password,&self.password_edit),
        Input::Code=>(&self.code,&self.code_edit),Input::Search=>(&self.search,&self.search_edit),Input::None=>return None,
    })}
    pub fn display_text(&self)->String {match self.focus { Input::Password if !self.pwd_shown=>"●".repeat(self.password.chars().count()),_=>self.input().map(|v|v.0.to_string()).unwrap_or_default() }}
    pub fn end_drag(&mut self){self.username_edit.end_drag();self.password_edit.end_drag();self.code_edit.end_drag();self.search_edit.end_drag();self.page_drag=None;self.log_drag=None;}
    pub fn filter_logs(&self)->Vec<&LogLine>{let needle=self.search.to_lowercase();self.log_entries.iter().filter(|e|{
        let source=["全部","有线","无线","VPN","应用"][self.log_source.min(4)];
        let level=self.log_level.checked_sub(1).and_then(|i|Level::ALL.get(i));
        (self.log_source==0||e.source==source)&&level.map_or(true,|level|e.level==*level)&&
        (needle.is_empty()||format!("{} {} {} {}",e.time,e.message,e.source,e.level.label()).to_lowercase().contains(&needle))
    }).collect()}
    pub fn resend_secs(&self)->u64{match &self.vpn{VpnState::WaitingCode{resend_at:Some(at),..}=>at.saturating_duration_since(Instant::now()).as_secs(),_=>0}}
    pub fn set_code_wait(&mut self,seconds:u64,delivery_reported:bool){self.code.clear();self.code_edit=TextEdit::default();self.focus_action(Action::Code,true);self.vpn=VpnState::WaitingCode{resend_at:Some(Instant::now()+Duration::from_secs(seconds)),delivery_reported};}
}

#[derive(Clone)]
pub struct Layout {pub nav:[R;5],pub chrome:crate::login::ChromeLayout,pub card:R,pub username:R,pub password:R,pub code:R,pub remember:R,pub auto:R,pub primary:R,pub secondary:R,pub cancel:R,pub footer:R,pub search:R,pub table:R,pub detail:R,pub copy:R,pub export:R,pub source:R,pub level:R,pub follow:R,pub scope:R,pub monitor_route:R}
const MONITOR_NARROW_WIDTH: i32 = 720;
const MONITOR_ROUTE_HEIGHT: i32 = 34;
fn monitor_table_extra(w: i32) -> i32 {
    if w < MONITOR_NARROW_WIDTH { 42 } else { 0 }
}
fn monitor_route_height(w: i32) -> i32 {
    if w < MONITOR_NARROW_WIDTH { 40 } else { MONITOR_ROUTE_HEIGHT }
}
pub fn monitor_extra(w: i32) -> i32 {
    monitor_table_extra(w) + monitor_route_height(w) - MONITOR_ROUTE_HEIGHT
}
pub fn layout(w:i32,h:i32)->Layout {
    let left=24;let card=R{x:left,y:88,w:w-48,h:h-124};let x=card.x+24;let inner=card.w-48;
    let nav_gap = 8;
    let nav_available = (card.w - 4 * nav_gap).max(0);
    let nav = std::array::from_fn(|index| {
        let index = index as i32;
        let start = index * nav_available / 5;
        let end = (index + 1) * nav_available / 5;
        R { x: left + start + index * nav_gap, y: 42, w: end - start, h: 36 }
    });
    let monitor_route = R { x, y: 284 + monitor_table_extra(w), w: inner, h: monitor_route_height(w) };
    let scope_top = monitor_route.y + monitor_route.h + 10;
    let table=R{x:24,y:204,w:w-48,h:(h-370).max(64)};let detail=R{x:24,y:table.y+table.h+12,w:w-48,h:110};
    Layout{nav,chrome:crate::login::chrome_layout(w),
        card,username:R{x,y:192,w:inner,h:36},password:R{x,y:266,w:inner,h:36},code:R{x,y:220,w:inner,h:52},
        remember:R{x,y:314,w:20,h:20},auto:R{x:x+inner/2,y:314,w:20,h:20},
        primary:R{x,y:382,w:inner,h:40},secondary:R{x,y:320,w:inner,h:36},cancel:R{x,y:438,w:inner,h:40},
        footer:R{x:24,y:h-34,w:w-48,h:30},search:R{x:296,y:152,w:w-420,h:34},
        table,detail,
        copy:R{x:w-284,y:104,w:120,h:34},export:R{x:w-156,y:104,w:132,h:34},
        source:R{x:60,y:152,w:96,h:34},level:R{x:196,y:152,w:88,h:34},
        follow:R{x:w-116,y:152,w:92,h:34},scope:R{x:x+64,y:scope_top,w:128,h:30},monitor_route}
}
pub fn layout_for(w:i32,h:i32,ui:&FusionUi)->Layout{
    let mut l=layout(w,h);if ui.page==Page::Logs&&(!ui.log_notice.is_empty()||ui.log_export_path.is_some()){
        let shrink = 40.min((l.table.h - 64).max(0));
        l.table.h -= shrink;
        l.detail.y -= shrink;
        l.detail.h += shrink;
    }l
}
pub fn log_detail_body(l:&Layout)->R{R{x:l.detail.x+16,y:l.detail.y+42,w:l.detail.w-32,h:60}}
pub fn log_detail_body_for(l:&Layout,_ui:&FusionUi)->R{log_detail_body(l)}
pub fn log_visible(l:&Layout)->usize{((l.table.h-32)/30).max(1)as usize}
pub fn log_start(total:usize,visible:usize,scroll:usize)->usize{total.saturating_sub(visible).saturating_sub(scroll)}
pub fn log_bar(l:&Layout,ui:&FusionUi)->Option<(R,R)>{
    let total=ui.filter_logs().len();let visible=log_visible(l);if total<=visible||l.table.h<=38{return None;}
    let track=R{x:l.table.x+l.table.w-14,y:l.table.y+34,w:10,h:l.table.h-38};
    let height=(track.h*visible as i32/total as i32).max(24).min(track.h);
    let thumb=R{x:track.x,y:track.y+(track.h-height)*log_start(total,visible,ui.log_scroll)as i32/(total-visible)as i32,w:track.w,h:height};Some((track,thumb))
}
pub fn drag_log(l:&Layout,ui:&FusionUi,y:i32,grab:i32)->usize{
    log_bar(l,ui).map_or(0,|(track,thumb)|{let limit=ui.filter_logs().len().saturating_sub(log_visible(l));
        limit-(y-track.y-grab).clamp(0,track.h-thumb.h)as usize*limit/(track.h-thumb.h).max(1)as usize})
}
pub fn log_notice_rect(l:&Layout)->R{R{x:l.detail.x+16,y:l.detail.y+l.detail.h-40,w:l.detail.w-32,h:36}}
pub fn log_folder_rect(l:&Layout)->R{let r=log_notice_rect(l);R{x:r.x+r.w-30,w:28,..r}}
pub(crate) fn log_notice_label(g:&mut Gfx,l:&Layout,ui:&FusionUi)->String{
    let Some(path)=ui.log_export_path.as_ref().filter(|_|!ui.log_notice_error&&(ui.log_notice.is_empty()||ui.log_notice.starts_with("日志已导出")))else{return ui.log_notice.clone();};
    let value=path.to_string_lossy();let full=format!("已导出：{value}");let r=log_notice_rect(l);let width=(r.w-38).max(1)as f32;
    if g.wrapped_height(UI,&full,width,12.0)<=r.h as f32{return full;}
    // The display is a summary; the folder action always retains the exact saved path.
    let chars:Vec<char>=value.chars().collect();let filename=path.file_name().map_or(0,|s|s.to_string_lossy().chars().count());
    let(mut low,mut high,mut label)=(0,chars.len().saturating_sub(1),"已导出：…".to_string());
    while low<high{
        let keep=(low+high+1)/2;let tail=(keep*2/3).max(filename.min(keep));
        let candidate=format!("已导出：{}…{}",chars[..keep-tail].iter().collect::<String>(),chars[chars.len()-tail..].iter().collect::<String>());
        if g.wrapped_height(UI,&candidate,width,12.0)<=r.h as f32{low=keep;label=candidate;}else{high=keep-1;}
    }
    label
}
pub fn choice_rect(l:&Layout,choice:Choice)->R {
    let anchor=match choice{Choice::Source=>l.source,Choice::Level=>l.level,Choice::Scope=>l.scope,Choice::ChartPeriod=>crate::chart_view::geometry(l).period,Choice::ChartMetric=>crate::chart_view::geometry(l).metric,Choice::InternetAccess=>R{x:l.card.x+24,y:350,w:l.card.w-48,h:28}};
    R{x:anchor.x,y:anchor.y+anchor.h+4,w:anchor.w.max(224),h:choice_labels(choice).len()as i32*44}
}
pub fn visible_action_rect(view:crate::viewport::Viewport,ui:&FusionUi,action:Action)->Option<R>{
    let content=crate::viewport::content_action(ui.page,action);let l=layout_for(view.w,if content{view.canvas_h}else{view.h},ui);
    action_rect(&l,ui,action).map(|r|if content{view.project(r)}else{r})
}
pub fn visible_choice_rect(view:crate::viewport::Viewport,choice:Choice)->R{
    let mut r=view.project(choice_rect(&layout(view.w,view.canvas_h),choice));let body=if view.page==Page::Logs{R{x:0,y:88,w:view.w,h:view.h-148}}else{view.body()};
    r.x=r.x.clamp(12,(view.w-r.w-12).max(12));
    r.y=r.y.clamp(body.y+2,(body.y+body.h-r.h-2).max(body.y+2));r
}
pub fn hit_view(view:crate::viewport::Viewport,ui:&FusionUi,x:i32,y:i32)->Option<Action>{
    if let Some((choice,_))=ui.choices{let r=visible_choice_rect(view,choice);return Some(if r.has(x,y){Action::Choose(choice,((y-r.y)/44)as usize)}else{Action::CloseChoices});}
    let fixed=hit(&layout_for(view.w,view.h,ui),ui,x,y).filter(|action|!crate::viewport::content_action(ui.page,*action));
    fixed.or_else(||if view.body().has(x,y){hit(&layout_for(view.w,view.canvas_h,ui),ui,x,view.canvas_y(y)).filter(|action|crate::viewport::content_action(ui.page,*action))}else{None})
}
pub fn code_cell(r:R,index:usize)->R {
    let width=((r.w-40)/6).min(64);let total=width*6+40;
    R{x:r.x+(r.w-total)/2+index.min(5)as i32*(width+8),y:r.y,w:width,h:r.h}
}
pub fn code_index(r:R,x:f32)->usize {
    let first=code_cell(r,0);let last=code_cell(r,5);
    if x>=(last.x+last.w)as f32{return 6;}
    (((x-first.x as f32)/(first.w+8)as f32).floor().max(0.0)as usize).min(5)
}
pub fn code_caret_x(r:R,index:usize)->f32 {
    let cell=code_cell(r,index);cell.x as f32+cell.w as f32/2.0+if index>=6{8.0}else{-8.0}
}
pub fn input_rect(l:&Layout,input:Input)->Option<R>{match input{Input::Username=>Some(l.username),Input::Password=>Some(R{w:l.password.w-36,..l.password}),Input::Code=>Some(l.code),Input::Search=>Some(l.search),_=>None}}
pub fn action_rect(l:&Layout,ui:&FusionUi,action:Action)->Option<R>{Some(match action{
    Action::Navigate(page)=>l.nav[match page{Page::Campus=>0,Page::Vpn=>1,Page::Monitor=>2,Page::Logs=>3}],
    Action::Settings=>l.nav[4],Action::Logs=>l.nav[3],
    Action::Username=>l.username,Action::Password=>R{w:l.password.w-36,..l.password},Action::Code=>l.code,
    Action::Eye=>R{x:l.password.x+l.password.w-36,w:36,..l.password},
    Action::Remember=>R{w:160,h:24,..l.remember},Action::Auto=>R{w:160,h:24,..l.auto},
    Action::Connect=>R{y:l.primary.y+6,..l.primary},Action::SubmitCode=>l.primary,Action::ResendCode=>R{x:l.code.x+l.code.w-164,y:184,w:164,h:32},Action::Cancel=>if ui.reconnect_secs.is_some()&&!ui.vpn.active(){R{y:l.cancel.y-4,..l.cancel}}else{l.cancel},
    Action::Disconnect=>if ui.page==Page::Monitor{R{x:l.card.x+l.card.w-180,y:l.card.y+l.card.h-48,w:156,h:32}}else if ui.vpn.connected(){R{y:l.card.y+l.card.h-88,..l.primary}}else{l.primary},
    Action::Resource=>R{x:l.card.x+24,y:if ui.page==Page::Monitor{l.card.y+l.card.h-48}else{424},w:132,h:32},
    Action::Portal=>R{x:l.card.x+if ui.page==Page::Monitor{168}else{184},y:if ui.page==Page::Monitor{l.card.y+l.card.h-48}else{424},w:if ui.page==Page::Monitor{(l.card.w-360).min(172)}else{200},h:32},
    Action::CampusPath|Action::InternetPath=>{if ui.page!=Page::Vpn{return None;}if action==Action::InternetPath&&!ui.vpn.active(){R{x:l.card.x+24,y:350,w:l.card.w-48,h:28}}else{if !ui.vpn.connected(){return None;}R{x:l.card.x+24,y:if action==Action::CampusPath{300}else{344},w:l.card.w-48,h:44}}},
    Action::InternetKeep|Action::InternetOnly=>{let base=internet_selector(l,ui);let half=(base.w-8)/2;R{x:base.x+if action==Action::InternetOnly{half+8}else{0},w:if action==Action::InternetOnly{base.w-half-8}else{half},..base}},
    Action::Scope=>l.scope,
    Action::IncludeVpn=>R{x:l.scope.x+l.scope.w+10,y:l.scope.y,w:96,h:l.scope.h},
    Action::ChartPeriod|Action::ChartMetric|Action::ChartFlow|Action::ChartDown|Action::ChartUp|Action::ChartPlot=>crate::chart_view::geometry(l).action_rect(action)?,
    Action::LogSource=>l.source,Action::LogLevel=>l.level,Action::LogSearch=>l.search,Action::LogTable=>l.table,
    Action::LogCopy=>l.copy,Action::LogExport=>l.export,Action::LogFollow=>l.follow,Action::LogFolder if ui.log_export_path.is_some()=>log_folder_rect(l),_=>return None,
})}
pub fn hit(l:&Layout,ui:&FusionUi,x:i32,y:i32)->Option<Action>{
    if y<32{return None;}
    if let Some((choice,_))=ui.choices {
        let r=choice_rect(l,choice);
        return Some(if r.has(x,y){Action::Choose(choice,((y-r.y)/44)as usize)}else{Action::CloseChoices});
    }
    if let Some(index)=l.nav.iter().position(|r|r.has(x,y)){return Some(nav_actions()[index]);}
    if ui.page==Page::Logs {
        for(r,a)in[(l.copy,Action::LogCopy),(l.export,Action::LogExport),(l.source,Action::LogSource),(l.level,Action::LogLevel),(l.search,Action::LogSearch),(l.follow,Action::LogFollow)]{if r.has(x,y){return Some(a);}}
        if ui.log_export_path.is_some()&&log_folder_rect(l).has(x,y){return Some(Action::LogFolder);}
        if l.table.has(x,y)&&y>=l.table.y+32&&x<l.table.x+l.table.w-16{
            let index=((y-l.table.y-32)/30)as usize;let visible=log_visible(l);let count=ui.filter_logs().len();
            if index<visible&&log_start(count,visible,ui.log_scroll)+index<count{return Some(Action::LogRow(index));}
        }
        return None;
    }
    if ui.page==Page::Campus{return None;}
    if ui.page==Page::Monitor{
        for action in [Action::Scope,Action::IncludeVpn,Action::ChartPeriod,Action::ChartMetric,Action::ChartFlow,Action::ChartDown,Action::ChartUp,Action::ChartPlot,Action::Resource,Action::Portal,Action::Disconnect]{if action_rect(l,ui,action).is_some_and(|r|r.has(x,y)){return Some(action);}}
        return None;
    }
    if ui.vpn.connected(){return [Action::InternetKeep,Action::InternetOnly,Action::CampusPath,Action::Resource,Action::Portal,Action::Disconnect].into_iter().find(|action|action_rect(l,ui,*action).is_some_and(|r|r.has(x,y)));}
    if matches!(ui.vpn,VpnState::Failed{cleanup_pending:true,..}){return l.primary.has(x,y).then_some(Action::Disconnect);}
    if matches!(ui.vpn,VpnState::Connecting(_)|VpnState::Disconnecting){return (matches!(ui.vpn,VpnState::Connecting(_))&&l.cancel.has(x,y)).then_some(Action::Cancel);}
    if matches!(ui.vpn,VpnState::WaitingCode{..}){
        if l.code.has(x,y){return Some(Action::Code);}if l.primary.has(x,y){return Some(Action::SubmitCode);}if action_rect(l,ui,Action::ResendCode).is_some_and(|r|r.has(x,y)){return Some(Action::ResendCode);}if l.cancel.has(x,y){return Some(Action::Cancel);}return None;
    }
    if ui.reconnect_secs.is_some()&&action_rect(l,ui,Action::Cancel).is_some_and(|r|r.has(x,y)){return Some(Action::Cancel);}
    for action in [Action::InternetKeep,Action::InternetOnly]{if action_rect(l,ui,action).is_some_and(|r|r.has(x,y)){return Some(action);}}
    for(r,a)in[(l.username,Action::Username),(l.password,Action::Password),(action_rect(l,ui,Action::Connect).unwrap(),Action::Connect)]{if r.has(x,y){if a==Action::Password&&x>r.x+r.w-36{return Some(Action::Eye);}return Some(a);}}
    if (R{x:l.remember.x,y:l.remember.y,w:160,h:24}).has(x,y){return Some(Action::Remember);}
    if (R{x:l.auto.x,y:l.auto.y,w:160,h:24}).has(x,y){return Some(Action::Auto);}
    None
}

pub fn text(g:&mut Gfx,s:&str,r:R,size:f32,bold:bool,color:u32){g.text(UI,s,r.x as f32,r.y as f32,r.w.max(0)as f32,r.h as f32,size,if bold{600}else{400},color,1.0,false);}
pub fn button(g:&mut Gfx,s:&str,r:R,primary:bool,dark:bool,enabled:bool){let c=crate::render_surface::control_palette(g,dark);let col=if !enabled{c.field_edge}else if primary{c.accent}else{c.card};g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,col,1.0);g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,if primary{col}else{c.field_edge},1.0,1.0);g.text(UI,s,r.x as f32,r.y as f32,r.w as f32,r.h as f32,14.0,if primary{600}else{400},if primary&&enabled{0xffffff}else{c.text1},1.0,true);}
pub fn compact_button(g:&mut Gfx,s:&str,r:R,dark:bool,enabled:bool){let c=crate::render_surface::control_palette(g,dark);g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.card,1.0);g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.field_edge,1.0,1.0);g.text(UI,s,r.x as f32,r.y as f32,r.w as f32,r.h as f32,12.0,400,if enabled{c.text1}else{c.text3},1.0,true);}
fn input(g:&mut Gfx,r:R,value:&str,editor:&TextEdit,focused:bool,placeholder:&str,dark:bool,caret:bool){input_reserved(g,r,value,editor,focused,placeholder,dark,caret,0);}
fn input_reserved(g:&mut Gfx,r:R,value:&str,editor:&TextEdit,focused:bool,placeholder:&str,dark:bool,caret:bool,reserved:i32){let c=crate::render_surface::control_palette(g,dark);g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.field_bg,1.0);g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,if focused{c.accent}else{c.field_edge},1.0,1.0);let prefix:String=value.chars().take(editor.caret).collect();let cx=g.measure(UI,&prefix,14.0,400);let full=g.measure(UI,value,14.0,400);let vw=(r.w-26-reserved).max(4)as f32;let scroll=crate::text_edit::visible_scroll(editor.scroll_x,cx,full,vw);g.push_clip((r.x+12)as f32,(r.y+2)as f32,vw,(r.h-4)as f32);if focused{if let Some((a,b))=editor.selection(){let before:String=value.chars().take(a).collect();let selected:String=value.chars().skip(a).take(b-a).collect();let sx=r.x as f32+12.0+g.measure(UI,&before,14.0,400)-scroll;let sw=g.measure(UI,&selected,14.0,400);g.fill_rect(sx,(r.y+5)as f32,sw,(r.h-10)as f32,0xd5d5d5,0.6);}}g.text(UI,if value.is_empty(){placeholder}else{value},r.x as f32+12.0-scroll,r.y as f32,vw+scroll,r.h as f32,14.0,400,if value.is_empty(){c.text3}else{c.text1},1.0,false);if focused&&caret{g.fill_rect(r.x as f32+12.0+cx-scroll,(r.y+7)as f32,1.2,(r.h-14)as f32,c.text1,1.0);}g.pop_clip();}
fn check(g:&mut Gfx,r:R,s:&str,on:bool,dark:bool,ink:u32){let c=palette(dark);g.fill_round(r.x as f32,r.y as f32,20.0,20.0,4.0,if on{c.accent}else{c.card},1.0);g.stroke_round(r.x as f32,r.y as f32,20.0,20.0,4.0,c.field_edge,1.0,1.0);if on{g.text_face(ICON,"\u{E73E}",r.x as f32,r.y as f32,20.0,20.0,11.0,400,0xffffff,1.0,true);}text(g,s,R{x:r.x+32,y:r.y-2,w:180,h:24},14.0,false,ink);}
pub fn nav_actions()->[Action;5]{[Action::Navigate(Page::Campus),Action::Navigate(Page::Vpn),Action::Navigate(Page::Monitor),Action::Logs,Action::Settings]}
pub fn navigation(g:&mut Gfx,l:&Layout,page:Page,dark:bool){navigation_settings(g,l,page,false,dark);}
pub fn navigation_settings(g:&mut Gfx,l:&Layout,page:Page,settings:bool,dark:bool){
    let c=palette(dark);
    for(i,r)in l.nav.iter().enumerate(){
        let selected=if settings{i==4}else{i==match page{Page::Campus=>0,Page::Vpn=>1,Page::Monitor=>2,Page::Logs=>3}};
        let ink=g.wallpaper_text().unwrap_or(if selected{c.accent}else{c.text1});
        g.text(UI,["校园网","校外 VPN","连接监控","连接日志","高级设置"][i],r.x as f32,r.y as f32,r.w as f32,r.h as f32,14.0,if selected{600}else{400},ink,1.0,true);
        if selected {
            let indicator_width = r.w.min(112) as f32;
            let x = r.x as f32 + (r.w as f32 - indicator_width) / 2.0;
            g.fill_rect(x, (r.y + r.h - 2) as f32, indicator_width, 2.0, c.accent, 1.0);
        }
    }
}
pub(crate) struct FooterRow{pub statuses:[Option<R>;3],pub labels:[String;3],pub traffic:[(R,String);2]}
pub(crate) fn footer_row(g:&mut Gfx,r:R,ui:&FusionUi)->FooterRow{
    let values=ui.footer_traffic();let traffic=[format!("下载：{}  {}",speed(values.0),amount(values.2)),format!("上传：{}  {}",speed(values.1),amount(values.3))];
    let mut labels=[format!("有线 {}",if ui.lines[0].online{if ui.lines[0].state=="校园网已认证"{"已认证"}else if ui.lines[0].state=="校园内网可直达"{"校园直达"}else{"已连接"}}else{"未连接"}),format!("Wi-Fi {}",if ui.wifi.ssid.is_empty(){"未连接"}else{"已连接"}),format!("VPN {}",ui.vpn_short_status())];
    let measure=|g:&mut Gfx,s:&str|g.measure(UI,s,11.0,400).ceil()as i32+2;
    let traffic_width=traffic.each_ref().map(|s|measure(g,s));let mut widths=labels.each_ref().map(|s|measure(g,s)+16);
    let show_vpn=widths.iter().sum::<i32>()+traffic_width.iter().sum::<i32>()+48<=r.w;
    let count=if show_vpn{3}else{2};
    if widths[..count].iter().sum::<i32>()+traffic_width.iter().sum::<i32>()+(count as i32+1)*12>r.w{labels[0]="有线".into();labels[1]="Wi-Fi".into();widths=labels.each_ref().map(|s|measure(g,s)+16);}
    let mut x=r.x;let statuses=std::array::from_fn(|i|if i<count{let rect=R{x,y:r.y,w:widths[i],h:r.h};x+=rect.w+12;Some(rect)}else{None});
    let available=(r.x+r.w-x-12).max(0);let down=traffic_width[0].min((available-traffic_width[1]).max(available/2));let up=traffic_width[1].min((available-down).max(0));
    let traffic=[(R{x:r.x+r.w-up-down-12,y:r.y,w:down,h:r.h},traffic[0].clone()),(R{x:r.x+r.w-up,y:r.y,w:up,h:r.h},traffic[1].clone())];
    FooterRow{statuses,labels,traffic}
}
pub fn footer(g:&mut Gfx,l:&Layout,ui:&FusionUi,dark:bool){let c=palette(dark);let ink=g.wallpaper_text().unwrap_or(c.text2);let row=footer_row(g,l.footer,ui);
    for(i,r)in row.statuses.into_iter().enumerate(){if let Some(r)=r{let online=[ui.lines[0].online,!ui.wifi.ssid.is_empty(),ui.vpn.connected()][i];let color=if online{c.ok}else if i==2&&matches!(ui.vpn,VpnState::Failed{..}){c.danger}else{c.text3};g.fill_round((r.x+2)as f32,(r.y+(r.h-8)/2)as f32,8.0,8.0,4.0,color,1.0);text(g,&row.labels[i],R{x:r.x+16,w:r.w-16,..r},11.0,false,ink);}}
    for(r,label)in row.traffic{text(g,&label,r,11.0,false,ink);}
}

pub fn paint(g:&mut Gfx,hwnd:windows_sys::Win32::Foundation::HWND,ui:&FusionUi,cfg:&crate::cfg::Config,dark:bool,scale:f32){let mut rc=windows_sys::Win32::Foundation::RECT::default();unsafe{windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd,&mut rc)};let(w,h)=((rc.right as f32/scale).round()as i32,(rc.bottom as f32/scale).round()as i32);paint_size(g,w,h,ui,cfg,dark);}
pub fn paint_size(g:&mut Gfx,w:i32,h:i32,ui:&FusionUi,cfg:&crate::cfg::Config,dark:bool){
    let l=layout(w,h);
    let view=crate::viewport::Viewport::new(w,h,ui.page,ui.page_scroll[crate::viewport::index(ui.page)]);
    let canvas=layout_for(w,view.canvas_h,ui);
    let appearance=&cfg.appearance;
    if ui.page==Page::Logs{
        crate::render_surface::background_regions(g,w as f32,h as f32,&log_material_regions(&canvas),appearance,dark);
    }else{
        crate::render_surface::background(g,w as f32,h as f32,l.card,appearance,dark);
    }
    let c=crate::render_surface::text_palette(g,dark);
    let cap_hover = match ui.chrome_hover {
        Some(Action::Min) => Some(0),
        Some(Action::Max) => Some(1),
        Some(Action::Close) => Some(2),
        _ => None,
    };
    crate::render_surface::paint_chrome(g,&l.chrome,&cfg.app.title,cap_hover,dark);
    navigation(g,&l,ui.page,dark);
    if ui.page==Page::Logs{paint_log_surfaces(g,&canvas,&cfg.appearance,dark);paint_logs_header(g,&l,ui,dark);}else{
        crate::render_surface::card(g,l.card,&cfg.appearance,dark);
    }
    if view.limit()>0{let body=view.body();let top=if ui.page==Page::Logs{body.y}else{body.y+1};let bh=if ui.page==Page::Logs{body.h}else{(body.h-2).max(0)};g.push_clip(body.x as f32,top as f32,body.w as f32,bh as f32);g.translate_y(-view.scroll as f32);}
    let count=match ui.page{Page::Vpn=>{paint_vpn(g,&canvas,ui,cfg,dark);0},Page::Monitor=>{paint_monitor(g,&canvas,ui,appearance,dark);0},Page::Logs=>paint_logs_body(g,&canvas,ui,appearance,dark),_=>0};
    if view.limit()>0{g.translate_y(0.0);g.pop_clip();}
    if ui.page==Page::Logs{paint_logs_footer(g,&l,ui,dark,count);}else{footer(g,&l,ui,dark);}
    paint_focus(g,view,ui,dark);paint_scrollbar(g,view,dark);paint_choices(g,view,ui,dark);
}
fn paint_focus(g:&mut Gfx,view:crate::viewport::Viewport,ui:&FusionUi,dark:bool){
    if !ui.keyboard_focus||ui.focus!=Input::None{return;}
    if let Some(action)=ui.tab_focus.filter(|action|ui.focus_order().contains(action)){
        if let Some(r)=visible_action_rect(view,ui,action){let body=view.body();let clipped=crate::viewport::content_action(ui.page,action)&&view.limit()>0;if clipped{g.push_clip(body.x as f32,body.y as f32,body.w as f32,body.h as f32);}g.stroke_round((r.x-2)as f32,(r.y-2)as f32,(r.w+4)as f32,(r.h+4)as f32,4.0,palette(dark).accent,1.0,1.0);if clipped{g.pop_clip();}}
    }
}
pub fn paint_scrollbar(g:&Gfx,view:crate::viewport::Viewport,dark:bool){if let Some((track,thumb))=view.bar(){let c=palette(dark);g.fill_round((track.x+3)as f32,track.y as f32,4.0,track.h as f32,2.0,c.text3,0.1);g.fill_round((thumb.x+3)as f32,thumb.y as f32,4.0,thumb.h as f32,2.0,c.text3,0.65);}}
fn paint_choices(g:&mut Gfx,view:crate::viewport::Viewport,ui:&FusionUi,dark:bool) {
    let Some((choice,active))=ui.choices else{return};let c=palette(dark);let r=visible_choice_rect(view,choice);
    g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.card,1.0);
    g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.field_edge,1.0,1.0);
    for (index,label) in choice_labels(choice).iter().enumerate() {
        let row=R{x:r.x+4,y:r.y+index as i32*44,w:r.w-8,h:44};
        if index==active{g.fill_round(row.x as f32,(row.y+3)as f32,row.w as f32,38.0,3.0,c.accent,0.13);}
        text(g,label,R{x:row.x+12,y:row.y,w:row.w-24,h:44},15.0,index==active,c.text1);
    }
}
fn paint_code(g:&mut Gfx,l:&Layout,ui:&FusionUi,dark:bool) {
    let c=crate::render_surface::control_palette(g,dark);let focused=ui.focus==Input::Code;
    for index in 0..6 {
        let r=code_cell(l.code,index);let selected=ui.code_edit.selection().is_some_and(|(a,b)|index>=a&&index<b);
        g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.field_bg,1.0);
        if focused&&selected{g.fill_round((r.x+2)as f32,(r.y+2)as f32,(r.w-4)as f32,(r.h-4)as f32,3.0,c.accent,0.15);}
        g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,if focused&&ui.code_edit.caret.min(5)==index{c.accent}else{c.field_edge},1.0,1.0);
        let value=ui.code.chars().nth(index).map(|c|c.to_string()).unwrap_or_default();
        g.text(UI,&value,r.x as f32,r.y as f32,r.w as f32,r.h as f32,22.0,600,c.text1,1.0,true);
    }
    if focused&&ui.caret_on&&ui.code_edit.selection().is_none(){g.fill_rect(code_caret_x(l.code,ui.code_edit.caret),(l.code.y+14)as f32,1.2,(l.code.h-28)as f32,c.text1,1.0);}
}
fn internet_selector(l:&Layout,ui:&FusionUi)->R{R{x:l.card.x+24,y:if ui.vpn.connected(){354}else{342},w:l.card.w-48,h:36}}
fn paint_internet_selector(g:&mut Gfx,l:&Layout,ui:&FusionUi,dark:bool){
    let c=crate::render_surface::control_palette(g,dark);
    for(action,label,on)in[(Action::InternetKeep,"保持公网访问",!ui.internet_only_campus),(Action::InternetOnly,"仅校园内网",ui.internet_only_campus)]{
        let r=action_rect(l,ui,action).unwrap();g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.field_bg,1.0);
        if on{g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,c.accent,0.12);}
        g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,4.0,if on{c.accent}else{c.field_edge},1.0,1.0);
        g.text(UI,label,r.x as f32,r.y as f32,r.w as f32,r.h as f32,14.0,if on{600}else{400},if on{c.accent}else{c.text1},1.0,true);
    }
}
fn paint_vpn(g:&mut Gfx,l:&Layout,ui:&FusionUi,cfg:&crate::cfg::Config,dark:bool){let c=crate::render_surface::panel_text_palette(g,&cfg.appearance,dark);let x=l.card.x+24;let iw=l.card.w-48;let heading_y=crate::login::PAGE_HEADING_Y;
    let details_y=if ui.reconnect_secs.is_some(){482}else{442};
    if let VpnState::Failed{message,cleanup_pending:true}=&ui.vpn{
        text(g,if ui.vpn_remote_pending{"VPN 已断开，学校注销未确认"}else{"VPN 网络待清理"},R{x,y:heading_y,w:iw,h:36},22.0,true,c.text1);
        g.wrapped_text(UI,message,x as f32,168.0,iw as f32,120.0,15.0,c.danger,0.0);
        button(g,if ui.vpn_remote_pending{"重试学校注销"}else{"重试断开并恢复网络"},l.primary,true,dark,true);return;
    }
    if matches!(ui.vpn,VpnState::Connecting(_)|VpnState::Disconnecting){
        text(g,if matches!(ui.vpn,VpnState::Disconnecting){"正在断开 VPN"}else{"正在连接学校 VPN"},R{x,y:heading_y,w:iw,h:36},22.0,true,c.text1);
        text(g,match &ui.vpn{VpnState::Connecting(stage)=>stage,_=>ui.vpn.status()},R{x,y:152,w:iw,h:32},15.0,false,c.text2);
        let value=|text:&str|if text.is_empty(){"—".to_string()}else{text.to_string()};
        for(i,(key,val))in[("连接出口",value(&ui.source_network)),("本机 IPv4",value(&ui.source_ipv4)),("本机 IPv6",value(&ui.source_ipv6)),("VPN 服务器",ui.connection.as_ref().map_or_else(||cfg.vpn.server.clone(),|c|c.server.clone())),("已经过",duration(ui.vpn_started.map(|at|at.elapsed().as_secs())))].into_iter().enumerate(){let y=204+i as i32*32;text(g,key,R{x,y,w:104,h:26},13.0,false,c.text2);text(g,&val,R{x:x+112,y,w:iw-112,h:26},13.0,false,c.text1);}
        text(g,"连接完成后，校园资源经 VPN，互联网沿用当前出口",R{x,y:384,w:iw,h:28},12.0,false,c.text3);
        if matches!(ui.vpn,VpnState::Connecting(_)){button(g,"取消连接",l.cancel,false,dark,true);}return;
    }
    if let VpnState::Connected{address,policy_limited,..}=&ui.vpn{
        let status=if *policy_limited{crate::draw::rgb(202,138,4)}else{crate::draw::rgb(16,156,73)};
        g.fill_round(x as f32,124.0,14.0,14.0,7.0,status,1.0);
        text(g,if *policy_limited{"校园内网已连接（部分资源）"}else{"校园内网已连接"},R{x:x+30,y:heading_y,w:iw-30,h:36},22.0,true,c.text1);
        text(g,&format!("连接出口：{}",ui.vpn_network()),R{x:x+30,y:151,w:iw-30,h:26},14.0,false,c.text2);
        for(i,(key,val))in[("服务器",ui.vpn_server().to_owned()),("连接时长",duration(ui.connected_at.map(|at|at.elapsed().as_secs()))),("隧道地址",address.clone())].iter().enumerate(){let y=188+i as i32*34;text(g,key,R{x,y,w:116,h:28},14.0,false,c.text2);text(g,val,R{x:x+124,y,w:iw-124,h:28},14.0,false,c.text1);}
        g.line(x as f32,294.0,(x+iw)as f32,294.0,c.card_edge,1.0);
        for(action,label,value,icon)in[(Action::CampusPath,"校园资源",ui.campus_path(),"\u{E80F}")]{
            let r=action_rect(l,ui,action).unwrap();
            g.text_face(ICON,icon,(r.x+2)as f32,(r.y+10)as f32,24.0,24.0,19.0,400,c.text1,1.0,true);
            text(g,label,R{x:r.x+40,y:r.y,w:112,h:r.h},15.0,false,c.text1);
            let width=g.measure(UI,value,13.0,400).ceil().min((r.w-190)as f32)as i32;
            text(g,value,R{x:r.x+r.w-30-width,y:r.y,w:width,h:r.h},13.0,false,c.text2);
            g.text_face(ICON,"\u{E76C}",(r.x+r.w-20)as f32,r.y as f32,20.0,r.h as f32,12.0,400,c.text3,1.0,true);
            g.line(r.x as f32,(r.y+r.h)as f32,(r.x+r.w)as f32,(r.y+r.h)as f32,c.card_edge,1.0);
        }
        paint_internet_selector(g,l,ui,dark);
        text(g,ui.internet_path(),R{x,y:396,w:iw,h:24},12.0,false,c.text2);
        text(g,"▤  教务系统",action_rect(l,ui,Action::Resource).unwrap(),14.0,true,c.accent);text(g,"↗  数字资源导航",action_rect(l,ui,Action::Portal).unwrap(),14.0,true,c.accent);
        button(g,"断开 VPN",action_rect(l,ui,Action::Disconnect).unwrap(),false,dark,true);
    }else if let VpnState::WaitingCode{delivery_reported,..}=&ui.vpn{
        text(g,"完成学校身份验证",R{x,y:heading_y,w:iw,h:38},22.0,true,c.text1);text(g,if *delivery_reported{"验证码已发送至南昌航空大学服务号"}else{"学校未确认投递，请查收服务号；未收到可稍后重发"},R{x,y:heading_y+46,w:iw,h:30},14.0,false,c.text2);text(g,"验证码",R{x,y:heading_y+80,w:iw,h:24},13.0,false,c.text2);
        paint_code(g,l,ui,dark);
        text(g,"请保留验证码前导零；验证码仅用于本次连接",R{x,y:278,w:iw,h:26},12.0,false,c.text3);let seconds=ui.resend_secs();compact_button(g,&if seconds>0{format!("重新发送（{seconds} 秒）")}else{"重新发送".into()},action_rect(l,ui,Action::ResendCode).unwrap(),dark,seconds==0);button(g,"验证并连接",l.primary,true,dark,ui.code.len()==6);button(g,"取消连接",l.cancel,false,dark,true);
    }else{
        text(g,"连接校园内网",R{x,y:heading_y,w:iw,h:36},22.0,true,c.text1);
        text(g,if ui.internet_only_campus{"在校外访问校园资源，连接后阻断整机公网"}else{"在校外访问校园资源，同时保留当前互联网连接"},R{x,y:heading_y+36,w:iw,h:28},13.0,false,c.text2);
        text(g,"VPN 登录账号",R{x,y:heading_y+58,w:iw,h:22},12.0,false,c.text2);
        input(g,l.username,&ui.username,&ui.username_edit,ui.focus==Input::Username,"学号@stu.nchu.edu.cn / 工号@nchu.edu.cn",dark,ui.caret_on);
        text(g,"统一身份认证密码",R{x,y:heading_y+140,w:iw,h:22},12.0,false,c.text2);
        let masked=if ui.pwd_shown{ui.password.clone()}else{"●".repeat(ui.password.chars().count())};
        input_reserved(g,l.password,&masked,&ui.password_edit,ui.focus==Input::Password,"请输入密码",dark,ui.caret_on,36);
        g.text_face(ICON,if ui.pwd_shown{"\u{E7B3}"}else{"\u{ED1A}"},(l.password.x+l.password.w-32)as f32,l.password.y as f32,28.0,l.password.h as f32,14.0,400,palette(dark).text3,1.0,true);
        check(g,l.remember,"记住密码",ui.remember,dark,c.text1);
        check(g,l.auto,"自动连接",ui.auto,dark,c.text1);
        button(g,if matches!(ui.vpn,VpnState::Connecting(_)){"正在连接…"}else{"连接 VPN"},action_rect(l,ui,Action::Connect).unwrap(),true,dark,!matches!(ui.vpn,VpnState::Connecting(_)|VpnState::Disconnecting));
        if let Some(seconds)=ui.reconnect_secs{button(g,&format!("取消自动重连（{seconds} 秒）"),action_rect(l,ui,Action::Cancel).unwrap(),false,dark,true);}
        text(g,&format!("服务器：{}",cfg.vpn.server),R{x,y:details_y,w:iw,h:22},12.0,false,c.text3);
    }
    let show_message=!matches!(ui.vpn,VpnState::Connecting(_)|VpnState::Disconnecting|VpnState::WaitingCode{..});
    let mode_unsaved=ui.internet_only_campus!=cfg.vpn.internet_only_campus;
    let message=if mode_unsaved&&!ui.vpn.active(){"已选中，保存失败。恢复目录写入后点击该选项重试"}else{&ui.message};
    let show_normal_message=ui.reconnect_secs.is_none()&&!ui.environment.should_wait_for_vpn()&&(ui.vpn.active()||!ui.environment.direct());
    if !ui.vpn.active()&&!(show_message&&mode_unsaved){
        paint_internet_selector(g,l,ui,dark);
        let ipv4=if ui.source_ipv4.is_empty(){"—"}else{&ui.source_ipv4};let ipv6=if ui.source_ipv6.is_empty(){"—"}else{&ui.source_ipv6};
        text(g,&format!("本机 IPv4  {ipv4}"),R{x,y:details_y+24,w:iw,h:22},12.0,false,c.text2);
        text(g,&format!("本机 IPv6  {ipv6}"),R{x,y:details_y+48,w:iw,h:22},12.0,false,c.text2);
        if ui.environment.direct(){text(g,"当前在校园网环境，可直接访问校园资源，无需 VPN",R{x,y:details_y+72,w:iw,h:24},13.0,true,c.ok);}
        else if ui.environment.should_wait_for_vpn(){text(g,"正在确认当前网络是否可直达校园资源…",R{x,y:details_y+72,w:iw,h:24},13.0,false,c.text2);}
    } else if !ui.vpn.active() {
        paint_internet_selector(g,l,ui,dark);
    }
    if show_message&&(mode_unsaved||show_normal_message)&&!message.is_empty(){
        let color=if mode_unsaved||matches!(ui.vpn,VpnState::Failed{..}){c.danger}else{c.text2};
        let msg_y=if ui.vpn.connected(){l.card.y+l.card.h-40}else if mode_unsaved{details_y+24}else{details_y+98};
        let msg_h=(l.card.y+l.card.h-msg_y-6).max(20);
        g.wrapped_text(UI,message,x as f32,msg_y as f32,iw as f32,msg_h as f32,12.0,color,0.0);
    }
}
pub fn duration(seconds:Option<u64>)->String{seconds.map(|s|format!("{:02}:{:02}:{:02}",s/3600,(s/60)%60,s%60)).unwrap_or_else(||"—".into())}
pub fn amount(value:Option<u64>)->String{value.map(|n|{if n>=1024u64.pow(4){format!("{:.2} TB",n as f64/1024f64.powi(4))}else if n>=1024*1024*1024{format!("{:.2} GB",n as f64/1073741824.0)}else if n>=1024*1024{format!("{:.1} MB",n as f64/1048576.0)}else{format!("{:.1} KB",n as f64/1024.0)}}).unwrap_or_else(||"—".into())}
pub fn speed(value:Option<f64>)->String{value.map(|n|if n>=1048576.0{format!("{:.2} MB/s",n/1048576.0)}else{format!("{:.1} KB/s",n/1024.0)}).unwrap_or_else(||"—".into())}
fn monitor_route_value_rect(r:R,label_width:i32)->R{
    let value_x=r.x+10+label_width+10;
    R{x:value_x,y:r.y,w:(r.x+r.w-10-value_x).max(1),h:r.h}
}
fn monitor_route_cells(row: R) -> [R; 2] {
    let left_width = row.w / 2;
    [R { w: left_width, ..row }, R { x: row.x + left_width, w: row.w - left_width, ..row }]
}
fn monitor_route_cell(g:&mut Gfx,r:R,label:&str,value:&str,c:&crate::login::Palette){
    let label_x=r.x+10;let label_w=g.measure(UI,label,12.0,400).ceil()as i32;
    text(g,label,R{x:label_x,y:r.y,w:label_w,h:r.h},12.0,false,c.text2);
    let value_rect=monitor_route_value_rect(r,label_w);
    let height=g.wrapped_height(UI,value,value_rect.w as f32,12.0).min(value_rect.h as f32);
    g.wrapped_text(UI,value,value_rect.x as f32,r.y as f32+(r.h as f32-height)/2.0,value_rect.w as f32,height,12.0,c.text1,0.0);
}
fn paint_monitor(g:&mut Gfx,l:&Layout,ui:&FusionUi,appearance:&crate::cfg::Appearance,dark:bool){
    let theme=crate::render_surface::control_palette(g,dark);
    let c=crate::render_surface::panel_text_palette(g,appearance,dark);let x=l.card.x+24;let iw=l.card.w-48;let table_extra=monitor_table_extra(l.card.w+48);let row_height=if table_extra>0{44}else{30};
    let success=crate::draw::rgb(if dark{93}else{16},if dark{204}else{124},if dark{143}else{73});
    text(g,"连接监控",R{x,y:crate::login::PAGE_HEADING_Y,w:iw,h:40},23.0,true,c.text1);
    let widths=if table_extra>0{[126,iw-322,116,80]}else{[iw*20/100,iw*38/100,iw*25/100,iw*17/100]};
    g.fill_round(x as f32,156.0,iw as f32,30.0,3.0,c.field_bg,1.0);
    g.stroke_round(x as f32,156.0,iw as f32,(120+table_extra)as f32,4.0,theme.card_edge,1.0,1.0);
    for(row,labels)in std::iter::once(["连接".into(),"状态".into(),"地址".into(),"在线时长".into()]).chain(ui.lines.iter().map(|line|[line.label.clone(),line.state.clone(),if line.address.is_empty(){"—".into()}else{line.address.clone()},duration(line.seconds)])).enumerate(){
        let y=if row==0{156}else{186+(row as i32-1)*row_height};let height=if row==0{30}else{row_height};let mut xx=x;
        if row>0{let color=if ui.lines[row-1].online{success}else{theme.text3};g.fill_round((x+10)as f32,(y+(height-10)/2)as f32,10.0,10.0,5.0,color,1.0);}
        for(i,label)in labels.iter().enumerate(){let pad=if row>0&&i==0{28}else{8};let r=R{x:xx+pad,y,w:widths[i]-pad-4,h:height};
            if table_extra>0&&row>0&&i==1{let actual=g.wrapped_height(UI,label,r.w as f32,13.0).min((r.h-6)as f32);g.wrapped_text(UI,label,r.x as f32,r.y as f32+(r.h as f32-actual)/2.0,r.w as f32,actual,13.0,c.text1,0.0);}else{text(g,label,r,if row==0{12.0}else{13.0},row==0,if row==0{theme.text1}else{c.text1});}xx+=widths[i];}
        if row<3{g.line(x as f32,(y+height)as f32,(x+iw)as f32,(y+height)as f32,c.card_edge,1.0);}
    }
    let route = l.monitor_route;
    let [internet, campus] = monitor_route_cells(route);
    g.stroke_round(route.x as f32,route.y as f32,route.w as f32,route.h as f32,4.0,theme.card_edge,1.0,1.0);
    monitor_route_cell(g,internet,"互联网出口",ui.internet_path(),&c);
    monitor_route_cell(g,campus,"校园资源",ui.campus_path(),&c);
    g.line(campus.x as f32,(route.y+1)as f32,campus.x as f32,(route.y+route.h-1)as f32,theme.card_edge,1.0);
    text(g,"统计范围",R{x,y:l.scope.y,w:60,h:l.scope.h},12.0,true,c.text1);
    compact_button(g,choice_labels(Choice::Scope)[ui.scope.min(2)],l.scope,dark,true);
    let toggle=action_rect(l,ui,Action::IncludeVpn).unwrap();let enabled=ui.scope<2;
    let color=if enabled{c.text1}else{theme.text3};let box_y=toggle.y+7;
    g.stroke_round(toggle.x as f32,box_y as f32,16.0,16.0,3.0,if ui.chart.include_vpn&&enabled{c.accent}else{theme.field_edge},1.0,1.0);
    if ui.chart.include_vpn&&enabled{g.text_face(ICON,"\u{E73E}",toggle.x as f32,box_y as f32,16.0,16.0,10.0,600,c.accent,1.0,true);}
    text(g,"统计VPN",R{x:toggle.x+24,w:toggle.w-24,..toggle},12.0,false,color);
    let sampled=match ui.scope{1=>ui.lines[0].seconds,2=>ui.connected_at.map(|at|at.elapsed().as_secs()),_=>ui.wifi_at.map(|at|at.elapsed().as_secs())};
    text(g,&format!("已采样 {}",duration(sampled)),R{x:toggle.x+toggle.w+10,y:l.scope.y,w:x+iw-toggle.x-toggle.w-10,h:l.scope.h},11.0,false,c.text3);
    let (rx,tx,total_rx,total_tx)=ui.scoped_traffic();
    let stats_y = l.scope.y + l.scope.h + 8;
    for(i,(key,value))in[("下载速度",speed(Some(rx.unwrap_or(0.0)))),("上传速度",speed(Some(tx.unwrap_or(0.0)))),("本次下载",amount(Some(total_rx.unwrap_or(0)))),("本次上传",amount(Some(total_tx.unwrap_or(0))))].iter().enumerate(){let xx=x+i as i32*iw/4;text(g,key,R{x:xx,y:stats_y,w:iw/4,h:22},12.0,false,c.text2);text(g,value,R{x:xx,y:stats_y+22,w:iw/4,h:28},18.0,true,c.text1);}
    let minutes=ui.chart.minutes;let stamp=if ui.chart.aggregated(){crate::chart_view::selected(ui)}else{ui.hourly.now_hour};
    let bucket=ui.hourly.display_bucket(ui.scope,stamp,minutes,ui.chart.include_vpn);
    for channel in 0..2{let xx=x+channel*iw/4;let peak=bucket.as_ref().and_then(|b|if channel==0{b.peak_rx}else{b.peak_tx});let mean=bucket.as_ref().and_then(|b|b.mean(channel==1));
        text(g,&format!("峰值 {}",speed(Some(peak.unwrap_or(0.0)))),R{x:xx,y:stats_y+50,w:iw/4,h:18},12.0,false,c.text2);
        text(g,&format!("平均 {}",speed(Some(mean.unwrap_or(0.0)))),R{x:xx,y:stats_y+68,w:iw/4,h:18},12.0,false,c.text2);
        let xx=x+(channel+2)*iw/4;
        text(g,&amount(Some(bucket.as_ref().map_or(0,|b|if channel==0{b.received}else{b.sent}))),R{x:xx,y:stats_y+50,w:iw/4,h:18},12.0,false,c.text2);
    }
    crate::chart_view::paint(g,l,ui,dark,&c);
    for(action,label)in[(Action::Resource,"教务系统"),(Action::Portal,"数字资源导航")]{text(g,label,action_rect(l,ui,action).unwrap(),14.0,true,c.accent);}
    button(g,"断开 VPN",action_rect(l,ui,Action::Disconnect).unwrap(),false,dark,ui.vpn.active());
}
/// Text remains the primary level indicator; color and tint are supplemental.
/// Keep every level surface the same width so the column reads as one aligned control.
const LEVEL_BADGE_WIDTH: f32 = 72.0;
fn level_badge_width(r:R)->f32 { LEVEL_BADGE_WIDTH.min((r.w as f32-8.0).max(0.0)) }
fn level_badge_colors(level:Level,dark:bool)->(u32,u32,u32) {
    use crate::draw::rgb;
    let (ink,fill,edge)=match (dark,level) {
        (false,Level::Info)=>((85,90,100),(255,255,255),(215,219,225)),
        (false,Level::Success)=>((8,116,73),(239,247,243),(166,203,185)),
        (false,Level::Error)=>((185,32,22),(255,244,242),(234,175,168)),
        (false,Level::Warning)=>((137,89,0),(255,248,234),(221,194,142)),
        (true,Level::Info)=>((216,221,228),(47,51,58),(94,101,112)),
        (true,Level::Success)=>((183,235,209),(36,60,48),(76,119,98)),
        (true,Level::Error)=>((255,198,190),(74,44,43),(146,92,86)),
        (true,Level::Warning)=>((246,215,153),(67,57,35),(138,118,77)),
    };
    (rgb(ink.0,ink.1,ink.2),rgb(fill.0,fill.1,fill.2),rgb(edge.0,edge.1,edge.2))
}
fn paint_level_badge(g:&mut Gfx,level:Level,r:R,dark:bool) {
    let (ink,fill,edge)=level_badge_colors(level,dark);
    let width=level_badge_width(r);
    let x=r.x as f32+(r.w as f32-width)/2.0;let y=r.y as f32+(r.h as f32-22.0)/2.0;
    g.fill_round(x,y,width,22.0,11.0,fill,1.0);
    g.stroke_round(x,y,width,22.0,11.0,edge,1.0,1.0);
    g.text(UI,level.label(),x,y,width,22.0,12.0,if level==Level::Info{400}else{600},ink,1.0,true);
}
fn log_material_regions(l:&Layout)->[R;2]{[l.table,l.detail]}
fn paint_log_surfaces(g:&Gfx,l:&Layout,appearance:&crate::cfg::Appearance,dark:bool){
    for r in log_material_regions(l){crate::render_surface::card(g,r,appearance,dark);}
}
fn paint_logs_header(g:&mut Gfx,l:&Layout,ui:&FusionUi,dark:bool) {
    let c=crate::render_surface::text_palette(g,dark);
    text(g,"连接日志",R{x:24,y:crate::login::PAGE_HEADING_Y,w:(l.copy.x-36).min(260),h:38},23.0,true,c.text1);
    button(g,"复制所选",l.copy,false,dark,ui.log_selected.is_some());button(g,"导出脱敏日志",l.export,true,dark,true);
}
fn paint_logs_body(g:&mut Gfx,l:&Layout,ui:&FusionUi,appearance:&crate::cfg::Appearance,dark:bool)->usize {
    let c=palette(dark);
    let shell=crate::render_surface::text_palette(g,dark);
    let ink=crate::render_surface::panel_text_palette(g,appearance,dark);
    text(g,"来源",R{x:24,y:152,w:36,h:34},13.0,false,shell.text1);button(g,["全部来源","有线","无线","VPN","应用"][ui.log_source.min(4)],l.source,false,dark,true);
    text(g,"级别",R{x:164,y:152,w:32,h:34},13.0,false,shell.text1);button(g,Level::filter_label(ui.log_level),l.level,false,dark,true);
    input(g,l.search,&ui.search,&ui.search_edit,ui.focus==Input::Search,"搜索日志",dark,ui.caret_on);
    button(g,if ui.log_follow{"暂停跟随"}else{"继续跟随"},l.follow,false,dark,true);
    g.fill_rect(l.table.x as f32,l.table.y as f32,l.table.w as f32,32.0,c.field_bg,1.0);
    let widths=if l.table.w<752{[96,72,100,l.table.w-284]}else{[130,90,100,l.table.w-336]};let labels=["时间","来源","级别","信息"];let mut xx=l.table.x;
    for (i,label) in labels.iter().enumerate(){if i==2{g.text(UI,label,xx as f32,l.table.y as f32,widths[i]as f32,32.0,12.0,600,c.text2,1.0,true);}else{text(g,label,R{x:xx+12,y:l.table.y,w:widths[i]-18,h:32},12.0,true,c.text2);}xx+=widths[i];}
    let entries=ui.filter_logs();let count=log_visible(l);let start=log_start(entries.len(),count,ui.log_scroll);
    for (i,entry) in entries.iter().skip(start).take(count).enumerate() {
        let y=l.table.y+32+i as i32*30;
        if ui.log_selected==Some(entry.id){g.fill_rect(l.table.x as f32,y as f32,(l.table.w-16)as f32,30.0,c.accent,0.13);}
        let mut xx=l.table.x;
        for (col,s) in [entry.time.as_str(),entry.source.as_str(),entry.level.label(),entry.message.as_str()].iter().enumerate() {
            g.push_clip(xx as f32,y as f32,widths[col]as f32,30.0);
            let r=R{x:xx+12,y,w:widths[col]-18,h:30};
            if col==2{paint_level_badge(g,entry.level,R{x:xx,y,w:widths[col],h:30},dark);}else{text(g,s,r,12.0,false,ink.text1);}
            g.pop_clip();xx+=widths[col];
        }
        g.line(l.table.x as f32,(y+30)as f32,(l.table.x+l.table.w)as f32,(y+30)as f32,c.card_edge,1.0);
    }
    if let Some((track,thumb))=log_bar(l,ui){g.fill_round(track.x as f32,track.y as f32,track.w as f32,track.h as f32,5.0,c.field_bg,1.0);g.fill_round(thumb.x as f32,thumb.y as f32,thumb.w as f32,thumb.h as f32,5.0,c.text3,0.65);}
    text(g,"日志详情",R{x:l.detail.x+16,y:l.detail.y+6,w:88,h:28},16.0,true,ink.text1);
    if let Some(entry)=ui.log_entries.iter().find(|e|Some(e.id)==ui.log_selected) {
        text(g,&format!("{} · {} · {}",entry.source,entry.time,entry.level.label()),R{x:l.detail.x+116,y:l.detail.y+9,w:l.detail.w-132,h:24},12.0,false,ink.text3);
        let body=log_detail_body_for(l,ui);
        let height=g.log_text(&entry.message,body.x as f32,body.y as f32,body.w as f32,body.h as f32,ink.text1,ui.log_detail_scroll);
        if height>body.h as f32{let track=R{x:l.detail.x+l.detail.w-9,y:body.y,w:4,h:body.h};let thumb=(track.h as f32*track.h as f32/height).max(16.0).min(track.h as f32);let offset=(track.h as f32-thumb)*ui.log_detail_scroll.clamp(0.0,height-body.h as f32)/(height-body.h as f32);g.fill_round(track.x as f32,track.y as f32+offset,4.0,thumb,2.0,c.text3,0.5);}
    }else{text(g,"选择一条日志查看详情",R{x:l.detail.x+16,y:l.detail.y+38,w:l.detail.w-32,h:36},13.0,false,ink.text3);}
    if !ui.log_notice.is_empty()||ui.log_export_path.is_some(){let status=log_notice_rect(l);let label=log_notice_label(g,l,ui);g.wrapped_text(UI,&label,status.x as f32,status.y as f32,(status.w-if ui.log_export_path.is_some(){38}else{0})as f32,status.h as f32,12.0,if ui.log_notice_error{c.danger}else{shell.text2},0.0);if ui.log_export_path.is_some(){let r=log_folder_rect(l);g.text(ICON,"\u{e8b7}",r.x as f32,r.y as f32,r.w as f32,r.h as f32,17.0,400,c.accent,1.0,true);}}
    entries.len()
}
fn paint_logs_footer(g:&mut Gfx,l:&Layout,ui:&FusionUi,dark:bool,_entry_count:usize){footer(g,l,ui,dark);}

#[cfg(test)]mod tests {
    use super::*;
    fn session_logs(first:u64,last:u64)->Vec<LogLine>{(first..=last).map(|id|LogLine{id,source:if id%2==0{"VPN"}else{"应用"}.into(),message:format!("synthetic record {id}"),..Default::default()}).collect()}
    #[test]fn paused_log_history_keeps_its_records_when_new_rows_arrive_or_old_rows_expire(){
        let mut ui=FusionUi::default();ui.log_entries=session_logs(1,500);ui.log_follow=false;ui.log_scroll=200;
        let shown=|ui:&FusionUi|{let rows=ui.filter_logs();rows[log_start(rows.len(),6,ui.log_scroll)].id};
        let anchor=shown(&ui);ui.replace_logs(session_logs(2,501),6);assert_eq!(shown(&ui),anchor);
        ui.log_scroll=usize::MAX;ui.log_selected=Some(2);ui.replace_logs(session_logs(20,519),6);
        assert_eq!(shown(&ui),20);assert_eq!(ui.log_scroll,494);assert_eq!(ui.log_selected,None);
        ui.log_source=3;ui.log_scroll=100;let anchor=shown(&ui);ui.replace_logs(session_logs(21,520),6);assert_eq!(shown(&ui),anchor);
        ui.log_follow=true;ui.replace_logs(session_logs(22,521),6);assert_eq!(ui.log_scroll,0);assert_eq!(shown(&ui),510);
    }
    #[test]fn log_scrollbar_reaches_all_five_hundred_records_without_moving_the_page(){
        let mut ui=FusionUi::default();ui.page=Page::Logs;ui.log_entries=session_logs(1,500);
        for width in [560,640,840,960]{let l=layout(width,760);let visible=log_visible(&l);let(track,thumb)=log_bar(&l,&ui).unwrap();
            assert_eq!(drag_log(&l,&ui,track.y-100,0),500-visible);
            assert_eq!(drag_log(&l,&ui,track.y+track.h+100,thumb.h),0);
            ui.select_log(i32::MIN,visible);assert_eq!(ui.log_selected,Some(1));assert_eq!(log_start(500,visible,ui.log_scroll),0);
            ui.select_log(i32::MAX,visible);assert_eq!(ui.log_selected,Some(500));assert_eq!(ui.log_scroll,0);assert_eq!(ui.page_scroll,[0;4]);
        }
    }
    #[test]fn log_hit_testing_excludes_table_header_empty_rows_and_trailing_space(){
        let l=layout(960,760);let mut ui=FusionUi::default();ui.page=Page::Logs;ui.log_entries=session_logs(1,500);
        let x=l.table.x+40;let last=l.table.y+32+log_visible(&l)as i32*30;
        assert!(last<l.table.y+l.table.h,"fixture must include leftover table space");
        assert_eq!(hit(&l,&ui,x,l.table.y+12),None);
        assert_eq!(hit(&l,&ui,x,last+1),None);
        ui.log_entries=session_logs(1,1);assert_eq!(hit(&l,&ui,x,l.table.y+33),Some(Action::LogRow(0)));
        assert_eq!(hit(&l,&ui,x,l.table.y+63),None);
        ui.log_entries.clear();assert_eq!(hit(&l,&ui,x,l.table.y+33),None);
    }
    #[test]
    fn top_navigation_evenly_distributes_five_reachable_pages() {
        for width in [560, 640, 840, 960, 1033, 1291] {
            let l = layout(width, 840);
            assert_eq!(l.nav[0].x, 24);
            assert_eq!(l.nav[4].x + l.nav[4].w, width - 24);
            let base_width = (width - 48 - 4 * 8) / 5;
            assert!(l.nav.iter().all(|r| (base_width..=base_width+1).contains(&r.w)));
            assert!(l.nav.windows(2).all(|r| r[0].x + r[0].w + 8 == r[1].x));
            for page in [Page::Campus, Page::Vpn, Page::Monitor, Page::Logs] {
                let ui = FusionUi { page, ..Default::default() };
                for (rect, action) in l.nav.iter().zip(nav_actions()) {
                    assert_eq!(hit(&l,&ui,rect.x+rect.w/2,rect.y+rect.h/2),Some(action));
                }
                assert!(hit(&l,&ui,l.footer.x+20,l.footer.y+10).is_none());
            }
        }
    }
    #[test]fn footer_totals_sum_physical_links_without_repeating_inner_vpn_or_pppoe(){
        let mut ui=FusionUi::default();ui.wifi_at=Some(Instant::now());ui.wifi_meter.received=100;ui.wifi_meter.sent=20;ui.wifi_rx_bps=Some(10.0);ui.wifi_tx_bps=Some(2.0);
        ui.ethernet_at=Some(Instant::now());ui.ethernet_raw=(Some(30.0),Some(3.0),Some(300),Some(30));ui.wired_traffic=(Some(999.0),Some(999.0),Some(999),Some(999));ui.rx=Some(50000);ui.tx=Some(50000);
        assert_eq!(ui.footer_traffic(),(Some(40.0),Some(5.0),Some(400),Some(50)));assert_eq!(amount(Some(1024u64.pow(4))),"1.00 TB");
    }
    #[test]fn initial_monitor_rows_always_identify_all_three_connections(){
        let ui=FusionUi::default();
        assert_eq!(ui.lines.iter().map(|line|line.label.as_str()).collect::<Vec<_>>(),["有线 PPPoE","无线 Wi-Fi","学校 VPN"]);
        assert!(ui.lines.iter().all(|line|!line.state.is_empty()&&!line.online&&line.address.is_empty()&&line.seconds.is_none()));
    }
    fn connection(preserve_proxy:bool)->VpnConnection{VpnConnection{server:"active.synthetic.example".into(),source:"192.0.2.9".parse().unwrap(),network:"selected network".into(),preserve_proxy}}
    #[test]fn unknown_connection_metadata_does_not_use_next_preferences(){
        let mut ui=FusionUi::default();ui.page=Page::Vpn;ui.vpn=VpnState::Connected{address:"10.0.0.2".into(),proxy:String::new(),pac:String::new(),policy_limited:false};
        assert_eq!(ui.vpn_server(),"—");assert_eq!(ui.internet_path(),"连接出口待确认");
        ui.connection=Some(connection(true));assert_eq!(ui.vpn_server(),"active.synthetic.example");assert_eq!(ui.vpn_network(),"selected network");assert!(ui.internet_path().contains("代理"));
    }
    #[test]fn ending_a_vpn_session_clears_its_metadata_and_measurements(){
        let mut ui=FusionUi::default();ui.connection=Some(connection(true));ui.connected_at=Some(Instant::now());ui.rx=Some(100);ui.tx=Some(20);ui.rx_bps=Some(10.0);ui.tx_bps=Some(2.0);ui.scope=2;ui.trend=vec![(Some(10.0),Some(2.0))].into();
        ui.end_vpn_session();assert!(ui.connection.is_none()&&ui.connected_at.is_none()&&ui.rx.is_none()&&ui.tx.is_none()&&ui.rx_bps.is_none()&&ui.tx_bps.is_none()&&ui.trend.is_empty());
        ui.scope=0;ui.trend=vec![(Some(20.0),Some(4.0))].into();ui.end_vpn_session();assert_eq!(ui.trend.len(),1);
    }
    #[test]fn connected_route_actions_share_visible_nonoverlapping_geometry(){
        let mut ui=FusionUi::default();ui.page=Page::Vpn;
        assert!(!ui.action_enabled(Action::CampusPath)&&action_rect(&layout(640,620),&ui,Action::CampusPath).is_none());
        ui.vpn=VpnState::Connected{address:String::new(),proxy:String::new(),pac:String::new(),policy_limited:false};
        ui.page=Page::Monitor;assert!(!ui.action_enabled(Action::CampusPath));ui.page=Page::Vpn;
        let actions=[Action::CampusPath,Action::InternetKeep,Action::InternetOnly,Action::Resource,Action::Portal,Action::Disconnect];
        for(w,h)in[(640,620),(840,820)]{let l=layout(w,h);let mut rectangles=Vec::new();
            for action in actions{let r=action_rect(&l,&ui,action).unwrap();assert!(ui.focus_order().contains(&action));assert_eq!(hit(&l,&ui,r.x+r.w/2,r.y+r.h/2),Some(action));assert!(r.x>=l.card.x&&r.y>=l.card.y&&r.x+r.w<=l.card.x+l.card.w&&r.y+r.h<=l.card.y+l.card.h);rectangles.push(r);}
            for(i,a)in rectangles.iter().enumerate(){for b in rectangles.iter().skip(i+1){assert!(a.x+a.w<=b.x||b.x+b.w<=a.x||a.y+a.h<=b.y||b.y+b.h<=a.y);}}
        }
    }
    #[test]fn footer_keeps_pending_failure_and_retry_states_distinct(){
        let mut ui=FusionUi::default();assert_eq!(ui.vpn_short_status(),"未连接");
        ui.vpn=VpnState::Connecting("stage".into());assert_eq!(ui.vpn_short_status(),"连接中");
        ui.vpn=VpnState::Disconnecting;assert_eq!(ui.vpn_short_status(),"断开中");
        ui.vpn=VpnState::Failed{message:"error".into(),cleanup_pending:true};ui.reconnect_secs=Some(5);assert_eq!(ui.vpn_short_status(),"待清理");
        ui.vpn=VpnState::Failed{message:"error".into(),cleanup_pending:false};assert_eq!(ui.vpn_short_status(),"待重连");ui.reconnect_secs=None;assert_eq!(ui.vpn_short_status(),"连接失败");
    }
    #[test]fn monitor_focus_never_enters_a_hidden_input(){let mut ui=FusionUi::default();ui.page=Page::Monitor;for _ in 0..30{ui.next_focus(false);assert_eq!(ui.focus,Input::None);assert!(ui.tab_focus.is_some());}ui.page=Page::Vpn;ui.focus_action(Action::Password,true);ui.vpn=VpnState::Connecting("test".into());ui.reconcile_focus();assert_eq!(ui.focus,Input::None);}
    #[test]fn keyboard_order_wraps_and_skips_unavailable_actions(){let mut ui=FusionUi::default();ui.page=Page::Vpn;ui.next_focus(false);assert_eq!(ui.tab_focus,Some(Action::Username));ui.next_focus(true);assert_eq!(ui.tab_focus,Some(Action::Settings));ui.set_code_wait(60,true);let order=ui.focus_order();assert!(!order.contains(&Action::Username)&&!order.contains(&Action::Password));assert!(!order.contains(&Action::SubmitCode)&&!order.contains(&Action::ResendCode));ui.insert_code("001234").unwrap();assert!(ui.focus_order().contains(&Action::SubmitCode));}
    #[test]fn keyboard_log_selection_keeps_the_selected_identity_visible(){let mut ui=FusionUi::default();ui.page=Page::Logs;ui.log_entries=(1..=20).map(|id|LogLine{id,..Default::default()}).collect();ui.select_log(1,5);assert_eq!(ui.log_selected,Some(1));assert_eq!(ui.log_scroll,15);ui.select_log(i32::MAX,5);assert_eq!(ui.log_selected,Some(20));assert_eq!(ui.log_scroll,0);assert!(!ui.log_follow);ui.log_level=1;ui.select_log(-1,5);assert!(ui.log_selected.is_some());}
    #[test]fn every_keyboard_control_uses_a_visible_pointer_target(){
        let mut ui=FusionUi::default();ui.log_entries=session_logs(1,20);for page in [Page::Vpn,Page::Monitor,Page::Logs]{ui.page=page;let l=layout(960,crate::viewport::content_height(page,960).max(820));for action in ui.focus_order(){let r=action_rect(&l,&ui,action).unwrap();let hit=hit(&l,&ui,r.x+r.w/2,r.y+r.h/2);assert!(if action==Action::LogTable{matches!(hit,Some(Action::LogRow(_)))}else{hit==Some(action)},"{page:?} {action:?}: {hit:?}");}}
    }
    #[test]fn physical_connection_and_authentication_do_not_replace_intranet_reachability(){
        let mut ui=FusionUi::default();ui.wifi.ssid="synthetic hotspot".into();ui.lines[1].online=true;assert_eq!(ui.campus_path(),"当前未连接校园内网");
        ui.campus_authenticated=true;assert_eq!(ui.campus_path(),"当前未连接校园内网");
        ui.environment=crate::campus_env::Snapshot{status:crate::connectivity::Status::Reachable,source:Some("192.0.2.2".parse().unwrap()),checked:Some(Instant::now()),..Default::default()};assert_eq!(ui.campus_path(),"已连接校园内网");
        ui.environment=Default::default();ui.vpn=VpnState::Connected{address:"10.0.0.2".into(),proxy:String::new(),pac:String::new(),policy_limited:true};ui.connection=Some(connection(true));assert_eq!(ui.campus_path(),"已连接校园内网");assert!(ui.internet_path().contains("代理"));ui.connection.as_mut().unwrap().preserve_proxy=false;assert_eq!(ui.internet_path(),"当前网络直连");
    }
    #[test]
    fn monitor_route_values_share_a_compact_row_within_each_half() {
        for width in [560, 640, 719, 720, 840, 1291] {
            let l = layout(width, crate::viewport::content_height(Page::Monitor, width));
            let row = l.monitor_route;
            assert_eq!(row.h, if width < 720 { 40 } else { 34 });
            assert_eq!(row.y + row.h + 10, l.scope.y);
            let [internet, campus] = monitor_route_cells(row);
            assert_eq!(internet.x + internet.w, campus.x);
            assert_eq!(campus.x + campus.w, row.x + row.w);
            for (cell, label_width) in [(internet, 60), (campus, 48)] {
                let value = monitor_route_value_rect(cell, label_width);
                assert_eq!(value.x, cell.x + 20 + label_width);
                assert_eq!(value.x + value.w, cell.x + cell.w - 10);
                assert_eq!((value.y, value.h), (row.y, row.h));
            }
        }
    }
    #[test]fn scope_selection_never_adds_tunnel_bytes_to_the_physical_meter(){
        let mut ui=FusionUi::default();ui.chart.include_vpn=true;ui.wifi_at=Some(Instant::now());ui.wifi_meter.received=1000;ui.wifi_meter.sent=200;ui.wired_traffic=(Some(1.0),Some(2.0),Some(300),Some(40));ui.rx=Some(400);ui.tx=Some(60);
        assert_eq!(ui.scoped_traffic().2,Some(1000));ui.scope=1;assert_eq!(ui.scoped_traffic().2,Some(300));ui.scope=2;assert_eq!(ui.scoped_traffic().2,Some(400));
        assert!(ui.vpn_traffic_summary().contains("未连接"));ui.vpn=VpnState::Connected{address:String::new(),proxy:String::new(),pac:String::new(),policy_limited:false};let summary=ui.vpn_traffic_summary();ui.scope=0;assert_eq!(ui.vpn_traffic_summary(),summary);ui.wifi_at=None;assert_eq!(ui.scoped_traffic().2,None);
    }
    #[test]fn missing_samples_stay_unknown(){assert_eq!(speed(None),"—");assert_eq!(amount(None),"—");assert_eq!(duration(None),"—");}
    #[test]fn filters_and_code_keep_exact_text(){let mut u=FusionUi::default();u.log_entries=vec![LogLine{id:1,source:"VPN".into(),level:Level::Warning,message:"探测超时".into(),..Default::default()},LogLine{id:2,source:"应用".into(),level:Level::Info,message:"设置保存".into(),..Default::default()}];u.log_source=3;u.log_level=4;u.search="超时".into();assert_eq!(u.filter_logs().len(),1);u.focus=Input::Code;u.edit(|e,t|e.insert(t,"001234"));assert_eq!(u.code,"001234");}
    #[test]fn fusion_pages_reuse_campus_heading_and_chrome_geometry(){
        for width in [560,640,840,960] {
            let campus=crate::login::layout_dip(width,760);
            let fusion=layout(width,760);
            assert_eq!(campus.title.y,crate::login::PAGE_HEADING_Y);
            assert_eq!(fusion.chrome.title,crate::login::chrome_layout(width).title);
            assert_eq!(fusion.chrome.min,crate::login::chrome_layout(width).min);
            assert_eq!(fusion.chrome.max,crate::login::chrome_layout(width).max);
            assert_eq!(fusion.chrome.close,crate::login::chrome_layout(width).close);
            assert_eq!(fusion.chrome.close.x+fusion.chrome.close.w,width);
        }
    }
    #[test]fn all_levels_filter_and_search_without_cross_matching() {
        let mut ui=FusionUi::default();
        ui.log_entries=Level::ALL.into_iter().enumerate().map(|(i,level)|LogLine{id:i as u64+1,source:"VPN".into(),level,message:"相同消息".into(),..Default::default()}).collect();
        assert_eq!(ui.filter_logs().len(),4);
        for (i,level) in Level::ALL.into_iter().enumerate() {
            ui.log_level=i+1;assert_eq!(ui.filter_logs().iter().map(|e|e.level).collect::<Vec<_>>(),vec![level]);
            ui.log_level=0;ui.search=level.label().to_uppercase();assert_eq!(ui.filter_logs().iter().map(|e|e.level).collect::<Vec<_>>(),vec![level]);ui.search.clear();
        }
    }
    #[test]fn badge_text_contrast_is_readable_in_both_themes() {
        fn luminance(color:u32)->f64 {let linear=|v:u32|{let c=v as f64/255.0;if c<=0.04045{c/12.92}else{((c+0.055)/1.055).powf(2.4)}};0.2126*linear(color&255)+0.7152*linear((color>>8)&255)+0.0722*linear((color>>16)&255)}
        for dark in [false,true] {for level in Level::ALL {let (ink,fill,_)=level_badge_colors(level,dark);let a=luminance(ink);let b=luminance(fill);assert!((a.max(b)+0.05)/(a.min(b)+0.05)>=4.5,"{dark} {level:?}");}}
    }
    #[test]fn all_level_badges_share_one_surface_width() {
        let widths=Level::ALL.map(|_|level_badge_width(R{x:0,y:0,w:100,h:30}));
        assert_eq!(widths,[72.0;4]);
        assert!(widths.into_iter().all(|width|width>0.0&&width<100.0));
    }
    #[test]fn code_overflow_and_embedded_digits_are_rejected_without_truncation() {
        let mut ui=FusionUi::default();ui.insert_code("001234").unwrap();
        for value in ["1234567","验证码 123456","14:38 123456","123 456"] {
            assert!(ui.insert_code(value).is_err());assert_eq!(ui.code,"001234");
        }
        assert!(ui.insert_code("9").is_err());assert_eq!(ui.code,"001234");
        ui.code_edit.set_caret(2,false,6);ui.insert_code("9").unwrap();assert_eq!(ui.code,"009234");
        ui.code_edit.undo(&mut ui.code);assert_eq!(ui.code,"001234");
        ui.code_edit.redo(&mut ui.code);assert_eq!(ui.code,"009234");
        ui.insert_code("000007").unwrap();assert_eq!(ui.code,"000007");
    }
}
