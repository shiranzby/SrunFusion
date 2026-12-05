//! Shared native chart geometry and the three views of one sampling stream.
use crate::{fusion_view::{self as view,Action,FusionUi,Layout},gfx::Gfx,login::{palette,Palette,R}};
const UI:&str="Segoe UI Variable Text";
pub struct Geometry{pub period:R,pub metric:R,pub plot:R,pub layers:[R;3],pub notice:R}
pub fn geometry(l:&Layout)->Geometry{
    let x=l.card.x+24;let w=l.card.w-48;let y=l.scope.y+l.scope.h+104;
    Geometry{period:R{x,y,w:208,h:30},metric:R{x:x+216,y,w:(w-216).min(196),h:30},plot:R{x:x+54,y:y+64,w:w-108,h:112},
        layers:std::array::from_fn(|i|R{x:x+i as i32*((w-16)/3+8),y:y+204,w:(w-16)/3,h:24}),
        notice:R{x,y:y+230,w,h:16}}
}
impl Geometry{pub fn action_rect(&self,action:Action)->Option<R>{Some(match action{Action::ChartPeriod=>self.period,Action::ChartMetric=>self.metric,Action::ChartFlow=>self.layers[0],Action::ChartDown=>self.layers[1],Action::ChartUp=>self.layers[2],Action::ChartPlot=>self.plot,_=>return None})}}
pub fn now(ui:&FusionUi)->u64{if ui.chart.minutes{ui.hourly.now_minute}else{ui.hourly.now_hour}}
pub fn count(ui:&FusionUi)->u64{if ui.chart.minutes{60}else{24}}
pub fn hour_at(plot:R,now:u64,x:i32,y:i32)->Option<u64>{plot.has(x,y).then(||now.saturating_sub(23)+(((x-plot.x)*24/plot.w.max(1)).clamp(0,23)as u64))}
pub fn stamp_at(plot:R,ui:&FusionUi,x:i32,y:i32)->Option<u64>{let count=count(ui);plot.has(x,y).then(||now(ui).saturating_sub(count-1)+(((x-plot.x)as u64*count/plot.w.max(1)as u64).min(count-1)))}
pub fn selected(ui:&FusionUi)->u64{ui.hour_pin.or(ui.hour_hover).unwrap_or(now(ui)).clamp(now(ui).saturating_sub(count(ui)-1),now(ui))}
fn colors(dark:bool)->[u32;2]{use crate::draw::rgb;if dark{[rgb(103,172,255),rgb(245,166,86)]}else{[rgb(40,125,204),rgb(215,121,39)]}}
struct Axis{maximum:f64,divisor:f64,unit:&'static str}
impl Axis{
    fn new(maximum:f64)->Self{
        let maximum=maximum.max(1024.0);let(divisor,unit)=if maximum>=1073741824.0{(1073741824.0,"GB")}else if maximum>=1048576.0{(1048576.0,"MB")}else{(1024.0,"KB")};
        let value=maximum/divisor;let power=10.0f64.powf(value.log10().floor());let step=[1.0,2.0,5.0,10.0].into_iter().find(|step|*step*power>=value).unwrap_or(10.0);Self{maximum:step*power*divisor,divisor,unit}
    }
    fn tick(&self,value:f64)->String{let n=value/self.divisor;if n==0.0{"0".into()}else if n>=100.0{format!("{n:.0}")}else{format!("{n:.1}")}}
}
fn center(g:&mut Gfx,s:&str,r:R,size:f32,color:u32){g.text(UI,s,r.x as f32,r.y as f32,r.w as f32,r.h as f32,size,400,color,1.0,true);}
fn dashed(g:&Gfx,a:(f32,f32),b:(f32,f32),color:u32){let dx=b.0-a.0;let dy=b.1-a.1;let length=(dx*dx+dy*dy).sqrt();let mut start=0.0;
    while start<length{let end=(start+4.0).min(length);g.line(a.0+dx*start/length,a.1+dy*start/length,a.0+dx*end/length,a.1+dy*end/length,color,1.6);start+=7.0;}}
fn layer(g:&mut Gfx,r:R,label:&str,on:bool,enabled:bool,dot:u32,label_color:u32){
    let y=r.y+(r.h-8)/2;
    if on&&enabled{g.fill_round((r.x+8)as f32,y as f32,8.0,8.0,4.0,dot,1.0);}else{g.stroke_round((r.x+8)as f32,y as f32,8.0,8.0,4.0,dot,1.0,1.0);}
    view::text(g,label,R{x:r.x+24,w:r.w-28,..r},12.0,on&&enabled,label_color);
}
pub fn paint(g:&mut Gfx,l:&Layout,ui:&FusionUi,dark:bool,ink:&Palette){
    let c=palette(dark);let geo=geometry(l);let colors=colors(dark);
    // Programmatic resize and taskbar snapshots can briefly be below the
    // tracking minimum. There is no room for an axis label in this frame.
    if geo.plot.w<48||geo.plot.h<=0{return;}
    view::compact_button(g,if ui.chart.minutes{"近60分钟 · 分钟流量"}else if ui.chart.hourly{"近24小时 · 小时流量"}else{"近60秒 · 实时速度"},geo.period,dark,true);
    view::compact_button(g,view::choice_labels(view::Choice::ChartMetric)[ui.chart.metric.min(2)as usize],geo.metric,dark,ui.chart.aggregated());
    for(i,label)in[if ui.chart.minutes{"分钟流量"}else{"小时流量"},"下载速度","上传速度"].into_iter().enumerate(){
        let enabled=i!=0||ui.chart.aggregated();
        let on=ui.chart.layers&(1<<i)!=0;
        let dot=if enabled&&i!=0{colors[i-1]}else{c.text3};
        let label_color=if !enabled{c.text3}else if on{ink.text1}else{ink.text3};
        layer(g,geo.layers[i],label,on,enabled,dot,label_color);
    }
    if ui.chart.aggregated(){paint_buckets(g,&geo,ui,dark,ink);}else{paint_seconds(g,geo.plot,ui,dark,ink);}
    let notice=if !ui.chart_notice.is_empty(){&ui.chart_notice}else if !ui.history_error.is_empty(){"历史记录读写异常，实时采样继续。详情见日志"}else{""};view::text(g,notice,geo.notice,11.0,false,c.danger);
}
fn paint_buckets(g:&mut Gfx,geo:&Geometry,ui:&FusionUi,dark:bool,ink:&Palette){
    let c=palette(dark);let plot=geo.plot;let colors=colors(dark);let count=count(ui);let first=now(ui).saturating_sub(count-1);let selected=selected(ui);
    let buckets:Vec<_>=(0..count).map(|i|ui.hourly.display_bucket(ui.scope,first+i,ui.chart.minutes,ui.chart.include_vpn)).collect();
    let flow=Axis::new(if ui.chart.layers&1==0{0.0}else{buckets.iter().flatten().map(|b|b.total()as f64).fold(0.0,f64::max)});
    let rates=buckets.iter().flatten().flat_map(|bucket|[if ui.chart.layers&2!=0{bucket.peak_rx}else{None},if ui.chart.layers&4!=0{bucket.peak_tx}else{None},if ui.chart.layers&2!=0{bucket.mean(false)}else{None},if ui.chart.layers&4!=0{bucket.mean(true)}else{None}]);
    let speed=Axis::new(rates.enumerate().filter_map(|(i,value)|if ui.chart.metric==2||ui.chart.metric==0&&i%4<2||ui.chart.metric==1&&i%4>=2{value}else{None}).fold(0.0,f64::max));
    view::text(g,&format!("流量 · {}",flow.unit),R{x:plot.x-54,y:plot.y-26,w:100,h:20},11.0,false,ink.text2);
    center(g,&format!("速度 · {}/s",speed.unit),R{x:plot.x+plot.w-72,y:plot.y-26,w:126,h:20},11.0,ink.text2);
    for tick in 0..=2{let y=plot.y+plot.h-tick*plot.h/2;g.line(plot.x as f32,y as f32,(plot.x+plot.w)as f32,y as f32,c.card_edge,1.0);
        center(g,&flow.tick(flow.maximum*tick as f64/2.0),R{x:plot.x-52,y:y-10,w:46,h:20},11.0,ink.text3);
        center(g,&speed.tick(speed.maximum*tick as f64/2.0),R{x:plot.x+plot.w+6,y:y-10,w:46,h:20},11.0,ink.text3);
    }
    let step=plot.w as f32/count as f32;
    for(index,bucket)in buckets.iter().enumerate(){let xx=plot.x as f32+(index as f32+0.5)*step;
        if first+index as u64==selected&&(ui.hour_hover.is_some()||ui.hour_pin.is_some()){g.fill_rect(xx-step/2.0,plot.y as f32,step,plot.h as f32,c.text3,0.10);}
        if ui.chart.layers&1!=0{if let Some(bucket)=bucket{let height=(bucket.total()as f64/flow.maximum*plot.h as f64)as f32;if height>0.0{g.fill_rect(xx-step*0.30,(plot.y+plot.h)as f32-height,step*0.60,height,if first+index as u64==selected{c.text1}else{c.text3},if first+index as u64==selected{0.9}else{0.35});}}}
    }
    for channel in 0..2{if ui.chart.layers&(2<<channel)==0{continue;}
        for mean in [false,true]{if ui.chart.metric!=2&&mean!=(ui.chart.metric==1){continue;}let mut previous=None;
            for(index,bucket)in buckets.iter().enumerate(){let value=bucket.as_ref().and_then(|b|if mean{b.mean(channel==1)}else if channel==0{b.peak_rx}else{b.peak_tx}).unwrap_or(0.0);
                let point=(plot.x as f32+(index as f32+0.5)*step,(plot.y+plot.h)as f32-(value/speed.maximum)as f32*plot.h as f32);
                    if let Some(old)=previous{if mean{dashed(g,old,point,colors[channel]);}else{g.line(old.0,old.1,point.0,point.1,colors[channel],1.8);}}
                    previous=Some(point);
            }
        }
    }
    for i in [0,count/4,count/2,count*3/4,count-1]{let date=crate::time_sync::fmt_beijing(((first+i)*if ui.chart.minutes{60}else{3600})as i64);let xx=plot.x+((i as f32+0.5)*step)as i32;center(g,&date[11..16],R{x:(xx-24).clamp(plot.x,plot.x+plot.w-48),y:plot.y+plot.h+4,w:48,h:20},11.0,ink.text3);}
    if ui.chart.layers&7==0{center(g,"请选择要显示的图层",plot,12.0,ink.text3);}
}
fn paint_seconds(g:&mut Gfx,plot:R,ui:&FusionUi,dark:bool,ink:&Palette){
    let c=palette(dark);let colors=colors(dark);
    let axis=Axis::new(ui.trend.iter().flat_map(|(rx,tx)|[if ui.chart.layers&2!=0{*rx}else{None},if ui.chart.layers&4!=0{*tx}else{None}]).flatten().fold(0.0,f64::max));
    view::text(g,&format!("速度 · {}/s",axis.unit),R{x:plot.x-54,y:plot.y-26,w:140,h:20},11.0,false,ink.text2);
    for tick in 0..=2{let y=plot.y+plot.h-tick*plot.h/2;g.line(plot.x as f32,y as f32,(plot.x+plot.w)as f32,y as f32,c.card_edge,1.0);center(g,&axis.tick(axis.maximum*tick as f64/2.0),R{x:plot.x-52,y:y-10,w:46,h:20},11.0,ink.text3);}
    for channel in 0..2{if ui.chart.layers&(2<<channel)==0{continue;}let mut previous=None;
        // Pad the visible window only; raw history keeps unknown samples.
        for(slot,sample)in std::iter::repeat_n((None,None),60usize.saturating_sub(ui.trend.len())).chain(ui.trend.iter().copied()).enumerate(){let value=if channel==0{sample.0}else{sample.1}.unwrap_or(0.0);
            let point=(plot.x as f32+slot as f32*plot.w as f32/59.0,(plot.y+plot.h)as f32-(value/axis.maximum)as f32*plot.h as f32);
            if let Some((x,y))=previous{g.line(x,y,point.0,point.1,colors[channel],1.8);}previous=Some(point);
        }
    }
    view::text(g,"59 秒前",R{x:plot.x,y:plot.y+plot.h+4,w:80,h:20},11.0,false,ink.text3);center(g,"现在",R{x:plot.x+plot.w-48,y:plot.y+plot.h+4,w:48,h:20},11.0,ink.text3);
    if ui.chart.layers&6==0{center(g,"请选择下载或上传速度",plot,12.0,ink.text3);}
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn every_hour_is_selectable_and_controls_fit_narrow_widths(){
        for width in [560,640,840,960]{let page=view::Page::Monitor;let l=view::layout(width,crate::viewport::content_height(page,width));let geo=geometry(&l);assert!(geo.period.x+geo.period.w<geo.metric.x);assert!(geo.metric.x+geo.metric.w<=l.card.x+l.card.w-24);
            for i in 0..24{let x=geo.plot.x+((i as f64+0.5)*geo.plot.w as f64/24.0)as i32;assert_eq!(hour_at(geo.plot,100,x,geo.plot.y+20),Some(77+i));}
            assert!(hour_at(geo.plot,100,geo.plot.x-1,geo.plot.y).is_none());assert!(geo.layers.windows(2).all(|p|p[0].x+p[0].w<p[1].x));
            for layer in geo.layers {
                assert!(layer.y + layer.h <= geo.notice.y, "layer overlaps chart notice");
            }
            let ui=FusionUi{page,..Default::default()};
            let resource=view::action_rect(&l,&ui,Action::Resource).unwrap();
            assert!(geo.notice.y+geo.notice.h<resource.y);
        }
    }
}
