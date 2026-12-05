//! Main-page content coordinates; shell and controls keep their existing sizes.
use crate::fusion_view::{Action, Page};
use crate::login::R;

#[derive(Clone, Copy)]
pub struct Viewport { pub w:i32, pub h:i32, pub canvas_h:i32, pub scroll:i32, pub page:Page }
pub fn index(page:Page)->usize{match page{Page::Campus=>0,Page::Vpn=>1,Page::Monitor=>2,Page::Logs=>3}}
pub fn ideal_height(page:Page)->i32{match page{Page::Monitor=>794,Page::Logs=>760,_=>620}}
pub const MIN_WIDTH:i32=560;
pub fn fit_width(requested:f32,available_px:i32,scale:f32)->f32{requested.max(MIN_WIDTH as f32).min((available_px as f32/scale).max(MIN_WIDTH as f32))}
pub fn content_height(page:Page,w:i32)->i32{ideal_height(page)+if page==Page::Monitor{crate::fusion_view::monitor_extra(w)}else{0}}
pub fn content_action(page:Page,action:Action)->bool{
    !matches!(action,Action::Navigate(_)|Action::Settings|Action::Logs) &&
        !(page==Page::Logs&&matches!(action,Action::LogCopy|Action::LogExport|Action::LogFollow))
}
impl Viewport {
    pub fn new(w:i32,h:i32,page:Page,scroll:i32)->Self{
        let canvas_h=if page==Page::Logs{h}else{h.max(content_height(page,w))};Self{w,h,canvas_h,page,scroll:scroll.clamp(0,canvas_h-h)}
    }
    pub fn body(self)->R{let(top,bottom)=match self.page{Page::Campus=>(80,36),Page::Logs=>(144,36),_=>(88,36)};R{x:0,y:top,w:self.w,h:(self.h-top-bottom).max(0)}}
    pub fn limit(self)->i32{self.canvas_h-self.h}
    pub fn project(self,mut r:R)->R{r.y-=self.scroll;r}
    pub fn canvas_y(self,y:i32)->i32{y+self.scroll}
    pub fn reveal(self,r:R)->i32{
        let r=self.project(r);let body=self.body();
        (self.scroll+if r.y<body.y+4{r.y-body.y-4}else{(r.y+r.h-body.y-body.h+4).max(0)}).clamp(0,self.limit())
    }
    pub fn bar(self)->Option<(R,R)>{
        if self.limit()==0{return None;}let body=self.body();let track=R{x:self.w-18,y:body.y+4,w:10,h:body.h-8};
        let height=(track.h*body.h/(body.h+self.limit())).max(24).min(track.h);
        Some((track,R{x:track.x,y:track.y+(track.h-height)*self.scroll/self.limit(),w:track.w,h:height}))
    }
    pub fn drag(self,y:i32,grab:i32)->i32{self.bar().map_or(0,|(track,thumb)|(y-track.y-grab).clamp(0,track.h-thumb.h)*self.limit()/(track.h-thumb.h).max(1))}
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn logs_keep_the_selected_detail_visible_without_page_scrolling(){
        for (w,h) in [(560,480),(640,620),(960,760)]{
            let view=Viewport::new(w,h,Page::Logs,0);let l=crate::fusion_view::layout(w,view.canvas_h);
            assert_eq!(view.limit(),0,"logs use a local table and detail, not a taller hidden canvas");
            assert!(l.detail.y>=l.table.y+l.table.h&&l.detail.y+l.detail.h<=h-36,"detail must fit below the list in the current window");
            let mut ui=crate::fusion_view::FusionUi::default();ui.log_export_path=Some("chosen-log.txt".into());
            assert!(crate::fusion_view::log_detail_body_for(&l,&ui).h>=32,"saving a log must still leave readable detail text at the minimum window size");
        }
    }
    #[test]fn width_fits_the_work_area_in_dip_without_enlarging_normal_windows(){
        for scale in [1.0,1.25,1.5,2.0]{
            assert_eq!(fit_width(640.0,1920,scale),640.0);
            let fitted=fit_width(960.0,1366,scale);
            assert!(fitted>=560.0&&fitted<=960.0&&fitted*scale<=1366.01);
        }
        assert_eq!(fit_width(960.0,1120,2.0),560.0);
        assert_eq!(fit_width(400.0,1920,1.0),560.0);
        // A work area smaller than the supported minimum retains that boundary.
        assert_eq!(fit_width(960.0,1000,2.0),560.0);
    }
    #[test]fn narrow_logs_and_monitor_can_reveal_the_end_without_covering_fixed_actions(){
        for page in [Page::Monitor,Page::Logs]{for w in [560,640,720,960]{for h in [480,640]{
            let view=Viewport::new(w,h,page,i32::MAX);let l=crate::fusion_view::layout(w,view.canvas_h);
            let last=if page==Page::Logs{l.detail}else{R{x:48,y:view.canvas_h-108,w:132,h:32}};
            let shown=view.project(last);let body=view.body();
            assert!(shown.y>=body.y&&shown.y+shown.h<=body.y+body.h);
            let shell=crate::fusion_view::layout(w,h);
            assert!(body.y+body.h<=shell.footer.y);
        }}}
    }
    #[test]fn body_projection_keeps_a_fixed_shell_and_can_reveal_the_last_control(){
        for page in [Page::Campus,Page::Vpn,Page::Monitor,Page::Logs]{for h in [480,640,820]{
            let view=Viewport::new(960,h,page,i32::MAX);let body=view.body();
            assert_eq!(view.scroll,view.limit());assert_eq!(body.y+body.h,h-36);
            let last=R{x:48,y:view.canvas_h-if page==Page::Logs{180}else{108},w:156,h:32};
            let shown=Viewport::new(960,h,page,view.reveal(last)).project(last);
            assert!(shown.y>=body.y&&shown.y+shown.h<=body.y+body.h);
            assert_eq!(view.canvas_y(view.project(last).y),last.y);
        }}
    }
    #[test]fn scrolling_cannot_move_fixed_actions_or_escape_its_range(){
        assert!(!content_action(Page::Monitor,Action::Settings));assert!(!content_action(Page::Logs,Action::LogExport));assert!(content_action(Page::Logs,Action::LogSearch));
        let top=Viewport::new(840,480,Page::Monitor,-9);assert_eq!(top.scroll,0);assert_eq!(top.drag(-999,0),0);assert_eq!(top.drag(9999,0),top.limit());
        assert!(Viewport::new(840,ideal_height(Page::Monitor),Page::Monitor,30).bar().is_none());
    }
}
