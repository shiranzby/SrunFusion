//! Themed confirmations share the main window's drawing and message loop.
use crate::{fusion_view::{button,text,ICON},gfx::Gfx,login::{palette,R}};
pub struct Content{pub title:&'static str,pub message:&'static str,pub note:&'static str,pub buttons:&'static[&'static str]}
pub struct Layout{pub panel:R,pub close:R,pub buttons:[R;3],pub count:usize}
pub fn layout(w:i32,h:i32,count:usize)->Layout{
    let width=(w-64).min(520).max(360);let height=224;let x=(w-width)/2;let y=((h-height)/2).max(88);
    let count=count.clamp(1,3);let panel=R{x,y,w:width,h:height};let bw=if count==1{120}else{(width-48-(count as i32-1)*8)/count as i32};
    Layout{panel,close:R{x:x+width-44,y:y+12,w:28,h:28},count,buttons:std::array::from_fn(|i|R{x:if count==1{x+width-24-bw}else{x+24+i as i32*(bw+8)},y:y+height-64,w:bw,h:40})}
}
pub fn hit(l:&Layout,x:i32,y:i32)->Option<usize>{if l.close.has(x,y){Some(0)}else{l.buttons[..l.count].iter().position(|r|r.has(x,y))}}
pub fn paint(g:&mut Gfx,w:i32,h:i32,dark:bool,focused:usize,content:Content){
    let c=palette(dark);let l=layout(w,h,content.buttons.len());let r=l.panel;
    g.fill_rect(0.0,32.0,w as f32,(h-32).max(0)as f32,0,if dark{0.48}else{0.24});
    g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,8.0,c.card,1.0);
    g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,8.0,c.card_edge,1.0,1.0);
    text(g,content.title,R{x:r.x+24,y:r.y+22,w:r.w-88,h:32},20.0,true,c.text1);
    g.wrapped_text("Segoe UI Variable Text",content.message,(r.x+24)as f32,(r.y+66)as f32,(r.w-48)as f32,48.0,14.0,c.text2,0.0);
    g.wrapped_text("Segoe UI Variable Text",content.note,(r.x+24)as f32,(r.y+116)as f32,(r.w-48)as f32,34.0,13.0,c.text2,0.0);
    g.text_face(ICON,"\u{E8BB}",l.close.x as f32,l.close.y as f32,l.close.w as f32,l.close.h as f32,12.0,400,c.text2,1.0,true);
    for(i,label)in content.buttons.iter().enumerate(){
        let b=l.buttons[i];button(g,label,b,i+1==l.count,dark,true);
        if focused==i{g.stroke_round((b.x-3)as f32,(b.y-3)as f32,(b.w+6)as f32,(b.h+6)as f32,6.0,c.accent,1.0,1.0);}
    }
}
