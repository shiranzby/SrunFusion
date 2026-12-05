//! Shared window background and content surface; image caches stay owned by Gfx.
use crate::{cfg::{Appearance, WallpaperText},gfx::Gfx,login::{palette,Palette,R}};

fn material(appearance:&Appearance)->bool{matches!(appearance.style.as_str(),"mica"|"mica_alt"|"acrylic")}

pub fn background(g:&Gfx,w:f32,h:f32,card:R,appearance:&Appearance,dark:bool){background_regions(g,w,h,&[card],appearance,dark);}
pub fn background_regions(g:&Gfx,w:f32,h:f32,cards:&[R],appearance:&Appearance,dark:bool){
    if material(appearance){g.clear_alpha();}else{g.clear(palette(dark).window);}
    if appearance.bg_mode=="full"&&!appearance.bg_image.is_empty(){
        if g.draw_bg_in(w,h,None,appearance.blur>0.0,if dark{0.35}else{0.0}) {
            g.set_wallpaper_text(match appearance.wallpaper_text {
                WallpaperText::Black => 0x000000,
                WallpaperText::White => 0xffffff,
            });
        }
        if appearance.pierce{for card in cards{g.draw_bg_in(w,h,Some((card.x as f32,card.y as f32,(card.x+card.w)as f32,(card.y+card.h)as f32)),appearance.sheet_blur>0.0,0.0);}}
    }
    g.scrim_colored(w,h,appearance.veil,if dark{0}else{0xffffff});
}

pub fn opacity(appearance:&Appearance)->f32{
    let mask=appearance.sheet_alpha.clamp(0.0,1.0);
    match(material(appearance),appearance.pierce){(true,true)=>(mask*0.45).max(0.12),(true,false)=>mask,(false,true)=>(mask*0.55).max(0.16),(false,false)=>1.0}
}

pub fn control_palette(g: &Gfx, dark: bool) -> Palette {
    let mut colors = palette(dark);
    if g.wallpaper_text().is_some() {
        (colors.card_edge, colors.field_edge) = if dark {
            (0x666666, 0xb0b0b0)
        } else {
            (0x9e9e9e, 0x6e6e6e)
        };
    }
    colors
}

/// Keep the input surface readable over the image independently of the card's opacity.
pub fn field_opacity(g: &Gfx, appearance: &Appearance) -> f32 {
    let alpha = opacity(appearance);
    if g.wallpaper_text().is_some() { alpha.max(0.80) } else { alpha }
}

/// Only neutral text on the wallpaper and its translucent panels uses the chosen ink.
pub fn text_palette(g:&Gfx,dark:bool)->Palette {
    let theme = palette(dark);
    match g.wallpaper_text() {
        Some(ink) => Palette { text1:ink, text2:ink, text3:ink, ..theme },
        None => theme,
    }
}

pub fn panel_text_palette(g:&Gfx,appearance:&Appearance,dark:bool)->Palette {
    if opacity(appearance)<1.0 { text_palette(g,dark) } else { palette(dark) }
}

pub fn card(g:&Gfx,r:R,appearance:&Appearance,dark:bool){
    let c=control_palette(g,dark);let alpha=opacity(appearance);
    g.fill_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,8.0,c.card,alpha);
    g.stroke_round(r.x as f32,r.y as f32,r.w as f32,r.h as f32,8.0,c.card_edge,1.0,1.0);
}

/// Shared titlebar & caption controls (`d = 6.0` vector strokes) matching the Settings page on all 5 pages.
pub fn paint_chrome(
    g: &mut Gfx,
    chrome: &crate::login::ChromeLayout,
    title: &str,
    hover: Option<u8>,
    dark: bool,
) {
    let c = control_palette(g, dark);
    let shell = text_palette(g, dark);
    if !g.draw_logo(chrome.icon.x as f32, chrome.icon.y as f32, chrome.icon.w as f32, chrome.icon.h as f32) {
        g.fill_round(chrome.icon.x as f32, chrome.icon.y as f32, chrome.icon.w as f32, chrome.icon.h as f32, 4.0, c.accent, 1.0);
    }
    g.text(
        "Segoe UI Variable Text",
        title,
        chrome.title.x as f32,
        chrome.title.y as f32,
        chrome.title.w as f32,
        chrome.title.h as f32,
        12.0,
        400,
        shell.text2,
        1.0,
        false,
    );
    let keys = [(&chrome.min, 0u8, false), (&chrome.max, 1u8, false), (&chrome.close, 2u8, true)];
    for (r, idx, is_close) in keys {
        let hov = hover == Some(idx);
        let (x, y, w, h) = (r.x as f32, r.y as f32, r.w as f32, r.h as f32);
        if hov {
            let bg = if is_close {
                0x001C2BC4
            } else if dark {
                0x003A3A3A
            } else {
                0x00E8E8E8
            };
            g.fill_rect(x, y, w, h, bg, 1.0);
        }
        let normal = if dark { 0xffffff } else { 0x1a1a1a };
        let col = if hov {
            if is_close { 0xffffff } else { normal }
        } else {
            g.wallpaper_text().unwrap_or(normal)
        };
        let cx = x + w / 2.0;
        let cy = y + h / 2.0;
        let d = 6.0;
        match idx {
            0 => g.line(cx - d, cy, cx + d, cy, col, 1.0),
            1 => g.stroke_round(cx - d, cy - d, d * 2.0, d * 2.0, 0.0, col, 1.0, 1.0),
            _ => {
                g.line(cx - d, cy - d, cx + d, cy + d, col, 1.0);
                g.line(cx + d, cy - d, cx - d, cy + d, col, 1.0);
            }
        }
    }
}
