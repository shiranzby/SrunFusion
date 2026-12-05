//! 自绘控件层：矩形 + 状态 + 命中测试 + 统一绘制
//!
//! 设计要点（对齐 windui 已验证的做法）：
//! 1. 全部坐标使用逻辑像素（DIP），绘制时统一乘 scale
//! 2. 控件有 hover / press / checked 状态，命中测试返回 id
//! 3. 一次 WM_PAINT 内顺序绘制，不做零散 GDI 调用
//! 4. 字体在 App 内缓存，生命周期随窗口

use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, DrawTextW, FillRect, HDC, RoundRect, SelectObject, SetBkMode,
    SetTextColor, DT_CENTER, DT_LEFT, DT_SINGLELINE, DT_VCENTER, TRANSPARENT,
};

pub const WHITE: u32 = 0x00FF_FFFF;
pub const BLACK: u32 = 0x0000_0000;

pub fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (b as u32) << 16 | (g as u32) << 8 | r as u32
}

pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
    fn to_win(&self) -> RECT {
        RECT {
            left: self.x,
            top: self.y,
            right: self.x + self.w,
            bottom: self.y + self.h,
        }
    }
}

pub fn fill(hdc: HDC, r: &Rect, color: u32) {
    unsafe {
        let b = CreateSolidBrush(color);
        let mut rc = r.to_win();
        FillRect(hdc, &mut rc, b);
        DeleteObject(b);
    }
}

pub fn round(hdc: HDC, r: &Rect, color: u32, radius: i32) {
    unsafe {
        let b = CreateSolidBrush(color);
        let mut rc = r.to_win();
        let _ = radius;
        RoundRect(
            hdc,
            rc.left,
            rc.top,
            rc.right,
            rc.bottom,
            radius,
            radius,
        );
        FillRect(hdc, &mut rc, b);
        DeleteObject(b);
    }
}

pub fn text(
    hdc: HDC,
    r: &Rect,
    s: &str,
    color: u32,
    font: *mut std::ffi::c_void,
    align: TextAlign,
) {
    unsafe {
        SelectObject(hdc, font);
        SetBkMode(hdc, TRANSPARENT as i32);
        SetTextColor(hdc, color);
        let mut rc = r.to_win();
        let t: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        let flags = match align {
            TextAlign::Left => DT_LEFT,
            TextAlign::Center => DT_CENTER,
        };
        DrawTextW(hdc, t.as_ptr(), -1, &mut rc, flags | DT_SINGLELINE | DT_VCENTER);
    }
}

pub enum TextAlign {
    Left,
    Center,
}

/// 复选框（方框 + 对勾）
pub fn checkbox(hdc: HDC, r: &Rect, checked: bool, accent: u32, dark: bool) {
    let border = if dark { rgb(120, 120, 130) } else { rgb(154, 154, 154) };
    fill(hdc, r, if dark { rgb(45, 45, 48) } else { WHITE });
    // 边框
    unsafe {
        let b = CreateSolidBrush(if checked { accent } else { border });
        let mut rc = r.to_win();
        RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 3, 3);
        let _ = b;
    }
    if checked {
        // 对勾：两条线
        unsafe {
            use windows_sys::Win32::Graphics::Gdi::{MoveToEx, LineTo, CreatePen, HPEN};
            let pen = CreatePen(0, 2, accent);
            let old = SelectObject(hdc, pen);
            let cx = r.x + r.w / 2;
            let cy = r.y + r.h / 2;
            MoveToEx(hdc, cx - 4, cy, std::ptr::null_mut());
            LineTo(hdc, cx - 1, cy + 4);
            LineTo(hdc, cx + 5, cy - 4);
            DeleteObject(pen);
            let _ = old;
        }
    }
}

/// 单选按钮（圆 + 圆心）
pub fn radio(hdc: HDC, r: &Rect, checked: bool, accent: u32, dark: bool) {
    let border = if dark { rgb(120, 120, 130) } else { rgb(154, 154, 154) };
    fill(hdc, r, if dark { rgb(45, 45, 48) } else { WHITE });
    unsafe {
        use windows_sys::Win32::Graphics::Gdi::{Ellipse, CreatePen};
        let pen = CreatePen(0, 1, if checked { accent } else { border });
        let old = SelectObject(hdc, pen);
        let mut rc = r.to_win();
        Ellipse(hdc, rc.left, rc.top, rc.right, rc.bottom);
        DeleteObject(pen);
        let _ = old;
        if checked {
            let inner = Rect { x: r.x + 4, y: r.y + 4, w: r.w - 8, h: r.h - 8 };
            fill(hdc, &inner, accent);
        }
    }
}

/// 按钮（纯色圆角 + 居中文字）
pub fn button(
    hdc: HDC,
    r: &Rect,
    label: &str,
    bg: u32,
    fg: u32,
    font: *mut std::ffi::c_void,
) {
    round(hdc, r, bg, 4);
    text(hdc, r, label, fg, font, TextAlign::Center);
}

/// 眼睛图标（自绘：椭圆 + 瞳孔 + 可选斜线）
pub fn eye(hdc: HDC, r: &Rect, shown: bool, color: u32) {
    unsafe {
        use windows_sys::Win32::Graphics::Gdi::{Ellipse, CreatePen, MoveToEx, LineTo};
        let cx = r.x + r.w / 2;
        let cy = r.y + r.h / 2;
        let rw = r.w / 2;
        let rh = r.h / 3;
        let pen = CreatePen(0, 1, color);
        let old = SelectObject(hdc, pen);
        // 外轮廓
        Ellipse(hdc, cx - rw, cy - rh, cx + rw, cy + rh);
        // 瞳孔
        let pr = rh / 2;
        let b = CreateSolidBrush(color);
        let prev = SelectObject(hdc, b);
        Ellipse(hdc, cx - pr, cy - pr, cx + pr, cy + pr);
        SelectObject(hdc, prev);
        DeleteObject(b);
        if !shown {
            MoveToEx(hdc, r.x + 1, r.y + 1, std::ptr::null_mut());
            LineTo(hdc, r.x + r.w - 1, r.y + r.h - 1);
        }
        DeleteObject(pen);
        let _ = old;
    }
}
