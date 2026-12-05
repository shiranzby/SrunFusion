// 方案 B 绘制层：DXGI flip swapchain + DirectComposition + D2D + DirectWrite
//
// 提供与绘制无关的 Canvas API，供 login/panel 移植使用：
//   clear_alpha()            清成全透明（让 DWM 材质透出）
//   fill_rect / fill_round   纯色矩形 / 圆角矩形
//   stroke_round             1px 圆角描边
//   text                     单行文本（垂直居中）
//   line                     1px 直线
//
// 关键约束：
//   1. 窗口必须 WS_EX_NOREDIRECTIONBITMAP 且类背景刷为空
//   2. swapchain 必须 DXGI_ALPHA_MODE_PREMULTIPLIED
//   3. 每帧 BeginDraw → Clear(a=0) → 绘制 → EndDraw → Present

use std::{cell::Cell, collections::HashMap};

use windows::core::{w, Interface, Result};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Bitmap1, ID2D1Device, ID2D1DeviceContext, ID2D1Factory1,
    ID2D1RenderTarget, ID2D1SolidColorBrush, D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
    D2D1_BITMAP_OPTIONS_NONE, D2D1_BITMAP_OPTIONS_TARGET, D2D1_BITMAP_PROPERTIES1,
    D2D1_DEVICE_CONTEXT_OPTIONS_NONE, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_ROUNDED_RECT,
};
use windows::Win32::Graphics::Imaging::{
    CLSID_WICImagingFactory, IWICImagingFactory, WICBitmapDitherTypeNone, WICBitmapPaletteTypeCustom,
    WICDecodeMetadataCacheOnLoad,
};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject,
    BITMAPINFO, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
};
use windows::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_NORMAL, HICON};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_BIND_RENDER_TARGET, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::DirectComposition::{
    DCompositionCreateDevice, IDCompositionDevice, IDCompositionTarget, IDCompositionVisual,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FONT_STRETCH_NORMAL,
    DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT, DWRITE_TEXT_ALIGNMENT_CENTER,
    DWRITE_TEXT_METRICS, DWRITE_WORD_WRAPPING_NO_WRAP,
    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_FACTORY_TYPE_SHARED,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_PREMULTIPLIED, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice, IDXGIFactory2, IDXGISurface, IDXGISwapChain1, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};

/// 颜色：0x00BBGGRR（与既有 GDI 代码一致）
pub type Color = u32;

/// 诊断日志：写到 exe 同目录的 gfx_log.txt。
/// 之所以需要：绘制链路上多处用 `let _ =` 吞掉 HRESULT，出问题时无从定位。
/// 上限 16 KB，避免每帧刷爆磁盘。
pub fn diag(msg: &str) {
    use std::io::Write;
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let path = dir.join("gfx_log.txt");
    if let Ok(m) = std::fs::metadata(&path) {
        if m.len() > 16 * 1024 {
            return;
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", msg);
    }
}

fn cf(c: Color, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: ((c & 0xFF) as f32) / 255.0,
        g: (((c >> 8) & 0xFF) as f32) / 255.0,
        b: (((c >> 16) & 0xFF) as f32) / 255.0,
        a,
    }
}

/// 在解码像素/创建设备位图之前确定尺寸，避免先分配整张原图。
fn bounded_size(w: u32, h: u32, max_side: u32) -> Option<(u32, u32)> {
    if w == 0 || h == 0 || max_side == 0 {
        return None;
    }
    let side = w.max(h);
    if side <= max_side {
        return Some((w, h));
    }
    let scaled = |v: u32| ((v as u64 * max_side as u64 / side as u64) as u32).max(1);
    Some((scaled(w), scaled(h)))
}

fn background_bitmap<'a, T>(
    plain: Option<&'a T>,
    background_blur: Option<&'a T>,
    card_blur: Option<&'a T>,
    blurred: bool,
    card_area: bool,
) -> Option<&'a T> {
    if !blurred {
        return plain;
    }
    if card_area {
        card_blur.or(plain)
    } else {
        background_blur.or(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_size_limits_large_images_before_allocation() {
        assert_eq!(bounded_size(2560, 1440, 1440), Some((1440, 810)));
        assert_eq!(bounded_size(400, 200, 1440), Some((400, 200)));
        assert_eq!(bounded_size(0, 10, 1440), None);
    }

    #[test]
    fn background_blur_uses_separate_channels() {
        let plain = 1u8;
        let bg = 2u8;
        let card = 3u8;
        assert_eq!(background_bitmap(Some(&plain), Some(&bg), Some(&card), true, false), Some(&bg));
        assert_eq!(background_bitmap(Some(&plain), Some(&bg), Some(&card), true, true), Some(&card));
        assert_eq!(background_bitmap(Some(&plain), Some(&bg), Some(&card), false, false), Some(&plain));
    }

    /// 真实D2D栅格反例：卡片圆角之外必须保留下层背景，不能留下矩形模糊层。
    /// 窗口始终隐藏；不读取用户配置、图片或桌面。
    #[test]
    fn card_background_clip_preserves_all_four_rounded_corners() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, WS_EX_NOREDIRECTIONBITMAP, WS_POPUP,
        };
        unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(
                None, windows::Win32::System::Com::COINIT_APARTMENTTHREADED,
            );
            let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let hwnd = CreateWindowExW(WS_EX_NOREDIRECTIONBITMAP, class.as_ptr(), class.as_ptr(),
                WS_POPUP, 0, 0, 128, 128, std::ptr::null_mut(), std::ptr::null_mut(),
                std::ptr::null_mut(), std::ptr::null());
            assert!(!hwnd.is_null());
            struct HiddenWindow(windows_sys::Win32::Foundation::HWND);
            impl Drop for HiddenWindow {
                fn drop(&mut self) { unsafe { DestroyWindow(self.0); } }
            }
            let _window = HiddenWindow(hwnd);
            let mut g = Gfx::new_with(HWND(hwnd), 128, 128, 96.0, D3D_DRIVER_TYPE_WARP).unwrap();
            let pixel = [0x20u8, 0x90, 0xE0, 255];
            let properties = D2D1_BITMAP_PROPERTIES1 {
                pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_B8G8R8A8_UNORM, alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED },
                dpiX: 96.0, dpiY: 96.0, bitmapOptions: D2D1_BITMAP_OPTIONS_NONE,
                ..Default::default()
            };
            let bitmap = g.d2d.CreateBitmap(D2D_SIZE_U { width: 1, height: 1 },
                Some(pixel.as_ptr() as *const _), 4, &properties).unwrap();
            g.bg = Some(bitmap.clone()); g.card_blur = Some(bitmap); g.bg_size = (1.0, 1.0);
            for (index, scale) in [1.0f32, 1.25, 1.5, 2.0].into_iter().enumerate() {
                let size = (64.0 * scale) as u32;
                let path = std::env::temp_dir().join(format!("srun-round-clip-{}-{index}.bmp", std::process::id()));
                g.set_dpi(96.0 * scale);
                g.begin_offscreen(size, size).unwrap();
                g.clear(0x00AA7733);
                assert!(g.draw_bg_in(64.0, 64.0, Some((16.0, 16.0, 48.0, 48.0)), true, 0.0));
                g.end_offscreen(&path.to_string_lossy()).unwrap();
                let bytes = std::fs::read(&path).unwrap();
                let _ = std::fs::remove_file(path);
                let stride = ((size as usize * 3) + 3) & !3;
                let read = |x: u32, y: u32| {
                    let start = 54 + ((size - 1 - y) as usize) * stride + x as usize * 3;
                    bytes[start..start + 3].to_vec()
                };
                let low = (16.0 * scale) as u32;
                let high = (48.0 * scale) as u32 - 1;
                for (x, y) in [(low, low), (high, low), (low, high), (high, high)] {
                    assert_eq!(read(x, y), [0xAA, 0x77, 0x33], "square background corner at {scale}x ({x},{y})");
                }
                assert_eq!(read(size / 2, size / 2), pixel[..3]);
            }
        }
    }

}

pub struct Gfx {
    dev: ID3D11Device,
    ctx: ID3D11DeviceContext,
    /// 🔴 必须持有这三个 COM 对象。
    /// 曾经的致命 BUG：new() 里它们是局部变量，函数返回即释放 ⇒ IDCompositionTarget 被销毁
    /// ⇒ swapchain 与窗口的关联消失 ⇒ 屏幕上只剩 DWM 材质、任何内容都看不见
    /// （现象极易误判为"窗口全透明"或"WARP 不支持合成"）。
    _dcomp: IDCompositionDevice,
    _target: IDCompositionTarget,
    _visual: IDCompositionVisual,
    swap: IDXGISwapChain1,
    d2d: ID2D1DeviceContext,
    dwrite: IDWriteFactory,
    formats: HashMap<(String, i32, i32), IDWriteTextFormat>,
    size: (u32, u32),
    dpi: f32,
    /// 离屏自检：渲染目标纹理 + CPU 可读暂存纹理
    off: Option<(ID3D11Texture2D, ID3D11Texture2D, u32, u32)>,
    /// 应用图标（从 exe 资源 HICON 转成的 D2D 位图），用于标题栏左上角
    logo: Option<ID2D1Bitmap1>,
    /// 窗口背景图（WIC 解码）
    bg: Option<ID2D1Bitmap1>,
    /// 背景图原始像素尺寸
    bg_size: (f32, f32),
    /// 背景图 CPU 像素（BGRA 预乘），用于按需做高斯/盒式模糊
    bg_px: Option<(Vec<u8>, u32, u32)>,
    /// 模糊后的背景图（背景模糊）
    bg_blur: Option<ID2D1Bitmap1>,
    /// 模糊后的背景图（登录区模糊，卡片内用）
    card_blur: Option<ID2D1Bitmap1>,
    wallpaper_text: Cell<Option<Color>>,
}

impl Gfx {
    /// 默认走 **WARP**（软件光栅化）：材质链路不变，但不必把厂商 UMD 拉进进程。
    /// 实测同一窗口：硬件 D3D11 Private 56.2 MB → WARP 11.7 MB。
    /// 需要 GPU 加速（大窗口 / 动画 / 背景高斯模糊）时设 `SRUN_GPU=1`。
    /// 顺序：优选驱动失败 → 自动回落另一种 → 都失败才返回 Err（调用方回退纯色）。
    pub fn new(hwnd: HWND, w: u32, h: u32, dpi: f32) -> Result<Self> {
        let prefer_gpu = std::env::var_os("SRUN_GPU").is_some();
        let (first, second) = if prefer_gpu {
            (D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP)
        } else {
            (D3D_DRIVER_TYPE_WARP, D3D_DRIVER_TYPE_HARDWARE)
        };
        match Self::new_with(hwnd, w, h, dpi, first) {
            Ok(g) => Ok(g),
            Err(e1) => Self::new_with(hwnd, w, h, dpi, second).map_err(|e2| {
                windows::core::Error::new(
                    e2.code(),
                    &format!(
                        "两种驱动均失败：first={} / second={}",
                        e1.message(),
                        e2.message()
                    ),
                )
            }),
        }
    }

    fn new_with(
        hwnd: HWND,
        w: u32,
        h: u32,
        dpi: f32,
        driver: windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE,
    ) -> Result<Self> {
        unsafe {
            let mut dev: Option<ID3D11Device> = None;
            let mut ctx = None;
            D3D11CreateDevice(
                None,
                driver,
                windows::Win32::Foundation::HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut dev),
                None,
                Some(&mut ctx),
            )?;
            let d3d = dev.unwrap();
            let dxgi_dev: IDXGIDevice = d3d.cast()?;
            let adapter = dxgi_dev.GetAdapter()?;
            let factory: IDXGIFactory2 = adapter.GetParent()?;

            let desc = DXGI_SWAP_CHAIN_DESC1 {
                Width: w.max(1),
                Height: h.max(1),
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 2,
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
                AlphaMode: DXGI_ALPHA_MODE_PREMULTIPLIED,
                ..Default::default()
            };
            let swap = factory.CreateSwapChainForComposition(&d3d, &desc, None)?;

            let d2d_factory: ID2D1Factory1 =
                D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
            let d2d_dev: ID2D1Device = d2d_factory.CreateDevice(&dxgi_dev)?;
            let d2d = d2d_dev.CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE)?;

            let dcomp: IDCompositionDevice = DCompositionCreateDevice(&dxgi_dev)?;
            let target: IDCompositionTarget = dcomp.CreateTargetForHwnd(hwnd, true)?;
            let visual: IDCompositionVisual = dcomp.CreateVisual()?;
            visual.SetContent(&swap)?;
            target.SetRoot(&visual)?;
            dcomp.Commit()?;

            let dwrite: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?;

            diag(&format!(
                "[init] driver={} swap={}x{} dpi={}",
                driver.0, w, h, dpi
            ));
            let mut g = Gfx {
                dev: d3d,
                ctx: ctx.unwrap(),
                _dcomp: dcomp,
                _target: target,
                _visual: visual,
                swap,
                d2d,
                dwrite,
                formats: HashMap::new(),
                size: (w, h),
                dpi,
                off: None,
                logo: None,
                bg: None,
                bg_size: (0.0, 0.0),
                bg_px: None,
                bg_blur: None,
                card_blur: None,
                wallpaper_text: Cell::new(None),
            };
            g.bind_target()?;
            Ok(g)
        }
    }

    unsafe fn bind_target(&mut self) -> Result<()> {
        let surface: IDXGISurface = self.swap.GetBuffer(0)?;
        let props = D2D1_BITMAP_PROPERTIES1 {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
            bitmapOptions: D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
            ..Default::default()
        };
        let bmp = self.d2d.CreateBitmapFromDxgiSurface(&surface, Some(&props))?;
        self.d2d.SetTarget(&bmp);
        Ok(())
    }

    pub fn resize(&mut self, w: u32, h: u32) -> Result<()> {
        if w == 0 || h == 0 {
            return Ok(());
        }
        // SetWindowPos/WM_SIZE 可以重复上报同一尺寸；有效 target 已绑定时
        // 不重建交换链。若上次 resize 失败且 target 为空，仍允许重试恢复。
        if self.size == (w, h) && self.off.is_none() && unsafe { self.d2d.GetTarget().is_ok() } {
            return Ok(());
        }
        unsafe {
            self.d2d.SetTarget(None);
            self.swap.ResizeBuffers(
                2,
                w,
                h,
                DXGI_FORMAT_B8G8R8A8_UNORM,
                Default::default(),
            )?;
            self.size = (w, h);
            self.bind_target()?;
        }
        Ok(())
    }

    pub fn begin(&mut self) {
        unsafe {
            // flip 模型每帧换 backbuffer，必须重新绑定 target
            if let Err(e) = self.bind_target() {
                diag(&format!("[paint] bind_target 失败: {e:?}"));
            }
            self.d2d.BeginDraw();
        }
    }

    pub fn end(&self) -> bool {
        const D2DERR_RECREATE_TARGET: i32 = 0x8899_000Cu32 as i32;
        const DXGI_ERROR_DEVICE_REMOVED: i32 = 0x887A_0005u32 as i32;
        const DXGI_ERROR_DEVICE_RESET: i32 = 0x887A_0007u32 as i32;
        unsafe {
            let mut recreate = false;
            if let Err(e) = self.d2d.EndDraw(None, None) {
                diag(&format!("[paint] EndDraw 失败: {e:?}"));
                if e.code().0 == D2DERR_RECREATE_TARGET {
                    recreate = true;
                }
            }
            let hr = self.swap.Present(1, Default::default());
            if hr.is_err() {
                diag(&format!("[paint] Present HRESULT=0x{:08X}", hr.0));
                if matches!(
                    hr.0,
                    D2DERR_RECREATE_TARGET | DXGI_ERROR_DEVICE_REMOVED | DXGI_ERROR_DEVICE_RESET
                ) {
                    recreate = true;
                }
            }
            recreate
        }
    }

    /// 清成全透明 —— 材质能透出的关键
    pub fn clear_alpha(&self) {
        self.wallpaper_text.set(None);
        unsafe {
            self.d2d.Clear(Some(&D2D1_COLOR_F { r: 0.0, g: 0.0, b: 0.0, a: 0.0 }));
        }
    }

    pub fn clear(&self, c: Color) {
        self.wallpaper_text.set(None);
        unsafe {
            self.d2d.Clear(Some(&cf(c, 1.0)));
        }
    }

    pub fn wallpaper_text(&self) -> Option<Color> { self.wallpaper_text.get() }

    pub fn set_wallpaper_text(&self, color: Color) { self.wallpaper_text.set(Some(color)); }

    fn brush(&self, c: Color, alpha: f32) -> Option<ID2D1SolidColorBrush> {
        unsafe {
            let rt: ID2D1RenderTarget = self.d2d.cast().ok()?;
            rt.CreateSolidColorBrush(&cf(c, alpha), None).ok()
        }
    }

    pub fn fill_rect(&self, x: f32, y: f32, w: f32, h: f32, c: Color, alpha: f32) {
        if let Some(b) = self.brush(c, alpha) {
            unsafe {
                self.d2d.FillRectangle(
                    &windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                        left: x,
                        top: y,
                        right: x + w,
                        bottom: y + h,
                    },
                    &b,
                );
            }
        }
    }

    pub fn fill_round(&self, x: f32, y: f32, w: f32, h: f32, r: f32, c: Color, alpha: f32) {
        if let Some(b) = self.brush(c, alpha) {
            unsafe {
                self.d2d.FillRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                            left: x,
                            top: y,
                            right: x + w,
                            bottom: y + h,
                        },
                        radiusX: r,
                        radiusY: r,
                    },
                    &b,
                );
            }
        }
    }

    /// 1px 圆角描边（用外框圆角减内框圆角的几何近似：画外圈色 + 内缩填充由调用方处理）
    pub fn stroke_round(&self, x: f32, y: f32, w: f32, h: f32, r: f32, c: Color, alpha: f32, width: f32) {
        if let Some(b) = self.brush(c, alpha) {
            unsafe {
                self.d2d.DrawRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                            left: x + width / 2.0,
                            top: y + width / 2.0,
                            right: x + w - width / 2.0,
                            bottom: y + h - width / 2.0,
                        },
                        radiusX: r,
                        radiusY: r,
                    },
                    &b,
                    width,
                    None,
                );
            }
        }
    }

    pub fn line(&self, x1: f32, y1: f32, x2: f32, y2: f32, c: Color, width: f32) {
        if let Some(b) = self.brush(c, 1.0) {
            unsafe {
                self.d2d.DrawLine(
                    windows::Win32::Graphics::Direct2D::Common::D2D_POINT_2F { x: x1, y: y1 },
                    windows::Win32::Graphics::Direct2D::Common::D2D_POINT_2F { x: x2, y: y2 },
                    &b,
                    width,
                    None,
                );
            }
        }
    }

    /// 固定控件视口；文字可以在视口内横向滚动，光标和选区不会越界。
    pub fn push_clip(&self, x: f32, y: f32, w: f32, h: f32) {
        unsafe {
            self.d2d.PushAxisAlignedClip(
                &windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + w.max(0.0),
                    bottom: y + h.max(0.0),
                },
                windows::Win32::Graphics::Direct2D::D2D1_ANTIALIAS_MODE_ALIASED,
            );
        }
    }

    pub fn pop_clip(&self) {
        unsafe { self.d2d.PopAxisAlignedClip() };
    }

    pub fn translate_y(&self,y:f32){unsafe{self.d2d.SetTransform(&windows::Foundation::Numerics::Matrix3x2{M11:1.0,M12:0.0,M21:0.0,M22:1.0,M31:0.0,M32:y});}}

    fn format(&mut self, face: &str, size: f32, weight: i32, center: bool) -> Option<IDWriteTextFormat> {
        let key = (
            face.to_string(),
            (size * 10.0) as i32,
            if center { weight + 1000 } else { weight },
        );
        if let Some(f) = self.formats.get(&key) {
            return Some(f.clone());
        }
        unsafe {
            let f = self
                .dwrite
                .CreateTextFormat(
                    &windows::core::HSTRING::from(face),
                    None,
                    DWRITE_FONT_WEIGHT(weight),
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    size,
                    w!("zh-CN"),
                )
                .ok()?;
            // 全站都是单行文本；不允许换行，避免长文案折行后被行高裁掉
            let _ = f.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            let _ = f.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
            let _ = f.SetTextAlignment(if center {
                DWRITE_TEXT_ALIGNMENT_CENTER
            } else {
                DWRITE_TEXT_ALIGNMENT_LEADING
            });
            self.formats.insert(key, f.clone());
            Some(f)
        }
    }

    /// 单行文本，垂直居中绘制在 (x,y,w,h) 内
    /// 指定字体族绘制单行文本（垂直居中）
    #[allow(clippy::too_many_arguments)]
    pub fn text(
        &mut self,
        face: &str,
        s: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size: f32,
        weight: i32,
        c: Color,
        alpha: f32,
        center: bool,
    ) {
        let Some(fmt) = self.format(face, size, weight, center) else { return };
        let Some(b) = self.brush(c, alpha) else { return };
        let u: Vec<u16> = s.encode_utf16().collect();
        unsafe {
            let _ = self.d2d.DrawText(
                &u,
                &fmt,
                &windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                },
                &b,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                Default::default(),
            );
        }
    }

    /// `text` 的别名（语义更明确）
    #[allow(clippy::too_many_arguments)]
    pub fn text_face(
        &mut self,
        face: &str,
        s: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size: f32,
        weight: i32,
        c: Color,
        alpha: f32,
        center: bool,
    ) {
        self.text(face, s, x, y, w, h, size, weight, c, alpha, center);
    }

    fn wrapped_layout(&mut self, face:&str, s:&str, width:f32, size:f32,line_height:Option<f32>)
        -> Option<(windows::Win32::Graphics::DirectWrite::IDWriteTextLayout,f32)> {
        let format=self.format(face,size,400,false)?;
        let units:Vec<u16>=s.encode_utf16().collect();
        unsafe {
            let layout=self.dwrite.CreateTextLayout(&units,&format,width.max(1.0),100000.0).ok()?;
            layout.SetWordWrapping(windows::Win32::Graphics::DirectWrite::DWRITE_WORD_WRAPPING_WRAP).ok()?;
            layout.SetParagraphAlignment(windows::Win32::Graphics::DirectWrite::DWRITE_PARAGRAPH_ALIGNMENT_NEAR).ok()?;
            if let Some(height)=line_height{layout.SetLineSpacing(windows::Win32::Graphics::DirectWrite::DWRITE_LINE_SPACING_METHOD_UNIFORM,height,height*0.8).ok()?;}
            let mut metrics=DWRITE_TEXT_METRICS::default();layout.GetMetrics(&mut metrics).ok()?;
            Some((layout,metrics.height))
        }
    }

    pub fn wrapped_height(&mut self,face:&str,s:&str,width:f32,size:f32)->f32 {
        self.wrapped_layout(face,s,width,size,None).map_or(0.0,|(_,height)|height)
    }

    pub fn log_text_height(&mut self,s:&str,width:f32)->f32{self.wrapped_layout("Segoe UI Variable Text",s,width,15.0,Some(20.0)).map_or(0.0,|(_,height)|height)}
    #[allow(clippy::too_many_arguments)]
    pub fn log_text(&mut self,s:&str,x:f32,y:f32,w:f32,h:f32,color:Color,scroll:f32)->f32{
        let Some((layout,height))=self.wrapped_layout("Segoe UI Variable Text",s,w,15.0,Some(20.0))else{return 0.0};
        self.draw_wrapped(&layout,height,x,y,w,h,color,scroll)
    }

    /// A separate layout preserves the cached single-line formats used by controls.
    #[allow(clippy::too_many_arguments)]
    pub fn wrapped_text(&mut self,face:&str,s:&str,x:f32,y:f32,w:f32,h:f32,
        size:f32,color:Color,scroll:f32)->f32 {
        let Some((layout,height))=self.wrapped_layout(face,s,w,size,None)else{return 0.0};
        self.draw_wrapped(&layout,height,x,y,w,h,color,scroll)
    }
    #[allow(clippy::too_many_arguments)]
    fn draw_wrapped(&mut self,layout:&windows::Win32::Graphics::DirectWrite::IDWriteTextLayout,height:f32,x:f32,y:f32,w:f32,h:f32,color:Color,scroll:f32)->f32{
        let Some(brush)=self.brush(color,1.0)else{return height};
        self.push_clip(x,y,w,h);
        unsafe {
            self.d2d.DrawTextLayout(windows::Win32::Graphics::Direct2D::Common::D2D_POINT_2F {
                x,y:y-scroll.clamp(0.0,(height-h).max(0.0)),
            },layout,&brush,Default::default());
        }
        self.pop_clip();height
    }

    // ── 离屏自检 ───────────────────────────────────────────────────────────
    // 目的：窗口被别的窗口遮挡时无法截屏，但**绘制代码本身**是否正确必须能验证。
    // 做法：把同一个 ID2D1DeviceContext 的 target 换成一张 CPU 可读纹理，
    //       跑完全相同的 paint 函数，再把像素读回写成 BMP（棋盘底衬，便于看 alpha）。

    /// 切到离屏渲染目标（w×h 物理像素）
    pub fn begin_offscreen(&mut self, w: u32, h: u32) -> std::result::Result<(), String> {
        let w = w.max(1);
        let h = h.max(1);
        unsafe {
            let desc = D3D11_TEXTURE2D_DESC {
                Width: w,
                Height: h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut rt: Option<ID3D11Texture2D> = None;
            self.dev
                .CreateTexture2D(&desc, None, Some(&mut rt))
                .map_err(|e| format!("CreateTexture2D(rt): {e:?}"))?;
            let rt = rt.ok_or("CreateTexture2D(rt) 返回 None")?;

            let sdesc = D3D11_TEXTURE2D_DESC {
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                ..desc
            };
            let mut st: Option<ID3D11Texture2D> = None;
            self.dev
                .CreateTexture2D(&sdesc, None, Some(&mut st))
                .map_err(|e| format!("CreateTexture2D(staging): {e:?}"))?;
            let st = st.ok_or("CreateTexture2D(staging) 返回 None")?;

            let surface: IDXGISurface = rt.cast().map_err(|e| format!("cast surface: {e:?}"))?;
            let props = D2D1_BITMAP_PROPERTIES1 {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 96.0,
                dpiY: 96.0,
                bitmapOptions: D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
                ..Default::default()
            };
            let bmp = self
                .d2d
                .CreateBitmapFromDxgiSurface(&surface, Some(&props))
                .map_err(|e| format!("CreateBitmapFromDxgiSurface: {e:?}"))?;
            self.d2d.SetTarget(&bmp);
            self.d2d.BeginDraw();
            self.off = Some((rt, st, w, h));
        }
        Ok(())
    }

    /// 结束离屏渲染并把结果写成 24bpp BMP（已合成到棋盘底衬上，alpha 看得见）
    pub fn end_offscreen(&mut self, path: &str) -> std::result::Result<(), String> {
        let (rt, st, w, h) = self.off.take().ok_or("未处于离屏模式")?;
        unsafe {
            self.d2d
                .EndDraw(None, None)
                .map_err(|e| format!("EndDraw: {e:?}"))?;
            self.d2d.SetTarget(None);
            self.ctx.CopyResource(&st, &rt);
            let mut m = D3D11_MAPPED_SUBRESOURCE::default();
            self.ctx
                .Map(&st, 0, D3D11_MAP_READ, 0, Some(&mut m))
                .map_err(|e| format!("Map: {e:?}"))?;
            let pitch = m.RowPitch as usize;
            let src = std::slice::from_raw_parts(m.pData as *const u8, pitch * h as usize);

            let (wu, hu) = (w as usize, h as usize);
            let row = (wu * 3 + 3) & !3;
            let mut body = Vec::with_capacity(row * hu);
            for y in (0..hu).rev() {
                let line = &src[y * pitch..y * pitch + wu * 4];
                let mut out = Vec::with_capacity(row);
                for x in 0..wu {
                    let p = &line[x * 4..x * 4 + 4];
                    // 源是 premultiplied BGRA；合成到 8px 棋盘
                    let a = p[3] as f32 / 255.0;
                    let bg = if ((x / 8) + (y / 8)) % 2 == 0 { 204.0 } else { 153.0 };
                    for c in 0..3 {
                        let v = p[c] as f32 + bg * (1.0 - a);
                        out.push(v.min(255.0) as u8);
                    }
                }
                while out.len() < row {
                    out.push(0);
                }
                body.extend_from_slice(&out);
            }
            self.ctx.Unmap(&st, 0);

            let mut f = Vec::with_capacity(54 + body.len());
            f.extend_from_slice(b"BM");
            f.extend_from_slice(&((54 + body.len()) as u32).to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&54u32.to_le_bytes());
            f.extend_from_slice(&40u32.to_le_bytes());
            f.extend_from_slice(&(wu as i32).to_le_bytes());
            f.extend_from_slice(&(hu as i32).to_le_bytes());
            f.extend_from_slice(&1u16.to_le_bytes());
            f.extend_from_slice(&24u16.to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&(body.len() as u32).to_le_bytes());
            f.extend_from_slice(&2835i32.to_le_bytes());
            f.extend_from_slice(&2835i32.to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&body);
            std::fs::write(path, &f).map_err(|e| format!("写 {path}: {e}"))?;
        }
        Ok(())
    }

    /// 量单行文本宽度（DIP）。
    /// 关键：必须用 DirectWrite 量，才能和 render_* 画出来的宽度一致；
    /// 用 GDI GetTextExtent 量会因字体回退/字距差异导致光标落在文字中间。
    pub fn measure(&mut self, face: &str, s: &str, size: f32, weight: i32) -> f32 {
        let Some(fmt) = self.format(face, size, weight, false) else {
            return 0.0;
        };
        let u: Vec<u16> = s.encode_utf16().collect();
        unsafe {
            let Ok(layout) = self.dwrite.CreateTextLayout(&u, &fmt, 100000.0, 100000.0) else {
                return 0.0;
            };
            let mut m = DWRITE_TEXT_METRICS::default();
            if layout.GetMetrics(&mut m).is_ok() {
                m.widthIncludingTrailingWhitespace
            } else {
                0.0
            }
        }
    }

    /// 用 WIC 解码图片（JPG/PNG/BMP）为 D2D 位图，作为窗口背景。
    /// 需要 windows crate 的 Win32_Graphics_Imaging 特性。
    pub fn load_bg(&mut self, path: &str) -> bool {
        use windows::core::HSTRING;
        unsafe {
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            let fac: windows::core::Result<IWICImagingFactory> = CoCreateInstance(
                &CLSID_WICImagingFactory,
                None,
                CLSCTX_INPROC_SERVER,
            );
            let Ok(fac) = fac else { diag("[bg] WIC 工厂创建失败"); return false };
            let p = HSTRING::from(path);
            let Ok(dec) = fac.CreateDecoderFromFilename(&p, None, windows::Win32::Foundation::GENERIC_READ, WICDecodeMetadataCacheOnLoad) else {
                return false;
            };
            let Ok(frame) = dec.GetFrame(0) else { return false };
            let (mut original_w, mut original_h) = (0, 0);
            if frame.GetSize(&mut original_w, &mut original_h).is_err() {
                return false;
            }
            let Some((w, h)) = bounded_size(original_w, original_h, 1440) else {
                return false;
            };
            let source: windows::Win32::Graphics::Imaging::IWICBitmapSource =
                if (w, h) != (original_w, original_h) {
                    let Ok(scaler) = fac.CreateBitmapScaler() else { return false };
                    if scaler.Initialize(
                        &frame, w, h,
                        windows::Win32::Graphics::Imaging::WICBitmapInterpolationModeHighQualityCubic,
                    ).is_err() {
                        return false;
                    }
                    let Ok(source) = scaler.cast() else { return false };
                    source
                } else {
                    let Ok(source) = frame.cast() else { return false };
                    source
                };
            let Ok(conv) = fac.CreateFormatConverter() else { diag("[bg] 转换器失败"); return false };
            if conv
                .Initialize(
                    &source,
                    &windows::Win32::Graphics::Imaging::GUID_WICPixelFormat32bppPBGRA,
                    WICBitmapDitherTypeNone,
                    None,
                    0.0,
                    WICBitmapPaletteTypeCustom,
                )
                .is_err()
            {
                diag("[bg] 像素格式转换失败");
                return false;
            }
            let Ok(bmp) = self.d2d.CreateBitmapFromWicBitmap(&conv, None) else {
                diag("[bg] CreateBitmapFromWicBitmap 失败");
                return false;
            };
            // 模糊源也先经 WIC 缩小到长边 512，再分配 CPU 像素。
            let Some((bw, bh)) = bounded_size(w, h, 512) else { return false };
            let blur_source: windows::Win32::Graphics::Imaging::IWICBitmapSource =
                if (bw, bh) != (w, h) {
                    let Ok(scaler) = fac.CreateBitmapScaler() else { return false };
                    if scaler.Initialize(
                        &conv, bw, bh,
                        windows::Win32::Graphics::Imaging::WICBitmapInterpolationModeHighQualityCubic,
                    ).is_err() {
                        return false;
                    }
                    let Ok(source) = scaler.cast() else { return false };
                    source
                } else {
                    let Ok(source) = conv.cast() else { return false };
                    source
                };
            let mut px = vec![0u8; (bw * bh * 4) as usize];
            let bm = windows::Win32::Graphics::Imaging::WICRect {
                X: 0,
                Y: 0,
                Width: bw as i32,
                Height: bh as i32,
            };
            if blur_source.CopyPixels(&bm, bw * 4, &mut px).is_err() {
                return false;
            }
            self.bg_size = (w as f32, h as f32);
            self.bg = Some(bmp);
            self.bg_px = Some((px, bw, bh));
            self.bg_blur = None;
            self.card_blur = None;
            diag(&format!("[bg] 已载入 {}x{} → {}x{}，模糊源 {}x{}", original_w, original_h, w, h, bw, bh));
            true
        }
    }

    /// 清空背景图（重置背景时用）
    pub fn clear_bg(&mut self) {
        self.bg = None;
        self.bg_blur = None;
        self.card_blur = None;
        self.bg_px = None;
        self.bg_size = (0.0, 0.0);
    }

    /// 隐藏到托盘/后台时释放背景与模糊缓存，配置路径仍保留。
    pub fn suspend_background(&mut self) {
        self.bg = None;
        self.bg_blur = None;
        self.card_blur = None;
        self.bg_px = None;
        self.bg_size = (0.0, 0.0);
        unsafe {
            // 仅在隐藏时丢弃设备内部闲置缓存，恢复绘制时由 DirectX 重建。
            if let Ok(device)=self.d2d.GetDevice(){device.ClearResources(0);}
            self.ctx.ClearState();
            if let Ok(device)=self.dev.cast::<windows::Win32::Graphics::Dxgi::IDXGIDevice3>(){device.Trim();}
        }
    }

    /// 窗口重新显示时按已保存路径恢复背景缓存。
    pub fn resume_background(&mut self, path: &str, bg_blur: f32, sheet_blur: f32) -> bool {
        if path.is_empty() || !self.load_bg(path) {
            return false;
        }
        self.refresh_blurs(bg_blur, sheet_blur);
        true
    }

    pub fn background_loaded(&self) -> bool { self.bg.is_some() }

    /// 全窗半透明黑色蒙层（背景蒙层；与是否有背景图无关，始终生效）
    pub fn scrim(&self, w: f32, h: f32, alpha: f32) {
        self.scrim_colored(w, h, alpha, 0x00000000)
    }

    /// 带颜色的蒙层：浅色主题用白色"雾化"，深色主题用黑色压暗
    pub fn scrim_colored(&self, w: f32, h: f32, alpha: f32, color: Color) {
        if alpha <= 0.001 || w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            if let Some(br) = self.brush(color, alpha.min(0.9)) {
                self.d2d.FillRectangle(
                    &windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                        left: 0.0,
                        top: 0.0,
                        right: w,
                        bottom: h,
                    },
                    &br,
                );
            }
        }
    }

    /// 生成一张模糊位图（可分离盒式模糊两遍，近似高斯）；半径 = level/100*24 px
    fn make_blur(&mut self, level: f32) -> Option<ID2D1Bitmap1> {
        let (px, w, h) = self.bg_px.clone()?;
        let r = ((level / 100.0) * 24.0).round() as usize;
        if r == 0 {
            diag(&format!("[bg] make_blur level={} r=0 跳过", level));
            return None;
        }
        let (w, h) = (w as usize, h as usize);
        let mut a = px;
        let mut b = vec![0u8; a.len()];
        for _ in 0..2 {
            for y in 0..h {
                let row = y * w * 4;
                for x in 0..w {
                    let (mut s0, mut s1, mut s2, mut s3, mut n) = (0u32, 0u32, 0u32, 0u32, 0u32);
                    let lo = x.saturating_sub(r);
                    let hi = (x + r).min(w - 1);
                    for k in lo..=hi {
                        let i = row + k * 4;
                        s0 += a[i] as u32;
                        s1 += a[i + 1] as u32;
                        s2 += a[i + 2] as u32;
                        s3 += a[i + 3] as u32;
                        n += 1;
                    }
                    let o = row + x * 4;
                    b[o] = (s0 / n) as u8;
                    b[o + 1] = (s1 / n) as u8;
                    b[o + 2] = (s2 / n) as u8;
                    b[o + 3] = (s3 / n) as u8;
                }
            }
            std::mem::swap(&mut a, &mut b);
            for x in 0..w {
                for y in 0..h {
                    let (mut s0, mut s1, mut s2, mut s3, mut n) = (0u32, 0u32, 0u32, 0u32, 0u32);
                    let lo = y.saturating_sub(r);
                    let hi = (y + r).min(h - 1);
                    for k in lo..=hi {
                        let i = (k * w + x) * 4;
                        s0 += a[i] as u32;
                        s1 += a[i + 1] as u32;
                        s2 += a[i + 2] as u32;
                        s3 += a[i + 3] as u32;
                        n += 1;
                    }
                    let o = (y * w + x) * 4;
                    b[o] = (s0 / n) as u8;
                    b[o + 1] = (s1 / n) as u8;
                    b[o + 2] = (s2 / n) as u8;
                    b[o + 3] = (s3 / n) as u8;
                }
            }
            std::mem::swap(&mut a, &mut b);
        }
        let props = D2D1_BITMAP_PROPERTIES1 {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
            bitmapOptions: D2D1_BITMAP_OPTIONS_NONE,
            ..Default::default()
        };
        unsafe {
            let res = self.d2d.CreateBitmap(
                D2D_SIZE_U {
                    width: w as u32,
                    height: h as u32,
                },
                Some(a.as_ptr() as *const core::ffi::c_void),
                (w * 4) as u32,
                &props,
            );
            match &res {
                Ok(_) => diag(&format!("[bg] make_blur ok {}x{} r={}", w, h, r)),
                Err(e) => diag(&format!("[bg] make_blur 失败 {e:?}")),
            }
            res.ok()
        }
    }

    /// 按当前配置重建两张模糊位图（背景模糊 / 登录区模糊）
    pub fn refresh_blurs(&mut self, bg_level: f32, card_level: f32) {
        self.bg_blur = self.make_blur(bg_level);
        self.card_blur = self.make_blur(card_level);
        diag(&format!("[bg] 模糊重建 bg={} card={}", bg_level, card_level));
    }

    /// 在卡片区域内按8DIP圆角裁剪背景；area=None 时铺满窗口。
    /// 半透明卡片不能掩掉先画出的方角，所以必须裁剪实际的背景绘制。
    pub fn draw_bg_in(
        &self,
        w: f32,
        h: f32,
        area: Option<(f32, f32, f32, f32)>,
        blurred: bool,
        veil: f32,
    ) -> bool {
        let pick = background_bitmap(
            self.bg.as_ref(), self.bg_blur.as_ref(), self.card_blur.as_ref(),
            blurred, area.is_some(),
        );
        let Some(b) = pick else { return false };
        if let Some((x0, y0, x1, y1)) = area {
            unsafe {
                let Ok(factory) = self.d2d.GetFactory() else { return false };
                let bounds = windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                    left: x0, top: y0, right: x1, bottom: y1,
                };
                let radius = 8.0f32.min(((x1 - x0).min(y1 - y0) / 2.0).max(0.0));
                let Ok(rounded) = factory.CreateRoundedRectangleGeometry(&D2D1_ROUNDED_RECT {
                    rect: bounds, radiusX: radius, radiusY: radius,
                }) else { return false };
                let Ok(mask) = rounded.cast() else { return false };
                let mut layer = windows::Win32::Graphics::Direct2D::D2D1_LAYER_PARAMETERS1 {
                    contentBounds: bounds,
                    geometricMask: std::mem::ManuallyDrop::new(Some(mask)),
                    maskAntialiasMode: windows::Win32::Graphics::Direct2D::D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
                    maskTransform: windows::Foundation::Numerics::Matrix3x2 {
                        M11: 1.0, M12: 0.0, M21: 0.0, M22: 1.0, M31: 0.0, M32: 0.0,
                    },
                    opacity: 1.0,
                    ..Default::default()
                };
                self.d2d.PushLayer(&layer, None);
                let ok = self.blit(b, w, h, veil);
                self.d2d.PopLayer();
                std::mem::ManuallyDrop::drop(&mut layer.geometricMask);
                return ok;
            }
        }
        self.blit(b, w, h, veil)
    }

    /// 铺满窗口绘制背景图（等比裁切填充），veil 为黑色蒙层不透明度 0..1
    pub fn draw_bg(&self, w: f32, h: f32, veil: f32) -> bool {
        let Some(b) = &self.bg else { return false };
        self.blit(b, w, h, veil)
    }

    /// 把指定位图按 cover 方式铺满并叠加蒙层
    fn blit(&self, b: &ID2D1Bitmap1, w: f32, h: f32, veil: f32) -> bool {
        let (iw, ih) = self.bg_size;
        if iw <= 0.0 || ih <= 0.0 || w <= 0.0 || h <= 0.0 {
            return false;
        }
        // cover：取较大缩放比
        let sc = (w / iw).max(h / ih);
        let dw = iw * sc;
        let dh = ih * sc;
        let x = (w - dw) / 2.0;
        let y = (h - dh) / 2.0;
        unsafe {
            let _ = self.d2d.DrawBitmap(
                b,
                Some(&windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + dw,
                    bottom: y + dh,
                }),
                1.0,
                windows::Win32::Graphics::Direct2D::D2D1_INTERPOLATION_MODE_LINEAR,
                None,
                None,
            );
            if veil > 0.001 {
                let brush = self.brush(0x00000000, veil);
                if let Some(br) = brush {
                    self.d2d.FillRectangle(
                        &windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                            left: 0.0,
                            top: 0.0,
                            right: w,
                            bottom: h,
                        },
                        &br,
                    );
                }
            }
        }
        true
    }

    /// 从 HICON 生成 D2D 位图，供标题栏绘制真实 logo。
    /// 走 GDI DrawIconEx → 32bpp DIB → CreateBitmap，避免额外引入 WIC。
    /// 图片文件 → HICON（窗口/托盘用）+ 预乘像素（D2D 用）。
    /// `LoadImageW` 只能读 .ico，png/jpg 必须走这里。
    pub fn icon_from_image(path: &str, size: u32) -> Option<(isize, Vec<u8>, u32, u32)> {
        use windows::Win32::Graphics::Gdi::{
            CreateBitmap, CreateCompatibleDC, CreateDIBSection, DeleteDC, GetDC, ReleaseDC,
            BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        };
        use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, ICONINFO};
        let (px, w, h) = Self::decode_square(path, size)?;
        unsafe {
            let screen = GetDC(None);
            let mem = CreateCompatibleDC(screen);
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            let dib = match CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &mut bits, None, 0) {
                Ok(dib) => dib,
                Err(_) => {
                    let _ = DeleteDC(mem);
                    ReleaseDC(None, screen);
                    return None;
                }
            };
            if bits.is_null() {
                let _ = DeleteObject(HGDIOBJ(dib.0));
                let _ = DeleteDC(mem);
                ReleaseDC(None, screen);
                return None;
            }
            std::ptr::copy_nonoverlapping(px.as_ptr(), bits as *mut u8, (w * h * 4) as usize);
            let mask = CreateBitmap(w as i32, h as i32, 1, 1, None);
            let ii = ICONINFO {
                fIcon: windows::Win32::Foundation::BOOL(1),
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mask,
                hbmColor: dib,
            };
            let icon = CreateIconIndirect(&ii);
            // CreateIconIndirect 会复制两张位图，原句柄仍归本函数所有。
            let _ = DeleteObject(HGDIOBJ(mask.0));
            let _ = DeleteObject(HGDIOBJ(dib.0));
            let _ = DeleteDC(mem);
            ReleaseDC(None, screen);
            let icon = icon.ok()?;
            Some((icon.0 as isize, px, w, h))
        }
    }

    /// 解码任意图片（png/jpg/bmp）并缩放到 size×size，返回预乘 BGRA 像素。
    /// 图标选择框允许 png/jpg，但 LoadImageW 只认 .ico —— 这条路径就是给它们用的。
    pub fn decode_square(path: &str, size: u32) -> Option<(Vec<u8>, u32, u32)> {
        use windows::core::HSTRING;
        unsafe {
            use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
            let fac: IWICImagingFactory =
                CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;
            let dec = fac
                .CreateDecoderFromFilename(
                    &HSTRING::from(path),
                    None,
                    windows::Win32::Foundation::GENERIC_READ,
                    WICDecodeMetadataCacheOnLoad,
                )
                .ok()?;
            let frame = dec.GetFrame(0).ok()?;
            let scaler = fac.CreateBitmapScaler().ok()?;
            scaler
                .Initialize(
                    &frame,
                    size,
                    size,
                    windows::Win32::Graphics::Imaging::WICBitmapInterpolationModeHighQualityCubic,
                )
                .ok()?;
            let conv = fac.CreateFormatConverter().ok()?;
            let src: windows::Win32::Graphics::Imaging::IWICBitmapSource = scaler.cast().ok()?;
            conv.Initialize(
                &src,
                &windows::Win32::Graphics::Imaging::GUID_WICPixelFormat32bppPBGRA,
                WICBitmapDitherTypeNone,
                None,
                0.0,
                WICBitmapPaletteTypeCustom,
            )
            .ok()?;
            let mut px = vec![0u8; (size * size * 4) as usize];
            let rc = windows::Win32::Graphics::Imaging::WICRect {
                X: 0,
                Y: 0,
                Width: size as i32,
                Height: size as i32,
            };
            conv.CopyPixels(&rc, size * 4, &mut px).ok()?;
            Some((px, size, size))
        }
    }

    /// 用 BGRA（含 alpha）像素直接建 logo 位图。
    /// 走 DrawIconEx 会丢掉 alpha（边缘发黑），这里直接用 WIC 解出的预乘像素。
    pub fn load_logo_pixels(&mut self, px: &[u8], w: u32, h: u32) {
        if w == 0 || h == 0 || px.len() < (w * h * 4) as usize {
            return;
        }
        unsafe {
            let props = D2D1_BITMAP_PROPERTIES1 {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 96.0,
                dpiY: 96.0,
                bitmapOptions: D2D1_BITMAP_OPTIONS_NONE,
                ..Default::default()
            };
            if let Ok(b) = self.d2d.CreateBitmap(
                D2D_SIZE_U { width: w, height: h },
                Some(px.as_ptr() as *const core::ffi::c_void),
                w * 4,
                &props,
            ) {
                self.logo = Some(b);
            }
        }
    }

    pub fn load_logo(&mut self, hicon: HICON, size: u32) {
        if hicon.is_invalid() || size == 0 {
            return;
        }
        unsafe {
            let screen = GetDC(None);
            let mem = CreateCompatibleDC(screen);
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader.biSize = std::mem::size_of::<windows::Win32::Graphics::Gdi::BITMAPINFOHEADER>() as u32;
            bi.bmiHeader.biWidth = size as i32;
            bi.bmiHeader.biHeight = -(size as i32); // 自上而下
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB.0;
            let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
            let dib = match CreateDIBSection(mem, &bi, DIB_RGB_COLORS, &mut bits, None, 0) {
                Ok(h) if !bits.is_null() => h,
                _ => {
                    let _ = DeleteDC(mem);
                    ReleaseDC(None, screen);
                    return;
                }
            };
            let old = SelectObject(mem, HGDIOBJ(dib.0));
            let _ = DrawIconEx(mem, 0, 0, hicon, size as i32, size as i32, 0, None, DI_NORMAL);
            SelectObject(mem, old);

            let px = std::slice::from_raw_parts(bits as *const u8, (size * size * 4) as usize);
            let props = D2D1_BITMAP_PROPERTIES1 {
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: 96.0,
                dpiY: 96.0,
                bitmapOptions: D2D1_BITMAP_OPTIONS_NONE,
                ..Default::default()
            };
            if let Ok(bmp) = self.d2d.CreateBitmap(
                D2D_SIZE_U {
                    width: size,
                    height: size,
                },
                Some(px.as_ptr() as *const core::ffi::c_void),
                (size * 4) as u32,
                &props,
            ) {
                self.logo = Some(bmp);
            }

            let _ = DeleteObject(HGDIOBJ(dib.0));
            let _ = DeleteDC(mem);
            ReleaseDC(None, screen);
        }
    }

    /// 在 (x,y,w,h) 内绘制 logo；成功返回 true（失败时调用方可退回色块）
    pub fn draw_logo(&self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(b) = &self.logo else { return false };
        unsafe {
            let _ = self.d2d.DrawBitmap(
                b,
                Some(&windows::Win32::Graphics::Direct2D::Common::D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                }),
                1.0,
                windows::Win32::Graphics::Direct2D::D2D1_INTERPOLATION_MODE_LINEAR,
                None,
                None,
            );
        }
        true
    }

    pub fn set_dpi(&mut self, dpi: f32) {
        self.dpi = dpi;
        unsafe {
            self.d2d.SetDpi(dpi, dpi);
        }
    }
}
