//! 剪贴板读写（纯文本）。
//! 自绘输入框没有系统编辑能力，Ctrl+C/V/X 必须自己接。

use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::Foundation::{GlobalFree, HWND};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};

const CF_UNICODETEXT: u32 = 13;

pub fn set_text(owner: HWND, s: &str) -> Result<(), String> {
    // 先准备数据；分配失败不清空用户原有剪贴板。
    unsafe {
        if owner.is_null() { return Err("复制失败：窗口不可用".into()); }
        let units: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = units.len() * 2;
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if h.is_null() {
            return Err("复制失败：无法分配剪贴板内存".into());
        }
        let p = GlobalLock(h);
        if p.is_null() {
            GlobalFree(h);
            return Err("复制失败：无法锁定剪贴板内存".into());
        }
        std::ptr::copy_nonoverlapping(units.as_ptr() as *const u8, p as *mut u8, bytes);
        let _ = GlobalUnlock(h);
        // EmptyClipboard 以后 owner 必须非空，否则 SetClipboardData 必然失败。
        if OpenClipboard(owner) == 0 {
            GlobalFree(h);
            return Err("剪贴板正忙，请重试".into());
        }
        if EmptyClipboard() == 0 {
            CloseClipboard();
            GlobalFree(h);
            return Err("复制失败：无法取得剪贴板所有权".into());
        }
        let ok = !SetClipboardData(CF_UNICODETEXT, h).is_null();
        let _ = CloseClipboard();
        if ok {
            Ok(()) // 所有权已转给系统，不能再释放 h。
        } else {
            GlobalFree(h);
            Err("复制失败，请重试".into())
        }
    }
}

pub fn get_text() -> String {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return String::new();
        }
        let h = GetClipboardData(CF_UNICODETEXT);
        if h.is_null() {
            let _ = CloseClipboard();
            return String::new();
        }
        let p = GlobalLock(h);
        if p.is_null() {
            let _ = CloseClipboard();
            return String::new();
        }
        let pw = p as *const u16;
        let mut n = 0usize;
        let capacity = (GlobalSize(h) / 2).min(65535);
        while n < capacity && *pw.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(pw, n));
        let _ = GlobalUnlock(h);
        let _ = CloseClipboard();
        s
    }
}
