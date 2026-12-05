//! C FFI boundary exposed to native SwiftUI/AppKit macOS frontend.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

use crate::config;
use crate::engine::EngineRuntime;
use crate::s4;

pub struct SrunFusionHandle {
    runtime: EngineRuntime,
}

static VERSION_CSTR: &[u8] = b"1.0.0\0";

fn to_c_string(s: String) -> *mut c_char {
    let clean = s.replace('\0', "");
    CString::new(clean)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

#[no_mangle]
pub extern "C" fn sf_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn sf_runtime_new(data_dir_utf8: *const c_char) -> *mut SrunFusionHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dir = if data_dir_utf8.is_null() {
            config::default_data_dir()
        } else {
            let s = unsafe { CStr::from_ptr(data_dir_utf8) }.to_string_lossy();
            if s.trim().is_empty() {
                config::default_data_dir()
            } else {
                PathBuf::from(s.as_ref())
            }
        };
        let handle = Box::new(SrunFusionHandle {
            runtime: EngineRuntime::start(dir),
        });
        Box::into_raw(handle)
    }));
    res.unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn sf_runtime_free(handle: *mut SrunFusionHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(handle));
    }));
}

#[no_mangle]
pub extern "C" fn sf_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(CString::from_raw(ptr));
    }));
}

#[no_mangle]
pub extern "C" fn sf_get_snapshot_json(handle: *mut SrunFusionHandle) -> *mut c_char {
    if handle.is_null() {
        return to_c_string("{}".into());
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let rt = unsafe { &(*handle).runtime };
        rt.snapshot_json()
    }));
    to_c_string(res.unwrap_or_else(|_| "{}".into()))
}

#[no_mangle]
pub extern "C" fn sf_dispatch_json(
    handle: *mut SrunFusionHandle,
    command_json_utf8: *const c_char,
) -> *mut c_char {
    if handle.is_null() || command_json_utf8.is_null() {
        return to_c_string(
            serde_json::json!({"ok": false, "message": "无效的运行时句柄或空命令"}).to_string(),
        );
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let cmd = unsafe { CStr::from_ptr(command_json_utf8) }.to_string_lossy();
        let rt = unsafe { &(*handle).runtime };
        let (ok, message) = rt.dispatch_json(&cmd);
        serde_json::json!({"ok": ok, "message": message}).to_string()
    }));
    to_c_string(res.unwrap_or_else(|_| {
        serde_json::json!({"ok": false, "message": "内部错误"}).to_string()
    }))
}

#[no_mangle]
pub extern "C" fn sf_encode_s4(user_utf8: *const c_char, seconds_of_day: u32) -> *mut c_char {
    if user_utf8.is_null() {
        return to_c_string(
            serde_json::json!({"ok": false, "error": "账号不能为空"}).to_string(),
        );
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let user = unsafe { CStr::from_ptr(user_utf8) }.to_string_lossy();
        match s4::encode_s4(&user, seconds_of_day) {
            Ok(encoded) => serde_json::json!({"ok": true, "encoded": encoded}).to_string(),
            Err(error) => serde_json::json!({"ok": false, "error": error}).to_string(),
        }
    }));
    to_c_string(res.unwrap_or_else(|_| {
        serde_json::json!({"ok": false, "error": "编码异常"}).to_string()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_s4_and_snapshot_roundtrip_cleanly() {
        let user = CString::new("100001@nchu").unwrap();
        let ptr = sf_encode_s4(user.as_ptr(), 3600);
        let text = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        sf_free_string(ptr);
        assert!(text.contains("\"ok\":true"));
        assert!(text.contains("{S4}f32"));

        let dir = std::env::temp_dir().join(format!("srunfusion-ffi-{}", std::process::id()));
        let cdir = CString::new(dir.to_string_lossy().as_bytes()).unwrap();
        let handle = sf_runtime_new(cdir.as_ptr());
        assert!(!handle.is_null());
        let snap_ptr = sf_get_snapshot_json(handle);
        let snap = unsafe { CStr::from_ptr(snap_ptr) }.to_string_lossy().into_owned();
        sf_free_string(snap_ptr);
        assert!(snap.contains("\"version\":\"1.0.0\""));
        sf_runtime_free(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
