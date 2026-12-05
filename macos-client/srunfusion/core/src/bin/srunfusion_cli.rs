//! Minimal SrunFusion macOS CLI utility for diagnostics and CI smoke verification.

use srunfusion_core::{ffi, macos_net, portal, s4, time_sync, vpn_bridge, VERSION};
use std::ffi::{CStr, CString};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("SrunFusion macOS Core v{}", VERSION);
        }
        Some("encode-s4") => {
            let user = args.get(1).map(String::as_str).unwrap_or("100001@nchu");
            let secs = args
                .get(2)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(3600);
            match s4::encode_s4(user, secs) {
                Ok(encoded) => println!("{}", encoded.replace("\r\n", "\\r\\n")),
                Err(err) => {
                    eprintln!("Error: {}", err);
                    std::process::exit(1);
                }
            }
        }
        Some("openssl-check") => {
            let (ok, hint) = vpn_bridge::check_openssl3();
            println!("openssl3_available={} detail={}", ok, hint);
        }
        Some("self-test") => {
            assert_eq!(s4::encode_s4("100001@nchu", 3600).unwrap(), "{S4}f32\r\n353434343435@nchu");
            assert_eq!(portal::sha1_hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
            assert!(time_sync::parse_http_date("Date: Sat, 05 Dec 2026 01:02:03 GMT").is_some());
            let _adapters = macos_net::list_adapters();
            let dir = std::env::temp_dir().join(format!("srunfusion-cli-smoke-{}", std::process::id()));
            let cdir = CString::new(dir.to_string_lossy().as_bytes()).unwrap();
            let h = ffi::sf_runtime_new(cdir.as_ptr());
            assert!(!h.is_null());
            let snap_ptr = ffi::sf_get_snapshot_json(h);
            let snap = unsafe { CStr::from_ptr(snap_ptr) }.to_string_lossy().into_owned();
            ffi::sf_free_string(snap_ptr);
            assert!(snap.contains("\"version\":\"1.0.0\""));
            ffi::sf_runtime_free(h);
            let _ = std::fs::remove_dir_all(&dir);
            let (ossl_ok, ossl_msg) = vpn_bridge::check_openssl3();
            println!("SrunFusion macOS Core self-test OK (version={}, openssl3={}, {})", VERSION, ossl_ok, ossl_msg);
        }
        _ => {
            eprintln!("Usage: srunfusion-cli [--version | encode-s4 <user> <secs> | openssl-check | self-test]");
            std::process::exit(2);
        }
    }
}
