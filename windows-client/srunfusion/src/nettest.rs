//! 联网链路的模拟自检（不需要真实校园网）。
//!
//! 做法：在本机起一个真实 TCP 服务端扮演深澜 portal，
//! 让 `portal::login()` 走**完全相同**的代码路径（XXTEA + 自定义 base64 + HMAC-MD5 + SHA1
//! + JSONP 解析 + 错误映射），只把 host 换成 `127.0.0.1:<端口>`。
//!
//! 因此它验证的是"链路能不能跑通、错误能不能正确返回"，而不是"校园网对不对"。
//!
//! 触发：`SRUN_NETTEST=<目录>`，结果写入 `<目录>\net_test.txt`。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::portal::{self, LoginParams};

fn read_headers(stream:&mut TcpStream)->std::io::Result<String>{
    let mut bytes=Vec::new();let mut buffer=[0u8;1024];
    while !bytes.windows(4).any(|part|part==b"\r\n\r\n"){
        let count=stream.read(&mut buffer)?;if count==0{return Err(std::io::ErrorKind::UnexpectedEof.into());}
        bytes.extend_from_slice(&buffer[..count]);if bytes.len()>16*1024{return Err(std::io::ErrorKind::InvalidData.into());}
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Clone)]
struct Plan {
    /// challenge 响应的 JSONP 内容（None = 返回不含 challenge 的响应）
    challenge: Option<String>,
    /// srun_portal 响应的 JSONP 内容
    portal: String,
    /// 收到请求后延迟多少毫秒再回（用于制造读超时）
    delay_ms: u64,
}

/// 起一个一次性 mock 服务端，返回端口 + 收到的最后一个请求行 + 线程句柄
fn spawn(plan: Plan) -> (u16, Arc<Mutex<String>>, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen2 = seen.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    l.set_nonblocking(true).expect("mock nonblocking");
    let h = std::thread::spawn(move || {
        // 一次登录 = get_challenge + srun_portal 两个请求
        for _ in 0..2 {
            let mut s = loop {
                if stop2.load(Ordering::Relaxed) { return; }
                match l.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            };
            let _ = s.set_nonblocking(false);
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let Ok(req)=read_headers(&mut s)else{return};
            let first = req.lines().next().unwrap_or("").to_string();
            if let Ok(mut g) = seen2.lock() {
                *g = first.clone();
            }
            let is_challenge = first.contains("get_challenge");
            let body = if is_challenge {
                plan.challenge
                    .clone()
                    .unwrap_or_else(|| "jsonp({\"error\":\"no_token\"})".into())
            } else {
                plan.portal.clone()
            };
            for _ in 0..plan.delay_ms.div_ceil(10) {
                if stop2.load(Ordering::Relaxed) { return; }
                std::thread::sleep(Duration::from_millis(10));
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.as_bytes().len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    (port, seen, stop, h)
}

fn challenge_ok() -> String {
    "jsonp({\"challenge\":\"tok0123456789\",\"client_ip\":\"10.20.30.40\",\"error\":\"ok\"})".into()
}

struct Case {
    name: &'static str,
    plan: Plan,
    expect: &'static str,
    expect_ok: bool,
    /// 附加检查：请求行里必须出现这些片段（证明协议字段拼装正确）
    must_contain: &'static [&'static str],
}

// 独立 Go XEncode + 标准库 HMAC/MD5/SHA1 计算；仅合成账号和固定 challenge。
const LOGIN_VECTOR: &[&str] = &[
    "chksum=3e4ba05a97038017a1573c11505b4a9ec5c6162e",
    "password=%7BMD5%7D650df9d1572f262501588abb0f7aad8f",
    "info=%7BSRBX1%7DHBtuQDsD%2FPd5RMp9NAXdocCYvOCA%2BRHjNzV7mHjlOyITci7h8L1Cn%2Fi481ljWzhJFHkyx9i6F4wmU4PphqUm4CcjQONQrb5YFryjpiFTcmi6XYzBqnrrQ53F4xzzz%2FcEv4ffpwFx6nLY0Ntp6Xi1U%2BR%2B%2FtY%3D",
    "action=login",
];

fn params(host: &str) -> LoginParams<'_> {
    LoginParams {
        host,
        local_ip: None,
        user: "synthetic@stu.example",
        pwd: "test-pwd",
        ac_id: "1",
        n: "200",
        type_field: "1",
    }
}

/// 跑全部场景，返回 (全通过, 报告文本)
pub fn run(dir: &str) -> (bool, String) {
    let cases = vec![
        Case {
            name: "1 正常认证",
            plan: Plan { challenge: Some(challenge_ok()), portal: "jsonp({\"error\":\"ok\",\"res\":\"ok\"})".into(), delay_ms: 0 },
            expect: "认证成功",
            expect_ok: true,
            must_contain: LOGIN_VECTOR,
        },
        Case {
            name: "2 密码错误 E2553",
            plan: Plan { challenge: Some(challenge_ok()), portal: "jsonp({\"error\":\"E2553\",\"sysmsg\":\"E2553\"})".into(), delay_ms: 0 },
            expect: "密码错误",
            expect_ok: false,
            must_contain: &[],
        },
        Case {
            name: "3 账号已在线 E2620",
            plan: Plan { challenge: Some(challenge_ok()), portal: "jsonp({\"error\":\"E2620\",\"sysmsg\":\"E2620\"})".into(), delay_ms: 0 },
            expect: "已在其他设备在线",
            expect_ok: false,
            must_contain: &[],
        },
        Case {
            name: "4 服务器繁忙 E3005",
            plan: Plan { challenge: Some(challenge_ok()), portal: "jsonp({\"error\":\"E3005\",\"sysmsg\":\"E3005\"})".into(), delay_ms: 0 },
            expect: "认证服务器繁忙",
            expect_ok: false,
            must_contain: &[],
        },
        Case {
            name: "5 返回非 JSON（门户拦截页）",
            plan: Plan { challenge: Some(challenge_ok()), portal: "<html>portal error</html>".into(), delay_ms: 0 },
            expect: "响应异常",
            expect_ok: false,
            must_contain: &[],
        },
        Case {
            name: "6 challenge 不下发 token",
            plan: Plan { challenge: Some("jsonp({\"error\":\"E9999\"})".into()), portal: "jsonp({})".into(), delay_ms: 0 },
            expect: "获取 challenge 失败",
            expect_ok: false,
            must_contain: &[],
        },
        Case {
            name: "7 端口无人监听（连接被拒）",
            plan: Plan { challenge: None, portal: String::new(), delay_ms: 0 },
            expect: "连接失败",
            expect_ok: false,
            must_contain: &[],
        },
        Case {
            name: "8 服务端不响应（读超时）",
            plan: Plan { challenge: Some(challenge_ok()), portal: "jsonp({})".into(), delay_ms: 9000 },
            expect: "超时",
            expect_ok: false,
            must_contain: &[],
        },
    ];

    let mut out = String::new();
    let mut all_ok = true;

    for c in cases {
        let (result, last_req) = if c.name.starts_with("7 ") {
            // 拿一个刚释放的端口，保证没人监听
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let p = l.local_addr().unwrap().port();
            drop(l);
            (portal::login(&params(&format!("127.0.0.1:{}", p))), String::new())
        } else {
            let (port, seen, stop, worker) = spawn(c.plan.clone());
            let r = portal::login(&params(&format!("127.0.0.1:{}", port)));
            stop.store(true, Ordering::Relaxed);
            let joined = worker.join().is_ok();
            let s = seen.lock().map(|g| g.clone()).unwrap_or_default();
            (if joined { r } else { Err("模拟服务线程异常".into()) }, s)
        };

        let shown = match &result {
            Ok(m) => format!("OK  {}", m),
            Err(e) => format!("ERR {}", e),
        };
        let mut ok = match &result {
            Err(e) => !c.expect_ok && e.contains(c.expect),
            Ok(m) => c.expect_ok && m.contains(c.expect),
        };
        let mut extra = String::new();

        for frag in c.must_contain {
            if !last_req.contains(frag) {
                ok = false;
                extra.push_str(&format!("  [缺字段 {}]", frag));
            }
        }
        if !c.must_contain.is_empty() {
            extra.push_str(&format!("\n     请求行: {}", last_req.chars().take(160).collect::<String>()));
        }

        all_ok &= ok;
        out.push_str(&format!(
            "[{}] {}\n    期望含「{}」 → {}{}\n",
            if ok { "PASS" } else { "FAIL" },
            c.name,
            c.expect,
            shown,
            extra
        ));
    }

    // ── PPPoE 拨号的模拟（rasdial 在无真实连接时无法验成功分支）──
    let previous_simulation = std::env::var_os("SRUN_SIM_RAS");
    for (env, expect, label) in [
        ("ok", "已连接", "9 PPPoE 模拟：拨号成功"),
        ("err:691", "用户名或密码错误", "10 PPPoE 模拟：691 密码错"),
        ("err:623", "找不到宽带连接", "11 PPPoE 模拟：623 无条目"),
    ] {
        std::env::set_var("SRUN_SIM_RAS", env);
        let r = crate::ras_dial("srun-pppoe", "synthetic@stu.example", "");
        if let Some(previous) = &previous_simulation {
            std::env::set_var("SRUN_SIM_RAS", previous);
        } else {
            std::env::remove_var("SRUN_SIM_RAS");
        }
        let ok = match &r {
            Ok(m) => env == "ok" && m.contains(expect),
            Err(e) => env != "ok" && e.contains(expect),
        };
        all_ok &= ok;
        let shown = match &r {
            Ok(m) => format!("OK  {}", m),
            Err(e) => format!("ERR {}", e),
        };
        out.push_str(&format!("[{}] {}\n    期望含「{}」 → {}\n", if ok { "PASS" } else { "FAIL" }, label, expect, shown));
    }

    out.push_str(&format!("\n总计：{}\n", if all_ok { "ALL PASS" } else { "存在失败" }));
    let _ = std::fs::write(format!("{}\\net_test.txt", dir), &out);
    (all_ok, out)
}

/// 提供给自检的原始 socket 版本探针（打不通时能直接看到是 DNS 还是连接问题）
#[allow(dead_code)]
pub fn probe_tcp(host: &str, port: u16) -> Result<(), String> {
    TcpStream::connect_timeout(
        &format!("{}:{}", host, port).parse().map_err(|e| format!("{:?}", e))?,
        Duration::from_secs(3),
    )
    .map(|_| ())
    .map_err(|e| format!("{:?}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_worker_stops_when_login_returns_before_second_request() {
        let plan = Plan { challenge: None, portal: String::new(), delay_ms: 0 };
        let (port, _, stop, worker) = spawn(plan);
        let result = portal::login(&params(&format!("127.0.0.1:{}", port)));
        assert!(result.is_err());
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
    }

    #[test]
    fn real_login_request_matches_independent_signature_and_info_vectors() {
        let plan = Plan { challenge: Some(challenge_ok()), portal: "jsonp({\"error\":\"ok\"})".into(), delay_ms: 0 };
        let (port, seen, stop, worker) = spawn(plan);
        let result = portal::login(&params(&format!("127.0.0.1:{}", port)));
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        assert!(result.is_ok());
        let request = seen.lock().unwrap();
        for part in LOGIN_VECTOR { assert!(request.contains(part), "missing fixed vector {}", part); }
    }
}

#[cfg(test)]mod transport_tests{
    use super::*;
    #[test]fn mock_http_consumes_headers_across_transport_read_boundaries(){
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap();
        let server=std::thread::spawn(move||{let(mut peer,_)=listener.accept().unwrap();peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();let request=read_headers(&mut peer).unwrap();assert!(request.starts_with("GET /cgi-bin/get_challenge?"));assert!(request.ends_with("\r\n\r\n"));assert!(request.len()>2048);peer.write_all(b"ok").unwrap();});
        let mut client=TcpStream::connect(address).unwrap();client.write_all(b"GET /cgi-bin/").unwrap();client.write_all(b"get_challenge?test=1 HTTP/1.1\r\nX-Long: ").unwrap();client.write_all(&vec![b'x';4096]).unwrap();client.write_all(b"\r\nConnection: close\r\n\r\n").unwrap();let mut result=String::new();client.read_to_string(&mut result).unwrap();assert_eq!(result,"ok");server.join().unwrap();
    }
}
