//! Read-only loopback PAC endpoint; this module never installs a system proxy.
use crate::policy::Policy;
use std::io::{self,Read,Write};
use std::net::{Ipv4Addr,SocketAddr,TcpListener};
use std::sync::{atomic::{AtomicBool,AtomicU64,Ordering},Arc};
use std::time::{Duration,Instant};

#[derive(Clone,Default)]
pub enum FallbackPolicy {#[default] Direct,Proxy(String),PacScript(String)}

pub fn script(proxy:SocketAddr,policy:&Policy,suffixes:&[String],fallback:&FallbackPolicy)->io::Result<String> {
    if !proxy.ip().is_loopback() {return Err(io::Error::new(io::ErrorKind::InvalidInput,"PAC proxy must be loopback"));}
    let (preamble,internet_return)=match fallback {
        FallbackPolicy::Direct=>(String::new(),"\"DIRECT\"".to_owned()),
        FallbackPolicy::Proxy(value)=>{
            if value.is_empty()||value.len()>1024 || !value.bytes().all(|byte|(32..127).contains(&byte)) {return Err(io::Error::new(io::ErrorKind::InvalidInput,"invalid internet PAC result"));}
            (String::new(),serde_json::to_string(value).unwrap())
        },
        FallbackPolicy::PacScript(value)=>{
            if value.len()>1024*1024||!value.contains("FindProxyForURL") {return Err(io::Error::new(io::ErrorKind::InvalidInput,"existing PAC is missing its entry or exceeds 1 MiB"));}
            // The existing declaration lives in its own function scope. The
            // outer campus branch runs first and never invokes a direct fallthrough.
            (format!("var __srunOriginalPAC = (function() {{\n{value}\n; return FindProxyForURL;\n}})();\n"),"__srunOriginalPAC(url, host)".into())
        },
    };
    let mut output=format!("{preamble}function FindProxyForURL(url, host) {{\n  host = host.toLowerCase();\n");
    let result=serde_json::to_string(&format!("PROXY {proxy}")).unwrap();
    for domain in &policy.domains {
        if let Some(suffix)=domain.strip_prefix("*.") {
            let exact=serde_json::to_string(suffix).unwrap(); let dotted=serde_json::to_string(&format!(".{suffix}")).unwrap();
            output.push_str(&format!("  if (host === {exact} || dnsDomainIs(host, {dotted})) return {result};\n"));
        } else {output.push_str(&format!("  if (host === {}) return {result};\n",serde_json::to_string(domain).unwrap()));}
    }
    for suffix in suffixes {
        let suffix=crate::policy::canonical_domain(suffix).ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"invalid campus suffix"))?;
        let exact=serde_json::to_string(&suffix).unwrap(); let dotted=serde_json::to_string(&format!(".{suffix}")).unwrap();
        output.push_str(&format!("  if (host === {exact} || dnsDomainIs(host, {dotted})) return {result};\n"));
    }
    output.push_str("  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host)) {\n");
    for network in &policy.proxy.allowed_networks {
        let bits=network.prefix_len(); let mask=if bits==0 {0} else {u32::MAX<<(32-bits)};
        output.push_str(&format!("    if (isInNet(host, \"{}\", \"{}\")) return {result};\n",network.address(),Ipv4Addr::from(mask)));
    }
    output.push_str(&format!("  }}\n  return {internet_return};\n}}\n"));
    Ok(output)
}

#[derive(Clone,Debug,Default)]
pub struct Stats{pub requests:u64,pub served:u64,pub rejected:u64,pub write_errors:u64,pub request_forms:u64,pub body_bytes:u64}
#[derive(Default)]struct Metrics{requests:AtomicU64,served:AtomicU64,rejected:AtomicU64,write_errors:AtomicU64,forms:AtomicU64}
pub struct PacServer {pub url:String, stop:Arc<AtomicBool>, metrics:Arc<Metrics>,body_bytes:u64,thread:Option<std::thread::JoinHandle<()>>}
impl PacServer {
    pub fn stats(&self)->Stats{Stats{requests:self.metrics.requests.load(Ordering::Relaxed),served:self.metrics.served.load(Ordering::Relaxed),rejected:self.metrics.rejected.load(Ordering::Relaxed),write_errors:self.metrics.write_errors.load(Ordering::Relaxed),request_forms:self.metrics.forms.load(Ordering::Relaxed),body_bytes:self.body_bytes}}
    pub fn start(proxy:SocketAddr,policy:&Policy,suffixes:&[String],fallback:&FallbackPolicy)->io::Result<Self> {
        let body=script(proxy,policy,suffixes,fallback)?;
        let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0))?; listener.set_nonblocking(true)?;
        let url=format!("http://{}/proxy.pac",listener.local_addr()?);
        let stop=Arc::new(AtomicBool::new(false)); let worker_stop=stop.clone();
        let metrics=Arc::new(Metrics::default());let worker_metrics=metrics.clone();let body_bytes=body.len()as u64;
        let thread=std::thread::Builder::new().name("vpn-pac".into()).spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream,_))=>{
                        let _=stream.set_nonblocking(false);
                        worker_metrics.requests.fetch_add(1,Ordering::Relaxed);
                        let _=stream.set_read_timeout(Some(Duration::from_millis(200))); let _=stream.set_write_timeout(Some(Duration::from_millis(200)));
                        let mut bytes=Vec::new(); let end=Instant::now()+Duration::from_millis(500);
                        while bytes.len()<4096&&Instant::now()<end&&!worker_stop.load(Ordering::Acquire) {
                            let mut part=[0u8;1024]; match stream.read(&mut part) {Ok(0)|Err(_)=>break,Ok(count)=>bytes.extend_from_slice(&part[..count])}
                            if bytes.windows(4).any(|part|part==b"\r\n\r\n") {break;}
                        }
                        let valid=bytes.starts_with(b"GET /proxy.pac HTTP/1.")&&bytes.windows(4).any(|part|part==b"\r\n\r\n");
                        let form=if bytes.starts_with(b"GET /proxy.pac HTTP/1."){1}else if bytes.starts_with(b"GET http:"){2}else if bytes.starts_with(b"HEAD "){4}else{8};worker_metrics.forms.fetch_or(form,Ordering::Relaxed);
                        if valid{worker_metrics.served.fetch_add(1,Ordering::Relaxed);}else{worker_metrics.rejected.fetch_add(1,Ordering::Relaxed);}
                        let (status,content)=if valid {("200 OK",body.as_str())}else{("404 Not Found","")};
                        let reply=format!("HTTP/1.1 {status}\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",content.len());if stream.write_all(reply.as_bytes()).is_err(){worker_metrics.write_errors.fetch_add(1,Ordering::Relaxed);}
                    }
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(20)),
                    Err(_)=>break,
                }
            }
        })?;
        Ok(Self {url,stop,metrics,body_bytes,thread:Some(thread)})
    }
}
impl Drop for PacServer {fn drop(&mut self){self.stop.store(true,Ordering::Release);if let Some(thread)=self.thread.take(){let _=thread.join();}}}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn campus_has_no_direct_fallback_and_literal_ip_rules_do_not_dns_resolve() {
        let fallback=crate::policy::FallbackPolicy::for_host("app.example.edu",Ipv4Addr::new(10,9,0,2));
        let policy=Policy::from_xml(b"<Config/>",b"<Resource/>",Some(&fallback)).unwrap();
        let value=script("127.0.0.1:18082".parse().unwrap(),&policy,&["example.edu".into()],&FallbackPolicy::Proxy("PROXY 127.0.0.1:7890".into())).unwrap();
        assert!(value.contains("return \"PROXY 127.0.0.1:18082\";")); assert!(!value.contains("; DIRECT")); assert!(!value.contains("dnsResolve(")); assert!(!value.contains("return \"DIRECT\""));
    }
    #[test] fn read_only_endpoint_serves_generated_script() {
        let policy=Policy::default(); let server=PacServer::start("127.0.0.1:18082".parse().unwrap(),&policy,&[],&FallbackPolicy::Direct).unwrap();
        let address=server.url.trim_start_matches("http://").trim_end_matches("/proxy.pac");
        let mut client=std::net::TcpStream::connect(address).unwrap(); client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap(); let mut response=String::new(); client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200")); assert!(response.contains("FindProxyForURL"));
        let stats=server.stats();assert_eq!(stats.requests,1);assert_eq!(stats.served,1);assert_eq!(stats.rejected,0);assert_eq!(stats.write_errors,0);assert_eq!(stats.request_forms,1);assert!(stats.body_bytes>50);
    }
}
