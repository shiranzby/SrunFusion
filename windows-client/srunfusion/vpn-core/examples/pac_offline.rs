//! Emit synthetic policy for the independent JavaScript PAC regression.
use srun_vpn_core::{pac::{self,FallbackPolicy},policy::{self,Policy}};
fn main(){
    let explicit=policy::FallbackPolicy::for_host("portal.example.edu", "10.2.3.4".parse().unwrap());
    let policy=Policy::from_xml(b"<Config/>",b"<Resource/>",Some(&explicit)).unwrap();
    let direct=pac::script("127.0.0.1:18082".parse().unwrap(),&policy,&["example.edu".into()],&FallbackPolicy::Direct).unwrap();
    let static_proxy=pac::script("127.0.0.1:18082".parse().unwrap(),&policy,&["example.edu".into()],&FallbackPolicy::Proxy("PROXY 127.0.0.1:7890".into())).unwrap();
    let original=pac::script("127.0.0.1:18082".parse().unwrap(),&policy,&["example.edu".into()],&FallbackPolicy::PacScript("var prefix='PROXY '; function FindProxyForURL(url,host) {if(host==='direct.test')return 'DIRECT'; return prefix+'127.0.0.1:7890';}".into())).unwrap();
    println!("{}",serde_json::json!({"direct":direct,"staticProxy":static_proxy,"originalPac":original}));
}
