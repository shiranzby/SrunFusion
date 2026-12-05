//! Explicit, read-only comparison of the production API socket with/without its
//! cancellation registration. No login, SMS, full configuration, or network writes.
use std::{net::{Ipv4Addr,SocketAddr,ToSocketAddrs},time::{Duration,Instant}};
use srun_vpn_core::{net::{self,Cancellation},run_server_probe};
fn main(){
    let args=std::env::args().skip(1).collect::<Vec<_>>();
    if args.len()!=3||args[0]!="--server-only"{eprintln!("--server-only <host> <source-IPv4>");std::process::exit(2);}
    let host=&args[1];let source=args[2].parse::<Ipv4Addr>().expect("source IPv4");
    let target=(host.as_str(),443).to_socket_addrs().unwrap().find_map(|address|match address{SocketAddr::V4(value)=>Some(*value.ip()),_=>None}).unwrap();
    for cancelled in [false,true]{
        let token=Cancellation::new();token.set_deadline(Some(Instant::now()+Duration::from_secs(20)));
        let result=if cancelled{net::with_cancel(&token,||run_server_probe(host,target,source))}else{run_server_probe(host,target,source)};
        let row=match result{Ok(report)=>serde_json::json!({"success":true,"authCode":report.login_auth.error_code,"passwordConfigCode":report.password_config.error_code}),Err(error)=>serde_json::json!({"success":false,"error":error.to_string()})};
        println!("{}",serde_json::json!({"cancellation":cancelled,"target":target.to_string(),"source":source.to_string(),"result":row,"loginPerformed":false,"smsRequested":false}));token.cancel();
    }
}
