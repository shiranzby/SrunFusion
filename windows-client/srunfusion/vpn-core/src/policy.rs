//! Parse published resources in memory. Never resolve campus names using OS DNS.
use crate::{config::Node, multiplex::ProxyConfig};
use smoltcp::wire::Ipv4Cidr;
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Default, Clone)]
pub struct FallbackPolicy {
    pub hosts: Vec<(String, Ipv4Addr)>,
    pub networks: Vec<String>,
}
impl FallbackPolicy {
    pub fn for_host(host: impl Into<String>, address: Ipv4Addr) -> Self {
        Self { hosts: vec![(host.into(),address)], networks: vec![format!("{address}/32")] }
    }
}

#[derive(Default, Clone)]
pub struct Policy {
    pub proxy: ProxyConfig,
    pub domains: Vec<String>,
    /// Some published hostname has no server-provided A record, or an explicit
    /// test fallback was supplied. UI must expose this limited resource coverage.
    pub limited: bool,
}
struct Entry { id:String, domain:Option<String>, networks:Vec<Ipv4Cidr>, ports:(u16,u16) }

fn visit<'a>(node:&'a Node,name:&str,out:&mut Vec<&'a Node>) {
    if node.name.eq_ignore_ascii_case(name) {out.push(node);}
    for child in &node.children {visit(child,name,out);}
}
pub fn canonical_domain(raw:&str)->Option<String> {
    let raw=raw.trim().split_once("://").map(|(_,tail)|tail).unwrap_or(raw.trim());
    let raw=raw.split(['/', '?', '#']).next()?.split(':').next()?.trim_matches('.').to_ascii_lowercase();
    let name=raw.strip_prefix("*.").unwrap_or(&raw);
    if raw.is_empty() || raw.len()>253 || raw.parse::<Ipv4Addr>().is_ok()
        || !name.split('.').all(|label|!label.is_empty()&&label.len()<=63&&!label.starts_with('-')&&!label.ends_with('-')&&label.bytes().all(|byte|byte.is_ascii_alphanumeric()||byte==b'-')) {return None;}
    Some(raw)
}
fn ports(value:Option<&str>)->Option<(u16,u16)> {
    let value=value.unwrap_or("").trim();
    if value.is_empty() {return Some((1,65535));}
    let (first,last)=value.split_once('~').unwrap_or((value,value));
    let first=first.trim().parse::<u16>().ok()?; let last=last.trim().parse::<u16>().ok()?;
    (first>0&&last>=first).then_some((first,last))
}
fn host(raw:&str)->(Option<String>,Vec<Ipv4Cidr>) {
    let raw=raw.trim();
    if let Ok(cidr)=raw.parse::<Ipv4Cidr>() {return (None,vec![cidr]);}
    if let Some((first,last))=raw.split_once('~') {
        if let (Ok(first),Ok(last))=(first.trim().parse::<Ipv4Addr>(),last.trim().parse::<Ipv4Addr>()) {return (None,range(first,last));}
        return (None,vec![]);
    }
    let value=raw.split_once("://").map(|(_,tail)|tail).unwrap_or(raw).split(['/', '?', '#']).next().unwrap_or("").split(':').next().unwrap_or("");
    if let Ok(address)=value.parse::<Ipv4Addr>() {return (None,vec![Ipv4Cidr::new(address,32)]);}
    (canonical_domain(value),vec![])
}
fn range(first:Ipv4Addr,last:Ipv4Addr)->Vec<Ipv4Cidr> {
    let mut first=u32::from(first) as u64; let last=u32::from(last) as u64; let mut out=Vec::new();
    while first<=last {
        let aligned=if first==0 {32} else {(first as u32).trailing_zeros()};
        let available=63-(last-first+1).leading_zeros();
        let bits=aligned.min(available); out.push(Ipv4Cidr::new(Ipv4Addr::from(first as u32),32-bits as u8)); first+=1u64<<bits;
    }
    out
}

impl Policy {
    pub fn from_xml(configuration:&[u8],resources:&[u8],fallback:Option<&FallbackPolicy>)->Result<Self,String> {
        let configuration=crate::config::parse(configuration).map_err(str::to_owned)?;
        let resources=crate::config::parse(resources).map_err(str::to_owned)?;
        let mut nodes=Vec::new(); visit(&resources,"Rc",&mut nodes);
        let mut entries=Vec::new();
        for node in nodes {
            let port_fields=node.attribute("port").unwrap_or("").split(';').collect::<Vec<_>>();
            for (index,value) in node.attribute("host").unwrap_or("").split(';').enumerate() {
                if value.trim().is_empty() {continue;}
                let field=if port_fields.len()==1{port_fields.first()}else{port_fields.get(index)};
                let Some(ports)=field.and_then(|value|ports(Some(value))) else {continue;};
                let (domain,networks)=host(value);
                entries.push(Entry {id:node.attribute("id").unwrap_or("").into(),domain,networks,ports});
            }
        }
        let mut dns=Vec::new(); visit(&resources,"Dns",&mut dns);
        let mut records=Vec::new();
        for node in dns {
            for record in node.attribute("data").unwrap_or("").split(';') {
                let Some((id,tail))=record.split_once(':') else {continue;};
                let Some((name,address))=tail.rsplit_once(':') else {continue;};
                let (Some(name),Ok(address))=(canonical_domain(name),address.trim().parse::<Ipv4Addr>()) else {continue;};
                if !address.is_unspecified()&&!address.is_multicast() {records.push((id.trim().to_owned(),name,address));}
            }
        }
        let mut policy=Self::default();
        let mut used=HashMap::new();
        for entry in &entries {
            if let Some(domain)=&entry.domain {
                policy.domains.push(domain.clone());
                policy.proxy.domain_ports.push((domain.clone(),entry.ports.0,entry.ports.1));
                let mut found=false;
                for (id,name,address) in &records {
                    if ProxyConfig::domain_matches(domain,name) && (entry.id.is_empty()||id==&entry.id) {
                        policy.proxy.host_overrides.insert(name.clone(),*address); policy.add(Ipv4Cidr::new(*address,32),entry.ports); used.insert(name.clone(),()); found=true;
                    }
                }
                if !found {policy.limited=true;}
            }
            for network in &entry.networks {policy.add(*network,entry.ports);}
        }
        for (_,name,address) in records {
            // A DNS record alone does not grant access to that address or all
            // ports. Only map records already covered by an explicit resource.
            if used.contains_key(&name)||policy.proxy.allowed_networks.iter().any(|network|network.contains_addr(&address)){
                policy.domains.push(name.clone());policy.proxy.host_overrides.insert(name,address);
            }
        }
        // DNS endpoints are published infrastructure. They remain private to the
        // tunnel; this iteration does not query them or alter Windows DNS.
        for tree in [&configuration,&resources] {
            let mut nodes=Vec::new(); visit(tree,"Dns",&mut nodes); visit(tree,"L3VPN",&mut nodes);
            for node in nodes {for key in ["dnsserver","iptunDns","iptunDnsBak"] {for address in node.value(key).unwrap_or("").split([';',',',' ']) {if let Ok(address)=address.parse::<Ipv4Addr>() {if !address.is_unspecified()&&!address.is_multicast()&&!policy.proxy.dns_servers.contains(&address){policy.proxy.dns_servers.push(address);}}}}}
        }
        policy.proxy.dns_servers.truncate(2);
        policy.limited=policy.proxy.domain_ports.iter().any(|(name,_,_)|!policy.proxy.host_overrides.contains_key(name)&&policy.proxy.dns_servers.is_empty());
        if let Some(fallback)=fallback {
            policy.limited=true;
            for value in &fallback.networks {let network=value.parse::<Ipv4Cidr>().map_err(|_|"invalid explicit fallback network")?; policy.add(network,(1,65535));}
            for (name,address) in &fallback.hosts {let name=canonical_domain(name).ok_or("invalid explicit fallback hostname")?; policy.domains.push(name.clone()); policy.proxy.host_overrides.insert(name,*address);}
        }
        policy.domains.sort(); policy.domains.dedup();
        if policy.proxy.allowed_networks.is_empty()&&(policy.proxy.domain_ports.is_empty()||policy.proxy.dns_servers.is_empty()){return Err("学校尚未下发可用 IPv4 资源，无法启动分流".into());}
        Ok(policy)
    }
    fn add(&mut self,network:Ipv4Cidr,ports:(u16,u16)) {if !self.proxy.allowed_networks.contains(&network) {self.proxy.allowed_networks.push(network);} self.proxy.allowed_ports.push((network,ports.0,ports.1));}
}

#[cfg(test)] mod tests {
    use super::*;
    #[test] fn parses_resource_ranges_dns_and_ports_without_fixed_school_host() {
        let policy=Policy::from_xml(b"<Config/>",br#"<Resource><Rcs><Rc id="1" host="portal.example.edu;10.2.0.8~10.2.0.15" port="443;80~81"/></Rcs><Dns data="1:portal.example.edu:10.2.0.7"/></Resource>"#,None).unwrap();
        assert_eq!(policy.proxy.host_overrides["portal.example.edu"],Ipv4Addr::new(10,2,0,7)); assert!(!policy.limited);
        assert!(policy.proxy.allowed_ports.iter().any(|(net,start,end)|net.contains_addr(&Ipv4Addr::new(10,2,0,13))&&*start==80&&*end==81));
        assert!(!policy.proxy.allowed_networks.iter().any(|net|net.contains_addr(&Ipv4Addr::new(10,2,0,16))));
    }
    #[test] fn unresolved_published_domain_is_limited_and_invalid_ports_do_not_widen() {
        let policy=Policy::from_xml(b"<Config/>",br#"<Resource><Rc host="app.example.edu;10.1.1.2;10.1.1.3" port="443;bad;80"/></Resource>"#,None).unwrap();
        assert!(policy.limited); assert!(!policy.proxy.allowed_networks.iter().any(|net|net.contains_addr(&Ipv4Addr::new(10,1,1,2))));
    }
    #[test] fn explicit_test_fallback_is_labeled_limited() {
        let fallback=FallbackPolicy::for_host("verify.example.edu",Ipv4Addr::new(10,3,0,5));
        let policy=Policy::from_xml(b"<Config/>",b"<Resource/>",Some(&fallback)).unwrap(); assert!(policy.limited); assert_eq!(policy.domains,vec!["verify.example.edu"]);
    }
    #[test] fn unrelated_dns_records_do_not_grant_networks_or_widen_ports() {
        let policy=Policy::from_xml(b"<Config/>",br#"<Resource><Rc id="1" host="10.2.3.4" port="443"/><Dns data="2:extra.example.edu:10.2.3.4;3:other.example.edu:10.3.4.5"/></Resource>"#,None).unwrap();
        assert_eq!(policy.proxy.allowed_ports.len(),1);assert_eq!(policy.proxy.allowed_ports[0].1,443);assert_eq!(policy.proxy.allowed_ports[0].2,443);
        assert!(policy.proxy.host_overrides.contains_key("extra.example.edu"));assert!(!policy.proxy.host_overrides.contains_key("other.example.edu"));assert_eq!(policy.proxy.allowed_networks.len(),1);
        assert!(Policy::from_xml(br#"<Config><Dns dnsserver="10.1.1.1"/></Config>"#,b"<Resource/>",None).is_err());
    }
    #[test] fn shared_port_and_missing_parallel_port_do_not_expand_to_all_ports() {
        let policy=Policy::from_xml(b"<Config/>",br#"<Resource><Rc host="10.2.3.4;10.2.3.5" port="443"/></Resource>"#,None).unwrap();
        assert_eq!(policy.proxy.allowed_ports.len(),2);assert!(policy.proxy.allowed_ports.iter().all(|(_,first,last)|*first==443&&*last==443));
        let policy=Policy::from_xml(b"<Config/>",br#"<Resource><Rc host="10.2.3.4;10.2.3.5;10.2.3.6" port="443;80"/></Resource>"#,None).unwrap();
        assert_eq!(policy.proxy.allowed_ports.len(),2);assert!(!policy.proxy.allowed_networks.iter().any(|network|network.contains_addr(&Ipv4Addr::new(10,2,3,6))));
        for bad in ["a..example.edu","-host.example.edu","foo.*.example.edu","*." ]{assert!(canonical_domain(bad).is_none());}
    }
    #[test] fn wildcard_resources_use_only_matching_dns_records_and_report_incomplete_coverage() {
        let policy=Policy::from_xml(b"<Config/>",br#"<Resource><Rc id="1" host="*.example.edu" port="443"/><Dns data="1:app.example.edu:10.2.3.4;1:unrelated.test:10.4.5.6"/></Resource>"#,None).unwrap();
        assert_eq!(policy.proxy.host_overrides["app.example.edu"],Ipv4Addr::new(10,2,3,4));assert!(!policy.proxy.host_overrides.contains_key("unrelated.test"));assert!(policy.limited);
    }
}
