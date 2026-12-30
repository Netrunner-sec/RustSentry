use serde::Serialize;
use std::{io,path::Path,time::{SystemTime,UNIX_EPOCH}};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Collector { Process, Network, Events, Persistence }
impl Collector {
 pub fn next(self)->Self {match self {Self::Process=>Self::Network,Self::Network=>Self::Events,Self::Events=>Self::Persistence,Self::Persistence=>Self::Process}}
 pub fn name(self)->&'static str {match self {Self::Process=>"process",Self::Network=>"network",Self::Events=>"events",Self::Persistence=>"persistence"}}
}
#[derive(Serialize)]
pub struct Report {pub schema_version:u32,pub timestamp:u64,pub collector:&'static str,pub status:&'static str,pub records:Option<usize>,pub alerts:Option<usize>,pub channels_ok:Option<usize>}
impl Report {
 pub fn new(c:Collector,now:u64,result:io::Result<(usize,Option<usize>,Option<usize>)>)->Self {
 let (status,records,alerts,channels_ok)=match result {Ok((n,a,k))=>("collected",Some(n),a,k),Err(_)=>("unavailable",None,None,None)};
 Self{schema_version:1,timestamp:now,collector:c.name(),status,records,alerts,channels_ok}
 }
 pub fn write(&self,dir:&Path)->io::Result<()> {let bytes=serde_json::to_vec_pretty(self).map_err(io::Error::other)?;std::fs::write(dir.join(format!("{}.json",self.collector)),bytes)}
}
#[cfg(windows)]
pub fn cycle(c:Collector,dir:&Path)->io::Result<()> {
 let result=(||->io::Result<(usize,Option<usize>,Option<usize>)>{match c {
 Collector::Process=>Ok((crate::process_monitor::collect()?.items.len(),None,None)),
 Collector::Network=>Ok((crate::network_monitor::collect()?.items.len(),None,None)),
 Collector::Persistence=>Ok((crate::registry_monitor::collect()?.items.len(),None,None)),
 Collector::Events=>{let s=crate::security_events::collect()?;let a=crate::detection_rules::Rules::builtin()?.evaluate(&s)?;Ok((s.items.len(),Some(a.len()),Some(s.channels.iter().filter(|x|x.status=="ok").count()))) }
 }})();
 let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_secs();Report::new(c,now,result).write(dir)
}
