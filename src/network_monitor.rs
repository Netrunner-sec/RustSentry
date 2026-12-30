use serde::{Serialize,Deserialize};
use std::{collections::BTreeSet,io::{self,Read},path::Path,net::IpAddr};
const MAX:usize=1024*1024;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid network snapshot")}
fn address(s:&str)->bool{s.split_once('%').map_or(s,|(a,_)|a).parse::<IpAddr>().is_ok()}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq,PartialOrd,Ord)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {pub protocol:String,pub local_address:String,pub local_port:u16,pub remote_address:Option<String>,pub remote_port:Option<u16>,pub state:Option<String>,pub pid:u32}
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {pub schema_version:u32,pub items:Vec<Endpoint>}
#[derive(Debug,PartialEq,Eq)]
pub enum Event {Appeared(Endpoint),Disappeared(Endpoint)}
impl Snapshot {
 pub fn validate(&self)->io::Result<()> {if self.schema_version!=1 || self.items.len()>16384 || self.items.iter().any(|e| !address(&e.local_address)||match e.protocol.as_str(){"tcp"=>!e.remote_address.as_deref().is_some_and(address)||e.remote_port.is_none()||!e.state.as_ref().is_some_and(|s|!s.is_empty()&&s.len()<=64),"udp"=>e.remote_address.is_some()||e.remote_port.is_some()||e.state.is_some(),_=>true}){return Err(invalid())}Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>MAX{return Err(invalid())}let s:Self=serde_json::from_slice(b).map_err(|_|invalid())?;s.validate()?;Ok(s)}
 pub fn json(&self)->io::Result<Vec<u8>>{self.validate()?;let b=serde_json::to_vec(self).map_err(|_|invalid())?;if b.len()>MAX{return Err(invalid())}Ok(b)}
 pub fn listeners(&self)->Vec<&Endpoint>{self.items.iter().filter(|e|e.protocol=="tcp"&&e.state.as_deref()==Some("Listen")).collect()}
 pub fn by_pid(&self,pid:u32)->Vec<&Endpoint>{self.items.iter().filter(|e|e.pid==pid).collect()}
 pub fn counts(&self)->(usize,usize){(self.items.iter().filter(|e|e.protocol=="tcp").count(),self.items.iter().filter(|e|e.protocol=="udp").count())}
 pub fn diff(&self,next:&Self)->io::Result<Vec<Event>>{self.validate()?;next.validate()?;let a:BTreeSet<_>=self.items.iter().collect();let b:BTreeSet<_>=next.items.iter().collect();let mut out=Vec::new();for e in a.difference(&b){out.push(Event::Disappeared((**e).clone()));}for e in b.difference(&a){out.push(Event::Appeared((**e).clone()));}Ok(out)}
 pub fn save_encrypted(&self,path:&Path,key:&[u8;32])->io::Result<()>{let b=zeroize::Zeroizing::new(self.json()?);crate::storage::store(path,key,&b)}
}
#[cfg(windows)]
pub fn collect()->io::Result<Snapshot>{use std::os::windows::process::CommandExt;use std::process::{Command,Stdio};use std::time::{Instant,Duration};let root=std::env::var_os("SystemRoot").ok_or_else(invalid)?;let exe=std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");if !exe.is_absolute(){return Err(invalid())}let mut child=Command::new(exe).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",include_str!("network_monitor.ps1")]).creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;let stdout=child.stdout.take().ok_or_else(invalid)?;let reader=std::thread::spawn(move||{let mut b=Vec::new();stdout.take((MAX+1) as u64).read_to_end(&mut b)?;Ok::<_,io::Error>(b)});let start=Instant::now();let status=loop{match child.try_wait(){Ok(Some(s))=>break s,Ok(None) if start.elapsed()<Duration::from_secs(45)=>std::thread::sleep(Duration::from_millis(50)),_=>{let _=child.kill();let _=child.wait();return Err(io::Error::other("network collector timeout or failure"))}}};if !status.success(){return Err(io::Error::other("network collector failed"))}let b=reader.join().map_err(|_|invalid())??;let s=Snapshot::parse(&b)?;Ok(s)}
