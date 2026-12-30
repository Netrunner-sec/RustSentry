use serde::{Serialize,Deserialize};
use std::{collections::BTreeSet,io::{self,Read},path::Path};
const MAX:usize=1048576;
const CHANNELS:[&str;5]=["Security","System","Application","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-Sysmon/Operational"];
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid event snapshot")}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry{pub channel:String,pub record_id:u64,pub event_id:u32,pub provider:String,pub timestamp:String,pub level:u32}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Channel{pub channel:String,pub status:String}
#[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot{pub schema_version:u32,pub items:Vec<Entry>,pub channels:Vec<Channel>}
impl Snapshot{
 pub fn validate(&self)->io::Result<()>{if self.schema_version!=1||self.items.len()>500||self.channels.len()!=5{return Err(invalid())}let mut channels=BTreeSet::new();for c in &self.channels{if !CHANNELS.contains(&c.channel.as_str())||!matches!(c.status.as_str(),"ok"|"disabled"|"unavailable")||!channels.insert(&c.channel){return Err(invalid())}}let mut seen=BTreeSet::new();for e in &self.items{if !CHANNELS.contains(&e.channel.as_str())||e.record_id==0||e.provider.is_empty()||e.provider.len()>1024||e.timestamp.is_empty()||e.timestamp.len()>64||e.level>255||!seen.insert((&e.channel,e.record_id,&e.timestamp)){return Err(invalid())}}Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>MAX{return Err(invalid())}let s:Self=serde_json::from_slice(b).map_err(|_|invalid())?;s.validate()?;Ok(s)}
 pub fn json(&self)->io::Result<Vec<u8>>{self.validate()?;let b=serde_json::to_vec(self).map_err(|_|invalid())?;if b.len()>MAX{return Err(invalid())}Ok(b)}
 pub fn new_events(&self,previous:&Self)->io::Result<Vec<Entry>>{self.validate()?;previous.validate()?;let seen:BTreeSet<_>=previous.items.iter().map(|e|(&e.channel,e.record_id,&e.timestamp)).collect();Ok(self.items.iter().filter(|e|!seen.contains(&(&e.channel,e.record_id,&e.timestamp))).cloned().collect())}
 pub fn save_encrypted(&self,path:&Path,key:&[u8;32])->io::Result<()>{let b=zeroize::Zeroizing::new(self.json()?);crate::storage::store(path,key,&b)}
 pub fn load_encrypted(path:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(path,key)?)}
}
#[cfg(windows)]
pub fn collect()->io::Result<Snapshot>{use std::os::windows::process::CommandExt;use std::process::{Command,Stdio};use std::time::{Instant,Duration};let root=std::env::var_os("SystemRoot").ok_or_else(invalid)?;let exe=std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");if !exe.is_absolute(){return Err(invalid())}let mut child=Command::new(exe).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",include_str!("security_events.ps1")]).creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;let stdout=child.stdout.take().ok_or_else(invalid)?;let reader=std::thread::spawn(move||{let mut b=Vec::new();stdout.take((MAX+1) as u64).read_to_end(&mut b)?;Ok::<_,io::Error>(b)});let start=Instant::now();let status=loop{match child.try_wait(){Ok(Some(s))=>break s,Ok(None) if start.elapsed()<Duration::from_secs(90)=>std::thread::sleep(Duration::from_millis(50)),_=>{let _=child.kill();let _=child.wait();return Err(io::Error::other("event collector timeout or failure"))}}};if !status.success(){return Err(io::Error::other("event collector failed"))}let b=reader.join().map_err(|_|invalid())??;let s=Snapshot::parse(&b)?;if !s.channels.iter().any(|c|c.status=="ok"){return Err(invalid())}Ok(s)}
