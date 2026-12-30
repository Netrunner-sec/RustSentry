use serde::{Serialize,Deserialize};
use std::{collections::BTreeMap,io::{self,Read},path::Path};
const MAX:usize=1048576;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid registry snapshot")}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry{pub kind:String,pub id:String,pub sha256:String}
#[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot{pub schema_version:u32,pub items:Vec<Entry>}
#[derive(Debug,PartialEq,Eq)]
pub enum Event{Created(Entry),Modified(Entry),Deleted(Entry)}
impl Snapshot{
 pub fn validate(&self)->io::Result<()>{if self.schema_version!=1||self.items.len()>4096{return Err(invalid())}let mut seen=std::collections::BTreeSet::new();for e in &self.items{if !matches!(e.kind.as_str(),"registry"|"service"|"task"|"startup")||e.id.is_empty()||e.id.len()>4096||e.sha256.len()!=64||!e.sha256.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())||!seen.insert((&e.kind,e.id.to_lowercase())){return Err(invalid())}}Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>MAX{return Err(invalid())}let s:Self=serde_json::from_slice(b).map_err(|_|invalid())?;s.validate()?;Ok(s)}
 pub fn json(&self)->io::Result<Vec<u8>>{self.validate()?;let b=serde_json::to_vec(self).map_err(|_|invalid())?;if b.len()>MAX{return Err(invalid())}Ok(b)}
 pub fn diff(&self,next:&Self)->io::Result<Vec<Event>>{self.validate()?;next.validate()?;let a:BTreeMap<_,_>=self.items.iter().map(|e|((e.kind.clone(),e.id.to_lowercase()),e)).collect();let b:BTreeMap<_,_>=next.items.iter().map(|e|((e.kind.clone(),e.id.to_lowercase()),e)).collect();let mut out=Vec::new();for(k,e)in &a{match b.get(k){None=>out.push(Event::Deleted((**e).clone())),Some(n)if n.sha256!=e.sha256=>out.push(Event::Modified((**n).clone())),_=>{}}}for(k,e)in &b{if !a.contains_key(k){out.push(Event::Created((**e).clone()))}}Ok(out)}
 pub fn save_encrypted(&self,path:&Path,key:&[u8;32])->io::Result<()>{let b=zeroize::Zeroizing::new(self.json()?);crate::storage::store(path,key,&b)}
 pub fn load_encrypted(path:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(path,key)?)}
}
#[cfg(windows)]
pub fn collect()->io::Result<Snapshot>{use std::os::windows::process::CommandExt;use std::process::{Command,Stdio};use std::time::{Instant,Duration};let root=std::env::var_os("SystemRoot").ok_or_else(invalid)?;let exe=std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");if !exe.is_absolute(){return Err(invalid())}let mut child=Command::new(exe).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",include_str!("registry_monitor.ps1")]).creation_flags(0x08000000).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;let stdout=child.stdout.take().ok_or_else(invalid)?;let reader=std::thread::spawn(move||{let mut b=Vec::new();stdout.take((MAX+1) as u64).read_to_end(&mut b)?;Ok::<_,io::Error>(b)});let start=Instant::now();let status=loop{match child.try_wait(){Ok(Some(s))=>break s,Ok(None) if start.elapsed()<Duration::from_secs(90)=>std::thread::sleep(Duration::from_millis(50)),_=>{let _=child.kill();let _=child.wait();return Err(io::Error::other("registry collector timeout or failure"))}}};if !status.success(){return Err(io::Error::other("registry collector failed"))}let b=reader.join().map_err(|_|invalid())??;let s=Snapshot::parse(&b)?;Ok(s)}
