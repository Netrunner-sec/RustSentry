use serde::{Deserialize,Serialize};
use serde_json::Value;
use std::{io, path::Path};
const MAX:usize=1024*1024;
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section { pub status:String, pub items:Vec<Value> }
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {pub schema_version:u32,pub captured_at:String,pub host:Section,pub os:Section,pub cpu:Section,pub memory:Section,pub disks:Section,pub volumes:Section,pub network:Section,pub software:Section,pub firmware:Section}
fn invalid()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"invalid inventory")}
impl Inventory {
 pub fn sections(&self)->[&Section;9] { [&self.host,&self.os,&self.cpu,&self.memory,&self.disks,&self.volumes,&self.network,&self.software,&self.firmware] }
 pub fn validate(&self)->io::Result<()> {if self.schema_version!=1 || self.captured_at.is_empty() || self.sections().iter().any(|s| !matches!(s.status.as_str(),"ok"|"unavailable") || (s.status=="unavailable" && !s.items.is_empty()) || s.items.iter().any(|v| !v.is_object())) {return Err(invalid())} Ok(())}
 pub fn parse(data:&[u8])->io::Result<Self> {if data.len()>MAX{return Err(invalid())} let v:Self=serde_json::from_slice(data).map_err(|_|invalid())?;v.validate()?;Ok(v)}
 pub fn json(&self)->io::Result<Vec<u8>> {self.validate()?;let b=serde_json::to_vec(self).map_err(|_|invalid())?;if b.len()>MAX{return Err(invalid())}Ok(b)}
 pub fn save_encrypted(&self,path:&Path,key:&[u8;32])->io::Result<()> {let data=zeroize::Zeroizing::new(self.json()?);crate::storage::store(path,key,&data)}
 pub fn available_sections(&self)->usize {self.sections().iter().filter(|s|s.status=="ok").count()}
}
#[cfg(windows)]
pub fn collect()->io::Result<Inventory> {
 use std::os::windows::process::CommandExt;
 use std::process::Command;
 let root=std::env::var_os("SystemRoot").ok_or_else(invalid)?;
 let exe=std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
 if !exe.is_absolute(){return Err(invalid())}
 let out=Command::new(exe).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",include_str!("inventory.ps1")]).creation_flags(0x08000000).output()?;
 if !out.status.success(){return Err(io::Error::other("inventory collector failed"))}
 let inventory=Inventory::parse(&out.stdout)?;
 if inventory.available_sections()==0{return Err(io::Error::other("no inventory sections available"))} Ok(inventory)
}
