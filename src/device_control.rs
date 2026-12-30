use serde::{Serialize,Deserialize};
use std::{io,path::Path,collections::BTreeSet};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid device policy or inventory")}
fn valid(s:&str)->bool{!s.trim().is_empty()&&s.len()<=1024&&!s.chars().any(char::is_control)}
fn key(s:&str)->String{s.to_ascii_uppercase()}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device{pub id:String,pub name:String,pub class:String}
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory{pub schema_version:u32,pub items:Vec<Device>}
impl Inventory{
 pub fn validate(&self)->io::Result<()>{let mut seen=BTreeSet::new();if self.schema_version!=1||self.items.len()>4096{return Err(invalid())}for d in &self.items{if !valid(&d.id)||!valid(&d.name)||!valid(&d.class)||!seen.insert(key(&d.id)){return Err(invalid())}}Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>1048576{return Err(invalid())}let x:Self=serde_json::from_slice(b).map_err(|_|invalid())?;x.validate()?;Ok(x)}
}
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy{pub schema_version:u32,pub allow:Vec<String>,pub deny:Vec<String>}
impl Policy{pub fn validate(&self)->io::Result<()>{let mut seen=BTreeSet::new();if self.schema_version!=1||self.allow.len()+self.deny.len()>4096{return Err(invalid())}for id in self.allow.iter().chain(&self.deny){if !valid(id)||!seen.insert(key(id)){return Err(invalid())}}Ok(())}}
#[derive(Debug,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Decision{Allowed,Denied,Unlisted}
#[derive(Debug,Serialize,Deserialize)]
pub struct Report{pub device:Device,pub decision:Decision,pub risk:u8}
pub fn audit(s:&Inventory,p:&Policy)->io::Result<Vec<Report>>{s.validate()?;p.validate()?;let allow:BTreeSet<_>=p.allow.iter().map(|x|key(x)).collect();let deny:BTreeSet<_>=p.deny.iter().map(|x|key(x)).collect();Ok(s.items.iter().map(|d|{let id=key(&d.id);let (decision,risk)=if deny.contains(&id){(Decision::Denied,80)}else if allow.contains(&id){(Decision::Allowed,0)}else{(Decision::Unlisted,30)};Report{device:d.clone(),decision,risk}}).collect())}
pub fn changes(old:&Inventory,new:&Inventory)->io::Result<(Vec<String>,Vec<String>)>{old.validate()?;new.validate()?;let a:BTreeSet<_>=old.items.iter().map(|d|key(&d.id)).collect();let b:BTreeSet<_>=new.items.iter().map(|d|key(&d.id)).collect();Ok((b.difference(&a).cloned().collect(),a.difference(&b).cloned().collect()))}
pub fn save(path:&Path,key:&[u8;32],reports:&[Report])->io::Result<()>{if reports.len()>4096{return Err(invalid())}let b=zeroize::Zeroizing::new(serde_json::to_vec(reports).map_err(|_|invalid())?);if b.len()>1048576{return Err(invalid())}crate::storage::store(path,key,&b)}
