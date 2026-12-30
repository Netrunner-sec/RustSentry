use serde::{Serialize,Deserialize};
use sha2::{Sha256,Digest};
use std::{io,path::Path};
use crate::endpoint_hardening::{Snapshot,Status};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid audit record")}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry{pub sequence:u64,pub timestamp:u64,pub actor:String,pub action:String,pub previous:String,pub digest:String}
#[derive(Debug,Default,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal{pub entries:Vec<Entry>}
fn text(s:&str)->bool{!s.trim().is_empty()&&s.len()<=128&&!s.chars().any(char::is_control)}
fn digest(e:&Entry)->io::Result<String>{let b=serde_json::to_vec(&(e.sequence,e.timestamp,&e.actor,&e.action,&e.previous)).map_err(io::Error::other)?;Ok(format!("{:x}",Sha256::digest(b)))}
impl Journal{
 pub fn validate(&self)->io::Result<()>{if self.entries.len()>1024{return Err(invalid())}let mut prev="0".repeat(64);let mut time=0;for (i,e) in self.entries.iter().enumerate(){if e.sequence!=i as u64+1||e.timestamp==0||e.timestamp<time||!text(&e.actor)||!text(&e.action)||e.previous!=prev||e.digest!=digest(e)?{return Err(invalid())}prev=e.digest.clone();time=e.timestamp;}Ok(())}
 pub fn append(&mut self,timestamp:u64,actor:&str,action:&str)->io::Result<()>{self.validate()?;if self.entries.len()>=1024||timestamp==0||!text(actor)||!text(action)||self.entries.last().is_some_and(|e|e.timestamp>timestamp){return Err(invalid())}let mut e=Entry{sequence:self.entries.len() as u64+1,timestamp,actor:actor.into(),action:action.into(),previous:self.entries.last().map(|e|e.digest.clone()).unwrap_or_else(||"0".repeat(64)),digest:String::new()};e.digest=digest(&e)?;self.entries.push(e);Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>1048576{return Err(invalid())}let j:Self=serde_json::from_slice(b).map_err(io::Error::other)?;j.validate()?;Ok(j)}
 pub fn save(&self,p:&Path,key:&[u8;32])->io::Result<()>{self.validate()?;let b=serde_json::to_vec(self).map_err(io::Error::other)?;if b.len()>1048576{return Err(invalid())}crate::storage::store(p,key,&b)}
 pub fn load(p:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(p,key)?)}
}
#[derive(Debug,Serialize)]
pub struct Assessment{pub passed:usize,pub failed:usize,pub unknown:usize,pub coverage_percent:u8,pub score:Option<u8>,pub findings:Vec<String>,pub unverified:Vec<String>}
pub fn assess(s:&Snapshot)->io::Result<Assessment>{let r=s.audit()?;let total=r.passed+r.failed+r.unknown;Ok(Assessment{passed:r.passed,failed:r.failed,unknown:r.unknown,coverage_percent:((r.passed+r.failed)*100/total) as u8,score:r.score,findings:s.controls.iter().filter(|(_,v)|**v==Status::Fail).map(|(k,_)|k.clone()).collect(),unverified:s.controls.iter().filter(|(_,v)|**v==Status::Unknown).map(|(k,_)|k.clone()).collect()})}
