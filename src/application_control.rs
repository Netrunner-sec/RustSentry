use serde::{Serialize,Deserialize};
use std::{io,path::Path,collections::BTreeSet};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid application policy or evidence")}
fn hash_ok(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())}
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy{pub schema_version:u32,pub allow:Vec<String>,pub deny:Vec<String>}
#[derive(Debug,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Decision{Allowed,Denied,Unlisted,Unknown}
#[derive(Debug,Serialize,Deserialize)]
pub struct Report{pub pid:u32,pub name:String,pub sha256:Option<String>,pub decision:Decision,pub risk:u8}
impl Policy{
 pub fn validate(&self)->io::Result<()>{if self.schema_version!=1||self.allow.len()+self.deny.len()>4096{return Err(invalid())}let mut seen=BTreeSet::new();for h in self.allow.iter().chain(&self.deny){if !hash_ok(h)||!seen.insert(h.to_ascii_lowercase()){return Err(invalid())}}Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>1048576{return Err(invalid())}let p:Self=serde_json::from_slice(b).map_err(|_|invalid())?;p.validate()?;Ok(p)}
 pub fn evaluate(&self,hash:Option<&str>)->io::Result<Decision>{self.validate()?;let Some(h)=hash else{return Ok(Decision::Unknown)};if !hash_ok(h){return Err(invalid())}Ok(if self.deny.iter().any(|x|x.eq_ignore_ascii_case(h)){Decision::Denied}else if self.allow.iter().any(|x|x.eq_ignore_ascii_case(h)){Decision::Allowed}else{Decision::Unlisted})}
}
// Hashes are supplied by the caller; this does not attest running process identity.
pub fn audit(snapshot:&crate::process_monitor::Snapshot,policy:&Policy,hashes:&[(u32,String)])->io::Result<Vec<Report>>{
 snapshot.validate()?;policy.validate()?;if hashes.len()>snapshot.items.len(){return Err(invalid())}let mut map=std::collections::BTreeMap::new();let ids:BTreeSet<_>=snapshot.items.iter().map(|p|p.pid).collect();for (pid,h) in hashes{if !ids.contains(pid)||!hash_ok(h)||map.insert(*pid,h.to_ascii_lowercase()).is_some(){return Err(invalid())}}
 snapshot.items.iter().map(|p|{let h=map.get(&p.pid).cloned();let decision=policy.evaluate(h.as_deref())?;let risk=match decision{Decision::Allowed=>0,Decision::Denied=>80,Decision::Unlisted=>30,Decision::Unknown=>0};Ok(Report{pid:p.pid,name:p.name.clone(),sha256:h,decision,risk})}).collect()
}
pub fn save(path:&Path,key:&[u8;32],reports:&[Report])->io::Result<()>{if reports.len()>16384{return Err(invalid())}let b=zeroize::Zeroizing::new(serde_json::to_vec(reports).map_err(|_|invalid())?);if b.len()>1048576{return Err(invalid())}crate::storage::store(path,key,&b)}
