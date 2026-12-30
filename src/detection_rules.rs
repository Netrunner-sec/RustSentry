use serde::{Serialize,Deserialize};
use sha2::{Sha256,Digest};
use std::{io,path::Path,collections::BTreeSet};
use crate::security_events::{Snapshot,Entry};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid detection data")}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule{pub id:String,pub channel:String,pub provider:String,pub event_id:u32,pub severity:String,pub technique:String}
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules{pub schema_version:u32,pub rules:Vec<Rule>}
#[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub struct Alert{pub rule_id:String,pub severity:String,pub technique:String,pub event:Entry}
impl Rules{
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>65536{return Err(invalid())}let s:Self=serde_json::from_slice(b).map_err(|_|invalid())?;s.validate()?;Ok(s)}
 pub fn validate(&self)->io::Result<()>{let mut ids=BTreeSet::new();if self.schema_version!=1||self.rules.is_empty()||self.rules.len()>64{return Err(invalid())}for r in &self.rules{if r.id.is_empty()||r.id.len()>64||!r.id.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')||!ids.insert(&r.id)||!matches!(r.channel.as_str(),"Security"|"System"|"Application"|"Microsoft-Windows-PowerShell/Operational"|"Microsoft-Windows-Sysmon/Operational")||r.provider.is_empty()||r.provider.len()>256||!matches!(r.severity.as_str(),"info"|"low"|"medium"|"high"|"critical")||r.technique.len()>16||!r.technique.starts_with('T')||!r.technique[1..].bytes().all(|c|c.is_ascii_digit()||c==b'.'){return Err(invalid())}}Ok(())}
 pub fn verified(b:&[u8],expected:&str)->io::Result<Self>{if b.len()>65536||format!("{:x}",Sha256::digest(b))!=expected{return Err(invalid())}Self::parse(b)}
 pub fn builtin()->io::Result<Self>{Self::verified(include_bytes!("../rules/builtin.json"),"93c1e22847acdc28c8532bda7264b6ebb69bb223d1c73c085656ff7bcb57a6f3")}
 pub fn evaluate(&self,s:&Snapshot)->io::Result<Vec<Alert>>{self.validate()?;s.validate()?;let mut out=Vec::new();for e in &s.items{for r in &self.rules{if e.channel==r.channel&&e.provider==r.provider&&e.event_id==r.event_id{if out.len()>=500{return Err(invalid())}out.push(Alert{rule_id:r.id.clone(),severity:r.severity.clone(),technique:r.technique.clone(),event:e.clone()});}}}Ok(out)}
}
pub fn save_encrypted(path:&Path,key:&[u8;32],alerts:&[Alert])->io::Result<()>{if alerts.len()>500{return Err(invalid())}let b=zeroize::Zeroizing::new(serde_json::to_vec(alerts).map_err(|_|invalid())?);if b.len()>1048576{return Err(invalid())}crate::storage::store(path,key,&b)}
