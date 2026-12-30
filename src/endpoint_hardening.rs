use serde::{Serialize,Deserialize};
use std::{io,path::Path,collections::BTreeMap};
const IDS:[&str;8]=["firewall_domain","firewall_private","firewall_public","defender_realtime","uac","smb1_disabled","secure_boot","bitlocker_system"];
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid hardening snapshot")}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Status{Pass,Fail,Unknown}
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot{pub schema_version:u32,pub controls:BTreeMap<String,Status>}
#[derive(Debug,PartialEq,Serialize,Deserialize)]
pub struct Report{pub passed:usize,pub failed:usize,pub unknown:usize,pub score:Option<u8>}
impl Snapshot{
 pub fn validate(&self)->io::Result<()>{if self.schema_version!=1||self.controls.len()!=IDS.len()||IDS.iter().any(|id|!self.controls.contains_key(*id)){return Err(invalid())}Ok(())}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>65536{return Err(invalid())}let s:Self=serde_json::from_slice(b).map_err(|_|invalid())?;s.validate()?;Ok(s)}
 pub fn audit(&self)->io::Result<Report>{self.validate()?;let passed=self.controls.values().filter(|&&v|v==Status::Pass).count();let failed=self.controls.values().filter(|&&v|v==Status::Fail).count();let unknown=IDS.len()-passed-failed;Ok(Report{passed,failed,unknown,score:if unknown==0{Some((passed*100/IDS.len()) as u8)}else{None}})}
 pub fn save(&self,path:&Path,key:&[u8;32])->io::Result<()>{self.validate()?;let b=zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(|_|invalid())?);crate::storage::store(path,key,&b)}
}
