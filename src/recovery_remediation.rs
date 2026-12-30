use serde::{Serialize,Deserialize};
use std::{io,path::Path};
use crate::{incident_management::Incident,quarantine::Record};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid recovery request")}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan{pub incident_id:String,pub sha256:String,pub actor:String,pub created_at:u64}
impl Plan{
 pub fn new(i:&Incident,r:&Record,actor:&str,at:u64)->io::Result<Self>{i.validate()?;r.bytes()?;if i.id!=r.evidence.incident_id||actor.trim().is_empty()||actor.len()>128||actor.chars().any(char::is_control)||at<i.history.last().ok_or_else(invalid)?.at{return Err(invalid())}Ok(Self{incident_id:i.id.clone(),sha256:r.evidence.sha256.clone(),actor:actor.into(),created_at:at})}
 pub fn preview(&self,i:&Incident,r:&Record,now:u64)->io::Result<()>{if *self!=Self::new(i,r,&self.actor,self.created_at)?||now<self.created_at||now-self.created_at>900{return Err(invalid())}Ok(())}
 pub fn restore(&self,i:&Incident,r:&Record,destination:&Path,now:u64,confirmed:bool)->io::Result<()>{self.preview(i,r,now)?;if !confirmed{return Err(io::Error::new(io::ErrorKind::PermissionDenied,"explicit confirmation required"))}r.restore(destination,&self.sha256)}
 pub fn save(&self,i:&Incident,r:&Record,p:&Path,key:&[u8;32])->io::Result<()>{self.preview(i,r,self.created_at)?;crate::storage::store(p,key,&serde_json::to_vec(self).map_err(|_|invalid())?)}
 pub fn load(i:&Incident,r:&Record,p:&Path,key:&[u8;32],now:u64)->io::Result<Self>{let b=crate::storage::load(p,key)?;if b.len()>4096{return Err(invalid())}let plan:Self=serde_json::from_slice(&b).map_err(|_|invalid())?;plan.preview(i,r,now)?;Ok(plan)}
}
