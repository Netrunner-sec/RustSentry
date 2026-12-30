use serde::{Serialize,Deserialize};
use std::{io,path::Path,collections::BTreeSet};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid identity policy")}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Role{Viewer,Analyst,Administrator}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Action{Read,Investigate,PlanResponse,ManagePolicy}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity{pub id:String,pub role:Role,pub enabled:bool}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy{pub schema_version:u32,pub identities:Vec<Identity>}
impl Policy{
 pub fn validate(&self)->io::Result<()>{let mut ids=BTreeSet::new();if self.schema_version!=1||self.identities.len()>256{return Err(invalid())}for i in &self.identities{if i.id.is_empty()||i.id.len()>128||!i.id.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))||!ids.insert(i.id.to_ascii_lowercase()){return Err(invalid())}}Ok(())}
 pub fn permits(&self,id:&str,action:Action)->io::Result<bool>{self.validate()?;Ok(self.identities.iter().find(|i|i.id==id&&i.enabled).is_some_and(|i|match i.role{Role::Viewer=>action==Action::Read,Role::Analyst=>matches!(action,Action::Read|Action::Investigate|Action::PlanResponse),Role::Administrator=>true}))}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>65536{return Err(invalid())}let p:Self=serde_json::from_slice(b).map_err(io::Error::other)?;p.validate()?;Ok(p)}
 pub fn save(&self,p:&Path,key:&[u8;32])->io::Result<()>{self.validate()?;let b=serde_json::to_vec(self).map_err(io::Error::other)?;if b.len()>65536{return Err(invalid())}crate::storage::store(p,key,&b)}
 pub fn load(p:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(p,key)?)}
}
