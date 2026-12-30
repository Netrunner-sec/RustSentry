use serde::{Serialize,Deserialize};
use std::{collections::BTreeSet,io,path::Path};
use crate::mme::{self,Registry,Manifest};
use semver::Version;
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {pub schema_version:u32,pub core_version:String,pub modules:Vec<Manifest>,pub activation_order:Vec<String>,pub operational_status:String}
fn invalid(s:impl Into<String>)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s.into())}
impl Report {
 pub fn from_manifests(modules:Vec<Manifest>,core:&Version)->io::Result<Self>{
  if modules.len()!=30{return Err(invalid("expected 30 modules"))}
  let expected:BTreeSet<String>=(1..=30).map(|i|format!("RS-{i:03}")).collect();
  let actual:BTreeSet<String>=modules.iter().map(|m|m.id.clone()).collect();
  if actual!=expected||modules.iter().any(|m|!m.enabled){return Err(invalid("incomplete or disabled baseline"))}
  let mut registry=Registry::default();for m in &modules{registry.insert(m.clone()).map_err(invalid)?;}
  let activation_order=registry.order(core).map_err(invalid)?;
  Ok(Self{schema_version:1,core_version:core.to_string(),modules,activation_order,operational_status:"not_assessed".into()})
 }
 pub fn builtin()->io::Result<Self>{let raw=[include_bytes!("../modules/RS-001.json").as_slice(),
include_bytes!("../modules/RS-002.json").as_slice(),
include_bytes!("../modules/RS-003.json").as_slice(),
include_bytes!("../modules/RS-004.json").as_slice(),
include_bytes!("../modules/RS-005.json").as_slice(),
include_bytes!("../modules/RS-006.json").as_slice(),
include_bytes!("../modules/RS-007.json").as_slice(),
include_bytes!("../modules/RS-008.json").as_slice(),
include_bytes!("../modules/RS-009.json").as_slice(),
include_bytes!("../modules/RS-010.json").as_slice(),
include_bytes!("../modules/RS-011.json").as_slice(),
include_bytes!("../modules/RS-012.json").as_slice(),
include_bytes!("../modules/RS-013.json").as_slice(),
include_bytes!("../modules/RS-014.json").as_slice(),
include_bytes!("../modules/RS-015.json").as_slice(),
include_bytes!("../modules/RS-016.json").as_slice(),
include_bytes!("../modules/RS-017.json").as_slice(),
include_bytes!("../modules/RS-018.json").as_slice(),
include_bytes!("../modules/RS-019.json").as_slice(),
include_bytes!("../modules/RS-020.json").as_slice(),
include_bytes!("../modules/RS-021.json").as_slice(),
include_bytes!("../modules/RS-022.json").as_slice(),
include_bytes!("../modules/RS-023.json").as_slice(),
include_bytes!("../modules/RS-024.json").as_slice(),
include_bytes!("../modules/RS-025.json").as_slice(),
include_bytes!("../modules/RS-026.json").as_slice(),
include_bytes!("../modules/RS-027.json").as_slice(),
include_bytes!("../modules/RS-028.json").as_slice(),
include_bytes!("../modules/RS-029.json").as_slice(),
include_bytes!("../modules/RS-030.json").as_slice()];let modules=raw.iter().map(|b|mme::parse(b).map_err(invalid)).collect::<io::Result<Vec<_>>>()?;let core=Version::parse(env!("CARGO_PKG_VERSION")).map_err(io::Error::other)?;let r=Self::from_manifests(modules,&core)?;if r.activation_order!=mme::builtin_order().map_err(invalid)?{return Err(invalid("MME order mismatch"))}Ok(r)}
 pub fn validate(&self)->io::Result<()> {let core=Version::parse(&self.core_version).map_err(io::Error::other)?;let r=Self::from_manifests(self.modules.clone(),&core)?;if self.schema_version!=1||self.operational_status!="not_assessed"||self.activation_order!=r.activation_order{return Err(invalid("invalid report"))}Ok(())}
 pub fn json(&self)->io::Result<Vec<u8>>{self.validate()?;let b=serde_json::to_vec(self).map_err(io::Error::other)?;if b.len()>262144{return Err(invalid("oversized report"))}Ok(b)}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>262144{return Err(invalid("oversized report"))}let r:Self=serde_json::from_slice(b).map_err(io::Error::other)?;r.validate()?;Ok(r)}
 pub fn save(&self,p:&Path,key:&[u8;32])->io::Result<()>{crate::storage::store(p,key,&self.json()?)}
 pub fn load(p:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(p,key)?)}
}
