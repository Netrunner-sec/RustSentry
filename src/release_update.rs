use serde::{Serialize,Deserialize};
use semver::{Version,VersionReq};
use sha2::{Digest,Sha256};
use std::{io::{self,Read},path::Path,fs::File};
const MAX:u64=512*1024*1024;
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid release or incompatible update")}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest{pub schema_version:u32,pub version:String,pub core_requirement:String,pub platform:String,pub artifact:String,pub size:u64,pub sha256:String}
impl Manifest{
 pub fn validate(&self)->io::Result<()> {
  let v=Version::parse(&self.version).map_err(io::Error::other)?;
  if self.schema_version!=1||!v.pre.is_empty()||!v.build.is_empty()||VersionReq::parse(&self.core_requirement).is_err()||self.core_requirement.len()>128||self.platform!="windows-x86_64"||self.artifact.len()>128||!self.artifact.starts_with("rustsentry-")||!self.artifact.ends_with(".zip")||!self.artifact.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'||b==b'.')||self.artifact.contains("..")||self.size==0||self.size>MAX||self.sha256.len()!=64||!self.sha256.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()){return Err(invalid())}Ok(())
 }
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>16384{return Err(invalid())}let m:Self=serde_json::from_slice(b).map_err(io::Error::other)?;m.validate()?;Ok(m)}
 pub fn eligible(&self,current:&Version,core:&Version)->io::Result<()> {self.validate()?;let next=Version::parse(&self.version).map_err(io::Error::other)?;let req=VersionReq::parse(&self.core_requirement).map_err(io::Error::other)?;if next<=*current||!req.matches(core){return Err(invalid())}Ok(())}
 // The expected digest must originate from a separately trusted source.
 pub fn verify(&self,path:&Path,trusted_sha256:&str)->io::Result<()> {
  self.validate()?;if self.sha256!=trusted_sha256||!path.is_absolute()||path.file_name().and_then(|x|x.to_str())!=Some(self.artifact.as_str()){return Err(invalid())}
  let meta=std::fs::symlink_metadata(path)?;if !meta.is_file()||meta.file_type().is_symlink()||meta.len()!=self.size{return Err(invalid())}
  #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if meta.file_attributes()&0x400!=0{return Err(invalid())}}
  let mut f=File::open(path)?.take(self.size+1);let mut h=Sha256::new();let mut buf=[0u8;65536];let mut count=0u64;loop{let n=f.read(&mut buf)?;if n==0{break}count+=n as u64;h.update(&buf[..n]);}if count!=self.size||format!("{:x}",h.finalize())!=self.sha256{return Err(invalid())}Ok(())
 }
 pub fn save(&self,p:&Path,key:&[u8;32])->io::Result<()>{self.validate()?;crate::storage::store(p,key,&serde_json::to_vec(self).map_err(io::Error::other)?)}
 pub fn load(p:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(p,key)?)}
}
