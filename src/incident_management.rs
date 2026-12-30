use serde::{Serialize,Deserialize};
use std::{io,path::Path};
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid incident")}
fn valid(s:&str,n:usize)->bool{!s.trim().is_empty()&&s.len()<=n&&!s.chars().any(char::is_control)}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum State{Open,Investigating,Contained,Recovered,Closed}
#[derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Severity{Low,Medium,High,Critical}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change{pub state:State,pub at:u64,pub actor:String,pub note:String}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incident{pub schema_version:u32,pub id:String,pub title:String,pub severity:Severity,pub evidence:Vec<String>,pub history:Vec<Change>}
fn allowed(a:State,b:State)->bool{matches!((a,b),(State::Open,State::Investigating)|(State::Investigating,State::Contained)|(State::Contained,State::Recovered)|(State::Recovered,State::Closed)|(State::Closed,State::Investigating))}
impl Incident{
 pub fn new(title:&str,severity:Severity,actor:&str,at:u64)->io::Result<Self>{let mut r=[0u8;16];getrandom::getrandom(&mut r).map_err(|_|invalid())?;let s=Self{schema_version:1,id:format!("INC-{:032x}",u128::from_le_bytes(r)),title:title.into(),severity,evidence:vec![],history:vec![Change{state:State::Open,at,actor:actor.into(),note:"Created".into()}]};s.validate()?;Ok(s)}
 pub fn validate(&self)->io::Result<()>{if self.schema_version!=1||self.id.len()!=36||!self.id.starts_with("INC-")||!self.id.as_bytes()[4..].iter().all(|b|b.is_ascii_hexdigit())||!valid(&self.title,256)||self.history.is_empty()||self.history.len()>128||self.evidence.len()>128||self.history[0].state!=State::Open{return Err(invalid())}for c in &self.history{if c.at==0||!valid(&c.actor,128)||!valid(&c.note,1024){return Err(invalid())}}for w in self.history.windows(2){if w[1].at<w[0].at||!allowed(w[0].state,w[1].state){return Err(invalid())}}let mut seen=std::collections::BTreeSet::new();for e in &self.evidence{if !valid(e,1024)||!seen.insert(e){return Err(invalid())}}Ok(())}
 pub fn state(&self)->io::Result<State>{self.validate()?;Ok(self.history.last().ok_or_else(invalid)?.state)}
 pub fn transition(&mut self,state:State,actor:&str,note:&str,at:u64)->io::Result<()>{let old=self.state()?;if !allowed(old,state)||self.history.len()>=128||at<self.history.last().ok_or_else(invalid)?.at||!valid(actor,128)||!valid(note,1024){return Err(invalid())}self.history.push(Change{state,at,actor:actor.into(),note:note.into()});Ok(())}
 pub fn attach(&mut self,reference:&str)->io::Result<()>{if self.state()?==State::Closed||self.evidence.len()>=128||!valid(reference,1024)||self.evidence.iter().any(|e|e==reference){return Err(invalid())}self.evidence.push(reference.into());Ok(())}
 pub fn from_alert(a:&crate::threat_correlation::Alert,actor:&str,at:u64)->io::Result<Self>{if a.score>100||a.evidence.is_empty()||a.evidence.len()>128{return Err(invalid())}let severity=match a.score{0..=24=>Severity::Low,25..=49=>Severity::Medium,50..=74=>Severity::High,_=>Severity::Critical};let mut s=Self::new(&format!("Correlated alert: {}",a.subject),severity,actor,at)?;for e in &a.evidence{if e.subject!=a.subject||e.observed_at>at{return Err(invalid())}s.attach(&format!("correlation:{:?}:{}",e.kind,e.id))?;}Ok(s)}
 pub fn parse(b:&[u8])->io::Result<Self>{if b.len()>1048576{return Err(invalid())}let s:Self=serde_json::from_slice(b).map_err(|_|invalid())?;s.validate()?;Ok(s)}
 pub fn save(&self,p:&Path,key:&[u8;32])->io::Result<()>{self.validate()?;let b=zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(|_|invalid())?);if b.len()>1048576{return Err(invalid())}crate::storage::store(p,key,&b)}
 pub fn load(p:&Path,key:&[u8;32])->io::Result<Self>{Self::parse(&crate::storage::load(p,key)?)}
}
