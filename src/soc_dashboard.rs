use serde::{Serialize,Deserialize};
use std::{io,path::Path};
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {pub modules:usize,pub processes:Option<usize>,pub tcp:Option<usize>,pub udp:Option<usize>,pub persistence:Option<usize>,pub events:Option<usize>,pub channels:Option<usize>,pub alerts:Option<usize>,pub risk:Option<u8>,pub signals:Option<usize>}
#[derive(Debug,PartialEq,Serialize,Deserialize)]
pub struct Summary{pub available:usize,pub total:usize,pub partial:bool,pub attention:Option<bool>}
impl Metrics {
 pub fn summarize(&self)->io::Result<Summary>{
 if self.modules==0||self.modules>30||self.channels.is_some_and(|v|v>5)||self.risk.is_some_and(|v|v>100){return Err(io::Error::new(io::ErrorKind::InvalidData,"invalid dashboard metrics"))}
 let checks=[self.processes.is_some(),self.tcp.is_some()&&self.udp.is_some(),self.persistence.is_some(),self.events.is_some()&&self.channels==Some(5),self.alerts.is_some()&&self.channels==Some(5),self.risk.is_some()&&self.signals.is_some()];
 let available=checks.iter().filter(|&&v|v).count();
 let attention=if self.alerts.is_some_and(|v|v>0)||self.risk.is_some_and(|v|v>0)||self.signals.is_some_and(|v|v>0){Some(true)}else if available==6{Some(false)}else{None};
 Ok(Summary{available,total:6,partial:available!=6,attention})}
 pub fn save(&self,p:&Path,key:&[u8;32])->io::Result<()>{self.summarize()?;crate::storage::store(p,key,&serde_json::to_vec(self).map_err(io::Error::other)?)}
 pub fn load(p:&Path,key:&[u8;32])->io::Result<Self>{let b=crate::storage::load(p,key)?;if b.len()>4096{return Err(io::Error::new(io::ErrorKind::InvalidData,"oversized metrics"))}let m:Self=serde_json::from_slice(&b).map_err(io::Error::other)?;m.summarize()?;Ok(m)}
}
