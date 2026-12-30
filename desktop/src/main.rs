#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod consolidated_ui;
use serde_json::{json,Value};
use std::sync::atomic::{AtomicBool,Ordering};
static BUSY:AtomicBool=AtomicBool::new(false);
struct Guard;
impl Drop for Guard { fn drop(&mut self){BUSY.store(false,Ordering::Release);} }
#[tauri::command]
async fn snapshot()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())}
 let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || {
 let _guard=guard;
 let modules=rustsentry::mme::builtin_order().map_err(|_|"Module validation failed".to_string())?.len();
 let processes=rustsentry::process_monitor::collect().ok().map(|s|s.items.len());
 let net=rustsentry::network_monitor::collect().ok();
 let network=net.as_ref().map(|s|s.items.len());
 let tcp=net.as_ref().map(|s|s.counts().0); let udp=net.as_ref().map(|s|s.counts().1);
 let persistence=rustsentry::registry_monitor::collect().ok().map(|s|s.items.len());
 let mut events=None; let mut channels=None; let mut alerts=None; let mut risk=None; let mut signals=None;
 let rules=rustsentry::detection_rules::Rules::builtin().ok();
 if let Ok(s)=rustsentry::security_events::collect(){
 events=Some(s.items.len()); channels=Some(s.channels.iter().filter(|c|c.status=="ok").count());
 alerts=rules.as_ref().and_then(|r|r.evaluate(&s).ok()).map(|a|a.len());
 if s.channels.iter().any(|c|c.channel=="Security"&&c.status=="ok") {
 if let Ok(a)=rustsentry::behavioral_analysis::authentication(&s,&Default::default()){risk=Some(rustsentry::behavioral_analysis::risk(&a));signals=Some(a.len());}
 }
 }
  let soc=rustsentry::soc_dashboard::Metrics{modules,processes,tcp,udp,persistence,events,channels,alerts,risk,signals}.summarize().map_err(|e|e.to_string())?;
 Ok(json!({"modules":modules,"processes":processes,"network":network,"tcp":tcp,"udp":udp,"persistence":persistence,"events":events,"channels":channels,"alerts":alerts,"rules":rules.map(|r|r.rules.len()),"risk":risk,"signals":signals,"soc":soc}))
 }).await.map_err(|_|"Collection worker failed".to_string())?
}
#[tauri::command]
async fn inventory()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())}
 let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || {
 let _guard=guard;
 let inv=rustsentry::inventory::collect().map_err(|_|"Inventory collection failed".to_string())?;
 let bytes=inv.json().map_err(|_|"Inventory validation failed".to_string())?;
 serde_json::from_slice::<Value>(&bytes).map_err(|_|"Inventory serialization failed".to_string())
 }).await.map_err(|_|"Inventory worker failed".to_string())?
}
static PROCESSES:std::sync::Mutex<Option<rustsentry::process_monitor::Snapshot>>=std::sync::Mutex::new(None);
#[tauri::command]
async fn processes()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || {let _guard=guard;
 let next=rustsentry::process_monitor::collect().map_err(|_|"Process collection failed".to_string())?;
 let mut prev=PROCESSES.lock().map_err(|_|"Process state unavailable".to_string())?;
 let changes=prev.as_ref().map(|p|p.diff(&next)).transpose().map_err(|_|"Comparison failed".to_string())?;
 let events=changes.map(|v|v.into_iter().map(|e|match e{rustsentry::process_monitor::Event::Started(pid)=>json!({"kind":"Started","pid":pid}),rustsentry::process_monitor::Event::Exited(pid)=>json!({"kind":"Exited","pid":pid})}).collect::<Vec<_>>());
 let result=json!({"items":&next.items,"changes":events}); *prev=Some(next); Ok(result)
 }).await.map_err(|_|"Process worker failed".to_string())?
}
#[tauri::command]
async fn process_hash(pid:u32)->Result<String,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || {let _guard=guard;
 let old=PROCESSES.lock().map_err(|_|"Process state unavailable".to_string())?.as_ref().and_then(|s|s.items.iter().find(|p|p.pid==pid)).cloned().ok_or("Process not in snapshot")?;
 let fresh=rustsentry::process_monitor::collect().map_err(|_|"Process collection failed")?;
 let current=fresh.items.iter().find(|p|p.pid==pid).ok_or("Process exited")?;
 if old.created.is_none()||old.created!=current.created||old.path!=current.path{return Err("Process identity changed or unavailable".into())}
 let path=std::path::Path::new(current.path.as_deref().ok_or("Executable path unavailable")?);
 use std::os::windows::fs::MetadataExt;
 if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))||!path.is_absolute(){return Err("Only local drive paths supported".into())}
 for ancestor in path.ancestors(){if std::fs::symlink_metadata(ancestor).map_err(|_|"Path unavailable")?.file_attributes()&0x400!=0{return Err("Reparse point rejected".into())}}
 rustsentry::process_monitor::fingerprint(path).map_err(|_|"Hash failed or file exceeds limit".into())
 }).await.map_err(|_|"Hash worker failed".to_string())?
}
static NETWORK:std::sync::Mutex<Option<rustsentry::network_monitor::Snapshot>>=std::sync::Mutex::new(None);
#[tauri::command]
async fn network_endpoints()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || {let _guard=guard;
 let next=rustsentry::network_monitor::collect().map_err(|_|"Network collection failed".to_string())?;
 let mut prev=NETWORK.lock().map_err(|_|"Network state unavailable".to_string())?;
 let changes=prev.as_ref().map(|p|p.diff(&next)).transpose().map_err(|_|"Network comparison failed".to_string())?;
 let events=changes.map(|v|v.into_iter().map(|e|match e{rustsentry::network_monitor::Event::Appeared(x)=>json!({"kind":"Appeared","endpoint":x}),rustsentry::network_monitor::Event::Disappeared(x)=>json!({"kind":"Disappeared","endpoint":x})}).collect::<Vec<_>>());
 let result=json!({"items":&next.items,"changes":events}); *prev=Some(next); Ok(result)
 }).await.map_err(|_|"Network worker failed".to_string())?
}
static FIM:std::sync::Mutex<Option<rustsentry::file_integrity::Baseline>>=std::sync::Mutex::new(None);
#[tauri::command]
async fn fim_action(action:String,root:String)->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || -> Result<Value,String> {let _guard=guard;
 use rustsentry::{file_integrity::{Baseline,Event},storage};
 use std::path::PathBuf;
 let mut base=FIM.lock().map_err(|_|"Baseline state unavailable")?;
 let copy=|b:&Baseline| -> Result<Baseline,String>{Baseline::parse(&b.json().map_err(|_|"Baseline serialization failed")?).map_err(|_|"Baseline copy failed".into())};
 let mut changes=Vec::new();
 let current=match action.as_str(){
 "create"|"compare"=>{
 let path=PathBuf::from(&root);
 if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_))) || !path.is_absolute(){return Err("Enter an absolute local drive path".into())}
 let next=Baseline::scan(&path).map_err(|e|format!("Scan failed: {e}"))?;
 if action=="compare"{let old=base.as_ref().ok_or("Create or load a baseline first")?; changes=old.diff(&next).map_err(|_|"Baseline root mismatch or invalid snapshot")?.into_iter().map(|e|match e{Event::Created(p)=>json!({"kind":"Created","path":p}),Event::Modified(p)=>json!({"kind":"Modified","path":p}),Event::Deleted(p)=>json!({"kind":"Deleted","path":p})}).collect();}else{*base=Some(copy(&next)?);} next
 },
 "save"|"load"=>{
 let dir=PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA unavailable")?).join("RustSentry").join("fim-ui");
 std::fs::create_dir_all(&dir).map_err(|_|"Storage directory unavailable")?;
 use std::os::windows::fs::MetadataExt;
 for a in dir.ancestors(){if std::fs::symlink_metadata(a).map_err(|_|"Storage path unavailable")?.file_attributes() & 0x400 !=0{return Err("Redirected storage path rejected".into())}}
 let kp=dir.join("key.dpapi");let bp=dir.join("baseline.enc");
 for p in [&kp,&bp]{if let Ok(m)=std::fs::symlink_metadata(p){if !m.is_file()||m.file_attributes() & 0x400 !=0{return Err("Invalid storage file".into())}}}
 if action=="save"{let old=base.as_ref().ok_or("No baseline to save")?;if bp.exists(){return Err("Saved baseline already exists; overwrite blocked".into())}let key=if kp.exists(){storage::load_key(&kp)}else{storage::new_key().and_then(|k|{storage::save_key(&kp,&k)?;Ok(k)})}.map_err(|_|"Key unavailable")?;old.save_encrypted(&bp,&key).map_err(|_|"Save failed")?;copy(old)?}else{let key=storage::load_key(&kp).map_err(|_|"Key unavailable")?;let old=Baseline::load_encrypted(&bp,&key).map_err(|_|"Load failed")?;*base=Some(copy(&old)?);old}
 },_=>return Err("Unsupported action".into())};
 Ok(json!({"root":current.root,"files":current.files,"changes":changes,"action":action}))
 }).await.map_err(|_|"FIM worker failed".to_string())?
}
static REGISTRY:std::sync::Mutex<Option<rustsentry::registry_monitor::Snapshot>>=std::sync::Mutex::new(None);
#[tauri::command]
async fn registry_snapshot()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || -> Result<Value,String>{let _guard=guard;
 use rustsentry::registry_monitor::{collect,Event};
 let next=collect().map_err(|_|"Persistence collection failed")?;
 let mut prev=REGISTRY.lock().map_err(|_|"Persistence state unavailable")?;
 let changes=prev.as_ref().map(|p|p.diff(&next)).transpose().map_err(|_|"Comparison failed")?.map(|v|v.into_iter().map(|e|match e{Event::Created(x)=>json!({"change":"Created","entry":x}),Event::Modified(x)=>json!({"change":"Modified","entry":x}),Event::Deleted(x)=>json!({"change":"Deleted","entry":x})}).collect::<Vec<_>>());
 let result=json!({"items":&next.items,"changes":changes}); *prev=Some(next); Ok(result)
 }).await.map_err(|_|"Persistence worker failed".to_string())?
}
static EVENTS:std::sync::Mutex<Option<rustsentry::security_events::Snapshot>>=std::sync::Mutex::new(None);
#[tauri::command]
async fn event_snapshot()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || -> Result<Value,String>{let _guard=guard;
 let next=rustsentry::security_events::collect().map_err(|_|"Event collection failed")?;
 let mut prev=EVENTS.lock().map_err(|_|"Event state unavailable")?;
 let changes=prev.as_ref().map(|p|next.new_events(p)).transpose().map_err(|_|"Event comparison failed")?;
 let result=json!({"items":&next.items,"channels":&next.channels,"new_events":changes}); *prev=Some(next); Ok(result)
 }).await.map_err(|_|"Event worker failed".to_string())?
}
#[tauri::command]
async fn detection_scan()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || -> Result<Value,String>{let _guard=guard;
 let rules=rustsentry::detection_rules::Rules::builtin().map_err(|_|"Rule integrity validation failed")?;
 let events=rustsentry::security_events::collect().map_err(|_|"Event collection failed")?;
 let alerts=rules.evaluate(&events).map_err(|_|"Detection evaluation failed")?;
 Ok(json!({"rules":rules.rules,"alerts":alerts,"events":events.items.len(),"channels":events.channels}))
 }).await.map_err(|_|"Detection worker failed".to_string())?
}
static BEHAVIOR_BASE:std::sync::Mutex<Option<rustsentry::behavioral_analysis::Baseline>>=std::sync::Mutex::new(None);
static BEHAVIOR_REG:std::sync::Mutex<Option<rustsentry::registry_monitor::Snapshot>>=std::sync::Mutex::new(None);
#[tauri::command]
async fn behavior_scan()->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Collection already running".into())} let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || -> Result<Value,String>{let _guard=guard;
 use rustsentry::{behavioral_analysis as b,process_monitor,network_monitor,registry_monitor,security_events,file_integrity};
 let policy=b::Policy::default(); let mut signals=Vec::new(); let mut coverage=Vec::new(); let mut evaluated=0;
 let mut note=|name:&str,result:Option<Vec<b::Signal>>,reason:&str|{match result{Some(v)=>{evaluated+=1;signals.extend(v);coverage.push(json!({"name":name,"status":"Evaluated"}));},None=>coverage.push(json!({"name":name,"status":reason}))}};
 let events=security_events::collect().ok();
 note("Authentication",events.as_ref().filter(|s|s.channels.iter().any(|c|c.channel=="Security"&&c.status=="ok")).and_then(|s|b::authentication(s,&policy).ok()),"Unavailable");
 let current=process_monitor::collect().ok().zip(network_monitor::collect().ok()).and_then(|(p,n)|b::Baseline::capture(&p,&n).ok());
 {let mut old=BEHAVIOR_BASE.lock().map_err(|_|"Behavior baseline unavailable")?;
 if let Some(next)=current{let result=old.as_ref().and_then(|p|b::growth(p,&next,&policy).ok());note("Process and connection growth",result,if old.is_none(){"Baseline created"}else{"Comparison failed"});*old=Some(next);}else{note("Process and connection growth",None,"Unavailable");}}
 {let mut old=BEHAVIOR_REG.lock().map_err(|_|"Persistence baseline unavailable")?;
 if let Ok(next)=registry_monitor::collect(){let result=old.as_ref().and_then(|p|b::persistence(p,&next,&policy).ok());note("Persistence changes",result,if old.is_none(){"Baseline created"}else{"Comparison failed"});*old=Some(next);}else{note("Persistence changes",None,"Unavailable");}}
 {let base=FIM.lock().map_err(|_|"FIM baseline unavailable")?;
 let result=base.as_ref().and_then(|p|file_integrity::Baseline::scan(&p.root).ok().and_then(|n|b::file_activity(p,&n,&policy).ok()));note("File changes",result,if base.is_none(){"Create or load FIM baseline first"}else{"Scan or comparison failed"});}
 drop(note);
 Ok(json!({"risk":if evaluated>0{Some(b::risk(&signals))}else{None},"signals":signals,"coverage":coverage,"evaluated":evaluated,"policy":policy,"events":events.map(|s|s.items.len())}))
 }).await.map_err(|_|"Behavior worker failed".to_string())?
}

#[tauri::command]
async fn settings_action(action:String, interval:Option<u32>, level:Option<String>)->Result<Value,String>{
 if BUSY.swap(true,Ordering::AcqRel){return Err("Operation already running".into())}
 let guard=Guard;
 tauri::async_runtime::spawn_blocking(move || -> Result<Value,String> {
 let _guard=guard;
 use rustsentry::config::{Config,default_path};
 let err=|e:std::io::Error| e.to_string();
 let path=default_path().map_err(err)?;
 let backup=path.with_file_name("config.desktop.backup.json");
 let pending=path.with_file_name("config.desktop.pending.json");
 let previous=path.with_file_name("config.desktop.previous.json");
 for p in [&path,&backup,&pending,&previous] {
  match std::fs::symlink_metadata(p){Ok(m)=>{use std::os::windows::fs::MetadataExt;if !m.is_file() || m.file_attributes() & 0x400 != 0{return Err("Unsafe configuration file".into())}},Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.to_string())}
 }
 let missing=match std::fs::symlink_metadata(&path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>true,Ok(_)=>false,Err(e)=>return Err(e.to_string())};
 let mut initialized=false;
 match action.as_str(){
 "read"=>{if missing && !backup.exists() && !previous.exists() && !pending.exists(){Config::load_or_create(&path).map_err(err)?;initialized=true;}},
 "initialize"=>{Config::create(&path,&Config::default()).map_err(err)?;},
 "backup"=>{Config::load(&path).map_err(err)?;if backup.exists(){archive_config(&backup)?;}Config::backup(&path,&backup).map_err(err)?;},
 "recover"=>{Config::recover(&backup,&path).map_err(err)?;},
 "save"=>{
 let mut cfg=Config::load(&path).map_err(err)?;
 cfg.monitoring_interval_secs=interval.ok_or("Missing interval")?;
 cfg.log_level=level.ok_or("Missing log level")?;
 cfg.validate().map_err(err)?;
  if pending.exists(){return Err("Pending transaction requires manual review".into())}
 if previous.exists(){archive_config(&previous)?;}
 Config::create(&pending,&cfg).map_err(err)?;
 if let Err(e)=std::fs::rename(&path,&previous){let _=std::fs::remove_file(&pending);return Err(e.to_string())}
 if let Err(e)=std::fs::hard_link(&pending,&path){let restored=std::fs::hard_link(&previous,&path);return Err(format!("Save failed: {}; rollback: {:?}",e,restored))}
 std::fs::remove_file(&pending).map_err(err)?;
 // Keep the previous configuration until explicitly archived outside the application.
 },
 _=>return Err("Unsupported configuration action".into())
 }
 let (config,error)=match Config::load(&path){Ok(c)=>(Some(c),None),Err(e)=>(None,Some(e.to_string()))};
 let modules=rustsentry::mme::builtin_order()?;
 Ok(json!({"config":config,"error":error,"initialized":initialized,"missing":missing && !initialized && !path.exists(),"modules":modules,"path":path,"backup":backup.exists(),"previous":previous.exists(),"pending":pending.exists()}))
 }).await.map_err(|_|"Configuration worker failed".to_string())?
}

fn main(){tauri::Builder::default().invoke_handler(tauri::generate_handler![consolidated_ui::consolidated_view,snapshot,inventory,processes,process_hash,network_endpoints,fim_action,registry_snapshot,event_snapshot,detection_scan,behavior_scan,settings_action]).run(tauri::generate_context!()).expect("RustSentry desktop startup failed");}

fn archive_config(p:&std::path::Path)->Result<(),String>{
 let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e|e.to_string())?.as_nanos();
 let dest=p.with_file_name(format!("{}.archive-{}-{}",p.file_name().ok_or("Invalid archive name")?.to_string_lossy(),std::process::id(),stamp));
 std::fs::hard_link(p,&dest).map_err(|e|e.to_string())?;
 std::fs::remove_file(p).map_err(|e|e.to_string())?;
 Ok(())
}


