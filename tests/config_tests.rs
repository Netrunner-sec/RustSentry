use rustsentry::config::Config;
use std::{fs, path::PathBuf, sync::atomic::{AtomicUsize, Ordering}};
static N: AtomicUsize = AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp { fn new() -> Self { let p = std::env::temp_dir().join(format!("rs2-{}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(), N.fetch_add(1, Ordering::Relaxed))); fs::create_dir(&p).unwrap(); Self(p) } }
impl Drop for Temp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
#[test] fn defaults() { assert!(Config::default().validate().is_ok()); }
#[test] fn invalid_interval() { let c = Config { monitoring_interval_secs: 0, ..Default::default() }; assert!(c.validate().is_err()); }
#[test] fn disabled_features() { let c = Config { active_response_enabled: true, ..Default::default() }; assert!(c.validate().is_err()); }
#[test] fn roundtrip() { let t = Temp::new(); let p = t.0.join("config.json"); assert_eq!(Config::load_or_create(&p).unwrap(), Config::default()); assert_eq!(Config::load(&p).unwrap(), Config::default()); assert!(Config::create(&p, &Config::default()).is_err()); }
#[test] fn malformed() { let t = Temp::new(); let p = t.0.join("config.json"); fs::write(&p, b"{").unwrap(); assert!(Config::load_or_create(&p).is_err()); assert_eq!(fs::read(&p).unwrap(), b"{"); }
#[test] fn recovery() { let t = Temp::new(); let p = t.0.join("config.json"); let b = t.0.join("backup.json"); let r = t.0.join("recovered.json"); Config::create(&p, &Config::default()).unwrap(); Config::backup(&p, &b).unwrap(); Config::recover(&b, &r).unwrap(); assert_eq!(Config::load(&r).unwrap(), Config::default()); }
#[test] fn oversized() { let t = Temp::new(); let p = t.0.join("config.json"); fs::write(&p, vec![b' '; 65537]).unwrap(); assert!(Config::load(&p).is_err()); }
