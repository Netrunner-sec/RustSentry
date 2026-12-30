use rustsentry::mme::*;
use semver::Version;
fn core()->Version{Version::new(0,1,0)}
fn m(id:&str,deps:&[&str])->Manifest{Manifest{schema_version:1,id:id.into(),name:id.into(),version:"0.1.0".into(),core_requirement:"^0.1.0".into(),enabled:true,dependencies:deps.iter().map(|d|Dependency{id:(*d).into(),version_requirement:"^0.1.0".into()}).collect()}}
#[test]fn builtins(){assert_eq!(builtin_order().unwrap().len(),30);}
#[test]fn duplicate(){let mut r=Registry::default();r.insert(m("RS-001",&[])).unwrap();assert!(r.insert(m("RS-001",&[])).is_err());}
#[test]fn missing(){let mut r=Registry::default();r.insert(m("RS-002",&["RS-001"])).unwrap();assert!(r.order(&core()).is_err());}
#[test]fn cycle(){let mut r=Registry::default();r.insert(m("RS-001",&["RS-002"])).unwrap();r.insert(m("RS-002",&["RS-001"])).unwrap();assert!(r.order(&core()).is_err());}
#[test]fn activation(){let mut r=Registry::default();r.insert(m("RS-001",&[])).unwrap();r.insert(m("RS-002",&["RS-001"])).unwrap();assert!(r.set_enabled("RS-001",false,&core()).is_err());assert_eq!(r.order(&core()).unwrap().len(),2);}
#[test]fn compatibility(){let mut r=Registry::default();r.insert(m("RS-001",&[])).unwrap();assert!(r.order(&Version::new(1,0,0)).is_err());}
#[test]fn malformed(){assert!(parse(b"{").is_err());assert!(parse(&vec![0;65537]).is_err());}
#[test]fn integrity(){let p=std::env::temp_dir().join(format!("rs4-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));std::fs::write(&p,b"abc").unwrap();let ok=verify_file(&p,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").unwrap();let bad=verify_file(&p,"00").unwrap();std::fs::remove_file(p).unwrap();assert!(ok&&!bad);}


























