use rustsentry::consolidation::Report;
use semver::Version;
fn core()->Version{Version::parse(env!("CARGO_PKG_VERSION")).unwrap()}
#[test]fn complete(){let r=Report::builtin().unwrap();assert_eq!(r.modules.len(),30);assert_eq!(r.activation_order.len(),30);}
#[test]fn dependency_order(){let r=Report::builtin().unwrap();for m in &r.modules{let pos=r.activation_order.iter().position(|x|x==&m.id).unwrap();for d in &m.dependencies{assert!(r.activation_order.iter().position(|x|x==&d.id).unwrap()<pos);}}}
#[test]fn missing(){let mut r=Report::builtin().unwrap();r.modules.pop();assert!(Report::from_manifests(r.modules,&core()).is_err());}
#[test]fn duplicate(){let mut r=Report::builtin().unwrap();r.modules[0]=r.modules[1].clone();assert!(Report::from_manifests(r.modules,&core()).is_err());}
#[test]fn disabled(){let mut r=Report::builtin().unwrap();r.modules[0].enabled=false;assert!(Report::from_manifests(r.modules,&core()).is_err());}
#[test]fn incompatible(){let mut r=Report::builtin().unwrap();r.modules[0].core_requirement="^99.0.0".into();assert!(Report::from_manifests(r.modules,&core()).is_err());}
#[test]fn roundtrip(){let r=Report::builtin().unwrap();let mut x=Report::parse(&r.json().unwrap()).unwrap();x.activation_order.reverse();assert!(x.validate().is_err());assert!(Report::parse(b"{}").is_err());}
#[test]fn encrypted(){let p=std::env::temp_dir().join(format!("rs-con-{}",rustsentry::central_management::new_agent_id().unwrap()));Report::builtin().unwrap().save(&p,&[7;32]).unwrap();assert_eq!(Report::load(&p,&[7;32]).unwrap().modules.len(),30);assert!(Report::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
