use rustsentry::endpoint_hardening::*;
fn sample(v:Status)->Snapshot{Snapshot{schema_version:1,controls:["firewall_domain","firewall_private","firewall_public","defender_realtime","uac","smb1_disabled","secure_boot","bitlocker_system"].iter().map(|x|(x.to_string(),v)).collect()}}
#[test]fn compliant(){assert_eq!(sample(Status::Pass).audit().unwrap().score,Some(100));}
#[test]fn failed(){assert_eq!(sample(Status::Fail).audit().unwrap().score,Some(0));}
#[test]fn unknown(){assert_eq!(sample(Status::Unknown).audit().unwrap().score,None);}
#[test]fn mixed(){let mut s=sample(Status::Pass);s.controls.insert("uac".into(),Status::Fail);assert_eq!(s.audit().unwrap().score,Some(87));}
#[test]fn missing(){let mut s=sample(Status::Pass);s.controls.remove("uac");assert!(s.validate().is_err());}
#[test]fn malformed(){assert!(Snapshot::parse(b"{}").is_err());}
#[test]fn roundtrip(){let s=sample(Status::Pass);assert_eq!(Snapshot::parse(&serde_json::to_vec(&s).unwrap()).unwrap().audit().unwrap().passed,8);}
#[test]fn encrypted(){let mut r=[0;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-eh-{:032x}",u128::from_le_bytes(r)));sample(Status::Pass).save(&p,&[7;32]).unwrap();assert!(rustsentry::storage::load(&p,&[7;32]).is_ok());assert!(rustsentry::storage::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
