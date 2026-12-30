use rustsentry::{audit_compliance::*,endpoint_hardening::Snapshot};
fn sample()->Snapshot{Snapshot::parse(br#"{"schema_version":1,"controls":{"firewall_domain":"pass","firewall_private":"pass","firewall_public":"pass","defender_realtime":"pass","uac":"fail","smb1_disabled":"pass","secure_boot":"unknown","bitlocker_system":"unknown"}}"#).unwrap()}
#[test]fn assessment(){let a=assess(&sample()).unwrap();assert_eq!((a.passed,a.failed,a.unknown,a.coverage_percent,a.score),(5,1,2,75,None));assert_eq!(a.findings,vec!["uac"]);}
#[test]fn chain(){let mut j=Journal::default();j.append(1,"operator","review").unwrap();j.append(2,"operator","close").unwrap();assert_eq!(j.entries[1].previous,j.entries[0].digest);j.validate().unwrap();}
#[test]fn tamper(){let mut j=Journal::default();j.append(1,"operator","review").unwrap();j.entries[0].action="close".into();assert!(j.validate().is_err());}
#[test]fn order(){let mut j=Journal::default();j.append(2,"operator","review").unwrap();assert!(j.append(1,"operator","close").is_err());}
#[test]fn invalid_actor(){assert!(Journal::default().append(1,"","review").is_err());}
#[test]fn malformed(){assert!(Journal::parse(b"{}").is_err());assert!(Journal::parse(&vec![0;1048577]).is_err());}
#[test]fn roundtrip(){let mut j=Journal::default();j.append(1,"operator","review").unwrap();assert_eq!(Journal::parse(&serde_json::to_vec(&j).unwrap()).unwrap().entries.len(),1);}
#[test]fn encrypted(){let mut r=[0;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs28-{:032x}",u128::from_le_bytes(r)));let mut j=Journal::default();j.append(1,"operator","review").unwrap();j.save(&p,&[7;32]).unwrap();assert_eq!(Journal::load(&p,&[7;32]).unwrap().entries.len(),1);assert!(Journal::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
