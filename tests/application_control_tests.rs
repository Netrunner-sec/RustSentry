use rustsentry::{application_control::*,process_monitor::{Snapshot,Process}};
fn policy()->Policy{Policy{schema_version:1,allow:vec!["a".repeat(64)],deny:vec!["b".repeat(64)]}}
fn snap()->Snapshot{Snapshot{schema_version:1,items:vec![Process{pid:1,ppid:0,name:"test.exe".into(),path:None,created:None,memory:0,cpu_100ns:0}]}}
#[test]fn allowed(){assert_eq!(policy().evaluate(Some(&"A".repeat(64))).unwrap(),Decision::Allowed);}
#[test]fn denied(){assert_eq!(policy().evaluate(Some(&"b".repeat(64))).unwrap(),Decision::Denied);}
#[test]fn unlisted(){assert_eq!(policy().evaluate(Some(&"c".repeat(64))).unwrap(),Decision::Unlisted);}
#[test]fn unknown(){assert_eq!(policy().evaluate(None).unwrap(),Decision::Unknown);}
#[test]fn conflict(){let mut p=policy();p.deny.push("A".repeat(64));assert!(p.validate().is_err());}
#[test]fn malformed(){assert!(Policy::parse(b"{}").is_err());assert!(policy().evaluate(Some("bad")).is_err());}
#[test]fn inventory(){assert_eq!(audit(&snap(),&policy(),&[(1,"b".repeat(64))]).unwrap()[0].risk,80);assert!(audit(&snap(),&policy(),&[(2,"b".repeat(64))]).is_err());}
#[test]fn encrypted(){let mut r=[0;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-ace-{:032x}",u128::from_le_bytes(r)));save(&p,&[7;32],&audit(&snap(),&policy(),&[]).unwrap()).unwrap();assert!(rustsentry::storage::load(&p,&[7;32]).is_ok());assert!(rustsentry::storage::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
