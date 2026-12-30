use rustsentry::registry_monitor::{Snapshot,Entry,Event};
fn snap()->Snapshot{Snapshot{schema_version:1,items:vec![Entry{kind:"registry".into(),id:"Run/test".into(),sha256:"a".repeat(64)}]}}
#[test]fn roundtrip(){let s=snap();assert_eq!(s,Snapshot::parse(&s.json().unwrap()).unwrap());}
#[test]fn bounds(){assert!(Snapshot::parse(&vec![0;1048577]).is_err());}
#[test]fn malformed(){assert!(Snapshot::parse(b"bad").is_err());}
#[test]fn duplicate(){let mut s=snap();s.items.push(s.items[0].clone());assert!(s.validate().is_err());}
#[test]fn modified(){let a=snap();let mut b=snap();b.items[0].sha256="b".repeat(64);assert_eq!(a.diff(&b).unwrap(),vec![Event::Modified(b.items[0].clone())]);}
#[test]fn created(){let b=snap();let mut a=snap();a.items.clear();assert_eq!(a.diff(&b).unwrap(),vec![Event::Created(b.items[0].clone())]);}
#[test]fn deleted(){let a=snap();let mut b=snap();b.items.clear();assert_eq!(a.diff(&b).unwrap(),vec![Event::Deleted(a.items[0].clone())]);}
#[test]fn encrypted(){let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-reg-{:032x}",u128::from_le_bytes(r)));let s=snap();s.save_encrypted(&p,&[7;32]).unwrap();let result=Snapshot::load_encrypted(&p,&[7;32]);std::fs::remove_file(p).unwrap();assert_eq!(s,result.unwrap());}
