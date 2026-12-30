use rustsentry::security_events::{Snapshot,Entry,Channel};
fn snap()->Snapshot{Snapshot{schema_version:1,items:vec![Entry{channel:"System".into(),record_id:1,event_id:42,provider:"test".into(),timestamp:"2026-12-29T00:00:00Z".into(),level:4}],channels:["Security","System","Application","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-Sysmon/Operational"].iter().map(|c|Channel{channel:(*c).into(),status:"ok".into()}).collect()}}
#[test]fn roundtrip(){let s=snap();assert_eq!(s,Snapshot::parse(&s.json().unwrap()).unwrap());}
#[test]fn bounds(){assert!(Snapshot::parse(&vec![0;1048577]).is_err());}
#[test]fn malformed(){assert!(Snapshot::parse(b"bad").is_err());}
#[test]fn duplicate(){let mut s=snap();s.items.push(s.items[0].clone());assert!(s.validate().is_err());}
#[test]fn channel(){let mut s=snap();s.items[0].channel="unknown".into();assert!(s.validate().is_err());}
#[test]fn partial(){let mut s=snap();s.channels[0].status="unavailable".into();assert!(s.validate().is_ok());}
#[test]fn new_events(){let a=snap();let mut b=snap();let mut e=b.items[0].clone();e.record_id=2;b.items.push(e.clone());assert_eq!(b.new_events(&a).unwrap(),vec![e]);}
#[test]fn encrypted(){let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-evt-{:032x}",u128::from_le_bytes(r)));let s=snap();s.save_encrypted(&p,&[7;32]).unwrap();let result=Snapshot::load_encrypted(&p,&[7;32]);std::fs::remove_file(p).unwrap();assert_eq!(s,result.unwrap());}
