use rustsentry::{detection_rules::{Rules,save_encrypted},security_events::{Snapshot,Entry,Channel}};
fn snap()->Snapshot{Snapshot{schema_version:1,items:vec![Entry{channel:"Security".into(),record_id:1,event_id:4625,provider:"Microsoft-Windows-Security-Auditing".into(),timestamp:"2026-12-29T00:00:00Z".into(),level:0}],channels:["Security","System","Application","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-Sysmon/Operational"].iter().map(|c|Channel{channel:(*c).into(),status:"ok".into()}).collect()}}
#[test]fn builtin(){assert_eq!(Rules::builtin().unwrap().rules.len(),3);}
#[test]fn matching(){let a=Rules::builtin().unwrap().evaluate(&snap()).unwrap();assert_eq!(a.len(),1);assert_eq!(a[0].severity,"medium");}
#[test]fn provider(){let mut s=snap();s.items[0].provider="other".into();assert!(Rules::builtin().unwrap().evaluate(&s).unwrap().is_empty());}
#[test]fn malformed(){assert!(Rules::parse(b"bad").is_err());}
#[test]fn bounds(){assert!(Rules::parse(&vec![0;65537]).is_err());}
#[test]fn duplicate(){let mut r=Rules::builtin().unwrap();r.rules.push(r.rules[0].clone());assert!(r.validate().is_err());}
#[test]fn integrity(){assert!(Rules::verified(b"{}","wrong").is_err());}
#[test]fn encrypted(){let a=Rules::builtin().unwrap().evaluate(&snap()).unwrap();let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-dre-{:032x}",u128::from_le_bytes(r)));save_encrypted(&p,&[7;32],&a).unwrap();let b=rustsentry::storage::load(&p,&[7;32]).unwrap();std::fs::remove_file(p).unwrap();assert_eq!(a,serde_json::from_slice::<Vec<rustsentry::detection_rules::Alert>>(&b).unwrap());}
