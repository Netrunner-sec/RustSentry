use rustsentry::device_control::*;
fn inv(id:&str)->Inventory{Inventory{schema_version:1,items:vec![Device{id:id.into(),name:"Test device".into(),class:"USB".into()}]}}
fn policy()->Policy{Policy{schema_version:1,allow:vec!["USB\\A".into()],deny:vec!["USB\\B".into()]}}
#[test]fn allowed(){assert_eq!(audit(&inv("usb\\a"),&policy()).unwrap()[0].decision,Decision::Allowed);}
#[test]fn denied(){assert_eq!(audit(&inv("USB\\B"),&policy()).unwrap()[0].risk,80);}
#[test]fn unlisted(){assert_eq!(audit(&inv("USB\\C"),&policy()).unwrap()[0].decision,Decision::Unlisted);}
#[test]fn conflict(){let mut p=policy();p.deny.push("usb\\a".into());assert!(p.validate().is_err());}
#[test]fn malformed(){assert!(Inventory::parse(b"{}").is_err());assert!(inv("").validate().is_err());}
#[test]fn duplicate(){let mut s=inv("USB\\A");s.items.push(s.items[0].clone());assert!(s.validate().is_err());}
#[test]fn lifecycle(){let (a,b)=changes(&inv("USB\\A"),&inv("USB\\B")).unwrap();assert_eq!(a,vec![String::from("USB\\B")]);assert_eq!(b,vec![String::from("USB\\A")]);}
#[test]fn encrypted(){let mut r=[0;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-dce-{:032x}",u128::from_le_bytes(r)));save(&p,&[7;32],&audit(&inv("USB\\A"),&policy()).unwrap()).unwrap();assert!(rustsentry::storage::load(&p,&[7;32]).is_ok());assert!(rustsentry::storage::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
