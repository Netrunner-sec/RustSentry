use rustsentry::{ransomware_protection::*,file_integrity::{Baseline,Entry}};
use std::path::PathBuf;
fn base()->Baseline{Baseline{schema_version:1,root:std::env::temp_dir(),files:Default::default()}}
fn add(b:&mut Baseline,p:&str,c:char){b.files.insert(PathBuf::from(p),Entry{sha256:c.to_string().repeat(64),size:1,modified_ns:0});}
#[test]fn empty(){let b=base();assert_eq!(evaluate(&b,&b,&[],&[],1).unwrap().score,0);}
#[test]fn mass(){let a=base();let mut b=base();for i in 0..20{add(&mut b,&format!("f{i}"),'a');}assert_eq!(evaluate(&a,&b,&[],&[],10).unwrap().score,30);}
#[test]fn window(){let a=base();let mut b=base();for i in 0..20{add(&mut b,&format!("f{i}"),'a');}assert_eq!(evaluate(&a,&b,&[],&[],301).unwrap().score,0);}
#[test]fn canary(){let mut a=base();add(&mut a,"canary",'a');assert_eq!(evaluate(&a,&base(),&["canary".into()],&[],1).unwrap().score,40);}
#[test]fn rename(){let mut a=base();let mut b=base();for i in 0..5{add(&mut a,&format!("f{i}.txt"),'a');add(&mut b,&format!("f{i}.new"),'a');}assert_eq!(evaluate(&a,&b,&[],&[],1).unwrap().extension_pairs,5);}
#[test]fn entropy(){let mut a=base();let mut b=base();let mut e=vec![];for i in 0..3{let p=format!("f{i}");add(&mut a,&p,'a');add(&mut b,&p,'b');e.push((p.into(),3.0,7.9));}assert_eq!(evaluate(&a,&b,&[],&e,1).unwrap().score,30);}
#[test]fn invalid(){let a=base();assert!(evaluate(&a,&a,&[],&[],0).is_err());assert!(evaluate(&a,&a,&["missing".into()],&[],1).is_err());}
#[test]fn encrypted(){let a=base();let mut r=[0;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-rpe-{:032x}",u128::from_le_bytes(r)));save(&p,&[7;32],&evaluate(&a,&a,&[],&[],1).unwrap()).unwrap();assert!(rustsentry::storage::load(&p,&[7;32]).is_ok());assert!(rustsentry::storage::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
