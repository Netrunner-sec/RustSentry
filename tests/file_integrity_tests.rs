use rustsentry::file_integrity::{Baseline,Event};
use std::{fs,path::PathBuf};
struct Temp(PathBuf);impl Temp{fn new()->Self{let mut b=[0u8;16];getrandom::getrandom(&mut b).unwrap();let p=std::env::temp_dir().join(format!("rs-fim-{:032x}",u128::from_le_bytes(b)));fs::create_dir(&p).unwrap();Self(p)}}impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
#[test]fn hash(){let t=Temp::new();fs::write(t.0.join("a"),b"abc").unwrap();let s=Baseline::scan(&t.0).unwrap();assert_eq!(s.files[&PathBuf::from("a")].sha256,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
#[test]fn roundtrip(){let t=Temp::new();let s=Baseline::scan(&t.0).unwrap();assert_eq!(s,Baseline::parse(&s.json().unwrap()).unwrap());}
#[test]fn created(){let t=Temp::new();let a=Baseline::scan(&t.0).unwrap();fs::write(t.0.join("a"),b"a").unwrap();assert_eq!(a.diff(&Baseline::scan(&t.0).unwrap()).unwrap(),vec![Event::Created("a".into())]);}
#[test]fn modified(){let t=Temp::new();fs::write(t.0.join("a"),b"a").unwrap();let a=Baseline::scan(&t.0).unwrap();fs::write(t.0.join("a"),b"b").unwrap();assert_eq!(a.diff(&Baseline::scan(&t.0).unwrap()).unwrap(),vec![Event::Modified("a".into())]);}
#[test]fn deleted(){let t=Temp::new();fs::write(t.0.join("a"),b"a").unwrap();let a=Baseline::scan(&t.0).unwrap();fs::remove_file(t.0.join("a")).unwrap();assert_eq!(a.diff(&Baseline::scan(&t.0).unwrap()).unwrap(),vec![Event::Deleted("a".into())]);}
#[test]fn bounds(){assert!(Baseline::parse(&vec![0;1048577]).is_err());assert!(Baseline::scan(std::path::Path::new("relative")).is_err());}
#[test]fn malformed(){assert!(Baseline::parse(b"bad").is_err());}
#[test]fn encrypted(){let t=Temp::new();let d=t.0.join("data");fs::create_dir(&d).unwrap();let s=Baseline::scan(&d).unwrap();let p=t.0.join("baseline.enc");s.save_encrypted(&p,&[7;32]).unwrap();assert_eq!(s,Baseline::load_encrypted(&p,&[7;32]).unwrap());assert!(Baseline::load_encrypted(&p,&[8;32]).is_err());}
