use rustsentry::release_update::Manifest;
use semver::Version;
fn manifest()->Manifest{Manifest{schema_version:1,version:"0.2.0".into(),core_requirement:"^0.1.0".into(),platform:"windows-x86_64".into(),artifact:"rustsentry-test.zip".into(),size:3,sha256:"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into()}}
fn v(s:&str)->Version{Version::parse(s).unwrap()}
#[test]fn eligible(){manifest().eligible(&v("0.1.0"),&v("0.1.0")).unwrap();}
#[test]fn downgrade(){assert!(manifest().eligible(&v("0.3.0"),&v("0.1.0")).is_err());assert!(manifest().eligible(&v("0.2.0"),&v("0.1.0")).is_err());}
#[test]fn compatibility(){assert!(manifest().eligible(&v("0.1.0"),&v("1.0.0")).is_err());}
#[test]fn invalid(){let mut m=manifest();m.artifact="../bad.zip".into();assert!(m.validate().is_err());assert!(Manifest::parse(b"{}").is_err());}
#[test]fn bounds(){let mut m=manifest();m.size=u64::MAX;assert!(m.validate().is_err());assert!(Manifest::parse(&vec![0;16385]).is_err());}
#[test]fn roundtrip(){let m=manifest();assert_eq!(Manifest::parse(&serde_json::to_vec(&m).unwrap()).unwrap().version,m.version);}
#[test]fn integrity(){let m=manifest();let d=std::env::temp_dir().join(format!("rs30-{}",rustsentry::central_management::new_agent_id().unwrap()));std::fs::create_dir(&d).unwrap();let p=d.join(&m.artifact);std::fs::write(&p,b"abc").unwrap();m.verify(&p,&m.sha256).unwrap();assert!(m.verify(&p,&"0".repeat(64)).is_err());std::fs::write(&p,b"abd").unwrap();assert!(m.verify(&p,&m.sha256).is_err());std::fs::remove_dir_all(d).unwrap();}
#[test]fn encrypted(){let p=std::env::temp_dir().join(format!("rs30-{}",rustsentry::central_management::new_agent_id().unwrap()));manifest().save(&p,&[7;32]).unwrap();assert_eq!(Manifest::load(&p,&[7;32]).unwrap().version,"0.2.0");assert!(Manifest::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
