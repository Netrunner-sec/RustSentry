use rustsentry::{digital_forensics::*,incident_management::{Incident,Severity}};
fn incident()->Incident{Incident::new("Test",Severity::High,"operator",1).unwrap()}
fn sample()->Evidence{Evidence::from_bytes(&incident(),"synthetic",b"abc","operator",2).unwrap()}
#[test]fn integrity(){let e=sample();assert!(e.verify(b"abc").unwrap());assert!(!e.verify(b"abd").unwrap());}
#[test]fn custody(){let mut e=sample();e.transfer("analyst","review",3).unwrap();assert!(e.validate().is_ok());}
#[test]fn tamper(){let mut e=sample();e.custody[0].actor="other".into();assert!(e.validate().is_err());}
#[test]fn chronology(){assert!(sample().transfer("analyst","review",1).is_err());}
#[test]fn association(){let mut i=incident();let e=Evidence::from_bytes(&i,"test",b"abc","operator",2).unwrap();e.attach(&mut i).unwrap();assert_eq!(i.evidence.len(),1);assert!(e.attach(&mut incident()).is_err());}
#[test]fn malformed(){assert!(Evidence::parse(b"{}").is_err());}
#[test]fn collection(){let i=incident();let p=std::env::temp_dir().join(&i.id);std::fs::write(&p,b"abc").unwrap();let e=collect(&i,&p,"operator",2).unwrap();assert!(e.verify(b"abc").unwrap());std::fs::remove_file(p).unwrap();}
#[test]fn encrypted(){let e=sample();let p=std::env::temp_dir().join(&e.incident_id);e.save(&p,&[7;32]).unwrap();assert!(Evidence::load(&p,&[7;32]).unwrap().verify(b"abc").unwrap());assert!(Evidence::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
