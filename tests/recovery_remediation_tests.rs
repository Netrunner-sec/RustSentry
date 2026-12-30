use rustsentry::{recovery_remediation::Plan,quarantine::Record,incident_management::{Incident,Severity}};
fn sample()->(Incident,Record){let i=Incident::new("Test",Severity::High,"operator",1).unwrap();let r=Record::new(&i,"synthetic",b"abc","operator",2).unwrap();(i,r)}
#[test]fn preview(){let(i,r)=sample();assert!(Plan::new(&i,&r,"operator",3).unwrap().preview(&i,&r,4).is_ok());}
#[test]fn expiry(){let(i,r)=sample();assert!(Plan::new(&i,&r,"operator",3).unwrap().preview(&i,&r,904).is_err());}
#[test]fn actor(){let(i,r)=sample();assert!(Plan::new(&i,&r,"",3).is_err());}
#[test]fn mismatch(){let(i,r)=sample();let j=Incident::new("Other",Severity::High,"operator",1).unwrap();assert!(Plan::new(&j,&r,"operator",3).is_err());assert_ne!(i.id,j.id);}
#[test]fn tamper(){let(i,r)=sample();let mut p=Plan::new(&i,&r,"operator",3).unwrap();p.sha256.clear();assert!(p.preview(&i,&r,4).is_err());}
#[test]fn confirmation(){let(i,r)=sample();let p=Plan::new(&i,&r,"operator",3).unwrap();let f=std::env::temp_dir().join(&i.id);assert!(p.restore(&i,&r,&f,4,false).is_err());assert!(!f.exists());}
#[test]fn restore(){let(i,r)=sample();let p=Plan::new(&i,&r,"operator",3).unwrap();let f=std::env::temp_dir().join(&i.id);p.restore(&i,&r,&f,4,true).unwrap();assert_eq!(std::fs::read(&f).unwrap(),b"abc");assert!(p.restore(&i,&r,&f,4,true).is_err());std::fs::remove_file(f).unwrap();}
#[test]fn encrypted(){let(i,r)=sample();let p=Plan::new(&i,&r,"operator",3).unwrap();let f=std::env::temp_dir().join(&i.id);p.save(&i,&r,&f,&[7;32]).unwrap();assert_eq!(Plan::load(&i,&r,&f,&[7;32],4).unwrap(),p);assert!(Plan::load(&i,&r,&f,&[8;32],4).is_err());std::fs::remove_file(f).unwrap();}
