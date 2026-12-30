use rustsentry::{quarantine::*,incident_management::{Incident,Severity}};
fn incident()->Incident{Incident::new("Test",Severity::High,"operator",1).unwrap()}
fn sample()->Record{Record::new(&incident(),"synthetic",b"abc","operator",2).unwrap()}
#[test]fn roundtrip(){assert_eq!(&*sample().bytes().unwrap(),b"abc");}
#[test]fn tamper(){let mut r=sample();r.payload_hex="616264".into();assert!(r.bytes().is_err());}
#[test]fn malformed(){let mut r=sample();r.payload_hex="zz".into();assert!(r.bytes().is_err());}
#[test]fn bounds(){assert!(Record::new(&incident(),"test",&vec![0;327681],"operator",2).is_err());}
#[test]fn encrypted(){let r=sample();let p=std::env::temp_dir().join(&r.evidence.incident_id);r.save(&p,&[7;32]).unwrap();assert!(Record::load(&p,&[8;32]).is_err());assert_eq!(&*Record::load(&p,&[7;32]).unwrap().bytes().unwrap(),b"abc");std::fs::remove_file(p).unwrap();}
#[test]fn restore(){let r=sample();let p=std::env::temp_dir().join(&r.evidence.incident_id);assert!(r.restore(&p,"wrong").is_err());r.restore(&p,&r.evidence.sha256).unwrap();assert_eq!(std::fs::read(&p).unwrap(),b"abc");assert!(r.restore(&p,&r.evidence.sha256).is_err());std::fs::remove_file(p).unwrap();}
#[test]fn capture_original(){let i=incident();let p=std::env::temp_dir().join(&i.id);std::fs::write(&p,b"abc").unwrap();let r=capture(&i,&p,"operator",2).unwrap();assert_eq!(&*r.bytes().unwrap(),b"abc");assert_eq!(std::fs::read(&p).unwrap(),b"abc");std::fs::remove_file(p).unwrap();}
#[test]fn relative(){assert!(capture(&incident(),std::path::Path::new("relative"),"operator",2).is_err());}
