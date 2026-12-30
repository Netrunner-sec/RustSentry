use rustsentry::incident_management::*;
fn sample()->Incident{Incident::new("Test",Severity::High,"operator",1).unwrap()}
#[test]fn create(){assert_eq!(sample().state().unwrap(),State::Open);assert_ne!(sample().id,sample().id);}
#[test]fn lifecycle(){let mut s=sample();for state in [State::Investigating,State::Contained,State::Recovered,State::Closed,State::Investigating]{s.transition(state,"operator","verified",2).unwrap();}assert_eq!(s.state().unwrap(),State::Investigating);}
#[test]fn invalid_transition(){let mut s=sample();assert!(s.transition(State::Closed,"operator","skip",2).is_err());assert_eq!(s.history.len(),1);}
#[test]fn chronology(){let mut s=sample();assert!(s.transition(State::Investigating,"operator","backdated",0).is_err());}
#[test]fn evidence(){let mut s=sample();s.attach("sha256:example").unwrap();assert!(s.attach("sha256:example").is_err());assert!(s.attach("").is_err());}
#[test]fn malformed(){assert!(Incident::parse(b"{}").is_err());let mut s=sample();s.history.clear();assert!(s.validate().is_err());}
#[test]fn correlation(){use rustsentry::threat_correlation::{Evidence,Kind,correlate};let a=correlate(&[Evidence{kind:Kind::AuthBurst,subject:"host".into(),id:"a".into(),observed_at:1},Evidence{kind:Kind::Persistence,subject:"host".into(),id:"b".into(),observed_at:1}],2,30).unwrap();let s=Incident::from_alert(&a[0],"operator",2).unwrap();assert_eq!(s.severity,Severity::High);assert_eq!(s.evidence.len(),2);}
#[test]fn encrypted(){let s=sample();let p=std::env::temp_dir().join(&s.id);s.save(&p,&[7;32]).unwrap();assert_eq!(Incident::load(&p,&[7;32]).unwrap().id,s.id);assert!(Incident::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
