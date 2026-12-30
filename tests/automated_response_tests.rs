use rustsentry::{automated_response::*,incident_management::{Incident,Severity,State}};
fn sample()->Incident{Incident::new("Test",Severity::Critical,"operator",1).unwrap()}
#[test]fn policy(){let i=sample();assert_eq!(Plan::new(&i,2).unwrap().actions.len(),4);let l=Incident::new("Low",Severity::Low,"operator",1).unwrap();assert_eq!(Plan::new(&l,2).unwrap().actions,vec![Action::Review]);}
#[test]fn dry_run(){let i=sample();let p=Plan::new(&i,2).unwrap();assert_eq!(p.preview(&i,3).unwrap(),p.actions);assert_eq!(i.state().unwrap(),State::Open);}
#[test]fn expiry(){let i=sample();let p=Plan::new(&i,2).unwrap();assert!(p.preview(&i,903).is_err());assert!(p.preview(&i,1).is_err());}
#[test]fn stale(){let mut i=sample();let p=Plan::new(&i,2).unwrap();i.transition(State::Investigating,"operator","review",3).unwrap();assert!(p.validate(&i).is_err());}
#[test]fn tamper(){let i=sample();let mut p=Plan::new(&i,2).unwrap();p.actions.clear();assert!(p.validate(&i).is_err());}
#[test]fn review(){let i=sample();let p=Plan::new(&i,2).unwrap();assert!(Review::new(&p,&i,"","note",3,true).is_err());assert!(!Review::new(&p,&i,"operator","denied",3,false).unwrap().approved);}
#[test]fn closed(){let mut i=sample();for s in [State::Investigating,State::Contained,State::Recovered,State::Closed]{i.transition(s,"operator","review",2).unwrap();}assert!(Plan::new(&i,3).is_err());}
#[test]fn encrypted(){let i=sample();let p=Plan::new(&i,2).unwrap();let f=std::env::temp_dir().join(&i.id);p.save(&i,&f,&[7;32]).unwrap();assert_eq!(Plan::load(&i,&f,&[7;32]).unwrap(),p);assert!(Plan::load(&i,&f,&[8;32]).is_err());std::fs::remove_file(f).unwrap();}
