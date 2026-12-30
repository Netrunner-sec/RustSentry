use rustsentry::central_management::*;
fn key()->String{"a".repeat(32)}
fn report()->Report{Report{agent_id:key(),sequence:1,observed_at:10,passed:5,failed:1,unknown:2}}
#[test]fn enrollment(){let mut r=Registry::default();r.enroll(key()).unwrap();assert!(r.enroll(key()).is_err());assert!(r.enroll("bad".into()).is_err());}
#[test]fn unknown_agent(){assert!(Registry::default().ingest(report(),10).is_err());}
#[test]fn replay(){let mut r=Registry::default();r.enroll(key()).unwrap();r.ingest(report(),10).unwrap();assert!(r.ingest(report(),10).is_err());}
#[test]fn summary(){let mut r=Registry::default();r.enroll(key()).unwrap();r.ingest(report(),10).unwrap();let s=r.summary(11,5).unwrap();assert_eq!((s.reporting,s.passed,s.failed,s.unknown),(1,5,1,2));assert_eq!(r.summary(20,5).unwrap().stale,1);}
#[test]fn invalid(){let mut r=report();r.passed=usize::MAX;assert!(r.validate().is_err());assert!(Registry::parse(b"{}").is_err());}
#[test]fn future(){let mut r=Registry::default();r.enroll(key()).unwrap();assert!(r.ingest(report(),9).is_err());}
#[test]fn roundtrip(){let mut r=Registry::default();r.enroll(new_agent_id().unwrap()).unwrap();assert_eq!(Registry::parse(&serde_json::to_vec(&r).unwrap()).unwrap().agents.len(),1);}
#[test]fn encrypted(){let p=std::env::temp_dir().join(format!("rs29-{}",new_agent_id().unwrap()));let mut r=Registry::default();r.enroll(key()).unwrap();r.save(&p,&[7;32]).unwrap();assert_eq!(Registry::load(&p,&[7;32]).unwrap().agents.len(),1);assert!(Registry::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
