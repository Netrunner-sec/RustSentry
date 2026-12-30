use rustsentry::threat_correlation::*;
fn e(kind:Kind,id:&str,t:u64)->Evidence{Evidence{kind,subject:"host".into(),id:id.into(),observed_at:t}}
#[test]fn correlation(){let a=correlate(&[e(Kind::AuthBurst,"a",10),e(Kind::Persistence,"b",11)],11,30).unwrap();assert_eq!(a[0].score,55);}
#[test]fn duplicate(){let x=e(Kind::AuthBurst,"a",10);assert!(correlate(&[x.clone(),x],10,30).unwrap().is_empty());}
#[test]fn window(){assert!(correlate(&[e(Kind::AuthBurst,"a",1),e(Kind::Persistence,"b",100)],100,30).unwrap().is_empty());}
#[test]fn isolation(){let mut b=e(Kind::Persistence,"b",10);b.subject="other".into();assert!(correlate(&[e(Kind::AuthBurst,"a",10),b],10,30).unwrap().is_empty());}
#[test]fn bounds(){assert!(correlate(&[],10,0).is_err());assert!(correlate(&[e(Kind::AuthBurst,"a",11)],10,30).is_err());}
#[test]fn cap(){let a=correlate(&[e(Kind::HashIoc,"a",10),e(Kind::IpIoc,"b",10),e(Kind::Persistence,"c",10)],10,30).unwrap();assert_eq!(a[0].score,100);}
#[test]fn behavioral_adapter(){let s=rustsentry::behavioral_analysis::Signal{kind:"authentication_failure_burst".into(),count:5,threshold:5,score:60};assert_eq!(behavioral(&[s],"host",10).unwrap()[0].kind,Kind::AuthBurst);}
#[test]fn encrypted(){let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-tce-{:032x}",u128::from_le_bytes(r)));save(&p,&[7;32],&[e(Kind::HashIoc,"a",10),e(Kind::IpIoc,"b",10)],10,30).unwrap();assert!(rustsentry::storage::load(&p,&[7;32]).is_ok());assert!(rustsentry::storage::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
