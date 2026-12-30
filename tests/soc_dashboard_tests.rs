use rustsentry::soc_dashboard::*;
fn sample()->Metrics{Metrics{modules:26,processes:Some(1),tcp:Some(0),udp:Some(0),persistence:Some(1),events:Some(0),channels:Some(5),alerts:Some(0),risk:Some(0),signals:Some(0)}}
#[test]fn complete(){assert_eq!(sample().summarize().unwrap().available,6);}
#[test]fn partial(){let mut m=sample();m.channels=Some(4);assert!(m.summarize().unwrap().partial);assert_eq!(m.summarize().unwrap().attention,None);}
#[test]fn alert(){let mut m=sample();m.alerts=Some(1);assert_eq!(m.summarize().unwrap().attention,Some(true));}
#[test]fn risk(){let mut m=sample();m.risk=Some(101);assert!(m.summarize().is_err());}
#[test]fn modules(){let mut m=sample();m.modules=31;assert!(m.summarize().is_err());}
#[test]fn network(){let mut m=sample();m.udp=None;assert_eq!(m.summarize().unwrap().available,5);}
#[test]fn quiet(){assert_eq!(sample().summarize().unwrap().attention,Some(false));}
#[test]fn encrypted(){let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs26-{:032x}",u128::from_le_bytes(r)));sample().save(&p,&[7;32]).unwrap();assert_eq!(Metrics::load(&p,&[7;32]).unwrap().modules,26);assert!(Metrics::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
