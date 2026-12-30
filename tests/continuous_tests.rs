use rustsentry::continuous::{Collector,Report};
#[test] fn rotation(){let c=Collector::Process;assert_eq!(c.next().next().next().next(),c);}
#[test] fn names(){assert_eq!(Collector::Events.name(),"events");}
#[test] fn failure(){let r=Report::new(Collector::Process,1,Err(std::io::Error::other("failure")));assert_eq!(r.status,"unavailable");assert_eq!(r.records,None);}
#[test] fn zero(){let r=Report::new(Collector::Network,1,Ok((0,None,None)));assert_eq!(r.records,Some(0));}
#[test] fn coverage(){let r=Report::new(Collector::Events,1,Ok((10,Some(2),Some(3))));assert_eq!(r.channels_ok,Some(3));assert_eq!(r.alerts,Some(2));}
#[test] fn json(){let r=Report::new(Collector::Persistence,1,Ok((2,None,None)));let v=serde_json::to_value(r).unwrap();assert_eq!(v["schema_version"],1);}
