use rustsentry::network_monitor::{Snapshot,Event};
use serde_json::{json,Value};
fn tcp()->Value{json!({"protocol":"tcp","local_address":"127.0.0.1","local_port":80,"remote_address":"0.0.0.0","remote_port":0,"state":"Listen","pid":10})}
fn udp()->Value{json!({"protocol":"udp","local_address":"::","local_port":53,"remote_address":null,"remote_port":null,"state":null,"pid":11})}
fn snap(items:Vec<Value>)->Snapshot{Snapshot::parse(&serde_json::to_vec(&json!({"schema_version":1,"items":items})).unwrap()).unwrap()}
#[test]fn roundtrip(){let s=snap(vec![tcp(),udp()]);assert_eq!(Snapshot::parse(&s.json().unwrap()).unwrap().counts(),(1,1));}
#[test]fn malformed(){assert!(Snapshot::parse(b"bad").is_err());}
#[test]fn bounds(){assert!(Snapshot::parse(&vec![0;1048577]).is_err());}
#[test]fn listeners(){assert_eq!(snap(vec![tcp(),udp()]).listeners().len(),1);}
#[test]fn pid(){assert_eq!(snap(vec![tcp(),udp()]).by_pid(11).len(),1);}
#[test]fn lifecycle(){let a=snap(vec![tcp()]);let b=snap(vec![udp()]);assert_eq!(a.diff(&b).unwrap(),vec![Event::Disappeared(a.items[0].clone()),Event::Appeared(b.items[0].clone())]);}
#[test]fn invalid_address(){let mut s=snap(vec![tcp()]);s.items[0].local_address="bad".into();assert!(s.validate().is_err());}
#[test]fn invalid_udp(){let mut s=snap(vec![udp()]);s.items[0].remote_port=Some(1);assert!(s.validate().is_err());}
