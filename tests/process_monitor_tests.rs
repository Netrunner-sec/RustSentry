use rustsentry::process_monitor::{Snapshot,Event,fingerprint};
use serde_json::{json,Value};
fn item(pid:u32,ppid:u32)->Value{json!({"pid":pid,"ppid":ppid,"name":"test","path":null,"created":"a","memory":10,"cpu_100ns":20})}
fn snap(items:Vec<Value>)->Snapshot{Snapshot::parse(&serde_json::to_vec(&json!({"schema_version":1,"items":items})).unwrap()).unwrap()}
#[test]fn roundtrip(){let s=snap(vec![item(1,0)]);assert_eq!(Snapshot::parse(&s.json().unwrap()).unwrap().items.len(),1);}
#[test]fn duplicate(){let mut s=snap(vec![item(1,0)]);s.items.push(s.items[0].clone());assert!(s.validate().is_err());}
#[test]fn malformed(){assert!(Snapshot::parse(b"bad").is_err());}
#[test]fn bounds(){assert!(Snapshot::parse(&vec![0;1048577]).is_err());}
#[test]fn tree(){assert_eq!(snap(vec![item(1,0),item(2,1)]).children(1),vec![2]);}
#[test]fn lifecycle(){assert_eq!(snap(vec![item(1,0)]).diff(&snap(vec![item(2,0)])).unwrap(),vec![Event::Exited(1),Event::Started(2)]);}
#[test]fn reused_pid(){let mut b=item(1,0);b["created"]=json!("b");assert_eq!(snap(vec![item(1,0)]).diff(&snap(vec![b])).unwrap(),vec![Event::Exited(1),Event::Started(1)]);}
#[test]fn hash(){let p=std::env::temp_dir().join(format!("rs7-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));std::fs::write(&p,b"abc").unwrap();let h=fingerprint(&p);std::fs::remove_file(p).unwrap();assert_eq!(h.unwrap(),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
