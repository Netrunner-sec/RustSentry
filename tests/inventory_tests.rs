use rustsentry::inventory::Inventory;
use serde_json::{json,Value};
fn fixture()->Value {let mut v=json!({"schema_version":1,"captured_at":"2026-01-01T00:00:00Z"});for s in ["host","os","cpu","memory","disks","volumes","network","software","firmware"] {v[s]=json!({"status":"ok","items":[{"Name":"test"}]});}v}
fn parse(v:Value)->std::io::Result<Inventory>{Inventory::parse(&serde_json::to_vec(&v).unwrap())}
#[test]fn roundtrip(){let v=parse(fixture()).unwrap();assert_eq!(Inventory::parse(&v.json().unwrap()).unwrap().available_sections(),9);}
#[test]fn schema(){let mut v=fixture();v["schema_version"]=json!(2);assert!(parse(v).is_err());}
#[test]fn malformed(){assert!(Inventory::parse(b"bad").is_err());}
#[test]fn bounds(){assert!(Inventory::parse(&vec![0;1048577]).is_err());}
#[test]fn partial(){let mut v=fixture();v["os"]=json!({"status":"unavailable","items":[]});assert_eq!(parse(v).unwrap().available_sections(),8);}
#[test]fn invalid_status(){let mut v=fixture();v["os"]["status"]=json!("unknown");assert!(parse(v).is_err());}
#[test]fn encrypted_export(){let v=parse(fixture()).unwrap();let k=rustsentry::storage::new_key().unwrap();let p=std::env::temp_dir().join(format!("rs6-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));v.save_encrypted(&p,&k).unwrap();let result=rustsentry::storage::load(&p,&k);std::fs::remove_file(&p).unwrap();assert_eq!(Inventory::parse(&result.unwrap()).unwrap().available_sections(),9);}
#[test]fn invalid_items(){let mut v=fixture();v["os"]["items"]=json!([1]);assert!(parse(v).is_err());}
