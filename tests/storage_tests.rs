use rustsentry::storage::*;
struct Temp(std::path::PathBuf);
impl Temp {fn new()->Self {let p=std::env::temp_dir().join(format!("rs5-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));std::fs::create_dir(&p).unwrap();Self(p)}}
impl Drop for Temp {fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
#[test]fn roundtrip(){self_check().unwrap();}
#[test]fn nonce(){let k=new_key().unwrap();assert_ne!(seal(&k,b"x").unwrap(),seal(&k,b"x").unwrap());}
#[test]fn tamper(){let k=new_key().unwrap();let mut b=seal(&k,b"x").unwrap();b[20]^=1;assert!(open(&k,&b).is_err());}
#[test]fn wrong_key(){let b=seal(&[1;32],b"x").unwrap();assert!(open(&[2;32],&b).is_err());}
#[test]fn bounds(){assert!(seal(&[1;32],&vec![0;1048577]).is_err());assert!(open(&[1;32],b"bad").is_err());}
#[test]fn persistence(){let t=Temp::new();let p=t.0.join("data");let k=new_key().unwrap();store(&p,&k,b"secret").unwrap();assert!(store(&p,&k,b"other").is_err());assert_eq!(load(&p,&k).unwrap().as_slice(),b"secret");}
#[test]fn recovery(){let t=Temp::new();let p=t.0.join("data");let b=t.0.join("backup");let r=t.0.join("restored");let k=new_key().unwrap();store(&p,&k,b"secret").unwrap();backup(&p,&b,&k).unwrap();recover(&b,&r,&k).unwrap();assert_eq!(load(&r,&k).unwrap().as_slice(),b"secret");}
#[cfg(windows)]#[test]fn dpapi_roundtrip(){let t=Temp::new();let p=t.0.join("key");let k=new_key().unwrap();save_key(&p,&k).unwrap();assert_eq!(&*load_key(&p).unwrap(),&*k);assert!(save_key(&p,&k).is_err());}
