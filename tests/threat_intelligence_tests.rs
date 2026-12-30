use rustsentry::threat_intelligence::*;
fn catalog(kind:Kind,value:&str)->Catalog{Catalog{schema_version:1,indicators:vec![Indicator{kind,value:value.into(),source:"test fixture".into(),expires_at:100}]}}
#[test]fn hash(){let c=catalog(Kind::Sha256,&"A".repeat(64));assert_eq!(c.matches(Kind::Sha256,&"a".repeat(64),1).unwrap().len(),1);}
#[test]fn ip(){assert_eq!(catalog(Kind::Ip,"2001:0db8::1").matches(Kind::Ip,"2001:db8::1",1).unwrap().len(),1);}
#[test]fn domain(){let c=catalog(Kind::Domain,"Example.invalid.");assert_eq!(c.matches(Kind::Domain,"example.invalid",1).unwrap().len(),1);assert!(c.matches(Kind::Domain,"sub.example.invalid",1).unwrap().is_empty());}
#[test]fn expiry(){assert!(catalog(Kind::Ip,"192.0.2.1").matches(Kind::Ip,"192.0.2.1",100).unwrap().is_empty());}
#[test]fn duplicate(){let mut c=catalog(Kind::Ip,"192.0.2.1");c.indicators.push(c.indicators[0].clone());c.normalize().unwrap();assert_eq!(c.indicators.len(),1);}
#[test]fn invalid(){assert!(catalog(Kind::Domain,"https://example.invalid").json().is_err());assert!(Catalog::parse(&vec![0;1048577]).is_err());assert!(Catalog::parse(b"{}").is_err());}
#[test]fn files(){let mut b=rustsentry::file_integrity::Baseline{schema_version:1,root:std::env::temp_dir(),files:Default::default()};b.files.insert("test.txt".into(),rustsentry::file_integrity::Entry{sha256:"a".repeat(64),size:1,modified_ns:0});assert_eq!(catalog(Kind::Sha256,&"a".repeat(64)).files(&b,1).unwrap().len(),1);}
#[test]fn encrypted(){let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs-tie-{:032x}",u128::from_le_bytes(r)));let c=catalog(Kind::Ip,"192.0.2.1");c.save_encrypted(&p,&[7;32]).unwrap();assert_eq!(Catalog::load_encrypted(&p,&[7;32]).unwrap(),c);assert!(Catalog::load_encrypted(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
