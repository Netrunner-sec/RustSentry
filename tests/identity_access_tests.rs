use rustsentry::identity_access::*;
fn policy(role:Role)->Policy{Policy{schema_version:1,identities:vec![Identity{id:"operator".into(),role,enabled:true}]}}
#[test]fn viewer(){let p=policy(Role::Viewer);assert!(p.permits("operator",Action::Read).unwrap());assert!(!p.permits("operator",Action::Investigate).unwrap());}
#[test]fn analyst(){let p=policy(Role::Analyst);assert!(p.permits("operator",Action::PlanResponse).unwrap());assert!(!p.permits("operator",Action::ManagePolicy).unwrap());}
#[test]fn admin(){assert!(policy(Role::Administrator).permits("operator",Action::ManagePolicy).unwrap());}
#[test]fn unknown(){assert!(!policy(Role::Administrator).permits("unknown",Action::Read).unwrap());}
#[test]fn disabled(){let mut p=policy(Role::Administrator);p.identities[0].enabled=false;assert!(!p.permits("operator",Action::Read).unwrap());}
#[test]fn duplicate(){let mut p=policy(Role::Viewer);p.identities.push(Identity{id:"OPERATOR".into(),role:Role::Administrator,enabled:true});assert!(p.validate().is_err());}
#[test]fn malformed(){assert!(Policy::parse(b"{}").is_err());assert!(Policy::parse(&vec![0;65537]).is_err());}
#[test]fn encrypted(){let mut r=[0u8;16];getrandom::getrandom(&mut r).unwrap();let p=std::env::temp_dir().join(format!("rs27-{:032x}",u128::from_le_bytes(r)));policy(Role::Viewer).save(&p,&[7;32]).unwrap();assert!(Policy::load(&p,&[7;32]).unwrap().permits("operator",Action::Read).unwrap());assert!(Policy::load(&p,&[8;32]).is_err());std::fs::remove_file(p).unwrap();}
