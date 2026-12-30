#![forbid(unsafe_code)]
use rustsentry::core::{engine::Engine, logging::log};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = match std::env::var_os("RUSTSENTRY_CONFIG") { Some(p) => std::path::PathBuf::from(p), None => rustsentry::config::default_path()? };
    let cfg = rustsentry::config::Config::load_or_create(&path)?;
    println!("Configuration validated | schema={} | interval={}s", cfg.schema_version, cfg.monitoring_interval_secs);
    let modules = rustsentry::mme::builtin_order().map_err(std::io::Error::other)?;
    println!("MME validated | modules={}", modules.len());
    rustsentry::storage::self_check()?;
    println!("Secure storage self-check passed");
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--inventory-check") {
        let inventory = rustsentry::inventory::collect()?;
        println!("Inventory validated | sections={}/9",inventory.available_sections());
    }
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--process-check") {
        let snapshot = rustsentry::process_monitor::collect()?;
        println!("Process snapshot validated | processes={}",snapshot.items.len());
    }
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--network-check") {
        let snapshot = rustsentry::network_monitor::collect()?;
        let (tcp,udp)=snapshot.counts();
        println!("Network snapshot validated | tcp={} | udp={}",tcp,udp);
    }
        if std::env::args().any(|a| a == "--fim-check") {
        let root = std::env::var_os("RUSTSENTRY_FIM_ROOT").ok_or_else(||std::io::Error::other("missing explicit FIM root"))?;
        let snapshot = rustsentry::file_integrity::Baseline::scan(std::path::Path::new(&root))?;
        println!("FIM snapshot validated | files={}",snapshot.files.len());
    }
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--registry-check") {
        let snapshot = rustsentry::registry_monitor::collect()?;
        println!("Registry snapshot validated | records={}",snapshot.items.len());
    }
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--event-check") {
        let snapshot = rustsentry::security_events::collect()?;
        println!("Security events validated | records={} | channels={}/5",snapshot.items.len(),snapshot.channels.iter().filter(|c|c.status=="ok").count());
    }
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--detection-check") {
        let snapshot = rustsentry::security_events::collect()?;
        let rules = rustsentry::detection_rules::Rules::builtin()?;
        let alerts = rules.evaluate(&snapshot)?;
        println!("Detection validated | rules={} | events={} | alerts={}",rules.rules.len(),snapshot.items.len(),alerts.len());
    }
    #[cfg(windows)]
    if std::env::args().any(|a| a == "--behavior-check") {
        let snapshot = rustsentry::security_events::collect()?;
        let policy = rustsentry::behavioral_analysis::Policy::default();
        let signals = rustsentry::behavioral_analysis::authentication(&snapshot,&policy)?;
        println!("Behavior validated | events={} | signals={} | risk={}",snapshot.items.len(),signals.len(),rustsentry::behavioral_analysis::risk(&signals));
    }
        if std::env::args().any(|a| a == "--intel-check") {
        use rustsentry::threat_intelligence::{Catalog,Kind};
        let catalog=Catalog::parse(br#"{"schema_version":1,"indicators":[{"kind":"ip","value":"192.0.2.1","source":"synthetic self-check","expires_at":4102444800}]}"#)?;
        let hits=catalog.matches(Kind::Ip,"192.0.2.1",1)?;
        if hits.len()!=1 {return Err(std::io::Error::other("intelligence self-check failed").into());}
        println!("Threat intelligence validated | synthetic matches={}",hits.len());
    }
        if std::env::args().any(|a| a == "--correlation-check") {
        use rustsentry::threat_correlation::{Evidence,Kind,correlate};
        let items=[Evidence{kind:Kind::AuthBurst,subject:"synthetic".into(),id:"a".into(),observed_at:10},Evidence{kind:Kind::Persistence,subject:"synthetic".into(),id:"b".into(),observed_at:10}];
        let alerts=correlate(&items,10,300)?;
        if alerts.len()!=1 {return Err(std::io::Error::other("correlation self-check failed").into());}
        println!("Threat correlation validated | synthetic alerts={} | score={}",alerts.len(),alerts[0].score);
    }
        if std::env::args().any(|a| a == "--malware-check") {
        let catalog=rustsentry::threat_intelligence::Catalog{schema_version:1,indicators:vec![]};
        let report=rustsentry::malware_detection::analyze(b"abc",&catalog,1)?;
        println!("Malware scanner validated | synthetic bytes={} | sha256={}",report.size,report.sha256);
    }
        if std::env::args().any(|a| a == "--ransomware-check") {
        let baseline=rustsentry::file_integrity::Baseline{schema_version:1,root:std::env::temp_dir(),files:Default::default()};
        let report=rustsentry::ransomware_protection::evaluate(&baseline,&baseline,&[],&[],1)?;
        println!("Ransomware monitor validated | synthetic score={}",report.score);
    }
        if std::env::args().any(|a| a == "--application-check") {
        let policy=rustsentry::application_control::Policy{schema_version:1,allow:vec!["a".repeat(64)],deny:vec![]};
        println!("Application control validated | synthetic decision={:?}",policy.evaluate(Some(&"a".repeat(64)))?);
    }
        if std::env::args().any(|a| a == "--device-check") {
        use rustsentry::device_control::{Inventory,Device,Policy,audit};
        let inventory=Inventory{schema_version:1,items:vec![Device{id:"synthetic-device".into(),name:"Test".into(),class:"USB".into()}]};
        let policy=Policy{schema_version:1,allow:vec![],deny:vec!["synthetic-device".into()]};
        println!("Device control validated | synthetic decision={:?}",audit(&inventory,&policy)?[0].decision);
    }
        if std::env::args().any(|a| a == "--hardening-check") {
        use rustsentry::endpoint_hardening::Snapshot;
        let s=Snapshot::parse(br#"{"schema_version":1,"controls":{"firewall_domain":"pass","firewall_private":"pass","firewall_public":"pass","defender_realtime":"pass","uac":"pass","smb1_disabled":"pass","secure_boot":"unknown","bitlocker_system":"unknown"}}"#)?;
        println!("Endpoint hardening validated | synthetic report={:?}",s.audit()?);
    }
    if let Some(path)=std::env::args().skip_while(|a|a!="--hardening-audit").nth(1) {
        use std::io::Read;
        let mut bytes=Vec::new();
        std::fs::File::open(path)?.take(65537).read_to_end(&mut bytes)?;
        let s=rustsentry::endpoint_hardening::Snapshot::parse(&bytes)?;
        println!("Endpoint hardening audit | {:?}",s.audit()?);
    }
        if std::env::args().any(|a| a == "--incident-check") {
        use rustsentry::incident_management::{Incident,Severity,State};
        let mut s=Incident::new("Synthetic incident",Severity::High,"smoke",1)?;
        s.transition(State::Investigating,"smoke","Synthetic investigation",2)?;
        println!("Incident management validated | synthetic state={:?}",s.state()?);
    }
        if std::env::args().any(|a| a == "--forensics-check") {
        use rustsentry::incident_management::{Incident,Severity};
        let i=Incident::new("Synthetic incident",Severity::High,"smoke",1)?;
        let e=rustsentry::digital_forensics::Evidence::from_bytes(&i,"synthetic",b"abc","smoke",2)?;
        println!("Digital forensics validated | integrity={}",e.verify(b"abc")?);
    }
        if std::env::args().any(|a| a == "--quarantine-check") {
        use rustsentry::incident_management::{Incident,Severity};
        let i=Incident::new("Synthetic incident",Severity::High,"smoke",1)?;
        let r=rustsentry::quarantine::Record::new(&i,"synthetic",b"abc","smoke",2)?;
        println!("Quarantine validated | synthetic bytes={}",r.bytes()?.len());
    }
        if std::env::args().any(|a| a == "--response-check") {
        use rustsentry::incident_management::{Incident,Severity};
        let i=Incident::new("Synthetic incident",Severity::High,"smoke",1)?;
        let p=rustsentry::automated_response::Plan::new(&i,2)?;
        println!("Response validated | dry-run actions={}",p.preview(&i,3)?.len());
    }
        if std::env::args().any(|a| a == "--recovery-check") {
        use rustsentry::incident_management::{Incident,Severity};
        let i=Incident::new("Synthetic incident",Severity::High,"smoke",1)?;
        let r=rustsentry::quarantine::Record::new(&i,"synthetic",b"abc","smoke",2)?;
        let p=rustsentry::recovery_remediation::Plan::new(&i,&r,"smoke",3)?;
        p.preview(&i,&r,4)?;
        println!("Recovery plan validated | dry-run");
    }
        if std::env::args().any(|a| a == "--soc-check") {
        let m=rustsentry::soc_dashboard::Metrics{modules:26,processes:None,tcp:None,udp:None,persistence:None,events:None,channels:None,alerts:None,risk:None,signals:None};
        println!("SOC dashboard validated | coverage={}/6",m.summarize()?.available);
    }
        if std::env::args().any(|a| a == "--iam-check") {
        use rustsentry::identity_access::{Policy,Action};
        let p=Policy{schema_version:1,identities:vec![]};
        if p.permits("unknown",Action::ManagePolicy)? {return Err(std::io::Error::other("default deny failed").into());}
        println!("IAM validated | default deny=true");
    }
        if std::env::args().any(|a| a == "--audit-check") {
        let mut j=rustsentry::audit_compliance::Journal::default();
        j.append(1,"synthetic","review")?;
        j.validate()?;
        println!("Audit validated | synthetic entries={}",j.entries.len());
    }
        if std::env::args().any(|a| a == "--management-check") {
        let mut r=rustsentry::central_management::Registry::default();
        r.enroll(rustsentry::central_management::new_agent_id()?)?;
        println!("Central management validated | synthetic agents={}",r.summary(1,60)?.enrolled);
    }
        if std::env::args().any(|a| a == "--release-check") {
        let m=rustsentry::release_update::Manifest::parse(br#"{"schema_version":1,"version":"0.2.0","core_requirement":"^0.1.0","platform":"windows-x86_64","artifact":"rustsentry-test.zip","size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}"#)?;
        let current=semver::Version::parse(env!("CARGO_PKG_VERSION"))?;
        m.eligible(&current,&current)?;
        println!("Release management validated | synthetic candidate={}",m.version);
    }
        if std::env::args().any(|a| a == "--consolidation-check") {
        let report=rustsentry::consolidation::Report::builtin()?;
        println!("Backend consolidation validated | modules={} | operational status={}",report.modules.len(),report.operational_status);
    }
    let mut engine = Engine::new();
    engine.register("release-update")?;
    engine.register("central-management")?;
    engine.register("audit-compliance")?;
    engine.register("identity-access")?;
    engine.register("soc-dashboard")?;
    engine.register("recovery-remediation")?;
    engine.register("automated-response")?;
    engine.register("quarantine")?;
    engine.register("digital-forensics")?;
    engine.register("incident-management")?;
    engine.register("endpoint-hardening")?;
    engine.register("device-control")?;
    engine.register("application-control")?;
    engine.register("ransomware-protection")?;
    engine.register("malware-detection")?;
    engine.register("threat-correlation")?;
    engine.register("threat-intelligence")?;
    engine.register("behavioral-analysis")?;
    engine.register("detection-rules")?;
    engine.register("security-events")?;
    engine.register("registry-monitor")?;
    engine.register("file-integrity")?;
    engine.register("network-monitor")?;
    engine.register("process-monitor")?;
    engine.register("system-inventory")?;
    engine.register("secure-storage-engine")?;
    engine.register("module-management-engine")?;
    engine.register("configuration-manager")?;
    engine.register("sentry-core")?;
    engine.start()?;
    log("RustSentry core started");
    println!("RustSentry v0.1.0 | ready={}", engine.health().ready());
    while let Some(event) = engine.next_event() { log(&format!("{:?}", event)); }
    engine.stop()?;
    while let Some(event) = engine.next_event() { log(&format!("{:?}", event)); }
    println!("RustSentry core stopped");
    Ok(())
}





























