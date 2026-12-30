use rustsentry::{agent, config::Config};
use std::sync::mpsc;
#[test] fn graceful_stop() { let (tx, rx) = mpsc::channel(); tx.send(()).unwrap(); let mut ready = false; agent::run(&Config::default(), rx, || { ready = true; Ok(()) }, || panic!("unexpected heartbeat")).unwrap(); assert!(ready); }
#[test] fn invalid_config() { let (_tx, rx) = mpsc::channel(); let cfg = Config { monitoring_interval_secs: 0, ..Default::default() }; assert!(agent::run(&cfg, rx, || panic!("unexpected ready"), || Ok(())).is_err()); }
#[test] fn disconnected_stop() { let (tx, rx) = mpsc::channel(); drop(tx); assert!(agent::run(&Config::default(), rx, || Ok(()), || Ok(())).is_ok()); }
