use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::Path,
};
const MAX: usize = 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid process snapshot")
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: Option<String>,
    pub created: Option<String>,
    pub memory: u64,
    pub cpu_100ns: u64,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: u32,
    pub items: Vec<Process>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Started(u32),
    Exited(u32),
}
impl Snapshot {
    pub fn validate(&self) -> io::Result<()> {
        let mut ids = BTreeSet::new();
        if self.schema_version != 1
            || self.items.len() > 16384
            || self
                .items
                .iter()
                .any(|p| p.name.is_empty() || !ids.insert(p.pid))
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() > MAX {
            return Err(invalid());
        }
        let s: Self = serde_json::from_slice(b).map_err(|_| invalid())?;
        s.validate()?;
        Ok(s)
    }
    pub fn json(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let b = serde_json::to_vec(self).map_err(|_| invalid())?;
        if b.len() > MAX {
            return Err(invalid());
        }
        Ok(b)
    }
    pub fn children(&self, pid: u32) -> Vec<u32> {
        self.items
            .iter()
            .filter(|p| p.ppid == pid && p.pid != pid)
            .map(|p| p.pid)
            .collect()
    }
    pub fn diff(&self, next: &Self) -> io::Result<Vec<Event>> {
        self.validate()?;
        next.validate()?;
        let a: BTreeMap<_, _> = self.items.iter().map(|p| (p.pid, &p.created)).collect();
        let b: BTreeMap<_, _> = next.items.iter().map(|p| (p.pid, &p.created)).collect();
        let changed = |x: &Option<String>, y: &Option<String>| x.is_some() && y.is_some() && x != y;
        let mut out = Vec::new();
        for (&id, &v) in &a {
            if b.get(&id).is_none_or(|w| changed(v, w)) {
                out.push(Event::Exited(id));
            }
        }
        for (&id, &v) in &b {
            if a.get(&id).is_none_or(|w| changed(v, w)) {
                out.push(Event::Started(id));
            }
        }
        Ok(out)
    }
    pub fn save_encrypted(&self, path: &Path, key: &[u8; 32]) -> io::Result<()> {
        let b = zeroize::Zeroizing::new(self.json()?);
        crate::storage::store(path, key, &b)
    }
}
// Explicit caller-selected local file; no automatic hashing of process paths.
pub fn fingerprint(path: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > 256 * 1024 * 1024 {
            return Err(invalid());
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}
#[cfg(windows)]
pub fn collect() -> io::Result<Snapshot> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let root = std::env::var_os("SystemRoot").ok_or_else(invalid)?;
    let exe = std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    if !exe.is_absolute() {
        return Err(invalid());
    }
    let mut child = Command::new(exe)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("process_monitor.ps1"),
        ])
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().ok_or_else(invalid)?;
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        stdout.take((MAX + 1) as u64).read_to_end(&mut b)?;
        Ok::<_, io::Error>(b)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() < Duration::from_secs(45) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::other("process collector timeout or failure"));
            }
        }
    };
    if !status.success() {
        return Err(io::Error::other("process collector failed"));
    }
    let b = reader.join().map_err(|_| invalid())??;
    let s = Snapshot::parse(&b)?;
    if s.items.is_empty() {
        return Err(invalid());
    }
    Ok(s)
}
