use crate::{file_integrity, network_monitor, process_monitor, registry_monitor, security_events};
use serde::{Deserialize, Serialize};
use std::{io, path::Path};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid behavioral data")
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub window_secs: u64,
    pub auth_failures: usize,
    pub process_growth: usize,
    pub connection_growth: usize,
    pub file_changes: usize,
    pub persistence_changes: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            window_secs: 300,
            auth_failures: 5,
            process_growth: 20,
            connection_growth: 50,
            file_changes: 20,
            persistence_changes: 5,
        }
    }
}
impl Policy {
    pub fn validate(&self) -> io::Result<()> {
        if !(1..=86400).contains(&self.window_secs)
            || [
                self.auth_failures,
                self.process_growth,
                self.connection_growth,
                self.file_changes,
                self.persistence_changes,
            ]
            .iter()
            .any(|n| *n == 0 || *n > 16384)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub schema_version: u32,
    pub processes: usize,
    pub connections: usize,
}
impl Baseline {
    pub fn capture(
        p: &process_monitor::Snapshot,
        n: &network_monitor::Snapshot,
    ) -> io::Result<Self> {
        p.validate()?;
        n.validate()?;
        Ok(Self {
            schema_version: 1,
            processes: p.items.len(),
            connections: n.items.len(),
        })
    }
    fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1 || self.processes > 16384 || self.connections > 16384 {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn save_encrypted(&self, path: &Path, key: &[u8; 32]) -> io::Result<()> {
        self.validate()?;
        save(path, key, self)
    }
    pub fn load_encrypted(path: &Path, key: &[u8; 32]) -> io::Result<Self> {
        let b = crate::storage::load(path, key)?;
        let s: Self = serde_json::from_slice(&b).map_err(|_| invalid())?;
        s.validate()?;
        Ok(s)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    pub kind: String,
    pub count: usize,
    pub threshold: usize,
    pub score: u8,
}
fn signal(out: &mut Vec<Signal>, kind: &str, count: usize, threshold: usize, score: u8) {
    if count >= threshold {
        out.push(Signal {
            kind: kind.into(),
            count,
            threshold,
            score,
        })
    }
}
// Strict UTC ISO 8601, fractional seconds truncated to whole seconds.
fn timestamp(s: &str) -> io::Result<u64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b.len() > 28
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[b.len() - 1] != b'Z'
    {
        return Err(invalid());
    }
    if b.len() > 20
        && (b[19] != b'.' || b.len() < 22 || !b[20..b.len() - 1].iter().all(u8::is_ascii_digit))
    {
        return Err(invalid());
    }
    let num = |a: usize, z: usize| -> io::Result<u64> {
        if !b[a..z].iter().all(u8::is_ascii_digit) {
            return Err(invalid());
        }
        Ok(b[a..z].iter().fold(0, |v, c| v * 10 + u64::from(*c - b'0')))
    };
    let (y, m, d, h, mi, se) = (
        num(0, 4)?,
        num(5, 7)?,
        num(8, 10)?,
        num(11, 13)?,
        num(14, 16)?,
        num(17, 19)?,
    );
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || h > 23 || mi > 59 || se > 59 {
        return Err(invalid());
    }
    let leap = |v: u64| v.is_multiple_of(4) && (!v.is_multiple_of(100) || v.is_multiple_of(400));
    let months = [
        31,
        if leap(y) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d == 0 || d > months[(m - 1) as usize] {
        return Err(invalid());
    }
    let days: u64 = (1970..y)
        .map(|v| if leap(v) { 366 } else { 365 })
        .sum::<u64>()
        + months[..(m - 1) as usize].iter().sum::<u64>()
        + d
        - 1;
    Ok(days * 86400 + h * 3600 + mi * 60 + se)
}
pub fn authentication(s: &security_events::Snapshot, p: &Policy) -> io::Result<Vec<Signal>> {
    p.validate()?;
    s.validate()?;
    let mut times = Vec::new();
    for e in &s.items {
        if e.channel == "Security"
            && e.provider == "Microsoft-Windows-Security-Auditing"
            && e.event_id == 4625
        {
            times.push(timestamp(&e.timestamp)?);
        }
    }
    times.sort_unstable();
    let (mut left, mut peak) = (0, 0);
    for right in 0..times.len() {
        while times[right] - times[left] > p.window_secs {
            left += 1;
        }
        peak = peak.max(right - left + 1);
    }
    let mut out = Vec::new();
    signal(
        &mut out,
        "authentication_failure_burst",
        peak,
        p.auth_failures,
        60,
    );
    Ok(out)
}
pub fn growth(old: &Baseline, new: &Baseline, p: &Policy) -> io::Result<Vec<Signal>> {
    old.validate()?;
    new.validate()?;
    p.validate()?;
    let mut out = Vec::new();
    signal(
        &mut out,
        "process_count_growth",
        new.processes.saturating_sub(old.processes),
        p.process_growth,
        30,
    );
    signal(
        &mut out,
        "connection_count_growth",
        new.connections.saturating_sub(old.connections),
        p.connection_growth,
        30,
    );
    Ok(out)
}
pub fn file_activity(
    old: &file_integrity::Baseline,
    new: &file_integrity::Baseline,
    p: &Policy,
) -> io::Result<Vec<Signal>> {
    p.validate()?;
    let mut out = Vec::new();
    signal(
        &mut out,
        "file_change_volume",
        old.diff(new)?.len(),
        p.file_changes,
        50,
    );
    Ok(out)
}
pub fn persistence(
    old: &registry_monitor::Snapshot,
    new: &registry_monitor::Snapshot,
    p: &Policy,
) -> io::Result<Vec<Signal>> {
    p.validate()?;
    let mut out = Vec::new();
    signal(
        &mut out,
        "persistence_change_volume",
        old.diff(new)?.len(),
        p.persistence_changes,
        50,
    );
    Ok(out)
}
pub fn risk(signals: &[Signal]) -> u8 {
    signals
        .iter()
        .map(|s| u32::from(s.score))
        .fold(0u32, u32::saturating_add)
        .min(100) as u8
}
fn save<T: Serialize + ?Sized>(path: &Path, key: &[u8; 32], value: &T) -> io::Result<()> {
    let b = zeroize::Zeroizing::new(serde_json::to_vec(value).map_err(|_| invalid())?);
    if b.len() > 1048576 {
        return Err(invalid());
    }
    crate::storage::store(path, key, &b)
}
pub fn save_alerts(path: &Path, key: &[u8; 32], signals: &[Signal]) -> io::Result<()> {
    if signals.len() > 64
        || signals.iter().any(|s| {
            s.kind.is_empty()
                || s.kind.len() > 128
                || s.score > 100
                || s.threshold == 0
                || s.count < s.threshold
        })
    {
        return Err(invalid());
    }
    save(path, key, signals)
}
