use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid correlation evidence")
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    AuthBurst,
    ServiceInstall,
    Persistence,
    LogCleared,
    IpIoc,
    HashIoc,
    ProcessGrowth,
    NetworkGrowth,
    FileActivity,
}
impl Kind {
    fn weight(self) -> u8 {
        match self {
            Self::AuthBurst | Self::ServiceInstall => 25,
            Self::Persistence => 30,
            Self::LogCleared | Self::IpIoc => 40,
            Self::HashIoc => 60,
            _ => 20,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub kind: Kind,
    pub subject: String,
    pub id: String,
    pub observed_at: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub subject: String,
    pub score: u8,
    pub severity: String,
    pub evidence: Vec<Evidence>,
}
fn valid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}
pub fn correlate(items: &[Evidence], now: u64, window: u64) -> io::Result<Vec<Alert>> {
    if items.len() > 4096 || !(1..=86400).contains(&window) {
        return Err(invalid());
    }
    let mut seen = BTreeMap::new();
    let mut groups: BTreeMap<String, Vec<Evidence>> = BTreeMap::new();
    for e in items {
        if !valid(&e.subject) || !valid(&e.id) || e.observed_at > now {
            return Err(invalid());
        }
        if let Some(old) = seen.insert((e.kind, e.id.clone()), e) {
            if old != e {
                return Err(invalid());
            }
            continue;
        }
        if now - e.observed_at <= window {
            groups.entry(e.subject.clone()).or_default().push(e.clone());
        }
    }
    let mut out = Vec::new();
    for (subject, mut evidence) in groups {
        evidence.sort_by_key(|e| (e.observed_at, e.kind, e.id.clone()));
        let kinds: BTreeSet<_> = evidence.iter().map(|e| e.kind).collect();
        if kinds.len() < 2 {
            continue;
        }
        let score = kinds
            .iter()
            .map(|k| u32::from(k.weight()))
            .sum::<u32>()
            .min(100) as u8;
        let severity = match score {
            0..=24 => "low",
            25..=49 => "medium",
            50..=74 => "high",
            _ => "critical",
        }
        .into();
        out.push(Alert {
            subject,
            score,
            severity,
            evidence,
        });
    }
    Ok(out)
}
pub fn behavioral(
    s: &[crate::behavioral_analysis::Signal],
    subject: &str,
    observed_at: u64,
) -> io::Result<Vec<Evidence>> {
    if s.len() > 64 || !valid(subject) {
        return Err(invalid());
    }
    let mut out = Vec::new();
    for x in s {
        if x.threshold == 0 || x.count < x.threshold {
            return Err(invalid());
        }
        let kind = match x.kind.as_str() {
            "authentication_failure_burst" => Kind::AuthBurst,
            "persistence_change_volume" => Kind::Persistence,
            "process_count_growth" => Kind::ProcessGrowth,
            "connection_count_growth" => Kind::NetworkGrowth,
            "file_change_volume" => Kind::FileActivity,
            _ => continue,
        };
        out.push(Evidence {
            kind,
            subject: subject.into(),
            id: format!("behavior:{}:{}:{}", subject, x.kind, observed_at),
            observed_at,
        });
    }
    Ok(out)
}
pub fn intelligence(
    hits: &[crate::threat_intelligence::Hit],
    subject: &str,
    observed_at: u64,
) -> io::Result<Vec<Evidence>> {
    if hits.len() > 4096 || !valid(subject) {
        return Err(invalid());
    }
    let mut out = Vec::new();
    for h in hits {
        if h.indicator.expires_at <= observed_at {
            continue;
        }
        let kind = match h.indicator.kind {
            crate::threat_intelligence::Kind::Ip => Kind::IpIoc,
            crate::threat_intelligence::Kind::Sha256 => Kind::HashIoc,
            _ => continue,
        };
        out.push(Evidence {
            kind,
            subject: subject.into(),
            id: format!(
                "ioc:{}:{}:{}",
                h.indicator.value, h.observation, observed_at
            ),
            observed_at,
        });
    }
    Ok(out)
}
pub fn save(
    path: &Path,
    key: &[u8; 32],
    items: &[Evidence],
    now: u64,
    window: u64,
) -> io::Result<()> {
    let alerts = correlate(items, now, window)?;
    let b = zeroize::Zeroizing::new(serde_json::to_vec(&alerts).map_err(|_| invalid())?);
    if b.len() > 1048576 {
        return Err(invalid());
    }
    crate::storage::store(path, key, &b)
}
