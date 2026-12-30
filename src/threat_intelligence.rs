use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    io::Read,
    net::IpAddr,
    path::Path,
};
const MAX: usize = 1048576;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid threat intelligence data",
    )
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Sha256,
    Ip,
    Domain,
}
fn canonical(kind: Kind, value: &str) -> io::Result<String> {
    match kind {
        Kind::Sha256 if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(value.to_ascii_lowercase())
        }
        Kind::Ip => value
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .map_err(|_| invalid()),
        Kind::Domain => {
            let v = value.strip_suffix('.').unwrap_or(value);
            if v.len() > 253
                || !v.contains('.')
                || v.parse::<IpAddr>().is_ok()
                || !v.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(invalid());
            }
            Ok(v.to_ascii_lowercase())
        }
        _ => Err(invalid()),
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    pub kind: Kind,
    pub value: String,
    pub source: String,
    pub expires_at: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: u32,
    pub indicators: Vec<Indicator>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hit {
    pub indicator: Indicator,
    pub observation: String,
}
impl Catalog {
    pub fn normalize(&mut self) -> io::Result<()> {
        if self.schema_version != 1 || self.indicators.len() > 4096 {
            return Err(invalid());
        }
        let mut seen = BTreeMap::new();
        for i in &self.indicators {
            if i.source.trim().is_empty()
                || i.source.len() > 128
                || i.source.chars().any(char::is_control)
                || i.expires_at == 0
            {
                return Err(invalid());
            }
            let mut n = i.clone();
            n.value = canonical(n.kind, &n.value)?;
            let key = (n.kind, n.value.clone(), n.source.clone());
            match seen.get(&key) {
                Some(old) if old != &n => return Err(invalid()),
                _ => {
                    seen.insert(key, n);
                }
            }
        }
        self.indicators = seen.into_values().collect();
        Ok(())
    }
    pub fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() > MAX {
            return Err(invalid());
        }
        let mut c: Self = serde_json::from_slice(b).map_err(|_| invalid())?;
        c.normalize()?;
        Ok(c)
    }
    pub fn import(path: &Path) -> io::Result<Self> {
        let f = std::fs::File::open(path)?;
        if !f.metadata()?.is_file() {
            return Err(invalid());
        }
        let mut b = Vec::new();
        f.take((MAX + 1) as u64).read_to_end(&mut b)?;
        Self::parse(&b)
    }
    pub fn json(&self) -> io::Result<Vec<u8>> {
        let mut c = self.clone();
        c.normalize()?;
        let b = serde_json::to_vec(&c).map_err(|_| invalid())?;
        if b.len() > MAX {
            return Err(invalid());
        }
        Ok(b)
    }
    pub fn save_encrypted(&self, path: &Path, key: &[u8; 32]) -> io::Result<()> {
        let b = zeroize::Zeroizing::new(self.json()?);
        crate::storage::store(path, key, &b)
    }
    pub fn load_encrypted(path: &Path, key: &[u8; 32]) -> io::Result<Self> {
        Self::parse(&crate::storage::load(path, key)?)
    }
    pub fn matches(&self, kind: Kind, value: &str, now: u64) -> io::Result<Vec<Indicator>> {
        let mut c = self.clone();
        c.normalize()?;
        let v = canonical(kind, value)?;
        Ok(c.indicators
            .into_iter()
            .filter(|i| i.kind == kind && i.value == v && i.expires_at > now)
            .collect())
    }
    fn observations(
        &self,
        kind: Kind,
        values: impl IntoIterator<Item = (String, String)>,
        now: u64,
    ) -> io::Result<Vec<Hit>> {
        let mut c = self.clone();
        c.normalize()?;
        let mut index: BTreeMap<String, Vec<Indicator>> = BTreeMap::new();
        for i in c
            .indicators
            .into_iter()
            .filter(|i| i.kind == kind && i.expires_at > now)
        {
            index.entry(i.value.clone()).or_default().push(i);
        }
        let mut hits = Vec::new();
        let mut seen = BTreeSet::new();
        for (value, observation) in values {
            let v = canonical(kind, &value)?;
            if !seen.insert((v.clone(), observation.clone())) {
                continue;
            }
            if let Some(items) = index.get(&v) {
                for i in items {
                    if hits.len() >= 4096 {
                        return Err(invalid());
                    }
                    hits.push(Hit {
                        indicator: i.clone(),
                        observation: observation.clone(),
                    });
                }
            }
        }
        Ok(hits)
    }
    pub fn network(&self, s: &crate::network_monitor::Snapshot, now: u64) -> io::Result<Vec<Hit>> {
        s.validate()?;
        self.observations(
            Kind::Ip,
            s.items.iter().filter_map(|e| {
                let v = e.remote_address.as_ref()?;
                let ip = v.parse::<IpAddr>().ok()?;
                if ip.is_unspecified() {
                    return None;
                }
                Some((
                    v.clone(),
                    format!("pid={} remote_port={}", e.pid, e.remote_port.unwrap_or(0)),
                ))
            }),
            now,
        )
    }
    pub fn files(&self, s: &crate::file_integrity::Baseline, now: u64) -> io::Result<Vec<Hit>> {
        s.validate()?;
        self.observations(
            Kind::Sha256,
            s.files
                .iter()
                .map(|(p, e)| (e.sha256.clone(), p.to_string_lossy().into_owned())),
            now,
        )
    }
}
