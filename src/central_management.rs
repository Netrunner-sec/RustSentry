use crate::endpoint_hardening::Snapshot;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, path::Path};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid endpoint report")
}
fn id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub agent_id: String,
    pub sequence: u64,
    pub observed_at: u64,
    pub passed: usize,
    pub failed: usize,
    pub unknown: usize,
}
impl Report {
    pub fn from_assessment(
        agent_id: String,
        sequence: u64,
        observed_at: u64,
        s: &Snapshot,
    ) -> io::Result<Self> {
        let a = crate::audit_compliance::assess(s)?;
        let r = Self {
            agent_id,
            sequence,
            observed_at,
            passed: a.passed,
            failed: a.failed,
            unknown: a.unknown,
        };
        r.validate()?;
        Ok(r)
    }
    pub fn validate(&self) -> io::Result<()> {
        if !id(&self.agent_id)
            || self.sequence == 0
            || self.observed_at == 0
            || self.passed > 8
            || self.failed > 8
            || self.unknown > 8
            || self.passed + self.failed + self.unknown != 8
        {
            return Err(invalid());
        }
        Ok(())
    }
}
pub fn new_agent_id() -> io::Result<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(b)))
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub schema_version: u32,
    pub agents: BTreeMap<String, Option<Report>>,
}
impl Default for Registry {
    fn default() -> Self {
        Self {
            schema_version: 1,
            agents: BTreeMap::new(),
        }
    }
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub enrolled: usize,
    pub reporting: usize,
    pub stale: usize,
    pub passed: usize,
    pub failed: usize,
    pub unknown: usize,
}
impl Registry {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1 || self.agents.len() > 256 {
            return Err(invalid());
        }
        for (k, v) in &self.agents {
            if !id(k) {
                return Err(invalid());
            }
            if let Some(r) = v {
                r.validate()?;
                if &r.agent_id != k {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
    pub fn enroll(&mut self, k: String) -> io::Result<()> {
        self.validate()?;
        if !id(&k) || self.agents.len() >= 256 || self.agents.contains_key(&k) {
            return Err(invalid());
        }
        self.agents.insert(k, None);
        Ok(())
    }
    pub fn ingest(&mut self, r: Report, now: u64) -> io::Result<()> {
        self.validate()?;
        r.validate()?;
        if r.observed_at > now {
            return Err(invalid());
        }
        let slot = self.agents.get_mut(&r.agent_id).ok_or_else(invalid)?;
        if slot
            .as_ref()
            .is_some_and(|old| r.sequence <= old.sequence || r.observed_at < old.observed_at)
        {
            return Err(invalid());
        }
        *slot = Some(r);
        Ok(())
    }
    pub fn summary(&self, now: u64, max_age: u64) -> io::Result<Summary> {
        self.validate()?;
        if now == 0 || max_age == 0 {
            return Err(invalid());
        }
        let mut s = Summary {
            enrolled: self.agents.len(),
            reporting: 0,
            stale: 0,
            passed: 0,
            failed: 0,
            unknown: 0,
        };
        for v in self.agents.values().flatten() {
            if v.observed_at > now {
                return Err(invalid());
            }
            if now - v.observed_at > max_age {
                s.stale += 1;
                continue;
            }
            s.reporting += 1;
            s.passed += v.passed;
            s.failed += v.failed;
            s.unknown += v.unknown;
        }
        Ok(s)
    }
    pub fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() > 1048576 {
            return Err(invalid());
        }
        let r: Self = serde_json::from_slice(b).map_err(io::Error::other)?;
        r.validate()?;
        Ok(r)
    }
    pub fn save(&self, p: &Path, key: &[u8; 32]) -> io::Result<()> {
        self.validate()?;
        crate::storage::store(p, key, &serde_json::to_vec(self).map_err(io::Error::other)?)
    }
    pub fn load(p: &Path, key: &[u8; 32]) -> io::Result<Self> {
        Self::parse(&crate::storage::load(p, key)?)
    }
}
