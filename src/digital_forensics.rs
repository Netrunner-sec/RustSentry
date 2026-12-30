use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid forensic evidence")
}
fn valid(s: &str, n: usize) -> bool {
    !s.trim().is_empty() && s.len() <= n && !s.chars().any(char::is_control)
}
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Custody {
    pub actor: String,
    pub action: String,
    pub at: u64,
    pub previous: String,
    pub digest: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub schema_version: u32,
    pub incident_id: String,
    pub source: String,
    pub size: u64,
    pub sha256: String,
    pub custody: Vec<Custody>,
}
impl Evidence {
    pub fn from_bytes(
        incident: &crate::incident_management::Incident,
        source: &str,
        b: &[u8],
        actor: &str,
        at: u64,
    ) -> io::Result<Self> {
        incident.validate()?;
        if b.len() > 67108864 {
            return Err(invalid());
        }
        let mut e = Self {
            schema_version: 1,
            incident_id: incident.id.clone(),
            source: source.into(),
            size: b.len() as u64,
            sha256: hash(b),
            custody: vec![],
        };
        e.append(actor, "collected", at)?;
        e.validate()?;
        Ok(e)
    }
    fn anchor(&self) -> io::Result<String> {
        Ok(hash(
            &serde_json::to_vec(&(
                self.schema_version,
                &self.incident_id,
                &self.source,
                self.size,
                &self.sha256,
            ))
            .map_err(|_| invalid())?,
        ))
    }
    fn digest(previous: &str, actor: &str, action: &str, at: u64) -> io::Result<String> {
        Ok(hash(
            &serde_json::to_vec(&(previous, actor, action, at)).map_err(|_| invalid())?,
        ))
    }
    fn append(&mut self, actor: &str, action: &str, at: u64) -> io::Result<()> {
        if !valid(actor, 128)
            || !valid(action, 256)
            || at == 0
            || self.custody.len() >= 128
            || self.custody.last().is_some_and(|c| at < c.at)
        {
            return Err(invalid());
        }
        let previous = match self.custody.last() {
            Some(c) => c.digest.clone(),
            None => self.anchor()?,
        };
        let digest = Self::digest(&previous, actor, action, at)?;
        self.custody.push(Custody {
            actor: actor.into(),
            action: action.into(),
            at,
            previous,
            digest,
        });
        Ok(())
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1
            || self.incident_id.len() != 36
            || !self.incident_id.starts_with("INC-")
            || !self.incident_id.as_bytes()[4..]
                .iter()
                .all(|b| b.is_ascii_hexdigit())
            || !valid(&self.source, 4096)
            || self.size > 67108864
            || !hex(&self.sha256)
            || self.custody.is_empty()
            || self.custody.len() > 128
            || self.custody[0].action != "collected"
        {
            return Err(invalid());
        }
        let mut previous = self.anchor()?;
        let mut at = 0;
        for c in &self.custody {
            if !valid(&c.actor, 128)
                || !valid(&c.action, 256)
                || c.at == 0
                || c.at < at
                || c.previous != previous
                || c.digest != Self::digest(&previous, &c.actor, &c.action, c.at)?
            {
                return Err(invalid());
            }
            previous = c.digest.clone();
            at = c.at;
        }
        Ok(())
    }
    pub fn transfer(&mut self, actor: &str, action: &str, at: u64) -> io::Result<()> {
        self.validate()?;
        self.append(actor, action, at)
    }
    pub fn verify(&self, b: &[u8]) -> io::Result<bool> {
        self.validate()?;
        Ok(b.len() as u64 == self.size && hash(b) == self.sha256)
    }
    pub fn attach(&self, incident: &mut crate::incident_management::Incident) -> io::Result<()> {
        self.validate()?;
        if incident.id != self.incident_id {
            return Err(invalid());
        }
        incident.attach(&format!("forensics:sha256:{}", self.sha256))
    }
    pub fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() > 1048576 {
            return Err(invalid());
        }
        let e: Self = serde_json::from_slice(b).map_err(|_| invalid())?;
        e.validate()?;
        Ok(e)
    }
    pub fn save(&self, p: &Path, key: &[u8; 32]) -> io::Result<()> {
        self.validate()?;
        let b = serde_json::to_vec(self).map_err(|_| invalid())?;
        crate::storage::store(p, key, &b)
    }
    pub fn load(p: &Path, key: &[u8; 32]) -> io::Result<Self> {
        Self::parse(&crate::storage::load(p, key)?)
    }
}
pub fn collect(
    incident: &crate::incident_management::Incident,
    p: &Path,
    actor: &str,
    at: u64,
) -> io::Result<Evidence> {
    if !p.is_absolute() {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(p.components().next(),Some(Component::Prefix(x)) if matches!(x.kind(),Prefix::Disk(_)))
        {
            return Err(invalid());
        }
    }
    for a in p.ancestors() {
        let m = fs::symlink_metadata(a)?;
        if m.file_type().is_symlink() {
            return Err(invalid());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return Err(invalid());
            }
        }
    }
    let mut f = fs::File::open(p)?;
    let before = f.metadata()?;
    if !before.is_file() || before.len() > 67108864 {
        return Err(invalid());
    }
    let mut b = zeroize::Zeroizing::new(Vec::new());
    (&mut f).take(67108865).read_to_end(&mut b)?;
    let after = f.metadata()?;
    if before.len() != after.len()
        || before.modified()? != after.modified()?
        || b.len() as u64 != before.len()
    {
        return Err(invalid());
    }
    Evidence::from_bytes(incident, p.to_str().ok_or_else(invalid)?, &b, actor, at)
}
