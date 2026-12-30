use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;
const LIMIT: usize = 655360;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid quarantine record or path",
    )
}
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn local(p: &Path) -> io::Result<()> {
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(p.components().next(),Some(Component::Prefix(x)) if matches!(x.kind(),Prefix::Disk(_)))
        {
            return Err(invalid());
        }
        if p.components()
            .skip(1)
            .any(|c| c.as_os_str().to_string_lossy().contains(':'))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
fn checked(p: &Path) -> io::Result<()> {
    local(p)?;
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
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema_version: u32,
    pub evidence: crate::digital_forensics::Evidence,
    pub payload_hex: String,
}
impl Record {
    pub fn new(
        i: &crate::incident_management::Incident,
        source: &str,
        b: &[u8],
        actor: &str,
        at: u64,
    ) -> io::Result<Self> {
        if b.len() > LIMIT / 2 {
            return Err(invalid());
        }
        let evidence = crate::digital_forensics::Evidence::from_bytes(i, source, b, actor, at)?;
        let payload_hex = b
            .iter()
            .map(|x| format!("{:02x}", x))
            .collect::<Vec<_>>()
            .concat();
        Ok(Self {
            schema_version: 1,
            evidence,
            payload_hex,
        })
    }
    pub fn bytes(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        if self.schema_version != 1
            || self.payload_hex.len() > LIMIT
            || !self.payload_hex.len().is_multiple_of(2)
            || !self
                .payload_hex
                .bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
        {
            return Err(invalid());
        }
        let mut b = Zeroizing::new(Vec::with_capacity(self.payload_hex.len() / 2));
        for c in self.payload_hex.as_bytes().as_chunks::<2>().0 {
            b.push(
                u8::from_str_radix(std::str::from_utf8(c).map_err(|_| invalid())?, 16)
                    .map_err(|_| invalid())?,
            )
        }
        if !self.evidence.verify(&b)? {
            return Err(invalid());
        }
        Ok(b)
    }
    pub fn save(&self, p: &Path, key: &[u8; 32]) -> io::Result<()> {
        self.bytes()?;
        local(p)?;
        checked(p.parent().ok_or_else(invalid)?)?;
        let b = Zeroizing::new(serde_json::to_vec(self).map_err(|_| invalid())?);
        crate::storage::store(p, key, &b)
    }
    pub fn load(p: &Path, key: &[u8; 32]) -> io::Result<Self> {
        checked(p)?;
        let b = crate::storage::load(p, key)?;
        let r: Self = serde_json::from_slice(&b).map_err(|_| invalid())?;
        r.bytes()?;
        Ok(r)
    }
    pub fn restore(&self, p: &Path, expected_hash: &str) -> io::Result<()> {
        let b = self.bytes()?;
        if hash(&b) != expected_hash {
            return Err(invalid());
        }
        local(p)?;
        checked(p.parent().ok_or_else(invalid)?)?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)?;
        f.write_all(&b)?;
        f.sync_all()?;
        Ok(())
    }
}
pub fn capture(
    i: &crate::incident_management::Incident,
    p: &Path,
    actor: &str,
    at: u64,
) -> io::Result<Record> {
    checked(p)?;
    let mut f = fs::File::open(p)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() > (LIMIT / 2) as u64 {
        return Err(invalid());
    }
    let mut b = Zeroizing::new(Vec::new());
    (&mut f).take((LIMIT / 2 + 1) as u64).read_to_end(&mut b)?;
    let after = f.metadata()?;
    if m.len() != after.len() || m.modified()? != after.modified()? || b.len() as u64 != m.len() {
        return Err(invalid());
    }
    Record::new(i, p.to_str().ok_or_else(invalid)?, &b, actor, at)
}
