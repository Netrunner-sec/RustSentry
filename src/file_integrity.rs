use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};
const MAX: usize = 1024 * 1024;
const FILE_MAX: u64 = 64 * 1024 * 1024;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unsupported FIM baseline",
    )
}
fn safe(m: &fs::Metadata) -> bool {
    if m.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub sha256: String,
    pub size: u64,
    pub modified_ns: u64,
}
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub schema_version: u32,
    pub root: PathBuf,
    pub files: BTreeMap<PathBuf, Entry>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Created(PathBuf),
    Modified(PathBuf),
    Deleted(PathBuf),
}
fn stamp(m: &fs::Metadata) -> io::Result<u64> {
    m.modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_nanos()
        .try_into()
        .map_err(|_| invalid())
}
fn fingerprint(p: &Path, m: &fs::Metadata) -> io::Result<Entry> {
    if !safe(m) || !m.is_file() || m.len() > FILE_MAX {
        return Err(invalid());
    }
    let mut f = fs::File::open(p)?;
    let before = f.metadata()?;
    if before.len() != m.len() || stamp(&before)? != stamp(m)? {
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
        if total > FILE_MAX {
            return Err(invalid());
        }
        h.update(&buf[..n]);
    }
    let after = fs::symlink_metadata(p)?;
    if !safe(&after) || total != m.len() || after.len() != total || stamp(&after)? != stamp(m)? {
        return Err(invalid());
    }
    Ok(Entry {
        sha256: format!("{:x}", h.finalize()),
        size: total,
        modified_ns: stamp(m)?,
    })
}
fn walk(
    root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut BTreeMap<PathBuf, Entry>,
    budget: &mut usize,
    bytes: &mut u64,
) -> io::Result<()> {
    if depth > 32 {
        return Err(invalid());
    }
    for item in fs::read_dir(dir)? {
        let p = item?.path();
        *budget += 1;
        if *budget > 4096 {
            return Err(invalid());
        }
        let m = fs::symlink_metadata(&p)?;
        if !safe(&m) {
            return Err(invalid());
        }
        if m.is_dir() {
            walk(root, &p, depth + 1, files, budget, bytes)?
        } else if m.is_file() {
            *bytes = bytes.checked_add(m.len()).ok_or_else(invalid)?;
            if *bytes > 256 * 1024 * 1024 {
                return Err(invalid());
            }
            files.insert(
                p.strip_prefix(root).map_err(|_| invalid())?.to_owned(),
                fingerprint(&p, &m)?,
            );
        } else {
            return Err(invalid());
        }
    }
    Ok(())
}
impl Baseline {
    pub fn scan(root: &Path) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(invalid());
        }
        for a in root.ancestors() {
            if a.has_root() && !safe(&fs::symlink_metadata(a)?) {
                return Err(invalid());
            }
        }
        let root = fs::canonicalize(root)?;
        if root.parent().is_none() || !root.is_dir() {
            return Err(invalid());
        }
        let mut files = BTreeMap::new();
        walk(&root, &root, 0, &mut files, &mut 0, &mut 0)?;
        let s = Self {
            schema_version: 1,
            root,
            files,
        };
        s.json()?;
        Ok(s)
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1
            || !self.root.is_absolute()
            || self.files.len() > 4096
            || self.files.iter().any(|(p, e)| {
                p.as_os_str().is_empty()
                    || !p
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_)))
                    || e.size > FILE_MAX
                    || e.sha256.len() != 64
                    || !e
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn json(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let b = serde_json::to_vec(self).map_err(|_| invalid())?;
        if b.len() > MAX {
            return Err(invalid());
        }
        Ok(b)
    }
    pub fn parse(b: &[u8]) -> io::Result<Self> {
        if b.len() > MAX {
            return Err(invalid());
        }
        let s: Self = serde_json::from_slice(b).map_err(|_| invalid())?;
        s.validate()?;
        Ok(s)
    }
    pub fn diff(&self, next: &Self) -> io::Result<Vec<Event>> {
        self.validate()?;
        next.validate()?;
        if self.root != next.root {
            return Err(invalid());
        }
        let mut out = Vec::new();
        for (p, e) in &self.files {
            match next.files.get(p) {
                None => out.push(Event::Deleted(p.clone())),
                Some(n) if n != e => out.push(Event::Modified(p.clone())),
                _ => {}
            }
        }
        for p in next.files.keys() {
            if !self.files.contains_key(p) {
                out.push(Event::Created(p.clone()))
            }
        }
        Ok(out)
    }
    pub fn save_encrypted(&self, path: &Path, key: &[u8; 32]) -> io::Result<()> {
        let b = zeroize::Zeroizing::new(self.json()?);
        crate::storage::store(path, key, &b)
    }
    pub fn load_encrypted(path: &Path, key: &[u8; 32]) -> io::Result<Self> {
        Self::parse(&crate::storage::load(path, key)?)
    }
}
