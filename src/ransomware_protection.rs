use crate::file_integrity::Baseline;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid ransomware evidence")
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub modified: usize,
    pub created: usize,
    pub deleted: usize,
    pub extension_pairs: usize,
    pub canary_changes: usize,
    pub entropy_rises: usize,
    pub score: u8,
    pub signals: Vec<String>,
}
// Snapshot comparison: extension pairs are candidates, not proven renames.
pub fn evaluate(
    old: &Baseline,
    new: &Baseline,
    canaries: &[PathBuf],
    entropy: &[(PathBuf, f64, f64)],
    elapsed_secs: u64,
) -> io::Result<Report> {
    old.validate()?;
    new.validate()?;
    if old.root != new.root
        || elapsed_secs == 0
        || elapsed_secs > 3600
        || canaries.len() > 64
        || entropy.len() > 4096
    {
        return Err(invalid());
    }
    let mut modified = 0;
    let mut created = 0;
    let mut deleted = 0;
    let mut removed = BTreeMap::new();
    let mut added = BTreeMap::new();
    let mut changed = BTreeSet::new();
    for (p, e) in &old.files {
        match new.files.get(p) {
            Some(n) if n.sha256 != e.sha256 => {
                modified += 1;
                changed.insert(p.clone());
            }
            None => {
                deleted += 1;
                changed.insert(p.clone());
                removed.insert(p, e);
            }
            _ => {}
        }
    }
    for (p, e) in &new.files {
        if !old.files.contains_key(p) {
            created += 1;
            changed.insert(p.clone());
            added.insert(p, e);
        }
    }
    let mut pairs = 0;
    let mut used = BTreeSet::new();
    for (p, e) in removed {
        for (q, n) in &added {
            if !used.contains(*q)
                && p.parent() == q.parent()
                && p.file_stem() == q.file_stem()
                && p.extension() != q.extension()
                && e.sha256 == n.sha256
            {
                used.insert((*q).clone());
                pairs += 1;
                break;
            }
        }
    }
    let mut unique = BTreeSet::new();
    for p in canaries {
        if !old.files.contains_key(p) || !unique.insert(p) {
            return Err(invalid());
        }
    }
    let canary_changes = unique.iter().filter(|p| changed.contains(**p)).count();
    let mut seen = BTreeSet::new();
    let mut entropy_rises = 0;
    for (p, a, b) in entropy {
        if !a.is_finite()
            || !b.is_finite()
            || !(0.0..=8.0).contains(a)
            || !(0.0..=8.0).contains(b)
            || !old.files.contains_key(p)
            || !new.files.contains_key(p)
            || !changed.contains(p)
            || !seen.insert(p)
        {
            return Err(invalid());
        }
        if *b >= 7.5 && b - a >= 1.0 {
            entropy_rises += 1;
        }
    }
    let mut score = 0u16;
    let mut signals = Vec::new();
    for (condition, weight, label) in [
        (
            elapsed_secs <= 300 && modified + created + deleted >= 20,
            30,
            "mass_file_activity",
        ),
        (
            elapsed_secs <= 300 && pairs >= 5,
            20,
            "extension_rename_candidates",
        ),
        (canary_changes > 0, 40, "canary_changed"),
        (entropy_rises >= 3, 30, "entropy_rise"),
    ] {
        if condition {
            score += weight;
            signals.push(label.into());
        }
    }
    Ok(Report {
        modified,
        created,
        deleted,
        extension_pairs: pairs,
        canary_changes,
        entropy_rises,
        score: score.min(100) as u8,
        signals,
    })
}
pub fn save(path: &Path, key: &[u8; 32], report: &Report) -> io::Result<()> {
    let b = zeroize::Zeroizing::new(serde_json::to_vec(report).map_err(|_| invalid())?);
    if b.len() > 1048576 {
        return Err(invalid());
    }
    crate::storage::store(path, key, &b)
}
