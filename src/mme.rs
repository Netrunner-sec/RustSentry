use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::Path,
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub id: String,
    pub version_requirement: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub core_requirement: String,
    pub enabled: bool,
    pub dependencies: Vec<Dependency>,
}
fn valid_id(s: &str) -> bool {
    s.len() == 6 && s.starts_with("RS-") && s.as_bytes()[3..].iter().all(u8::is_ascii_digit)
}
#[derive(Default)]
pub struct Registry {
    modules: BTreeMap<String, Manifest>,
}
impl Registry {
    pub fn insert(&mut self, m: Manifest) -> Result<(), String> {
        if m.schema_version != 1
            || !valid_id(&m.id)
            || m.name.trim().is_empty()
            || self.modules.contains_key(&m.id)
        {
            return Err("invalid or duplicate manifest".into());
        }
        Version::parse(&m.version).map_err(|e| e.to_string())?;
        VersionReq::parse(&m.core_requirement).map_err(|e| e.to_string())?;
        let mut seen = BTreeSet::new();
        for d in &m.dependencies {
            if !valid_id(&d.id) || !seen.insert(&d.id) {
                return Err("invalid dependency".into());
            }
            VersionReq::parse(&d.version_requirement).map_err(|e| e.to_string())?;
        }
        self.modules.insert(m.id.clone(), m);
        Ok(())
    }
    pub fn order(&self, core: &Version) -> Result<Vec<String>, String> {
        let mut done = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        let mut out = Vec::new();
        for m in self.modules.values().filter(|m| m.enabled) {
            self.visit(&m.id, core, &mut done, &mut visiting, &mut out)?;
        }
        Ok(out)
    }
    fn visit(
        &self,
        id: &str,
        core: &Version,
        done: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        if done.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id.into()) {
            return Err("dependency cycle".into());
        }
        let m = self.modules.get(id).ok_or("missing dependency")?;
        if !m.enabled
            || !VersionReq::parse(&m.core_requirement)
                .map_err(|e| e.to_string())?
                .matches(core)
        {
            return Err("disabled or incompatible module".into());
        }
        for d in &m.dependencies {
            let dep = self.modules.get(&d.id).ok_or("missing dependency")?;
            if !VersionReq::parse(&d.version_requirement)
                .map_err(|e| e.to_string())?
                .matches(&Version::parse(&dep.version).map_err(|e| e.to_string())?)
            {
                return Err("dependency version mismatch".into());
            }
            self.visit(&d.id, core, done, visiting, out)?;
        }
        visiting.remove(id);
        done.insert(id.into());
        out.push(id.into());
        Ok(())
    }
    pub fn set_enabled(&mut self, id: &str, enabled: bool, core: &Version) -> Result<(), String> {
        let old = self.modules.get(id).ok_or("unknown module")?.enabled;
        self.modules.get_mut(id).unwrap().enabled = enabled;
        if let Err(e) = self.order(core) {
            self.modules.get_mut(id).unwrap().enabled = old;
            return Err(e);
        }
        Ok(())
    }
}
pub fn parse(bytes: &[u8]) -> Result<Manifest, String> {
    if bytes.len() > 65536 {
        return Err("manifest too large".into());
    }
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}
pub fn verify_file(path: &Path, expected: &str) -> io::Result<bool> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()).eq_ignore_ascii_case(expected))
}
pub fn builtin_order() -> Result<Vec<String>, String> {
    let mut r = Registry::default();
    for raw in [
        include_bytes!("../modules/RS-001.json").as_slice(),
        include_bytes!("../modules/RS-002.json").as_slice(),
        include_bytes!("../modules/RS-003.json").as_slice(),
        include_bytes!("../modules/RS-004.json").as_slice(),
        include_bytes!("../modules/RS-005.json").as_slice(),
        include_bytes!("../modules/RS-006.json").as_slice(),
        include_bytes!("../modules/RS-007.json").as_slice(),
        include_bytes!("../modules/RS-008.json").as_slice(),
        include_bytes!("../modules/RS-009.json").as_slice(),
        include_bytes!("../modules/RS-010.json").as_slice(),
        include_bytes!("../modules/RS-011.json").as_slice(),
        include_bytes!("../modules/RS-012.json").as_slice(),
        include_bytes!("../modules/RS-013.json").as_slice(),
        include_bytes!("../modules/RS-014.json").as_slice(),
        include_bytes!("../modules/RS-015.json").as_slice(),
        include_bytes!("../modules/RS-016.json").as_slice(),
        include_bytes!("../modules/RS-017.json").as_slice(),
        include_bytes!("../modules/RS-018.json").as_slice(),
        include_bytes!("../modules/RS-019.json").as_slice(),
        include_bytes!("../modules/RS-020.json").as_slice(),
        include_bytes!("../modules/RS-021.json").as_slice(),
        include_bytes!("../modules/RS-022.json").as_slice(),
        include_bytes!("../modules/RS-023.json").as_slice(),
        include_bytes!("../modules/RS-024.json").as_slice(),
        include_bytes!("../modules/RS-025.json").as_slice(),
        include_bytes!("../modules/RS-026.json").as_slice(),
        include_bytes!("../modules/RS-027.json").as_slice(),
        include_bytes!("../modules/RS-028.json").as_slice(),
        include_bytes!("../modules/RS-029.json").as_slice(),
        include_bytes!("../modules/RS-030.json").as_slice(),
    ] {
        r.insert(parse(raw)?)?;
    }
    r.order(&Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| e.to_string())?)
}
