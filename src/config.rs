use serde::{Deserialize, Serialize};
use std::{fs::{self, OpenOptions}, io::{self, Read, Write}, path::{Path, PathBuf}};
const LIMIT: u64 = 65536;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u32,
    pub log_level: String,
    pub monitoring_interval_secs: u32,
    pub telemetry_enabled: bool,
    pub active_response_enabled: bool,
}
impl Default for Config {
    fn default() -> Self { Self { schema_version: 1, log_level: "info".into(), monitoring_interval_secs: 30, telemetry_enabled: false, active_response_enabled: false } }
}
fn invalid(msg: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg) }
impl Config {
    pub fn validate(&self) -> io::Result<()> {
        if self.schema_version != 1 { return Err(invalid("unsupported schema")); }
        if !matches!(self.log_level.as_str(), "error" | "warn" | "info" | "debug") { return Err(invalid("invalid log level")); }
        if !(5..=3600).contains(&self.monitoring_interval_secs) { return Err(invalid("invalid interval")); }
        if self.telemetry_enabled || self.active_response_enabled { return Err(invalid("feature not implemented")); }
        Ok(())
    }
    pub fn load(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        fs::File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT { return Err(invalid("configuration too large")); }
        let cfg: Self = serde_json::from_slice(&bytes).map_err(|e| invalid(&e.to_string()))?;
        cfg.validate()?; Ok(cfg)
    }
    pub fn create(path: &Path, cfg: &Self) -> io::Result<()> {
        cfg.validate()?;
        let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| invalid(&e.to_string()))?;
        let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
        if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) { drop(f); let _ = fs::remove_file(path); return Err(e); }
        Ok(())
    }
    pub fn backup(path: &Path, destination: &Path) -> io::Result<()> { Self::create(destination, &Self::load(path)?) }
    pub fn recover(backup: &Path, destination: &Path) -> io::Result<()> { Self::create(destination, &Self::load(backup)?) }
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        match Self::load(path) { Err(e) if e.kind() == io::ErrorKind::NotFound => { let cfg = Self::default(); Self::create(path, &cfg)?; Ok(cfg) }, result => result }
    }
}
pub fn default_path() -> io::Result<PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or_else(|| invalid("LOCALAPPDATA missing"))?;
    let dir = PathBuf::from(root).join("RustSentry"); fs::create_dir_all(&dir)?; Ok(dir.join("config.json"))
}
