use crate::incident_management::{Incident, Severity, State};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, path::Path};
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid or stale response plan")
}
fn fingerprint(i: &Incident) -> io::Result<String> {
    i.validate()?;
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(i).map_err(|_| invalid())?)
    ))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Review,
    CollectEvidence,
    ReviewQuarantine,
    ReviewContainment,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema_version: u32,
    pub incident_id: String,
    pub incident_hash: String,
    pub created_at: u64,
    pub actions: Vec<Action>,
}
impl Plan {
    pub fn new(i: &Incident, at: u64) -> io::Result<Self> {
        let state = i.state()?;
        if matches!(state, State::Closed | State::Recovered)
            || at < i.history.last().ok_or_else(invalid)?.at
        {
            return Err(invalid());
        }
        let mut actions = vec![Action::Review];
        if !matches!(i.severity, Severity::Low) {
            actions.push(Action::CollectEvidence)
        }
        if matches!(i.severity, Severity::High | Severity::Critical) {
            actions.push(Action::ReviewQuarantine)
        }
        if i.severity == Severity::Critical {
            actions.push(Action::ReviewContainment)
        }
        Ok(Self {
            schema_version: 1,
            incident_id: i.id.clone(),
            incident_hash: fingerprint(i)?,
            created_at: at,
            actions,
        })
    }
    pub fn validate(&self, i: &Incident) -> io::Result<()> {
        if *self != Self::new(i, self.created_at)? {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn preview(&self, i: &Incident, now: u64) -> io::Result<Vec<Action>> {
        self.validate(i)?;
        if now < self.created_at || now - self.created_at > 900 {
            return Err(invalid());
        }
        Ok(self.actions.clone())
    }
    pub fn save(&self, i: &Incident, p: &Path, key: &[u8; 32]) -> io::Result<()> {
        self.validate(i)?;
        crate::storage::store(p, key, &serde_json::to_vec(self).map_err(|_| invalid())?)
    }
    pub fn load(i: &Incident, p: &Path, key: &[u8; 32]) -> io::Result<Self> {
        let b = crate::storage::load(p, key)?;
        if b.len() > 16384 {
            return Err(invalid());
        }
        let s: Self = serde_json::from_slice(&b).map_err(|_| invalid())?;
        s.validate(i)?;
        Ok(s)
    }
}
// Approval is an audit record only. No endpoint action is dispatched.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub plan: Plan,
    pub actor: String,
    pub note: String,
    pub reviewed_at: u64,
    pub approved: bool,
}
impl Review {
    pub fn new(
        plan: &Plan,
        i: &Incident,
        actor: &str,
        note: &str,
        at: u64,
        approved: bool,
    ) -> io::Result<Self> {
        plan.preview(i, at)?;
        if actor.trim().is_empty()
            || actor.len() > 128
            || note.trim().is_empty()
            || note.len() > 1024
            || actor.chars().chain(note.chars()).any(char::is_control)
        {
            return Err(invalid());
        }
        Ok(Self {
            plan: plan.clone(),
            actor: actor.into(),
            note: note.into(),
            reviewed_at: at,
            approved,
        })
    }
    pub fn save(&self, i: &Incident, p: &Path, key: &[u8; 32]) -> io::Result<()> {
        Self::new(
            &self.plan,
            i,
            &self.actor,
            &self.note,
            self.reviewed_at,
            self.approved,
        )?;
        crate::storage::store(p, key, &serde_json::to_vec(self).map_err(|_| invalid())?)
    }
}
