use std::collections::BTreeSet;
use super::errors::CoreError;
#[derive(Default)]
pub struct Registry { names: BTreeSet<String> }
impl Registry {
    pub fn register(&mut self, name: &str) -> Result<(), CoreError> {
        if name.trim().is_empty() { return Err(CoreError::EmptyComponent); }
        if !self.names.insert(name.trim().to_owned()) { return Err(CoreError::DuplicateComponent); }
        Ok(())
    }
    pub fn count(&self) -> usize { self.names.len() }
}
