use super::state::State;
#[derive(Debug)]
pub struct Health { pub state: State, pub registered_components: usize }
impl Health { pub fn ready(&self) -> bool { self.state == State::Running && self.registered_components > 0 } }
