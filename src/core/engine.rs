use super::{state::State, errors::CoreError, lifecycle, registry::Registry, events::{Dispatcher, Event}, health::Health};
pub struct Engine { state: State, registry: Registry, events: Dispatcher }
impl Default for Engine { fn default() -> Self { Self::new() } }
impl Engine {
    pub fn new() -> Self { Self { state: State::Created, registry: Registry::default(), events: Dispatcher::default() } }
    pub fn register(&mut self, name: &str) -> Result<(), CoreError> {
        if self.state != State::Created { return Err(CoreError::InvalidTransition); }
        self.registry.register(name)
    }
    pub fn start(&mut self) -> Result<(), CoreError> {
        self.state = lifecycle::transition(self.state, State::Running)?;
        self.events.publish(Event::Started); Ok(())
    }
    pub fn stop(&mut self) -> Result<(), CoreError> {
        self.state = lifecycle::transition(self.state, State::Stopped)?;
        self.events.publish(Event::Stopped); Ok(())
    }
    pub fn health(&self) -> Health { Health { state: self.state, registered_components: self.registry.count() } }
    pub fn next_event(&mut self) -> Option<Event> { self.events.next_event() }
}
