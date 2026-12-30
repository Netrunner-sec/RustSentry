use super::{state::State, errors::CoreError};
pub fn transition(current: State, next: State) -> Result<State, CoreError> {
    match (current, next) {
        (State::Created, State::Running) | (State::Running, State::Stopped) => Ok(next),
        _ => Err(CoreError::InvalidTransition),
    }
}
