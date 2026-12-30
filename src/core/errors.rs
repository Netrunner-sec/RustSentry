#[derive(Debug, PartialEq, Eq)]
pub enum CoreError { InvalidTransition, DuplicateComponent, EmptyComponent }
impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{:?}", self) }
}
impl std::error::Error for CoreError {}
