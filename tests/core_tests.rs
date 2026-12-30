use rustsentry::core::{engine::Engine, events::Event, errors::CoreError, state::State};
#[test] fn lifecycle() { let mut e = Engine::new(); e.register("core").unwrap(); e.start().unwrap(); assert!(e.health().ready()); e.stop().unwrap(); assert_eq!(e.health().state, State::Stopped); }
#[test] fn duplicate() { let mut e = Engine::new(); e.register("core").unwrap(); assert_eq!(e.register("core"), Err(CoreError::DuplicateComponent)); }
#[test] fn invalid_transition() { let mut e = Engine::new(); assert_eq!(e.stop(), Err(CoreError::InvalidTransition)); e.start().unwrap(); assert_eq!(e.start(), Err(CoreError::InvalidTransition)); }
#[test] fn events() { let mut e = Engine::new(); e.start().unwrap(); e.stop().unwrap(); assert_eq!(e.next_event(), Some(Event::Started)); assert_eq!(e.next_event(), Some(Event::Stopped)); assert_eq!(e.next_event(), None); }
#[test] fn empty_name() { assert_eq!(Engine::new().register(" "), Err(CoreError::EmptyComponent)); }
