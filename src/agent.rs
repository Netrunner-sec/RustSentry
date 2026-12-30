use crate::{config::Config, core::engine::Engine};
use std::{error::Error, sync::mpsc::{Receiver, RecvTimeoutError}, time::Duration};
pub fn run(cfg: &Config, stop: Receiver<()>, mut ready: impl FnMut() -> Result<(), Box<dyn Error>>, mut heartbeat: impl FnMut() -> Result<(), Box<dyn Error>>) -> Result<(), Box<dyn Error>> {
    cfg.validate()?;
    let mut engine = Engine::new();
    engine.register("configuration-manager")?;
    engine.register("agent-service")?;
    engine.start()?;
    let result = (|| {
        if !engine.health().ready() { return Err(std::io::Error::other("core not ready").into()); }
        ready()?;
        loop {
            match stop.recv_timeout(Duration::from_secs(cfg.monitoring_interval_secs.into())) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => return Ok(()),
                Err(RecvTimeoutError::Timeout) => heartbeat()?,
            }
        }
    })();
    engine.stop()?;
    result
}
