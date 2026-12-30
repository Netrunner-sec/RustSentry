use std::{ffi::OsString, sync::mpsc, time::Duration, error::Error};
use windows_service::{define_windows_service, service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType}, service_control_handler::{self, ServiceControlHandlerResult}, service_dispatcher};
use rustsentry::{agent, config::Config};
define_windows_service!(ffi_service_main, service_main);
fn main() -> Result<(), Box<dyn Error>> { service_dispatcher::start("RustSentry", ffi_service_main)?; Ok(()) }
fn service_main(_: Vec<OsString>) { let _ = run_service(); }
fn status(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus { service_type: ServiceType::OWN_PROCESS, current_state: state, controls_accepted: if state == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() }, exit_code: ServiceExitCode::Win32(code), checkpoint: if state == ServiceState::StartPending { 1 } else { 0 }, wait_hint: if state == ServiceState::StartPending { Duration::from_secs(10) } else { Duration::ZERO }, process_id: None }
}
fn run_service() -> Result<(), Box<dyn Error>> {
    let (tx, rx) = mpsc::channel();
    let handle = service_control_handler::register("RustSentry", move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => { let _ = tx.send(()); ServiceControlHandlerResult::NoError },
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(ServiceState::StartPending, 0))?;
    let result = (|| -> Result<(), Box<dyn Error>> {
        let path = std::env::current_exe()?.with_file_name("config.json");
        let cfg = Config::load(&path)?;
        let mut collector = rustsentry::continuous::Collector::Process; let dir = path.with_file_name("monitoring"); agent::run(&cfg, rx, || { handle.set_service_status(status(ServiceState::Running, 0))?; Ok(()) }, || { rustsentry::continuous::cycle(collector, &dir)?; collector = collector.next(); handle.set_service_status(status(ServiceState::Running, 0))?; Ok(()) })
    })();
    handle.set_service_status(status(ServiceState::Stopped, if result.is_ok() { 0 } else { 1 }))?;
    result
}

