use std::time::{SystemTime, UNIX_EPOCH};
pub fn log(message: &str) {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    eprintln!("[{}] [INFO] {}", ts, message);
}
