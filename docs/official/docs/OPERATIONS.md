# Build and operation

Prerequisites: Windows, Rust stable with Cargo, MSVC C++ build tools, PowerShell 5.1, WebView2 runtime for the Tauri desktop. Use a trusted local checkout. Initial dependency retrieval requires network access.

From the repository root:

```powershell
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked --bins
Push-Location desktop
cargo build --release --locked
Pop-Location
& .\desktop\target\release\rustsentry-desktop.exe
```

For an existing service installation, inspect `Get-Service RustSentry`. The service runs as LocalService and writes summary reports under `%ProgramFiles%\RustSentry\monitoring`. Do not manually replace the running executable. User settings reside under `%LOCALAPPDATA%\RustSentry`; service settings are separate. Keep telemetry and active response disabled. Use the desktop navigation to inspect local snapshots; collection can be partial. Do not interpret missing data as zero risk.

Troubleshooting: check service state, collector coverage, configuration validity and build logs. Do not delete encrypted evidence or keys to recover from an error. Installer and supported upgrade procedure are pending RS-CON-008.
