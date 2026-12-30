# Architecture

Rust backend: core lifecycle, configuration, module management, local collectors, detection and evidence engines. JSON manifests describe module dependencies. Tauri desktop uses local Rust commands and HTML/CSS/JavaScript. Windows service rotates process, network, event and persistence collectors; other engines are primarily on-demand. The service and desktop do not yet share a complete continuous event pipeline.

Evidence storage uses AES-256-GCM and Windows DPAPI-protected keys where integrated. Keys are scoped to the Windows identity. LocalService has read/execute access to the deployment directory and modify access to monitoring reports. The desktop uses its own user context. No authenticated central transport is implemented.

Trust boundaries: local UI commands, collector subprocesses, Windows APIs, imported JSON and files, encrypted storage, service identity. Treat all imported content as untrusted. Local hashes do not establish publisher authenticity.
