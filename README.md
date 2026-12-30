# RustSentry
# 🛡️ RustSentry

### Modular Endpoint Security & Threat Detection Platform
[![Download](https://img.shields.io/badge/Download-Windows%20x64-blue?logo=windows)](https://github.com/Netrunner-sec/RustSentry/releases/download/v0.1.0-preview/RustSentry-Setup-v0.1.0-x64.exe)
[![Release](https://img.shields.io/badge/Release-v0.1.0%20Preview-orange)](https://github.com/Netrunner-sec/RustSentry/releases/tag/v0.1.0-preview)
![Rust](https://img.shields.io/badge/Rust-Systems%20Programming-orange?logo=rust)
![Windows](https://img.shields.io/badge/Platform-Windows-blue?logo=windows)
![Tauri](https://img.shields.io/badge/Desktop-Tauri%202.x-24C8DB?logo=tauri)
![Version](https://img.shields.io/badge/Version-0.1.0-blue)
![Status](https://img.shields.io/badge/Status-Preview-yellow)
![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-green)
![Modules](https://img.shields.io/badge/Modules-30-success)
![Open Source](https://img.shields.io/badge/Open%20Source-Yes-brightgreen)

---

## 🎯 Overview

**RustSentry** is an open-source endpoint security platform built in Rust, inspired by Endpoint Detection and Response (EDR) and Host-based Intrusion Detection Systems (HIDS).

The project combines modular security engines, endpoint monitoring, threat detection, incident management, encrypted storage, and a modern desktop interface into a unified security platform.

RustSentry is designed around security, performance, modularity, transparency, and extensibility.

> Built with Rust. Designed for security. Driven by engineering.

## 🚀 Key Features

- Modular security architecture with 30 implemented modules.
- Windows endpoint monitoring agent.
- Process and network monitoring.
- File integrity monitoring (FIM).
- Registry and persistence monitoring.
- Windows security event collection.
- Rule-based threat detection.
- Behavioral analysis and risk scoring.
- Indicator of Compromise (IOC) matching.
- Threat correlation.
- Malware and ransomware detection foundations.
- Application and device control foundations.
- Endpoint security configuration assessment.
- Incident lifecycle management.
- Digital forensic evidence management.
- Encrypted quarantine storage.
- Recovery and remediation planning.
- Audit and compliance assessment.
- Role-based access control foundations.
- Modern desktop interface with Dark Mode.

## 🏗️ Architecture

```mermaid
flowchart TD
    UI[Desktop Security Dashboard]
    CORE[RustSentry Core Engine]
    MME[Module Management Engine]
    AGENT[Windows Monitoring Agent]
    MON[Endpoint Monitoring]
    DET[Threat Detection and Analysis]
    IR[Incident Management and Response]
    GRC[Governance and Compliance]
    STORAGE[Encrypted Storage]

    UI --> CORE
    AGENT --> CORE
    CORE --> MME
    MME --> MON
    MME --> DET
    MME --> IR
    MME --> GRC
    MON --> STORAGE
    DET --> STORAGE
    IR --> STORAGE
    GRC --> STORAGE
```

## 📦 Security Modules

| ID | Module |
|---|---|
| RS-001 | Sentry Core Engine |
| RS-002 | Configuration Manager |
| RS-003 | Agent Service |
| RS-004 | Module Management Engine |
| RS-005 | Secure Storage Engine |
| RS-006 | System Inventory |
| RS-007 | Process Monitor |
| RS-008 | Network Monitor |
| RS-009 | File Integrity Monitor |
| RS-010 | Registry & Persistence Monitor |
| RS-011 | Security Event Collector |
| RS-012 | Detection Rules Engine |
| RS-013 | Behavioral Analysis Engine |
| RS-014 | Threat Intelligence Engine |
| RS-015 | Threat Correlation Engine |
| RS-016 | Malware Detection Engine |
| RS-017 | Ransomware Protection |
| RS-018 | Application Control |
| RS-019 | Device Control |
| RS-020 | Endpoint Hardening |
| RS-021 | Incident Management |
| RS-022 | Digital Forensics Engine |
| RS-023 | Quarantine Manager |
| RS-024 | Automated Response Engine |
| RS-025 | Recovery & Remediation |
| RS-026 | Security Operations Dashboard |
| RS-027 | Identity & Access Management |
| RS-028 | Audit & Compliance Engine |
| RS-029 | Central Management & Integration |
| RS-030 | Release & Update Management |

## 💻 Technology Stack

| Technology | Purpose |
|---|---|
| Rust | Core security engines |
| Cargo | Build and dependency management |
| Tauri 2.x | Desktop application |
| HTML5 / CSS3 / JavaScript | User interface |
| PowerShell | Windows integration |
| Windows Services | Background monitoring |
| WMI / CIM | System information collection |
| JSON / Serde | Configuration and serialization |
| AES-256-GCM | Authenticated encryption |
| SHA-256 | Integrity verification |
| Windows DPAPI | Local key protection |
| Git / GitHub | Source control and distribution |
| Crates.io | Rust package distribution |

## 🔐 Security by Design

RustSentry incorporates security engineering principles throughout its architecture:

- Least privilege.
- Default-deny authorization foundations.
- Authenticated encryption.
- Cryptographic integrity verification.
- Input validation.
- Controlled module dependencies.
- Secure configuration management.
- Audit trails.
- Backup and recovery.
- Controlled response workflows.
- Local-first data processing.

Active response capabilities remain restricted during the Preview development stage.

## 🖥️ Desktop Interface

The RustSentry desktop application provides a centralized workspace for endpoint visibility, security monitoring, threat analysis, and operational management.

Interface features include:

- Dark Blue and Pure Black themes.
- Security Operations Dashboard.
- System Inventory.
- Process Explorer.
- Network Explorer.
- File Integrity Center.
- Security Event Viewer.
- Threat Detection Center.
- Behavioral Analysis Center.
- Configuration Management.

## 📥 Download

Windows distribution packages are available through:

**[GitHub Releases](https://github.com/Netrunner-sec/RustSentry/releases)**

Verify the SHA-256 checksum of downloaded packages before installation.

## 🦀 Rust Package

Package information:

[Crates.io — RustSentry](https://crates.io/crates/rustsentry)

```bash
cargo add rustsentry
```

API documentation:

[Docs.rs — RustSentry](https://docs.rs/rustsentry)

## 🛠️ Build from Source

### Requirements

- Windows x64
- Rust stable toolchain
- Cargo
- Git
- Microsoft Visual C++ Build Tools
- Microsoft Edge WebView2 Runtime for the desktop application

### Clone and build

```bash
git clone https://github.com/Netrunner-sec/RustSentry.git
cd RustSentry
cargo build --release --locked
```

### Run tests

```bash
cargo test --locked
```

### Static code analysis

```bash
cargo clippy --locked --all-targets -- -D warnings
```

### Build desktop application

```bash
cd desktop
cargo build --release --locked
```

## 📊 Project Status

| Component | Status |
|---|---|
| Core architecture | Implemented |
| Security modules | 30/30 implemented |
| Desktop interface | Implemented |
| Windows agent | Implemented |
| Encrypted storage | Implemented |
| Source distribution | Published |
| Windows distribution | Preview |
| Professional installer | Under validation |
| Production readiness | Pending |

## 🗺️ Future Roadmap

- Extended continuous monitoring.
- Advanced behavioral detection.
- Expanded threat intelligence integration.
- Advanced detection rule formats.
- Controlled active response.
- Centralized endpoint management.
- SIEM integration.
- Linux endpoint support.
- Performance optimization.
- Signed installers and releases.
- Automated release pipelines.

## ⚠️ Preview Disclaimer

RustSentry is currently an experimental security platform.

Some modules provide detection, assessment, simulation, or planning capabilities rather than complete enforcement.

RustSentry should not be considered a replacement for a production-grade antivirus, EDR, or enterprise security solution.

Production deployment requires additional security validation, operational testing, and independent review.

## 🤝 Contributing

Contributions, bug reports, documentation improvements, security research, and technical feedback are welcome.

Please review the project documentation before submitting changes.

## 🛡️ Security Reporting

Security vulnerabilities should be reported responsibly. Avoid publishing sensitive exploit details or private endpoint information in public issues.

## 📜 License

RustSentry is dual-licensed under:

- MIT License
- Apache License 2.0

## 👨‍💻 Author

**Rafael Sampaio Brandao — Netrunner-sec**

Information Security | Cybersecurity | IT Governance | GRC | Infrastructure | Software Engineering

- [GitHub](https://github.com/Netrunner-sec)
- [LinkedIn](https://www.linkedin.com/in/rafabrand/)

---

**RustSentry — Observe. Detect. Analyze. Protect.**

*Festina lente. Suo tempore omnia.*

⭐ If you find this project interesting, consider starring the repository.

## License

Licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
