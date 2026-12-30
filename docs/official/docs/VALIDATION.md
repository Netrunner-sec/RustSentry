# Validation and release gates

RS-CON-006 collects technical evidence under `%LOCALAPPDATA%\RustSentry\homologation`. Security and performance evidence are stored in sibling directories. Review the actual reports before release; a successful script exit does not imply complete functional homologation.

Required gates: 30 manifest inventory, dependency validation, backend and desktop tests, strict Clippy, release builds, service identity, configuration posture, RustSec results, effective ACL review, DPAPI review, manual desktop workflows, collector coverage, performance baseline and deployed binary comparison. Do not publish local evidence containing host identifiers or sensitive paths.

Manual workflow checks: open each desktop view; verify collection coverage and errors; test encrypted evidence with disposable data; verify configuration backup/recovery; verify service start/stop under controlled conditions. No destructive test on production data. Record PASS, FAIL or REVIEW with evidence and date.
