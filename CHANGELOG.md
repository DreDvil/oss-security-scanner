# OSS Assessment 2.0.0

## Changes for operators

- OSS Assessment is the default profile. Product findings exclude pipeline-only checks. Syft supplies the package inventory. Trivy and Grype observations are reconciled by component, installed version and advisory.
- VirusTotal now receives only a SHA-256 by default. To allow transmission of a public Git archive on a confirmed miss, explicitly pass `--vt-upload`. Supplied binaries always stay local.
- Python 3.8+ is required for the release report. The optional publisher policy requires Cosign for signatures or GitHub CLI for SLSA attestations. Missing evidence is visible in the decision.
- Check operational readiness with `--doctor --offline --all`. Review the rules and database settings in [the diagnostic guide](docs/doctor.ru.md).

## Reports and distribution

- Atlas starts in dark mode, with independent file and image decisions, upgrade candidates, local run history, OpenVEX annotations and publisher verification. Uncapped risk points distinguish results above the 100-point display cap.
- The JSON schema stays at version 2. Build identity, history and release assessment fields are additive. Older standalone reports keep their original interpretation.
- The versioned source distribution includes the CLI, runtime, local rules, offline tests, report resources and checksums. The manifest excludes credentials and scan results.
