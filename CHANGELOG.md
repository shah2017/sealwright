# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-02

### Added

- `sealwright doctor`: prints de-identified diagnostics (versions, platform, configuration shape, health
  checks) ready to paste into an issue. Paths become `~`, the user name and secrets are removed, and
  settings such as webhook URLs or allow/deny lists are reported only as set or as counts.
- Structured GitHub issue forms: bug report, a wrong-result form (false positive or missed detection),
  and feature request, each asking for the `doctor` output and a privacy confirmation.

## [0.1.0] - 2026-12-02

### Added

- Discovery for MCP configs, skills directories, hooks configs, plugin directories and instruction files.
- Fingerprinting of launch configuration (secret values excluded), every extension file, and local
  server scripts.
- Live MCP tool-surface probing over stdio and streamable HTTP (`--probe`).
- Signed lockfile with trusted-key enforcement; per-extension approval.
- Drift detection with text diffs: added, removed and modified extensions, tool description and schema
  changes.
- 14 scanner rules (SW101-SW207), including unpinned launcher and inline secret detection.
- Text, JSON and SARIF 2.1.0 output; reusable GitHub Action.
- Session-start hook (`sealwright hook`).
- Agent skill (`skills/sealwright`).
