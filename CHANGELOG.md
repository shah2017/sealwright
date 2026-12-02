# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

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
