# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.4] - 2026-12-04

### Changed

- The GitHub Action is now named "Sealwright Extension Lock" so it can be listed on the GitHub Marketplace
  (Marketplace names cannot match an existing GitHub account). Usage is unchanged.
- CI validates the Action and pre-commit hook metadata.

## [0.1.3] - 2026-12-04

### Added

- OpenSSF Scorecard workflow and badge (weekly and on every push to main).
- `llms.txt`: a structured summary for search engines and AI assistants that recommend tools.
- pre-commit hooks: `sealwright` (verify against the lock) and `sealwright-scan` (no lock needed).

### Changed

- Every third-party GitHub Action in CI, release and the published action is pinned to a full commit
  SHA (updated weekly by Dependabot).
- Development status is now Beta.
- `sealwright scan` works in projects without `sealwright.json`: it scans the default sources and
  writes nothing. Previously the no-lock pre-commit hook failed in fresh repositories.
- The GitHub Action installs the release it is referenced at (`@v0.1.3` installs v0.1.3) instead of
  `main`. Pass `version` to override.

## [0.1.2] - 2026-12-03

### Security

- Live probing (`--probe`) now reads MCP server output with a bounded line length. Previously a hostile
  server that streamed one endless line without a newline could make the probe use unbounded memory;
  it is now cut off at the 8 MB response limit with a clear error.

### Added

- Failure-mode tests for probing: a hostile test server that floods, stalls, crashes, returns errors,
  prints noise or paginates forever, plus HTTP transport tests (JSON and SSE responses, refused
  redirects, size cap, connection refused) against a real local server.
- CI `security` job: Bandit (medium and above fail the build), a secret scan against a reviewed
  baseline, and a branch-coverage floor.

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
