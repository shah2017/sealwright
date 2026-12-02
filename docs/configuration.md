# Configuration

`sealwright.json` (commit it):

| Key | Default | Meaning |
|---|---|---|
| `sources` | project MCP configs and `AGENTS.md` | `[{"kind", "path", "optional"}]`. Kinds: `mcp-config`, `skills-dir`, `hooks-config`, `plugins-dir`, `file`. A non-optional source that is missing produces a warning. |
| `trusted_keys` | `[]` | Base64 Ed25519 public keys whose lock signatures are accepted. Empty means signatures are not enforced. |
| `fail_on` | `high` | Severity at which `check` and `scan` exit 3 and `lock` refuses to approve |
| `ignore_rules` | `[]` | Rule ids to skip |
| `ignore_findings` | `[]` | Glob patterns over `RULE:extension-id:location` |
| `probe` | `false` | Probe tool surfaces on every `check` and `lock` |
| `probe_timeout` | `20` | Seconds per server |

## Environment variables

| Variable | Purpose |
|---|---|
| `SEALWRIGHT_HOME` | Where keys live (default `~/.sealwright`) |
| `SEALWRIGHT_SIGNING_KEY` | Signing key as PEM, or base64 of the PEM. Use it in CI or when the key lives in a secrets manager. |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Matches the lock, nothing at or above `fail_on` |
| 2 | Error |
| 3 | Drift, findings at or above `fail_on`, missing lock, or a failed signature check |

## Diagnostics

`sealwright doctor` (or `--json`) prints versions, source health, lock and signature status, and
inventory and finding counts, with paths, user name and secrets removed. Paste it into bug reports.
It never prints extension contents or evidence, and never probes servers.
