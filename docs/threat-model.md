# Threat model

## Protects against

| Attack | How |
|---|---|
| MCP server changes its tool descriptions after approval (rug pull) | `--probe` pins name, description and schema of each tool; changes are critical, with a diff |
| A skill, plugin or instruction file is edited (compromised repo, malicious update) | Every file is hashed; new or edited scripts are critical |
| A new extension appears unreviewed (a dependency drops a skill or hook in) | Reported as `added`, high |
| An MCP launch command is changed (extra args, a different package, a different URL) | Identity diff, critical |
| A local MCP server script is edited | Script files named in the command line are hashed |
| Hidden instructions in text the model reads | SW101 to SW107 |
| Code that updates itself without the config changing | SW202 flags unpinned launchers |
| Secrets committed in agent config | SW201 |
| Someone edits the lock to approve their own change | Signature check against trusted keys |

## Does not protect against

| Gap | Mitigation |
|---|---|
| A pinned package version that was malicious from the start | Review before approving. Pair with dependency scanning. |
| Behaviour that only happens at runtime (an MCP server that starts exfiltrating data later, server-side) | Runtime monitoring, for example Snareline, and network egress controls |
| Transitive dependencies of an `npx`/`uvx` launched server changing | Pin, vendor, or run servers from a lockfile-installed local copy |
| An attacker who controls your signing key | Keep it in a secrets manager (`SEALWRIGHT_SIGNING_KEY`) |
| Novel injection phrasing that the rules do not match | Rules are heuristics; the lock still catches the change itself |

## Sealwright's own attack surface

| Surface | Control |
|---|---|
| Hostile text in skills and tool descriptions | Linear-time scanning, with regression tests on adversarial inputs; evidence rendered with control characters escaped |
| Probing runs configured commands | Opt-in only, no shell, uses only commands already in your config, timeout, output capped at 8 MB |
| HTTP probing | HTTPS required (loopback excepted), redirects refused, response capped |
| Secrets | Env and header values never stored; inline-secret evidence shows 4 characters |
| Files | Symlinks never followed while hashing; atomic writes; signing key `0600` in your home directory |
| Supply chain | One runtime dependency (`cryptography`); `pip-audit` in CI |
