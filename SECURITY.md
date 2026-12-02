# Security policy

## Reporting a vulnerability

**Do not open a public issue.** Report privately via **Security → Report a vulnerability**
(<https://github.com/shah2017/sealwright/security/advisories/new>) with the affected version, impact and
a reproduction.

| Step | Target |
|---|---|
| Acknowledgement | 3 business days |
| Assessment | 7 days |
| Fix for critical/high issues | 30 days |

## In scope

- Changes to an extension that `check` fails to report (lock bypass)
- Lock signature bypass or forgery
- Secrets written to the lock, reports or terminal output
- Detection bypasses for patterns the rules claim to cover
- Super-linear processing of hostile input (scanner denial of service)
- Unsafe behaviour while probing (shell injection, following redirects, unbounded reads)
- Terminal escape injection through findings

## Out of scope

Documented limitations in [docs/threat-model.md](docs/threat-model.md), such as malicious code in a
version you approved, or runtime behaviour of servers.
