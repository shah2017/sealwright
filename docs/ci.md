# CI and SARIF

`sealwright check` exits **3** when anything changed since approval, a finding reaches `fail_on`, or
the lock signature fails. That makes it a drop-in CI gate.

## GitHub Actions (reusable action)

```yaml
name: agent-extensions
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # to upload SARIF

jobs:
  sealwright:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: shah2017/sealwright@v0.1.3  # installs this exact release
        with:
          args: check
          sarif: sealwright.sarif
```

Findings then appear under **Security → Code scanning**, attached to the files they were found in.

## Any CI system

```bash
pip install sealwright
sealwright check --format sarif -o sealwright.sarif   # or --format json
```

## Probing in CI

`--probe` starts MCP servers, so only use it in CI if the runner has whatever those servers need,
and you are comfortable running them there. Without `--probe`, the pinned tool surfaces from the
lock are still compared for servers whose configuration did not change.

## Protecting the lock

Add maintainers' public keys with `sealwright trust --add`. A pull request that edits
`sealwright.lock` by hand to approve its own change then fails the signature check.
