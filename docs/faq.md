# FAQ

**Which agents does it support?**
Any that keep MCP servers in an `mcpServers`/`servers` JSON file, skills as folders with `SKILL.md`,
hooks in a settings file's `hooks` map, plugins as directories, or instructions in plain files. You
point Sealwright at the locations; it does not need to know which agent uses them.

**Do I have to run `--probe`?**
No. Without it, Sealwright locks configuration and files, which already catches most changes. Probing
adds the live tool descriptions, the only way to catch a server that changes what it tells the
model while its config stays the same.

**Is probing safe?**
It starts the same servers your agent would start, with the same command and environment. Do it where
you would run them anyway. Sealwright never probes unless asked.

**Will it read my secrets?**
It reads `env` and `headers` values only to check whether a secret was pasted inline, then discards
them. Values are never written to the lock or to reports.

**What about false positives?**
Rules are tuned toward precision (see the tests). Silence a known-good finding with `ignore_findings`
in `sealwright.json`, which keeps the decision reviewable in version control.

**Can it run with no network?**
Yes. Only `--probe` against HTTP servers uses the network.
