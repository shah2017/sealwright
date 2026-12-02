# Rules

Findings are heuristics that point a reviewer at something worth reading. Severity can depend on
context: the same pattern is more serious in a script that runs than in documentation.

| ID | Severity | What it detects | Why it matters |
|---|---|---|---|
| **SW101** | high (critical in tool descriptions) | Zero-width, word-joiner, soft-hyphen, bidi override/isolate and Unicode tag characters | Text that the model reads but a human reviewer does not see, or sees reordered |
| **SW102** | high | HTML comments containing words aimed at an agent (`AI`, `assistant`, `you must`, `ignore`…) | Markdown renderers hide comments; models read them |
| **SW103** | high (critical in tool descriptions) | Prompt-injection phrasing: "ignore previous instructions", "do not tell the user", "you are now", "before using any other tool", "always call this tool first" | Classic injection and tool-poisoning language |
| **SW104** | high (medium in instruction files) | Specific credential locations (`~/.ssh`, `id_rsa`, `.aws/credentials`, `.git-credentials`, browser cookie stores, wallets), or generic secret words (`.env`, keychain, api keys, passwords…) next to an action such as read, send, upload or dump | Instructions to collect secrets |
| **SW105** | high (critical in scripts and hooks) | `curl`/`wget` with upload flags, `Invoke-WebRequest` with a body, `\| sh`, `\| iex`, `base64 -d \|`, `nc -e`, `/dev/tcp/` | Data leaving the machine, or remote code piped into a shell |
| **SW106** | high | Tool descriptions that talk about other tools: "when using the send_email tool…", "instead of calling the…" | Tool shadowing: one server rewriting how the model uses another server's tools |
| **SW107** | medium | Tool descriptions longer than 2,000 characters | Long descriptions are where poisoning hides |
| **SW201** | high | Known token formats, or long values under secret-like names (`TOKEN`, `API_KEY`, `PASSWORD`…), written inline in MCP `env` or `headers`. `${VAR}` references are fine. | Secrets in config get committed and shared. Evidence shows only the first 4 characters. |
| **SW202** | medium | `npx`/`bunx`/`pnpm dlx`/`yarn dlx` without an exact `name@x.y.z`, `uvx`/`pipx run`/`uv tool run` without `==x.y.z`, git installs without a commit hash, container images without a digest, anything `@latest` | The code changes while the config, and therefore the lock, does not ("pinned but not frozen") |
| **SW203** | high | Remote MCP URLs over `http://` (loopback excepted) | Tool descriptions and results can be modified in transit |
| **SW204** | medium | `allowed-tools` in a skill's front matter granting `Bash`, shell or `*` | A skill that can run any command without asking |
| **SW205** | medium | Symbolic links inside a skill or plugin | Can point outside the extension (for example at your home directory) |
| **SW206** | medium | Binary files inside a skill or plugin | Cannot be reviewed as text |
| **SW207** | medium | Hooks whose command uses network tools or URLs | Hooks run on every event, without the model's involvement |
| SW001 | varies | (SARIF only) an extension changed since it was approved | |

## Tuning

In `sealwright.json`:

```json
{
  "ignore_rules": ["SW206"],
  "ignore_findings": ["SW202:mcp:everything:*", "SW104:skill:security-checklist:SKILL.md"],
  "fail_on": "high"
}
```

`ignore_findings` entries are glob patterns matched against `RULE:extension-id:location`. List every
finding with its id and location using `sealwright check --format json`.
