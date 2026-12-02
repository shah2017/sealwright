# Session-start hook

Coding agents that support command hooks can run `sealwright hook` when a session starts. It runs
`check` (without probing, so it is fast) and, if anything needs attention, prints:

```json
{"systemMessage": "Sealwright: 2 extension(s) changed since approval: skill:pdf-tools, mcp:github. Run `sealwright check -v` to review."}
```

Agents that support `systemMessage` show this to the user before work begins. The hook **never
blocks** and always exits 0: a broken checker must not stop anyone working.

## Setup

```bash
sealwright hook --print-config
```

```json
{
  "hooks": {
    "SessionStart": [
      {"hooks": [{"type": "command", "command": "sealwright hook", "timeout": 60}]}
    ]
  }
}
```

Merge it into your agent's hooks settings. By default the hook finds `sealwright.json` by walking up
from the session's working directory, and it is silent in projects that do not use Sealwright. To
watch a fixed user-level project instead, use `sealwright --project ~/.sealwright/global hook`.
