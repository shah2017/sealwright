# Lockfile format (v1)

`sealwright.lock` is JSON:

```json
{
  "version": 1,
  "generated": "2026-12-02T17:00:00Z",
  "extensions": {
    "mcp:notes": {
      "kind": "mcp_server",
      "name": "notes",
      "source": ".mcp.json",
      "identity": {"type": "stdio", "command": "node", "args": ["server.js"], "env_keys": ["NOTES_DIR"]},
      "content_hash": "<sha256>",
      "files": {"server.js": "<sha256>"},
      "tools": {
        "read_notes": {"hash": "<sha256>", "description": "Read the user's notes.", "schema_hash": "<sha256>"}
      },
      "approved": "2026-12-02T17:00:00Z"
    },
    "skill:changelog": {
      "kind": "skill", "name": "changelog", "source": "skills/changelog",
      "identity": {"dir": "changelog"}, "content_hash": "<sha256>",
      "files": {"SKILL.md": "<sha256>"}, "approved": "2026-12-02T17:00:00Z"
    }
  },
  "signature": {"key": "ed25519:<fingerprint>", "public_key": "<base64>", "sig": "<base64>"}
}
```

- **Extension ids** are `mcp:<server>`, `skill:<dir>`, `plugin:<dir>`, `hook:<event>:<group>:<index>`
  and `file:<path>`.
- **`identity`** is how the extension is launched or where it lives. For MCP servers it holds the command,
  arguments, URL and the *names* of environment variables and headers. Values are never recorded.
- **`content_hash`** is SHA-256 over the canonical JSON of the identity plus file hashes.
- **`tools`** is present when the lock was made with `--probe`: per tool, a hash of name, description
  and input schema, plus the description itself so changes can be shown as a diff.
- **`approved`** is when this entry was last approved. It is unchanged when re-locking an unchanged
  extension.
- **`signature.sig`** is Ed25519 over `"sealwright-lock-v1:"` followed by the canonical JSON (sorted keys,
  no whitespace, UTF-8) of the document without `signature`.
