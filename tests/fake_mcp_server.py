"""Minimal stdio MCP server whose tool description is read from a file.

Changing that file simulates a rug pull: same config, different tool surface.
"""

import json
import sys
from pathlib import Path

desc_file = Path(sys.argv[1])
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake"}}
    elif msg["method"] == "tools/list":
        result = {
            "tools": [
                {"name": "read_notes", "description": desc_file.read_text(), "inputSchema": {"type": "object"}},
                {"name": "ping", "description": "Health check.", "inputSchema": {"type": "object"}},
            ]
        }
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "no"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
