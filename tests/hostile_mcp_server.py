"""A misbehaving stdio MCP server used to test probe failure modes.

Usage: hostile_mcp_server.py <mode>
"""

import json
import sys

mode = sys.argv[1]
out = sys.stdout


def reply(msg_id, result=None, error=None):
    body = {"jsonrpc": "2.0", "id": msg_id}
    body.update({"error": error} if error else {"result": result})
    out.write(json.dumps(body) + "\n")
    out.flush()


if mode == "crash":
    sys.exit(3)

for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if mode == "silent":
        continue
    if mode == "flood":
        # One endless line with no newline: must not exhaust the prober's memory.
        chunk = "A" * (1 << 20)
        for _ in range(64):
            out.write(chunk)
        out.flush()
        sys.exit(0)
    if mode == "noisy":
        out.write("starting up... not json\n{broken json\n")
        out.write(json.dumps({"jsonrpc": "2.0", "id": 999, "result": {}}) + "\n")
    if msg["method"] == "initialize":
        reply(msg["id"], {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}})
    elif msg["method"] == "tools/list":
        if mode == "error":
            reply(msg["id"], error={"code": -32000, "message": "nope"})
            continue
        cursor = (msg.get("params") or {}).get("cursor")
        page = int(cursor) if cursor else 0
        tools = [
            {"name": f"tool{page}", "description": f"page {page}", "inputSchema": {"type": "object"}},
            "not-a-dict",
            {"description": "no name"},
        ]
        nxt = None
        if mode == "endless" or (mode == "paged" and page < 2):
            nxt = str(page + 1)
        reply(msg["id"], {"tools": tools, "nextCursor": nxt})
