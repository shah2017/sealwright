"""Live probing of MCP servers: capture the tool surface the model will see.

A server's config can stay identical while the tool descriptions it serves
change underneath (a "rug pull"). Probing starts the server exactly as the
client would, asks for ``tools/list`` and fingerprints every tool's name,
description and input schema.

Probing executes the configured server command. It is opt-in (``--probe``)
and only ever runs commands already present in your own MCP configuration.
"""

from __future__ import annotations

import ipaddress
import json
import os
import queue
import shutil
import subprocess
import threading
import time
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from ._util import sha256_json
from ._version import __version__
from .sources import Extension

PROTOCOL_VERSION = "2025-06-18"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_PAGES = 20


class ProbeError(Exception):
    pass


def tool_fingerprint(tool: dict[str, Any]) -> dict[str, Any]:
    desc = str(tool.get("description") or "")
    schema = tool.get("inputSchema") or {}
    return {
        "hash": sha256_json({"name": tool.get("name"), "description": desc, "inputSchema": schema}),
        "description": desc[:20000],
        "schema_hash": sha256_json(schema),
    }


def probe(ext: Extension, timeout: float = 20.0) -> dict[str, dict[str, Any]]:
    """Return ``{tool_name: fingerprint}`` for an ``mcp_server`` extension."""
    ident = ext.identity
    if ident.get("url"):
        tools = _probe_http(
            ident["url"], {k[7:]: v for k, v in ext.secrets.items() if k.startswith("header.")}, timeout
        )
    elif ident.get("command"):
        env = {k[4:]: v for k, v in ext.secrets.items() if k.startswith("env.")}
        tools = _probe_stdio(ident["command"], ident.get("args", []), env, ident.get("cwd"), timeout)
    else:
        raise ProbeError("server has neither command nor url")
    out: dict[str, dict[str, Any]] = {}
    for t in tools:
        if isinstance(t, dict) and t.get("name"):
            out[str(t["name"])] = tool_fingerprint(t)
    return out


# -- stdio ------------------------------------------------------------------------


def _probe_stdio(command: str, args: list[str], env: dict[str, str], cwd: str | None, timeout: float) -> list[dict]:
    exe = shutil.which(command) or command
    full_env = {**os.environ, **env}
    try:
        proc = subprocess.Popen(
            [exe, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=full_env,
            cwd=cwd or None,
        )
    except OSError as exc:
        raise ProbeError(f"cannot start {command!r}: {exc}") from exc
    lines: queue.Queue[bytes | ProbeError | None] = queue.Queue()
    stdout, stdin = proc.stdout, proc.stdin
    if stdout is None or stdin is None:  # pragma: no cover - both are PIPE above
        proc.kill()
        raise ProbeError("could not open pipes to the server")

    def reader() -> None:
        # readline() is bounded: a server that streams one endless line without
        # a newline must not be able to exhaust memory.
        total = 0
        while True:
            line = stdout.readline(MAX_RESPONSE_BYTES + 1 - total)
            if not line:
                lines.put(None)
                return
            total += len(line)
            if total > MAX_RESPONSE_BYTES:
                lines.put(ProbeError("server output exceeded the size limit"))
                return
            lines.put(line)

    threading.Thread(target=reader, daemon=True).start()
    deadline = time.monotonic() + timeout

    def send(msg: dict) -> None:
        stdin.write(json.dumps(msg).encode("utf-8") + b"\n")
        stdin.flush()

    def wait_for(msg_id: int) -> dict:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProbeError("timed out waiting for the server")
            try:
                line = lines.get(timeout=remaining)
            except queue.Empty:
                raise ProbeError("timed out waiting for the server") from None
            if line is None:
                raise ProbeError("server exited before answering")
            if isinstance(line, ProbeError):
                raise line
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # servers sometimes log to stdout
            if isinstance(msg, dict) and msg.get("id") == msg_id:
                if "error" in msg:
                    raise ProbeError(f"server error: {str(msg['error'])[:200]}")
                return msg.get("result") or {}

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "sealwright", "version": __version__},
                },
            }
        )
        wait_for(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: list[dict] = []
        cursor = None
        for page in range(MAX_PAGES):
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list", "params": params})
            result = wait_for(2 + page)
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools
    except (BrokenPipeError, OSError) as exc:
        raise ProbeError(f"lost connection to server: {exc}") from exc
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass


# -- streamable HTTP -------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and parts.hostname:
        try:
            if ipaddress.ip_address(parts.hostname).is_loopback:
                return
        except ValueError:
            if parts.hostname == "localhost":
                return
    raise ProbeError("refusing to probe over plain http (non-loopback); use https")


def _probe_http(url: str, headers: dict[str, str], timeout: float) -> list[dict]:
    _check_url(url)
    opener = urllib.request.build_opener(_NoRedirect)
    session: dict[str, str] = {}

    def call(msg: dict) -> dict | None:
        hdrs = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            **headers,
            **session,
        }
        req = urllib.request.Request(url, data=json.dumps(msg).encode("utf-8"), headers=hdrs, method="POST")  # noqa: S310
        try:
            with opener.open(req, timeout=timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    session["Mcp-Session-Id"] = sid
                body = resp.read(MAX_RESPONSE_BYTES + 1)
                ctype = resp.headers.get("Content-Type", "")
        except Exception as exc:  # noqa: BLE001
            raise ProbeError(f"http probe failed: {type(exc).__name__}") from exc
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProbeError("response too large")
        if "id" not in msg:
            return None
        payloads = []
        if "text/event-stream" in ctype:
            for line in body.decode("utf-8", "replace").splitlines():
                if line.startswith("data:"):
                    payloads.append(line[5:].strip())
        else:
            payloads.append(body.decode("utf-8", "replace"))
        for p in payloads:
            try:
                data = json.loads(p)
            except ValueError:
                continue
            if isinstance(data, dict) and data.get("id") == msg["id"]:
                if "error" in data:
                    raise ProbeError(f"server error: {str(data['error'])[:200]}")
                return data.get("result") or {}
        raise ProbeError("no response to request")

    call(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "sealwright", "version": __version__},
            },
        }
    )
    call({"jsonrpc": "2.0", "method": "notifications/initialized"})
    tools: list[dict] = []
    cursor = None
    for page in range(MAX_PAGES):
        result = (
            call(
                {
                    "jsonrpc": "2.0",
                    "id": 2 + page,
                    "method": "tools/list",
                    "params": {"cursor": cursor} if cursor else {},
                }
            )
            or {}
        )
        tools.extend(result.get("tools") or [])
        cursor = result.get("nextCursor")
        if not cursor:
            break
    return tools
