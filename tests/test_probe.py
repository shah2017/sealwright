"""Probe behaviour against misbehaving or hostile MCP servers."""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from sealwright import probe as probe_mod
from sealwright.probe import MAX_PAGES, ProbeError, _check_url, probe
from sealwright.sources import Extension

HOSTILE = str(Path(__file__).with_name("hostile_mcp_server.py"))


def stdio_ext(mode: str) -> Extension:
    return Extension(
        id="mcp:test",
        kind="mcp_server",
        name="test",
        source="test",
        identity={"command": sys.executable, "args": [HOSTILE, mode]},
        content_hash="x",
    )


def test_paginated_tools_are_collected_and_junk_entries_skipped():
    tools = probe(stdio_ext("paged"))
    assert sorted(tools) == ["tool0", "tool1", "tool2"]


def test_endless_pagination_is_capped():
    assert len(probe(stdio_ext("endless"))) == MAX_PAGES


def test_stdout_noise_and_foreign_ids_are_ignored():
    assert "tool0" in probe(stdio_ext("noisy"))


def test_flooding_server_is_cut_off(monkeypatch):
    monkeypatch.setattr(probe_mod, "MAX_RESPONSE_BYTES", 2 * 1024 * 1024)
    with pytest.raises(ProbeError, match="size limit"):
        probe(stdio_ext("flood"))


def test_silent_server_times_out_promptly():
    start = time.monotonic()
    with pytest.raises(ProbeError, match="timed out"):
        probe(stdio_ext("silent"), timeout=1.0)
    assert time.monotonic() - start < 8


def test_crashing_server():
    with pytest.raises(ProbeError, match="exited|lost connection"):
        probe(stdio_ext("crash"))


def test_server_error_is_reported():
    with pytest.raises(ProbeError, match="server error"):
        probe(stdio_ext("error"))


def test_missing_command():
    ext = stdio_ext("paged")
    ext.identity = {"command": "definitely-not-a-real-binary-sw", "args": []}
    with pytest.raises(ProbeError, match="cannot start"):
        probe(ext)


def test_neither_command_nor_url():
    ext = stdio_ext("paged")
    ext.identity = {}
    with pytest.raises(ProbeError):
        probe(ext)


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://mcp.example.com/mcp", True),
        ("http://127.0.0.1:8080/mcp", True),
        ("http://localhost:8080/mcp", True),
        ("http://[::1]:8080/mcp", True),
        ("http://mcp.example.com/mcp", False),
        ("http://10.0.0.5/mcp", False),
        ("file:///etc/passwd", False),
        ("ftp://example.com/x", False),
        ("https:///nohost", False),
    ],
)
def test_http_probe_url_policy(url, ok):
    if ok:
        _check_url(url)
    else:
        with pytest.raises(ProbeError):
            _check_url(url)


# -- streamable HTTP against a real local server -------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    mode = "json"

    def log_message(self, *args):
        pass

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        mode = type(self).mode
        if mode == "redirect":
            self.send_response(307)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()
            return
        if "id" not in msg:
            self.send_response(202)
            self.end_headers()
            return
        if msg["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}}
        else:
            assert self.headers.get("Mcp-Session-Id") == "s-1"
            assert self.headers.get("Authorization") == "Bearer t"
            result = {"tools": [{"name": "remote", "description": "d", "inputSchema": {}}]}
        body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result})
        if mode == "huge":
            body = " " * (3 * 1024 * 1024) + body
        if mode == "sse":
            payload, ctype = f"event: message\ndata: {body}\n\n".encode(), "text/event-stream"
        else:
            payload, ctype = body.encode(), "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Mcp-Session-Id", "s-1")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def http_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()
    _Handler.mode = "json"


def http_ext(srv) -> Extension:
    ext = stdio_ext("paged")
    ext.identity = {"url": f"http://127.0.0.1:{srv.server_address[1]}/mcp"}
    ext.secrets = {"header.Authorization": "Bearer t"}
    return ext


@pytest.mark.parametrize("mode", ["json", "sse"])
def test_http_probe_json_and_sse(http_server, mode):
    _Handler.mode = mode
    assert list(probe(http_ext(http_server))) == ["remote"]


def test_http_probe_does_not_follow_redirects(http_server):
    _Handler.mode = "redirect"
    with pytest.raises(ProbeError, match="http probe failed"):
        probe(http_ext(http_server))


def test_http_probe_caps_response_size(http_server, monkeypatch):
    monkeypatch.setattr(probe_mod, "MAX_RESPONSE_BYTES", 1024 * 1024)
    _Handler.mode = "huge"
    with pytest.raises(ProbeError, match="too large"):
        probe(http_ext(http_server))


def test_http_probe_connection_refused():
    ext = stdio_ext("paged")
    ext.identity = {"url": "http://127.0.0.1:1/mcp"}
    with pytest.raises(ProbeError, match="http probe failed"):
        probe(ext, timeout=3)
