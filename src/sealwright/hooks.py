"""Session-start hook for coding agents.

Runs ``check`` when an agent session starts and, if anything changed since
approval or a serious finding exists, prints ``{"systemMessage": ...}`` so the
user sees it before the agent loads the changed extension's instructions.
It always exits 0: a broken checker must never stop someone working.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .config import ConfigError, Project
from .engine import check
from .scan import RANK

MAX_EVENT_BYTES = 1024 * 1024


def run_hook(project_dir: str | None, stdin=None) -> int:
    stdin = stdin or sys.stdin
    try:
        raw = stdin.read(MAX_EVENT_BYTES)
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            event = {}
        if project_dir:
            project = Project.load(Path(project_dir))
        else:
            try:
                project = Project.find(Path(str(event.get("cwd") or ".")))
            except ConfigError:
                return 0  # project does not use sealwright
        result = check(project, do_probe=False)
        threshold = RANK[project.config.fail_on]
        changes = [c for c in result.changes if RANK[c.severity] >= RANK["medium"]]
        findings = [f for f in result.findings if RANK[f.severity] >= threshold]
        parts = []
        if not result.lock_present:
            parts.append("no sealwright.lock yet: installed agent extensions have not been reviewed")
        if result.signature[0] is False:
            parts.append(f"lockfile signature problem: {result.signature[1]}")
        if changes:
            names = ", ".join(c.id for c in changes[:5]) + (" …" if len(changes) > 5 else "")
            parts.append(f"{len(changes)} extension(s) changed since approval: {names}")
        if findings:
            parts.append(f"{len(findings)} finding(s) at or above '{project.config.fail_on}'")
        if parts:
            msg = "Sealwright: " + "; ".join(parts) + ". Run `sealwright check -v` to review."
            print(json.dumps({"systemMessage": msg}))
    except Exception as exc:  # noqa: BLE001
        print(f"sealwright hook error: {type(exc).__name__}: {exc}", file=sys.stderr)
    return 0


def hook_config(project_dir: str | None = None) -> dict[str, Any]:
    cmd = "sealwright" + (f' --project "{Path(project_dir).resolve()}"' if project_dir else "") + " hook"
    return {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": cmd, "timeout": 60}]}]}}
