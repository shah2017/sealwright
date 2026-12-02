"""Orchestration: discover, probe, scan, and compare against the lock."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any

from .config import Project
from .lockfile import Change, build_lock, diff, read_lock, verify_signature
from .probe import ProbeError, probe
from .scan import RANK, Finding, scan
from .sources import Extension, discover


@dataclass
class Result:
    extensions: list[Extension]
    findings: list[Finding]
    changes: list[Change]
    warnings: list[str] = field(default_factory=list)
    lock_present: bool = False
    signature: tuple[bool | None, str] = (None, "")
    probed: bool = False

    def failing(self, threshold: str) -> bool:
        """True if anything at or above ``threshold`` needs attention."""
        limit = RANK[threshold]
        if self.signature[0] is False:
            return True
        return any(RANK[f.severity] >= limit for f in self.findings) or any(
            RANK[c.severity] >= limit for c in self.changes
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "extensions": [{"id": e.id, "kind": e.kind, "name": e.name, "source": e.source} for e in self.extensions],
            "findings": [f.to_dict() for f in self.findings],
            "changes": [c.to_dict() for c in self.changes],
            "warnings": self.warnings,
            "lock_present": self.lock_present,
            "signature": {"ok": self.signature[0], "message": self.signature[1]},
            "probed": self.probed,
        }


def _filter(findings: list[Finding], project: Project) -> list[Finding]:
    rules = set(project.config.ignore_rules)
    patterns = project.config.ignore_findings
    out = []
    for f in findings:
        if f.rule in rules:
            continue
        key = f"{f.rule}:{f.extension}:{f.location}"
        if any(fnmatch.fnmatchcase(key, p) for p in patterns):
            continue
        out.append(f)
    return out


def inventory(project: Project, *, do_probe: bool) -> tuple[list[Extension], list[str]]:
    exts, warnings = discover(project.config.sources, project.root)
    if do_probe:
        for ext in exts:
            if ext.kind != "mcp_server":
                continue
            try:
                ext.tools = probe(ext, timeout=project.config.probe_timeout)
            except ProbeError as exc:
                warnings.append(f"probe {ext.id}: {exc}")
    return exts, warnings


def check(project: Project, *, do_probe: bool | None = None) -> Result:
    do_probe = project.config.probe if do_probe is None else do_probe
    exts, warnings = inventory(project, do_probe=do_probe)
    lock = read_lock(project.lock_path)
    findings = _filter(scan(exts), project)
    if lock is None:
        return Result(exts, findings, [], warnings, False, (None, "no lockfile yet"), do_probe)
    _carry_tools(exts, lock, probed=do_probe)
    changes = diff(exts, lock, probed=do_probe)
    sig = verify_signature(lock, project.config.trusted_keys)
    return Result(exts, findings, changes, warnings, True, sig, do_probe)


def _carry_tools(exts: list[Extension], lock: dict[str, Any], *, probed: bool) -> None:
    """Without probing, keep the previously pinned tool surface for unchanged servers."""
    if probed:
        return
    locked = lock.get("extensions", {})
    for ext in exts:
        old = locked.get(ext.id)
        if old and "tools" in old and old.get("content_hash") == ext.content_hash:
            ext.tools = old["tools"]


def make_lock(
    project: Project, exts: list[Extension], *, approve: set[str] | None = None, probed: bool
) -> dict[str, Any]:
    """Build a new lock. With ``approve``, only those ids take their current
    state; everything else keeps its previously approved entry."""
    previous = read_lock(project.lock_path)
    if previous:
        _carry_tools(exts, previous, probed=probed)
    if approve is None or previous is None:
        return build_lock(exts, previous)
    current = {e.id: e for e in exts}
    doc = build_lock([e for e in exts if e.id in approve], previous)
    for ext_id, entry in previous.get("extensions", {}).items():
        if ext_id not in approve and ext_id not in doc["extensions"]:
            doc["extensions"][ext_id] = entry
    for ext_id in approve:
        if ext_id not in current:
            doc["extensions"].pop(ext_id, None)  # approving a removal
    doc["extensions"] = dict(sorted(doc["extensions"].items()))
    return doc
