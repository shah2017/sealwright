"""Output formats: human text, JSON and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json

from ._util import safe_term
from ._version import __version__
from .engine import Result
from .scan import RANK, RULES

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def text(result: Result, *, verbose: bool = False) -> str:
    lines = []
    kinds: dict[str, int] = {}
    for e in result.extensions:
        kinds[e.kind] = kinds.get(e.kind, 0) + 1
    summary = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) or "nothing"
    lines.append(f"inventory: {summary}" + (" (tool surfaces probed)" if result.probed else ""))
    if not result.lock_present:
        lines.append("lock: none yet - review the findings below, then run `sealwright lock`")
    else:
        ok, msg = result.signature
        lines.append(f"lock: {'drift detected' if result.changes else 'matches'} - {msg}")
    for w in result.warnings:
        lines.append(f"warning: {safe_term(w)}")
    if result.changes:
        lines.append("")
        lines.append("CHANGES SINCE APPROVAL")
        for c in sorted(result.changes, key=lambda c: -RANK[c.severity]):
            lines.append(f"  [{c.severity.upper()}] {c.status} {safe_term(c.id)}")
            for d in c.details:
                lines.append(f"      - {safe_term(d)}")
            if verbose:
                for label, body in c.diffs.items():
                    lines.append(f"      diff {label}:")
                    lines.extend("        " + safe_term(x, 400) for x in body.splitlines())
    if result.findings:
        lines.append("")
        lines.append("FINDINGS")
        for f in sorted(result.findings, key=lambda f: (-RANK[f.severity], f.extension)):
            lines.append(f"  [{f.severity.upper()}] {f.rule} {safe_term(f.extension)} @ {safe_term(f.location)}")
            lines.append(f"      {f.message}")
            if f.evidence:
                lines.append(f"      evidence: {safe_term(f.evidence, 200)}")
    if not result.changes and not result.findings:
        lines.append("no changes and no findings")
    return "\n".join(lines)


def to_json(result: Result) -> str:
    return json.dumps({"tool": "sealwright", "version": __version__, **result.to_dict()}, indent=2, ensure_ascii=False)


def sarif(result: Result) -> str:
    rules = [
        {
            "id": rid,
            "shortDescription": {"text": desc},
            "helpUri": "https://github.com/shah2017/sealwright/blob/main/docs/rules.md",
        }
        for rid, desc in RULES.items()
    ]
    rules.append({"id": "SW001", "shortDescription": {"text": "Extension changed since it was approved"}})
    results = []
    for f in result.findings:
        results.append(
            {
                "ruleId": f.rule,
                "level": _SARIF_LEVEL[f.severity],
                "message": {
                    "text": f"{f.message} [{f.extension} @ {f.location}]"
                    + (f" evidence: {f.evidence}" if f.evidence else "")
                },
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": _uri(result, f.extension, f.location)}}}
                ],
                "properties": {"severity": f.severity, "extension": f.extension},
            }
        )
    for c in result.changes:
        results.append(
            {
                "ruleId": "SW001",
                "level": _SARIF_LEVEL[c.severity],
                "message": {"text": f"{c.status} {c.id}: " + "; ".join(c.details)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "sealwright.lock"}}}],
                "properties": {"severity": c.severity},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sealwright",
                        "version": __version__,
                        "informationUri": "https://github.com/shah2017/sealwright",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _uri(result: Result, ext_id: str, location: str) -> str:
    ext = next((e for e in result.extensions if e.id == ext_id), None)
    if ext is None:
        return "sealwright.json"
    base = ext.source.split("#", 1)[0]
    if ext.kind in ("skill", "plugin") and not location.startswith(("tool:", "env.", "header.")):
        return f"{base}/{location}"
    return base
