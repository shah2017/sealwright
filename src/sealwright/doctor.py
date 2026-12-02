"""``sealwright doctor``: de-identified diagnostics to paste into an issue.

Reports versions, configuration shape, source health, lock and signature
status, and counts of extensions and findings. It never prints extension
contents, evidence, secrets or keys, and it never probes servers.
"""

from __future__ import annotations

import getpass
import json
import os
import platform
import re
from importlib import metadata
from pathlib import Path
from typing import Any

from ._util import expand
from ._version import __version__
from .config import ConfigError, Project
from .lockfile import ENV_KEY, LockError, key_dir, read_lock, verify_signature

_SECRETS = re.compile(
    r"(\b(?:AKIA|ASIA)[A-Z2-7]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b"
    r"|\bsk-[A-Za-z0-9_\-]{32,}\b|\bxox[abposr]-[A-Za-z0-9-]{10,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/-]{20,})"
)


def scrub(text: str) -> str:
    home = str(Path.home())
    for v in sorted({home, home.replace("\\", "/"), home.replace("/", "\\")}, key=len, reverse=True):
        if v and len(v) > 3:
            text = text.replace(v, "~")
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001
        user = ""
    if user and len(user) > 2:
        text = re.sub(re.escape(user), "<user>", text, flags=re.IGNORECASE)
    return _SECRETS.sub("[REDACTED]", text)


def _version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"


def collect(project_dir: str | None) -> dict[str, Any]:
    info: dict[str, Any] = {
        "tool": "sealwright",
        "version": __version__,
        "python": f"{platform.python_version()} ({platform.python_implementation()})",
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "dependencies": {"cryptography": _version("cryptography")},
        "environment": {n: "set" for n in ("SEALWRIGHT_HOME", ENV_KEY) if os.environ.get(n)},
        "signing_key": "from environment"
        if os.environ.get(ENV_KEY)
        else ("present" if (key_dir() / "signing.key").exists() else "missing"),
    }
    try:
        project = Project.load(Path(project_dir)) if project_dir else Project.find(Path.cwd())
    except ConfigError as exc:
        info["project"] = {"status": f"not found: {exc}"}
        return info
    cfg = project.config
    proj: dict[str, Any] = {
        "status": "ok",
        "root": str(project.root),
        "fail_on": cfg.fail_on,
        "probe": cfg.probe,
        "trusted_keys": len(cfg.trusted_keys),
        "ignore_rules": ", ".join(cfg.ignore_rules) or "none",
        "ignore_findings": len(cfg.ignore_findings),
        "sources": {},
    }
    for i, s in enumerate(cfg.sources, 1):
        exists = expand(s.path, project.root).exists()
        proj["sources"][f"{i}. {s.kind}"] = (
            f"{s.path} ({'found' if exists else 'missing'}{'' if s.optional else ', required'})"
        )
    try:
        lock = read_lock(project.lock_path)
    except LockError as exc:
        proj["lock"] = f"unreadable: {exc}"
        lock = None
    if lock is None and "lock" not in proj:
        proj["lock"] = "none"
    elif lock is not None:
        kinds: dict[str, int] = {}
        for entry in lock["extensions"].values():
            kinds[entry.get("kind", "?")] = kinds.get(entry.get("kind", "?"), 0) + 1
        with_tools = sum(1 for e in lock["extensions"].values() if "tools" in e)
        proj["lock"] = {
            "extensions": kinds or "none",
            "with_pinned_tools": with_tools,
            "signature": verify_signature(lock, cfg.trusted_keys)[1],
        }
    try:
        from .engine import check

        result = check(project, do_probe=False)
        kinds = {}
        for e in result.extensions:
            kinds[e.kind] = kinds.get(e.kind, 0) + 1
        sev: dict[str, int] = {}
        for f in result.findings:
            sev[f.severity] = sev.get(f.severity, 0) + 1
        rules = sorted({f.rule for f in result.findings})
        proj["inventory"] = kinds or "none"
        proj["findings"] = {**sev, "rules": ", ".join(rules)} if sev else "none"
        proj["changes_since_lock"] = len(result.changes) if result.lock_present else "no lock"
        proj["warnings"] = len(result.warnings)
    except Exception as exc:  # noqa: BLE001 - doctor must report, not crash
        proj["check"] = f"failed: {type(exc).__name__}: {exc}"
    info["project"] = proj
    return info


def render(info: dict[str, Any]) -> str:
    lines = [f"### {info['tool']} doctor", "", "```"]

    def walk(obj: dict, indent: int = 0) -> None:
        for k, v in obj.items():
            if isinstance(v, dict):
                lines.append(f"{'  ' * indent}{k}:" if v else f"{'  ' * indent}{k}: none")
                walk(v, indent + 1)
            else:
                lines.append(f"{'  ' * indent}{k}: {v}")

    walk({k: v for k, v in info.items() if k != "tool"})
    lines += ["```", "", "_Paths, user name and secrets are removed automatically. Review before posting._"]
    return scrub("\n".join(lines))


def run(project_dir: str | None, as_json: bool) -> int:
    info = collect(project_dir)
    print(scrub(json.dumps(info, indent=2, default=str)) if as_json else render(info))
    return 0
