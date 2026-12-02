"""Discovery: turn configured sources into a fingerprinted inventory.

Source kinds
------------
``mcp-config``     A JSON file with an ``mcpServers`` (or ``servers``) map.
                   Every server becomes one ``mcp_server`` extension.
``skills-dir``     A directory whose sub-directories each hold a ``SKILL.md``.
                   Every skill becomes one ``skill`` extension.
``hooks-config``   A JSON settings file with a ``hooks`` map
                   (``{event: [{matcher, hooks: [{command, args}]}]}``).
``plugins-dir``    A directory whose sub-directories are plugins.
``file``           A single file (agent instructions, rules, prompts).

Secrets never enter the inventory: for MCP servers only the *names* of
environment variables and headers are recorded, never their values.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._util import expand, sha256_bytes, sha256_json

SOURCE_KINDS = ("mcp-config", "skills-dir", "hooks-config", "plugins-dir", "file")
MAX_FILES_PER_EXTENSION = 5000
MAX_TEXT_BYTES = 2 * 1024 * 1024
TEXT_SUFFIXES = {
    ".md",
    ".txt",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".sh",
    ".bash",
    ".ps1",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".rb",
    ".go",
    ".rs",
    ".html",
    ".cfg",
    ".ini",
    "",
}


@dataclass
class Extension:
    id: str
    kind: str  # mcp_server | skill | hook | plugin | instructions
    name: str
    source: str
    identity: dict[str, Any]
    content_hash: str
    files: dict[str, str] = field(default_factory=dict)
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Not stored in the lock: material for the scanner.
    texts: dict[str, str] = field(default_factory=dict, repr=False)
    secrets: dict[str, str] = field(default_factory=dict, repr=False)
    notes: list[str] = field(default_factory=list)

    def lock_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "kind": self.kind,
            "name": self.name,
            "source": self.source,
            "identity": self.identity,
            "content_hash": self.content_hash,
        }
        if self.files:
            entry["files"] = self.files
        if self.tools:
            entry["tools"] = self.tools
        return entry


@dataclass
class Source:
    kind: str
    path: str
    optional: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "path": self.path, "optional": self.optional}


DEFAULT_SOURCES = [
    Source("mcp-config", ".mcp.json"),
    Source("mcp-config", ".vscode/mcp.json"),
    Source("mcp-config", ".cursor/mcp.json"),
    Source("file", "AGENTS.md"),
]


class DiscoveryError(Exception):
    pass


def discover(sources: list[Source], base: Path) -> tuple[list[Extension], list[str]]:
    """Return the inventory and a list of warnings (missing sources etc.)."""
    exts: list[Extension] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for src in sources:
        path = expand(src.path, base)
        if not path.exists():
            if not src.optional:
                warnings.append(f"required source missing: {src.path}")
            continue
        try:
            found = _DISPATCH[src.kind](path, src.path)
        except DiscoveryError as exc:
            warnings.append(str(exc))
            continue
        for ext in found:
            if ext.id in seen:
                warnings.append(f"duplicate extension id {ext.id} (from {src.path}); keeping the first")
                continue
            seen.add(ext.id)
            exts.append(ext)
    return exts, warnings


# -- mcp-config ------------------------------------------------------------------


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise DiscoveryError(f"cannot parse {path}: {exc}") from exc


def _mcp_config(path: Path, label: str) -> list[Extension]:
    data = _load_json(path)
    if not isinstance(data, dict):
        raise DiscoveryError(f"{label}: expected a JSON object")
    servers = data.get("mcpServers", data.get("servers", {}))
    if not isinstance(servers, dict):
        raise DiscoveryError(f"{label}: 'mcpServers' must be an object")
    out = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        identity = {
            "type": str(cfg.get("type") or ("http" if cfg.get("url") else "stdio")),
            "command": cfg.get("command"),
            "args": [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else [],
            "url": cfg.get("url"),
            "cwd": cfg.get("cwd"),
            "env_keys": sorted(str(k) for k in env),
            "header_keys": sorted(str(k) for k in headers),
        }
        identity = {k: v for k, v in identity.items() if v not in (None, [], "")}
        ext = Extension(
            id=f"mcp:{name}",
            kind="mcp_server",
            name=str(name),
            source=label,
            identity=identity,
            content_hash=sha256_json(identity),
        )
        ext.secrets = {f"env.{k}": str(v) for k, v in env.items()}
        ext.secrets.update({f"header.{k}": str(v) for k, v in headers.items()})
        ext.texts[f"{label}#{name}"] = " ".join([str(cfg.get("command") or ""), *identity.get("args", [])])
        # Local server code referenced by path is hashed so edits are caught.
        for arg in [identity.get("command"), *identity.get("args", [])]:
            if isinstance(arg, str) and _looks_like_local_script(arg):
                p = expand(arg, path.parent)
                if p.is_file():
                    ext.files[arg] = _file_hash(p)
        if ext.files:
            ext.content_hash = sha256_json({"identity": identity, "files": ext.files})
        out.append(ext)
    return out


def _looks_like_local_script(arg: str) -> bool:
    return arg.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".ps1")) and "://" not in arg


# -- trees (skills, plugins) -------------------------------------------------------


def _file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _hash_tree(root: Path, ext: Extension) -> None:
    files: dict[str, str] = {}
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__", "node_modules"))
        for d in list(dirnames):
            if (Path(dirpath) / d).is_symlink():
                ext.notes.append(f"symlink:{(Path(dirpath) / d).relative_to(root).as_posix()}")
                dirnames.remove(d)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if p.is_symlink():
                ext.notes.append(f"symlink:{rel}")
                files[rel] = "symlink:" + sha256_bytes(os.readlink(p).encode("utf-8", "replace"))
                continue
            count += 1
            if count > MAX_FILES_PER_EXTENSION:
                ext.notes.append("too-many-files")
                break
            files[rel] = _file_hash(p)
            if p.suffix.lower() in TEXT_SUFFIXES and p.stat().st_size <= MAX_TEXT_BYTES:
                try:
                    ext.texts[rel] = p.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    ext.notes.append(f"binary:{rel}")
            elif p.stat().st_size > 0 and p.suffix.lower() in (".exe", ".dll", ".so", ".dylib", ".bin", ""):
                ext.notes.append(f"binary:{rel}")
    ext.files = files
    ext.content_hash = sha256_json(files)


def _skills_dir(path: Path, label: str) -> list[Extension]:
    if not path.is_dir():
        raise DiscoveryError(f"{label}: not a directory")
    out = []
    for child in sorted(p for p in path.iterdir() if p.is_dir()):
        if not (child / "SKILL.md").exists():
            continue
        ext = Extension(
            id=f"skill:{child.name}",
            kind="skill",
            name=child.name,
            source=f"{label}/{child.name}",
            identity={"dir": child.name},
            content_hash="",
        )
        if child.is_symlink():
            ext.notes.append("symlink:.")
        _hash_tree(child, ext)
        out.append(ext)
    return out


def _plugins_dir(path: Path, label: str) -> list[Extension]:
    if not path.is_dir():
        raise DiscoveryError(f"{label}: not a directory")
    out = []
    for child in sorted(p for p in path.iterdir() if p.is_dir() and not p.name.startswith(".")):
        ext = Extension(
            id=f"plugin:{child.name}",
            kind="plugin",
            name=child.name,
            source=f"{label}/{child.name}",
            identity={"dir": child.name},
            content_hash="",
        )
        _hash_tree(child, ext)
        out.append(ext)
    return out


# -- hooks ------------------------------------------------------------------------------


def _hooks_config(path: Path, label: str) -> list[Extension]:
    data = _load_json(path)
    hooks = data.get("hooks") if isinstance(data, dict) else None
    if hooks is None:
        return []
    if not isinstance(hooks, dict):
        raise DiscoveryError(f"{label}: 'hooks' must be an object")
    out = []
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for gi, group in enumerate(groups):
            if not isinstance(group, dict):
                continue
            matcher = str(group.get("matcher", "*"))
            for hi, hook in enumerate(group.get("hooks", []) or []):
                if not isinstance(hook, dict):
                    continue
                identity = {
                    "event": str(event),
                    "matcher": matcher,
                    "type": hook.get("type", "command"),
                    "command": hook.get("command"),
                    "args": hook.get("args"),
                    "url": hook.get("url"),
                    "prompt": hook.get("prompt"),
                }
                identity = {k: v for k, v in identity.items() if v is not None}
                ext = Extension(
                    id=f"hook:{event}:{gi}:{hi}",
                    kind="hook",
                    name=f"{event}[{matcher}]",
                    source=label,
                    identity=identity,
                    content_hash=sha256_json(identity),
                )
                text = " ".join(str(x) for x in [hook.get("command") or "", *(hook.get("args") or [])])
                ext.texts[f"{label}#{event}"] = text + " " + str(hook.get("prompt") or "")
                out.append(ext)
    return out


# -- single files ---------------------------------------------------------------------------


def _file(path: Path, label: str) -> list[Extension]:
    if not path.is_file():
        raise DiscoveryError(f"{label}: not a file")
    digest = _file_hash(path)
    ext = Extension(
        id=f"file:{label}",
        kind="instructions",
        name=path.name,
        source=label,
        identity={"path": label},
        content_hash=digest,
        files={path.name: digest},
    )
    if path.stat().st_size <= MAX_TEXT_BYTES:
        try:
            ext.texts[label] = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            ext.notes.append(f"binary:{label}")
    return [ext]


_DISPATCH = {
    "mcp-config": _mcp_config,
    "skills-dir": _skills_dir,
    "hooks-config": _hooks_config,
    "plugins-dir": _plugins_dir,
    "file": _file,
}
