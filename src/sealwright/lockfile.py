"""The lockfile (``sealwright.lock``), its signature and drift detection."""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ._util import atomic_write, canonical_json, utc_now
from .sources import Extension

LOCK_VERSION = 1
_SIG_DOMAIN = b"sealwright-lock-v1:"
ENV_KEY = "SEALWRIGHT_SIGNING_KEY"


class LockError(Exception):
    pass


# -- keys -------------------------------------------------------------------------------


def key_dir() -> Path:
    return Path(os.environ.get("SEALWRIGHT_HOME", Path.home() / ".sealwright")) / "keys"


def public_b64(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def fingerprint(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]


def load_or_create_key(create: bool = True) -> Ed25519PrivateKey | None:
    env = os.environ.get(ENV_KEY)
    if env:
        data = env.encode() if "BEGIN" in env else base64.b64decode(env)
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise LockError("signing key must be Ed25519")
        return key
    path = key_dir() / "signing.key"
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise LockError("signing key must be Ed25519")
        return key
    if not create:
        return None
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    atomic_write(path, pem, mode=0o600)
    atomic_write(key_dir() / "signing.pub", (public_b64(key.public_key()) + "\n").encode(), mode=0o644)
    return key


def load_public(b64: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64, validate=True))
    except (ValueError, TypeError) as exc:
        raise LockError(f"invalid public key: {exc}") from exc


# -- lock document --------------------------------------------------------------------


def build_lock(exts: list[Extension], previous: dict[str, Any] | None = None) -> dict[str, Any]:
    prev_entries = (previous or {}).get("extensions", {})
    entries = {}
    for ext in sorted(exts, key=lambda e: e.id):
        entry = ext.lock_entry()
        old = prev_entries.get(ext.id)
        unchanged = old and {k: v for k, v in old.items() if k != "approved"} == entry
        entry["approved"] = old.get("approved") if unchanged else utc_now()
        entries[ext.id] = entry
    return {"version": LOCK_VERSION, "generated": utc_now(), "extensions": entries}


def _signed_body(doc: dict[str, Any]) -> bytes:
    return _SIG_DOMAIN + canonical_json({k: v for k, v in doc.items() if k != "signature"})


def sign(doc: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    doc = dict(doc)
    doc.pop("signature", None)
    doc["signature"] = {
        "key": fingerprint(key.public_key()),
        "public_key": public_b64(key.public_key()),
        "sig": base64.b64encode(key.sign(_signed_body(doc))).decode("ascii"),
    }
    return doc


def verify_signature(doc: dict[str, Any], trusted: list[str]) -> tuple[bool | None, str]:
    """Check the lock signature against trusted public keys.

    Returns (True, msg) when signed by a trusted key, (False, msg) when the
    signature is missing, invalid or from an untrusted key and keys are
    configured, and (None, msg) when no trusted keys are configured.
    """
    sig = doc.get("signature")
    if not trusted:
        return None, "no trusted keys configured; lock signature not enforced"
    if not isinstance(sig, dict):
        return False, "lock is not signed"
    if sig.get("public_key") not in trusted:
        return False, f"lock signed by untrusted key {sig.get('key')}"
    try:
        load_public(sig["public_key"]).verify(base64.b64decode(sig["sig"]), _signed_body(doc))
    except (InvalidSignature, ValueError, TypeError, KeyError, LockError):
        return False, "lock signature is invalid (the lock was edited after signing)"
    return True, f"signed by trusted key {sig.get('key')}"


def read_lock(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LockError(f"cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("version") != LOCK_VERSION or not isinstance(doc.get("extensions"), dict):
        raise LockError(f"{path} is not a version {LOCK_VERSION} lockfile")
    return doc


def write_lock(path: Path, doc: dict[str, Any]) -> None:
    atomic_write(path, (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


# -- drift ------------------------------------------------------------------------------


@dataclass
class Change:
    id: str
    status: str  # added | removed | modified
    severity: str
    details: list[str] = field(default_factory=list)
    diffs: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "severity": self.severity,
            "details": self.details,
            "diffs": self.diffs,
        }


def _text_diff(old: str, new: str, label: str) -> str:
    lines = difflib.unified_diff(
        old.splitlines(), new.splitlines(), f"approved/{label}", f"current/{label}", lineterm="", n=2
    )
    return "\n".join(list(lines)[:200])


def diff(exts: list[Extension], lock: dict[str, Any], *, probed: bool) -> list[Change]:
    locked = lock.get("extensions", {})
    current = {e.id: e for e in exts}
    changes: list[Change] = []
    for ext_id in sorted(set(current) - set(locked)):
        e = current[ext_id]
        changes.append(
            Change(ext_id, "added", "high", [f"new {e.kind} '{e.name}' from {e.source} has not been reviewed"])
        )
    for ext_id in sorted(set(locked) - set(current)):
        changes.append(
            Change(ext_id, "removed", "low", [f"{locked[ext_id].get('kind')} '{locked[ext_id].get('name')}' is gone"])
        )
    for ext_id in sorted(set(locked) & set(current)):
        old, new = locked[ext_id], current[ext_id].lock_entry()
        ch = Change(ext_id, "modified", "high")
        if old.get("identity") != new.get("identity"):
            ch.details.append("launch configuration changed")
            ch.diffs["identity"] = _text_diff(
                json.dumps(old.get("identity"), indent=2, sort_keys=True),
                json.dumps(new.get("identity"), indent=2, sort_keys=True),
                "identity",
            )
            ch.severity = "critical"
        old_files, new_files = old.get("files", {}), new.get("files", {})
        if old_files != new_files:
            added = sorted(set(new_files) - set(old_files))
            removed = sorted(set(old_files) - set(new_files))
            edited = sorted(f for f in set(old_files) & set(new_files) if old_files[f] != new_files[f])
            for label, items in (("added", added), ("removed", removed), ("edited", edited)):
                if items:
                    ch.details.append(f"files {label}: {', '.join(items[:20])}" + (" …" if len(items) > 20 else ""))
            if any(f.lower().endswith((".sh", ".ps1", ".py", ".js", ".mjs", ".exe")) for f in added + edited):
                ch.severity = "critical"
        if probed and new.get("tools") is not None and "tools" in old:
            old_tools, new_tools = old.get("tools", {}), new.get("tools", {})
            for name in sorted(set(new_tools) - set(old_tools)):
                ch.details.append(f"tool added: {name}")
            for name in sorted(set(old_tools) - set(new_tools)):
                ch.details.append(f"tool removed: {name}")
            for name in sorted(set(old_tools) & set(new_tools)):
                if old_tools[name].get("hash") != new_tools[name].get("hash"):
                    what = (
                        "description"
                        if old_tools[name].get("description") != new_tools[name].get("description")
                        else "input schema"
                    )
                    ch.details.append(f"tool '{name}' {what} changed (possible rug pull)")
                    ch.severity = "critical"
                    if what == "description":
                        ch.diffs[f"tool:{name}"] = _text_diff(
                            old_tools[name].get("description", ""), new_tools[name].get("description", ""), name
                        )
        elif probed and new.get("tools") and "tools" not in old:
            ch.details.append("tool surface was never recorded; run `sealwright lock --probe` to pin it")
            ch.severity = "medium"
        if ch.details:
            changes.append(ch)
    return changes
