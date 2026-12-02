"""Project configuration (``sealwright.json``)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._util import atomic_write
from .scan import SEVERITIES
from .sources import DEFAULT_SOURCES, SOURCE_KINDS, Source

CONFIG_NAME = "sealwright.json"
LOCK_NAME = "sealwright.lock"


class ConfigError(Exception):
    pass


@dataclass
class Config:
    sources: list[Source] = field(default_factory=lambda: list(DEFAULT_SOURCES))
    trusted_keys: list[str] = field(default_factory=list)
    fail_on: str = "high"
    ignore_rules: list[str] = field(default_factory=list)
    ignore_findings: list[str] = field(default_factory=list)
    probe: bool = False
    probe_timeout: float = 20.0

    def validate(self) -> None:
        if self.fail_on not in SEVERITIES:
            raise ConfigError(f"fail_on must be one of {SEVERITIES}")
        for s in self.sources:
            if s.kind not in SOURCE_KINDS:
                raise ConfigError(f"unknown source kind {s.kind!r}; choose from {SOURCE_KINDS}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "sources": [s.to_dict() for s in self.sources],
            "trusted_keys": self.trusted_keys,
            "fail_on": self.fail_on,
            "ignore_rules": self.ignore_rules,
            "ignore_findings": self.ignore_findings,
            "probe": self.probe,
            "probe_timeout": self.probe_timeout,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Config:
        try:
            cfg = cls(
                sources=[
                    Source(str(s["kind"]), str(s["path"]), bool(s.get("optional", True))) for s in d.get("sources", [])
                ],
                trusted_keys=[str(k) for k in d.get("trusted_keys", [])],
                fail_on=str(d.get("fail_on", "high")),
                ignore_rules=[str(r) for r in d.get("ignore_rules", [])],
                ignore_findings=[str(r) for r in d.get("ignore_findings", [])],
                probe=bool(d.get("probe", False)),
                probe_timeout=float(d.get("probe_timeout", 20.0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(f"invalid {CONFIG_NAME}: {exc}") from exc
        cfg.validate()
        return cfg


@dataclass
class Project:
    root: Path
    config: Config

    @property
    def config_path(self) -> Path:
        return self.root / CONFIG_NAME

    @property
    def lock_path(self) -> Path:
        return self.root / LOCK_NAME

    @classmethod
    def find(cls, start: Path) -> Project:
        """Walk up from ``start`` to the nearest ``sealwright.json``."""
        start = start.resolve()
        for d in (start, *start.parents):
            if (d / CONFIG_NAME).exists():
                return cls.load(d)
        raise ConfigError(f"no {CONFIG_NAME} found in {start} or its parents; run `sealwright init`")

    @classmethod
    def load(cls, root: Path) -> Project:
        try:
            data = json.loads((root / CONFIG_NAME).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read {root / CONFIG_NAME}: {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigError(f"{CONFIG_NAME} must be a JSON object")
        return cls(root.resolve(), Config.from_dict(data))

    def save(self) -> None:
        self.config.validate()
        atomic_write(self.config_path, (json.dumps(self.config.to_dict(), indent=2) + "\n").encode("utf-8"))
