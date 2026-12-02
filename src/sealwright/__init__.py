"""Sealwright: lock, verify and scan the extensions AI agents load."""

from ._version import __version__
from .config import Config, ConfigError, Project
from .engine import Result, check
from .scan import Finding, scan
from .sources import Extension, Source, discover

__all__ = [
    "__version__",
    "Config",
    "ConfigError",
    "Extension",
    "Finding",
    "Project",
    "Result",
    "Source",
    "check",
    "discover",
    "scan",
]
