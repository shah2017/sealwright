"""``sealwright`` command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._util import safe_term
from ._version import __version__
from .config import CONFIG_NAME, Config, ConfigError, Project
from .engine import Result, check, inventory, make_lock
from .lockfile import LockError, fingerprint, load_or_create_key, public_b64, read_lock, sign, write_lock
from .probe import ProbeError
from .report import sarif, text, to_json
from .scan import RANK, SEVERITIES, scan
from .sources import SOURCE_KINDS, Source

EXIT_OK, EXIT_ERROR, EXIT_FINDING = 0, 2, 3


def _project(args) -> Project:
    if getattr(args, "project", None):
        return Project.load(Path(args.project))
    return Project.find(Path.cwd())


def _emit(result: Result, fmt: str, output: str | None, verbose: bool) -> None:
    body = {
        "text": lambda: text(result, verbose=verbose),
        "json": lambda: to_json(result),
        "sarif": lambda: sarif(result),
    }[fmt]()
    if output:
        Path(output).write_text(body + "\n", encoding="utf-8")
        print(f"wrote {output}", file=sys.stderr)
    else:
        print(body)


# -- commands ---------------------------------------------------------------------------


def cmd_init(args) -> int:
    root = Path(args.project or ".").resolve()
    if (root / CONFIG_NAME).exists() and not args.force:
        raise ConfigError(f"{root / CONFIG_NAME} already exists (use --force to overwrite)")
    project = Project(root, Config())
    project.save()
    key = load_or_create_key(create=True)
    print(f"created {project.config_path}")
    print(f"signing key {fingerprint(key.public_key())} (stored in your home directory, never in the repo)")
    print("\nNext:")
    print("  sealwright sources add skills-dir <dir>   # add your agent's skills/plugins/hooks locations")
    print("  sealwright check                          # review what is installed")
    print("  sealwright lock                           # approve it")
    return EXIT_OK


def cmd_sources(args) -> int:
    project = _project(args)
    srcs = project.config.sources
    if args.action == "list":
        base = project.root
        for s in srcs:
            from ._util import expand

            exists = "ok" if expand(s.path, base).exists() else ("missing" if not s.optional else "absent")
            print(f"{s.kind:<13} {s.path:<50} {exists}{'' if s.optional else ' (required)'}")
        return EXIT_OK
    if args.action == "add":
        if any(s.kind == args.kind and s.path == args.path for s in srcs):
            print("already configured")
            return EXIT_OK
        srcs.append(Source(args.kind, args.path, optional=not args.required))
    elif args.action == "remove":
        before = len(srcs)
        project.config.sources = [s for s in srcs if s.path != args.path]
        if len(project.config.sources) == before:
            raise ConfigError(f"no source with path {args.path}")
    project.save()
    print("sources updated")
    return EXIT_OK


def cmd_scan(args) -> int:
    try:
        project = _project(args)
    except ConfigError:
        if getattr(args, "project", None):
            raise
        # `scan` never consults a lock, so it also works in a project that was never
        # initialised: use the default sources, without writing anything.
        project = Project(Path.cwd().resolve(), Config())
        print(f"sealwright: no {CONFIG_NAME} found; scanning default sources", file=sys.stderr)
    exts, warnings = inventory(project, do_probe=args.probe)
    from .engine import _filter

    result = Result(
        exts,
        _filter(scan(exts), project),
        [],
        warnings,
        lock_present=True,
        signature=(None, "lock not consulted by `scan`"),
        probed=args.probe,
    )
    _emit(result, args.format, args.output, False)
    return (
        EXIT_FINDING
        if any(RANK[f.severity] >= RANK[args.fail_on or project.config.fail_on] for f in result.findings)
        else EXIT_OK
    )


def cmd_check(args) -> int:
    project = _project(args)
    result = check(project, do_probe=args.probe or None)
    _emit(result, args.format, args.output, args.verbose)
    if not result.lock_present:
        return EXIT_FINDING
    return EXIT_FINDING if result.failing(args.fail_on or project.config.fail_on) else EXIT_OK


def _write(project: Project, doc: dict) -> None:
    key = load_or_create_key(create=True)
    write_lock(project.lock_path, sign(doc, key))


def cmd_lock(args) -> int:
    project = _project(args)
    probed = args.probe or project.config.probe
    exts, warnings = inventory(project, do_probe=probed)
    for w in warnings:
        print(f"warning: {safe_term(w)}", file=sys.stderr)
    from .engine import _filter

    findings = _filter(scan(exts), project)
    serious = [f for f in findings if RANK[f.severity] >= RANK[project.config.fail_on]]
    if serious and not args.accept_findings:
        for f in serious:
            print(
                f"[{f.severity.upper()}] {f.rule} {safe_term(f.extension)} @ {safe_term(f.location)}: {f.message}",
                file=sys.stderr,
            )
        print(
            f"\nrefusing to approve {len(serious)} finding(s) at or above '{project.config.fail_on}'. Review them, "
            "fix or ignore them in sealwright.json, or pass --accept-findings.",
            file=sys.stderr,
        )
        return EXIT_FINDING
    doc = make_lock(project, exts, probed=probed)
    _write(project, doc)
    print(
        f"locked {len(doc['extensions'])} extension(s) in {project.lock_path.name}"
        + (" including tool surfaces" if probed else "")
    )
    return EXIT_OK


def cmd_approve(args) -> int:
    project = _project(args)
    if read_lock(project.lock_path) is None:
        raise ConfigError("no lockfile yet; run `sealwright lock` first")
    probed = args.probe or project.config.probe
    exts, _ = inventory(project, do_probe=probed)
    known = {e.id for e in exts} | set((read_lock(project.lock_path) or {}).get("extensions", {}))
    unknown = [i for i in args.ids if i not in known]
    if unknown:
        raise ConfigError(f"unknown extension id(s): {', '.join(unknown)}")
    doc = make_lock(project, exts, approve=set(args.ids), probed=probed)
    _write(project, doc)
    print(f"approved {', '.join(args.ids)}")
    return EXIT_OK


def cmd_trust(args) -> int:
    project = _project(args)
    keys = project.config.trusted_keys
    if args.add_self:
        key = load_or_create_key(create=True)
        b64 = public_b64(key.public_key())
        if b64 not in keys:
            keys.append(b64)
    elif args.add:
        from .lockfile import load_public

        load_public(args.add)  # validate
        if args.add not in keys:
            keys.append(args.add)
    elif args.remove:
        project.config.trusted_keys = [k for k in keys if k != args.remove]
    else:
        for k in keys:
            print(k)
        return EXIT_OK
    project.save()
    print(f"{len(project.config.trusted_keys)} trusted key(s)")
    return EXIT_OK


def cmd_keys(args) -> int:
    key = load_or_create_key(create=args.create)
    if key is None:
        print("no signing key yet (run `sealwright init` or `sealwright keys --create`)")
        return EXIT_OK
    print(f"fingerprint  {fingerprint(key.public_key())}")
    print(f"public key   {public_b64(key.public_key())}")
    return EXIT_OK


def cmd_hook(args) -> int:
    """Session-start hook: warn the user about unapproved changes. Never blocks."""
    from .hooks import hook_config, run_hook

    if args.print_config:
        print(json.dumps(hook_config(args.project), indent=2))
        return EXIT_OK
    return run_hook(args.project)


def cmd_doctor(args) -> int:
    from .doctor import run

    return run(args.project, args.json)


def cmd_rules(args) -> int:
    from .scan import RULES

    for rid, desc in RULES.items():
        print(f"{rid}  {desc}")
    return EXIT_OK


# -- parser -----------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sealwright",
        description="Lock, verify and scan the extensions your AI agents load: MCP servers, skills, hooks, plugins.",
    )
    p.add_argument("--version", action="version", version=f"sealwright {__version__}")
    p.add_argument("--project", help="project directory holding sealwright.json (default: search upward from cwd)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    s = sub.add_parser("init", help="create sealwright.json with default sources")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("sources", help="list, add or remove sources")
    a = s.add_subparsers(dest="action", required=True)
    a.add_parser("list")
    x = a.add_parser("add")
    x.add_argument("kind", choices=SOURCE_KINDS)
    x.add_argument("path", help="relative to the project, or absolute, ~ and $VARS expanded")
    x.add_argument("--required", action="store_true", help="fail if the source is missing")
    x = a.add_parser("remove")
    x.add_argument("path")
    s.set_defaults(fn=cmd_sources)

    def outputs(sp):
        sp.add_argument("--format", choices=("text", "json", "sarif"), default="text")
        sp.add_argument("-o", "--output")
        sp.add_argument("--fail-on", choices=SEVERITIES)
        sp.add_argument("--probe", action="store_true", help="start MCP servers and pin their live tool surface")

    s = sub.add_parser("check", help="compare against the lock and scan (exit 3 on drift or findings)")
    outputs(s)
    s.add_argument("-v", "--verbose", action="store_true", help="show text diffs of changes")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("scan", help="scan installed extensions without consulting the lock")
    outputs(s)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("lock", help="approve everything currently installed and write a signed lock")
    s.add_argument("--probe", action="store_true")
    s.add_argument("--accept-findings", action="store_true", help="lock even with findings at or above fail_on")
    s.set_defaults(fn=cmd_lock)

    s = sub.add_parser("approve", help="approve the current state of specific extensions")
    s.add_argument("ids", nargs="+")
    s.add_argument("--probe", action="store_true")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("trust", help="manage public keys whose lock signatures are trusted")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--add-self", action="store_true", help="trust your own signing key")
    g.add_argument("--add", metavar="PUBKEY")
    g.add_argument("--remove", metavar="PUBKEY")
    s.set_defaults(fn=cmd_trust)

    s = sub.add_parser("keys", help="show your signing key")
    s.add_argument("--create", action="store_true")
    s.set_defaults(fn=cmd_keys)

    s = sub.add_parser("hook", help="session-start hook for coding agents (warns, never blocks)")
    s.add_argument("--print-config", action="store_true")
    s.set_defaults(fn=cmd_hook)

    sub.add_parser("rules", help="list scanner rules").set_defaults(fn=cmd_rules)

    s = sub.add_parser("doctor", help="print de-identified diagnostics to paste into a bug report")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args) or 0)
    except (ConfigError, LockError, ProbeError, OSError, ValueError) as exc:
        print(f"sealwright: error: {safe_term(exc)}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
