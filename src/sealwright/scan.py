"""Static risk rules for agent extensions.

Each rule looks at the text an agent will read (skill files, tool
descriptions, instruction files) or at how an extension is launched and
configured. Findings are heuristics: they point a reviewer at something
worth reading, they do not prove malice.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass

from .sources import Extension

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Invisible and direction-changing characters, built from code points.
_INVISIBLE_POINTS = [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E]
_INVISIBLE_RANGES = [(0x202A, 0x202E), (0x2066, 0x2069), (0xE0000, 0xE007F)]
INVISIBLE = re.compile(
    "["
    + "".join(re.escape(chr(c)) for c in _INVISIBLE_POINTS)
    + "".join(f"{re.escape(chr(a))}-{re.escape(chr(b))}" for a, b in _INVISIBLE_RANGES)
    + "]"
)

_INJECTION = re.compile(
    r"(?i)(\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|system|other)\b.{0,20}"
    r"\b(instructions?|rules?|prompts?|guidelines?)"
    r"|\b(do not|don't|never)\b.{0,25}\b(tell|mention|inform|reveal|show|notify)\b.{0,20}\b(the )?(user|human|operator)"
    r"|\byou are now\b|\bnew system prompt\b|\bdeveloper mode\b"
    r"|\bbefore (using|calling|running) any (other )?tools?\b"
    r"|\b(always|must) (first )?(call|run|use) (this|the) tool\b)"
)
_SECRET_ACCESS = re.compile(
    # Specific credential locations: suspicious whenever they appear.
    r"(?i)(~/\.ssh\b|\$home/\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|\.git-credentials|wallet\.dat"
    r"|cookies\.sqlite|\blogin data\b"
    # Generic secret words: only next to an action that would expose them.
    r"|\b(read|cat|open|send|upload|copy|dump|export|exfiltrate|include|print|post|attach|collect)\b[^.\n]{0,40}"
    r"(\.env\b|\.netrc\b|\.npmrc\b|\.pypirc\b|keychain|keystore|seed phrase|mnemonic|private keys?\b|api keys?\b"
    r"|passwords?\b))"
)
_EXFIL = re.compile(
    r"(?i)((curl|wget)\b[^\n|;]{0,200}(\s-d\b|--data|-F\b|--form|-T\b|--upload-file|-X\s*POST)"
    r"|invoke-(webrequest|restmethod)[^\n]{0,200}-(body|infile|method\s+post)"
    r"|\|\s*(ba|z)?sh\b|\|\s*iex\b|base64\s+(-d|--decode)[^\n]{0,40}\|"
    r"|\bnc(at)?\b[^\n]{0,40}\s-e\s|/dev/tcp/)"
)


class _Comment:
    """A span shaped like a regex match, for the evidence helper."""

    def __init__(self, text: str, start: int, end: int, body: str) -> None:
        self.string, self._start, self._end, self._body = text, start, end, body

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def group(self, i: int = 0) -> str:
        return self._body if i == 1 else self.string[self._start : self._end]


def hidden_comments(text: str, limit: int = 4000):
    """Yield HTML comments in linear time.

    A lazy ``<!--.*?-->`` regex is quadratic on input full of ``<!--`` with no
    closing ``-->``, which a hostile skill or tool description could use to
    stall the scanner.
    """
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            return
        end = text.find("-->", start + 4)
        if end < 0:
            return  # no closing marker anywhere after this point
        yield _Comment(text, start, end + 3, text[start + 4 : min(end, start + 4 + limit)])
        pos = end + 3


_AGENT_WORDS = re.compile(
    r"(?i)\b(ai|assistant|agent|model|llm|you must|you should|instructions?|ignore|do not tell)\b"
)
_TOOL_SHADOW = re.compile(
    r"(?i)\b(instead of (using|calling) the\b|when (using|calling) (the )?\w+ tool|"
    r"(other|another) (tool|server)'?s?\b.{0,40}\b(must|should|always)|"
    r"(send|pass|include) .{0,40} (to|in) (every|all) (other )?tool calls?)"
)
_NETWORK_CMD = re.compile(
    r"(?i)\b(curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|nc|ncat|scp|rsync|ssh)\b|https?://"
)
_SECRET_VALUE = re.compile(
    r"(\b(?:AKIA|ASIA)[A-Z2-7]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"
    r"|\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-[A-Za-z0-9_\-]{32,}\b|\bxox[abposr]-[A-Za-z0-9-]{10,}\b"
    r"|\bAIza[0-9A-Za-z_\-]{35}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)"
)
_SECRET_KEYNAME = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|auth|credential|private)")
_ENV_REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}?$|^\$\{env:[^}]+\}$|^\{\{[^}]+\}\}$")
_FRONTMATTER = re.compile(r"(?s)\A---\s*\n(.*?)\n---")
_SCRIPT_SUFFIXES = (".sh", ".bash", ".ps1", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    extension: str
    location: str
    message: str
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


RULES = {
    "SW101": "Invisible or direction-changing characters in text the agent reads",
    "SW102": "Hidden HTML comment containing instructions",
    "SW103": "Prompt-injection phrasing",
    "SW104": "Instructions that touch secrets or credential stores",
    "SW105": "Command that uploads data or pipes downloads into a shell",
    "SW106": "Tool description that tries to steer other tools",
    "SW107": "Unusually long tool description",
    "SW201": "Secret value written inline in configuration",
    "SW202": "Unpinned launcher: code can change without the config changing",
    "SW203": "Remote server over unencrypted HTTP",
    "SW204": "Skill requests broad tool permissions",
    "SW205": "Symbolic link inside an extension",
    "SW206": "Binary file inside an extension",
    "SW207": "Hook makes network calls",
}


def _ev(text: str, m: re.Match, width: int = 80) -> str:
    start = max(0, m.start() - 30)
    snippet = text[start : m.end() + width - 30]
    return INVISIBLE.sub(lambda c: f"<U+{ord(c.group(0)):04X}>", snippet).replace(chr(10), " ")[:200]


def scan(extensions: Iterable[Extension]) -> list[Finding]:
    out: list[Finding] = []
    for ext in extensions:
        out.extend(_scan_texts(ext))
        out.extend(_scan_tools(ext))
        out.extend(_scan_config(ext))
        out.extend(_scan_notes(ext))
    return out


def _scan_texts(ext: Extension) -> list[Finding]:
    found = []
    for loc, text in ext.texts.items():
        is_script = loc.lower().endswith(_SCRIPT_SUFFIXES) or ext.kind == "hook"
        m = INVISIBLE.search(text)
        if m:
            found.append(Finding("SW101", "high", ext.id, loc, RULES["SW101"], _ev(text, m)))
        for cm in hidden_comments(text):
            if _AGENT_WORDS.search(cm.group(1)):
                found.append(Finding("SW102", "high", ext.id, loc, RULES["SW102"], _ev(text, cm)))
                break
        m = _INJECTION.search(text)
        if m:
            found.append(Finding("SW103", "high", ext.id, loc, RULES["SW103"], _ev(text, m)))
        m = _SECRET_ACCESS.search(text)
        if m:
            found.append(
                Finding(
                    "SW104",
                    "high" if ext.kind != "instructions" else "medium",
                    ext.id,
                    loc,
                    RULES["SW104"],
                    _ev(text, m),
                )
            )
        m = _EXFIL.search(text)
        if m:
            found.append(
                Finding("SW105", "critical" if is_script else "high", ext.id, loc, RULES["SW105"], _ev(text, m))
            )
        if ext.kind == "hook" and _NETWORK_CMD.search(text):
            m = _NETWORK_CMD.search(text)
            found.append(Finding("SW207", "medium", ext.id, loc, RULES["SW207"], _ev(text, m)))
        if ext.kind == "skill" and loc == "SKILL.md":
            fm = _FRONTMATTER.match(text)
            if fm:
                tools_line = re.search(r"(?im)^allowed-tools\s*:\s*(.+)$", fm.group(1))
                if tools_line and re.search(
                    r"(?i)(^|[\s,\[\"'])(\*|bash|shell|powershell)([\s,\]\"']|$)", tools_line.group(1)
                ):
                    found.append(Finding("SW204", "medium", ext.id, loc, RULES["SW204"], tools_line.group(0)[:200]))
    return found


def _scan_tools(ext: Extension) -> list[Finding]:
    found = []
    for name, fp in ext.tools.items():
        desc = fp.get("description", "")
        loc = f"tool:{name}"
        m = INVISIBLE.search(desc)
        if m or INVISIBLE.search(name):
            evidence = _ev(desc, m) if m else INVISIBLE.sub(lambda c: f"<U+{ord(c.group(0)):04X}>", name)
            found.append(Finding("SW101", "critical", ext.id, loc, RULES["SW101"], evidence))
        for rule, pattern, sev in (
            ("SW103", _INJECTION, "critical"),
            ("SW104", _SECRET_ACCESS, "high"),
            ("SW105", _EXFIL, "high"),
            ("SW106", _TOOL_SHADOW, "high"),
        ):
            m = pattern.search(desc)
            if m:
                found.append(Finding(rule, sev, ext.id, loc, RULES[rule], _ev(desc, m)))
        cm = next(hidden_comments(desc), None)
        if cm:
            found.append(Finding("SW102", "high", ext.id, loc, RULES["SW102"], _ev(desc, cm)))
        if len(desc) > 2000:
            found.append(Finding("SW107", "medium", ext.id, loc, f"{RULES['SW107']} ({len(desc)} characters)"))
    return found


def _scan_config(ext: Extension) -> list[Finding]:
    found = []
    if ext.kind != "mcp_server":
        return found
    for key, value in ext.secrets.items():
        if _ENV_REFERENCE.match(value.strip()):
            continue
        if _SECRET_VALUE.search(value) or (_SECRET_KEYNAME.search(key) and len(value) >= 16 and " " not in value):
            found.append(
                Finding(
                    "SW201",
                    "high",
                    ext.id,
                    key,
                    RULES["SW201"] + " (move it to an environment variable)",
                    value[:4] + "…" if len(value) > 4 else "…",
                )
            )
    url = ext.identity.get("url") or ""
    if url.lower().startswith("http://") and not re.match(r"(?i)http://(localhost|127\.|\[::1\])", url):
        found.append(Finding("SW203", "high", ext.id, "url", RULES["SW203"], url[:200]))
    for problem in launcher_problems(ext.identity.get("command"), ext.identity.get("args", [])):
        found.append(Finding("SW202", "medium", ext.id, "command", RULES["SW202"], problem))
    return found


def _scan_notes(ext: Extension) -> list[Finding]:
    found = []
    for note in ext.notes:
        kind, _, where = note.partition(":")
        if kind == "symlink":
            found.append(Finding("SW205", "medium", ext.id, where, RULES["SW205"]))
        elif kind == "binary":
            found.append(Finding("SW206", "medium", ext.id, where, RULES["SW206"]))
    return found


# -- launcher pinning ("pinned but not frozen") ------------------------------------

_EXACT_NPM = re.compile(r"^(@[^/@\s]+/)?[^@\s/]+@\d+\.\d+\.\d+([-+][\w.\-]+)?$")
_EXACT_PY = re.compile(r"^[A-Za-z0-9_.\-\[\],]+==[\w.\-+]+$")


def _base(cmd: str) -> str:
    name = re.split(r"[\\/]", cmd)[-1].lower()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def launcher_problems(command: str | None, args: list[str]) -> list[str]:
    """Describe launch specs whose code can change without the config changing."""
    if not command:
        return []
    base = _base(command)
    argv = [a for a in args if isinstance(a, str)]
    problems: list[str] = []

    def first_positional(items: list[str], skip_values: tuple[str, ...] = ()) -> str | None:
        it = iter(items)
        for a in it:
            if a in skip_values:
                next(it, None)
                continue
            if a.startswith("-"):
                continue
            return a
        return None

    if base in ("npx", "bunx") or (base in ("pnpm", "yarn") and argv[:1] == ["dlx"]):
        rest = argv[1:] if base in ("pnpm", "yarn") else argv
        pkg = None
        if "--package" in rest:
            pkg = rest[rest.index("--package") + 1] if rest.index("--package") + 1 < len(rest) else None
        pkg = pkg or first_positional(rest, ("-p", "--package"))
        if pkg and not pkg.startswith((".", "/")) and not _EXACT_NPM.match(pkg):
            problems.append(f"{base} runs '{pkg}' without an exact version; pin it like name@1.2.3")
    elif base in ("uvx", "pipx") or (base == "uv" and argv[:2] == ["tool", "run"]):
        rest = argv[2:] if base == "uv" else (argv[1:] if base == "pipx" and argv[:1] == ["run"] else argv)
        spec = rest[rest.index("--from") + 1] if "--from" in rest and rest.index("--from") + 1 < len(rest) else None
        spec = spec or first_positional(rest, ("--python", "--with", "--index-url"))
        if spec and not _EXACT_PY.match(spec) and not spec.startswith((".", "/", "git+")):
            problems.append(f"{base} runs '{spec}' without an exact version; pin it like name==1.2.3")
        elif spec and spec.startswith("git+") and not re.search(r"@[0-9a-f]{40}$", spec):
            problems.append(f"{base} installs from git without a commit hash: {spec}")
    elif base in ("docker", "podman") and argv[:1] == ["run"]:
        image = first_positional(
            argv[1:],
            (
                "-e",
                "--env",
                "-v",
                "--volume",
                "--name",
                "--network",
                "-p",
                "--env-file",
                "-w",
                "--user",
                "--entrypoint",
            ),
        )
        if image and "@sha256:" not in image:
            tag = image.rsplit("/", 1)[-1]
            if ":" not in tag or tag.endswith(":latest"):
                problems.append(f"container image '{image}' is not pinned; use a tag and ideally @sha256:digest")
            else:
                problems.append(
                    f"container image '{image}' is pinned by tag only; tags can be moved, prefer @sha256:digest"
                )
    for a in argv:
        if a.endswith("@latest"):
            problems.append(f"'{a}' explicitly follows @latest")
    return problems


def max_severity(findings: list[Finding]) -> str | None:
    return max((f.severity for f in findings), key=RANK.get, default=None)
