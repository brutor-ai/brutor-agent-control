# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Brutor's own check of a skill version's files, for what the scanners do
not report: what a host would run when it LOADS the skill, and which shells
and interpreters the skill pre-approves without limits.

**Commands run on load.** Some hosts replace a command in a SKILL.md with its
output before the model sees the text (https://code.claude.com/docs/en/skills):

* an exclamation mark at the start of a line or after whitespace, followed
  by a command in backticks;
* a fenced block opened with three backticks and an exclamation mark.

The model never decides on such a command. Brutor runs none: it serves the
text and runs scripts in the skill runner. A copy that is distributed or
exported can reach a host that does.

The host looks for the text, not for Markdown, so the check does too: a
command in an ordinary code fence counts, and so does a block nobody closes.
An argument placeholder (`$ARGUMENTS`, `$1`, `${NAME}`) that is replaced
first cannot hide a command: it reads as nothing and as whitespace.

**Pre-approved shells.** `allowed-tools` lets a host use the tools it names
without asking. An entry is found when it leaves a shell, an interpreter, a
package runner or a downloader free to do anything: the bare tool (`Bash`), a
wildcard where the program would be (`Bash(*)`), or a program that runs or
fetches whatever it is given with nothing fixed before the wildcard
(`Bash(node:*)`, `Bash(npx *)`, `Bash(curl *)`). `Bash(git status *)` and
`Bash(python scripts/extract.py *)` are limited and not found. The programs
are a fixed list (below): a program that is not on it is not reported, even
if some option of it can start another one.

**Which files.** SKILL.md, and a bundled file that a host loads by itself: one
named SKILL.md in a folder, and Markdown under `.claude/`. A reference file
that only mentions the syntax is not run and not reported.

**The result** holds files, lines and words of this module's own lists, never
a command's text or an `allowed-tools` entry as written, so it can go into a
decision, a log and the audit trail. A file that cannot be read makes the
result unread (`read` false), which is never clean.

The result is computed when it is asked for and not stored: the same bytes
always give the same answer. For a version with a content hash the bytes are
held to it first (`for_skill`): its manifest must be the one the hash names
and each file the one the manifest names. No scanner, runner, network or
model takes part.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.constants.agent_skill_admission import CONTENT_CHECK, CONTENT_CHECK_VERSION
from app.services import agent_skill_identity
from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.agent_skill_format import yaml_strict

SKILL_MD = "SKILL.md"
#: The most commands and the most entries listed; the counts are complete.
MAX_LOCATIONS = 100

SHELL = "shell"
INTERPRETER = "interpreter"
PACKAGE_RUNNER = "package_runner"
DOWNLOADER = "downloader"

#: Tools that run a command line, as hosts name them.
SHELL_TOOLS = ("bash", "shell", "sh", "zsh", "powershell", "pwsh", "cmd", "terminal", "run_shell_command",
               "run_terminal_cmd", "run_in_terminal", "execute_command", "local_shell")

PROGRAMS: Dict[str, str] = {
    **dict.fromkeys((
        "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "busybox", "pwsh", "powershell", "cmd",
        "eval", "source", "ssh", "python", "pypy", "ipython", "node", "nodejs", "ts-node", "tsx", "deno", "bun",
        "ruby", "irb", "perl", "php", "lua", "luajit", "r", "rscript", "julia", "tclsh", "osascript", "groovy",
        "jshell", "elixir", "iex", "ghci", "runghc", "swift"), INTERPRETER),
    **dict.fromkeys((
        "npx", "pnpx", "bunx", "uvx", "pipx", "npm", "pnpm", "yarn", "uv", "go", "docker", "podman"),
        PACKAGE_RUNNER),
    **dict.fromkeys(("curl", "wget", "aria2c", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"), DOWNLOADER),
}

#: Programs that run anything only through these subcommands (or when the
#: subcommand itself is left open).
SUBCOMMANDS: Dict[str, frozenset] = {
    "npm": frozenset({"exec", "x"}), "pnpm": frozenset({"exec", "dlx"}), "yarn": frozenset({"exec", "dlx"}),
    "bun": frozenset({"run", "x"}), "deno": frozenset({"run", "eval"}), "uv": frozenset({"run"}),
    "pipx": frozenset({"run"}), "go": frozenset({"run"}), "docker": frozenset({"run", "exec"}),
    "podman": frozenset({"run", "exec"}),
}

#: Programs that run the command line that follows them.
WRAPPERS = frozenset({"sudo", "doas", "env", "nohup", "time", "timeout", "nice", "ionice", "stdbuf", "xargs",
                      "command", "exec", "builtin", "setsid", "watch"})

_PLACEHOLDER = re.compile(r"(?:\$ARGUMENTS(?:\[[0-9]{1,9}\])?|\$[0-9]{1,9}|\$\{[A-Za-z_][A-Za-z0-9_]{0,63}\})+")
_GONE = "\x00"  # refused in a SKILL.md, so it only ever stands for a placeholder
_INLINE = re.compile(r"(?<![^\s\ufeff\x00])!\x00?`[^`]+`")
_BLOCK = re.compile(r"`\x00?`\x00?`\x00?!")
_NEWLINE = re.compile(r"\r\n|\r|\n")
_TOOLS_KEY = re.compile(r"""["']?allowed[-_]tools["']?\s*:""")
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_SEGMENT = re.compile(r"&&|\|\||[;|&\n]")
_HOST = re.compile(r"https?://[^/*?\s]+/", re.IGNORECASE)


@dataclass(frozen=True)
class Command:
    """Where a command runs on load: never what it is."""

    file: str
    line: int
    form: str  # inline, block


@dataclass(frozen=True)
class Grant:
    """An `allowed-tools` entry without limits, in this module's words."""

    file: str
    line: int
    kind: str
    tool: Optional[str]
    program: Optional[str]


@dataclass
class ContentCheck:
    content_hash: Optional[str] = None
    commands: List[Command] = field(default_factory=list)
    command_count: int = 0
    shells: List[Grant] = field(default_factory=list)
    shell_count: int = 0
    unreadable: List[Tuple[str, str]] = field(default_factory=list)

    @property
    def read(self) -> bool:
        return not self.unreadable

    @property
    def combined(self) -> bool:
        """A command runs on load and a shell is pre-approved: nothing asks."""
        return bool(self.command_count and self.shell_count)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "check": CONTENT_CHECK,
            "version": CONTENT_CHECK_VERSION,
            "content_hash": self.content_hash,
            "read": self.read,
            "unreadable": [{"file": f, "reason": r} for f, r in self.unreadable],
            "commands_on_load": {
                "count": self.command_count,
                "truncated": self.command_count > len(self.commands),
                "locations": [{"file": c.file, "line": c.line, "form": c.form} for c in self.commands],
            },
            "preapproved_shells": {
                "count": self.shell_count,
                "truncated": self.shell_count > len(self.shells),
                "grants": [{"file": g.file, "line": g.line, "kind": g.kind, "tool": g.tool, "program": g.program}
                           for g in self.shells],
            },
            "combined": self.combined,
        }


# ---------------------------------------------------------------------------
# Commands run on load
# ---------------------------------------------------------------------------


def _commands(path: str, text: str) -> List[Command]:
    text = _PLACEHOLDER.sub(_GONE, text)
    found = sorted([(m.start(), "inline") for m in _INLINE.finditer(text)]
                   + [(m.start(), "block") for m in _BLOCK.finditer(text)])
    out: List[Command] = []
    line, at = 1, 0
    for start, form in found:
        line += sum(1 for _ in _NEWLINE.finditer(text, at, start))
        at = start
        out.append(Command(path, line, form))
    return out


# ---------------------------------------------------------------------------
# Pre-approved shells
# ---------------------------------------------------------------------------


def _entries(value: str) -> List[str]:
    """The entries of a space- or comma-separated `allowed-tools`: a
    separator inside brackets belongs to the entry."""
    out: List[str] = []
    word: List[str] = []
    depth = 0
    for ch in value:
        if depth == 0 and (ch == "," or ch.isspace()):
            if word:
                out.append("".join(word))
                word = []
            continue
        depth += (ch == "(") - (ch == ")" and depth > 0)
        word.append(ch)
    if word:
        out.append("".join(word))
    return out


def _wild(word: str) -> bool:
    return "*" in word or "?" in word


def _open(word: str) -> bool:
    """A wildcard with nothing fixed before it but the way to a folder."""
    return _wild(word) and not re.split(r"[*?]", word, maxsplit=1)[0].strip("./~\\")


def _match(pattern: str, names: Iterable[str]) -> Optional[str]:
    return next((n for n in names if fnmatch.fnmatchcase(n, pattern)), None)


def _limited(args: List[str], kind: str) -> bool:
    """Whether what follows the program fixes what it runs or fetches."""
    if not args:
        return False
    for arg in args:
        if arg.startswith(("-", "+")):
            if _wild(arg):
                return False
            continue
        if not _wild(arg):
            return True
        if kind == DOWNLOADER:
            # An address is fixed once its host is, up to the slash after it.
            return _HOST.match(arg) is not None
        return not _open(arg)
    return True  # only options, and no wildcard: exactly this command


def _command_line(line: str) -> Optional[Tuple[str, Optional[str]]]:
    """(kind, program) of a command pattern without limits, else None."""
    words = [w.strip("\"'") for w in line.split()]
    i = 0
    wrapped = False
    while i < len(words):
        w = words[i]
        if _ENV.match(w) or (wrapped and (w.startswith("-") or w[:1].isdigit())):
            i += 1
        elif w.rsplit("/", 1)[-1].lower() in WRAPPERS:
            wrapped = True
            i += 1
        else:
            break
    if i == len(words):
        # A wrapper with nothing after it, or nothing at all: anything.
        return SHELL, None
    folder, _, name = words[i].replace("\\", "/").rpartition("/")
    name = re.sub(r"\.exe$", "", name.lower())
    args = words[i + 1:]
    if _wild(name):
        # `scripts/*` stays in its folder; `./*` and `/usr/bin/*` do not.
        if folder.strip("./~") and folder.rsplit("/", 1)[-1] not in ("bin", "sbin"):
            return None
        if not name.strip("*?"):
            return SHELL, None
        program = _match(name, PROGRAMS)
        return (PROGRAMS[program], program) if program else None
    program = name if name in PROGRAMS else re.sub(r"[0-9][0-9.]*$", "", name)
    kind = PROGRAMS.get(program)
    if kind is None:
        return None
    if program in SUBCOMMANDS:
        rest = [a for a in args if not a.startswith("-")]
        if rest and not _wild(rest[0]):
            if rest[0] not in SUBCOMMANDS[program]:
                # deno and bun also take a file, npm and docker do not.
                return None
            args = args[args.index(rest[0]) + 1:]
    return None if _limited(args, kind) else (kind, program)


def _grant(entry: str) -> Optional[Tuple[str, Optional[str], Optional[str]]]:
    """(kind, tool, program) of an entry without limits, else None."""
    name, bracket, spec = entry.partition("(")
    name = name.strip("\"'").lower()
    spec = spec.rstrip()
    spec = (spec[:-1] if spec.endswith(")") else spec).strip()
    if spec.endswith(":*"):
        spec = spec[:-2] + " *"
    if _wild(name):
        tool = "*" if not name.strip("*?") else _match(name, SHELL_TOOLS)
        return (SHELL, tool, None) if tool else None
    if name in SHELL_TOOLS:
        if not spec:
            return SHELL, name, None
        for segment in _SEGMENT.split(spec):
            if segment.strip():
                found = _command_line(segment)
                if found:
                    return found[0], name, found[1]
        return None
    # A host that names its tools by the program.
    if name in PROGRAMS or re.sub(r"[0-9][0-9.]*$", "", name) in PROGRAMS:
        found = _command_line(f"{name} {spec}")
        if found:
            return found[0], None, found[1]
    return None


def _allowed_tools(path: str, text: str) -> Tuple[List[Grant], Optional[str]]:
    """The entries without limits in a file's frontmatter, or why it cannot
    be read. A file that does not start with a frontmatter has none."""
    text = text.removeprefix("\ufeff")
    head, _, problems = skill_md_format.split_frontmatter(text)
    if head is None:
        if any(p.rule == "frontmatter.missing" for p in problems):
            return [], None
        return [], "frontmatter_unreadable"
    try:
        fields = yaml_strict.load(head, max_bytes=skill_md_format.MAX_FRONTMATTER_BYTES)
    except yaml_strict.YamlRefused:
        return [], "frontmatter_unreadable"
    if fields is None or fields == "":
        return [], None
    if not isinstance(fields, dict):
        return [], "frontmatter_unreadable"
    line = next((n for n, x in enumerate(_NEWLINE.split(head), start=2) if _TOOLS_KEY.match(x)), 1)
    out: List[Grant] = []
    for key in ("allowed-tools", "allowed_tools"):
        value = fields.get(key)
        if value is None:
            continue
        values = value if isinstance(value, list) else [value]
        if not all(isinstance(v, str) for v in values):
            return [], "allowed_tools_unreadable"
        for entry in (e for v in values for e in _entries(v)):
            found = _grant(entry)
            if found:
                out.append(Grant(path, line, *found))
    return out, None


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------


def loads_by_itself(path: str) -> bool:
    """Whether a host may load the file as a skill or a command of its own."""
    folders = path.casefold().split("/")
    name = folders.pop()
    return name == SKILL_MD.casefold() or (name.endswith(".md") and ".claude" in folders)


def check(files: Iterable[Tuple[str, Optional[str]]], *, content_hash: Optional[str] = None) -> ContentCheck:
    """Check `files` (path, text; None for one that cannot be read), SKILL.md
    among them. A file that no host loads by itself is passed over."""
    out = ContentCheck(content_hash=content_hash)
    commands: List[Command] = []
    shells: List[Grant] = []
    has_skill_md = False
    for path, text in files:
        if not loads_by_itself(path):
            continue
        has_skill_md = has_skill_md or path == SKILL_MD
        if text is None:
            out.unreadable.append((path, "not_readable"))
            continue
        commands += _commands(path, text)
        grants, problem = _allowed_tools(path, text)
        shells += grants
        if problem:
            out.unreadable.append((path, problem))
    if not has_skill_md:
        out.unreadable.append((SKILL_MD, "skill_md_missing"))
    out.command_count, out.commands = len(commands), commands[:MAX_LOCATIONS]
    out.shell_count, out.shells = len(shells), shells[:MAX_LOCATIONS]
    return out


def _text(data: Optional[bytes]) -> Optional[str]:
    try:
        return None if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _bundled(skill) -> Dict[str, Optional[bytes]]:
    """The bytes of the bundled files a host may load by itself."""
    out: Dict[str, Optional[bytes]] = {}
    for rows, content, encoding in ((skill.scripts, "script_content", None), (skill.resources, "content", None),
                                    (skill.assets, "content", "encoding")):
        for row in rows.all():
            if not loads_by_itself(row.filename):
                continue
            try:
                out[row.filename] = agent_skill_identity.file_bytes(
                    getattr(row, content) or "", getattr(row, encoding) if encoding else None)
            except ValueError:
                out[row.filename] = None
    return out


def for_skill(skill) -> ContentCheck:
    """The check of a version (a row of `agent_skills`), bound to its content
    hash. A draft has none: its files are checked as they are now."""
    found: Dict[str, Optional[bytes]] = {}
    if skill.skill_md is not None:
        found[SKILL_MD] = skill.skill_md.encode("utf-8")
    if not skill.content_hash:
        found.update(_bundled(skill))
        return check([(p, _text(d)) for p, d in found.items()])
    unreadable = ContentCheck(content_hash=skill.content_hash, unreadable=[(SKILL_MD, "content_identity_mismatch")])
    if not skill.content_manifest or agent_skill_identity.content_hash(skill.content_manifest) != skill.content_hash:
        return unreadable
    try:
        manifest = agent_skill_identity.parse_manifest(skill.content_manifest)
    except agent_skill_identity.ManifestInvalid:
        return unreadable
    named = {p: d for p, d in manifest.bundle_files() if loads_by_itself(p)}
    if set(named) - {SKILL_MD}:  # else the files need not be loaded
        found.update(_bundled(skill))
    for path in {**named, **found}:
        data = found.get(path)
        if data is None or named.get(path) != agent_skill_identity.FileDigest.of(data):
            # Missing, unknown to the manifest, or other bytes than it names.
            found[path] = None
    return check([(p, _text(d)) for p, d in found.items()], content_hash=skill.content_hash)


# ---------------------------------------------------------------------------
# In words, for the decision
# ---------------------------------------------------------------------------


def _places(items: List[Any], count: int) -> str:
    shown = [f"{x.file} line {x.line}" for x in items[:5]]
    return ", ".join(dict.fromkeys(shown)) + (f" and {count - 5} more" if count > 5 else "")


def commands_detail(c: ContentCheck) -> str:
    what = "1 command runs" if c.command_count == 1 else f"{c.command_count} commands run"
    more = ("; the version also pre-approves a shell without limits, so a host that honours both asks nobody"
            if c.combined else "")
    return f"{what} when a host loads the skill ({_places(c.commands, c.command_count)}){more}"


def shells_detail(c: ContentCheck) -> str:
    what = "1 entry" if c.shell_count == 1 else f"{c.shell_count} entries"
    return (f"allowed-tools pre-approves a shell, an interpreter or a downloader without limits: {what} "
            f"({_places(c.shells, c.shell_count)})")
