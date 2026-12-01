# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The dependency inventory of one skill version: what its files declare and
lock, and what of it is unpinned or unhashed (SEC-03, the inventory part).

`build(files)` reads a version's files (path, text) and returns an
`Inventory`. It finds manifests and lockfiles by name anywhere in the bundle:

* Python: `requirements*.txt` and `requirements*.in` (and `.txt` files under a
  `requirements/` directory), `pyproject.toml` (PEP 621 `dependencies` and
  `optional-dependencies`, PEP 735 `dependency-groups`, `build-system.requires`,
  Poetry's `tool.poetry` tables), `setup.cfg` (`install_requires`,
  `extras_require`, `setup_requires`), `Pipfile`, and the lockfiles
  `Pipfile.lock`, `poetry.lock` and `uv.lock`;
* npm: `package.json`, and the lockfiles `package-lock.json` and
  `npm-shrinkwrap.json` (lockfile versions 1, 2 and 3).

Manifests it cannot read without executing them, or whose format it does not
parse (`setup.py`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `Cargo.toml`, ...),
and any manifest under a vendored directory (`node_modules/`,
`site-packages/`), are listed as `unsupported`: the inventory then says it is
incomplete rather than nothing.

Each dependency records its ecosystem, its name (normalised: PEP 503 for
Python, lower case for npm), its version spec, its source kind (registry,
vcs, url, path, workspace, alias), whether it is pinned (one exact version, or
a VCS reference to a full commit) and hashed (a `--hash`, a lockfile hash or
an npm `integrity`), its scope, the file and, where the format has lines, the
line. A declaration that a lockfile of the same directory resolves is covered
by it (`locked_by`); `effectively_pinned` and `effectively_hashed` take the
lock into account, and only a dependency that is not is counted as unpinned
or unhashed.

The files are hostile input. Nothing is executed, imported or fetched; each
file is read with a size limit (`MAX_FILE_BYTES`), its nesting is checked
before it is parsed (`MAX_DEPTH`), at most `MAX_MANIFESTS` manifests and
`MAX_DEPENDENCIES` dependencies are kept (the inventory says it was cut),
names and version specs are validated, and nothing of a URL is kept (a URL can
carry a credential): only its kind. A file that does not parse is `refused`
with a code; a manifest with an entry that does not validate is `partial`.

Publisher trust: `unsigned` when the files carry no signature or attestation
material, `unknown` when they carry some (a `.sig`, `.asc`, Sigstore bundle,
in-toto or DSSE file) that this release does not verify. `verified` and
`invalid` are reserved for signature verification and never produced.

The inventory is bound to the version's content hash by its caller
(`app/services/agent_skill_admission/dependencies.py`).
"""

from __future__ import annotations

import configparser
import json
import re
import tomllib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

#: The inventory's format (`agent_skill_dependency_inventories.format_version`).
FORMAT_VERSION = 1

MAX_FILE_BYTES = 1024 * 1024
MAX_MANIFESTS = 64
MAX_DEPENDENCIES = 5000
MAX_DEPTH = 64
MAX_NAME = 214
MAX_SPEC = 128
MAX_SIGNATURE_FILES = 16

PUBLISHER_TRUST = ("verified", "unsigned", "unknown", "invalid")
ECOSYSTEMS = ("pypi", "npm")
SCOPES = ("runtime", "optional", "dev", "build", "peer")
SOURCE_KINDS = ("registry", "vcs", "url", "path", "workspace", "alias")
STATUSES = ("parsed", "partial", "refused", "unsupported")

_SUPPORTED = {
    "pyproject.toml": "pyproject_toml",
    "setup.cfg": "setup_cfg",
    "Pipfile": "pipfile",
    "Pipfile.lock": "pipfile_lock",
    "poetry.lock": "poetry_lock",
    "uv.lock": "uv_lock",
    "package.json": "package_json",
    "package-lock.json": "package_lock_json",
    "npm-shrinkwrap.json": "package_lock_json",
}
_UNSUPPORTED = {
    "setup.py": "setup_py",
    "yarn.lock": "yarn_lock",
    "pnpm-lock.yaml": "pnpm_lock",
    "bun.lock": "bun_lock",
    "bun.lockb": "bun_lock",
    "pdm.lock": "pdm_lock",
    "pixi.lock": "pixi_lock",
    "environment.yml": "conda_environment",
    "environment.yaml": "conda_environment",
    "conda-lock.yml": "conda_lock",
    "Gemfile": "gemfile",
    "Gemfile.lock": "gemfile_lock",
    "go.mod": "go_mod",
    "go.sum": "go_sum",
    "Cargo.toml": "cargo_toml",
    "Cargo.lock": "cargo_lock",
    "composer.json": "composer_json",
    "composer.lock": "composer_lock",
    "pom.xml": "maven_pom",
    "build.gradle": "gradle_build",
    "build.gradle.kts": "gradle_build",
}
_VENDORED_DIRS = frozenset({"node_modules", "site-packages", "dist-packages"})
#: Which lockfile kinds resolve which declaration kinds (of the same directory).
_LOCKS = {
    "pipfile_lock": {"pipfile"},
    "poetry_lock": {"pyproject_toml"},
    "uv_lock": {"pyproject_toml"},
    "package_lock_json": {"package_json"},
}
_REQUIREMENTS = re.compile(r"requirements[\w.-]*\.(txt|in)", re.I)
_SIGNATURE_SUFFIXES = (".sig", ".asc", ".sigstore", ".sigstore.json", ".intoto.jsonl", ".intoto.json", ".dsse",
                       ".p7s")
_SIGNATURE_NAMES = frozenset({"SIGNATURE", "SIGNATURES"})

_PY_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9._~-][a-z0-9._~-]*")
_PY_VERSION = r"[A-Za-z0-9.*+!_-]+"
_PY_CLAUSE = re.compile(r"(===|==|!=|~=|<=|>=|<|>)\s*(" + _PY_VERSION + r")")
_PY_REQ = re.compile(
    r"(?P<name>" + _PY_NAME.pattern + r")\s*"
    r"(?:\[(?P<extras>[A-Za-z0-9._,\s-]*)\])?\s*"
    r"(?:(?P<url>@\s*\S.*?)|\(?(?P<spec>(?:(?:===|==|!=|~=|<=|>=|<|>)\s*" + _PY_VERSION + r"\s*,?\s*)+)\)?)?\s*"
    r"(?:;(?P<marker>.*))?"
)
_HASH_OPTION = re.compile(r"\s--hash[=\s]+(sha256|sha384|sha512):([0-9a-fA-F]{64,128})\b")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_EXACT_SEMVER = re.compile(r"=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
_NPM_RANGE = re.compile(r"[A-Za-z0-9 .*+^~<>=|_-]{1,128}")
_POETRY_EXACT = re.compile(r"==?\s*\d+(?:\.\d+)*(?:[.-]?(?:a|b|rc|post|dev)\d*)*|\d+(?:\.\d+)*")
_INTEGRITY = re.compile(r"(sha512|sha384|sha256|sha1)-[A-Za-z0-9+/]+={0,2}")


class _Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version_spec: Optional[str]
    source_kind: str
    pinned: bool
    hashed: bool
    scope: str
    source_file: str
    line: Optional[int]
    #: From a lockfile (the resolved set) rather than a declaration.
    lockfile: bool
    #: The lockfile of the same directory that resolves this declaration.
    locked_by: Optional[str] = None
    effectively_pinned: bool = False
    effectively_hashed: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Manifest:
    path: str
    kind: str
    status: str
    error: Optional[str] = None
    dependency_count: int = 0
    flags: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "kind": self.kind, "status": self.status, "error": self.error,
                "dependency_count": self.dependency_count, "flags": sorted(set(self.flags))}


@dataclass
class Inventory:
    manifests: List[Manifest]
    dependencies: List[Dependency]
    truncated: bool
    publisher_trust: str
    signature_files: List[str]

    @property
    def complete(self) -> bool:
        return not self.truncated and all(m.status == "parsed" for m in self.manifests)

    @property
    def unpinned_count(self) -> int:
        return sum(1 for d in self.dependencies if not d.effectively_pinned)

    @property
    def unhashed_count(self) -> int:
        return sum(1 for d in self.dependencies if not d.effectively_hashed)

    def summary(self) -> Dict[str, Any]:
        return {
            "format": FORMAT_VERSION,
            "publisher_trust": self.publisher_trust,
            "signature_files": list(self.signature_files),
            "complete": self.complete,
            "truncated": self.truncated,
            "manifest_count": len(self.manifests),
            "dependency_count": len(self.dependencies),
            "unpinned_count": self.unpinned_count,
            "unhashed_count": self.unhashed_count,
        }

    def as_dict(self) -> Dict[str, Any]:
        return {**self.summary(), "manifests": [m.as_dict() for m in self.manifests],
                "dependencies": [d.as_dict() for d in self.dependencies]}


# ----------------------------------------------------------------------------- detection


def manifest_kind(path: str) -> Optional[Tuple[str, bool]]:
    """`(kind, supported)` of a manifest at `path`, or None."""
    parts = path.split("/")
    base = parts[-1]
    if _VENDORED_DIRS & set(parts[:-1]):
        if base in _SUPPORTED or base in _UNSUPPORTED or _REQUIREMENTS.fullmatch(base):
            return "vendored_package", False
        return None
    if _REQUIREMENTS.fullmatch(base) or (len(parts) > 1 and parts[-2] == "requirements" and base.endswith(".txt")):
        return "requirements_txt", True
    if base in _SUPPORTED:
        return _SUPPORTED[base], True
    if base in _UNSUPPORTED:
        return _UNSUPPORTED[base], False
    return None


def _is_signature(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    return base in _SIGNATURE_NAMES or base.lower().endswith(_SIGNATURE_SUFFIXES)


# ----------------------------------------------------------------------------- bounds


def _check_size(text: str) -> None:
    if len(text) > MAX_FILE_BYTES or len(text.encode("utf-8", "surrogatepass")) > MAX_FILE_BYTES:
        raise _Refused("too_large")


def _check_depth(text: str, *, toml: bool) -> None:
    """Refuse nesting past `MAX_DEPTH` before a recursive parser sees it.
    Brackets inside strings (JSON: "..."; TOML: the four string forms) and
    TOML comments are not counted."""
    depth = 0
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' or (toml and c == "'"):
            triple = toml and text.startswith(c * 3, i)
            end = c * 3 if triple else c
            i += len(end)
            while i < n:
                if text[i] == "\\" and c == '"':
                    i += 2
                    continue
                if text.startswith(end, i):
                    i += len(end)
                    break
                if not triple and text[i] == "\n" and toml:
                    break
                i += 1
            continue
        if toml and c == "#":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if c in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise _Refused("too_deep")
        elif c in "]}":
            depth -= 1
        i += 1


def _load_json(text: str) -> Any:
    _check_size(text)
    _check_depth(text, toml=False)
    try:
        return json.loads(text)
    except RecursionError:
        raise _Refused("too_deep")
    except ValueError:
        raise _Refused("invalid_syntax")


def _load_toml(text: str) -> Dict[str, Any]:
    _check_size(text)
    _check_depth(text, toml=True)
    try:
        return tomllib.loads(text)
    except RecursionError:
        raise _Refused("too_deep")
    except (tomllib.TOMLDecodeError, ValueError):
        raise _Refused("invalid_syntax")


# ----------------------------------------------------------------------------- names and specs


def _pypi_name(name: str) -> Optional[str]:
    if not isinstance(name, str) or len(name) > MAX_NAME or not _PY_NAME.fullmatch(name):
        return None
    return re.sub(r"[-_.]+", "-", name).lower()


def _npm_name(name: str) -> Optional[str]:
    if not isinstance(name, str) or not name or len(name) > MAX_NAME:
        return None
    low = name.lower()
    return low if _NPM_NAME.fullmatch(low) else None


def normalise_name(ecosystem: Optional[str], name: str) -> Optional[str]:
    """A package name as the inventory stores it (PEP 503 for pypi, lower case
    for npm); None when it is not a valid name of that ecosystem (either, for
    `None`)."""
    if ecosystem == "npm":
        return _npm_name(name)
    if ecosystem == "pypi":
        return _pypi_name(name)
    return _pypi_name(name) or _npm_name(name)


def _url_kind(url: str) -> Tuple[str, bool]:
    """(source kind, pinned) of a direct reference, from its form only."""
    u = url.strip()
    low = u.lower()
    if low.startswith(("git+", "hg+", "svn+", "bzr+", "git://", "git@", "github:", "gitlab:", "bitbucket:",
                       "gist:")) or low.endswith(".git"):
        ref = re.split(r"[@#]", u.rsplit("/", 1)[-1])
        tail = u.split("#", 1)[1] if "#" in u else ""
        candidates = [ref[-1] if len(ref) > 1 else "", tail.split("&", 1)[0]]
        at = u.rsplit("@", 1)[-1].split("#", 1)[0] if "@" in u.split("://", 1)[-1] else ""
        candidates.append(at)
        return "vcs", any(_COMMIT.fullmatch(x.strip()) for x in candidates if x)
    if low.startswith(("file:", "link:", "./", "../", "/", "~/")):
        return "path", False
    if low.startswith("workspace:"):
        return "workspace", False
    return "url", False


def _py_spec(spec: Optional[str]) -> Tuple[Optional[str], bool]:
    """(normalised spec, pinned) of a PEP 440 specifier set."""
    if not spec:
        return None, False
    clauses = _PY_CLAUSE.findall(spec)
    norm = ",".join(op + v for op, v in clauses)
    if not clauses or len(norm) > MAX_SPEC:
        return None, False
    pinned = len(clauses) == 1 and clauses[0][0] in ("==", "===") and "*" not in clauses[0][1]
    return norm, pinned


@dataclass
class _Parsed:
    """A PEP 508 requirement as the inventory keeps it."""

    name: str
    spec: Optional[str]
    kind: str
    pinned: bool


def _pep508(text: str) -> Optional[_Parsed]:
    if not isinstance(text, str) or len(text) > 4096:
        return None
    m = _PY_REQ.fullmatch(text.strip())
    if not m:
        return None
    name = _pypi_name(m.group("name"))
    if name is None:
        return None
    if m.group("url"):
        kind, pinned = _url_kind(m.group("url")[1:].strip())
        return _Parsed(name, None, kind, pinned)
    spec, pinned = _py_spec(m.group("spec"))
    if m.group("spec") and spec is None:
        return None
    return _Parsed(name, spec, "registry", pinned)


# ----------------------------------------------------------------------------- parsers


class _Sink:
    """Collects one manifest's dependencies and problems."""

    def __init__(self, manifest: Manifest, ecosystem: str, lockfile: bool) -> None:
        self.m = manifest
        self.ecosystem = ecosystem
        self.lockfile = lockfile
        self.items: List[Dependency] = []
        self.invalid = False

    def add(self, name: Optional[str], spec: Optional[str], kind: str, pinned: bool, hashed: bool, scope: str,
            line: Optional[int] = None) -> None:
        if name is None:
            self.invalid = True
            return
        self.items.append(Dependency(
            ecosystem=self.ecosystem, name=name, version_spec=spec, source_kind=kind, pinned=pinned, hashed=hashed,
            scope=scope, source_file=self.m.path, line=line, lockfile=self.lockfile))

    def bad(self) -> None:
        self.invalid = True

    def flag(self, f: str) -> None:
        self.m.flags.append(f)


_REQ_OPTIONS_INCLUDE = ("-r", "--requirement", "-c", "--constraint")
_REQ_OPTIONS_INDEX = ("-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--trusted-host",
                      "--no-index")
_REQ_OPTIONS_OTHER = ("--pre", "--no-binary", "--only-binary", "--prefer-binary", "--require-hashes",
                      "--use-feature", "--no-deps")


def _logical_lines(text: str) -> Iterable[Tuple[int, str]]:
    """Requirement lines with continuations joined and comments removed, with
    the number of the line each starts on."""
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        line = raw
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        yield start, buf
        buf = ""
    if buf:
        yield start, buf


def _strip_comment(line: str) -> str:
    m = re.search(r"(^|\s)#", line)
    return line[: m.start()] if m else line


def _requirements(text: str, sink: _Sink) -> None:
    _check_size(text)
    for line_no, raw in _logical_lines(text):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line.startswith("-"):
            opt = line.split(None, 1)[0].split("=", 1)[0]
            if opt in _REQ_OPTIONS_INCLUDE:
                sink.flag("include")
            elif opt in _REQ_OPTIONS_INDEX:
                sink.flag("custom_index")
            elif opt in ("-e", "--editable"):
                sink.flag("editable")
                target = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
                kind, pinned = _url_kind(target)
                egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
                name = _pypi_name(egg.group(1)) if egg else None
                sink.add(name, None, kind, pinned, False, "runtime", line_no)
            elif opt in _REQ_OPTIONS_OTHER:
                if opt == "--require-hashes":
                    sink.flag("require_hashes")
            else:
                sink.bad()
            continue
        hashes = _HASH_OPTION.findall(" " + line)
        body = _HASH_OPTION.sub("", " " + line).strip()
        if re.search(r"\s--?[A-Za-z]", " " + body):
            sink.bad()  # an option this inventory does not know, on a requirement
            continue
        req = _pep508(body)
        if req is None:
            if re.match(r"[a-z][a-z0-9+.-]*://|\.{0,2}/", body):
                sink.flag("unnamed_reference")
            sink.bad()
            continue
        if req.kind != "registry":
            sink.flag("direct_reference")
        sink.add(req.name, req.spec, req.kind, req.pinned, bool(hashes), "runtime", line_no)


def _pep508_list(values: Any, sink: _Sink, scope: str) -> None:
    if not isinstance(values, list):
        sink.bad()
        return
    for v in values:
        if isinstance(v, dict) and set(v) == {"include-group"}:
            continue  # PEP 735: the group's own entries are read with it
        req = _pep508(v) if isinstance(v, str) else None
        if req is None:
            sink.bad()
            continue
        sink.add(req.name, req.spec, req.kind, req.pinned, False, scope)


def _poetry_or_pipfile_table(table: Any, sink: _Sink, scope: str, *, poetry: bool) -> None:
    if not isinstance(table, dict):
        sink.bad()
        return
    for raw_name, value in table.items():
        if poetry and raw_name.lower() == "python":
            continue
        name = _pypi_name(raw_name)
        this_scope = scope
        if isinstance(value, list):  # Poetry's multiple-constraints form
            sink.add(name, None, "registry", False, False, scope)
            continue
        if isinstance(value, dict):
            if value.get("optional") is True:
                this_scope = "optional"
            source = next((k for k in ("git", "hg", "svn", "bzr", "url", "path", "file") if k in value), None)
            if source is not None:
                kind = "vcs" if source in ("git", "hg", "svn", "bzr") else ("url" if source == "url" else "path")
                ref = next((value.get(k) for k in ("rev", "ref", "tag", "branch") if isinstance(value.get(k), str)),
                           "")
                sink.add(name, None, kind, kind == "vcs" and bool(_COMMIT.fullmatch(ref)), False, this_scope)
                continue
            value = value.get("version", "*")
        if not isinstance(value, str):
            sink.bad()
            continue
        v = value.strip()
        if v in ("", "*"):
            sink.add(name, None, "registry", False, False, this_scope)
            continue
        if len(v) > MAX_SPEC or not re.fullmatch(r"[A-Za-z0-9 .*+!=<>~^|,_-]+", v):
            sink.bad()
            continue
        pinned = bool(_POETRY_EXACT.fullmatch(v)) if poetry else bool(re.fullmatch(r"===?\s*[A-Za-z0-9.+!_-]+", v))
        spec = v.replace(" ", "")
        if pinned and spec[0].isdigit():
            spec = "==" + spec  # Poetry's bare version is an exact one
        sink.add(name, spec, "registry", pinned, False, this_scope)


def _pyproject(text: str, sink: _Sink) -> None:
    doc = _load_toml(text)
    project = doc.get("project", {})
    if isinstance(project, dict):
        if "dependencies" in project:
            _pep508_list(project["dependencies"], sink, "runtime")
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for values in optional.values():
                _pep508_list(values, sink, "optional")
        else:
            sink.bad()
    groups = doc.get("dependency-groups", {})
    if isinstance(groups, dict):
        for values in groups.values():
            _pep508_list(values, sink, "dev")
    else:
        sink.bad()
    build = doc.get("build-system", {})
    if isinstance(build, dict) and "requires" in build:
        _pep508_list(build["requires"], sink, "build")
    poetry = doc.get("tool", {}).get("poetry", {}) if isinstance(doc.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        if "dependencies" in poetry:
            _poetry_or_pipfile_table(poetry["dependencies"], sink, "runtime", poetry=True)
        if "dev-dependencies" in poetry:
            _poetry_or_pipfile_table(poetry["dev-dependencies"], sink, "dev", poetry=True)
        group = poetry.get("group", {})
        if isinstance(group, dict):
            for g in group.values():
                if isinstance(g, dict) and "dependencies" in g:
                    _poetry_or_pipfile_table(g["dependencies"], sink, "dev", poetry=True)


def _setup_cfg(text: str, sink: _Sink) -> None:
    _check_size(text)
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(text)
    except configparser.Error:
        raise _Refused("invalid_syntax")

    def entries(value: str) -> List[str]:
        return [x.strip() for x in value.replace(";", "\n;").splitlines() if x.strip() and not x.startswith(";")]

    if cp.has_section("options"):
        for key, scope in (("install_requires", "runtime"), ("setup_requires", "build")):
            if cp.has_option("options", key):
                _pep508_list(entries(cp.get("options", key)), sink, scope)
    if cp.has_section("options.extras_require"):
        for _k, value in cp.items("options.extras_require"):
            _pep508_list(entries(value), sink, "optional")


def _pipfile(text: str, sink: _Sink) -> None:
    doc = _load_toml(text)
    for key, scope in (("packages", "runtime"), ("dev-packages", "dev")):
        if key in doc:
            _poetry_or_pipfile_table(doc[key], sink, scope, poetry=False)


def _pipfile_lock(text: str, sink: _Sink) -> None:
    doc = _load_json(text)
    if not isinstance(doc, dict):
        raise _Refused("invalid_structure")
    for key, scope in (("default", "runtime"), ("develop", "dev")):
        section = doc.get(key, {})
        if not isinstance(section, dict):
            sink.bad()
            continue
        for raw_name, entry in section.items():
            if not isinstance(entry, dict):
                sink.bad()
                continue
            name = _pypi_name(raw_name)
            hashes = entry.get("hashes") or []
            hashed = isinstance(hashes, list) and any(
                isinstance(h, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", h) for h in hashes)
            source = next((k for k in ("git", "hg", "svn", "bzr", "path", "file") if k in entry), None)
            if source is not None:
                kind = "vcs" if source in ("git", "hg", "svn", "bzr") else "path"
                ref = entry.get("ref") if isinstance(entry.get("ref"), str) else ""
                sink.add(name, None, kind, kind == "vcs" and bool(_COMMIT.fullmatch(ref)), hashed, scope)
                continue
            spec, pinned = _py_spec(entry.get("version") if isinstance(entry.get("version"), str) else None)
            sink.add(name, spec, "registry", pinned, hashed, scope)


def _toml_lock(text: str, sink: _Sink, *, uv: bool) -> None:
    doc = _load_toml(text)
    packages = doc.get("package", [])
    if not isinstance(packages, list):
        raise _Refused("invalid_structure")
    legacy_files = doc.get("metadata", {}).get("files", {}) if isinstance(doc.get("metadata"), dict) else {}
    for p in packages:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            sink.bad()
            continue
        source = p.get("source", {}) if isinstance(p.get("source"), dict) else {}
        if uv and ("editable" in source or "virtual" in source):
            continue  # the project itself, or a member of its workspace
        name = _pypi_name(p["name"])
        version = p.get("version") if isinstance(p.get("version"), str) else None
        spec = version if version and len(version) <= MAX_SPEC and re.fullmatch(_PY_VERSION, version) else None
        if uv:
            digests = [p.get("sdist", {}).get("hash")] if isinstance(p.get("sdist"), dict) else []
            digests += [w.get("hash") for w in p.get("wheels", []) if isinstance(w, dict)] \
                if isinstance(p.get("wheels"), list) else []
        else:
            files = p.get("files")
            if files is None and isinstance(legacy_files, dict):
                files = legacy_files.get(p["name"])
            digests = [f.get("hash") for f in files if isinstance(f, dict)] if isinstance(files, list) else []
        hashed = any(isinstance(h, str) and re.fullmatch(r"sha(256|384|512):[0-9a-f]{64,128}", h) for h in digests)
        kind = "registry"
        pinned = spec is not None
        if uv and source:
            if "git" in source:
                kind, pinned = "vcs", bool(_COMMIT.fullmatch(str(source["git"]).rsplit("#", 1)[-1]))
            elif "url" in source:
                kind, pinned = "url", False
            elif "path" in source or "directory" in source:
                kind, pinned = "path", False
        elif not uv and isinstance(p.get("source"), dict):
            t = p["source"].get("type")
            if t == "git":
                ref = p["source"].get("resolved_reference")
                kind, pinned = "vcs", isinstance(ref, str) and bool(_COMMIT.fullmatch(ref))
            elif t == "url":
                kind, pinned = "url", False
            elif t in ("directory", "file"):
                kind, pinned = "path", False
        scope = "dev" if p.get("category") == "dev" else "runtime"
        sink.add(name, spec if kind == "registry" else None, kind, pinned, hashed, scope)


def _npm_spec(value: Any) -> Tuple[Optional[str], str, bool, bool]:
    """(spec, source kind, pinned, valid) of a package.json version."""
    if not isinstance(value, str):
        return None, "registry", False, False
    v = value.strip()
    low = v.lower()
    if low.startswith("npm:"):
        return None, "alias", False, True
    if low.startswith("workspace:"):
        return None, "workspace", False, True
    if "://" in v or low.startswith(("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "gist:", "file:",
                                     "link:", "./", "../", "/", "~/")):
        kind, pinned = _url_kind(v)
        return None, kind, pinned, True
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(#\S+)?", v):  # GitHub shorthand
        ref = v.split("#", 1)[1] if "#" in v else ""
        return None, "vcs", bool(_COMMIT.fullmatch(ref)), True
    if not v:
        return None, "registry", False, True
    if len(v) > MAX_SPEC or not _NPM_RANGE.fullmatch(v):
        return None, "registry", False, False
    return v, "registry", bool(_EXACT_SEMVER.fullmatch(v)), True


def _package_json(text: str, sink: _Sink) -> None:
    doc = _load_json(text)
    if not isinstance(doc, dict):
        raise _Refused("invalid_structure")
    for key, scope in (("dependencies", "runtime"), ("devDependencies", "dev"),
                       ("optionalDependencies", "optional"), ("peerDependencies", "peer")):
        section = doc.get(key, {})
        if not isinstance(section, dict):
            sink.bad()
            continue
        for raw_name, value in section.items():
            spec, kind, pinned, valid = _npm_spec(value)
            if not valid:
                sink.bad()
                continue
            sink.add(_npm_name(raw_name), spec, kind, pinned, False, scope)


def _npm_lock_entry(name: Optional[str], entry: Dict[str, Any], sink: _Sink) -> None:
    version = entry.get("version") if isinstance(entry.get("version"), str) else ""
    resolved = entry.get("resolved") if isinstance(entry.get("resolved"), str) else ""
    integrity = entry.get("integrity") if isinstance(entry.get("integrity"), str) else ""
    hashed = bool(integrity) and all(_INTEGRITY.fullmatch(x) for x in integrity.split())
    scope = "dev" if entry.get("dev") is True or entry.get("devOptional") is True else (
        "optional" if entry.get("optional") is True else "runtime")
    for ref in (resolved, version):
        if ref and (ref.startswith(("git", "file:", "link:"))
                    or ("://" in ref and not ref.startswith("https://registry."))):
            kind, pinned = _url_kind(ref)
            if kind != "url" or not ref.startswith(("http://", "https://")):
                sink.add(name, None, kind, pinned, hashed, scope)
                return
    spec = version if version and len(version) <= MAX_SPEC and _EXACT_SEMVER.fullmatch(version) else None
    if version and spec is None:
        sink.bad()
        return
    sink.add(name, spec, "registry", spec is not None, hashed, scope)


def _package_lock(text: str, sink: _Sink) -> None:
    doc = _load_json(text)
    if not isinstance(doc, dict):
        raise _Refused("invalid_structure")
    version = doc.get("lockfileVersion")
    if version in (2, 3) and isinstance(doc.get("packages"), dict):
        for key, entry in doc["packages"].items():
            if key == "" or not isinstance(entry, dict):
                continue
            if "node_modules/" not in key or entry.get("link") is True:
                continue  # a workspace member, or a link to one
            _npm_lock_entry(_npm_name(key.rsplit("node_modules/", 1)[1]), entry, sink)
        return
    if version == 1 or (version is None and isinstance(doc.get("dependencies"), dict)):
        def walk(deps: Any, depth: int) -> None:
            if not isinstance(deps, dict):
                sink.bad()
                return
            if depth > MAX_DEPTH:
                sink.m.error = "too_deep"
                sink.bad()
                return
            for raw_name, entry in deps.items():
                if not isinstance(entry, dict):
                    sink.bad()
                    continue
                _npm_lock_entry(_npm_name(raw_name), entry, sink)
                if "dependencies" in entry:
                    walk(entry["dependencies"], depth + 1)
        walk(doc.get("dependencies", {}), 1)
        return
    raise _Refused("unsupported_version")


_PARSERS = {
    "requirements_txt": ("pypi", False, _requirements),
    "pyproject_toml": ("pypi", False, _pyproject),
    "setup_cfg": ("pypi", False, _setup_cfg),
    "pipfile": ("pypi", False, _pipfile),
    "pipfile_lock": ("pypi", True, _pipfile_lock),
    "poetry_lock": ("pypi", True, lambda t, s: _toml_lock(t, s, uv=False)),
    "uv_lock": ("pypi", True, lambda t, s: _toml_lock(t, s, uv=True)),
    "package_json": ("npm", False, _package_json),
    "package_lock_json": ("npm", True, _package_lock),
}


# ----------------------------------------------------------------------------- build


def _dirname(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _cover(deps: List[Dependency], manifests: Dict[str, Manifest]) -> List[Dependency]:
    """Each declaration resolved by a lockfile of its directory, and the
    effective pinning and hashing."""
    locks: Dict[Tuple[str, str], List[Tuple[str, Dict[str, Dependency]]]] = {}
    for path, m in sorted(manifests.items()):
        if m.kind in _LOCKS and m.status in ("parsed", "partial"):
            entries: Dict[str, Dependency] = {}
            for d in deps:
                if d.source_file == path:
                    entries.setdefault(d.name, d)
            for decl_kind in _LOCKS[m.kind]:
                locks.setdefault((_dirname(path), decl_kind), []).append((path, entries))
    out: List[Dependency] = []
    for d in deps:
        locked_by, lock_entry = None, None
        if not d.lockfile:
            kind = manifests[d.source_file].kind
            for path, entries in locks.get((_dirname(d.source_file), kind), []):
                if d.name in entries:
                    locked_by, lock_entry = path, entries[d.name]
                    break
        pinned = d.pinned or bool(lock_entry and lock_entry.pinned)
        hashed = d.hashed or bool(lock_entry and lock_entry.hashed)
        out.append(Dependency(**{**d.as_dict(), "locked_by": locked_by, "effectively_pinned": pinned,
                                 "effectively_hashed": hashed}))
    return out


def build(files: Iterable[Tuple[str, str]]) -> Inventory:
    """The inventory of a version's files (`(path, text)` pairs)."""
    found: List[Tuple[str, str, bool, str]] = []
    signatures: List[str] = []
    for path, content in files:
        if not isinstance(path, str):
            continue
        if _is_signature(path):
            signatures.append(path)
        k = manifest_kind(path)
        if k is not None:
            found.append((path, k[0], k[1], content if isinstance(content, str) else ""))
    found.sort(key=lambda x: x[0].encode())
    truncated = len(found) > MAX_MANIFESTS
    found = found[:MAX_MANIFESTS]

    manifests: Dict[str, Manifest] = {}
    deps: List[Dependency] = []
    for path, kind, supported, text in found:
        m = Manifest(path=path, kind=kind, status="unsupported")
        manifests[path] = m
        if not supported:
            continue
        ecosystem, lockfile, parse = _PARSERS[kind]
        sink = _Sink(m, ecosystem, lockfile)
        try:
            parse(text, sink)
        except _Refused as r:
            m.status, m.error = "refused", r.code
            continue
        except RecursionError:
            m.status, m.error = "refused", "too_deep"
            continue
        m.status = "partial" if sink.invalid else "parsed"
        if sink.invalid and m.error is None:
            m.error = "invalid_entry"
        room = MAX_DEPENDENCIES - len(deps)
        if len(sink.items) > room:
            truncated = True
        kept = sink.items[:max(room, 0)]
        m.dependency_count = len(kept)
        deps.extend(kept)

    deps = _cover(deps, manifests)
    deps.sort(key=lambda d: (d.source_file.encode(), d.line or 0, d.ecosystem, d.name, d.scope,
                             d.version_spec or "", d.source_kind))
    signatures = sorted(set(signatures), key=str.encode)
    return Inventory(
        manifests=[manifests[p] for p in sorted(manifests, key=str.encode)],
        dependencies=deps,
        truncated=truncated,
        publisher_trust="unknown" if signatures else "unsigned",
        signature_files=signatures[:MAX_SIGNATURE_FILES],
    )
