# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The dependency inventory of a skill's files, without a database.

* Manifests and lockfiles are found by name anywhere in the bundle:
  requirements*.txt (and requirements*.in, and .txt files under a
  requirements/ directory), pyproject.toml, setup.cfg, Pipfile,
  Pipfile.lock, poetry.lock, uv.lock, package.json, package-lock.json and
  npm-shrinkwrap.json. Others it cannot read without executing or with a
  format it does not parse (setup.py, yarn.lock, pnpm-lock.yaml, go.mod,
  Cargo.toml, ...) are listed as `unsupported`, so the inventory says it is
  incomplete instead of saying nothing.
* Each dependency: ecosystem, name (normalised), version spec, source kind,
  pinned, hashed, scope, the file and line. A declaration that a lockfile of
  the same directory resolves is covered by it (`locked_by`): only a
  dependency neither pinned nor locked is unpinned; only one neither hashed
  nor locked with a hash is unhashed.
* Parsing is strict and bounded: each file at most 1 MiB, at most 64
  manifests and 5000 dependencies, JSON nested at most 64 deep, names and
  specs validated; a file that does not parse is `refused` with a code, an
  entry that does not validate makes its manifest `partial`. Nothing is ever
  executed, and nothing of a URL (which can carry a credential) is kept.
* Publisher trust: `unsigned` (no signature material), `unknown` (signature
  material that this release does not verify); `verified` and `invalid` are
  never produced before signature verification exists.
"""

from __future__ import annotations

import json

import pytest

from app.services.agent_skill_admission import inventory as I


def build(**files):
    return I.build([(path.replace("__", "/"), content) for path, content in files.items()])


def deps(inv, path=None):
    return [d for d in inv.dependencies if path is None or d.source_file == path]


def one(inv, name):
    found = [d for d in inv.dependencies if d.name == name]
    assert len(found) == 1, (name, found)
    return found[0]


# -- requirements.txt ----------------------------------------------------------


REQS = """\
# a comment
PyYAML==6.0.4 \\
    --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
requests>=2.31  # a range
Flask[async] == 3.1.0 ; python_version >= "3.10"
numpy===2.5.5
pandas==2.*
attrs
-r other.txt
--extra-index-url https://user:secret@index.example.invalid/simple
-e git+https://github.com/example/pkg.git@0123456789abcdef0123456789abcdef01234567#egg=pkg
mylib @ https://user:token@files.example.invalid/mylib-1.0.tar.gz
"""


def test_requirements_pins_hashes_options_and_never_a_url():
    inv = build(**{"requirements.txt": REQS})
    m = inv.manifests[0]
    assert (m.path, m.kind, m.status) == ("requirements.txt", "requirements_txt", "parsed")
    assert "custom_index" in m.flags and "include" in m.flags
    y = one(inv, "pyyaml")
    assert (y.ecosystem, y.version_spec, y.pinned, y.hashed, y.line, y.scope) == (
        "pypi", "==6.0.4", True, True, 2, "runtime")
    r = one(inv, "requests")
    assert (r.version_spec, r.pinned, r.hashed) == (">=2.31", False, False)
    f = one(inv, "flask")
    assert (f.version_spec, f.pinned) == ("==3.1.0", True)
    assert one(inv, "numpy").pinned
    assert not one(inv, "pandas").pinned
    a = one(inv, "attrs")
    assert (a.version_spec, a.pinned) == (None, False)
    vcs = one(inv, "pkg")
    assert (vcs.source_kind, vcs.version_spec, vcs.pinned) == ("vcs", None, True)
    url = one(inv, "mylib")
    assert (url.source_kind, url.version_spec, url.pinned) == ("url", None, False)
    text = json.dumps(inv.as_dict())
    for secret in ("secret", "token", "example.invalid", "github.com"):
        assert secret not in text, secret
    assert inv.unpinned_count == 4  # requests, pandas, attrs, mylib
    assert inv.complete


def test_requirements_files_are_found_by_name_anywhere():
    inv = build(**{"requirements-dev.txt": "pytest==9.0.0\n", "scripts__requirements.txt": "rich>=14\n",
                   "requirements__base.txt": "click==8.5.1\n", "requirements.in": "typer\n",
                   "notes.txt": "requests\n"})
    assert sorted(m.path for m in inv.manifests) == [
        "requirements-dev.txt", "requirements.in", "requirements/base.txt", "scripts/requirements.txt"]
    assert {d.name for d in inv.dependencies} == {"pytest", "rich", "click", "typer"}


def test_an_unknown_option_or_a_bad_name_makes_the_manifest_partial():
    inv = build(**{"requirements.txt": "good==1.0\n--frobnicate yes\nbad name==1\n"})
    m = inv.manifests[0]
    assert m.status == "partial" and m.error == "invalid_entry"
    assert [d.name for d in inv.dependencies] == ["good"]
    assert not inv.complete


# -- pyproject.toml, setup.cfg, Pipfile -----------------------------------------


PYPROJECT = """
[build-system]
requires = ["setuptools>=70"]

[project]
name = "x"
dependencies = ["httpx==0.28.1", "pydantic>=2"]

[project.optional-dependencies]
cli = ["typer==0.23.2"]

[dependency-groups]
dev = ["pytest>=9", {include-group = "lint"}]
lint = ["ruff==0.15.0"]

[tool.poetry.dependencies]
python = "^3.12"
rich = "15.0.0"
tomli = {version = "^2.0", optional = true}
mypkg = {git = "https://github.com/example/mypkg.git", rev = "main"}
"""


def test_pyproject_declarations_with_their_scope():
    inv = build(**{"pyproject.toml": PYPROJECT})
    assert inv.manifests[0].status == "parsed"
    got = {(d.name, d.scope, d.version_spec, d.pinned) for d in inv.dependencies}
    assert got == {
        ("setuptools", "build", ">=70", False),
        ("httpx", "runtime", "==0.28.1", True),
        ("pydantic", "runtime", ">=2", False),
        ("typer", "optional", "==0.23.2", True),
        ("pytest", "dev", ">=9", False),
        ("ruff", "dev", "==0.15.0", True),
        ("rich", "runtime", "==15.0.0", True),
        ("tomli", "optional", "^2.0", False),
        ("mypkg", "runtime", None, False),
    }
    assert all(not d.hashed for d in inv.dependencies)
    assert one(inv, "mypkg").source_kind == "vcs"


def test_setup_cfg_is_read_without_executing_anything():
    cfg = "[options]\ninstall_requires =\n    requests==2.34.2\n    idna\nsetup_requires = wheel\n" \
          "[options.extras_require]\nfast = orjson>=3\n"
    inv = build(**{"setup.cfg": cfg, "setup.py": "import os; os.system('touch /tmp/pwned')\n"})
    kinds = {m.path: (m.kind, m.status) for m in inv.manifests}
    assert kinds == {"setup.cfg": ("setup_cfg", "parsed"), "setup.py": ("setup_py", "unsupported")}
    assert {(d.name, d.scope, d.pinned) for d in inv.dependencies} == {
        ("requests", "runtime", True), ("idna", "runtime", False), ("wheel", "build", False),
        ("orjson", "optional", False)}
    assert not inv.complete


def test_pipfile_and_its_lock():
    pipfile = '[packages]\nrequests = "*"\nrich = "==15.0.0"\n[dev-packages]\npytest = {version = ">=9"}\n'
    lock = json.dumps({"_meta": {"hash": {"sha256": "x"}}, "default": {
        "requests": {"version": "==2.34.2", "hashes": ["sha256:" + "a" * 64]},
        "rich": {"version": "==15.0.0", "hashes": []}},
        "develop": {"pytest": {"version": "==9.0.0", "hashes": ["sha256:" + "b" * 64]}}})
    inv = build(Pipfile=pipfile, **{"Pipfile.lock": lock})
    decl = {d.name: d for d in deps(inv, "Pipfile")}
    assert decl["requests"].locked_by == "Pipfile.lock" and not decl["requests"].pinned
    assert decl["requests"].effectively_pinned and decl["requests"].effectively_hashed
    assert decl["rich"].effectively_pinned and not decl["rich"].effectively_hashed
    locked = {d.name: d for d in deps(inv, "Pipfile.lock")}
    assert locked["pytest"].scope == "dev" and locked["pytest"].hashed and locked["pytest"].pinned
    assert inv.unpinned_count == 0
    assert inv.unhashed_count == 2  # rich in the Pipfile and in the lock


# -- poetry.lock, uv.lock --------------------------------------------------------


def test_poetry_and_uv_locks_pin_and_hash_and_cover_their_pyproject():
    pyproject = '[project]\nname = "x"\ndependencies = ["httpx>=0.28", "anyio"]\n'
    uv = """
version = 1
[[package]]
name = "x"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.example.invalid/httpx.tar.gz", hash = "sha256:%s" }

[[package]]
name = "anyio"
version = "4.16.0"
source = { git = "https://github.com/example/anyio?rev=main#0123456789abcdef0123456789abcdef01234567" }
""" % ("c" * 64)
    inv = build(**{"pyproject.toml": pyproject, "uv.lock": uv})
    lock = {d.name: d for d in deps(inv, "uv.lock")}
    assert set(lock) == {"httpx", "anyio"}  # the project itself is no dependency
    assert lock["httpx"].pinned and lock["httpx"].hashed and lock["httpx"].version_spec == "0.28.1"
    assert lock["anyio"].source_kind == "vcs" and lock["anyio"].pinned and not lock["anyio"].hashed
    decl = {d.name: d for d in deps(inv, "pyproject.toml")}
    assert decl["httpx"].locked_by == "uv.lock" and decl["httpx"].effectively_hashed
    poetry = """
[[package]]
name = "rich"
version = "15.0.0"
files = [{file = "rich-15.0.0-py3-none-any.whl", hash = "sha256:%s"}]

[[package]]
name = "pygments"
version = "2.21.0"
files = []
""" % ("d" * 64)
    inv = build(**{"poetry.lock": poetry})
    got = {d.name: (d.pinned, d.hashed) for d in inv.dependencies}
    assert got == {"rich": (True, True), "pygments": (True, False)}


# -- package.json, package-lock.json ------------------------------------------


def test_package_json_ranges_exact_versions_and_non_registry_sources():
    pkg = json.dumps({"name": "x", "dependencies": {
        "left-pad": "1.3.0", "lodash": "^4.17.21", "@scope/tool": "=2.0.0", "express": "latest",
        "mine": "git+https://user:tok@github.com/example/mine.git#0123456789abcdef0123456789abcdef01234567",
        "local": "file:../local", "aliased": "npm:other@1.0.0"},
        "devDependencies": {"jest": "~29.0.0"}, "peerDependencies": {"react": ">=18"},
        "optionalDependencies": {"fsevents": "2.3.3"}})
    inv = build(**{"package.json": pkg})
    got = {d.name: (d.scope, d.source_kind, d.version_spec, d.pinned) for d in inv.dependencies}
    assert got == {
        "left-pad": ("runtime", "registry", "1.3.0", True),
        "lodash": ("runtime", "registry", "^4.17.21", False),
        "@scope/tool": ("runtime", "registry", "=2.0.0", True),
        "express": ("runtime", "registry", "latest", False),
        "mine": ("runtime", "vcs", None, True),
        "local": ("runtime", "path", None, False),
        "aliased": ("runtime", "alias", None, False),
        "jest": ("dev", "registry", "~29.0.0", False),
        "react": ("peer", "registry", ">=18", False),
        "fsevents": ("optional", "registry", "2.3.3", True),
    }
    assert all(d.ecosystem == "npm" for d in inv.dependencies)
    assert "tok" not in json.dumps(inv.as_dict())


def test_package_lock_v3_and_v1_resolve_and_hash():
    v3 = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x", "dependencies": {"lodash": "^4.17.21"}},
        "node_modules/lodash": {"version": "4.17.21", "integrity": "sha512-" + "A" * 86 + "=="},
        "node_modules/@scope/tool": {"version": "2.0.0", "dev": True},
        "node_modules/a/node_modules/b": {"version": "1.0.0", "integrity": "sha512-" + "B" * 86 + "=="}}})
    inv = build(**{"package.json": json.dumps({"dependencies": {"lodash": "^4.17.21"}}),
                   "package-lock.json": v3})
    lock = {d.name: d for d in deps(inv, "package-lock.json")}
    assert set(lock) == {"lodash", "@scope/tool", "b"}
    assert lock["lodash"].pinned and lock["lodash"].hashed
    assert lock["@scope/tool"].scope == "dev" and not lock["@scope/tool"].hashed
    decl = deps(inv, "package.json")[0]
    assert decl.locked_by == "package-lock.json" and decl.effectively_pinned and decl.effectively_hashed
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "integrity": "sha1-abc=", "dependencies": {
            "b": {"version": "2.0.0", "dev": True}}}}})
    inv = build(**{"npm-shrinkwrap.json": v1})
    assert {(d.name, d.scope, d.hashed) for d in inv.dependencies} == {("a", "runtime", True), ("b", "dev", False)}


# -- bounds and strictness ------------------------------------------------------


@pytest.mark.parametrize("path,content,code", [
    ("package.json", "{not json", "invalid_syntax"),
    ("package.json", "[]", "invalid_structure"),
    ("package.json", "[" * 200 + "]" * 200, "too_deep"),
    ("pyproject.toml", "[project\n", "invalid_syntax"),
    ("pyproject.toml", "a = " + "[" * 2000 + "]" * 2000, "too_deep"),
    ("package-lock.json", json.dumps({"lockfileVersion": 9, "packages": {}}), "unsupported_version"),
    ("requirements.txt", "x" * (I.MAX_FILE_BYTES + 1), "too_large"),
])
def test_a_file_that_does_not_parse_is_refused_with_a_code(path, content, code):
    inv = build(**{path: content})
    m = inv.manifests[0]
    assert (m.status, m.error) == ("refused", code)
    assert inv.dependencies == [] and not inv.complete


def test_a_deep_npm_v1_tree_stops_at_the_depth_limit():
    tree = {"version": "1.0.0"}
    for _ in range(I.MAX_DEPTH + 5):
        tree = {"version": "1.0.0", "dependencies": {"x": tree}}
    inv = build(**{"package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"x": tree}})})
    assert inv.manifests[0].status in ("refused", "partial")
    assert not inv.complete


def test_the_dependency_and_manifest_caps_truncate_and_say_so():
    many = "".join(f"pkg{i}==1.0\n" for i in range(I.MAX_DEPENDENCIES + 10))
    inv = build(**{"requirements.txt": many})
    assert len(inv.dependencies) == I.MAX_DEPENDENCIES and inv.truncated and not inv.complete
    files = {f"d{i}__requirements.txt": "a==1\n" for i in range(I.MAX_MANIFESTS + 3)}
    inv = build(**files)
    assert len(inv.manifests) == I.MAX_MANIFESTS and inv.truncated


def test_unsupported_and_vendored_manifests_are_listed():
    inv = build(**{"yarn.lock": "x", "pnpm-lock.yaml": "x", "go.mod": "module x", "Cargo.toml": "[package]",
                   "node_modules__left-pad__package.json": "{}"})
    assert {(m.path, m.status) for m in inv.manifests} == {
        ("yarn.lock", "unsupported"), ("pnpm-lock.yaml", "unsupported"), ("go.mod", "unsupported"),
        ("Cargo.toml", "unsupported"), ("node_modules/left-pad/package.json", "unsupported")}
    assert {m.kind for m in inv.manifests if m.path.startswith("node_modules")} == {"vendored_package"}
    assert not inv.complete


def test_no_manifest_is_an_empty_complete_inventory():
    inv = build(**{"SKILL.md": "# x", "scripts__run.py": "print(1)"})
    assert inv.manifests == [] and inv.dependencies == [] and inv.complete
    assert (inv.unpinned_count, inv.unhashed_count) == (0, 0)


def test_the_inventory_is_the_same_for_the_same_files_in_any_order():
    a = I.build([("requirements.txt", "b==1\na>=2\n"), ("package.json", '{"dependencies": {"z": "1.0.0"}}')])
    b = I.build([("package.json", '{"dependencies": {"z": "1.0.0"}}'), ("requirements.txt", "b==1\na>=2\n")])
    assert a.as_dict() == b.as_dict()


# -- publisher trust ----------------------------------------------------------


def test_publisher_trust_is_unsigned_or_unknown_never_verified():
    assert build(**{"SKILL.md": "# x"}).publisher_trust == "unsigned"
    for name in ("SKILL.md.sig", "skill.sigstore.json", "attestation.intoto.jsonl", "MANIFEST.asc",
                 "bundle.sigstore", "statement.dsse"):
        inv = build(**{"SKILL.md": "# x", name: "x"})
        assert inv.publisher_trust == "unknown", name
        assert inv.signature_files == [name]
    assert set(I.PUBLISHER_TRUST) == {"verified", "unsigned", "unknown", "invalid"}


def test_hostile_input_never_raises_and_never_yields_a_url_or_garbage_name():
    import random

    rnd = random.Random(20261125)
    alphabet = "[]{}\"'=:,#@/\\\n -_.^~<>*0123456789abcdefABCDEF\u0000\u202e"
    names = ["requirements.txt", "pyproject.toml", "setup.cfg", "Pipfile", "Pipfile.lock", "poetry.lock",
             "uv.lock", "package.json", "package-lock.json"]
    for _ in range(400):
        text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 300)))
        inv = build(**{rnd.choice(names): text})
        for m in inv.manifests:
            assert m.status in I.STATUSES
        for d in inv.dependencies:
            assert d.ecosystem in I.ECOSYSTEMS and d.scope in I.SCOPES and d.source_kind in I.SOURCE_KINDS
            assert "://" not in (d.version_spec or "") and "\u0000" not in d.name


# -- the admission requirement --------------------------------------------------


def test_dependency_pinning_is_off_by_default_and_strict_when_on():
    from pydantic import ValidationError

    from app.constants.agent_skill_admission import POLICY_ORIGINS, SkillOrigin
    from app.services.agent_skill_admission import policy as P
    from app.services.agent_skill_admission.dependencies import InventoryView, pinning_state

    for origin in POLICY_ORIGINS:
        assert P.DEFAULT_POLICY.rule(origin).dependency_pinning == "off"
    stored = json.loads(json.dumps(P.DEFAULT_POLICY.stored()))
    stored["origins"]["git"]["dependency_pinning"] = "pinned_and_hashed"
    assert P.AdmissionPolicy.model_validate(stored).rule(SkillOrigin.GIT).dependency_pinning == "pinned_and_hashed"
    stored["origins"]["git"]["dependency_pinning"] = "loose"
    with pytest.raises(ValidationError):
        P.AdmissionPolicy.model_validate(stored)

    def view(**files):
        b = build(**files)
        return InventoryView(stored=False, content_hash=None, summary=b.summary(), manifests=[], dependencies=[])

    pinned = view(**{"requirements.txt": "a==1.0 --hash=sha256:" + "a" * 64 + "\n"})
    assert pinning_state(pinned, "pinned") == (True, "pinned", None)
    assert pinning_state(pinned, "pinned_and_hashed") == (True, "pinned_and_hashed", None)
    unhashed = view(**{"requirements.txt": "a==1.0\n"})
    assert pinning_state(unhashed, "pinned")[0]
    assert pinning_state(unhashed, "pinned_and_hashed")[:2] == (False, "unhashed")
    ranged = view(**{"requirements.txt": "a>=1.0\n"})
    assert pinning_state(ranged, "pinned")[:2] == (False, "unpinned")
    unsupported = view(**{"yarn.lock": "x"})
    assert pinning_state(unsupported, "pinned")[:2] == (False, "inventory_incomplete")
    assert pinning_state(view(), "pinned_and_hashed") == (True, "pinned_and_hashed", None)
