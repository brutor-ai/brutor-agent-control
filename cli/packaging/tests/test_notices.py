# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The third-party licences file every release file carries (cli/THIRD_PARTY_LICENSES, written by
scripts/third-party-licenses.sh with cargo-about) names every crate the `brutor` binary is built
from, on every target a release ships, with a licence text for the licence it is used under; it
names no crate outside Cargo.lock and none of xtask's (the code generator's) own; and the licences
it accepts are deny.toml's, with deny.toml's xtask-only MPL-2.0 exception left out. cargo-about
resolves features more widely than a build does, so it may name a locked crate (an optional
dependency of the keychain stack) the binary does not link: more notices than needed is allowed,
one fewer is not.

The graph is cargo's own (`cargo tree --locked` for each target), read independently of
cargo-about: a crate cargo-about missed, or a licence text it left out, fails here. The byte-for-
byte comparison with a fresh generation is scripts/third-party-licenses.sh --check (cli.yml).

    python -m pytest cli/packaging/tests
"""
import re
import subprocess
import sys
import tomllib
from functools import lru_cache
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PACKAGING = HERE.parent
CLI = PACKAGING.parent
sys.path.insert(0, str(PACKAGING))
import package as pkg  # noqa: E402

BINARY_PACKAGE = "brutor-cli"
# The Rust targets every release ships (package.py TARGETS), which about.toml must name.
SHIPPED_TARGETS = sorted({t for spec in pkg.TARGETS.values() for t in spec[4]})


def spdx_ids(expression):
    """The licence identifiers an SPDX expression offers ("A OR (B AND C)" -> A, B, C), a
    `X WITH Y` exception kept whole."""
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+(?: WITH [A-Za-z0-9.+-]+)?", expression)
    return {t for t in tokens if t not in ("(", ")", "AND", "OR")}


def toml_array(text, section, key):
    doc = tomllib.loads(text)
    for part in [p for p in section.split(".") if p]:
        doc = doc[part]
    return doc[key]


def listed(text):
    """{(name, version): licence expression} of the file's `Dependencies (N)` lines."""
    lines = text.split("\n")
    head = next(i for i, line in enumerate(lines) if line.startswith("Dependencies ("))
    out = {}
    for line in lines[head + 1:]:
        if not line:
            break
        name, version, expression = line.split(" ", 2)
        out[(name, version)] = expression
    return out


def sections(text):
    """{licence id: {(name, version) it covers}} of the licence text sections."""
    out = {}
    for ident, used_by in re.findall(r"\n=+\n([^\n]+)\nUsed by: ([^\n]+)\n-+\n", text):
        crates = {tuple(c.strip().rsplit(" ", 1)) for c in used_by.split(",")}
        out.setdefault(ident, set()).update(crates)
    return out


def locked():
    """{(name, version)} of the packages of cli/Cargo.lock."""
    return {(p["name"], p["version"]) for p in tomllib.loads((CLI / "Cargo.lock").read_text())["package"]}


def faults(text, graph, lock):
    """What the licences file `text` gets wrong about `graph` ({(name, version): licence
    expression} of the third-party crates the binary is built from) and `lock` (the crates of
    Cargo.lock). [] when nothing."""
    out = []
    have = listed(text)
    for crate in sorted(set(graph) - set(have)):
        out.append("%s %s is in the binary and not listed" % crate)
    for crate in sorted(set(have) - lock):
        out.append("%s %s is listed and not in Cargo.lock" % crate)
    texts = sections(text)
    for crate, expression in sorted(graph.items()):
        under = [ident for ident, crates in texts.items() if crate in crates]
        if not under:
            out.append("%s %s (%s) has no licence text" % (crate + (expression,)))
        for ident in under:
            if ident not in spdx_ids(expression):
                out.append("%s %s is listed under %s, which %s does not offer" % (crate + (ident, expression)))
    return out


@lru_cache(maxsize=None)
def tree(target):
    """`name version|licence` of every package the binary is built from for `target`: cargo's
    own resolution of a `cargo build --bin brutor` (the binary's features only, no
    dev-dependency and no other workspace member unified in), normal and build edges."""
    done = subprocess.run(
        ["cargo", "tree", "--locked", "-p", BINARY_PACKAGE, "-e", "normal,build", "--target", target,
         "--prefix", "none", "--format", "{p}|{l}"],
        capture_output=True, text=True, cwd=CLI)
    assert done.returncode == 0, done.stderr
    return done.stdout


@lru_cache(maxsize=None)
def binary_graph():
    """{(name, version): licence} of every third-party crate the binary links or builds with,
    on any shipped target."""
    graph = {}
    for target in SHIPPED_TARGETS:
        for line in tree(target).splitlines():
            line = re.sub(r" \(\*\)$", "", line.strip())
            if not line:
                continue
            package, _, licence = line.partition("|")
            m = re.match(r"^(\S+) v(\S+)( \(proc-macro\))?( \((/|[A-Za-z]:).*\))?$", package)
            assert m, line
            if m.group(4):  # a path dependency: Brutor's own crates are not third-party
                continue
            graph[(m.group(1), m.group(2))] = licence
    return graph


def committed():
    return (CLI / "THIRD_PARTY_LICENSES").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The committed file and the binary's graph
# ---------------------------------------------------------------------------

def test_the_file_names_every_crate_of_the_binary_under_a_licence_it_offers():
    text = committed()
    assert pkg.notices_faults(text) == []
    graph = binary_graph()
    assert len(graph) > 100
    assert faults(text, graph, locked()) == []


def test_the_tls_stack_is_there_under_isc_and_xtasks_mpl_is_not():
    text, graph = committed(), binary_graph()
    for name in ("ring", "rustls", "rustls-webpki", "untrusted"):
        assert any(n == name for n, _ in graph), name
    isc = {n for n, _ in sections(text)["ISC"]}
    assert {"ring", "untrusted"} <= isc, isc
    assert "MPL-2.0" not in sections(text) and "MPL-2.0" not in text
    assert not any(n == "version-ranges" for n, _ in graph)
    # xtask's graph is not the binary's: the generator's own crates are left out.
    assert not any(n in ("typify", "version-ranges") for n, _ in listed(text))


def test_about_accepts_exactly_what_deny_allows_without_the_xtask_exception():
    about = (CLI / "about.toml").read_text()
    deny = (CLI / "deny.toml").read_text()
    accepted = toml_array(about, "", "accepted")
    assert accepted == toml_array(deny, "licenses", "allow")
    exceptions = toml_array(deny, "licenses", "exceptions")
    assert exceptions == [{"allow": ["MPL-2.0"], "crate": "version-ranges"}]
    assert "MPL-2.0" not in accepted
    assert sorted(toml_array(about, "", "targets")) == SHIPPED_TARGETS
    doc = tomllib.loads(about)
    assert doc["private"] == {"ignore": True} and doc["ignore-dev-dependencies"] is True
    assert "ignore-build-dependencies" not in doc


def test_the_generator_roots_the_graph_at_the_binary_and_runs_offline_and_failing():
    script = (CLI / "scripts" / "third-party-licenses.sh").read_text()
    assert "--frozen --fail --threshold 0.93" in script
    assert "package=%s" % BINARY_PACKAGE in script
    assert '--manifest-path "$manifest"' in script and "--workspace\n" not in script
    assert "VERSION=0.9.3" in script


def test_ci_checks_the_file_is_current():
    workflows = CLI.parent / ".github" / "workflows"
    ci = (workflows / "cli.yml").read_text()
    assert "cargo install --locked --features cli cargo-about@0.9.3" in ci
    assert "scripts/third-party-licenses.sh --check" in ci
    release = (workflows / "cli-publish.yml").read_text()
    assert "cli/scripts/third-party-licenses.sh --check" in release
    assert "needs: [preflight, notices, build]" in release


# ---------------------------------------------------------------------------
# The check, on plants
# ---------------------------------------------------------------------------

def _drop_line(text, crate):
    out = re.sub(r"\n%s %s [^\n]+\n" % (re.escape(crate[0]), re.escape(crate[1])), "\n", text, count=1)
    assert out != text
    return out


def _isc_crate(graph):
    return next(c for c in sorted(graph) if c[0] == "ring")


@pytest.mark.parametrize("plant, why", [
    (lambda t, g: (_drop_line(t, _isc_crate(g)), g), "ring 0"),
    (lambda t, g: (t, {**g, ("left-out", "1.0.0"): "MIT"}), "left-out 1.0.0 is in the binary and not listed"),
    (lambda t, g: (t.replace("\nring ", "\nmade-up 9.9.9 MIT\nring ", 1), g), "made-up 9.9.9 is listed and not in Cargo.lock"),
    # The ISC text left out: ring's licence is missing though the crate is listed.
    (lambda t, g: (re.sub(r"\n=+\nISC\nUsed by: [^\n]+\n-+\n", "\n", t), g), "has no licence text"),
    (lambda t, g: (t, {**g, _isc_crate(g): "MPL-2.0"}), "which MPL-2.0 does not offer"),
])
def test_the_check_catches_each_plant(plant, why):
    text, graph = plant(committed(), dict(binary_graph()))
    found = faults(text, graph, locked())
    assert any(why in f for f in found), (why, found[:5])


def test_spdx_ids_read_choices_conjunctions_and_exceptions():
    assert spdx_ids("MIT OR Apache-2.0") == {"MIT", "Apache-2.0"}
    assert spdx_ids("(MIT OR Apache-2.0) AND Unicode-3.0") == {"MIT", "Apache-2.0", "Unicode-3.0"}
    assert spdx_ids("Apache-2.0 WITH LLVM-exception OR MIT") == {"Apache-2.0 WITH LLVM-exception", "MIT"}
