#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Every advisory a Rust workspace accepts has a VEX statement that says why, and it holds.

A workspace's `deny.toml` (and `.cargo/audit.toml`, where there is one) may ignore an advisory
only with a reason. The reason, with the reachability it rests on, is a statement of the OpenVEX
document beside it, `vex.openvex.json`, which the release publishes so that a scanner reading the
release's SBOM knows what does not apply and why. This check holds the two together:

  - every ignored advisory has a statement, and every statement is either for an ignored advisory
    or for a package that is in `Cargo.lock` but in no build (`component_not_present`);
  - a statement is `not_affected` with one of OpenVEX's justifications and an impact statement,
    or `affected` with an action statement; it names the product and the package at the version
    `Cargo.lock` holds (a statement for another version is out of date);
  - a statement that the rsa Marvin advisory (RUSTSEC-2023-0071) is not in the execute path rests
    on the code using the rsa crate for public-key verification only: any other rsa item in the
    component's Rust code fails (a component_not_present statement rests on no use of it);
  - with --cargo, a `component_not_present` package is confirmed to be in no build
    (`cargo tree -i` with every feature, edge kind and target prints nothing).

    python3 scripts/vex_check.py [ROOT] [--cargo]
    python3 scripts/vex_check.py --self-test

Prints one line per problem and exits 1 when there is one. Standard library only.
"""
import json
import os
import re
import subprocess
import sys

CONTEXT = "https://openvex.dev/ns/v0.2.0"
JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
VEX_FILE = "vex.openvex.json"
# The rsa items a public-key signature check needs, and nothing that holds a private key.
RSA_ADVISORY = "RUSTSEC-2023-0071"
RSA_PUBLIC_ONLY = {"RsaPublicKey", "Pkcs1v15Sign", "pkcs1::DecodeRsaPublicKey", "traits::PublicKeyParts"}


SKIP_DIRS = {".git", "target", "node_modules", ".venv", "venv", "dist", "__pycache__"}


def _git_files(root):
    """The files git tracks, or, in a plain tree (an export), every file outside build output."""
    proc = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True)
    inside = subprocess.run(["git", "-C", root, "rev-parse", "--show-prefix"], capture_output=True, text=True)
    if proc.returncode == 0 and inside.returncode == 0 and inside.stdout.strip() == "":
        return [p for p in proc.stdout.decode().split("\0") if p]
    out = []
    for dirpath, dirnames, names in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        out += [os.path.relpath(os.path.join(dirpath, n), root).replace(os.sep, "/") for n in names]
    return sorted(out)


def ignored(text):
    """The advisory ids of the `ignore = [...]` list of an [advisories] table."""
    m = re.search(r"^\[advisories\]\s*$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if not m:
        return set()
    body = "\n".join(line.split("#", 1)[0] for line in m.group(1).split("\n"))
    lst = re.search(r"^\s*ignore\s*=\s*\[(.*?)\]", body, re.M | re.S)
    if not lst:
        return set()
    return set(re.findall(r'"((?:RUSTSEC|CVE|GHSA)-[\w-]+)"', lst.group(1)))


def locked(text):
    """{(name, version)} of a Cargo.lock."""
    return set(re.findall(r'^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', text, re.M))


def rsa_items(sources):
    """{item} of the rsa crate the Rust sources use: `rsa::X`, `::rsa::X`, `use rsa::{X, Y}`.
    A path segment named rsa inside another crate's path (`aws_lc_rs::rsa::KeyPair`) is that
    crate's module, not the rsa crate."""
    items = set()
    crate = r"\b(?<!\w::)rsa::"
    for text in sources:
        code = re.sub(r"//[^\n]*", "", text)
        for m in re.finditer(crate + r"\{([^}]*)\}", code):
            items |= {i.strip() for i in m.group(1).split(",") if i.strip()}
        for m in re.finditer(crate + r"((?:\w+::)*\w+)", code):
            items.add(m.group(1))
    return items


def statement_problems(where, st, lock):
    out = []
    name = st.get("vulnerability", {}).get("name", "?")
    status = st.get("status")
    if not st.get("products"):
        out.append("%s: %s names no product" % (where, name))
    if status == "not_affected":
        if st.get("justification") not in JUSTIFICATIONS:
            out.append("%s: %s has no OpenVEX justification (%s)" % (where, name, st.get("justification")))
        if len(st.get("impact_statement", "")) < 40:
            out.append("%s: %s has no impact statement that says why" % (where, name))
    elif status == "affected":
        if len(st.get("action_statement", "")) < 20:
            out.append("%s: %s is affected and says nothing about what to do" % (where, name))
    else:
        out.append("%s: %s has status %s (not_affected or affected)" % (where, name, status))
    subs = st.get("subcomponents") or []
    if not subs:
        out.append("%s: %s names no package" % (where, name))
    for sub in subs:
        m = re.match(r"^pkg:cargo/([\w-]+)@([\w.+-]+)$", sub.get("@id", ""))
        if not m:
            out.append("%s: %s: %s is not a cargo package url" % (where, name, sub.get("@id")))
        elif (m.group(1), m.group(2)) not in lock:
            out.append("%s: %s: %s@%s is not in Cargo.lock (the statement is out of date)"
                       % (where, name, m.group(1), m.group(2)))
    return out


def check(root, cargo=False, files=None, read=None, run=subprocess.run):
    files = files if files is not None else _git_files(root)
    if read is None:
        def read(rel):
            with open(os.path.join(root, rel), encoding="utf-8") as fh:
                return fh.read()
    problems = []
    workspaces = sorted({os.path.dirname(f) for f in files if os.path.basename(f) == "Cargo.lock"})
    for ws in workspaces:
        prefix = ws + "/" if ws else ""
        ids = set()
        for cfg in (prefix + "deny.toml", prefix + ".cargo/audit.toml"):
            if cfg in files:
                ids |= ignored(read(cfg))
        vex_rel = prefix + VEX_FILE
        if vex_rel not in files:
            if ids:
                problems.append("%s: ignores %s and has no %s" % (ws or ".", ", ".join(sorted(ids)), VEX_FILE))
            continue
        lock = locked(read(prefix + "Cargo.lock"))
        doc = json.loads(read(vex_rel))
        if doc.get("@context") != CONTEXT or not doc.get("timestamp") or not doc.get("author"):
            problems.append("%s: not an OpenVEX %s document with an author and a timestamp" % (vex_rel, CONTEXT))
        stated = {}
        for st in doc.get("statements", []):
            name = st.get("vulnerability", {}).get("name", "?")
            stated[name] = st
            problems += statement_problems(vex_rel, st, lock)
            if name not in ids and st.get("justification") != "component_not_present":
                problems.append("%s: %s is not ignored by the workspace (the statement is out of date)" % (vex_rel, name))
            if cargo and st.get("justification") == "component_not_present":
                for sub in st.get("subcomponents") or []:
                    spec = sub.get("@id", "").replace("pkg:cargo/", "")
                    proc = run(["cargo", "tree", "--locked", "-i", spec, "--all-features", "-e", "all", "--target", "all"],
                               cwd=os.path.join(root, ws), capture_output=True, text=True)
                    if proc.stdout.strip():
                        problems.append("%s: %s: %s is in a build:\n%s" % (vex_rel, name, spec, proc.stdout.strip()))
        for missing in sorted(ids - set(stated)):
            problems.append("%s: %s is ignored and has no statement" % (vex_rel, missing))
        if RSA_ADVISORY in stated and stated[RSA_ADVISORY].get("justification") != "component_not_present":
            component = ws.split("/", 1)[0]
            sources = [read(f) for f in files if f.startswith(component + "/") and f.endswith(".rs")]
            used = rsa_items(sources)
            if not used:
                problems.append("%s: %s: the rsa crate is used nowhere: drop the statement and the ignore" % (vex_rel, RSA_ADVISORY))
            for item in sorted(used - RSA_PUBLIC_ONLY):
                problems.append("%s: %s rests on public-key verification only, and the code uses rsa::%s"
                                % (vex_rel, RSA_ADVISORY, item))
    return problems


def self_test():
    lock = '[[package]]\nname = "rsa"\nversion = "0.9.10"\n\n[[package]]\nname = "chrono"\nversion = "0.4.44"\n'
    deny = '[advisories]\nignore = [\n    # why\n    { id = "RUSTSEC-2023-0071", reason = "x" },\n]\n[licenses]\n'
    st = {"vulnerability": {"name": "RUSTSEC-2023-0071"}, "products": [{"@id": "pkg:oci/x"}],
          "subcomponents": [{"@id": "pkg:cargo/rsa@0.9.10"}], "status": "not_affected",
          "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "x" * 50}
    vex = {"@context": CONTEXT, "author": "a", "timestamp": "t", "statements": [st]}
    code = "fn v() { use rsa::{Pkcs1v15Sign, RsaPublicKey}; use rsa::pkcs1::DecodeRsaPublicKey; }"

    def run_with(**over):
        f = {"c/Cargo.lock": lock, "c/deny.toml": deny, "c/vex.openvex.json": json.dumps(vex), "c/src/a.rs": code}
        f.update(over)
        f = {k: v for k, v in f.items() if v is not None}
        return check("/", files=list(f), read=lambda rel: f[rel])

    assert run_with() == [], run_with()
    assert any("no vex.openvex.json" in p for p in run_with(**{"c/vex.openvex.json": None}))
    assert any("has no statement" in p for p in run_with(**{"c/deny.toml": deny.replace(
        '    { id = "RUSTSEC-2023-0071", reason = "x" },', '    { id = "RUSTSEC-2023-0071", reason = "x" },\n    "RUSTSEC-2026-0543",')}))
    assert any("not ignored" in p for p in run_with(**{"c/deny.toml": "[advisories]\nignore = []\n"}))
    stale = dict(st, subcomponents=[{"@id": "pkg:cargo/rsa@0.9.9"}])
    assert any("out of date" in p for p in run_with(**{"c/vex.openvex.json": json.dumps(dict(vex, statements=[stale]))}))
    bare = dict(st, justification="trust me")
    assert any("justification" in p for p in run_with(**{"c/vex.openvex.json": json.dumps(dict(vex, statements=[bare]))}))
    assert any("rsa::RsaPrivateKey" in p for p in run_with(**{"c/src/b.rs": "use rsa::RsaPrivateKey;"}))
    assert any("rsa::Oaep" in p for p in run_with(**{"c/src/b.rs": "let p = rsa::Oaep::new::<Sha256>();"}))
    assert run_with(**{"c/src/b.rs": "// rsa::RsaPrivateKey in a comment"}) == []
    # Another crate's module named rsa (aws-lc-rs's) is not the rsa crate; the rsa crate by its
    # absolute path is.
    other = "let k = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048); use aws_lc_rs::rsa::{KeySize};"
    assert run_with(**{"c/src/b.rs": other}) == [], run_with(**{"c/src/b.rs": other})
    assert any("rsa::RsaPrivateKey" in p for p in run_with(**{"c/src/b.rs": "use ::rsa::RsaPrivateKey;"}))
    assert any("rsa::Oaep" in p for p in run_with(**{"c/src/b.rs": "use ::rsa::{Oaep};"}))
    assert any("used nowhere" in p for p in run_with(**{"c/src/a.rs": "fn main() {}"}))
    # The code rule is the reachability argument of a statement about the code's own use. A
    # statement that the vulnerable version is in no build (component_not_present: the build uses a
    # patched rsa) rests on no use of it, needs no ignore, and holds whatever the patched crate does.
    absent = dict(st, justification="component_not_present")
    not_ignored = "[advisories]\nignore = []\n"
    assert run_with(**{"c/deny.toml": not_ignored, "c/vex.openvex.json": json.dumps(dict(vex, statements=[absent])),
                       "c/src/b.rs": "use rsa::PrivateKey;"}) == []
    assert run_with(**{"c/deny.toml": not_ignored, "c/vex.openvex.json": json.dumps(dict(vex, statements=[absent])),
                       "c/src/a.rs": "fn main() {}"}) == []
    assert ignored('[advisories]\nignore = ["RUSTSEC-2026-0001", "RUSTSEC-2023-0071"]\n') == {"RUSTSEC-2026-0001", "RUSTSEC-2023-0071"}
    assert ignored("[advisories]\nignore = []\n") == set()
    print("self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    cargo = "--cargo" in argv
    rest = [a for a in argv if a != "--cargo"]
    root = os.path.abspath(rest[0] if rest else ".")
    problems = check(root, cargo=cargo)
    for p in problems:
        print(p)
    if not problems:
        print("every accepted advisory has a VEX statement that holds")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
