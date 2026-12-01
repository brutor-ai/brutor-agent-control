# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A scanner's identity file, written in the image's build stage.

    /opt/scanners/<id>/venv/bin/python -I identity.py <id> <distribution> <version> <package> <out>

Checks that the environment holds exactly `<distribution>==<version>`, then
writes `<out>` (JSON):

    {"format": 1, "id": "<id>", "version": "<version>", "rules_digest": "<sha256 hex>"}

`rules_digest` identifies everything of the scanner that decides a finding:
the SHA-256 of `brutor-scanner-rules 1`, then one line per file of the
installed package `<package>` (its code, rules, policies, taxonomy and
packs; compiled bytecode left out), `<sha256 hex>  <path>`, sorted bytewise
by path. The runner reads the file when it starts (skill-runner/src/scan.rs)
and folds the arguments it runs the scanner with into the digest each scan
reports. Standard library only.
"""
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import sys


def rules_digest(package_dir):
    lines = []
    for root, dirs, files in os.walk(package_dir):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in files:
            if name.endswith((".pyc", ".pyo")):
                continue
            path = os.path.join(root, name)
            rel = os.path.relpath(path, package_dir).replace(os.sep, "/")
            with open(path, "rb") as f:
                lines.append((rel.encode("utf-8"), hashlib.sha256(f.read()).hexdigest()))
    lines.sort()
    h = hashlib.sha256(b"brutor-scanner-rules 1\n")
    for rel, digest in lines:
        h.update(digest.encode("ascii") + b"  " + rel + b"\n")
    return h.hexdigest()


def main(argv):
    scanner_id, distribution, version, package, out = argv
    found = importlib.metadata.version(distribution)
    if found != version:
        print(f"{distribution} is {found}, not {version}", file=sys.stderr)
        return 1
    spec = importlib.util.find_spec(package)
    if spec is None or not spec.submodule_search_locations:
        print(f"package {package} is not installed", file=sys.stderr)
        return 1
    package_dir = list(spec.submodule_search_locations)[0]
    identity = {"format": 1, "id": scanner_id, "version": version,
                "rules_digest": rules_digest(package_dir)}
    with open(out, "w", encoding="utf-8") as f:
        json.dump(identity, f, sort_keys=True)
        f.write("\n")
    print(json.dumps(identity, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
