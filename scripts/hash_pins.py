#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The hashed lock of a constraints file: every pin with the sha256 of every file PyPI publishes
for it, so that an image installs with `pip install --require-hashes` and nothing else.

    python3 scripts/hash_pins.py write <constraints.txt>
        writes <constraints>.hashes.txt beside it: one line per pin,
        `name==version --hash=sha256:<digest> ...`, every distribution file of that release
        (each wheel and the sdist), sorted, so the same pins always give the same file
    python3 scripts/hash_pins.py check [ROOT]
        every *.hashes.txt of the tree pins exactly what its constraints file pins (offline),
        and every line carries at least one sha256; exits 1 otherwise

The constraints file stays the list a person edits (and the one the licence tooling reads); the
hashed lock is derived from it and committed with it. Regenerate it after any change of the
constraints file. A file PyPI publishes is immutable, so the hashes of a pin never change; a file
added to a release later (a new wheel) is added the next time the lock is written.

Reads https://pypi.org/pypi/<name>/<version>/json (standard library only).
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;#]+)\s*$")
HASHED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)((?:\s+--hash=sha256:[0-9a-f]{64})+)\s*$")
SUFFIX = ".hashes.txt"
INDEX = "https://pypi.org/pypi/%s/%s/json"


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(text):
    """{canonical name: (name, version)} of the `name==version` lines of a constraints file."""
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        m = PIN.match(line)
        if not m:
            raise ValueError("not an exact pin: %r" % line)
        out[canonical(m.group(1))] = (m.group(1), m.group(2))
    return out


def hashed(text):
    """{canonical name: (name, version, [digests])} of a hashed lock; ValueError on any other line."""
    out = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = HASHED.match(line)
        if not m:
            raise ValueError("not a pin with its sha256 hashes: %r" % line[:80])
        out[canonical(m.group(1))] = (m.group(1), m.group(2), re.findall(r"[0-9a-f]{64}", m.group(3)))
    return out


def release_digests(name, version, fetch=None):
    if fetch is None:
        def fetch(url):
            req = urllib.request.Request(url, headers={"User-Agent": "hash-pins"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
    data = fetch(INDEX % (name, version))
    digests = sorted({u["digests"]["sha256"] for u in data["urls"] if not u.get("yanked")})
    if not digests:
        raise ValueError("%s==%s: PyPI publishes no file" % (name, version))
    return digests


def render(constraints_rel, text, fetch=None):
    lines = [
        "# The hashed lock of %s, written by" % os.path.basename(constraints_rel),
        "#   python3 scripts/hash_pins.py write %s" % constraints_rel,
        "# Do not edit: change the constraints file and write this again. Installed with",
        "#   pip install --no-deps --require-hashes -r <this file>",
    ]
    for key in sorted(pins(text)):
        name, version = pins(text)[key]
        lines.append("%s==%s %s" % (name, version, " ".join("--hash=sha256:" + d for d in release_digests(name, version, fetch))))
    return "\n".join(lines) + "\n"


def lock_path(constraints_path):
    return constraints_path[: -len(".txt")] + SUFFIX


def problems(root, files=None, read=None):
    if files is None:
        proc = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True)
        files = [p for p in proc.stdout.decode().split("\0") if p] if proc.returncode == 0 else [
            os.path.relpath(os.path.join(d, n), root) for d, _, ns in os.walk(root) for n in ns]
    if read is None:
        def read(rel):
            with open(os.path.join(root, rel), encoding="utf-8") as fh:
                return fh.read()
    out = []
    for lock in sorted(f for f in files if f.endswith(SUFFIX)):
        source = lock[: -len(SUFFIX)] + ".txt"
        if source not in files:
            out.append("%s: no %s beside it" % (lock, os.path.basename(source)))
            continue
        try:
            want, have = pins(read(source)), hashed(read(lock))
        except ValueError as e:
            out.append("%s: %s" % (lock, e))
            continue
        for key in sorted(set(want) | set(have)):
            if key not in have:
                out.append("%s: %s==%s of %s has no hashed line" % (lock, want[key][0], want[key][1], source))
            elif key not in want:
                out.append("%s: %s is not pinned in %s" % (lock, have[key][0], source))
            elif want[key][1] != have[key][1]:
                out.append("%s: %s is %s in %s and %s here" % (lock, want[key][0], want[key][1], source, have[key][1]))
    return out


def main(argv):
    if len(argv) == 2 and argv[0] == "write":
        rel = argv[1]
        with open(rel, encoding="utf-8") as fh:
            text = fh.read()
        out = render(rel, text)
        with open(lock_path(rel), "w", encoding="utf-8") as fh:
            fh.write(out)
        print("wrote %s (%d pins)" % (lock_path(rel), len(pins(text))))
        return 0
    if argv and argv[0] == "check" and len(argv) <= 2:
        found = problems(os.path.abspath(argv[1] if len(argv) == 2 else "."))
        for p in found:
            print(p)
        if not found:
            print("every hashed lock pins what its constraints file pins")
        return 1 if found else 0
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
