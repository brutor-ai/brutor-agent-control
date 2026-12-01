#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What a built .nupkg must not carry: the build machine's paths.

    python3 scripts/scan_nupkg.py NUPKG...

A packed assembly with debug information embeds the path of the PDB it was built with (a home
directory, a CI checkout), and a symbol or source file ships the same paths. For each package this
checks that no file is a symbol or source file (.pdb, .snupkg, .cs), and that no assembly names a
.pdb or an absolute build machine path (/Users/, /home/, /private/, /runner/, or a drive letter).
Exits 1 on any problem. Standard library only.
"""

import re
import sys
import zipfile

SYMBOL_OR_SOURCE = (".pdb", ".snupkg", ".cs")
BUILD_PATH = re.compile(rb"(/Users/|/home/|/private/var|/runner/|/__w/|[A-Za-z]:\\)")


def scan(path):
    problems = []
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if name.endswith("/"):
                continue
            if name.endswith(SYMBOL_OR_SOURCE):
                problems.append("a symbol or source file: %s" % name)
            if name.endswith((".dll", ".exe")):
                data = z.read(name)
                if b".pdb" in data:
                    problems.append("an assembly names its PDB: %s" % name)
                hit = BUILD_PATH.search(data)
                if hit:
                    problems.append("an assembly names a build machine path (%s): %s" % (hit.group(1).decode("latin-1"), name))
    return ["%s: %s" % (path.rsplit("/", 1)[-1], p) for p in problems]


def main(argv):
    paths = [a for a in argv[1:] if not a.startswith("--")]
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    problems = [p for path in paths for p in scan(path)]
    for p in problems:
        print(p, file=sys.stderr)
    print("%d packages scanned for a build path: %s" % (len(paths), "ok" if not problems else "%d problems" % len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
