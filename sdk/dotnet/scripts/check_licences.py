#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The licences of everything the three packages install, as their lock files resolve it.

    python3 scripts/check_licences.py [NUGET_PACKAGES_DIRECTORY]

Run after a restore. For each project under src/, every package of its packages.lock.json that a
user installs (the build-only tools the project marks PrivateAssets="all" are left out, with what
only they pull in) is read from the NuGet packages directory (default ~/.nuget/packages): its
nuspec's licence expression must pass with Apache-2.0, MIT, BSD-2-Clause or BSD-3-Clause (an OR
branch passes when every AND term does). A package with a licence file instead, or another
licence, passes only when EXCEPTIONS names it with the exact licence. Exits 1 on any failure.
"""

from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET

ALLOWED = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause"}
EXCEPTIONS: dict[str, str] = {}
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def passes(expression: str) -> bool:
    text = expression.strip().strip("()")
    return any(all(t.strip("() ") in ALLOWED for t in branch.split(" AND ")) for branch in text.split(" OR "))


def build_only(csproj: str) -> set[str]:
    text = open(csproj, encoding="utf-8").read()
    return {m.group(1).lower() for m in re.finditer(r'<PackageReference Include="([^"]+)"[^>]*PrivateAssets="all"', text)}


def licence(packages: str, name: str, version: str) -> str | None:
    nuspec = os.path.join(packages, name.lower(), version.lower(), f"{name.lower()}.nuspec")
    if not os.path.isfile(nuspec):
        return None
    meta = ET.parse(nuspec).getroot()
    for el in meta.iter():
        if el.tag.endswith("license") and el.attrib.get("type") == "expression":
            return (el.text or "").strip()
    for el in meta.iter():
        if el.tag.endswith("licenseUrl"):
            return "url:" + (el.text or "").strip()
    return "none"


def main(argv: list[str]) -> int:
    packages = argv[1] if len(argv) > 1 else os.path.join(os.path.expanduser("~"), ".nuget", "packages")
    problems: list[str] = []
    seen: dict[tuple[str, str], str] = {}
    for project in sorted(os.listdir(os.path.join(ROOT, "src"))):
        lock_path = os.path.join(ROOT, "src", project, "packages.lock.json")
        if not os.path.isfile(lock_path):
            continue
        tools = build_only(os.path.join(ROOT, "src", project, f"{project}.csproj"))
        lock = json.load(open(lock_path, encoding="utf-8"))
        for tfm, deps in lock["dependencies"].items():
            # What the build-only tools pull in, and nothing else, is not installed by a user.
            needed: set[str] = set()
            queue = [n for n, d in deps.items() if d["type"] in ("Direct", "Project") and n.lower() not in tools]
            while queue:
                n = queue.pop()
                if n in needed or n not in deps:
                    continue
                needed.add(n)
                queue.extend(deps[n].get("dependencies", {}).keys())
            for n in sorted(needed):
                d = deps[n]
                if d["type"] == "Project":
                    continue
                key = (n, d["resolved"])
                if key in seen:
                    continue
                lic = licence(packages, n, d["resolved"])
                seen[key] = lic or "missing"
                if lic is None:
                    problems.append(f"{project} ({tfm}): {n} {d['resolved']} is not in {packages}: restore first")
                elif not passes(lic) and EXCEPTIONS.get(n) != lic:
                    problems.append(f"{project} ({tfm}): {n} {d['resolved']}: {lic}")
    for (n, v), lic in sorted(seen.items()):
        print(f"{n} {v}: {lic}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"{len(seen)} packages: every licence is allowed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
