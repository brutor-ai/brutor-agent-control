#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The licences of everything the package's extras install, as resolved in this environment.

    python scripts/check_licences.py [EXTRA ...]        (default: every extra)

Install the package with its extras first (``pip install '.[spiffe,aws]'``).
The script walks the installed distribution metadata from brutor-agent-auth
through each extra's requirements, recursively, and reads each distribution's
licence: its ``License-Expression`` (PEP 639), else its ``License`` field when
that names a licence, else its licence classifiers. Every distribution must be
Apache-2.0, MIT or BSD. An SPDX expression passes when one ``OR`` branch
passes and every ``AND`` term does.

A distribution that is outside those three but still permissive is accepted
only when it is listed in ``EXCEPTIONS`` with the exact licence it declares,
so a change of licence fails here. The package itself must be Apache-2.0.
Exits 1 on any failure.
"""

from __future__ import annotations

import importlib.metadata as md
import re
import sys
from typing import Any

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

PACKAGE = "brutor-agent-auth"
# "BSD" stands for a field or classifier that names BSD without its clause count.
ALLOWED_SPDX = {"Apache-2.0", "MIT", "BSD", "BSD-2-Clause", "BSD-3-Clause"}
# Free-text License fields and classifiers that name one of the allowed licences.
ALLOWED_TEXT = {
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "mit": "MIT",
    "mit license": "MIT",
    "bsd": "BSD",
    "bsd license": "BSD",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
}
# Permissive licences outside the three, accepted for the named distribution only, with the reason.
EXCEPTIONS = {
    "typing-extensions": (
        "PSF-2.0",
        "required by grpcio (py-spiffe's transport); the Python Software Foundation licence, permissive",
    ),
    "cffi": (
        "MIT-0",
        "required by cryptography (the pop extra and py-spiffe); MIT No Attribution, MIT without its notice condition",
    ),
}


def licence_of(dist: md.Distribution) -> tuple[str, str]:
    """(licence, where it was read)."""
    meta = dist.metadata
    expression = _field(meta, "License-Expression")
    if expression:
        return expression.strip(), "License-Expression"
    field = (_field(meta, "License") or "").strip()
    if field and field.lower() in ALLOWED_TEXT:
        return ALLOWED_TEXT[field.lower()], "License"
    classifiers = [
        c.rsplit("::", 1)[-1].strip() for c in meta.get_all("Classifier") or [] if c.startswith("License ::")
    ]
    names = sorted({ALLOWED_TEXT.get(c.lower(), c) for c in classifiers})
    if names:
        return " OR ".join(names), "classifiers"
    return field or "UNKNOWN", "License"


def _field(meta: Any, name: str) -> str | None:
    values = meta.get_all(name)
    return str(values[0]) if values else None


def passes(expression: str) -> bool:
    for branch in re.split(r"\s+OR\s+", expression.strip("() ")):
        terms = [t.strip("() ") for t in re.split(r"\s+AND\s+", branch)]
        if all(t in ALLOWED_SPDX for t in terms):
            return True
    return False


def closure(extras: list[str]) -> dict[str, md.Distribution]:
    """Every distribution the extras pull in, the package's own excluded."""
    found: dict[str, md.Distribution] = {}
    visited: set[tuple[str, str]] = set()
    # (distribution name, the extra its requirements are read under)
    stack: list[tuple[str, str]] = [(PACKAGE, e) for e in extras]
    while stack:
        name, extra = stack.pop()
        key = (canonicalize_name(name), extra)
        if key in visited:
            continue
        visited.add(key)
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            raise SystemExit(
                f"{name} is required but not installed: install the package with its extras first"
            ) from None
        if key[0] != canonicalize_name(PACKAGE):
            found[key[0]] = dist
        env: dict[str, str] = {k: str(v) for k, v in default_environment().items()}
        env["extra"] = extra
        for req in (Requirement(r) for r in dist.requires or []):
            if req.marker is not None and not req.marker.evaluate(env):
                continue
            stack.extend((req.name, e) for e in sorted(req.extras | {""}))
    return found


def main(argv: list[str]) -> int:
    root = md.distribution(PACKAGE)
    extras = argv or sorted(root.metadata.get_all("Provides-Extra") or [])
    failures = []
    own, _where = licence_of(root)
    if own != "Apache-2.0":
        failures.append(f"{PACKAGE} itself is {own}, not Apache-2.0")
    print(f"{PACKAGE} {root.version}: {own}; extras {', '.join(extras)}")
    for name, dist in sorted(closure(extras).items()):
        licence, where = licence_of(dist)
        if passes(licence):
            verdict = "ok"
        elif name in EXCEPTIONS and EXCEPTIONS[name][0] == licence:
            verdict = f"accepted: {EXCEPTIONS[name][1]}"
        else:
            verdict = "FAIL"
            failures.append(f"{name} {dist.version}: {licence}")
        print(f"  {name} {dist.version}: {licence} ({where}) {verdict}")
    for f in failures:
        print(f"FAIL  {f}")
    print("RESULT: %s" % ("FAIL" if failures else "PASS"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
