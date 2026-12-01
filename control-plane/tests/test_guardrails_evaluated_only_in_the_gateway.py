# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Guardrails are evaluated only in the gateway, and nothing in the control
plane makes a placeholder of personal data.

The control plane once carried a second implementation of the guardrail
checks for the admin Test. It drifted (a provider it did not implement
passed), and its PII redaction replaced an email or phone number with an
unkeyed, truncated MD5 of it: eight hex digits anyone can reverse by
hashing candidate addresses. The Test now runs in the gateway, and this
guard keeps a second evaluator, and an unkeyed digest of a value, out:

  * no source file of either edition calls `hashlib.md5` (a keyed MAC comes
    from the keyring, a content address uses SHA-256);
  * no source file builds a placeholder of redacted personal data
    (`[EMAIL_…]`, `[PHONE_…]`, `[REDACTED-…]`): the gateway's detectors make
    them, and the control plane only shows what the gateway returns.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ROOTS = ("app", "enterprise/brutor_enterprise")

MD5 = re.compile(r"\bhashlib\s*\.\s*md5\b|\bfrom\s+hashlib\s+import\s+[^\n]*\bmd5\b|\bnew\(\s*['\"]md5['\"]")
# Building one: `[EMAIL_…` / `[PHONE_…` (the old digest tags), or a
# `[REDACTED-…` string put together in code (an f-string or a concatenation),
# not a comment or a docstring that names the gateway's format.
PLACEHOLDER = re.compile(
    r"""\[(?:EMAIL|PHONE|SSN|CC)_|f["']\[REDACTED-|["']\[REDACTED-[^"'\]]*["']\s*\+"""
)


def _sources():
    for root in ROOTS:
        base = REPO / root
        if base.exists():
            yield from sorted(base.rglob("*.py"))


def _offenders(pattern):
    found = []
    for path in _sources():
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line):
                found.append(f"{path.relative_to(REPO).as_posix()}:{n}: {line.strip()}")
    return found


def test_the_sources_are_found():
    assert any(p.name == "app.py" for p in _sources())


def test_no_source_uses_an_unkeyed_md5():
    assert _offenders(MD5) == []


def test_no_source_makes_a_placeholder_of_personal_data():
    assert _offenders(PLACEHOLDER) == []


def test_no_guardrail_evaluator_lives_in_the_control_plane():
    guardrails = REPO / "app" / "services" / "guardrails"
    names = sorted(p.name for p in guardrails.glob("*.py"))
    assert "content_filter.py" not in names and "guardrails_service.py" not in names, names
