# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every keyring purpose has a consumer, the Control Plane's twin of the Core
Gateway's `tests/keyring_purpose_consumer_guard.rs`.

A purpose of the registry (`app/services/keyring/purpose.py`, held to the
core's `crates/brutor-keyring/src/purpose.rs`) that nothing derives, seals or
verifies with only delays key retirements by its overlap and reads as a
protection that is not there. Each is named by production code outside the
keyring's registries: here (`app/`, `enterprise/brutor_enterprise/`) or in the
core's components at its committed HEAD (`tests/core_repo.py`). Tests and
comments do not count.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, List

from app.services.keyring.purpose import Purpose
from tests.core_repo import core_repo_path, core_revision

CONTROL = Path(__file__).resolve().parents[1]
SKIPPED_DIRS = {"target", "tests", "benches", "examples", "node_modules", ".venv", "brutor-keyring", "__pycache__"}


def _rust_name(label: str) -> str:
    return "".join(w[:1].upper() + w[1:] for w in label.split("-"))


def _python_name(label: str) -> str:
    return label.replace("-", "_").upper()


def _files(root: Path, suffix: str) -> Iterable[Path]:
    if not root.is_dir():
        return
    for path in root.rglob(f"*{suffix}"):
        if not SKIPPED_DIRS.intersection(path.relative_to(root).parts):
            yield path


def _rust_production(text: str) -> str:
    at = text.find("#[cfg(test)]\nmod ")
    if at >= 0:
        text = text[:at]
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//"))


def _python_production(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _names(code: str, needle: str) -> bool:
    return re.search(re.escape(needle) + r"(?![A-Za-z0-9_])", code) is not None


def _unused(rust: List[str], python: List[str]) -> List[str]:
    out = []
    for purpose in Purpose:
        label = purpose.label
        if any(_names(t, f"Purpose::{_rust_name(label)}") for t in rust):
            continue
        if any(_names(t, f"Purpose.{_python_name(label)}") for t in python):
            continue
        out.append(label)
    return out


# The purposes only the Enterprise Edition derives, seals or verifies with (the Portal's challenge cookie).
ENTERPRISE_CONSUMED = ("portal-challenge",)


def _sources():
    core = core_repo_path()
    repo = core.parent
    rust = []
    for root in (core / "src", core / "crates", core / "enterprise" / "src", repo / "kb-uploader" / "src",
                 repo / "kb-connectors" / "src", repo / "skill-runner" / "src"):
        rust += [_rust_production(p.read_text(encoding="utf-8")) for p in _files(root, ".rs")]
    python = [
        _python_production(p.read_text(encoding="utf-8"))
        for root in (CONTROL / "app", CONTROL / "enterprise" / "brutor_enterprise")
        for p in _files(root, ".py")
        if p != CONTROL / "app" / "services" / "keyring" / "purpose.py"
    ]
    return rust, python


def test_every_purpose_has_a_consumer_outside_the_keyring():
    rust, python = _sources()
    assert rust, f"no core source was read from {core_revision()}"
    unused = _unused(rust, python)
    if not (CONTROL / "enterprise").is_dir():  # a Community tree alone: the Enterprise-only consumers are absent
        unused = [p for p in unused if p not in ENTERPRISE_CONSUMED]
    assert unused == [], (
        f"keyring purposes nothing outside the keyring's registries derives, seals or verifies with: {unused} "
        "(remove them from both registries, or name their consumer)"
    )


def test_the_scan_sees_an_unused_purpose():
    every_but_media = [f"let _ = Purpose::{_rust_name(p.label)};" for p in Purpose if p is not Purpose.MEDIA_LINK]
    planted = _rust_production(
        "fn f() {}\n// Purpose::MediaLink\nlet x = Purpose::MediaLinkX;\n#[cfg(test)]\nmod tests { Purpose::MediaLink }\n"
    )
    assert _unused(every_but_media + [planted], [_python_production("# Purpose.MEDIA_LINK")]) == ["media-link"]
    assert _unused(every_but_media, ["k = Purpose.MEDIA_LINK"]) == []
    assert _unused(every_but_media + ["fn g() { k(Purpose::MediaLink) }"], []) == []
