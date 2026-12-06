# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every configuration document the docs site shows still validates.

The kinds' blocks are closed (an unknown member is refused with its path),
so an example on docs.brutor.ai that names a member the product does not
have, or writes one in the wrong form, would be refused by `brutor
validate` and by the plan. This test reads each YAML block of the docs
(where `BRUTOR_DOCS_REPO` says, else the sibling checkout;
`tests/siblings.py`), takes each `ai.brutor/config/v1` document of a kind
this edition registers, and validates its `spec` through the kind's spec
model, exactly as the plan reads it. A block holding an elision (`...`)
is a sketch, not a document, and is passed over.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator, List, Tuple

import pytest
import yaml
from pydantic import ValidationError

from app.composition.config_kinds import CONFIG_KINDS
from app.services.config_as_code.documents import API_VERSION
from tests import siblings

ROOT = Path(__file__).resolve().parent.parent
DOCS = siblings.beside_repository("brutor-ai-docs", "BRUTOR_DOCS_REPO", ROOT)
PAGES = DOCS / "src" / "content" / "docs"

_FENCE = re.compile(r"^```ya?ml[^\n]*\n(.*?)^```", re.M | re.S)


def _documents() -> Iterator[Tuple[str, int, Any]]:
    for page in sorted(PAGES.rglob("*.md*")):
        text = page.read_text(encoding="utf-8")
        for block in _FENCE.finditer(text):
            body = block.group(1)
            if "..." in body or "…" in body or API_VERSION not in body:
                continue
            line = text.count("\n", 0, block.start()) + 1
            try:
                docs: List[Any] = list(yaml.safe_load_all(body))
            except yaml.YAMLError as e:  # pragma: no cover - reported as a failure
                yield str(page.relative_to(DOCS)), line, e
                continue
            for doc in docs:
                if isinstance(doc, dict) and doc.get("apiVersion") == API_VERSION:
                    yield str(page.relative_to(DOCS)), line, doc


def test_every_configuration_example_in_the_docs_validates():
    if not PAGES.is_dir():
        siblings.absent(f"the docs site is not at {DOCS} (set BRUTOR_DOCS_REPO)")
    checked, failures = 0, []
    for where, line, doc in _documents():
        if isinstance(doc, Exception):
            failures.append(f"{where}:{line}: not YAML: {doc}")
            continue
        kind = doc.get("kind")
        spec = CONFIG_KINDS.get(kind)
        if spec is None or not spec.applies:
            continue  # a kind of the other edition, or the client-only Stack
        try:
            CONFIG_KINDS.handler(kind).spec_model.model_validate(doc.get("spec") or {})
        except ValidationError as e:
            for err in e.errors():
                path = ".".join(str(p) for p in ("spec", *err["loc"]))
                failures.append(f"{where}:{line}: {kind}/{(doc.get('metadata') or {}).get('name')}: "
                                f"{path}: {err['msg']}")
        checked += 1
    assert not failures, "docs examples the plan would refuse:\n" + "\n".join(failures)
    assert checked > 0, "no configuration example found in the docs"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__])
