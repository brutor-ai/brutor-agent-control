# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Every `context` key the control plane seals is one the core admits.

The core refuses a whole record for one key that is not on its allow-list
(`CONTEXT_ALLOWED` in `seal_api.rs`), and the control plane only learns of it
at run time: the act stands, its record is missing, and the Inbox says
`invalid_record`. `self_approved` did that to the record of every contract
promotion.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.services.compliance import sealing, sealing_hooks

ROOT = Path(__file__).resolve().parents[2]
SEAL_API = ROOT / "core-gateway" / "src" / "services" / "evidence" / "seal_api.rs"
SOURCES = [ROOT / "control-plane" / "app", ROOT / "control-plane" / "enterprise" / "brutor_enterprise"]
#: The calls whose `context=` becomes a sealed record's context.
SEALING_CALLS = {"build_record", "seal", "seal_record"}


def admitted() -> set[str]:
    text = SEAL_API.read_text()
    block = re.search(r"pub const CONTEXT_ALLOWED: &\[&str\] = &\[(.*?)\];", text, re.S)
    assert block, "the core's allow-list was not found"
    keys = set(re.findall(r'"([a-z_]+)"', block.group(1)))
    assert "contract_version" in keys
    return keys


def _keys(node: ast.AST) -> set[str]:
    """The literal keys of every dict inside a `context=` argument."""
    return {
        key.value
        for d in ast.walk(node) if isinstance(d, ast.Dict)
        for key in d.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)
    }


def sent() -> dict[str, str]:
    """`{key: where}` of every context key the control plane's code seals."""
    found: dict[str, str] = {}
    for base in SOURCES:
        for path in sorted(base.rglob("*.py")):
            text = path.read_text()
            if "context=" not in text or "seal" not in text:
                continue
            for call in ast.walk(ast.parse(text)):
                if not isinstance(call, ast.Call):
                    continue
                name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", None)
                if name not in SEALING_CALLS:
                    continue
                for kw in call.keywords:
                    if kw.arg == "context":
                        for key in _keys(kw.value):
                            found[key] = f"{path.relative_to(ROOT)}:{call.lineno}"
    return found


def test_the_core_admits_every_context_key_the_control_plane_seals():
    keys = sent()
    assert {"contract_version", "framework_id", "incident_id"} <= set(keys), "the scan found too little"
    refused = {k: where for k, where in keys.items() if k not in admitted()}
    assert refused == {}, f"the core refuses the records of these: {refused}"


@pytest.mark.parametrize("self_approved", [True, False])
def test_the_record_of_a_contract_promotion_is_one_the_core_admits(monkeypatch, self_approved):
    records = []

    def seal(_db, _tenant, record, _subject):
        records.append(record)
        return sealing.SealOutcome(record_id="r")

    monkeypatch.setattr(sealing_hooks, "_seal", seal)
    sealing_hooks.seal_epoch_boundary(None, SimpleNamespace(
        id="ctr-1", tenant_id="t", ai_system_id="s", version=3, approved_by="admin", self_approved=self_approved,
    ))
    (record,) = records
    assert record["context"]["self_approved"] == ("true" if self_approved else "false")
    assert set(record["context"]) <= admitted()
