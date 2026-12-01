# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The shared X.509-SVID cases, the control plane's part: its validation of a
trust bundle PEM (`app/services/trust_bundle_pem.py`) and of a grace.

The cases are the core's `tests/fixtures/x509_svid_cases.json`, read from
its committed HEAD (`tests/core_repo.py`). Its bytes are the normative
fixture's, whose SHA-256 is checked here, so both planes run the same cases.
Where the core does not carry the file yet, `BRUTOR_POP_FIXTURES_DIR` names a
directory holding the normative copy, read under the same check.

* every `pem_bundle_cases` row: `expect.control` (the authorities, by the
  fixture's certificate names, or the problem), judged at the fixture's
  `now`, the problems in their order;
* every `control_refusals` row of `bundle_lifecycle_cases`: a grace the
  control plane refuses (`422 trust_bundle_invalid`, `grace_out_of_range`).
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

import pytest

from app.services import trust_bundle_pem
from tests.core_repo import core_repo_path, core_revision
from tests.pop_admin_harness import IDPS, harness_fixture, refusal, spiffe_idp

SCHEMA = "brutor/x509-svid-cases/1"
SHA256 = "2d0a7a3113859933f6efd06db84f578a8250297c1bdd60a0c9cd8a5006775481"
FIXTURES_ENV = "BRUTOR_POP_FIXTURES_DIR"


def _path() -> Path:
    core = core_repo_path() / "tests" / "fixtures" / "x509_svid_cases.json"
    if core.exists():
        return core
    named = os.environ.get(FIXTURES_ENV, "").strip()
    if named:
        path = Path(named) / "x509_svid_cases.json"
        assert path.is_file(), f"{FIXTURES_ENV}={named} has no x509_svid_cases.json"
        return path
    pytest.fail(f"{core} is not in the core ({core_revision()}), and {FIXTURES_ENV} names no directory holding it")


@pytest.fixture(scope="module")
def cases() -> dict:
    raw = _path().read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SHA256, "the X.509-SVID cases are not the normative fixture's bytes"
    data = json.loads(raw)
    assert data["schema"] == SCHEMA
    return data


def _now(cases):
    return datetime.fromisoformat(cases["now"].replace("Z", "+00:00"))


def _names_by_sha256(cases):
    return {c["sha256"]: name for name, c in cases["certificates"].items()}


def test_the_control_problems_and_their_order():
    assert trust_bundle_pem.AUTHORITY_PROBLEMS == (
        "pem_private_key", "pem_unreadable", "pem_too_many", "pem_not_ca", "pem_expired",
    )


def test_the_limits_are_the_cases(cases):
    assert cases["limits"]["pem_certificates"] == [1, trust_bundle_pem.MAX_AUTHORITIES]


def test_every_pem_bundle_case(cases):
    names = _names_by_sha256(cases)
    seen = set()
    assert cases["pem_bundle_cases"]
    for case in cases["pem_bundle_cases"]:
        expect = case["expect"]["control"]
        try:
            got = trust_bundle_pem.authorities(case["pem"], now=_now(cases))
        except trust_bundle_pem.PemInvalid as refused:
            assert expect == {"problem": refused.problem}, case["name"]
            seen.add(refused.problem)
            continue
        assert expect.get("ok") is True, (case["name"], expect)
        assert [names[a.sha256] for a in got] == expect["authorities"], case["name"]
    assert seen == set(trust_bundle_pem.AUTHORITY_PROBLEMS), "every problem has a case"


def test_a_summary_never_holds_the_pem(cases):
    case = next(c for c in cases["pem_bundle_cases"] if c["name"] == "three roots")
    summary = trust_bundle_pem.summary(case["pem"])
    assert len(summary["authorities"]) == 3 and "BEGIN" not in json.dumps(summary)


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_x509_cases")


def test_every_grace_the_control_plane_refuses(cases, h):
    refusals = [
        (event, refused)
        for case in cases["bundle_lifecycle_cases"]
        for refused in case["expect"].get("control_refusals", [])
        for event in case["events"]
        if event["at"] == refused["at"] and event["kind"] == "grace_changed"
    ]
    assert refusals
    idp = spiffe_idp(h)
    for event, refused in refusals:
        r = h.client.patch(f"{IDPS}/{idp['id']}", json={"trust_bundle_grace_s": event["grace_s"]}, headers=h.headers())
        assert r.status_code == refused["status"], r.text
        assert (refusal(r)["code"], refusal(r)["problem"]) == (refused["code"], refused["problem"])
    accepted = [
        event["grace_s"]
        for case in cases["bundle_lifecycle_cases"]
        if not case["expect"].get("control_refusals") and not case["expect"].get("invalid_case")
        for event in case["events"]
        if event["kind"] == "grace_changed"
    ]
    for grace in accepted:
        r = h.client.patch(f"{IDPS}/{idp['id']}", json={"trust_bundle_grace_s": grace}, headers=h.headers())
        assert r.status_code == 200, (grace, r.text)
