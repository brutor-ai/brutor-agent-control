# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The outcome basis fixture, on the control side

The gateway parses, judges and seals a delegate's outcome basis; the control
plane validates the catalogue's `basis`, reads the stored objects back, and
recomputes record-id hashes for erasure by record. One published fixture
(the core's copy, `core-gateway/tests/fixtures/outcome_basis_cases.json`)
holds both sides to the same answers:

  * every catalogue of the fixture validates and normalises to itself;
  * every catalogue case validates, or is refused at the place and with the
    message the fixture states;
  * every expected sealed object reads back through `read_stored_basis`, and
    reads back to itself; every expected clear object through
    `read_clear_basis`; every conformance is one of the five;
  * every `record_id_cases` and `raw_hmac_cases` value, and every `id_hmac`
    and `raw_hmac` inside the expected objects, equals what control's
    `record_id` computes under the fixture's published key;
  * the fixture's limits are the control constants.

The fixture is required: absent, every test here fails (never skips).
"""

from __future__ import annotations

import json

import pytest

from app.constants import outcomes as C
from app.services import record_id
from app.services.ai_system_outcome_catalogue import CatalogueValidationError, validate_catalogue
from app.services.outcome_basis_read import UnreadableBasis, read_clear_basis, read_stored_basis
from tests.core_repo import core_repo_path

FIXTURE_SCHEMA = "brutor/outcome-basis-cases/1"


@pytest.fixture(scope="module")
def fixture() -> dict:
    path = core_repo_path() / "tests" / "fixtures" / "outcome_basis_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the outcome basis fixture is required")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["schema"] == FIXTURE_SCHEMA
    return doc


@pytest.fixture(scope="module")
def fixture_keys(fixture) -> record_id.FixedRecordIdKeys:
    """The fixture's published key (test only, never a tenant's)."""
    key = fixture["record_id_key"]
    assert key["test_only"] is True
    return record_id.FixedRecordIdKeys({key["kid"]: bytes.fromhex(key["key_hex"])})


#: The parameter that takes each entry of a fixture section.
_SECTIONS = {
    "basis_case": "cases",
    "catalogue_case": "catalogue_cases",
    "record_id_case": "record_id_cases",
    "raw_hmac_case": "raw_hmac_cases",
}


def pytest_generate_tests(metafunc):
    """One test per fixture entry, read at collection (never at import). An
    absent fixture gives one parameter whose test fails on the `fixture`
    fixture: an empty parameter set would skip."""
    for arg, section in _SECTIONS.items():
        if arg not in metafunc.fixturenames:
            continue
        path = core_repo_path() / "tests" / "fixtures" / "outcome_basis_cases.json"
        entries = json.loads(path.read_text(encoding="utf-8"))[section] if path.exists() else [None]
        metafunc.parametrize(arg, entries, ids=[(e or {}).get("name", "absent") for e in entries])


def test_the_fixture_is_there_and_complete(fixture):
    # The counts the published fixture was recorded with.
    assert len(fixture["catalogues"]) == 6
    assert len(fixture["cases"]) == 91
    assert len(fixture["record_id_cases"]) == 7
    assert len(fixture["raw_hmac_cases"]) == 3
    assert len(fixture["catalogue_cases"]) == 19
    assert len({c["name"] for c in fixture["cases"]}) == len(fixture["cases"])


def test_the_limits_are_the_control_constants(fixture):
    assert fixture["limits"] == {
        "max_basis_bytes": C.MAX_BASIS_BYTES,
        "max_records": C.MAX_BASIS_RECORDS,
        "max_record_kind": C.MAX_RECORD_KIND,
        "max_record_id": C.MAX_RECORD_ID,
        "max_record_version": C.MAX_RECORD_VERSION,
        "max_ruleset_name": C.MAX_RULESET_NAME,
        "max_ruleset_version": C.MAX_RULESET_VERSION,
        "as_of_future_skew_seconds": C.AS_OF_FUTURE_SKEW_SECONDS,
        "max_validity_seconds": C.MAX_VALIDITY_SECONDS,
        "max_basis_signature_bytes": C.MAX_BASIS_SIGNATURE_BYTES,
        "max_outcome_signing_keys": C.MAX_OUTCOME_SIGNING_KEYS,
    }


@pytest.mark.parametrize("name", ["S", "E", "R", "RS", "N", "SG"])
def test_every_catalogue_validates_and_normalises_to_itself(fixture, name):
    catalogue = fixture["catalogues"][name]
    assert validate_catalogue(catalogue) == catalogue
    # Normal form is idempotent.
    assert validate_catalogue(validate_catalogue(catalogue)) == catalogue


def test_every_catalogue_case(fixture, catalogue_case):
    case = catalogue_case
    assert "control" in case["planes"]
    if case["valid"]:
        normal = validate_catalogue(case["catalogue"])
        assert normal is not None
        assert normal[0].get("basis") == case["normalised"]
        assert case["errors"] == []
        return
    with pytest.raises(CatalogueValidationError) as exc:
        validate_catalogue(case["catalogue"])
    got = exc.value.errors
    for want in case["errors"]:
        here = [e for e in got if e["loc"] == want["loc"]]
        assert here, f"no error at {want['loc']}: {got}"
        if want["msg"] is None:
            # The module's existing unknown-key text.
            key = want["loc"][-1]
            assert any(e["msg"].startswith(f"unknown key {key!r}") for e in here), here
        else:
            assert any(e["msg"] == want["msg"] for e in here), here


def test_every_expected_object_reads_back(fixture, basis_case):
    case = basis_case
    expect = case["expect"]
    assert expect["outcome_conformance"] in C.OUTCOME_CONFORMANCES
    assert expect["basis_conformance"] is None or expect["basis_conformance"] in C.BASIS_CONFORMANCES
    sealed = read_stored_basis(expect["outcome_basis"])
    if expect["outcome_basis"] is None:
        assert sealed is None
    else:
        assert sealed.to_dict() == expect["outcome_basis"]
        if sealed.problem is not None:
            assert sealed.problem in C.BASIS_PROBLEMS
    clear = read_clear_basis(expect["outcome_basis_clear"])
    if expect["outcome_basis_clear"] is None:
        assert clear is None
    else:
        assert clear.to_dict() == expect["outcome_basis_clear"]


def test_every_sealed_hash_is_the_control_seal(fixture, fixture_keys, basis_case):
    case = basis_case
    """The keyed hashes the gateway is expected to seal are the ones control
    recomputes: erasure by record finds exactly those rows."""
    sealed = case["expect"]["outcome_basis"] or {}
    clear = case["expect"]["outcome_basis_clear"] or {}
    tenant = fixture["record_id_key"]["tenant_id"]
    kid = fixture["record_id_key"]["kid"]
    if "raw_hmac" in sealed:
        assert sealed["raw_hmac"] == record_id.seal_raw(tenant, clear["raw"], kid, source=fixture_keys)
    for s, r in zip(sealed.get("records", []), clear.get("records", [])):
        assert s["id_hmac"] == record_id.seal_record(tenant, r["kind"], r["id"], kid, source=fixture_keys)
        assert record_id.matches(fixture_keys, tenant, r["kind"], r["id"], s["id_hmac"])


def test_every_record_id_case(fixture, record_id_case):
    case = record_id_case
    key_hex = case.get("key_hex", fixture["record_id_key"]["key_hex"])
    keys = record_id.FixedRecordIdKeys({case["kid"]: bytes.fromhex(key_hex)})
    got = record_id.seal_record(case["tenant_id"], case["kind"], case["id"], case["kid"], source=keys)
    assert got == case["id_hmac"]
    assert record_id.key_kid(got) == case["kid"]
    assert record_id.matches(keys, case["tenant_id"], case["kind"], case["id"], got)
    others = {c["name"]: c for c in fixture["record_id_cases"]}
    for other in case.get("differs_from", []):
        assert got != others[other]["id_hmac"]


def test_every_raw_hmac_case(fixture, fixture_keys, raw_hmac_case):
    case = raw_hmac_case
    got = record_id.seal_raw(case["tenant_id"], case["raw"], case["kid"], source=fixture_keys)
    assert got == case["raw_hmac"]
    assert record_id.key_kid(got) == case["kid"]


def test_a_differing_id_does_not_match(fixture, fixture_keys):
    tenant = fixture["record_id_key"]["tenant_id"]
    byname = {c["name"]: c for c in fixture["record_id_cases"]}
    sealed = byname["basis_ok_record"]["id_hmac"]
    assert record_id.matches(fixture_keys, tenant, "application", "APP-20261118-0001", sealed)
    assert not record_id.matches(fixture_keys, tenant, "application", "app-20261118-0001", sealed)
    assert not record_id.matches(fixture_keys, tenant, "case", "APP-20261118-0001", sealed)
    assert not record_id.matches(fixture_keys, "t2", "application", "APP-20261118-0001", sealed)


def test_a_version_the_keys_lack_is_unavailable_never_another_key(fixture, fixture_keys):
    byname = {c["name"]: c for c in fixture["record_id_cases"]}
    k2 = byname["second_key_version"]["id_hmac"]
    with pytest.raises(record_id.RecordKeyUnavailable):
        record_id.matches(fixture_keys, "default", "application", "APP-20261118-0001", k2)
    with pytest.raises(record_id.RecordKeyUnavailable):
        record_id.seal_record("default", "application", "x", "kr-000000000002", source=fixture_keys)


def test_the_sealed_forms_of_the_documented_vectors_read_back(fixture):
    """The three documents the chain vectors seal are fixture outputs."""
    byname = {c["name"]: c for c in fixture["cases"]}
    for name in ("ok_header", "capped", "newline_and_letter_in_metadata"):
        doc = byname[name]["expect"]["outcome_basis"]
        assert read_stored_basis(doc).to_dict() == doc


@pytest.mark.parametrize("bad", [
    {"carrier": "header"},                                                        # no clock
    {"carrier": "body", "received_at": "2026-11-18T10:02:12.000000Z"},            # unknown carrier
    {"carrier": "header", "received_at": "2026-11-18T10:02:12Z"},                 # not canonical
    {"carrier": "header", "received_at": "2026-02-30T10:02:12.000000Z"},          # not a date
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "raw": "x"},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "raw_hmac": "rraw1:k1:" + "0" * 64},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "raw_hmac": "rraw1:k" + "0" * 48 + ":" + "0" * 64},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "basis_signature": "verified"},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "basis_signature": {"verdict": "ok"}},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "basis_signature": {"verdict": "verified"}},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "basis_signature": {"verdict": "absent", "kid": "delegate-ed-1"}},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "basis_signature": {"verdict": "invalid", "kid": "a key with spaces"}},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "basis_signature": {"verdict": "invalid", "kid": None}},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "basis_signature": {"verdict": "verified", "kid": "k", "token": "e30..AA"}},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "problem": "mystery"},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "records": []},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "records": [{"kind": "application", "id": "APP-1", "version": "1"}]},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "records": [{"kind": "application", "id_hmac": "rid1:kr-000000000001:" + "A" * 64, "version": "1"}]},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z",
     "records": [{"kind": "application", "id_hmac": "rid1:kr-000000000001:" + "a" * 64, "version": "1", "id": "x"}]},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "missing": ["as_of", "record"]},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "missing": []},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "ruleset": "fc-rules"},
    {"carrier": "header", "received_at": "2026-11-18T10:02:12.000000Z", "note": "x"},
    ["carrier"],
])
def test_anything_but_the_sealed_shape_is_unreadable(bad):
    with pytest.raises(UnreadableBasis):
        read_stored_basis(bad)


@pytest.mark.parametrize("bad", [
    {},
    {"raw": 5},
    {"raw": "x" * 1025},
    {"raw": "x", "id": "APP-1"},
    {"records": [{"kind": "application", "id": "APP 1", "version": "1"}]},
    {"records": [{"kind": "application", "id_hmac": "rid1:kr-000000000001:" + "a" * 64, "version": "1"}]},
])
def test_anything_but_the_clear_shape_is_unreadable(bad):
    with pytest.raises(UnreadableBasis):
        read_clear_basis(bad)


def test_recorded_age_is_floored_whole_seconds(fixture):
    byname = {c["name"]: c for c in fixture["cases"]}
    ok = read_stored_basis(byname["ok_header"]["expect"]["outcome_basis"])
    assert ok.recorded_age_seconds() == 1
    truncated = read_stored_basis(byname["nine_fraction_digits_truncate"]["expect"]["outcome_basis"])
    # received 10:02:12.000000, as of 10:02:11.123456: 0.876544 s, floored.
    assert truncated.recorded_age_seconds() == 0
    ahead = read_stored_basis(byname["as_of_60s_ahead"]["expect"]["outcome_basis"])
    assert ahead.recorded_age_seconds() == -60
    no_as_of = read_stored_basis(byname["no_as_of_no_expires"]["expect"]["outcome_basis"])
    assert no_as_of.recorded_age_seconds() is None


def test_every_signature_verdict_reads_back(fixture):
    """Each verdict the gateway seals (verified, invalid with and without a
    registered key, absent) is what the control reader returns."""
    seen = set()
    for case in fixture["cases"]:
        doc = case["expect"]["outcome_basis"]
        if doc and "basis_signature" in doc:
            got = read_stored_basis(doc).basis_signature
            assert got.to_dict() == doc["basis_signature"], case["name"]
            seen.add((got.verdict, got.kid is not None))
    assert seen == {("verified", True), ("invalid", True), ("invalid", False), ("absent", False)}


def test_the_card_key_set_of_the_fixture_is_one_control_stores(fixture):
    """The delegate keys the fixture verifies against are a key set the
    card validation admits unchanged."""
    from app.services.a2a import outcome_signing_keys

    jwks = fixture["outcome_signing_jwks"]
    assert outcome_signing_keys.normalise(jwks) == jwks
