# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The audit chain's canonical row format v6

The row hash covers the scalar fields, the JSON decision records
(`compliance_tags`, `guardrails_skipped`, `guardrails_degraded`,
`pre_action_state`, `custom_metadata`, `tags`), each as its RFC 8785 (JSON
Canonicalization Scheme) text, the credential that made the call
(`credential_kind`, `credential_assurance`, `credential_ref`,
`credential_policy_outcome`), each a plain string, then the outcome a step
reported (`outcome_id`), the basis a delegate gave for it in its sealed form
(`outcome_basis`, JCS text: record ids and the raw text only as keyed
hashes), the judgement of that basis (`outcome_basis_conformance`) and the
run-policy decisions on the step (`run_policy_decisions`, JCS text). The core
(`services/jcs.rs`, `services/audit_chain.rs`) and this repo's reference
verifier (`app/services/audit_chain_canonical.py`) implement the format
independently; this suite pins:

* **RFC 8785's own vectors** — number serialisation (Appendix B), the main
  example, UTF-16 key ordering, string escaping — identical to the core's
  `jcs::tests`, and checks the core still pins every one of them.
* **Brutor row vectors** — the same rows, the same hashes, as the core's
  `audit_chain::tests::fixed_vectors_pin_the_format`. v6 is the one format
  this release writes and the one the verifier computes.
* **Tamper behaviour** — a value change in any JSON, credential, outcome or
  decision column breaks a row (one hex digit of a keyed record hash, its
  key version, the raw digest); re-ordering keys, re-spacing or re-spelling
  numbers does not; editing or erasing the clear basis does not; the version
  label cannot make a row verify; exported rows verify offline.
* **No clear record id is sealed** — for every case of the core's outcome
  basis fixture, the canonical bytes hold none of its record ids or raw text.
"""

from __future__ import annotations

import gzip
import json
import math
import re
import struct

import pytest

from app.services import audit_chain_canonical as canon
from app.services.audit_chain_canonical import (
    CHAIN_EXCLUDED_COLUMNS,
    GENESIS_HASH,
    V3_FIELDS,
    V4_ADDED_FIELDS,
    V5_ADDED_FIELDS,
    V6_ADDED_FIELDS,
    V6_FIELDS,
    SEALED_JSON_FIELDS,
    CANONICAL_VERSION,
    canonical_row_bytes,
    hash_row,
    jcs_canonicalize,
    jcs_number,
    row_matches,
    verify_rows,
)
from tests.core_repo import core_repo_path, core_source
from tests.test_audit_chain_v3 import (  # noqa: F401 — shared vectors and fixtures
    DEST_TYPE_S3,
    VECTOR_PREV,
    _make_destination,
    _seal,
    captured_s3,
    captured_webhook,
    db,
    encryption,
    service_with_stubs,
    vector_full as vector_full_v3,
    vector_sparse,
)


@pytest.fixture(autouse=True)
def _rows_are_exported_as_soon_as_they_are_written(monkeypatch):
    """A run leaves the newest moments for the next one
    (`tests/test_audit_export_service.py`); these tests export what they
    have just written."""
    from app.services.audit_export import service as export_service

    monkeypatch.setattr(export_service, "COMMIT_LAG_SECONDS", 0)

# The core's files these tests read, under its `src/` (`tests/core_repo.py`).
CORE_CHAIN = ("services", "audit_chain.rs")
CORE_JCS = ("services", "jcs.rs")


def _core(parts: tuple) -> str:
    path = core_source(*parts)
    if not path.exists():
        pytest.fail(f"{path} is not in the core — the cross-repo pin cannot run")
    return path.read_text()


# ---------------------------------------------------------------------------
# RFC 8785 vectors — mirrored verbatim in the core's `jcs::tests`
# ---------------------------------------------------------------------------

#: RFC 8785 Appendix B: IEEE-754 bit pattern -> the text JCS requires.
RFC8785_NUMBERS = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]

#: RFC 8785 §3.2.2 — the worked example (input text, canonical text).
RFC8785_MAIN_IN = (
    '{\n  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n'
    '  "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",\n'
    '  "literals": [null, true, false]\n}'
)
RFC8785_MAIN_OUT = (
    '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
    '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
)

#: RFC 8785 §3.2.3 — members sorted by UTF-16 code units: U+1F600
#: (0xD83D 0xDE00) sorts before U+FB33 although its code point is larger.
RFC8785_SORT_IN = (
    '{"\\u20ac": "Euro Sign", "\\r": "Carriage Return", '
    '"\\ufb33": "Hebrew Letter Dalet With Dagesh", "1": "One", '
    '"\\ud83d\\ude00": "Emoji: Grinning Face", "\\u0080": "Control", '
    '"\\u00f6": "Latin Small Letter O With Diaeresis"}'
)
RFC8785_SORT_OUT = (
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control",'
    '"ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign",'
    '"\U0001f600":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}'
)


class TestRfc8785:
    @pytest.mark.parametrize(("bits", "want"), RFC8785_NUMBERS)
    def test_number_vectors(self, bits, want):
        assert jcs_number(struct.unpack(">d", bytes.fromhex(bits))[0]) == want

    @pytest.mark.parametrize(("bits", "want"), RFC8785_NUMBERS)
    def test_the_core_pins_the_same_number_vectors(self, bits, want):
        src = _core(CORE_JCS)
        assert f'(0x{bits}, "{want}")' in src, f"core jcs.rs no longer pins {bits} -> {want}"

    @pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf, 10**400])
    def test_non_finite_numbers_have_no_canonical_form(self, bad):
        with pytest.raises(ValueError):
            jcs_number(bad)

    def test_main_example(self):
        assert jcs_canonicalize(json.loads(RFC8785_MAIN_IN)) == RFC8785_MAIN_OUT

    def test_utf16_key_ordering(self):
        assert jcs_canonicalize(json.loads(RFC8785_SORT_IN)) == RFC8785_SORT_OUT

    def test_string_escaping_follows_json_stringify(self):
        # Same input and output as the core's `string_escaping_follows_json_stringify`.
        value = "\x00\x01\x08\t\n\x0b\x0c\r\x1f\x7f \"\\/é"
        assert jcs_canonicalize(value) == '"\\u0000\\u0001\\b\\t\\n\\u000b\\f\\r\\u001f\x7f \\"\\\\/é"'

    def test_nested_structures_and_literals(self):
        v = {"b": [1, {"z": None, "a": [True, False]}], "a": {}, "c": []}
        assert jcs_canonicalize(v) == '{"a":{},"b":[1,{"a":[true,false],"z":null}],"c":[]}'

    def test_integers_beyond_2_pow_53_serialise_as_doubles(self):
        v = json.loads("[9007199254740993, 18446744073709551615, -1]")
        assert jcs_canonicalize(v) == "[9007199254740992,18446744073709552000,-1]"

    def test_layout_and_number_spelling_do_not_matter(self):
        a = json.loads('{"kind":"llm_quota","used":1.50,"n":10}')
        b = json.loads('{ "n" : 1e1 ,\n "used":1.5, "kind" :"llm_quota" }')
        assert jcs_canonicalize(a) == jcs_canonicalize(b) == '{"kind":"llm_quota","n":10,"used":1.5}'

    @pytest.mark.parametrize(
        "bad",
        ["\ud800", {1: "x"}, {"x": object()}, b"bytes"],
        ids=["lone-surrogate", "non-string-key", "non-json-value", "bytes"],
    )
    def test_non_json_input_is_refused(self, bad):
        with pytest.raises((ValueError, TypeError)):
            jcs_canonicalize(bad)

    def test_booleans_are_not_numbers(self):
        # bool subclasses int in Python; JCS must still print true/false.
        assert jcs_canonicalize([True, 1, False, 0]) == "[true,1,false,0]"
        with pytest.raises(TypeError):
            jcs_number(True)


# ---------------------------------------------------------------------------
# Brutor row vectors — mirrored in the core's `fixed_vectors_pin_the_format`
# ---------------------------------------------------------------------------

#: The JSON documents of the core's `vector_full()`: keys out of order,
#: non-ASCII and escapable text, a key above U+FFFF beside one in
#: U+E000..U+FFFF, and numbers whose ES spelling differs from the literal.
JSON_DOCS = dict(
    compliance_tags=["soc2.cc6.6", "eu_ai_act.high"],
    guardrails_skipped=[{"reason": "detector_timeout", "config": "gr-2", "check": "toxic_content"}],
    guardrails_degraded=[{"tier": "fallback", "config": "gr-1", "check": "pii"}],
    pre_action_state={
        "kind": "llm_quota",
        "window_tokens": 120000,
        "spend_usd": 41.5,
        "ratio": 0.1234,
        "big": 1e21,
        "tiny": 1e-7,
        "flags": {"z": True, "a": None},
    },
    custom_metadata={
        "otel": {"span_name": "tool €", "service_name": 'crm\n"svc"'},
        "conversation_handle": "01K6V4HANDLE0000000000000",
        "\U0001f600": 1,
        "דּ": 2,
    },
    tags={"refusal": "quota", "scope": "tenant", "limits": [1, 2.5, -0.0]},
)


#: The credential of the core's `vector_full()`.
CREDENTIAL_FULL = dict(
    credential_kind="api_key",
    credential_assurance="key",
    credential_ref="api_key:key-1",
    credential_policy_outcome="below_policy",
)


# -- v6: what a delegate reported, and the run-policy decisions ---------------
#
# A delegate's basis in its sealed form under the outcome basis fixture's
# published test key (tenant `default`, key version 1, key bytes 0x00..0x1f).
# Each is a case of that fixture (`capped`, `ok_header`,
# `newline_and_letter_in_metadata`). Written with their keys out of order, as
# the core writes them.

BASIS_FULL = (
    '{"records":[{"version":"14","kind":"application","id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f"}],'
    '"received_at":"2026-11-18T10:02:12.000000Z","expires_effective":"2026-11-18T10:17:11.000000Z",'
    '"ruleset":"fc-rules@2026.11.3","as_of":"2026-11-18T10:02:11.000000Z","expires":"2026-11-18T10:30:11.000000Z",'
    '"basis_signature":{"verdict":"absent"},"raw_hmac":"rraw1:kr-000000000001:210c5452003406d00c4e7570ed8e982c54f4c3a845f528e7b4d6a88c7222709b","carrier":"header"}'
)
BASIS_FULL_JCS = (
    '{"as_of":"2026-11-18T10:02:11.000000Z","basis_signature":{"verdict":"absent"},"carrier":"header","expires":"2026-11-18T10:30:11.000000Z",'
    '"expires_effective":"2026-11-18T10:17:11.000000Z",'
    '"raw_hmac":"rraw1:kr-000000000001:210c5452003406d00c4e7570ed8e982c54f4c3a845f528e7b4d6a88c7222709b",'
    '"received_at":"2026-11-18T10:02:12.000000Z",'
    '"records":[{"id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f",'
    '"kind":"application","version":"14"}],"ruleset":"fc-rules@2026.11.3"}'
)
BASIS_OK = (
    '{"carrier":"header","received_at":"2026-11-18T10:02:12.000000Z",'
    '"basis_signature":{"verdict":"absent"},"raw_hmac":"rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb91e",'
    '"records":[{"kind":"application","id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f","version":"14"}],'
    '"as_of":"2026-11-18T10:02:11.000000Z","ruleset":"fc-rules@2026.11.3","expires_effective":"2026-11-18T10:17:11.000000Z"}'
)
BASIS_OK_JCS = (
    '{"as_of":"2026-11-18T10:02:11.000000Z","basis_signature":{"verdict":"absent"},"carrier":"header","expires_effective":"2026-11-18T10:17:11.000000Z",'
    '"raw_hmac":"rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb91e",'
    '"received_at":"2026-11-18T10:02:12.000000Z",'
    '"records":[{"id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f",'
    '"kind":"application","version":"14"}],"ruleset":"fc-rules@2026.11.3"}'
)
BASIS_INVALID = (
    '{"carrier":"metadata","received_at":"2026-11-18T10:02:12.000000Z",'
    '"basis_signature":{"verdict":"absent"},"raw_hmac":"rraw1:kr-000000000001:c71510452b1a50ece7519017902f349e9c269e9463e63b1cbcebfc6c2fd191df","problem":"not_ascii"}'
)
BASIS_INVALID_JCS = (
    '{"basis_signature":{"verdict":"absent"},"carrier":"metadata","problem":"not_ascii",'
    '"raw_hmac":"rraw1:kr-000000000001:c71510452b1a50ece7519017902f349e9c269e9463e63b1cbcebfc6c2fd191df",'
    '"received_at":"2026-11-18T10:02:12.000000Z"}'
)
#: Two run-policy decisions on one step: an enforced prerequisite that
#: refused it, and an audited rule that passed.
DECISIONS_FULL = (
    '[{"verdict":"deny","seq":4,"policy_id":"kyc-before-credit","mode":"enforce","kind":"requires","policy_version":3,'
    '"ai_system_id":"sys-support","reason":"no_event","relied_on_seqs":[],"decided_at":"2026-09-27T14:03:07.123456Z"},'
    '{"seq":4,"relied_on_seqs":[1,2],"policy_id":"no-export-after-pii","policy_version":1,"ai_system_id":"sys-support",'
    '"kind":"forbids_after","mode":"audit","verdict":"pass",'
    '"correlation_ref":"hmac:5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",'
    '"decided_at":"2026-09-27T14:03:07.123456Z"}]'
)
DECISIONS_FULL_JCS = (
    '[{"ai_system_id":"sys-support","decided_at":"2026-09-27T14:03:07.123456Z","kind":"requires","mode":"enforce",'
    '"policy_id":"kyc-before-credit","policy_version":3,"reason":"no_event","relied_on_seqs":[],"seq":4,"verdict":"deny"},'
    '{"ai_system_id":"sys-support",'
    '"correlation_ref":"hmac:5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",'
    '"decided_at":"2026-09-27T14:03:07.123456Z","kind":"forbids_after","mode":"audit","policy_id":"no-export-after-pii",'
    '"policy_version":1,"relied_on_seqs":[1,2],"seq":4,"verdict":"pass"}]'
)
#: One audited decision taken without a readable history: it passes and says why.
DECISIONS_AUDIT = (
    '[{"seq":2,"policy_id":"kyc-before-credit","kind":"requires","mode":"audit","verdict":"pass",'
    '"reason":"history_unavailable","policy_version":1,"relied_on_seqs":[],"ai_system_id":"sys-loans",'
    '"decided_at":"2026-09-27T14:03:07.000000Z"}]'
)
DECISIONS_AUDIT_JCS = (
    '[{"ai_system_id":"sys-loans","decided_at":"2026-09-27T14:03:07.000000Z","kind":"requires","mode":"audit",'
    '"policy_id":"kyc-before-credit","policy_version":1,"reason":"history_unavailable","relied_on_seqs":[],'
    '"seq":2,"verdict":"pass"}]'
)

#: The outcome fields and decisions of the core's `vector_full()`.
def _outcome_full() -> dict:
    return dict(
        outcome_id="screening_completed.clear",
        outcome_basis=json.loads(BASIS_FULL),
        outcome_basis_conformance="capped",
        run_policy_decisions=json.loads(DECISIONS_FULL),
    )


def vector_full() -> dict:
    return dict(vector_full_v3(), **json.loads(json.dumps(JSON_DOCS)), **CREDENTIAL_FULL, **_outcome_full())


def vector_outcome_basis() -> dict:
    """The documented outcome vector: the sparse row with a delegate's `ok`
    basis (docs reference/audit-row.mdx)."""
    return dict(
        vector_sparse(0),
        outcome_id="screening_completed.clear",
        outcome_basis=json.loads(BASIS_OK),
        outcome_basis_conformance="ok",
    )


def vector_outcome_basis_invalid() -> dict:
    return dict(
        vector_sparse(0),
        outcome_id="screening_completed.hit",
        outcome_basis=json.loads(BASIS_INVALID),
        outcome_basis_conformance="invalid",
    )


def vector_outcome_reported() -> dict:
    """A client's run-closing report, sealed."""
    return dict(vector_sparse(0), outcome_id="application_processed.loan_approved")


def vector_run_policy_decisions() -> dict:
    return dict(vector_sparse(0), run_policy_decisions=json.loads(DECISIONS_AUDIT))


def vector_sparse_json() -> dict:
    """The documented JSON vector (docs reference/audit-row.mdx)."""
    return dict(vector_sparse(0), pre_action_state=json.loads('{"window":"day","used":1.50,"kind":"llm_quota"}'))


def vector_credential() -> dict:
    """The documented credential vector: the sparse row, made by a workload
    token that met its identity policy. Mirror of the core's
    `vector_credential()`."""
    return dict(
        vector_sparse(0),
        idp_server_id="idp-1",
        credential_kind="workload_token",
        credential_assurance="workload",
        credential_ref="token:idp-1:spiffe://example.org/agent",
        credential_policy_outcome="met",
    )


#: The gateway's exact-digits vector: an integer outside the range
#: a double holds exactly is stored by the writer as a string of its digits,
#: and the verifier hashes the stored document character for character.
EXACT_DIGITS = (
    '{"n":"9007199254740993","safe":9007199254740991,"neg":"-9007199254740993",'
    '"list":[1,"18446744073709551615"],"ratio":0.25}'
)


def vector_sparse_exact_digits(n: str = "9007199254740993") -> dict:
    document = json.loads(EXACT_DIGITS)
    document["n"] = n
    return dict(vector_sparse(0), custom_metadata=document)


V6_VECTORS = [
    ("full", GENESIS_HASH, "1e12683491721780f6329078f291f9d924509f8141bbfe1679f37076d0a43f46"),
    ("sparse", VECTOR_PREV, "514b63c7073eb73d47284c6be719e48576b60c4ed683cd78d81cc145d0e93695"),
    ("sparse_ms", VECTOR_PREV, "ab6b2008729840ca836d0cac7c593edb37c115d5fcb9c9173f64e20d18f596e8"),
    ("sparse_json", VECTOR_PREV, "d5811c8a834d27c15029adad4aee8248fe3c918458a5dcadec9f49209ffafe58"),
    ("credential", VECTOR_PREV, "09179de33c9c029c9eeb789a678d1c2c18b49c9f24c36a4966ddfbdfee1c35c7"),
    ("sparse_exact_digits", VECTOR_PREV, "7ee9254dc3906178edff309c42c3c5b2536e3fbc204123455ea4df7c7177f810"),
    # One less, the same double: another hash.
    ("sparse_exact_digits_less", VECTOR_PREV, "ae0f0c155ab515282b0e685de20f712d1ba044c2f2adfc32f76c095cebf54433"),
    ("outcome_basis", VECTOR_PREV, "e5ee80edf89ad9d43a15b22acc6f93ef5147cd8b5ce22ab944879c8721002d7c"),
    ("outcome_basis_invalid", VECTOR_PREV, "aae6fac7dac520a3e270ee36ce09af330a7758782b42dbad7f3ec8874dd8eda4"),
    ("outcome_reported", VECTOR_PREV, "a118cf98b43cbfd96ef950a18c168321bd617943f33a8ac8fed2ee91753ca854"),
    ("run_policy_decisions", VECTOR_PREV, "a1008207a67152a7bc9a6b327d389a214811efb54044b15263088409becce2db"),
]


def _vector(name: str) -> dict:
    return {
        "full": vector_full,
        "sparse": lambda: vector_sparse(0),
        "sparse_ms": lambda: vector_sparse(250000),
        "sparse_json": vector_sparse_json,
        "credential": vector_credential,
        "sparse_exact_digits": vector_sparse_exact_digits,
        "sparse_exact_digits_less": lambda: vector_sparse_exact_digits("9007199254740992"),
        "outcome_basis": vector_outcome_basis,
        "outcome_basis_invalid": vector_outcome_basis_invalid,
        "outcome_reported": vector_outcome_reported,
        "run_policy_decisions": vector_run_policy_decisions,
    }[name]()


class TestFixedVectors:
    @pytest.mark.parametrize(("name", "prev", "expected"), V6_VECTORS)
    def test_reference_verifier_matches_the_core(self, name, prev, expected):
        assert hash_row(_vector(name), prev) == expected

    @pytest.mark.parametrize(("name", "prev", "expected"), V6_VECTORS)
    def test_the_core_pins_the_same_vectors(self, name, prev, expected):
        assert expected in _core(CORE_CHAIN), f"the core no longer pins {name} = {expected}"

    def test_the_exact_digits_vector_is_the_gateways_stored_document(self):
        # The row the gateway's test hashes: `vector_sparse(0)` with this
        # stored document, as its source has it.
        core = re.sub(r"\s+", "", _core(CORE_CHAIN))
        assert "fnthe_exact_digits_vector_is_what_the_control_plane_verifier_computes()" in core
        assert EXACT_DIGITS in core
        assert jcs_canonicalize(json.loads(EXACT_DIGITS)) == (
            '{"list":[1,"18446744073709551615"],"n":"9007199254740993","neg":"-9007199254740993",'
            '"ratio":0.25,"safe":9007199254740991}'
        )

    def test_the_json_documents_match_the_core_vector(self):
        # The core writes the same documents with `json!`; pin their
        # canonical text here so a changed vector in either repo is a
        # visible, reviewed edit rather than two hashes quietly moving.
        assert jcs_canonicalize(JSON_DOCS["pre_action_state"]) == (
            '{"big":1e+21,"flags":{"a":null,"z":true},"kind":"llm_quota",'
            '"ratio":0.1234,"spend_usd":41.5,"tiny":1e-7,"window_tokens":120000}'
        )
        assert jcs_canonicalize(JSON_DOCS["custom_metadata"]) == (
            '{"conversation_handle":"01K6V4HANDLE0000000000000",'
            '"otel":{"service_name":"crm\\n\\"svc\\"","span_name":"tool €"},'
            '"\U0001f600":1,"דּ":2}'
        )
        assert jcs_canonicalize(JSON_DOCS["tags"]) == '{"limits":[1,2.5,0],"refusal":"quota","scope":"tenant"}'

    @pytest.mark.parametrize(
        ("written", "canonical"),
        [
            (BASIS_FULL, BASIS_FULL_JCS),
            (BASIS_OK, BASIS_OK_JCS),
            (BASIS_INVALID, BASIS_INVALID_JCS),
            (DECISIONS_FULL, DECISIONS_FULL_JCS),
            (DECISIONS_AUDIT, DECISIONS_AUDIT_JCS),
        ],
    )
    def test_the_v6_documents_match_the_core_vectors(self, written, canonical):
        # The same documents as written and as their JCS text, on both sides.
        assert jcs_canonicalize(json.loads(written)) == canonical
        core = _core(CORE_CHAIN)
        assert f'r#"{written}"#' in core, "the core writes another document"
        assert f'r#"{canonical}"#' in core, "the core pins another canonical text"

    @pytest.mark.parametrize(
        ("case", "written"),
        [("capped", BASIS_FULL), ("ok_header", BASIS_OK), ("newline_and_letter_in_metadata", BASIS_INVALID)],
    )
    def test_every_basis_document_is_a_fixture_case_in_sealed_form(self, case, written):
        (found,) = [c for c in _basis_fixture()["cases"] if c["name"] == case]
        doc = json.loads(written)
        assert doc == found["expect"]["outcome_basis"]
        assert "raw" not in doc
        assert all("id" not in r for r in doc.get("records", []))

    def test_the_layout_is_exactly_as_documented(self):
        present = {
            "id": "01K6V3VECTOR0000000000SPARSE",
            "tenant_id": "tenant-vec",
            "timestamp": "2026-09-27T14:03:07.000000Z",
            "source": "otel",
            "proxy_type": "llm",
            "http_method": "POST",
            "endpoint": "/v1/chat/completions",
            "is_auth_event": "0",
            "guardrail_blocked": "0",
            "argument_policy_denied": "0",
            "pii_detected": "0",
            "success": "0",
            "pre_action_state": '{"kind":"llm_quota","used":1.5,"window":"day"}',
            "credential_kind": "api_key",
            "credential_ref": "api_key:k",
            "outcome_id": "application_processed.loan_approved",
        }

        def field(s: str) -> bytes:
            raw = s.encode()
            return b"\x01" + len(raw).to_bytes(4, "big") + raw

        want = b"v6\x00" + b"".join(
            field(present[n]) if n in present else b"\x00"
            for n in V3_FIELDS + V4_ADDED_FIELDS + V5_ADDED_FIELDS + V6_ADDED_FIELDS
        ) + field(VECTOR_PREV)
        row = dict(
            vector_sparse_json(),
            credential_kind="api_key",
            credential_ref="api_key:k",
            outcome_id="application_processed.loan_approved",
        )
        assert canonical_row_bytes(row, VECTOR_PREV) == want


# ---------------------------------------------------------------------------
# Tamper behaviour
# ---------------------------------------------------------------------------


def _reordered(value):
    """The same JSON data with every object's keys in reverse order —
    Python dicts keep insertion order, so this is a real re-ordering."""
    if isinstance(value, dict):
        return {k: _reordered(value[k]) for k in reversed(list(value))}
    if isinstance(value, list):
        return [_reordered(v) for v in value]
    return value


class TestTamper:
    @pytest.mark.parametrize("column", SEALED_JSON_FIELDS)
    def test_a_value_change_breaks_a_row(self, column):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        assert not row_matches(dict(row, **{column: {"forged": column}}), CANONICAL_VERSION, GENESIS_HASH, sealed)
        assert not row_matches(dict(row, **{column: None}), CANONICAL_VERSION, GENESIS_HASH, sealed), "NULLing is an edit"

    @pytest.mark.parametrize("column", V5_ADDED_FIELDS)
    def test_a_credential_edit_breaks_a_row(self, column):
        # A refused call rewritten as one that met its policy, a key as a
        # workload token, another reference: each breaks the row.
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        assert row_matches(row, CANONICAL_VERSION, GENESIS_HASH, sealed)
        assert not row_matches(dict(row, **{column: "forged"}), CANONICAL_VERSION, GENESIS_HASH, sealed)
        assert not row_matches(dict(row, **{column: None}), CANONICAL_VERSION, GENESIS_HASH, sealed), "NULLing is an edit"

    @pytest.mark.parametrize("column", ["outcome_id", "outcome_basis_conformance"])
    def test_an_outcome_edit_breaks_a_row(self, column):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        assert not row_matches(dict(row, **{column: "forged"}), CANONICAL_VERSION, GENESIS_HASH, sealed)
        assert not row_matches(dict(row, **{column: None}), CANONICAL_VERSION, GENESIS_HASH, sealed), "NULLing is an edit"

    @pytest.mark.parametrize(
        "edit",
        ["one hex digit of an id_hmac", "its key version", "one hex digit of the raw_hmac", "a record version"],
    )
    def test_an_edit_of_a_keyed_hash_breaks_a_row(self, edit):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        basis = json.loads(BASIS_FULL)
        record = basis["records"][0]
        flip = lambda s: s[:-1] + ("1" if s[-1] == "0" else "0")  # noqa: E731
        if edit == "one hex digit of an id_hmac":
            record["id_hmac"] = flip(record["id_hmac"])
        elif edit == "its key version":
            record["id_hmac"] = record["id_hmac"].replace("rid1:kr-000000000001:", "rid1:kr-000000000002:", 1)
        elif edit == "one hex digit of the raw_hmac":
            basis["raw_hmac"] = flip(basis["raw_hmac"])
        else:
            record["version"] = "15"
        assert not row_matches(dict(row, outcome_basis=basis), CANONICAL_VERSION, GENESIS_HASH, sealed), edit

    @pytest.mark.parametrize(
        "edit",
        [
            {"verdict": "pass"},
            {"mode": "audit"},
            {"relied_on_seqs": [1]},
            {"policy_version": 4},
            {"reason": "outside_window"},
            {"decided_at": "2026-09-27T14:03:07.123457Z"},
        ],
    )
    def test_an_edit_of_a_decision_breaks_a_row(self, edit):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        decisions = json.loads(DECISIONS_FULL)
        decisions[0].update(edit)
        assert not row_matches(dict(row, run_policy_decisions=decisions), CANONICAL_VERSION, GENESIS_HASH, sealed)
        dropped = json.loads(DECISIONS_FULL)[1:]
        assert not row_matches(dict(row, run_policy_decisions=dropped), CANONICAL_VERSION, GENESIS_HASH, sealed)

    def test_the_clear_basis_is_outside_the_chain(self):
        # Editing or erasing the clear record ids and raw text never breaks
        # the row: the sealed keyed hashes stay and prove what they held.
        row = dict(
            vector_full(),
            outcome_basis_clear={
                "raw": "record=application:APP-20261118-0001@14; as_of=2026-11-18T10:02:11Z",
                "records": [{"kind": "application", "id": "APP-20261118-0001", "version": "14"}],
            },
        )
        sealed = hash_row(row, GENESIS_HASH)
        assert row_matches(dict(row, outcome_basis_clear=None), CANONICAL_VERSION, GENESIS_HASH, sealed)
        assert row_matches(dict(row, outcome_basis_clear={"raw": "x"}), CANONICAL_VERSION, GENESIS_HASH, sealed)
        assert CHAIN_EXCLUDED_COLUMNS["outcome_basis_clear"] == "ErasableIdentifier"

    @pytest.mark.parametrize("column", SEALED_JSON_FIELDS)
    def test_key_reordering_and_relayout_do_not_break_a_row(self, column):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        reordered = _reordered(row[column])
        assert row_matches(dict(row, **{column: reordered}), CANONICAL_VERSION, GENESIS_HASH, sealed)
        # Through text with different whitespace and number spelling, as a
        # recipient re-parsing an export would see it.
        relaid = json.loads(json.dumps(reordered, indent=3, ensure_ascii=True))
        assert row_matches(dict(row, **{column: relaid}), CANONICAL_VERSION, GENESIS_HASH, sealed)

    def test_small_edits_inside_a_document_are_detected(self):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        for edit in (
            {"pre_action_state": dict(row["pre_action_state"], spend_usd=41.500001)},
            {"pre_action_state": dict(row["pre_action_state"], flags={"z": False, "a": None})},
            {"compliance_tags": list(reversed(row["compliance_tags"]))},
        ):
            assert not row_matches(dict(row, **edit), CANONICAL_VERSION, GENESIS_HASH, sealed), edit

    def test_sql_null_and_a_json_null_document_are_the_same_absence(self):
        # The ORM reads a JSON `null` document back as None; the core treats
        # Some(Value::Null) as absent. Either way the bytes are 0x00.
        row = dict(vector_full(), tags=None)
        assert hash_row(row, GENESIS_HASH) != hash_row(dict(row, tags={}), GENESIS_HASH)

    def test_the_version_label_cannot_make_a_row_verify(self):
        row = vector_full()
        sealed = hash_row(row, GENESIS_HASH)
        assert row_matches(row, CANONICAL_VERSION, GENESIS_HASH, sealed)
        for label in ("v7", "v5", "v4", "v3", "v2", "v1", "", None):
            assert not row_matches(row, label, GENESIS_HASH, sealed), label

    def test_a_json_edit_in_a_chain_breaks_that_row(self):
        sealed = _seal([dict(vector_full(), id=f"r{i}") for i in range(3)])
        assert verify_rows(sealed).ok
        sealed[2]["guardrails_skipped"] = []
        assert verify_rows(sealed).rows_bad == ["r2"]


# ---------------------------------------------------------------------------
# No clear record id is sealed
# ---------------------------------------------------------------------------


def _basis_fixture() -> dict:
    """The core's copy of the outcome basis fixture. Absent is a failure:
    the guard below must never pass by skipping."""
    path = core_repo_path() / "tests" / "fixtures" / "outcome_basis_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core — the outcome basis fixture is required")
    return json.loads(path.read_text())


def _clear_values(case: dict) -> list:
    """What a case puts in front of the gateway in the clear: the record ids
    and raw text it expects in the clear column, and the basis text sent."""
    out = []
    clear = case["expect"].get("outcome_basis_clear") or {}
    if clear.get("raw") is not None:
        out.append(clear["raw"])
    out += [r["id"] for r in clear.get("records", [])]
    out += list(case.get("header_values") or [])
    # A JSON null in the metadata is "not reported": no clear value.
    if case.get("metadata_value") is not None:
        v = case["metadata_value"]
        out.append(v if isinstance(v, str) else json.dumps(v))
    return [v for v in out if v.strip(" \t")]


def test_sealed_basis_has_no_clear_id():
    cases = _basis_fixture()["cases"]
    checked = 0
    for case in cases:
        row = dict(
            vector_full(),
            outcome_id=case["outcome_id"],
            outcome_basis=case["expect"]["outcome_basis"],
            outcome_basis_conformance=case["expect"]["basis_conformance"],
            outcome_basis_clear=case["expect"].get("outcome_basis_clear"),
        )
        canonical = canonical_row_bytes(row, GENESIS_HASH)
        for value in _clear_values(case):
            assert value.encode("utf-8") not in canonical, (case["name"], value)
            checked += 1
    assert checked > len(cases)


# ---------------------------------------------------------------------------
# Parity with the core and the migration
# ---------------------------------------------------------------------------


class TestCoreParity:
    @pytest.mark.parametrize(
        ("name", "fields"),
        [
            ("V4_ADDED_FIELDS", V4_ADDED_FIELDS),
            ("V5_ADDED_FIELDS", V5_ADDED_FIELDS),
            ("V6_ADDED_FIELDS", V6_ADDED_FIELDS),
            ("SEALED_JSON_FIELDS", SEALED_JSON_FIELDS),
        ],
    )
    def test_added_fields_match(self, name, fields):
        src = _core(CORE_CHAIN)
        start = src.index(f"pub const {name}")
        block = src[start : src.index("];", start)]
        assert tuple(re.findall(r'"([a-z0-9_]+)"', block)) == fields

    def test_no_json_column_is_left_outside_and_the_category_is_gone(self):
        assert V6_FIELDS == V3_FIELDS + V4_ADDED_FIELDS + V5_ADDED_FIELDS + V6_ADDED_FIELDS
        assert len(V6_FIELDS) == 82
        assert not set(V4_ADDED_FIELDS + V5_ADDED_FIELDS + V6_ADDED_FIELDS) & set(CHAIN_EXCLUDED_COLUMNS)
        assert "JsonDocument" not in set(CHAIN_EXCLUDED_COLUMNS.values())
        assert "JsonDocument" not in _core(CORE_CHAIN), "the retired exclusion reason is still named in the core"

    def test_every_orm_json_column_is_covered(self):
        # The class guard for this format: a JSON column is either inside the
        # chain (final when sealed) or excluded for a reason that is not
        # "it is JSON" — JCS removed that reason.
        from sqlalchemy import JSON

        from app.database.models.proxy_log import ProxyLog

        json_columns = {c.name for c in ProxyLog.__table__.c if isinstance(c.type, JSON)}
        assert json_columns, "the scan found no JSON column"
        # The JSON columns outside: the clear basis, an erasable identifier,
        # and the keyring versions the stored bodies' PII placeholders name,
        # derived from the bodies and removed with them.
        outside = {c for c in json_columns if c not in V6_FIELDS}
        assert outside == {"outcome_basis_clear", "pii_placeholder_kids"}, sorted(outside)
        assert CHAIN_EXCLUDED_COLUMNS["outcome_basis_clear"] == "ErasableIdentifier"
        assert CHAIN_EXCLUDED_COLUMNS["pii_placeholder_kids"] == "RemovableContent"
        assert json_columns - outside == set(SEALED_JSON_FIELDS)


# ---------------------------------------------------------------------------
# Exported rows verify on their own
# ---------------------------------------------------------------------------


class TestExportedRowsVerify:
    def test_an_export_carries_the_json_records_and_they_verify(
        self, db, service_with_stubs, captured_s3, captured_webhook
    ):
        from datetime import datetime, timedelta, timezone

        from app.database.models.proxy_log import ProxyLog
        from app.services.audit_export.service import AuditExportService

        now = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=654321)
        rows = []
        for i in range(3):
            r = vector_full()
            r.update(id=f"01K6EXPORTV6{i:014d}", tenant_id="test-tenant", timestamp=now)
            rows.append(r)
        sealed = _seal(rows, chain_id="chain-export-v6")
        for r in sealed:
            # Stored with keys in a different order than they were hashed in.
            r["pre_action_state"] = _reordered(r["pre_action_state"])
            r["custom_metadata"] = _reordered(r["custom_metadata"])
            db.add(ProxyLog(end_user_session_id="sess", **r))
        db.commit()

        dest = _make_destination(db, destination_type=DEST_TYPE_S3)
        AuditExportService(db=db, encryption_service=service_with_stubs).run_destination(dest.id)
        lines = gzip.decompress(captured_s3["calls"][0]["payload"]).decode().splitlines()
        exported = [json.loads(line) for line in lines[1:]]
        blocks = [dict(r["chain"]["fields"], **{k: r["chain"][k] for k in canon.CHAIN_COLUMNS}) for r in exported]

        for block in blocks:
            assert set(V4_ADDED_FIELDS) <= set(block), "a chain block must carry the JSON records"
            assert set(V5_ADDED_FIELDS) <= set(block), "a chain block must carry the credential"
            assert set(V6_ADDED_FIELDS) <= set(block), "a chain block must carry the outcome and decisions"

        report = verify_rows(blocks)
        assert report.ok, report
        assert report.versions == {CANONICAL_VERSION: 3}

        # Editing an exported decision record is caught offline.
        blocks[1]["guardrails_skipped"] = []
        assert not verify_rows(blocks).ok
        # ...and so is an exported credential verdict.
        blocks[1] = dict(blocks[1], guardrails_skipped=sealed[1]["guardrails_skipped"])
        assert verify_rows(blocks).ok
        blocks[2]["credential_policy_outcome"] = "met"
        assert not verify_rows(blocks).ok
        # ...and an exported basis or decision.
        blocks[2] = dict(blocks[2], credential_policy_outcome=sealed[2]["credential_policy_outcome"])
        assert verify_rows(blocks).ok
        blocks[0]["outcome_basis_conformance"] = "ok"
        assert not verify_rows(blocks).ok
        blocks[0] = dict(blocks[0], outcome_basis_conformance=sealed[0]["outcome_basis_conformance"])
        blocks[1]["run_policy_decisions"] = []
        assert not verify_rows(blocks).ok
