# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The pieces of configuration as code that need no application: RFC 8785
canonical JSON (the RFC's own vectors), the per-tenant fingerprints and
plan signatures, the kind registry's rules, the field diff and the
leaving-out of defaults an export does.
"""

from __future__ import annotations

import struct

import pytest

from app.composition.config_kinds import CONFIG_KINDS, ConfigKindRegistry, ConfigKindSpec
from app.services.config_as_code import jcs
from app.services.config_as_code.engine import diff, strip_defaults
from app.services.config_as_code.keys import Keys, fingerprint_kid
from app.services.config_as_code.kinds.guardrail import GuardrailSpec

# RFC 8785, appendix B: IEEE 754 doubles and their ECMAScript form.
NUMBERS = {
    "0000000000000000": "0", "8000000000000000": "0", "0000000000000001": "5e-324",
    "8000000000000001": "-5e-324", "7fefffffffffffff": "1.7976931348623157e+308",
    "4340000000000000": "9007199254740992", "c340000000000000": "-9007199254740992",
    "4430000000000000": "295147905179352830000", "44b52d02c7e14af5": "9.999999999999997e+22",
    "44b52d02c7e14af6": "1e+23", "44b52d02c7e14af7": "1.0000000000000001e+23",
    "444b1ae4d6e2ef4e": "999999999999999700000", "444b1ae4d6e2ef4f": "999999999999999900000",
    "444b1ae4d6e2ef50": "1e+21", "3eb0c6f7a0b5ed8c": "9.999999999999997e-7", "3eb0c6f7a0b5ed8d": "0.000001",
    "41b3de4355555553": "333333333.3333332", "41b3de4355555554": "333333333.33333325",
    "41b3de4355555555": "333333333.3333333", "41b3de4355555556": "333333333.3333334",
    "41b3de4355555557": "333333333.33333343", "becbf647612f3696": "-0.0000033333333333333333",
    "43143ff3c1cb0959": "1424953923781206.2",
}


class TestCanonicalJson:
    @pytest.mark.parametrize("bits,text", sorted(NUMBERS.items()))
    def test_numbers_are_written_as_ecmascript_writes_them(self, bits, text):
        assert jcs.canonical(struct.unpack(">d", bytes.fromhex(bits))[0]) == text

    def test_the_rfcs_sample(self):
        value = {
            "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
            "string": "\u20ac$\u000f\u000aA'\u0042\u0022\u005c\\\"/",
            "literals": [None, True, False],
        }
        assert jcs.canonical(value) == (
            '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
            '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
        )

    def test_members_sort_by_utf16_code_units(self):
        # U+1F600 is a surrogate pair (0xD83D...), so it sorts before U+FB33.
        value = {"דּ": 1, "\U0001f600": 2, "a": 3, "€": 4}
        assert jcs.canonical(value) == '{"a":3,"€":4,"\U0001f600":2,"דּ":1}'

    def test_a_digest_does_not_depend_on_member_order(self):
        assert jcs.digest({"a": 1, "b": [1, {"y": 2, "x": 1}]}) == jcs.digest({"b": [1, {"x": 1, "y": 2}], "a": 1})
        assert jcs.digest({"a": 1}).startswith("sha256:") and len(jcs.digest({})) == 71

    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), 2**53 + 1, {1: "x"}, object()])
    def test_what_json_cannot_hold_is_refused(self, bad):
        with pytest.raises(ValueError):
            jcs.canonical(bad)

    def test_a_lone_surrogate_is_escaped(self):
        assert jcs.canonical("\ud800") == '"\\ud800"'


class TestKeys:
    def test_a_fingerprint_is_stable_per_tenant_and_differs_between_tenants(self):
        a, b = Keys("t-a", 0), Keys("t-b", 0)
        assert a.fingerprint("s3cret") == a.fingerprint("s3cret")
        assert a.fingerprint("s3cret") != b.fingerprint("s3cret")
        assert a.fingerprint("s3cret") != a.fingerprint("s3cret2")
        assert "s3cret" not in a.fingerprint("s3cret")

    def test_a_fingerprint_names_its_key_version(self):
        keys = Keys("t-a", 0)
        fp = keys.fingerprint("x")
        assert fingerprint_kid(fp) == keys.current_kid()
        assert keys.fingerprint("x", fingerprint_kid(fp)) == fp
        assert fingerprint_kid("not one") is None

    def test_a_signature_binds_the_digest_the_tenant_and_the_expiry(self):
        keys = Keys("t-a", 0)
        sig = keys.sign("sha256:abc", "2026-01-01T00:00:00Z")
        assert keys.verify(sig, "sha256:abc", "2026-01-01T00:00:00Z")
        assert not keys.verify(sig, "sha256:abd", "2026-01-01T00:00:00Z")
        assert not keys.verify(sig, "sha256:abc", "2099-01-01T00:00:00Z")
        assert not Keys("t-b", 0).verify(sig, "sha256:abc", "2026-01-01T00:00:00Z")
        assert not keys.verify("nokid", "sha256:abc", "2026-01-01T00:00:00Z")
        assert not keys.verify("unknown-kid.AAAA", "sha256:abc", "2026-01-01T00:00:00Z")


def _target(kind: str, order: int) -> ConfigKindSpec:
    return ConfigKindSpec(kind, order, resolve=lambda db, t, n: [], name_of=lambda db, t, i: None)


class TestRegistry:
    def test_the_builtin_kinds_in_order(self):
        # The built-in (Community) kinds; an Enterprise run adds the extension's.
        assert [s.kind for s in CONFIG_KINDS.applied() if s.feature is None] == [
            "Stack", "Provider", "RoutingGroup", "Model", "MCPServer", "Guardrail", "ArgumentPolicy", "SemanticPolicy", "Skill",
            "AgentCard", "ResourceGroup", "AISystem", "AgentIdentity", "FactExtractor", "RunPolicy", "AIAsset"]
        # Reference targets: configured in the console, named by documents.
        assert [s.kind for s in CONFIG_KINDS.specs() if not s.applies] == ["EndUser", "IdentityProvider",
                                                                           "VirtualServer"]
        # A card applies after Skill and before the groups that bind it.
        assert CONFIG_KINDS.get("Skill").order < CONFIG_KINDS.get("AgentCard").order \
            < CONFIG_KINDS.get("ResourceGroup").order
        assert CONFIG_KINDS.get("Skill").order == 6

    @pytest.mark.parametrize("kind", ["Stack", "Plan", "AgentRun", "EvalResult", "lowercase", "With-Dash", ""])
    def test_a_reserved_or_malformed_name_is_refused(self, kind):
        with pytest.raises(ValueError):
            ConfigKindRegistry([_target(kind, 10)])

    @pytest.mark.parametrize("order", [0, 1001, "5", 2.5])
    def test_an_order_out_of_range_is_refused(self, order):
        with pytest.raises(ValueError):
            ConfigKindRegistry([_target("Widget", order)])

    def test_a_registration_is_all_or_none_and_a_name_once(self):
        registry = ConfigKindRegistry([_target("Widget", 10)])
        with pytest.raises(ValueError):
            registry.register([_target("Gadget", 11), _target("Widget", 12)])
        assert registry.get("Gadget") is None
        same = registry.get("Widget")
        registry.register([same])  # the same spec again: a no-op
        assert len(registry.specs()) == 1

    def test_an_unknown_enterprise_feature_is_refused(self):
        with pytest.raises(ValueError):
            ConfigKindRegistry([ConfigKindSpec("Widget", 10, resolve=lambda *a: [], name_of=lambda *a: None,
                                               feature="no_such_feature")])

    def test_an_extension_registers_its_kinds_through_compose(self):
        from app.composition import extensions

        registry = ConfigKindRegistry(CONFIG_KINDS.specs())
        ext = extensions.Extension(name="kinds-test", interface_version=extensions.EXTENSION_INTERFACE_VERSION,
                                   config_kinds=(_target("Reserved", 9),))
        original = extensions.CONFIG_KINDS
        extensions.CONFIG_KINDS = registry
        try:
            extensions.compose([ext])
            assert registry.get("Reserved") is not None
        finally:
            extensions.CONFIG_KINDS = original


class TestDiff:
    def test_leaves_secrets_and_lists_of_objects(self):
        before = {"spec": {"a": 1, "k": {"fingerprint": "f1"}, "items": [{"x": 1}, {"x": 2}]}}
        after = {"spec": {"a": 2, "k": {"fingerprint": "f2"}, "items": [{"x": 1}, {"x": 3}, {"x": 4}]}}
        changes = {c.path: c for c in diff(before, after)}
        assert set(changes) == {"spec.a", "spec.k", "spec.items[1].x", "spec.items[2].x"}
        assert changes["spec.k"].secret and changes["spec.k"].after == {"fingerprint": "f2"}

    def test_nothing_changed_is_nothing(self):
        assert diff({"a": [1, 2]}, {"a": [1, 2]}) == []


class TestExportDefaults:
    def test_only_what_differs_from_the_default_is_written(self):
        spec = GuardrailSpec.model_validate({"surfaces": ["chat_input"], "builtin": {"pii": {"action": "block"}}})
        full = spec.model_dump(by_alias=True, mode="json")
        short = strip_defaults(GuardrailSpec, full)
        assert short == {"surfaces": ["chat_input"], "builtin": {"pii": {"action": "block"}}}
        again = GuardrailSpec.model_validate(short).model_dump(by_alias=True, mode="json")
        assert again == full


class TestProblemsNameMembersAsFilesWriteThem:
    def test_a_refusal_of_the_product_names_the_documents_members_in_camel_case(self):
        from app.services.config_as_code.engine import problems_as_files
        from app.services.config_as_code.kinds.base import Problem

        shown = problems_as_files([Problem(
            "ResourceGroup/lending", "spec.identityPolicy",
            "The policy relaxes what this group inherits: min_assurance, allow_user_keys; the group is approval_required",
            "identity_policy_below_floor")])
        assert shown[0]["message"] == (
            "The policy relaxes what this group inherits: minAssurance, allowUserKeys; the group is approval_required")
        assert shown[0]["code"] == "identity_policy_below_floor"
