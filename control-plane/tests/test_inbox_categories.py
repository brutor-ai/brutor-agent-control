# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The registry of extension Inbox categories (`app/composition/inbox.py`).

A category that is neither built in nor declared by an extension is refused
by `raise_item` (it used to be dropped silently); a declaration that is
malformed, duplicated or collides with a built-in category is refused when
the application is assembled, and nothing of the call is registered.
"""

from __future__ import annotations

from unittest import mock

import pytest

from app.composition.extensions import EXTENSION_INTERFACE_VERSION, Extension, compose
from app.composition.inbox import (
    CATEGORY_MAX_LENGTH,
    INBOX_CATEGORY_REGISTRY,
    InboxCategoryRegistry,
    InboxCategorySpec,
)
from app.database.models.assurance_inbox import INBOX_CATEGORIES
from app.services.assurance_inbox import AssuranceInboxService
from tests.community_process import community_composition


def spec(**kw):
    base = dict(name="demo_findings", title="Demo findings", severities=("warning", "critical"))
    base.update(kw)
    return InboxCategorySpec(**base)


def test_the_community_registry_is_empty():
    with community_composition():
        assert INBOX_CATEGORY_REGISTRY.names() == []
        assert INBOX_CATEGORY_REGISTRY.is_known("drift")
        assert not INBOX_CATEGORY_REGISTRY.is_known("runtime_hooks")


def test_a_registered_category_is_known_and_keeps_its_rules():
    r = InboxCategoryRegistry([spec()])
    assert r.names() == ["demo_findings"] and r.is_known("demo_findings")
    assert r.get("demo_findings").severities == ("warning", "critical")
    assert r.get("nope") is None and r.get(None) is None and not r.is_known(7)


@pytest.mark.parametrize(
    "bad",
    [
        spec(name=""),
        spec(name=" demo"),
        spec(name="Demo"),
        spec(name="1demo"),
        spec(name="de-mo"),
        spec(name="x" * (CATEGORY_MAX_LENGTH + 1)),
        spec(name=None),
        spec(name="drift"),  # a built-in category
        spec(title=""),
        spec(title=" padded "),
        spec(title="t" * 81),
        spec(severities=()),
        spec(severities=["warning"]),
        spec(severities=("warning", "warning")),
        spec(severities=("fatal",)),
        spec(feature="not_a_feature"),
    ],
)
def test_a_malformed_declaration_is_refused(bad):
    with pytest.raises(ValueError, match="inbox categories"):
        InboxCategoryRegistry([bad])


def test_every_builtin_category_is_refused_as_a_name():
    for name in INBOX_CATEGORIES:
        with pytest.raises(ValueError, match="built-in"):
            InboxCategoryRegistry([spec(name=name)])


def test_registration_is_all_or_none_and_duplicates_are_refused():
    r = InboxCategoryRegistry([spec()])
    with pytest.raises(ValueError, match="already registered"):
        r.register([spec(name="other"), spec()])
    assert r.names() == ["demo_findings"]
    with pytest.raises(ValueError, match="already registered"):
        InboxCategoryRegistry([spec(), spec()])
    with pytest.raises(ValueError):
        r.register([spec(name="fine"), spec(name="Bad")])
    assert r.names() == ["demo_findings"]


def _ext(*specs, name="demo"):
    return Extension(name=name, interface_version=EXTENSION_INTERFACE_VERSION, inbox_categories=specs)


def test_compose_registers_the_categories_and_skips_an_identical_one():
    with community_composition():
        compose([_ext(spec())])
        assert INBOX_CATEGORY_REGISTRY.names() == ["demo_findings"]
        compose([_ext(spec())])  # the same extension again
        assert INBOX_CATEGORY_REGISTRY.names() == ["demo_findings"]


def test_compose_refuses_a_different_category_under_a_taken_name_and_registers_nothing():
    with community_composition():
        compose([_ext(spec())])
        with pytest.raises(ValueError, match="different category"):
            compose([_ext(spec(title="Another title"), name="b")])
        with pytest.raises(ValueError, match="inbox categories"):
            compose([_ext(spec(name="fresh_one"), spec(name="Bad"), name="c")])
        assert INBOX_CATEGORY_REGISTRY.names() == ["demo_findings"]


def test_compose_refuses_two_extensions_declaring_one_name():
    with community_composition():
        with pytest.raises(ValueError, match="already registered"):
            compose([_ext(spec(), name="a"), _ext(spec(title="Other"), name="b")])
        assert INBOX_CATEGORY_REGISTRY.names() == []


def _raise(category, severity="warning"):
    db = mock.MagicMock()
    db.query.return_value.filter.return_value.with_for_update.return_value.first.return_value = None
    db.query.return_value.filter.return_value.order_by.return_value.first.return_value = None
    item = AssuranceInboxService().raise_item(
        db, tenant_id="t", category=category, severity=severity, fingerprint="f", title="x"
    )
    return db, item


def test_raise_item_refuses_an_unregistered_category():
    with community_composition():
        with pytest.raises(ValueError, match="unknown inbox category"):
            _raise("runtime_hooks")
        with pytest.raises(ValueError, match="unknown inbox category"):
            _raise("made_up")
        with pytest.raises(ValueError, match="unknown inbox category"):
            _raise("")


def test_raise_item_refuses_a_severity_the_category_does_not_allow():
    with community_composition():
        compose([_ext(spec(severities=("critical",)))])
        with pytest.raises(ValueError, match="not raised with severity"):
            _raise("demo_findings", "info")


def test_a_registered_category_reaches_the_store():
    with community_composition():
        compose([_ext(spec())])
        db, item = _raise("demo_findings", "critical")
        assert item is not None and item.category == "demo_findings" and item.severity == "critical"
        db.add.assert_called()


def test_a_builtin_category_is_unchanged():
    with community_composition():
        db, item = _raise("drift", "warning")
        assert item is not None and item.category == "drift"
