# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A policy template's category is one of four: compliance, security, cost,
development (`app.constants.policy.PolicyTemplateCategory`).

The list is closed everywhere a category is written or read: the request
and response models, the list filter, the database (a CHECK the keyring
revision adds and the model declares) and the console's type. A category
outside it is refused with 422 and never stored.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from sqlalchemy import CheckConstraint, create_engine, text
from sqlalchemy.exc import IntegrityError

from app.constants.policy import PolicyTemplateCategory
from app.database.models.policy_bundle import PolicyTemplate

ROOT = Path(__file__).resolve().parents[1]
CATEGORIES = ("compliance", "security", "cost", "development")
# The revision that adds the check: the one revision that creates it. Found by
# what it does, not by its file name: two revision files end in `_keyring.py`,
# and which of them a glob yields first is the file system's order (it
# differed between macOS and the CI runner's ext4).
_ADDS_THE_CHECK = re.compile(r'create_check_constraint\(\s*"ck_policy_templates_category"')
_KEYRING = [p for p in sorted((ROOT / "alembic" / "versions").glob("*.py"))
            if _ADDS_THE_CHECK.search(p.read_text(encoding="utf-8"))]
assert len(_KEYRING) == 1, _KEYRING
KEYRING_REVISION = _KEYRING[0]


def _quoted(sql: str) -> tuple:
    return tuple(re.findall(r"'([a-z_]+)'", sql))


def test_the_list_is_the_four_categories():
    assert tuple(c.value for c in PolicyTemplateCategory) == CATEGORIES


def test_the_model_declares_the_check():
    checks = {c.name: str(c.sqltext) for c in PolicyTemplate.__table__.constraints if isinstance(c, CheckConstraint)}
    assert "ck_policy_templates_category" in checks
    assert _quoted(checks["ck_policy_templates_category"]) == CATEGORIES


def test_the_keyring_revision_adds_and_drops_the_same_check():
    source = KEYRING_REVISION.read_text(encoding="utf-8")
    created = re.search(r'create_check_constraint\(\s*"ck_policy_templates_category",\s*"policy_templates",\s*([^)]*)\)',
                        source, re.S)
    assert created, "the keyring revision does not add ck_policy_templates_category"
    assert "_TEMPLATE_CATEGORY_CHECK" in created.group(1)
    check = re.search(r"_TEMPLATE_CATEGORY_CHECK = (.+)", source).group(1)
    assert _quoted(check) == CATEGORIES
    assert re.search(r'drop_constraint\(\s*"ck_policy_templates_category",\s*"policy_templates",\s*type_="check"\)',
                     source)


def test_the_console_type_is_the_same_list():
    console = ROOT.parent / "admin-console" / "enterprise" / "src" / "features" / "policy_as_code" / "lib" / "policyTypes.ts"
    if not console.is_file():
        pytest.skip("the admin console is not beside the control plane")
    source = console.read_text(encoding="utf-8")
    union = re.search(r"export type PolicyTemplateCategory = ([^;]+);", source).group(1)
    assert _quoted(union) == CATEGORIES
    for interface in ("PolicyTemplate", "PolicyTemplateCreateRequest"):
        body = source[source.index(f"export interface {interface} {{"):]
        body = body[: body.index("}")]
        assert re.search(r"\bcategory: PolicyTemplateCategory;", body), f"{interface}.category is not the closed type"


@pytest.fixture(scope="module")
def installed():
    from tests.admin_endpoint_harness import throwaway_installed_pg_database

    gen = throwaway_installed_pg_database("fx_k3_category")
    url = next(gen)
    if url is None:
        gen.close()
        pytest.skip("Postgres tests are off (BRUTOR_PG_TESTS)")
    engine = create_engine(url, future=True)
    try:
        yield engine
    finally:
        engine.dispose()
        gen.close()


def _insert(engine, ident: str, category: str) -> None:
    with engine.begin() as c:
        c.execute(text(
            # A system template (no tenant) of the schema at head: its documents, not YAML.
            "INSERT INTO policy_templates (id, name, category, documents, is_system, created_at, updated_at) "
            "VALUES (:i, :i, :c, '[]', true, now(), now())"), {"i": ident, "c": category})


def test_the_installed_schema_refuses_another_category(installed):
    for i, category in enumerate(CATEGORIES):
        _insert(installed, f"pt-ok-{i}", category)
    for category in ("custom", "Compliance", ""):
        with pytest.raises(IntegrityError) as refused:
            _insert(installed, f"pt-bad-{category or 'empty'}", category)
        assert "ck_policy_templates_category" in str(refused.value)
