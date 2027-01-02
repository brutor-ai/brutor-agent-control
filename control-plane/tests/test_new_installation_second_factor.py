# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A new installation starts with a second factor for its administrators; one
that is there keeps what it has."""

from app.database import get_or_create_default_tenant
from app.services.mfa.policy import MFA_OPTIONAL, MFA_REQUIRED_ADMINS
from tests.test_seed_default_tenant_selection import db  # noqa: F401 (a fixture)


def test_a_new_installation_requires_it_of_administrators(db):  # noqa: F811
    assert get_or_create_default_tenant(db).mfa_policy == MFA_REQUIRED_ADMINS


def test_an_installation_that_is_there_keeps_its_setting(db):  # noqa: F811
    tenant = get_or_create_default_tenant(db)
    for kept in (MFA_OPTIONAL, "required_all"):
        tenant.mfa_policy = kept
        db.commit()
        assert get_or_create_default_tenant(db).mfa_policy == kept
