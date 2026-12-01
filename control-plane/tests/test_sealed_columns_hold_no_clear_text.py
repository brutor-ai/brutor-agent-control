# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every sealed column holds a keyring envelope or NULL, never clear text and
never a stand-in such as `"not-needed"` or an empty string.

* A revoked OAuth token keeps no access token: NULL, not `""`.
* On Postgres (`tests/test_keyring_rotation_pg.py`), a scan of every listed
  column of the installed and seeded schema fails on clear text.

A model registered from a model runner (an Enterprise route) is held to the
same in `enterprise/tests/test_sealed_columns_hold_no_clear_text.py`.
"""

from __future__ import annotations

from types import SimpleNamespace


def test_a_revoked_token_keeps_no_access_token():
    from app.api.v1.endpoints.admin.oauth_tokens import _apply_db_revocation

    token = SimpleNamespace(revoked=False, revoked_at=None, encrypted_access_token="bk1.x",
                            encrypted_refresh_token="bk1.y")
    _apply_db_revocation(None, token, "admin")
    assert token.revoked is True
    assert token.encrypted_access_token is None and token.encrypted_refresh_token is None


def test_the_access_token_column_takes_null():
    from app.database.models.oauth_token import OAuthToken

    assert OAuthToken.__table__.c.encrypted_access_token.nullable is True
