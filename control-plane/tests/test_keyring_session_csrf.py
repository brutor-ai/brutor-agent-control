# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The `session-csrf` purpose: the key of the browser sessions' CSRF tokens.
A version that made a session's token keeps verifying it for as long as any
session a component issues can live (the core's
`Purpose::SessionCsrf.min_decrypt_only_secs`)."""

from __future__ import annotations

from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.services.keyring.purpose import (
    SESSION_CSRF_LEEWAY_SECS,
    SESSION_LIFETIME_MAX_SECS,
    Purpose,
    PurposeKind,
    session_csrf_overlap_secs,
)


def test_session_csrf_is_derive_purpose_27_and_never_cited():
    assert Purpose.SESSION_CSRF.code == 27
    assert Purpose.SESSION_CSRF.label == "session-csrf"
    assert Purpose.SESSION_CSRF.kind is PurposeKind.DERIVE
    assert not Purpose.SESSION_CSRF.cited
    assert Purpose.from_code(27) is Purpose.SESSION_CSRF


def test_a_token_verifies_for_as_long_as_any_session_it_belongs_to():
    registered = Purpose.SESSION_CSRF.min_decrypt_only_secs
    assert registered == SESSION_LIFETIME_MAX_SECS + SESSION_CSRF_LEEWAY_SECS
    for lifetime in range(1, SESSION_LIFETIME_MAX_SECS + 1):
        assert lifetime < session_csrf_overlap_secs(lifetime) <= registered


def test_an_admin_console_session_is_within_the_bound():
    service = UnifiedAuthService()
    assert 0 < service.session_lifetime_secs <= SESSION_LIFETIME_MAX_SECS
