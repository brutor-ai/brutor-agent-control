# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The control plane must not start on the example secrets from the trial
bundle's checked-in .env. Every stored credential is wrapped under
ENCRYPTION_KEY, so a template value is a public key to the whole platform.
"""

import pytest

from app.services.config_manager import ConfigManager, is_placeholder_secret


def test_placeholder_detection_matches_the_shipped_templates():
    assert is_placeholder_secret("your-super-secret-jwt-key-change-this-in-production")
    assert is_placeholder_secret("your-secure-encryption-key-here-at-least-32-characters-long")
    assert is_placeholder_secret("ChangeMe-please-0123456789abcdef0123456789")
    assert not is_placeholder_secret("0123456789abcdef0123456789abcdef0123456789abcdef")
    assert not is_placeholder_secret("test-jwt-secret-not-for-production")


def test_startup_validation_refuses_a_placeholder_encryption_key(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", "your-secure-encryption-key-here-at-least-32-characters-long")
    with pytest.raises(RuntimeError, match="ENCRYPTION_KEY"):
        ConfigManager(validate=True)


def test_startup_validation_accepts_a_real_secret(monkeypatch):
    monkeypatch.setenv("ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef")
    ConfigManager(validate=True)
