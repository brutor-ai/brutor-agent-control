# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The sealed column shapes

`EncryptionService.seal_row` is invoked from a dozen call sites that each
write a different column shape:

    llm_model.api_key                         (single-string)
    llm_model.provider_config                 (JSON-string)
    oauth_app_clients.encrypted_client_secret (single-string)
    oauth_tokens.encrypted_access_token       (single-string)
    oauth_tokens.encrypted_refresh_token      (single-string)
    mcp_servers.auth_token                    (single-string)
    tenant_a2a_keys.private_key_encrypted     (single-string, base64 of raw key)

This suite holds the round trip of every shape through the idioms the
production code uses. Every one is a keyring envelope; a value of the
retired Fernet format, as the control plane wrote before the keyring, is
refused by name (there is no data of an earlier release to read).
"""

from __future__ import annotations

import json
from typing import Dict

import pytest

from app.core.logging_system import BrutorLogger
from app.services.oauth.encryption_service import EncryptionService

# ---------------------------------------------------------------------------
# Test setup — same stub config manager as the contract suite
# ---------------------------------------------------------------------------

TEST_MASTER_KEY = "brutor-fieldmigration-master-key-stable-for-this-suite"


from app.services.keyring.context import Row  # noqa: E402

#: The row the values of these tests are sealed for.
ROW = Row("test_values", "secret", "1", "t1")


class _StubConfigManager:
    def __init__(self, key: str = TEST_MASTER_KEY):
        self._key = key

    def get_encryption_key(self) -> str:
        return self._key


@pytest.fixture
def service() -> EncryptionService:
    return EncryptionService(
        config_manager=_StubConfigManager(),  # type: ignore[arg-type]
        logger=BrutorLogger("field-migration-test"),
    )


# ---------------------------------------------------------------------------
# Column-shape #1 — llm_model.api_key
# Pattern: bare encrypt() on POST, decrypt() on read (a failure refuses the row).
# Used by: every llm_model row with auth_type != 'none'.
# ---------------------------------------------------------------------------


class TestLlmModelApiKey:
    """The most common encrypted column. Hits every LLM proxy request."""

    @pytest.mark.parametrize(
        "api_key",
        [
            # OpenAI-style
            "sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ" + "0123456789" * 4,
            # Anthropic-style
            "sk-ant-api03-" + "x" * 100,
            # Azure OpenAI key (32-hex)
            "0123456789abcdef0123456789abcdef",
            # Google AI Studio key
            "AIzaSy" + "B" * 35,
            # AWS Bedrock — these flow as IAM-derived tokens, often long
            "AKIA" + "X" * 96,
            # A non-secret-shaped value (provider_config sometimes encrypts strings)
            "https://api.example.com/v1",
        ],
    )
    def test_api_key_round_trip(self, service: EncryptionService, api_key: str):
        # Production write path: `encrypt(value)`
        ciphertext = service.seal_row(ROW, api_key)
        # Production read path simulates `get_decrypted_api_key()`:
        #   if not self.api_key: return None
        #   try: return encryption_service.open_row(row, self.api_key)
        #   except Exception: return self.api_key
        # We're under the happy-path branch.
        assert service.open_row(ROW, ciphertext) == api_key

    def test_get_decrypted_helper_handles_none(self, service: EncryptionService):
        # Direct simulation of the helper's "no key set" guard.
        # Refactor must preserve None passthrough.
        api_key_column: str | None = None
        result = (
            None if not api_key_column else service.open_row(ROW, api_key_column)
        )
        assert result is None

# ---------------------------------------------------------------------------
# Column-shape #2 — llm_model.provider_config
# Pattern: encrypt(json.dumps(dict)) on write.
# Used by: per-provider extra config (region, deployment name, OAuth scopes).
# ---------------------------------------------------------------------------


class TestLlmModelProviderConfig:
    @pytest.mark.parametrize(
        "config",
        [
            {"endpoint": "https://api.example.com/v1", "deployment": "gpt-4-turbo"},
            {"region": "us-west-2", "model_id": "anthropic.claude-sonnet-4-v1:0"},
            {
                "project_id": "my-gcp-project",
                "location": "us-central1",
                "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
            },
            # Edge case: nested objects + an empty list
            {"oauth": {"client_id": "abc", "scopes": []}, "max_retries": 3},
            # Edge case: unicode-bearing config
            {"display_name": "OpenAI 한글 deployment"},
        ],
    )
    def test_provider_config_round_trip(
        self, service: EncryptionService, config: Dict[str, object]
    ):
        # Production write path: `encrypt(json.dumps(value))`
        ciphertext = service.seal_row(ROW, json.dumps(config))
        # Production read path: decrypt → json.loads
        roundtripped = json.loads(service.open_row(ROW, ciphertext))
        assert roundtripped == config


# ---------------------------------------------------------------------------
# Column-shape #3 — oauth_app_clients.encrypted_client_secret
# Pattern: `encrypted_secret = encryption_service.seal_row(row, client_secret)`.
# Used by: every OAuth-protected MCP server's client credentials.
# ---------------------------------------------------------------------------


class TestOAuthClientSecret:
    @pytest.mark.parametrize(
        "client_secret",
        [
            # Google OAuth-2 style
            "GOCSPX-AbCdEfGhIjKlMnOpQrStUvWx",
            # GitHub OAuth-App style
            "ghp_" + "1234567890abcdef" * 2,
            # Okta DCR-issued (long, opaque)
            "0oa" + "x" * 90,
        ],
    )
    def test_client_secret_round_trip(
        self, service: EncryptionService, client_secret: str
    ):
        ciphertext = service.seal_row(ROW, client_secret)
        # Read path simulation — the storage layer just stores the
        # ciphertext as-is in the column. `oauth_app_clients` doesn't
        # ship a `get_decrypted_*` helper; callers decrypt inline.
        assert service.open_row(ROW, ciphertext) == client_secret


# ---------------------------------------------------------------------------
# Column-shape #4 — oauth_tokens.encrypted_access_token + encrypted_refresh_token
# Pattern: BOTH columns encrypted SEPARATELY (two independent ciphertexts).
# Used by: every successful OAuth flow against an MCP server.
# ---------------------------------------------------------------------------


class TestOAuthAccessAndRefreshTokens:
    """The most operationally critical column shape — these tokens are
    presented to upstream MCP servers on every proxy call. A bad decrypt
    here means the upstream receives the *ciphertext* as a Bearer token
    and the user sees a confusing "Authentication is required" error.
    """

    def test_access_token_round_trip(self, service: EncryptionService):
        # Production: oauth_tokens.encrypted_access_token = encrypt(access_token)
        access_token = "ya29.a0AfH6SMB-real-googleapis-com-access-token-shape"
        ciphertext = service.seal_row(ROW, access_token)
        assert service.open_row(ROW, ciphertext) == access_token

    def test_refresh_token_round_trip(self, service: EncryptionService):
        refresh_token = "1//09bP_refresh-" + "x" * 200
        ciphertext = service.seal_row(ROW, refresh_token)
        assert service.open_row(ROW, ciphertext) == refresh_token

    def test_access_and_refresh_use_independent_ciphertexts(
        self, service: EncryptionService
    ):
        # Even though they're stored in the same row, the two columns
        # are encrypted independently. Each must round-trip without
        # affecting the other. Locks in the "two separate Fernet calls,
        # two random IVs" pattern.
        access = "access_token_value_with_distinct_payload"
        refresh = "refresh_token_value_with_distinct_payload"

        access_ct = service.seal_row(ROW, access)
        refresh_ct = service.seal_row(ROW, refresh)

        assert access_ct != refresh_ct
        assert service.open_row(ROW, access_ct) == access
        assert service.open_row(ROW, refresh_ct) == refresh

    def test_only_refresh_token_present(self, service: EncryptionService):
        # Some OAuth flows return only an access token without a refresh
        # token. The DB column is nullable. Read path must tolerate the
        # access-token-only shape.
        access = "ya29.A.example"
        access_ct = service.seal_row(ROW, access)
        refresh_ct: str | None = None  # ← column is NULL

        # Decrypted view (what oauth_tokens.decrypt_for_use would build):
        decrypted_access = service.open_row(ROW, access_ct)
        decrypted_refresh = (
            service.open_row(ROW, refresh_ct) if refresh_ct else None
        )

        assert decrypted_access == access
        assert decrypted_refresh is None


# ---------------------------------------------------------------------------
# mcp_servers.auth_token
# Pattern: bare encrypt() by every writer; the gateway opens what it reads.
# What the API does with the token (never returned, kept by an update that
# does not name it, 503 without an encryption service, never sent when it
# does not decrypt) is in tests/test_mcp_server_token_encrypted.py.
# ---------------------------------------------------------------------------


def mcp_server_token_writers(writers: tuple, packages: tuple) -> int:
    """Each of `writers` stores only what the sealing function (or the
    encryption service in the same file) made, and no other file of
    `packages` writes `MCPServer.auth_token`. Returns how many writes were
    checked. The Enterprise half (`enterprise/tests/test_encrypted_field_migration.py`)
    holds the Enterprise package with it."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    sealed = 0
    for relative in writers:
        tree = ast.parse((root / relative).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            values = []
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "MCPServer":
                values = [k.value for k in node.keywords if k.arg == "auth_token"]
            elif isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Attribute) and t.attr == "auth_token" for t in node.targets
            ):
                values = [node.value]
            for value in values:
                text = ast.unparse(value)
                # What is stored was made by the one sealing function,
                # or by the encryption service in the same file.
                # (`None` removes the token: nothing is stored.)
                assert text.startswith("server_token.seal(") or text in ("stored_token", "new_token", "None"), (
                    f"{relative}: auth_token = {text}"
                )
                sealed += 1
        source = (root / relative).read_text(encoding="utf-8")
        assert "server_token.seal(" in source or "encryption_service.seal_row(server_token.row(" in source, relative
    # No other file of the packages writes the column.
    others = []
    for package in packages:
        for path in sorted((root / package).rglob("*.py")):
            relative = path.relative_to(root).as_posix()
            if relative in writers:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "MCPServer":
                    if any(k.arg == "auth_token" for k in node.keywords):
                        others.append(relative)
                # (Assigning `None` removes a token: it stores no value.)
                if isinstance(node, ast.Assign) and ast.unparse(node.value) != "None" and any(
                    isinstance(t, ast.Attribute) and t.attr == "auth_token" and "server" in ast.unparse(t.value)
                    for t in node.targets
                ):
                    others.append(relative)
    assert others == []
    return sealed


# The writes of the Community package's writers (one in the seed, one in the
# catalogue, three in the server writes shared by the routes and
# configuration as code).
SEALED_COMMUNITY = 5


class TestMcpServerAuthTokenIsStoredEncrypted:
    # Every file of the Community package that constructs an `MCPServer`
    # with a token. (The Enterprise package's: its half of this test.)
    WRITERS = (
        "app/database/seed_shared_mcp_servers.py",
        "app/api/v1/endpoints/admin/mcp_catalog.py",
        "app/services/mcp_servers.py",
    )

    def test_every_writer_of_the_column_stores_ciphertext(self):
        from pathlib import Path

        assert mcp_server_token_writers(self.WRITERS, ("app",)) >= SEALED_COMMUNITY
        model = (Path(__file__).resolve().parents[1] / "app/database/models/mcp_server.py").read_text(encoding="utf-8")
        assert "auth_token = Column(Text, nullable=True)" in model and "stored in clear" not in model

    def test_the_gateway_opens_the_stored_value(self):
        from tests.core_repo import core_revision, core_source

        read = f" [the gateway's source read: {core_revision()}]"
        source = " ".join(core_source("models", "db.rs").read_text(encoding="utf-8").split())
        assert "match self.auth_token.as_deref().filter(|v| !v.is_empty()) {" in source, read
        # Opened for the server's own row, never returned as stored.
        import re

        assert re.search(r"Some\(stored\) => encryption\s?\.decrypt_row\(", source), read
        # And it reads the token for a bearer server only, the auth type
        # this control plane keeps a token for.
        from app.database.models.mcp_server import BEARER_AUTH_TYPE

        assert f'pub const STATIC_TOKEN_AUTH_TYPE: &str = "{BEARER_AUTH_TYPE}";' in source, read
        assert "if self.auth_type.as_deref() != Some(STATIC_TOKEN_AUTH_TYPE) { return Ok(None); }" in source, read

    def test_a_long_token_round_trips(self, service: EncryptionService):
        token = "t" * 600
        assert service.open_row(ROW, service.seal_row(ROW, token)) == token


# ---------------------------------------------------------------------------
# Column-shape #6 — a2a_signing_keys.private_key_encrypted
# Pattern: encrypt(base64url(raw_ed25519_private_key)) on first card-sign.
# Used by: tenant signing-key store. Already covered by test_a2a_card_signing.py
# but pinned here too for the migration suite's completeness.
# ---------------------------------------------------------------------------


class TestA2ASigningKey:
    def test_private_key_round_trip(self, service: EncryptionService):
        # Mimics card_signing._b64url(private_raw) → encrypt → store.
        # Read path: decrypt → b64url-decode → reconstruct Ed25519PrivateKey.
        import base64
        import secrets

        raw_private = secrets.token_bytes(32)  # Ed25519 seed
        encoded = base64.urlsafe_b64encode(raw_private).rstrip(b"=").decode()
        ciphertext = service.seal_row(ROW, encoded)

        decrypted = service.open_row(ROW, ciphertext)
        # Pad back for the b64 decode (Fernet doesn't strip our padding
        # — we did, the read path adds it back).
        padding = "=" * (-len(decrypted) % 4)
        recovered_raw = base64.urlsafe_b64decode(decrypted + padding)
        assert recovered_raw == raw_private


# ---------------------------------------------------------------------------
# A value of the retired Fernet format is refused by name
# ---------------------------------------------------------------------------

# A Fernet token as the control plane wrote it before the keyring (minted
# under a test key). Nothing reads it now: there is no data of an earlier
# release, and a value of the retired format is ciphertext, never a secret.
RETIRED_FERNET_TOKEN = (
    "gAAAAABqBBrOhBPXVZDqB_VEJRjCHyezWTozxWkjGGGb8p9dtP2NljC3Jrp-gskKGkzgIXxvmtFenf_jgWwo88dhM_BbtgnECQ4IEl3QE1Wk"
    "_kcBVyRSoBVtd_AjvVwPK-SPp1i-mv8b"
)


class TestRetiredFormat:
    def test_a_fernet_token_is_ciphertext_and_refused_by_name(self, service: EncryptionService):
        from app.services.oauth.encryption_service import has_ciphertext_shape

        assert has_ciphertext_shape(RETIRED_FERNET_TOKEN)
        with pytest.raises(ValueError, match="retired format"):
            service.open_row(ROW, RETIRED_FERNET_TOKEN)


# ---------------------------------------------------------------------------
# Bulk-encryption performance smoke (not a perf bench — just a sanity check
# that nothing in the encrypt-many-rows path silently degrades 100×).
# ---------------------------------------------------------------------------


class TestBulkBehaviour:
    def test_thousand_round_trips_complete(self, service: EncryptionService):
        # Batch token refreshes and seed passes seal many values in a
        # tight loop. Make sure we don't accidentally
        # introduce a per-call O(n²) regression.
        for i in range(1000):
            plaintext = f"row-{i}-secret-value-with-distinct-payload"
            assert service.open_row(ROW, service.seal_row(ROW, plaintext)) == plaintext
