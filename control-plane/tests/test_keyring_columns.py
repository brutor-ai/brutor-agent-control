# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Guard: the re-encryption job's list of sealed columns
(`app/services/keyring/columns.py`) is the schema's.

A column left out of the list keeps its values under an old key version
forever, and a retirement that counted every listed column would make them
unreadable. So:

* every listed column exists, with the type its shape needs (the MCP
  Registry's own is held to the registry's schema by Enterprise's
  `test_mcp_registry_tenants_pg.py`);
* every column whose name or comment says it holds encrypted or sealed data
  is listed, or is in `NOT_SEALED` with the reason;
* every sealed column the core gateway re-encrypts itself is listed (the
  retirement counts it here);
* on Postgres (`tests/test_keyring_rotation_pg.py`), every column of the
  installed and seeded schema that holds an envelope is listed: the columns
  whose name says nothing (`llm_model.api_key`, `mcp_servers.auth_token`,
  provider lists in JSON) are held there;
* the token keys and the issuer keys are the columns sealed for another
  purpose, each with the row context it is opened with.

Proven against a plant (a listed column removed, an unlisted encrypted
column added) in `logs/guard-plants.log`.
"""

from __future__ import annotations

import re

from sqlalchemy import JSON, Text
from sqlalchemy.dialects.postgresql import JSONB

import app.database.models  # noqa: F401 - registers every model
from app.database import Base
from app.database.registry_tables import MCP_REGISTRY_TABLES
from app.services.keyring.columns import SEALED_COLUMNS, Shape, by_name
from app.services.keyring.purpose import Purpose
from tests.core_repo import core_revision, core_source

#: Columns whose name or comment speaks of encryption and that hold no
#: keyring envelope, each with why.
NOT_SEALED: dict = {}

#: A column's name or comment saying it holds sealed data: "encrypted",
#: "ciphertext", a `sealed_…` name (not `sealed_at`, the time an epoch or a
#: window was closed), a second-factor secret, or the keyring.
_SAYS_ENCRYPTED = re.compile(
    r"encrypted|encrypt\b|ciphertext|\bsealed_(?!at\b)|totp_secret|sealed with the (installation )?keyring", re.I
)
#: The keyring's own tables describe the keyring; they hold no envelope.
_KEYRING_TABLES = {"keyring_versions", "keyring_reencryption_status"}


def _columns():
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            yield table.name, column


def test_every_listed_column_exists_with_the_type_its_shape_needs():
    tables = Base.metadata.tables
    for c in SEALED_COLUMNS:
        if c.of_the_registry:
            assert c.table in MCP_REGISTRY_TABLES and c.table not in tables, c.name
            continue
        assert c.table in tables, c.name
        column = tables[c.table].columns.get(c.column)
        assert column is not None, c.name
        assert tables[c.table].columns.get(c.key) is not None and tables[c.table].columns[c.key].primary_key, c.name
        if c.shape is Shape.JSON:
            assert isinstance(column.type, (JSON, JSONB)) and c.sql_type in ("json", "jsonb"), c.name
            assert c.sql_type == ("jsonb" if isinstance(column.type, JSONB) else "json"), c.name
        else:
            assert isinstance(column.type, Text) or column.type.python_type is str, c.name
            assert c.sql_type == "text", c.name
        for extra in c.read_columns:
            assert tables[c.table].columns.get(extra) is not None, (c.name, extra)
        # A table with a tenant column binds it; one without, none.
        has_tenant = tables[c.table].columns.get("tenant_id") is not None
        assert (c.tenant == "tenant_id") == has_tenant or c.context is not None, c.name
    assert len(by_name()) == len(SEALED_COLUMNS), "a column is listed twice"


def test_every_column_that_says_it_is_encrypted_is_listed():
    listed = set(by_name())
    missing = []
    for table, column in _columns():
        name = f"{table}.{column.name}"
        said = f"{column.name} {column.comment or ''}"
        if table in _KEYRING_TABLES:
            continue
        if _SAYS_ENCRYPTED.search(said) and name not in listed and name not in NOT_SEALED:
            missing.append(name)
    assert missing == [], f"encrypted columns the re-encryption job does not know: {missing}"
    assert set(NOT_SEALED).isdisjoint(listed)


def test_the_columns_the_core_reencrypts_are_listed():
    rust = core_source("services", "encryption", "maintenance.rs").read_text(encoding="utf-8")
    body = rust[rust.index("pub fn community_columns"):]
    body = body[: body.index("\n}\n")]
    core = re.findall(r'PgColumn::new\(\s*pool\.clone\(\),\s*"([a-z_]+)",\s*"([a-z_]+)",\s*"([a-z_]+)",', body)
    assert core, core_revision()
    for table, key, column in core:
        listed = by_name().get(f"{table}.{column}")
        assert listed is not None and listed.key == key, (table, column, core_revision())


def test_only_the_signing_keys_are_sealed_for_another_purpose_and_bound_to_their_row():
    other = {c.name: c for c in SEALED_COLUMNS if c.purpose is not Purpose.AT_REST}
    assert sorted(other) == ["a2a_card_signing_keys.private_key_encrypted", "brutor_token_keys.private_key_encrypted",
                             "issuer_signing_keys.private_key_encrypted"]
    cards = other["a2a_card_signing_keys.private_key_encrypted"]
    assert cards.purpose is Purpose.CARD_SIGNING_KEY and cards.read_columns == ("tenant_id", "kid")
    assert cards.context_of("id-1", {"tenant_id": "t1", "kid": "k1"}) == b"a2a_card_signing_keys/2:t1/k1"
    tokens = other["brutor_token_keys.private_key_encrypted"]
    assert tokens.purpose is Purpose.TOKEN_SIGNING_KEY
    assert tokens.context_of("id-1", {"tenant_id": "t1", "kid": "k1"}) == b"brutor_token_keys/2:t1/k1"
    issuers = other["issuer_signing_keys.private_key_encrypted"]
    assert issuers.purpose is Purpose.ISSUER_SIGNING_KEY and issuers.tenant is None
    assert issuers.context_of("id-1", {"issuer": "sign-in", "kid": "k1"}) == b"issuer_signing_keys/7:sign-in/k1"
    assert issuers.context_of("id-1", {"issuer": "portal-session", "kid": "k1"}) == \
        b"issuer_signing_keys/14:portal-session/k1"
    # Every other column binds its row: table, column, key and tenant.
    from app.services.keyring.context import row_context

    for c in SEALED_COLUMNS:
        if c.name in other:
            continue
        tenant = "t1" if c.tenant else None
        assert c.context_of("id-1", {"tenant_id": "t1"}) == row_context(c.table, c.column, "id-1", tenant), c.name
