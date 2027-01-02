# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every column of the schema that holds keyring envelopes: the re-encryption
job walks each one, and a key version is retired only when none of them holds
a value under it.

The list is the whole schema's, whichever component writes the column (the
control plane, the core gateway or the Enterprise core) and whichever edition
uses the table: a version cannot be retired while any column still needs it,
and a column left out would hold values nothing can open after the
retirement. `tests/test_keyring_columns.py` holds the list to the schema: a
column whose name or comment says it is encrypted, or that a writer fills
with `EncryptionService` output, is here or the test names it.

Every envelope of a column is bound to its row (`context.row_context`): the
table, the column, the row's primary key and, where the table has one, its
tenant. Inside a JSON or embedded value, every envelope is bound to that
same row and column and to its place in the document: its JSON Pointer
(`context.Row.at`; the places are found by `places.py`). The token signing keys are sealed for their own
purpose, bound to their tenant and key id; the token issuers' keys
likewise, bound to their issuer and key id.

A column holds envelopes in one of two shapes:

* `WHOLE`: the value is one envelope (or NULL);
* `JSON`: a JSON document whose string leaves include envelopes (provider
  lists, export destination settings).
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Tuple

from app.services.keyring.context import Row
from app.services.keyring.purpose import Purpose


class Shape(enum.Enum):
    WHOLE = "whole"
    JSON = "json"


def _token_key_context(row: Dict[str, str]) -> bytes:
    from app.services.brutor_token_keys import private_key_context

    return private_key_context(row["tenant_id"], row["kid"])


def _card_key_context(row: Dict[str, str]) -> bytes:
    from app.services.a2a.card_keys import private_key_context

    return private_key_context(row["tenant_id"], row["kid"])


def _issuer_key_context(row: Dict[str, str]) -> bytes:
    from app.database.models.issuer_signing_key import private_key_context

    return private_key_context(row["issuer"], row["kid"])


@dataclass(frozen=True)
class SealedColumn:
    table: str
    column: str
    #: The primary key (one column; pages are ordered by its text).
    key: str
    shape: Shape = Shape.WHOLE
    #: `text`, `json` or `jsonb`: how a value is written back.
    sql_type: str = "text"
    purpose: Purpose = Purpose.AT_REST
    #: The row's tenant column; None for a table without one. A row whose
    #: tenant is NULL is bound as a row without a tenant.
    tenant: Optional[str] = "tenant_id"
    #: For a purpose other than `at-rest`: the columns its context is made
    #: of, and how.
    context_columns: Tuple[str, ...] = ()
    context: Optional[Callable[[Dict[str, Optional[str]]], bytes]] = field(default=None, compare=False)
    #: Who writes it, for the reader of this list.
    writer: str = "control"
    #: The MCP Registry's own table, not this schema's
    #: (`app/database/registry_tables.py`): walked where it is there.
    of_the_registry: bool = False

    @property
    def name(self) -> str:
        return f"{self.table}.{self.column}"

    @property
    def read_columns(self) -> Tuple[str, ...]:
        """The columns besides the key and the value a context is made of."""
        out = list(self.context_columns)
        if self.tenant and self.tenant not in out:
            out.append(self.tenant)
        return tuple(out)

    def row(self, key: str, tenant: Optional[str]) -> Row:
        """The row a value of this column, in the row `key`, is bound to."""
        return Row(self.table, self.column, str(key), tenant if self.tenant else None)

    def context_of(self, key: str, row: Dict[str, Optional[str]], path: Optional[str] = None) -> bytes:
        """The context of the value in the row `key`, whose other columns
        (`read_columns`) are `row`; for an envelope inside the column's
        document, at `path` (its JSON Pointer)."""
        if self.context:
            if path is not None:
                raise ValueError(f"{self.name} holds one value, not a document")
            return self.context(row)
        bound = self.row(key, row.get(self.tenant) if self.tenant else None)
        return (bound if path is None else bound.at(path)).context()


SEALED_COLUMNS: Tuple[SealedColumn, ...] = (
    # Provider credentials.
    SealedColumn("llm_model", "api_key", "id"),
    SealedColumn("llm_model", "provider_config", "id"),
    SealedColumn("usage_import_connectors", "credentials_encrypted", "id"),
    SealedColumn("search_provider_configs", "api_key_encrypted", "id"),
    SealedColumn("guardrail_configs", "providers", "id", Shape.JSON, "json"),
    # MCP server and registry credentials.
    SealedColumn("mcp_servers", "auth_token", "id"),
    SealedColumn("mcp_registry_configs", "auth_token", "id"),
    # The same of the installation's own MCP Registry (Enterprise), which seals
    # and opens them. A row of the installation's part carries the empty
    # string as its tenant and is bound to that.
    SealedColumn("mcp_registry_connections", "auth_token", "id", writer="mcp-registry", of_the_registry=True),
    # The key of a prepared whole export (Enterprise, provisioned tenants).
    SealedColumn("whole_exports", "sealed_key", "id"),
    # What somebody typed who forgot a password, until the mail loop has looked for the account (Enterprise, the same).
    SealedColumn("admin_invitations", "sealed_name", "id"),
    # OAuth: client secrets of the IdP clients, tokens.
    SealedColumn("oauth_app_clients", "encrypted_client_secret", "id"),
    SealedColumn("oauth_cimd_clients", "idp_client_secret_encrypted", "id", writer="core"),
    SealedColumn("oauth_tokens", "encrypted_access_token", "id", writer="core"),
    SealedColumn("oauth_tokens", "encrypted_refresh_token", "id", writer="core"),
    SealedColumn("oauth_tokens", "encrypted_client_secret", "id", writer="core"),
    # The service token the gateway obtains for an MCP server (client credentials).
    SealedColumn("mcp_service_tokens", "encrypted_access_token", "mcp_server_id", writer="core"),
    # Skill sources read with the tenant's own GitHub credential.
    SealedColumn("skill_sources", "credential_ciphertext", "id"),
    # The Portal's sign-up link, until the mail loop has sent it.
    SealedColumn("portal_email_outbox", "sealed_token", "id", writer="core (Enterprise Portal)"),
    # Knowledge-base connector credentials.
    SealedColumn("kb_connector_credentials", "encrypted_payload", "id", tenant=None, writer="control and kb-connector-sync"),
    SealedColumn("kb_connectors", "sealed_event_secret", "id"),
    SealedColumn("kb_oauth_states", "sealed_code_verifier", "id", writer="control and core (Enterprise Portal)"),
    # Second-factor secrets: administrators and Portal users.
    SealedColumn("tenant_admins", "totp_secret", "id"),
    SealedColumn("system_admins", "totp_secret", "id", tenant=None),
    SealedColumn("end_users", "totp_secret", "id", writer="core (Enterprise Portal)"),
    # Notification and export credentials.
    SealedColumn("notification_channels", "config_encrypted", "id"),
    SealedColumn("audit_export_destinations", "config", "id", Shape.JSON, "json"),
    # The abuse-detection preset's address-hash key, sealed for its row and column.
    SealedColumn("audit_export_destinations", "address_hmac_key_encrypted", "id"),
    # Signing keys.
    SealedColumn(
        "a2a_card_signing_keys", "private_key_encrypted", "id",
        purpose=Purpose.CARD_SIGNING_KEY, context_columns=("tenant_id", "kid"), context=_card_key_context,
    ),
    SealedColumn("evidence_signing_keys", "encrypted_seed", "kid", writer="core"),
    SealedColumn(
        "brutor_token_keys", "private_key_encrypted", "id",
        purpose=Purpose.TOKEN_SIGNING_KEY, context_columns=("tenant_id", "kid"), context=_token_key_context,
    ),
    SealedColumn(
        "issuer_signing_keys", "private_key_encrypted", "id", tenant=None,
        purpose=Purpose.ISSUER_SIGNING_KEY, context_columns=("issuer", "kid"), context=_issuer_key_context,
    ),
)


def by_name() -> Dict[str, SealedColumn]:
    return {c.name: c for c in SEALED_COLUMNS}
