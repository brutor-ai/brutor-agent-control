# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The context a stored value is sealed with: the row it is stored in.

Every stored secret is bound to its table, its column, its row's primary key
and, where the row has one, its tenant. The envelope authenticates the
context and never stores it, so a value copied into another row, column or
tenant's row does not open.

A secret inside a document the column holds (a JSON value, a YAML policy
bundle) is bound to its place in the document as well: its JSON Pointer
(`/0/api_key`, `/config/aws_secret_access_key`), so two secrets of one
document cannot be swapped either. A writer that moves a secret within its
document opens it at the old place and seals it for the new one.

The bytes are the core's (`crates/brutor-keyring/src/context.rs`); the
published vectors pin both:

    "brutor-row/v1" | len(table) table | len(column) column | len(key) key | tenant | path
    tenant = len(tenant) tenant, or 0xFFFFFFFF for a row without one
    path   = len(pointer) pointer, or 0xFFFFFFFF for a value that is the whole column

Each length is 4 bytes big-endian, so no two rows give the same bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Iterable, Optional, Union

ROW_DOMAIN = b"brutor-row/v1"
_ABSENT = (0xFFFFFFFF).to_bytes(4, "big")


def _part(text: str) -> bytes:
    raw = text.encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


def field_context(
    table: str, column: str, key: str, tenant: Optional[str], path: Optional[str]
) -> bytes:
    """The context bytes of a secret at `path` (a JSON Pointer) inside the
    column of a row; `None` for the whole value."""
    out = ROW_DOMAIN + _part(table) + _part(column) + _part(str(key))
    for optional in (tenant, path):
        out += _ABSENT if optional is None else _part(optional)
    return out


def row_context(table: str, column: str, key: str, tenant: Optional[str]) -> bytes:
    """The context bytes of a value that is the whole column of a row."""
    return field_context(table, column, key, tenant, None)


def json_pointer(tokens: Iterable[Union[str, int]]) -> str:
    """The JSON Pointer of `tokens` (object keys and array indexes), each
    escaped (`~` as `~0`, `/` as `~1`)."""
    return "".join("/" + str(t).replace("~", "~0").replace("/", "~1") for t in tokens)


@dataclass(frozen=True)
class Row:
    """The row a stored value is sealed for, and, for a secret inside the
    column's document, its place (`at`)."""

    table: str
    column: str
    key: str
    tenant: Optional[str]
    #: Where the secret is inside the column's document (a JSON Pointer);
    #: None when the secret is the whole value.
    path: Optional[str] = None

    def at(self, pointer: str) -> "Row":
        """The secret at `pointer` inside this row's column."""
        return replace(self, path=pointer)

    def context(self) -> bytes:
        return field_context(self.table, self.column, self.key, self.tenant, self.path)

    def __str__(self) -> str:
        where = f"{self.table}.{self.column}[{self.key}]"
        return where if self.path is None else f"{where}{self.path}"
