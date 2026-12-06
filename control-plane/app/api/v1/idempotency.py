# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""How an operation of the Admin API that is not a `GET` says it is safe to
repeat.

An operation whose `openapi_extra` is `IDEMPOTENT` carries the extension
`x-brutor-idempotent: true` in the OpenAPI document: sending it twice has the
effect of sending it once. A `GET` is safe to repeat without it. The CLI's
generator (`cli/xtask`, `cargo xtask codegen`) reads the extension, and the
CLI's transport then retries the operation as it retries a `GET`: after a
lost connection, and after 429, 502, 503 or 504, honouring `Retry-After`.
A write without the mark is never sent twice.

Mark only an operation that changes nothing (a `POST` that only reads, such
as an export) or whose repeat is harmless.
"""

from __future__ import annotations

from typing import Any, Dict

EXTENSION = "x-brutor-idempotent"

#: The `openapi_extra` of an operation that is safe to repeat.
IDEMPOTENT: Dict[str, Any] = {EXTENSION: True}
