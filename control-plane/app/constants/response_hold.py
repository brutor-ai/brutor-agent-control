# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A tenant's own hold limit: the bytes its held streamed responses may hold at
once.

A gateway process holds a streamed model response whole while a policy
judges it. The bytes all of one tenant's held streams may hold at once on
one gateway process (in memory and on disk together) are the installation's
default, set by the gateway's environment, unless the tenant has its own
value, set by a system administrator through tenant management
(`tenants.acs_response_hold_tenant_bytes`; NULL is the installation's
default).

The bounds: from the default bound of one held stream (16 MiB, so that the
tenant can always hold one whole stream) to the default memory budget of a
gateway process (256 MiB). The schema CHECKs them, the route refuses a value
outside them (`acs_hold_tenant_bytes_out_of_bounds`).
"""

from __future__ import annotations

#: The column.
TENANT_BYTES_COLUMN = "acs_response_hold_tenant_bytes"

#: 16 MiB to 256 MiB.
TENANT_BYTES_MIN = 16 * 1024 * 1024
TENANT_BYTES_MAX = 256 * 1024 * 1024

#: The refusal of a value outside the bounds.
OUT_OF_BOUNDS = "acs_hold_tenant_bytes_out_of_bounds"

#: The column's CHECK: NULL, or a value within the bounds.
BYTES_CHECK = (
    f"{TENANT_BYTES_COLUMN} IS NULL OR "
    f"({TENANT_BYTES_COLUMN} >= {TENANT_BYTES_MIN} AND {TENANT_BYTES_COLUMN} <= {TENANT_BYTES_MAX})"
)
