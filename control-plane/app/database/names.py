# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
How a person's name or e-mail address is compared: without regard to case.

`Alice` and `alice` are one administrator (or one end user), and
`Bob@Example.com` and `bob@example.com` one address. That holds for tenant
and system administrators, service accounts and a tenant's end users alike:
the unique indexes hold it on the lower-cased values, and every lookup by
name or address compares the same way, through exactly one normalisation:
the database's `lower()` of the value with its surrounding spaces removed, on
both sides. Nothing folds a name in Python, so a lookup and the index cannot
disagree. The Core Gateway holds the same rule for end users
(`enterprise/src/end_user_names.rs`). The stored value keeps the form it was
created with, and that is the form shown.
"""

from __future__ import annotations


def same_name(column, value):
    """The predicate "`column` holds the name (or address) `value`"."""
    from sqlalchemy import func

    return func.lower(column) == func.lower(func.trim(value))
