# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
One normalisation of end-user names and addresses.

A tenant's usernames and e-mail addresses are unique without regard to case
(the unique indexes on their lower-cased values), and every lookup of an end
user by name or address goes through `same_name` (`app/database/names.py`,
the one rule administrators' names follow too): the database's `lower()` of
the trimmed value, on both sides. This file pins the predicate and holds the source to
it: no lookup compares `EndUser.username` or `EndUser.email` any other way.
"""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy.dialects import postgresql

from app.database.models.end_user import EndUser
from app.database.names import same_name

ROOT = Path(__file__).resolve().parents[1]


def test_the_predicate_folds_both_sides_in_the_database():
    sql = str(same_name(EndUser.username, "Alice").compile(dialect=postgresql.dialect()))
    assert sql == "lower(end_users.username) = lower(trim(%(trim_1)s))"


def test_no_lookup_compares_a_name_another_way():
    pattern = re.compile(
        r"EndUser\.(username|email)\s*==|func\.lower\(EndUser\.(username|email)\)|"
        r"EndUser\.(username|email)\.(ilike|like)\("
    )
    allowed_like = {"app/core/end_user/services/authentication.py"}  # the administrators' search box
    offenders = []
    for base in ("app", "enterprise/brutor_enterprise"):
        for path in (ROOT / base).rglob("*.py"):
            rel = str(path.relative_to(ROOT))
            for n, line in enumerate(path.read_text().splitlines(), 1):
                m = pattern.search(line)
                if m and not (m.group(4) and rel in allowed_like):
                    offenders.append(f"{rel}:{n}: {line.strip()}")
    assert offenders == [], "compare end-user names with same_name:\n" + "\n".join(offenders)


def test_end_users_and_administrators_share_one_rule():
    # Two copies of the predicate could drift apart, and then an end user's
    # name and an administrator's would compare differently.
    definitions = [
        str(path.relative_to(ROOT))
        for base in ("app", "enterprise/brutor_enterprise")
        for path in (ROOT / base).rglob("*.py")
        if re.search(r"^def same_name\(", path.read_text(), re.M)
    ]
    assert definitions == ["app/database/names.py"]
