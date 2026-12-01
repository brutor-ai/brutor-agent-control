# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The UTC hour a timestamp falls in, on either database the control plane
runs on (Postgres; SQLite, which has no `date_trunc`).

`hour_bucket` is the SQL expression to select, group and order by;
`bucket_start` reads what a row of it holds back as an aware UTC datetime
(Postgres answers a timestamp, SQLite the text `YYYY-MM-DD HH:00:00`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session


def hour_bucket(db: Session, column: Any):
    """The start of the UTC hour of `column`, in the dialect of `db`."""
    if db.get_bind().dialect.name == "postgresql":
        return func.date_trunc("hour", func.timezone("UTC", column))
    return func.strftime("%Y-%m-%d %H:00:00", column)


def bucket_start(value: Any) -> Optional[datetime]:
    """A value of `hour_bucket` as an aware UTC datetime (None stays None)."""
    if value is None:
        return None
    moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)
