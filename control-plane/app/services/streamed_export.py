# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Streamed exports: every row of a window, read in batches and written as it
is read, so an export holds the whole window without holding it in memory
and never stops at a row ceiling.

The query runs before the response starts (`export_rows` executes it, and
an ORM caller calls `iter()` on its query), so a query that fails is an
error status and never a 200 whose body stops short; only the reading of the
batches is deferred to the stream.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, Iterable, Iterator, List

from fastapi.responses import StreamingResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

#: Rows read from the database per batch of a streamed export.
EXPORT_BATCH_ROWS = 2000


def export_rows(db: Session, sql: str, params: Dict[str, Any]) -> Iterator[Any]:
    """Every row `sql` selects, read in batches from a server-side cursor:
    an export holds the whole window without holding it in memory.

    The query runs here, before the response starts, so a query that fails
    is a 500 and never a 200 whose body stops short; only the reading of
    the batches is deferred to the stream."""
    result = db.execute(
        text(sql), params, execution_options={"stream_results": True, "yield_per": EXPORT_BATCH_ROWS}
    )

    def _rows() -> Iterator[Any]:
        try:
            yield from result
        finally:
            result.close()

    return _rows()


def stream_csv(headers: List[str], rows: Iterable[Dict[str, Any]], filename: str) -> StreamingResponse:
    """Stream a CSV with the given header list, row by row. Used by the
    GDPR and HIPAA exports and the metrics export: auditors want CSV they can sample into a
    spreadsheet, and every record of the window is in it."""
    def _gen():
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        yield buf.getvalue()
        for row in rows:
            buf.seek(0)
            buf.truncate(0)
            writer.writerow(row)
            yield buf.getvalue()

    return StreamingResponse(
        _gen(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def stream_json(head: Dict[str, Any], records: Iterable[Dict[str, Any]], key: str = "records") -> StreamingResponse:
    """Stream `{...head, key: [...], "count": n}` record by record: every
    record of the window, and the count of what was written."""
    def _gen():
        opening = json.dumps(head)
        yield opening[:-1] + (', ' if head else '') + json.dumps(key) + ': ['
        n = 0
        for record in records:
            yield (", " if n else "") + json.dumps(record)
            n += 1
        yield f'], "count": {n}}}'

    return StreamingResponse(_gen(), media_type="application/json")


__all__ = ["EXPORT_BATCH_ROWS", "export_rows", "stream_csv", "stream_json"]
