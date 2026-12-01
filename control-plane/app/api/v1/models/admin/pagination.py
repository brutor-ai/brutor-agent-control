# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The page of a paged list, as a list answers it in a `pagination` object."""

from __future__ import annotations

from pydantic import Field
from app.core.model_base import BrutorModel


class PageInfo(BrutorModel):
    """Where a page sits in the whole list."""

    total: int = Field(description="Every row matching, not only this page's.")
    limit: int
    offset: int
    returned: int = Field(description="The rows on this page.")
