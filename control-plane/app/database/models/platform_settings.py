# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Platform settings: what the system administrator sets for the whole
# installation (Enterprise Edition)

One row, id `platform`. Written by the Control Plane
(`/v1/admin/platform/settings`, system administrator only, every change in
the system administrator's audit log); read by the Core Gateway.

* `global_key_allowed_target_tenants`: the tenants the platform service key
  may act for besides its own. NULL: no list, and it acts for every tenant. A
  JSON array of tenant ids: it acts for a tenant on it and is refused for any
  other. Never an empty array. A tenant's own shared (global-scope) keys act
  for no other tenant, whatever is stored here. It replaced the gateway's
  `BRUTOR_GLOBAL_KEY_ALLOWED_TARGET_TENANTS`.
* `system_admin_second_factor_required`: whether a system administrator gets
  no session without a second factor. Read by the Control Plane at sign-in. A
  new installation is seeded with true; NULL, an installation from before the
  rule, reads as false.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy import JSON, Boolean, Column, String

from app.database import Base
from app.database.models.evidence_columns import iso, updated_at_column


class PlatformSettings(Base):
    """The installation's settings (one row)."""

    __tablename__ = "platform_settings"

    SINGLETON_ID = "platform"

    id = Column(String(32), primary_key=True, default=SINGLETON_ID)
    global_key_allowed_target_tenants = Column(
        JSON,
        nullable=True,
        comment=(
            "Tenant ids a global-scope API key may act for besides its own (a JSON array); "
            "NULL: no list, only the platform service key acts for other tenants."
        ),
    )
    system_admin_second_factor_required = Column(
        Boolean,
        nullable=True,
        comment="Whether system administrators must have a second factor; NULL: no (an installation from before the rule)",
    )
    updated_at = updated_at_column()
    updated_by = Column(String(255), nullable=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "global_key_allowed_target_tenants": self.global_key_allowed_target_tenants,
            "system_admin_second_factor_required": bool(self.system_admin_second_factor_required),
            "updated_at": iso(self.updated_at),
            "updated_by": self.updated_by,
        }

    @staticmethod
    def defaults_dict() -> Dict[str, Optional[Any]]:
        """What an installation with no row has."""
        return {"global_key_allowed_target_tenants": None, "system_admin_second_factor_required": False, "updated_at": None, "updated_by": None}


__all__ = ["PlatformSettings"]
