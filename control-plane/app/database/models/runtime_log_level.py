# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""RuntimeLogLevel: a log level an administrator set for every replica of
the Control Plane (System → Logs, `scope: all`).

One row per logger name. Every replica applies the stored levels when it
starts (`app/services/system_ops/logs.py` `apply_persisted_log_levels`); a
change also goes out on `brutor:log_level` to the replicas already running.
A level set for one replica only (`scope: self`) is not stored.
"""

from sqlalchemy import CheckConstraint, Column, DateTime, String
from sqlalchemy.sql import func

from app.database import Base

#: The levels a row may hold: the slider's rungs as the wire carries them.
STORED_LEVELS = ("trace", "debug", "info", "warn", "error")


class RuntimeLogLevel(Base):
    __tablename__ = "runtime_log_levels"

    module = Column(String(255), primary_key=True, comment="Python logger name the level applies to.")
    level = Column(String(16), nullable=False, comment="trace, debug, info, warn or error.")
    set_by = Column(
        String(255),
        nullable=True,
        comment="Id of the administrator who set it; NULL when no administrator is known.",
    )
    set_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), comment="When it was set.")

    __table_args__ = (
        CheckConstraint(
            "level IN ('trace', 'debug', 'info', 'warn', 'error')", name="ck_runtime_log_levels_level"
        ),
    )

    def __repr__(self) -> str:
        return f"<RuntimeLogLevel {self.module}={self.level}>"
