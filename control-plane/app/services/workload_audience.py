# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Whom an outside identity is made for, where tenants have an address each.

An installation with one address for everybody accepts the audiences its
administrator writes at an identity provider: nothing answers at the hook
point `OWN_AUDIENCES` (`app/composition/hooks.py`), and every question below
is answered as if it had not been asked.

Where each tenant has an address of its own, two tenants may know the same
issuer, trust domain and subject, and only what a credential is made for tells
whose it is. Then the answer is an `OwnAudiences`, which says what the tenant
may accept. It is asked when an identity provider or a partner's credential is
saved, and when a partner's token is used; the gateway has the same rule for
the tokens of agents (`core-gateway/src/services/workload_audience.rs`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence

from sqlalchemy.orm import Session

from app.composition.hooks import HOOKS, OWN_AUDIENCES
from app.services import workload_presets

#: The columns of an identity provider that say whose tokens it accepts. A
#: change of one of them is judged, and so is switching the provider on.
#: Switching it off never is.
JUDGED_COLUMNS = ("workload_kind", "protocol", "workload_audiences", "aws_server_id")


class OwnAudiences(Protocol):
    """What one tenant's outside identities have to be made for."""

    def fill(self, row: Mapping[str, Any]) -> Dict[str, Any]:
        """The columns of the identity provider `row` that were left empty and
        have one right value."""
        ...

    def problem(self, row: Mapping[str, Any]) -> Optional[workload_presets.PresetInvalid]:
        """Why the identity provider `row` accepts what is not made for the
        tenant, in words for its administrator; None when it does not."""
        ...

    def claim(self, named: Sequence[str]) -> Optional[str]:
        """Make the applications `named` the tenant's own, and give back those
        it no longer names, after the rows were written. Why one cannot be,
        in words, or None. Flushes."""
        ...

    def partner_default(self) -> Optional[str]:
        """What a partner's token has to be made for."""
        ...

    def partner_problem(self, kind: Optional[str], audiences: Sequence[Any]) -> Optional[str]:
        """Why a partner's token for `audiences`, of an issuer of `kind`, is
        not made for the tenant alone; None when it is."""
        ...


def own(db: Session, tenant_id: str) -> Optional[OwnAudiences]:
    """The tenant's own audiences; None where tenants have no addresses."""
    hook = HOOKS.one(OWN_AUDIENCES)
    return hook(db=db, tenant_id=tenant_id) if hook is not None else None


def judged(before: Optional[Mapping[str, Any]], after: Mapping[str, Any]) -> bool:
    """Whether a save that leaves `after` is held to the rule: a new identity
    provider, one whose tokens change, one that is switched on."""
    if before is None:
        return True
    if after.get("enabled") and not before.get("enabled"):
        return True
    return any((before.get(column) or None) != (after.get(column) or None) for column in JUDGED_COLUMNS)


def claim_of(row: Mapping[str, Any]) -> List[str]:
    """The applications of Microsoft Entra an identity provider names."""
    if row.get("workload_kind") != workload_presets.ENTRA:
        return []
    return [a for a in row.get("workload_audiences") or [] if isinstance(a, str)]
