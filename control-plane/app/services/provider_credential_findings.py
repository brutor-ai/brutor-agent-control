# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A model's provider refused its credential when the health probe asked.

The active health probe (`LLMModelsManager.test_connection`) goes through the
gateway, which stamps the probe's response with the status the provider
answered (`x-brutor-upstream-status`) and the model row whose credential the
request carried (`x-brutor-upstream-model-id`). A probe the provider answered
401 or 403 does not mark the model unhealthy: a refused credential is not the
model failing, and an unhealthy mark would gate the model so that calls fall
over to another model, which a refusal never does. It raises an Assurance Inbox item instead, one per
model (category `provider_credential`, critical: every call of the model is
refused until the key is fixed), and Brutor resolves it when a later probe of
the model is answered.

The item names the model, the provider and the status. It never carries the
provider's answer: a provider's refusal can echo part of the key.
"""

from __future__ import annotations

from typing import Any, List, Optional

from sqlalchemy.orm import Session

from app.database.models.assurance_inbox import (
    DISPOSITION_FIXED,
    INBOX_STATE_RESOLVED,
    AssuranceInboxItem,
)

INBOX_CATEGORY = "provider_credential"
SEVERITY = "critical"
#: Who resolves the item when a later probe is answered.
SYSTEM_ACTOR = "system:health-probe"

#: The gateway's stamp on the probe's response (`run_end::UPSTREAM_STATUS_HEADER`
#: and `UPSTREAM_MODEL_HEADER` in the core).
UPSTREAM_STATUS_HEADER = "x-brutor-upstream-status"
UPSTREAM_MODEL_HEADER = "x-brutor-upstream-model-id"
#: The provider's answers that refuse the credential.
REFUSED_STATUSES = (401, 403)


def fingerprint(model_id: str) -> str:
    return f"{INBOX_CATEGORY}:{model_id}"


def refused_status(headers: Any, model_id: str) -> Optional[int]:
    """The status (401 or 403) when the PROVIDER refused `model_id`'s
    credential: the gateway stamped the response with the provider's answer
    to a request that carried this model's credential. None for any other
    answer, for another model's (a fallback's), and for a response with no
    stamp: the gateway's own refusal of the probe (an access check, a policy)
    carries none and says nothing about the credential."""
    if headers is None:
        return None
    stamped = headers.get(UPSTREAM_STATUS_HEADER)
    if stamped is None or headers.get(UPSTREAM_MODEL_HEADER) != model_id:
        return None
    try:
        status = int(str(stamped).strip())
    except ValueError:
        return None
    return status if status in REFUSED_STATUSES else None


def raise_refusal(
    db: Session,
    *,
    model: Any,
    status_code: int,
    probe_type: Optional[str],
) -> Optional[AssuranceInboxItem]:
    """Raise (or bump) the model's item. Flushes; the caller commits."""
    from app.services.assurance_inbox import AssuranceInboxService

    provider = model.provider.key if getattr(model, "provider", None) else None
    what = "is not accepted" if status_code == 401 else "is not allowed this model"
    return AssuranceInboxService().raise_item(
        db,
        tenant_id=model.tenant_id,
        category=INBOX_CATEGORY,
        severity=SEVERITY,
        fingerprint=fingerprint(model.id),
        title=(
            f"The provider refused the credential of model '{model.model_name}' "
            f"(HTTP {status_code}): the key {what}"
        ),
        evidence={
            "finding": "credential_refused",
            "model_id": model.id,
            "model_name": model.model_name,
            "provider": provider,
            "status_code": status_code,
            "probe_type": probe_type,
            "summary": (
                "The model stays in service and is not marked unhealthy: its calls get the "
                "provider's refusal and do not fall over to another model. Renew or correct "
                "the model's key; the item resolves itself when a health check is answered."
            ),
        },
    )


def resolve_refusal(db: Session, *, model: Any) -> List[str]:
    """Resolve the model's open item: a probe of the model was answered.
    Returns the ids resolved. Flushes; the caller commits."""
    from app.services.assurance_inbox import AssuranceInboxService

    items = (
        db.query(AssuranceInboxItem)
        .filter(
            AssuranceInboxItem.tenant_id == model.tenant_id,
            AssuranceInboxItem.fingerprint == fingerprint(model.id),
            AssuranceInboxItem.state != INBOX_STATE_RESOLVED,
        )
        .all()
    )
    inbox = AssuranceInboxService()
    for item in items:
        inbox.resolve(
            db,
            item,
            admin=SYSTEM_ACTOR,
            disposition=DISPOSITION_FIXED,
            note="A later health check of the model was answered: the provider accepts the credential.",
            by_system=True,
        )
    if items:
        db.flush()
    return [item.id for item in items]
