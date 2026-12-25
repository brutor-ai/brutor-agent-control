# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Boot-time secret-consistency preflight.

Every download mints its own ``ENCRYPTION_KEY`` and
``BRUTOR_GATEWAY_SERVICE_API_KEY``. Two cheap checks, once per process at
startup, say in one line each what would otherwise show only as a flurry of
per-request errors:

  * ``ENCRYPTION_KEY`` does not open a stored model credential: the database
    was encrypted under another one (an older download's volume, say). The
    credentials fail their HMAC check and providers answer 401.
  * the configured platform service key does not open the gateway: it was
    revoked, is an ordinary key, or could not be registered. What it is, and
    what to do, is said by ``platform_service_key.configured_key_problem``;
    a key is replaced by setting another one, never by deleting data.

Non-fatal by design: the Control Plane still starts, and the cause is in the
first page of its log.
"""

from __future__ import annotations

from app.constants.proxy import gateway_service_api_key

from sqlalchemy.orm import Session

# Placeholder values shipped in the committed bundle .env — a real
# download replaces these. If the env still holds a placeholder we skip
# the corresponding check (nothing meaningful to verify yet).
_PLACEHOLDER_MARKERS = ("your-", "change-this", "changeme")

_REMEDIATION = (
    "This usually means a database volume of a PREVIOUS install is used "
    "with the .env of a NEW download: each download mints its own "
    "ENCRYPTION_KEY. Fix: put the ENCRYPTION_KEY of the previous "
    "download's .env into this one and restart. Only if nothing in that "
    "database is needed: start with an empty volume instead."
)


def _is_placeholder(value: str) -> bool:
    v = (value or "").strip().lower()
    return (not v) or any(m in v for m in _PLACEHOLDER_MARKERS)


def run_secret_consistency_preflight(db: Session, encryption_service, logger) -> None:
    """Verify the runtime secrets match the persisted database.

    Two independent, cheap checks; each failure logs one actionable ERROR.
    Never raises — a preflight must not crash startup.
    """
    try:
        _check_encryption_key(db, encryption_service, logger)
    except Exception as e:  # noqa: BLE001 — never crash startup
        logger.debug("ENCRYPTION_KEY preflight skipped", context={"error": str(e)})

    try:
        _check_health_check_api_key(db, logger)
    except Exception as e:  # noqa: BLE001
        logger.debug("BRUTOR_GATEWAY_SERVICE_API_KEY preflight skipped", context={"error": str(e)})


def _check_encryption_key(db: Session, encryption_service, logger) -> None:
    """Decrypt one stored model api_key; HMAC failure ⇒ ENCRYPTION_KEY
    no longer matches what encrypted the database."""
    if encryption_service is None:
        return
    from app.database.models.llm_model import LLModel

    row = (
        db.query(LLModel.id, LLModel.tenant_id, LLModel.api_key)
        .filter(LLModel.api_key.isnot(None), LLModel.api_key != "")
        .first()
    )
    if row is None:
        # No encrypted credentials yet (fresh DB / keys not entered) —
        # nothing to verify; the first real decrypt will reveal a mismatch.
        return

    model_id, tenant_id, ciphertext = row
    try:
        from app.services.keyring.context import Row

        encryption_service.open_row(Row("llm_model", "api_key", model_id, tenant_id), ciphertext)
        logger.info("Secret preflight: ENCRYPTION_KEY matches the database")
    except Exception:
        logger.error(
            "ENCRYPTION_KEY does not match the database — a stored model "
            "API key failed to decrypt (HMAC verification failed). Every "
            "encrypted credential (model/provider/OAuth keys) will fail, "
            "so upstream LLM calls return 401. " + _REMEDIATION,
            context={"probe_model_id": model_id},
        )


def _check_health_check_api_key(db: Session, logger) -> None:
    """Does the configured platform service key open the gateway?"""
    from app.services.platform_service_key import configured_key_problem

    key = gateway_service_api_key()
    if _is_placeholder(key):
        # Not configured (or still the placeholder) — internal health
        # checks aren't expected to authenticate; skip quietly.
        return

    problem = configured_key_problem(db, key)
    if problem:
        logger.error(problem)
    else:
        logger.info("Secret preflight: BRUTOR_GATEWAY_SERVICE_API_KEY resolves to an api_keys row")
