# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
TOTP-based Two-Factor Authentication service.

Uses pyotp (RFC 6238) for TOTP generation/verification.
Compatible with Google Authenticator, Authy, 1Password, etc.
"""

import base64
import io
import logging
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Optional

import pyotp
import qrcode
from sqlalchemy import or_

from app.services.keyring.context import Row
from app.services.config_manager import ConfigManager
from app.services.oauth.encryption_service import EncryptionService

log = logging.getLogger("brutor-mfa")


@dataclass
class TotpSetupResult:
    """Result of 2FA setup initiation."""
    secret: str  # Base32-encoded TOTP secret
    provisioning_uri: str  # otpauth:// URI for QR code
    qr_code_base64: str  # PNG QR code as base64 data URI


def generate_totp_setup(
    username: str,
    email: str,
    issuer: str = "Brutor AI",
) -> TotpSetupResult:
    """
    Generate a new TOTP secret and QR code for 2FA setup.

    The secret is NOT yet stored — the user must verify a code first.
    """
    secret = pyotp.random_base32(length=32)
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=email or username,
        issuer_name=issuer,
    )

    # Generate QR code as base64 PNG
    qr = qrcode.QRCode(version=1, box_size=6, border=2)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    return TotpSetupResult(
        secret=secret,
        provisioning_uri=provisioning_uri,
        qr_code_base64=f"data:image/png;base64,{qr_b64}",
    )


@lru_cache(maxsize=1)
def _encryption() -> EncryptionService:
    return EncryptionService(config_manager=ConfigManager())


def totp_row(admin: Any) -> Row:
    """The row an administrator's TOTP secret is sealed for: its table
    (`tenant_admins` or `system_admins`), its id and, for a tenant's
    administrator, its tenant."""
    return Row(admin.__tablename__, "totp_secret", str(admin.id), getattr(admin, "tenant_id", None))


def seal_totp_secret(admin: Any, secret: str) -> str:
    """Encrypt a TOTP secret for `admin`'s row. Whoever reads it can mint
    codes."""
    return _encryption().seal_row(totp_row(admin), secret)


def verify_sealed_totp_code(admin: Any, code: str, db: Any, *, now: Optional[float] = None) -> bool:
    """Verify a code against `admin`'s stored secret, once: the code's time
    step must be later than the last one accepted for the account
    (`totp_last_step`, RFC 6238 §5.2), and is recorded as it in the same
    step. A code seen by someone else cannot be used again inside its
    window. An unreadable secret (another key, another row) fails closed."""
    try:
        secret = _encryption().open_row(totp_row(admin), admin.totp_secret)
    except Exception as e:
        log.error("Stored TOTP secret could not be decrypted: %s", type(e).__name__)
        return False
    step = matching_totp_step(secret, code, now=now)
    if step is None:
        return False
    return accept_totp_step(db, admin, step)


def _now() -> float:
    """The clock codes are checked against (a seam for the tests' clock)."""
    return time.time()


def matching_totp_step(secret: str, code: str, *, now: Optional[float] = None) -> Optional[int]:
    """The time step whose code `code` is, within one step of drift either
    way, or None."""
    totp = pyotp.TOTP(secret)
    at = _now() if now is None else now
    for drift in (0, -1, 1):
        moment = at + drift * totp.interval
        if totp.verify(code, for_time=moment, valid_window=0):
            return int(moment // totp.interval)
    return None


def accept_totp_step(db: Any, account: Any, step: int) -> bool:
    """Record `step` as the account's last accepted TOTP step, and say whether
    it was later than the one before. One conditional UPDATE: of two requests
    with the same code, one wins (the other waits for its row lock and then
    finds the step taken)."""
    model = type(account)
    taken = (
        db.query(model)
        .filter(
            model.id == account.id,
            or_(model.totp_last_step.is_(None), model.totp_last_step < step),
        )
        .update({model.totp_last_step: step}, synchronize_session=False)
    )
    if taken != 1:
        log.warning("A TOTP code was refused: its time step was used already")
        return False
    account.totp_last_step = step
    return True


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code against a secret. Allows 1 window of drift.
    Says nothing of reuse: an account's code goes through
    `verify_sealed_totp_code`."""
    return matching_totp_step(secret, code) is not None
