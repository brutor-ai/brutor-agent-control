# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# CLI sessions

A person's session of kind `cli` (`app/core/admin_user/session_kinds.py`):
what `brutor login` receives, from the device authorization flow or from the
password sign-in with `client_kind: cli`. The password sign-in issues one only
to a principal that allows it (`PrincipalSpec.cli_password_sign_in`, the
tenant administrator's); a system administrator's comes from the device flow
alone (`403 device_sign_in_required` at the password sign-in).

* **An opaque token**, `bcs_` and 43 URL-safe characters (256 bits). Only its
  SHA-256 is stored, in the session row's `token_hash`; a row read from the
  database opens nothing. It is a bearer token and never a cookie: presented
  as the Admin Console's cookie it is refused.
* **A row of the person's own session table** (the principal's
  `session_model`: `tenant_admin_sessions` for a tenant's administrator), so
  it is listed with the person's other sessions, revoked like them, and
  ended with them when the password changes.
* **Eight hours idle, thirty days at most.** A request more than eight hours
  after the last one, or after thirty days, finds the session ended.
* **A scope no wider than the person's.** The permissions it was granted at
  sign-in (`scope`, null for all the person holds), intersected on every
  request with what the person holds then: a role that loses a permission
  takes it from the session too.

The scope is applied to the administrator's row for the request that was
verified with the session, and for nothing else
(`app/database/models/admin.py`, `SESSION_SCOPE_ATTR`).
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.admin_user.session_kinds import CLI_TOKEN_PREFIX, SESSION_KINDS, ClientKind, spec_of
from app.core.refusal import Refusal

CLI = SESSION_KINDS[ClientKind.CLI]

#: The longest token accepted for a lookup (a token is 47 characters).
MAX_TOKEN_LEN = 128

#: The permission that answers yes to every permission check.
SYSTEM_ADMIN = "system:admin"


def sha256_hex(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    """A fresh CLI session token: the prefix and 256 random bits."""
    return CLI_TOKEN_PREFIX + secrets.token_urlsafe(32)


def _aware(moment: Optional[datetime]) -> Optional[datetime]:
    if moment is None:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def idle_expires_at(row: Any) -> Optional[datetime]:
    """When the session ends unless a request comes first; None for a kind
    without an idle timeout."""
    spec = spec_of(getattr(row, "kind", None))
    last = _aware(getattr(row, "last_activity", None)) or _aware(getattr(row, "created_at", None))
    if spec is None or spec.idle_timeout is None or last is None:
        return None
    return last + spec.idle_timeout


def not_idle(model: Any, now: datetime) -> Any:
    """The SQL condition of a session row of `model` that `ended` does not
    find idle at `now`: for each kind with an idle timeout, its last request
    (or, before any, its creation) is less than that timeout ago. A list
    filters with it so that its page and its total agree."""
    from sqlalchemy import and_, false, func, not_, or_

    last = func.coalesce(model.last_activity, model.created_at)
    idle = [
        and_(model.kind == spec.kind.value, last.isnot(None), last <= now - spec.idle_timeout)
        for spec in SESSION_KINDS.values()
        if spec.idle_timeout is not None
    ]
    return not_(or_(false(), *idle))


def ended(row: Any, now: Optional[datetime] = None) -> Optional[str]:
    """Why the session has ended (`expired`, `idle_timeout`), or None while
    it is open. An inactive row is `inactive`."""
    now = now or datetime.now(timezone.utc)
    if not row.is_active:
        return "inactive"
    if _aware(row.expires_at) <= now:
        return "expired"
    idle = idle_expires_at(row)
    if idle is not None and idle <= now:
        return "idle_timeout"
    return None


# ── Scope ────────────────────────────────────────────────────────────────

def held_permissions(admin: Any) -> List[str]:
    """Every registered permission the person holds (all of them for a
    holder of `system:admin`, which is kept too), asked of the row as it is
    now. The row must not carry a session's scope."""
    from app.composition.permissions import PERMISSIONS
    from app.database.models.admin import SESSION_SCOPE_ATTR

    if SESSION_SCOPE_ATTR in admin.__dict__:
        # A narrowed session never grants from its own narrowing: what it
        # holds is its scope (`get_effective_permissions`).
        return list(admin.get_effective_permissions())
    return [p for p in PERMISSIONS.values() if admin.has_permission(p)]


def grant_scope(admin: Any, *, requested: Optional[Iterable[str]], read_only: bool) -> Optional[List[str]]:
    """The scope a new session of `admin`'s is granted: None for every
    permission the person holds, else the permissions kept, sorted.

    `requested` narrows to the permissions named (each must be registered:
    422 `unknown_permission`); `read_only` narrows to the read-only ones.
    Neither widens: a permission the person does not hold is never granted.
    A narrowing that keeps nothing is refused (422 `scope_empty`). A person
    whose own session is narrowed (approving with it) grants within it."""
    from app.composition.permissions import PERMISSIONS
    from app.database.models.admin import SESSION_SCOPE_ATTR

    wanted = None if requested is None else sorted(set(requested))
    if wanted is not None:
        unknown = [p for p in wanted if not PERMISSIONS.is_registered(p)]
        if unknown:
            raise Refusal(422, "unknown_permission", "Not a permission: " + ", ".join(unknown), permissions=unknown)
    narrowed_already = SESSION_SCOPE_ATTR in admin.__dict__
    if wanted is None and not read_only and not narrowed_already:
        return None
    kept = held_permissions(admin)
    if read_only:
        kept = [p for p in kept if p != SYSTEM_ADMIN and PERMISSIONS.is_read_only(p)]
    if wanted is not None:
        kept = [p for p in kept if p in wanted]
    kept = sorted(set(kept))
    if not kept:
        raise Refusal(
            422, "scope_empty",
            "The session would hold no permission: the scope asked for keeps none of the approver's.",
        )
    return kept


def apply_scope(admin: Any, scope: Optional[Iterable[str]]) -> None:
    """Narrow `admin`'s row to `scope` for the request being served."""
    from app.database.models.admin import SESSION_SCOPE_ATTR

    if scope is not None:
        admin.__dict__[SESSION_SCOPE_ATTR] = frozenset(scope)


def scope_of(admin: Any) -> Optional[List[str]]:
    """The scope the request's session narrowed `admin` to, or None."""
    from app.database.models.admin import SESSION_SCOPE_ATTR

    scope = admin.__dict__.get(SESSION_SCOPE_ATTR)
    return sorted(scope) if scope is not None else None


# ── Issue and verify ─────────────────────────────────────────────────────

def _session_model(principal) -> Any:
    model = principal.session_model() if principal.session_model is not None else None
    if model is None:
        raise Refusal(
            403, "cli_session_unavailable",
            "This kind of administrator cannot hold a CLI session.",
        )
    return model


def issue(
    db: Session,
    principal,
    admin: Any,
    *,
    scope: Optional[List[str]],
    ip_address: Optional[str],
    user_agent: Optional[str],
    client: Optional[str],
    host_label: Optional[str],
    second_factor: Optional[str] = None,
) -> Tuple[str, Any]:
    """Open a CLI session for `admin` (a person of `principal`): the token,
    returned once and never stored, and its session row (flushed, not
    committed)."""
    from app.core import audit_attribution

    model = _session_model(principal)
    now = datetime.now(timezone.utc)
    token = new_token()
    fields = dict(
        id=str(uuid.uuid4()),
        admin_id=admin.id,
        token_hash=sha256_hex(token),
        ip_address=ip_address,
        user_agent=audit_attribution.bound_user_agent(user_agent),
        created_at=now,
        expires_at=now + CLI.absolute_lifetime,
        last_activity=now,
        is_active=True,
        risk_score=0.0,
        kind=ClientKind.CLI.value,
        scope=scope,
        client=audit_attribution.normalise_client(client),
        host_label=bound_host_label(host_label),
        second_factor=second_factor,
    )
    if hasattr(model, "tenant_id"):
        fields["tenant_id"] = admin.tenant_id
    row = model(**fields)
    db.add(row)
    db.flush()
    return token, row


def bound_host_label(raw: Optional[str]) -> Optional[str]:
    """A host label as kept: the client's own name for its machine, without
    control characters, at most 128 characters; None when nothing is left."""
    from app.core import audit_attribution
    from app.database.models.admin import MAX_HOST_LABEL_LEN

    value = audit_attribution.bound_user_agent(raw)
    return value[:MAX_HOST_LABEL_LEN] if value else None


def answer(token: str, row: Any) -> dict:
    """What a sign-in that issued a CLI session answers (the token once)."""
    now = datetime.now(timezone.utc)
    expires = _aware(row.expires_at)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": max(0, int((expires - now).total_seconds())),
        "session_kind": ClientKind.CLI.value,
        "session_id": row.id,
        "session_expires_at": expires.isoformat(),
        "idle_timeout_seconds": int(CLI.idle_timeout.total_seconds()),
        "scope": list(row.scope) if row.scope is not None else None,
    }


@dataclass(frozen=True)
class CliSignIn:
    """A sign-in's request for a CLI session: what the session is to be
    narrowed to, and the host label. Carried, signed, in the challenge of a
    sign-in that owes a second factor (`claim`), so the step that issues the
    session issues the kind that was asked for."""

    scope: Optional[Tuple[str, ...]] = None
    read_only: bool = False
    host_label: Optional[str] = None

    #: The claim of a sign-in's challenge token that carries it.
    CLAIM = "cli_session"

    @classmethod
    def of_request(cls, body: Any) -> Optional["CliSignIn"]:
        """The CLI request a sign-in's body makes (`client_kind: cli`), or None."""
        if getattr(body, "client_kind", None) != ClientKind.CLI:
            return None
        scope = getattr(body, "scope", None)
        return cls(
            scope=tuple(sorted(set(scope))) if scope is not None else None,
            read_only=bool(getattr(body, "read_only", False)),
            host_label=bound_host_label(getattr(body, "host_label", None)),
        )

    def claim(self) -> dict:
        return {"scope": list(self.scope) if self.scope is not None else None,
                "read_only": self.read_only, "host_label": self.host_label}

    @classmethod
    def of_claims(cls, claims: Any) -> Optional["CliSignIn"]:
        """The CLI request a challenge token carries, or None."""
        value = claims.get(cls.CLAIM) if isinstance(claims, dict) else None
        if not isinstance(value, dict):
            return None
        scope = value.get("scope")
        return cls(
            scope=tuple(str(p) for p in scope) if isinstance(scope, list) else None,
            read_only=value.get("read_only") is True,
            host_label=bound_host_label(value.get("host_label") if isinstance(value.get("host_label"), str) else None),
        )


def refuse_browser(request: Any) -> None:
    """400 `cli_session_not_for_browser`: a CLI session is never a cookie,
    and a browser page gets nothing but cookies."""
    from app.core.admin_user import browser_session

    if browser_session.is_browser(request):
        raise Refusal(
            400, "cli_session_not_for_browser",
            "A CLI session is a bearer token for a terminal, never a browser page's: sign in to the Admin "
            "Console without client_kind, or run brutor login.",
        )


def begin_sign_in(request: Any) -> None:
    """A sign-in step that asks for a CLI session (the body's `client_kind:
    cli`, or the signed claim of its challenge): refused to a browser page
    (`refuse_browser`); otherwise its audit rows are the `cli` channel, the
    session it issues (`audit_attribution.confirm_sign_in`), whether it
    succeeds or not."""
    from app.core import audit_attribution

    refuse_browser(request)
    audit_attribution.confirm_sign_in(ClientKind.CLI.value)


#: The refusal of a CLI session by password to a principal whose people get
#: theirs from the device sign-in only (`PrincipalSpec.cli_password_sign_in`).
DEVICE_SIGN_IN_REQUIRED = "device_sign_in_required"


def refuse_password_cli(principal) -> None:
    """403 `device_sign_in_required` unless `principal` may be issued a CLI
    session by the password sign-in. Fails closed: no principal, or one
    that did not say, is refused."""
    if principal is None or getattr(principal, "cli_password_sign_in", False) is not True:
        raise Refusal(
            403, DEVICE_SIGN_IN_REQUIRED,
            "This administrator's CLI session comes from the device sign-in only: run brutor login "
            "and approve the code in the Admin Console. The password sign-in issues a Console session.",
        )


def sign_in(
    db: Session,
    principal,
    admin: Any,
    wanted: CliSignIn,
    *,
    ip_address: Optional[str],
    user_agent: Optional[str],
    second_factor: Optional[str] = None,
) -> dict:
    """Issue the CLI session a completed password sign-in asked for: the
    session's answer (`answer`), its scope granted within the person's
    permissions. Refused (`refuse_password_cli`) for a principal whose CLI
    sessions come from the device sign-in only, whatever route asked."""
    from app.core import audit_attribution

    refuse_password_cli(principal)
    scope = grant_scope(admin, requested=wanted.scope, read_only=wanted.read_only)
    token, row = issue(
        db, principal, admin, scope=scope, ip_address=ip_address, user_agent=user_agent,
        client=audit_attribution.current_client(), host_label=wanted.host_label, second_factor=second_factor,
    )
    return answer(token, row)


def looks_like(token: Any) -> bool:
    return isinstance(token, str) and token.startswith(CLI_TOKEN_PREFIX)


def tenant_of(db: Session, token: str) -> Optional[str]:
    """The tenant of the live CLI session `token` opens, or None (nobody's
    token, an ended session, or a person of no tenant: the system
    administrator). What the tenant gates ask before the session is verified:
    it reads one row and changes nothing."""
    from app.composition.principals import PRINCIPALS

    if not looks_like(token) or len(token) > MAX_TOKEN_LEN:
        return None
    digest = sha256_hex(token)
    for principal in PRINCIPALS.specs():
        if principal.session_model is None:
            continue
        model = principal.session_model()
        row = db.query(model).filter(model.token_hash == digest, model.kind == ClientKind.CLI.value).first()
        if row is not None:
            return getattr(row, "tenant_id", None) if ended(row) is None else None
    return None


def verify(db: Session, token: str) -> Optional[Tuple[Any, Any, str]]:
    """The person, session row and principal name a CLI session token
    stands for, or None. An ended session is closed (committed) on the
    way: its row says why."""
    from app.composition.principals import PRINCIPALS
    from app.services.session_activity import touch_session_activity

    if not looks_like(token) or len(token) > MAX_TOKEN_LEN:
        return None
    digest = sha256_hex(token)
    for principal in PRINCIPALS.specs():
        if principal.session_model is None:
            continue
        model = principal.session_model()
        row = (
            db.query(model)
            .filter(model.token_hash == digest, model.kind == ClientKind.CLI.value)
            .first()
        )
        if row is None:
            continue
        reason = ended(row)
        if reason is not None:
            if row.is_active:
                # Committed: the request is refused next and rolled back.
                row.deactivate(reason)
                db.commit()
            return None
        admin = principal.find_admin(db, row.admin_id) if principal.find_admin else None
        if admin is None or not admin.is_active:
            return None
        if hasattr(model, "tenant_id") and getattr(admin, "tenant_id", None) != row.tenant_id:
            return None
        touch_session_activity(db, row)
        apply_scope(admin, row.scope)
        return admin, row, principal.name
    return None


__all__ = [
    "CLI",
    "CliSignIn",
    "DEVICE_SIGN_IN_REQUIRED",
    "MAX_TOKEN_LEN",
    "answer",
    "apply_scope",
    "bound_host_label",
    "ended",
    "grant_scope",
    "held_permissions",
    "idle_expires_at",
    "issue",
    "looks_like",
    "new_token",
    "begin_sign_in",
    "refuse_browser",
    "refuse_password_cli",
    "scope_of",
    "sha256_hex",
    "sign_in",
    "tenant_of",
    "verify",
]
