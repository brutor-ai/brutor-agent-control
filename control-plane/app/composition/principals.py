# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The principal registry.

A principal is a kind of caller of the admin API: who a token can stand for.
There were two, written as `if admin_type == system ... elif tenant ...` in
the token verifier, in `resolve_tenant_id` and in some twenty route modules,
and the verifier's last word on a type it did not know was the system branch.
Nothing outside this code base could add a kind of caller, and none could be
left out of a distribution.

The registry is the answer in one place. It holds every principal as a
`PrincipalSpec`: the name its tokens carry in `admin_type`, its credential
class, how its token is verified, which tenant a request of its acts on,
where its session is, whether it is platform-wide, and the Enterprise Edition
feature it belongs to (or none, for the Community Edition).

`PRINCIPALS` starts with the three this package defines: `tenant`,
`service_account` (automation, with tokens instead of sessions), and
`integration` (a partner posting findings; it authenticates only there). The
Enterprise Edition's extension registers `system` (feature `multi_tenant`,
`Extension.principals`); `tests/test_principal_registry.py` holds what a
composition without it answers.

The rule the registry exists for: **a type that is not registered is
refused.** `get` returns None for it, and every caller of `get` treats None
as the most restrictive answer — never as some default principal.

Platform administration. Some things belong to the installation and not to a
tenant (the global model and MCP catalogs). Who may change them:

* a platform-wide principal (the system administrator), where one is
  registered;
* where none is registered — a single-tenant installation — the
  installation's own administrator: a principal pinned to a tenant that holds
  the permission `platform:catalog:manage`.

The second half is decided here and not by the permission alone: a tenant's
administrator can put any registered permission into a role of its tenant, so
in a multi-tenant installation the permission by itself must open nothing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from app.composition.features import ENTERPRISE_FEATURES
from app.core import audit_attribution
from app.core.admin_user import service_account_principal, session_kinds, tenant_principal
from app.services.integrations import principal as integration_principal

# Credential classes: what kind of credential stands behind a
# principal: a person with a session, or automation with a token.
HUMAN_SESSION = "human_session"
AUTOMATION = "automation"
RUNTIME = "runtime"
CREDENTIAL_CLASSES = frozenset({HUMAN_SESSION, AUTOMATION, RUNTIME})

# The permission a tenant-pinned principal needs to administer what belongs to
# the installation, where no platform-wide principal is registered. The same
# string as `Permission.PLATFORM_CATALOG_MANAGE`; written out so that this
# module needs nothing of the permission enum.
PLATFORM_CATALOG_MANAGE = "platform:catalog:manage"


# What a principal may leave out (see `PrincipalSpec`).
OPTIONAL_PARTS = (
    "owns",
    "find_admin",
    "audit_entry",
    "complete_sign_in",
    "active_sessions",
    "audit_log_model",
    "verify_bearer",
    "bearer_tenant",
    "session_model",
    "second_factor_rule",
)


@dataclass(frozen=True)
class PrincipalSpec:
    """One kind of caller of the admin API.

    `name` is the value of the `admin_type` claim. `credential_class` is one
    of `CREDENTIAL_CLASSES`.

    `verify(service, payload, db)` returns `(admin, session)` for a token
    that stands for an active administrator with a live session, and None
    otherwise; `service` is the `UnifiedAuthService` asking. Raising is a
    refusal too (the service treats it as None).

    `resolve_tenant(admin, tenant_id_query)` returns the tenant a request
    acts on, or raises `HTTPException`.

    `find_session(db, session_id)` returns the session row, for logout.

    `platform_wide` is True for a principal that belongs to no tenant and may
    act across them. `feature` is the Enterprise Edition feature the
    principal belongs to, or None for the Community Edition.

    The rest is what a principal with administrator rows of its own answers;
    each is optional, and a principal without one is refused where it is
    asked for (never handed another principal's):

    `owns(admin)`: is this administrator object one of mine?

    `find_admin(db, admin_id)`: my administrator row with that id, or None.

    `audit_entry(db, logger, *, admin, admin_id, tenant_id,
    affected_tenant_id, **columns)`: the audit row of an action of mine, for
    my own trail, or None when it cannot be filed.

    `complete_sign_in(service, admin, challenge, db, ip_address, user_agent)`:
    the answer to a sign-in of mine that a second factor completed (it issues
    the session). `challenge` is the decoded challenge token.

    `active_sessions(db, admin_id)`: the live session rows of one of my
    administrators (each has `id` and `deactivate(reason)`), for ending them
    when its password changes.

    `audit_log_model()`: the model class of my own audit trail, for a
    principal whose trail is not a tenant's (the system administrator's):
    the audit export reads it for a caller that names no tenant.

    `bearer_prefix` and `verify_bearer(db, token, ip_address)`: for a
    principal whose credential is an opaque token rather than a session JWT
    (the service account's `bsa_...`): a bearer token that starts with the
    prefix is verified by this principal alone and never decoded as a JWT.
    `verify_bearer` returns `(admin, session)` or None.
    `bearer_tenant(db, token)` returns the tenant such a token acts for, or
    None: the tenant's suspension, trial end and maintenance mode are asked
    before the token is verified (`TenantMiddleware`), so a principal with
    opaque tokens states it. `audit_channel` is
    the audit channel such a token is (`app/core/audit_attribution.py`):
    required with a bearer prefix, and only with one (a session's channel is
    decided by how it is presented and its kind).

    `session_model()`: the model class of my sessions, for a principal whose
    people may hold a CLI session (`app/core/admin_user/cli_sessions.py`):
    a CLI session is a row of the person's own session table, of kind
    `cli`. A principal without one holds none (automation never does).
    Only a principal of credential class `human_session` may have one, and
    no principal's bearer prefix may overlap a session kind's opaque token
    prefix (`session_kinds.OPAQUE_PREFIXES`).

    `second_factor_rule(db, admin)`: what one of my people has to prove
    beside the password (`app/services/mfa/factors.Rule`). A principal whose
    people sign in states it; automation has no second factor.

    `cli_password_sign_in`: the password sign-in (`client_kind: cli`) may
    issue my people a CLI session. False (the default, so a principal nobody
    decided for gets none): a CLI session of mine comes from the device
    sign-in alone, which the person approves in the Admin Console signed in
    with every factor; the password sign-in answers `403
    device_sign_in_required` (`cli_sessions.refuse_password_cli`). Only a
    principal with a session model may set it.
    """

    name: str
    credential_class: str
    verify: Callable[[Any, Dict[str, Any], Any], Optional[Tuple[Any, Any]]]
    resolve_tenant: Callable[[Any, Optional[str]], str]
    find_session: Callable[[Any, str], Any]
    platform_wide: bool = False
    feature: Optional[str] = None
    owns: Optional[Callable[[Any], bool]] = None
    find_admin: Optional[Callable[[Any, Any], Any]] = None
    audit_entry: Optional[Callable[..., Any]] = None
    complete_sign_in: Optional[Callable[..., Dict[str, Any]]] = None
    active_sessions: Optional[Callable[[Any, Any], List[Any]]] = None
    audit_log_model: Optional[Callable[[], Any]] = None
    bearer_prefix: Optional[str] = None
    verify_bearer: Optional[Callable[..., Any]] = None
    bearer_tenant: Optional[Callable[[Any, str], Optional[str]]] = None
    audit_channel: Optional[str] = None
    session_model: Optional[Callable[[], Any]] = None
    second_factor_rule: Optional[Callable[[Any, Any], Any]] = None
    cli_password_sign_in: bool = False


class PrincipalRegistry:
    """The principals that exist, in the order they were registered."""

    def __init__(self, specs: Iterable[PrincipalSpec] = ()) -> None:
        self._specs: Dict[str, PrincipalSpec] = {}
        self.register(specs)

    def register(self, specs: Iterable[PrincipalSpec]) -> None:
        """Add principals. All of them, or none.

        Refuses a name that is empty, padded or already registered, an
        unknown credential class, a feature that is not an Enterprise Edition
        feature, and a spec without its three functions. A principal
        registered twice, or half described, would be an access decision
        nobody made.
        """
        specs = list(specs)
        seen = set(self._specs)
        for spec in specs:
            if not isinstance(spec.name, str) or not spec.name or spec.name != spec.name.strip():
                raise ValueError(f"principal name is empty or padded: {spec.name!r}")
            if spec.name in seen:
                raise ValueError(f"principal registered twice: {spec.name}")
            if spec.credential_class not in CREDENTIAL_CLASSES:
                raise ValueError(f"principal {spec.name}: unknown credential class {spec.credential_class!r}")
            if spec.feature is not None and spec.feature not in ENTERPRISE_FEATURES:
                raise ValueError(f"principal {spec.name}: unknown feature {spec.feature!r}")
            for part in ("verify", "resolve_tenant", "find_session"):
                if not callable(getattr(spec, part)):
                    raise ValueError(f"principal {spec.name}: {part} is not callable")
            for part in OPTIONAL_PARTS:
                if getattr(spec, part) is not None and not callable(getattr(spec, part)):
                    raise ValueError(f"principal {spec.name}: {part} is not callable")
            if (spec.bearer_prefix is None) != (spec.verify_bearer is None):
                raise ValueError(f"principal {spec.name}: a bearer prefix and its verifier come together")
            if (spec.bearer_prefix is None) != (spec.bearer_tenant is None):
                raise ValueError(f"principal {spec.name}: a bearer prefix and the tenant of its tokens come together")
            if (spec.bearer_prefix is None) != (spec.audit_channel is None):
                raise ValueError(f"principal {spec.name}: a bearer prefix and its audit channel come together")
            if spec.session_model is not None and spec.credential_class != HUMAN_SESSION:
                raise ValueError(f"principal {spec.name}: only a person's principal holds sessions of a kind")
            if spec.cli_password_sign_in is not False and (
                spec.cli_password_sign_in is not True or spec.session_model is None
            ):
                raise ValueError(f"principal {spec.name}: a CLI session by password needs sessions of a kind")
            if spec.bearer_prefix is not None and any(
                spec.bearer_prefix.startswith(reserved) or reserved.startswith(spec.bearer_prefix)
                for reserved in session_kinds.OPAQUE_PREFIXES
            ):
                raise ValueError(f"principal {spec.name}: its bearer prefix overlaps a session kind's token prefix")
            if spec.audit_channel is not None and spec.audit_channel not in audit_attribution.RECORDED_CHANNELS:
                raise ValueError(f"principal {spec.name}: unknown audit channel {spec.audit_channel!r}")
            if spec.bearer_prefix is not None and any(
                other.bearer_prefix and (other.bearer_prefix.startswith(spec.bearer_prefix)
                                         or spec.bearer_prefix.startswith(other.bearer_prefix))
                for other in list(self._specs.values()) + [s for s in specs if s is not spec]
            ):
                raise ValueError(f"principal {spec.name}: its bearer prefix overlaps another principal's")
            seen.add(spec.name)
        for spec in specs:
            self._specs[spec.name] = spec

    def specs(self) -> List[PrincipalSpec]:
        return list(self._specs.values())

    def names(self) -> List[str]:
        return list(self._specs)

    def get(self, admin_type: Any) -> Optional[PrincipalSpec]:
        """The principal registered under `admin_type`, or None.

        Takes the plain string and an `AdminType` member alike. Anything else
        — None, a missing claim, a number, a name with different case or
        padding — is not a registered principal: None, never a default.
        """
        name = getattr(admin_type, "value", admin_type)
        if not isinstance(name, str):
            return None
        return self._specs.get(name)

    def for_bearer(self, token: Any) -> Optional[PrincipalSpec]:
        """The principal whose opaque tokens start like `token`, or None (a
        session JWT, or nothing anyone issued)."""
        if not isinstance(token, str):
            return None
        for spec in self._specs.values():
            if spec.bearer_prefix and token.startswith(spec.bearer_prefix):
                return spec
        return None

    def owner_of(self, admin: Any) -> Optional[PrincipalSpec]:
        """The registered principal whose administrator `admin` is, or None.

        The object decides, not a claim about it: each principal is asked
        whether the row is one of its own. An object no registered principal
        owns — a system administrator's row where none is registered, a
        stand-in, None — has no owner: None, never a default. A principal
        whose `owns` raises does not own it.
        """
        if admin is None:
            return None
        for spec in self._specs.values():
            if spec.owns is None:
                continue
            try:
                if spec.owns(admin) is True:
                    return spec
            except Exception:
                continue
        return None

    def has_platform_wide(self) -> bool:
        """Is a platform-wide principal registered (a multi-tenant installation)?"""
        return any(spec.platform_wide for spec in self._specs.values())

    def is_platform_wide(self, admin_type: Any) -> bool:
        """Is `admin_type` a registered, platform-wide principal?"""
        spec = self.get(admin_type)
        return spec is not None and spec.platform_wide

    def is_platform_admin(self, admin_type: Any, admin: Any) -> bool:
        """May this caller administer what belongs to the installation?

        See the module docstring. An unregistered type never may.
        """
        spec = self.get(admin_type)
        if spec is None or admin is None:
            return False
        if spec.platform_wide:
            return True
        if self.has_platform_wide():
            return False
        has_permission = getattr(admin, "has_permission", None)
        return callable(has_permission) and has_permission(PLATFORM_CATALOG_MANAGE) is True

    def __len__(self) -> int:
        return len(self._specs)


TENANT_ADMIN = PrincipalSpec(
    name=tenant_principal.NAME,
    credential_class=HUMAN_SESSION,
    verify=tenant_principal.verify,
    resolve_tenant=tenant_principal.resolve_tenant,
    find_session=tenant_principal.find_session,
    owns=tenant_principal.owns,
    find_admin=tenant_principal.find_admin,
    audit_entry=tenant_principal.audit_entry,
    complete_sign_in=tenant_principal.complete_sign_in,
    active_sessions=tenant_principal.active_sessions,
    session_model=tenant_principal.session_model,
    second_factor_rule=tenant_principal.second_factor_rule,
    cli_password_sign_in=True,
)

SERVICE_ACCOUNT = PrincipalSpec(
    name=service_account_principal.NAME,
    credential_class=AUTOMATION,
    verify=service_account_principal.verify,
    resolve_tenant=service_account_principal.resolve_tenant,
    find_session=service_account_principal.find_session,
    owns=service_account_principal.owns,
    audit_entry=service_account_principal.audit_entry,
    bearer_prefix="bsa_",
    verify_bearer=service_account_principal.verify_bearer,
    bearer_tenant=service_account_principal.bearer_tenant,
    audit_channel=audit_attribution.Channel.SERVICE_ACCOUNT.value,
)

# A partner posting findings with an integration credential. It acts on the
# tenant of its credential and authenticates only at the findings ingest
# (`app/services/integrations/principal.py`): no session JWT stands for it,
# and an admin route refuses its secrets (the `brutor_int_` prefix is held
# here so that no other principal can claim it).
INTEGRATION = PrincipalSpec(
    name=integration_principal.NAME,
    credential_class=AUTOMATION,
    verify=integration_principal.verify,
    resolve_tenant=integration_principal.resolve_tenant,
    find_session=integration_principal.find_session,
    owns=integration_principal.owns,
    audit_entry=integration_principal.audit_entry,
    bearer_prefix=integration_principal.SECRET_PREFIX,
    verify_bearer=integration_principal.verify_bearer,
    bearer_tenant=integration_principal.bearer_tenant,
    audit_channel=audit_attribution.Channel.API_TOKEN.value,
)

BUILTIN_PRINCIPALS: Tuple[PrincipalSpec, ...] = (TENANT_ADMIN, SERVICE_ACCOUNT, INTEGRATION)

# The registry the application reads. Extensions add to it before the
# application serves.
PRINCIPALS = PrincipalRegistry(BUILTIN_PRINCIPALS)
