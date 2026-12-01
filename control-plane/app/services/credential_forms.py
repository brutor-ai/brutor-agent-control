# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Credential forms: how a credential level is presented

A credential level (`key`, `bound_key`, `workload`, `workload_pop`) is what
the core records for a call; a **form** is what the caller actually
presents to reach it: an API key, a network-bound API key, a workload token
of an identity provider, a Brutor token from the token exchange, and with
proof of possession a DPoP-bound Brutor token, an X.509-SVID over mutual TLS
and a bearer token on a verified mutual-TLS connection. Nothing else in this
plane names a form: the lifecycle gate and the production findings ask this
registry.

Each form says three things:

* the **level** it yields and the credential kind the core records for it;
* whether the installation **offers** it to a tenant now (`offer`: None, or
  the code of why not): a form whose server side is not running, or not
  configured, cannot be presented by anybody. Whether the gateway runs a
  mutual-TLS listener, or believes a forwarded client certificate, is the
  gateway's own configuration: the certificate forms ask it
  (`core_identity_client.pop_capabilities`), and a gateway that cannot be
  asked offers none of them;
* whether an **agent identity** is configured to present it
  (`presentable`: the codes of why not, empty when it is): its identity
  provider, the provider's workload kind and trust bundle, its subject, its
  pinned claims, its credential binding, its live API keys, under the
  identity policy the agent's calls are judged by.

`form_verdict` judges one form for one agent: the form's own codes, then
`issuer_not_allowed` (the policy's allowed issuers judge the form and do not
list the agent's provider), then `form_not_offered`. Every code is one of
`AGENT_REASONS`, and every code of `offer` one of `NOT_OFFERED_REASONS`: the
console's words are keyed by these lists, and the lifecycle gate and the
credential forms route answer with the same verdicts.

`register` adds a form, `unregister` removes one; the registry is keyed by
the form's id, and a second registration of an id replaces the first.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from app.constants.identity import CREDENTIAL_LEVELS

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# The codes
# ---------------------------------------------------------------------------

#: Why an agent cannot present a form.
NO_API_KEY = "no_api_key"
NO_NETWORK_BOUND_KEY = "no_network_bound_key"
NO_WORKLOAD_ISSUER = "no_workload_issuer"
EXCHANGE_ONLY_ISSUER = "exchange_only_issuer"
NO_AUDIENCES = "no_audiences"
ISSUER_NOT_SPIFFE = "issuer_not_spiffe"
NO_TRUST_BUNDLE_SOURCE = "no_trust_bundle_source"
TRUST_BUNDLE_DISTRUSTED = "trust_bundle_distrusted"
SUBJECT_NOT_SPIFFE_ID = "subject_not_spiffe_id"
REQUIRED_CLAIMS_PRESENT = "required_claims_present"
BINDING_EXCLUDES_FORM = "binding_excludes_form"
ISSUER_NOT_ALLOWED = "issuer_not_allowed"
FORM_NOT_OFFERED = "form_not_offered"
#: The form's own check failed: not knowing is not presentable.
CHECK_FAILED = "check_failed"
#: The one list of agent reason codes, in the order a verdict lists them.
AGENT_REASONS: Tuple[str, ...] = (
    NO_API_KEY,
    NO_NETWORK_BOUND_KEY,
    NO_WORKLOAD_ISSUER,
    EXCHANGE_ONLY_ISSUER,
    NO_AUDIENCES,
    ISSUER_NOT_SPIFFE,
    NO_TRUST_BUNDLE_SOURCE,
    TRUST_BUNDLE_DISTRUSTED,
    SUBJECT_NOT_SPIFFE_ID,
    REQUIRED_CLAIMS_PRESENT,
    BINDING_EXCLUDES_FORM,
    ISSUER_NOT_ALLOWED,
    FORM_NOT_OFFERED,
    CHECK_FAILED,
)

#: Why the installation does not offer a form to the tenant.
TOKEN_EXCHANGE_NOT_SIGNING = "token_exchange_not_signing"
DPOP_UNAVAILABLE = "dpop_unavailable"
NO_CERTIFICATE_LISTENER = "no_certificate_listener"
FORWARDED_SELF_TEST = "forwarded_self_test"
CORE_UNREACHABLE = "core_unreachable"
OFFER_CHECK_FAILED = "offer_check_failed"
NOT_OFFERED_REASONS: Tuple[str, ...] = (
    TOKEN_EXCHANGE_NOT_SIGNING,
    DPOP_UNAVAILABLE,
    NO_CERTIFICATE_LISTENER,
    FORWARDED_SELF_TEST,
    CORE_UNREACHABLE,
    OFFER_CHECK_FAILED,
)

# ---------------------------------------------------------------------------
# What a form is judged against
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Installation:
    """The installation as one tenant sees it: what `offer` reads."""

    db: Any
    tenant_id: str


@dataclass(frozen=True)
class AgentCredentials:
    """An agent identity and what it can authenticate with: its identity
    provider (None when it names none, or the row is gone), how many trust
    bundle sources that provider has, and its API keys that can still
    authenticate (not revoked, not expired; a disabled key can be
    re-enabled, so it counts)."""

    agent: Any
    idp: Any
    keys: Tuple[Any, ...]
    trust_bundle_sources: int = 0


@dataclass(frozen=True)
class Floor:
    """The identity policy an agent's calls are judged by, as the gate
    resolves it for the stage the system is moving to."""

    effective: Mapping[str, Any]
    lowered: bool
    min_prefix: Mapping[str, int]
    now: datetime


@dataclass(frozen=True)
class CredentialForm:
    """One way to present a credential level."""

    #: Stable id, named in refusals and findings (`workload_token`, …).
    id: str
    #: The level the core records for a call made with it.
    level: str
    #: The `credential_kind` the core records for it.
    credential_kind: str
    #: What an administrator reads.
    label: str
    #: Why the installation does not offer it to the tenant now (a code of
    #: `NOT_OFFERED_REASONS`), or None when it does.
    offer: Callable[[Installation], Optional[str]]
    #: Why the agent is not configured to present it under the floor (codes
    #: of `AGENT_REASONS`), empty when it is. The issuer rule and the offer
    #: are added by `form_verdict`, not here.
    presentable: Callable[[AgentCredentials, Floor], Sequence[str]]
    #: Whether the policy's `allowed_issuers` judges it (the agent's
    #: identity provider must then be listed).
    judged_by_issuer: bool = False

    def __post_init__(self) -> None:
        if self.level not in CREDENTIAL_LEVELS:
            raise ValueError(f"credential form {self.id!r}: level {self.level!r} is not one of {CREDENTIAL_LEVELS}")


_lock = threading.Lock()
_REGISTRY: Dict[str, CredentialForm] = {}


def register(form: CredentialForm) -> None:
    """Add `form` (replacing a form of the same id)."""
    with _lock:
        _REGISTRY[form.id] = form


def unregister(form_id: str) -> Optional[CredentialForm]:
    """Remove the form `form_id`; returns it, or None when none was
    registered."""
    with _lock:
        return _REGISTRY.pop(form_id, None)


def registered() -> Tuple[CredentialForm, ...]:
    """Every registered form, weakest level first, then by id."""
    with _lock:
        forms = list(_REGISTRY.values())
    return tuple(sorted(forms, key=lambda f: (CREDENTIAL_LEVELS.index(f.level), f.id)))


def level_rank(level: str) -> int:
    return CREDENTIAL_LEVELS.index(level)


def not_offered_reason(form: CredentialForm, installation: Installation) -> Optional[str]:
    """Why the installation does not offer `form` now, or None. A check that
    fails is `offer_check_failed`: a gate that cannot tell must not assume."""
    try:
        return form.offer(installation)
    except Exception:  # noqa: BLE001 — not knowing is not offering
        logger.exception("credential form %s: offer() failed", form.id)
        return OFFER_CHECK_FAILED


def offers(installation: Installation) -> List[Tuple[CredentialForm, Optional[str]]]:
    """Every registered form with why it is not offered (None: offered)."""
    return [(form, not_offered_reason(form, installation)) for form in registered()]


def offered_forms(installation: Installation) -> Tuple[CredentialForm, ...]:
    """The registered forms the installation offers the tenant now."""
    return tuple(form for form, reason in offers(installation) if reason is None)


def forms_meeting(forms: Sequence[CredentialForm], required: str) -> List[CredentialForm]:
    """The forms of `forms` whose level is at least `required`."""
    return [f for f in forms if level_rank(f.level) >= level_rank(required)]


def issuer_allowed(credentials: AgentCredentials, floor: Floor) -> bool:
    allowed = floor.effective.get("allowed_issuers")
    if allowed is None:
        return True
    return credentials.agent.idp_server_id is not None and credentials.agent.idp_server_id in allowed


def _configuration_reasons(form: CredentialForm, credentials: AgentCredentials, floor: Floor) -> List[str]:
    try:
        return list(dict.fromkeys(form.presentable(credentials, floor)))
    except Exception:  # noqa: BLE001 — not knowing is not presentable
        logger.exception("credential form %s: presentable() failed", form.id)
        return [CHECK_FAILED]


@dataclass(frozen=True)
class FormVerdict:
    """Whether an agent can present one form, and every reason it cannot."""

    form: str
    presentable: bool
    reasons: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {"form": self.form, "presentable": self.presentable, "reasons": list(self.reasons)}


def form_verdict(
    credentials: AgentCredentials, floor: Floor, form: CredentialForm, *, offered: bool
) -> FormVerdict:
    """`form` judged for the agent: its configuration, the policy's allowed
    issuers, the installation's offer; every reason that applies, in the
    order of `AGENT_REASONS`."""
    reasons = _configuration_reasons(form, credentials, floor)
    if form.judged_by_issuer and not issuer_allowed(credentials, floor):
        reasons.append(ISSUER_NOT_ALLOWED)
    if not offered:
        reasons.append(FORM_NOT_OFFERED)
    ordered = tuple(sorted(dict.fromkeys(reasons), key=_reason_rank))
    return FormVerdict(form=form.id, presentable=not ordered, reasons=ordered)


def _reason_rank(reason: str) -> int:
    return AGENT_REASONS.index(reason) if reason in AGENT_REASONS else len(AGENT_REASONS)


def presentable_forms(
    credentials: AgentCredentials, floor: Floor, forms: Sequence[CredentialForm]
) -> Tuple[List[CredentialForm], List[CredentialForm]]:
    """`(presentable, refused_by_issuer)`: the forms of `forms` the agent is
    configured for, and of those the ones the policy's allowed issuers
    refuse."""
    able: List[CredentialForm] = []
    refused: List[CredentialForm] = []
    for form in forms:
        if _configuration_reasons(form, credentials, floor):
            continue
        if form.judged_by_issuer and not issuer_allowed(credentials, floor):
            refused.append(form)
        else:
            able.append(form)
    return able, refused


# ---------------------------------------------------------------------------
# What the installation offers
# ---------------------------------------------------------------------------


def _always(_installation: Installation) -> Optional[str]:
    return None


def _token_exchange_signs(installation: Installation) -> Optional[str]:
    """The token exchange issues Brutor tokens to the tenant only while the
    tenant has an active signing key."""
    from app.database.models.brutor_token_key import KEY_STATUS_ACTIVE, BrutorTokenKey

    signs = (
        installation.db.query(BrutorTokenKey.id)
        .filter(BrutorTokenKey.tenant_id == installation.tenant_id, BrutorTokenKey.status == KEY_STATUS_ACTIVE)
        .first()
        is not None
    )
    return None if signs else TOKEN_EXCHANGE_NOT_SIGNING


def _capabilities(installation: Installation) -> Optional[Mapping[str, Any]]:
    """The gateway's proof-of-possession capabilities for the tenant, or None
    when it cannot be asked (`core_identity_client.pop_capabilities`)."""
    from app.services import core_identity_client

    try:
        return core_identity_client.pop_capabilities(installation.tenant_id)
    except core_identity_client.CoreUnavailable:
        return None


def _dpop_offered(installation: Installation) -> Optional[str]:
    """A DPoP-bound Brutor token: offered while the token exchange signs for
    the tenant. A gateway that answers and says it cannot check DPoP
    proofs for the tenant (it cannot derive the tenant's nonce key) does not
    offer it; one that cannot be asked is not taken to say so."""
    reason = _token_exchange_signs(installation)
    if reason is not None:
        return reason
    capabilities = _capabilities(installation)
    if capabilities is not None and capabilities.get("dpop") is False:
        return DPOP_UNAVAILABLE
    return None


def _certificate_forms_offered(installation: Installation) -> Optional[str]:
    """The certificate forms: offered while the gateway runs its mutual-TLS
    listener, or believes forwarded client certificates from a proxy whose
    self-test passed. A gateway that cannot be asked offers none."""
    capabilities = _capabilities(installation)
    if capabilities is None:
        return CORE_UNREACHABLE
    if capabilities.get("certificate_forms_available") is True:
        return None
    if capabilities.get("forwarded_client_cert") not in (None, "off") and capabilities.get("forwarded_self_test") != "passed":
        return FORWARDED_SELF_TEST
    return NO_CERTIFICATE_LISTENER


def _certificate_and_exchange(installation: Installation) -> Optional[str]:
    return _certificate_forms_offered(installation) or _token_exchange_signs(installation)


# ---------------------------------------------------------------------------
# What an agent is configured for
# ---------------------------------------------------------------------------


def _aware(value: Any) -> Any:
    if value is not None and getattr(value, "tzinfo", None) is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _admitted_keys(credentials: AgentCredentials, floor: Floor) -> List[Any]:
    """The agent's live keys the policy admits at all: a personal key only
    where the policy allows personal keys."""
    allow_user = bool(floor.effective.get("allow_user_keys"))
    return [k for k in credentials.keys if allow_user or getattr(k, "scope", None) != "user"]


def _api_key(credentials: AgentCredentials, floor: Floor) -> List[str]:
    return [] if _admitted_keys(credentials, floor) else [NO_API_KEY]


def _network_bound_key(credentials: AgentCredentials, floor: Floor) -> List[str]:
    from app.services import identity_policy as ip

    bound = any(
        ip.reachable_level(
            allowed_cidrs=k.allowed_cidrs,
            expires_at=k.expires_at,
            effective=floor.effective,
            lowered=floor.lowered,
            min_prefix=floor.min_prefix,
            now=floor.now,
        )
        == ip.EXCEPTION_LEVEL
        for k in _admitted_keys(credentials, floor)
    )
    return [] if bound else [NO_NETWORK_BOUND_KEY]


def _workload_issuer(credentials: AgentCredentials) -> Any:
    """The agent's identity provider when it is an enabled workload issuer
    and the agent names its subject; else None."""
    idp = credentials.idp
    if idp is None or not credentials.agent.idp_subject:
        return None
    if not idp.enabled or idp.workload_kind is None:
        return None
    return idp


def _binding(credentials: AgentCredentials) -> str:
    return getattr(credentials.agent, "credential_binding", None) or "any"


def _binding_admits(credentials: AgentCredentials, admitted: Sequence[str]) -> List[str]:
    return [] if _binding(credentials) in admitted else [BINDING_EXCLUDES_FORM]


def _distrusted(idp: Any) -> bool:
    return getattr(idp, "trust_bundle_distrusted_at", None) is not None


def _token_key_source(credentials: AgentCredentials, idp: Any) -> List[str]:
    """Where a workload token of `idp` is verified: its JWKS URI, or, for a
    SPIFFE issuer with trust bundle sources, the JWT authorities of its
    bundles (which a distrust stops)."""
    from app.services.workload_presets import SPIFFE

    if idp.workload_kind != SPIFFE or idp.jwks_uri:
        return []
    if credentials.trust_bundle_sources < 1:
        return [NO_TRUST_BUNDLE_SOURCE]
    return [TRUST_BUNDLE_DISTRUSTED] if _distrusted(idp) else []


def _verifies_oidc_tokens(credentials: AgentCredentials, idp: Any) -> List[str]:
    """An OIDC workload issuer the core verifies tokens of: it accepts at
    least one audience (an issuer with none authenticates no workload), and
    its tokens have a key to verify against."""
    from app.services.workload_presets import OIDC_PROTOCOL

    if (idp.protocol or OIDC_PROTOCOL) != OIDC_PROTOCOL or not idp.workload_audiences:
        return [NO_AUDIENCES]
    return _token_key_source(credentials, idp)


def _workload_token_issuer(credentials: AgentCredentials) -> List[str]:
    """A workload token straight to a governed route: an OIDC workload
    issuer whose tokens are not reserved for the token exchange."""
    from app.services.workload_presets import EXCHANGE_ONLY_KINDS

    idp = _workload_issuer(credentials)
    if idp is None:
        return [NO_WORKLOAD_ISSUER]
    if idp.workload_kind in EXCHANGE_ONLY_KINDS:
        return [EXCHANGE_ONLY_ISSUER]
    return _verifies_oidc_tokens(credentials, idp)


def _brutor_token_issuer(credentials: AgentCredentials) -> List[str]:
    """A Brutor token, exchanged for a workload credential: any workload
    issuer (an AWS IAM one by its signed request)."""
    from app.services.workload_presets import AWS_IAM, AWS_IAM_PROTOCOL

    idp = _workload_issuer(credentials)
    if idp is None:
        return [NO_WORKLOAD_ISSUER]
    if idp.workload_kind == AWS_IAM:
        return [] if idp.protocol == AWS_IAM_PROTOCOL else [NO_WORKLOAD_ISSUER]
    return _verifies_oidc_tokens(credentials, idp)


def _x509_issuer(credentials: AgentCredentials) -> List[str]:
    """An X.509-SVID of the agent: a SPIFFE workload issuer with at least one
    trust bundle source, not distrusted; the agent's subject a SPIFFE ID of
    its trust domain with a path; no pinned claims (a certificate carries
    none)."""
    from app.services import spiffe_id
    from app.services.workload_presets import SPIFFE

    idp = _workload_issuer(credentials)
    if idp is None:
        return [NO_WORKLOAD_ISSUER]
    if idp.workload_kind != SPIFFE:
        return [ISSUER_NOT_SPIFFE]
    reasons: List[str] = []
    if credentials.trust_bundle_sources < 1:
        reasons.append(NO_TRUST_BUNDLE_SOURCE)
    elif _distrusted(idp):
        reasons.append(TRUST_BUNDLE_DISTRUSTED)
    if spiffe_id.subject_verdict(credentials.agent.idp_subject, idp.spiffe_trust_domain or "") != spiffe_id.OK:
        reasons.append(SUBJECT_NOT_SPIFFE_ID)
    if credentials.agent.required_claims:
        reasons.append(REQUIRED_CLAIMS_PRESENT)
    return reasons


#: The credential bindings that admit each form.
BEARER_BINDINGS = ("any", "token")
DPOP_BINDINGS = ("any", "token", "pop")
CERTIFICATE_BINDINGS = ("any", "mtls", "pop")
BEARER_ON_MTLS_BINDINGS = ("any", "token", "mtls", "pop")


def _workload_token(credentials: AgentCredentials, _floor: Floor) -> List[str]:
    return _workload_token_issuer(credentials) + _binding_admits(credentials, BEARER_BINDINGS)


def _brutor_token(credentials: AgentCredentials, _floor: Floor) -> List[str]:
    return _brutor_token_issuer(credentials) + _binding_admits(credentials, BEARER_BINDINGS)


def _dpop_brutor_token(credentials: AgentCredentials, _floor: Floor) -> List[str]:
    return _brutor_token_issuer(credentials) + _binding_admits(credentials, DPOP_BINDINGS)


def _x509_svid(credentials: AgentCredentials, _floor: Floor) -> List[str]:
    return _x509_issuer(credentials) + _binding_admits(credentials, CERTIFICATE_BINDINGS)


def _workload_token_on_mtls(credentials: AgentCredentials, _floor: Floor) -> List[str]:
    return (
        _x509_issuer(credentials)
        + _workload_token_issuer(credentials)
        + _binding_admits(credentials, BEARER_ON_MTLS_BINDINGS)
    )


def _brutor_token_on_mtls(credentials: AgentCredentials, _floor: Floor) -> List[str]:
    return (
        _x509_issuer(credentials)
        + _brutor_token_issuer(credentials)
        + _binding_admits(credentials, BEARER_ON_MTLS_BINDINGS)
    )


# ---------------------------------------------------------------------------
# The forms of this release
# ---------------------------------------------------------------------------

API_KEY = CredentialForm(
    id="api_key",
    level="key",
    credential_kind="api_key",
    label="API key",
    offer=_always,
    presentable=_api_key,
)
NETWORK_BOUND_KEY = CredentialForm(
    id="network_bound_key",
    level="bound_key",
    credential_kind="api_key",
    label="network-bound API key with an expiry",
    offer=_always,
    presentable=_network_bound_key,
)
WORKLOAD_TOKEN = CredentialForm(
    id="workload_token",
    level="workload",
    credential_kind="workload_token",
    label="workload token (bearer)",
    offer=_always,
    presentable=_workload_token,
    judged_by_issuer=True,
)
BRUTOR_TOKEN = CredentialForm(
    id="brutor_token",
    level="workload",
    credential_kind="brutor_token",
    label="Brutor token from the token exchange (bearer)",
    offer=_token_exchange_signs,
    presentable=_brutor_token,
    judged_by_issuer=True,
)
DPOP_BRUTOR_TOKEN = CredentialForm(
    id="dpop_brutor_token",
    level="workload_pop",
    credential_kind="brutor_token",
    label="DPoP-bound Brutor token",
    offer=_dpop_offered,
    presentable=_dpop_brutor_token,
    judged_by_issuer=True,
)
X509_SVID = CredentialForm(
    id="x509_svid",
    level="workload_pop",
    credential_kind="x509_svid",
    label="X.509-SVID over mutual TLS",
    offer=_certificate_forms_offered,
    presentable=_x509_svid,
    judged_by_issuer=True,
)
WORKLOAD_TOKEN_ON_MTLS = CredentialForm(
    id="workload_token_on_mtls",
    level="workload_pop",
    credential_kind="workload_token",
    label="workload token on a verified mutual-TLS connection",
    offer=_certificate_forms_offered,
    presentable=_workload_token_on_mtls,
    judged_by_issuer=True,
)
BRUTOR_TOKEN_ON_MTLS = CredentialForm(
    id="brutor_token_on_mtls",
    level="workload_pop",
    credential_kind="brutor_token",
    label="Brutor token on a verified mutual-TLS connection",
    offer=_certificate_and_exchange,
    presentable=_brutor_token_on_mtls,
    judged_by_issuer=True,
)

#: The forms this release ships, registered at import.
BUILTIN_FORMS: Tuple[CredentialForm, ...] = (
    API_KEY,
    NETWORK_BOUND_KEY,
    WORKLOAD_TOKEN,
    BRUTOR_TOKEN,
    DPOP_BRUTOR_TOKEN,
    X509_SVID,
    WORKLOAD_TOKEN_ON_MTLS,
    BRUTOR_TOKEN_ON_MTLS,
)

for _form in BUILTIN_FORMS:
    register(_form)


def form_view(form: CredentialForm) -> Dict[str, Any]:
    """A form as refusals and findings name it."""
    return {"form": form.id, "level": form.level, "credential_kind": form.credential_kind, "label": form.label}


def offer_view(form: CredentialForm, reason: Optional[str]) -> Dict[str, Any]:
    """A form with whether the installation offers it, and why not."""
    return {**form_view(form), "offered": reason is None, "not_offered_reason": reason}


__all__ = [
    "AGENT_REASONS",
    "API_KEY",
    "AgentCredentials",
    "BRUTOR_TOKEN",
    "BRUTOR_TOKEN_ON_MTLS",
    "BUILTIN_FORMS",
    "CredentialForm",
    "DPOP_BRUTOR_TOKEN",
    "Floor",
    "FormVerdict",
    "Installation",
    "NETWORK_BOUND_KEY",
    "NOT_OFFERED_REASONS",
    "WORKLOAD_TOKEN",
    "WORKLOAD_TOKEN_ON_MTLS",
    "X509_SVID",
    "form_verdict",
    "form_view",
    "forms_meeting",
    "issuer_allowed",
    "not_offered_reason",
    "offer_view",
    "offered_forms",
    "offers",
    "presentable_forms",
    "register",
    "registered",
    "unregister",
]
