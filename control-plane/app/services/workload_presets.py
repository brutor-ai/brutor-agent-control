# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Workload issuer presets: what an identity provider of each kind must look
like, and what an agent identity it vouches for must name.

An identity provider's `workload_kind` says which workloads it issues tokens
for. NULL means it is not a workload issuer: the core authenticates no agent
with it, whatever its `workload_audiences`. The kinds:

    spiffe          SPIFFE (SPIRE): the subject is a SPIFFE ID of the issuer's trust domain
    kubernetes      Kubernetes service account tokens: system:serviceaccount:<ns>:<sa>
    github_actions  GitHub Actions OIDC: the identity pins the repository and the environment
    gcp             Google Cloud service accounts: the subject is the account's unique ID
    entra           Microsoft Entra managed identities: the identity pins the tenant (tid);
                    accepted only by the token exchange
    aws_iam         AWS IAM roles, by a signed sts:GetCallerIdentity request; accepted only
                    by the token exchange
    generic_oidc    any other OIDC issuer

`check_idp` checks an identity provider as a save leaves it and raises
`PresetInvalid` (422 `idp_preset_invalid`). `check_required_claims` checks
an agent identity's `required_claims` (422 `required_claims_invalid`).
`check_agent` checks an agent identity against its issuer's kind and raises
`AgentInvalidForPreset` (422 `agent_subject_invalid_for_preset` or
`required_claims_missing_for_preset`). `orphaned_agents` names the agent
identities a change of an identity provider would leave failing those
rules (409 `idp_change_orphans_agents`).

The rows are read as mappings of column name to value, so a create, an
update (the stored row with the update applied) and a stored row are
checked by the same code.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from app.core.refusal import Refusal
from app.services import spiffe_id

SPIFFE = "spiffe"
KUBERNETES = "kubernetes"
GITHUB_ACTIONS = "github_actions"
GCP = "gcp"
ENTRA = "entra"
AWS_IAM = "aws_iam"
GENERIC_OIDC = "generic_oidc"

#: Mirrors the CHECK `ck_idp_servers_workload_kind`.
WORKLOAD_KINDS = (SPIFFE, KUBERNETES, GITHUB_ACTIONS, GCP, ENTRA, AWS_IAM, GENERIC_OIDC)
#: Kinds whose tokens authenticate only at the token exchange.
EXCHANGE_ONLY_KINDS = frozenset({ENTRA, AWS_IAM})

#: The identity protocol of an AWS IAM issuer (`idp_servers.protocol`).
AWS_IAM_PROTOCOL = "aws_iam"
OIDC_PROTOCOL = "oidc"
#: The issuer column of an AWS IAM row: synthetic, so that it is never empty
#: and two rows of one server id are one issuer.
AWS_IAM_ISSUER_PREFIX = "urn:brutor:aws-iam:"

GLOBAL_LIFETIME_CEILING_S = 3600
ENTRA_LIFETIME_CEILING_S = 86400
MIN_LIFETIME_S = 60

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
GCP_ISSUER = "https://accounts.google.com"

_TRUST_DOMAIN = re.compile(r"[a-z0-9._-]{1,255}")
_AWS_SERVER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{2,254}")
_GITHUB_ENTERPRISE_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ENTRA_ISSUERS = (
    re.compile(rf"https://login\.microsoftonline\.com/({_GUID})/v2\.0"),
    re.compile(rf"https://sts\.windows\.net/({_GUID})/"),
)
_DNS_LABEL = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?"
_K8S_NAMESPACE = re.compile(_DNS_LABEL)
_K8S_SERVICE_ACCOUNT = re.compile(rf"{_DNS_LABEL}(\.{_DNS_LABEL})*")
_GCP_SUBJECT = re.compile(r"[0-9]{1,32}")
# An IAM role name ([\w+=,.@-], 1 to 64), no path: an assumed-role ARN
# carries none, so the subject the exchange derives never has one.
#: A role ARN without a path, in every partition the gateway's STS check
#: accepts (aws, aws-us-gov, aws-cn). The Admin Console holds the same rule
#: (tests/fixtures/aws_role_arn_cases.json).
_AWS_ROLE_ARN = re.compile(r"arn:(?:aws|aws-us-gov|aws-cn):iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]{1,64}")

# required_claims: the claims every JWT has and that the verifier checks
# itself, which an identity cannot pin.
RESERVED_CLAIMS = frozenset({"iss", "aud", "exp", "iat", "nbf", "jti"})
MAX_REQUIRED_CLAIMS = 20
MAX_CLAIM_NAME = 128
MAX_CLAIM_STRING = 1024
#: The integers a pinned claim may hold: those the gateway reads as JSON
#: integers (a 64-bit signed or unsigned one), never a float.
MIN_CLAIM_INTEGER = -(2**63)
MAX_CLAIM_INTEGER = 2**64 - 1

#: The published schema of a set of pinned claims: a map keyed by claim
#: names, as the issuer names them, of string, integer or boolean values.
#: A JSON Schema `integer` also takes 1.0; the CLI and the Control Plane
#: refuse it (`x-brutor-exact-integer`): the gateway compares a pinned value
#: with the token's by JSON type, and a token's 1 never equals a pinned 1.0.
REQUIRED_CLAIMS_DESCRIPTION = (
    f"The claims a workload token must carry, exactly: 1 to {MAX_REQUIRED_CLAIMS}, keyed by the claim's name as "
    f"the issuer writes it (1 to {MAX_CLAIM_NAME} characters; iss, aud, exp, iat, nbf and jti cannot be pinned), "
    f"each a string (at most {MAX_CLAIM_STRING} characters), an integer or a boolean, compared with the token's "
    "value and type. A number with a decimal point or an exponent (1.0, 1e3) is refused: write the integer (1)"
)
REQUIRED_CLAIMS_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "description": REQUIRED_CLAIMS_DESCRIPTION,
    "minProperties": 1,
    "maxProperties": MAX_REQUIRED_CLAIMS,
    "propertyNames": {"minLength": 1, "maxLength": MAX_CLAIM_NAME, "not": {"enum": sorted(RESERVED_CLAIMS)}},
    "additionalProperties": {"anyOf": [
        {"type": "string", "maxLength": MAX_CLAIM_STRING},
        {"type": "integer", "minimum": MIN_CLAIM_INTEGER, "maximum": MAX_CLAIM_INTEGER,
         "x-brutor-exact-integer": True},
        {"type": "boolean"},
    ]},
}

#: At most this many agent identities are named in a 409.
MAX_ORPHANS_NAMED = 50


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


class PresetInvalid(ValueError):
    """An identity provider does not fit its preset: 422 `idp_preset_invalid`."""

    code = "idp_preset_invalid"

    def __init__(self, field: str, problem: str) -> None:
        super().__init__(f"{field}: {problem}")
        self.field = field
        self.problem = problem

    def refusal(self) -> Refusal:
        return Refusal(
            422,
            self.code,
            f"The identity provider does not fit its workload issuer preset: {self.field}: {self.problem}",
            field=self.field,
            problem=self.problem,
        )


class RequiredClaimsInvalid(ValueError):
    """`required_claims` is not a valid claim set: 422 `required_claims_invalid`."""

    code = "required_claims_invalid"

    def __init__(self, problems: List[Dict[str, Optional[str]]]) -> None:
        super().__init__("; ".join(f"{p['member']}: {p['problem']}" for p in problems))
        self.problems = problems

    def refusal(self) -> Refusal:
        return Refusal(422, self.code, f"required_claims is not valid: {self}", problems=self.problems)


class AgentInvalidForPreset(ValueError):
    """An agent identity does not fit its issuer's preset (422)."""

    SUBJECT = "agent_subject_invalid_for_preset"
    CLAIMS = "required_claims_missing_for_preset"

    def __init__(self, code: str, workload_kind: str, problem: str, missing: Optional[List[str]] = None) -> None:
        super().__init__(problem)
        self.code = code
        self.workload_kind = workload_kind
        self.problem = problem
        self.missing = missing

    def refusal(self) -> Refusal:
        what = "subject" if self.code == self.SUBJECT else "required claims"
        context: Dict[str, Any] = {"workload_kind": self.workload_kind, "problem": self.problem}
        if self.missing is not None:
            context["missing"] = self.missing
        return Refusal(
            422,
            self.code,
            (
                f"The agent identity's {what} does not fit its identity provider "
                f"(workload issuer preset {self.workload_kind}): {self.problem}"
            ),
            **context,
        )


# ---------------------------------------------------------------------------
# Identity providers
# ---------------------------------------------------------------------------


def aws_iam_issuer(server_id: str) -> str:
    return f"{AWS_IAM_ISSUER_PREFIX}{server_id}"


def _is_https_url(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    parts = urlsplit(value)
    return parts.scheme == "https" and bool(parts.hostname)


def _github_issuer_ok(issuer: Any) -> bool:
    if not isinstance(issuer, str):
        return False
    if issuer == GITHUB_ISSUER:
        return True
    if issuer.startswith(GITHUB_ISSUER + "/"):
        return bool(_GITHUB_ENTERPRISE_SLUG.fullmatch(issuer[len(GITHUB_ISSUER) + 1:]))
    # GitHub Enterprise Server: https://<host>/_services/token
    parts = urlsplit(issuer)
    return (
        parts.scheme == "https"
        and bool(parts.hostname)
        and parts.path == "/_services/token"
        and not parts.query
        and not parts.fragment
        and parts.username is None
    )


def entra_tenant_of(issuer: Any) -> Optional[str]:
    """The Entra tenant GUID an Entra issuer names, or None."""
    if not isinstance(issuer, str):
        return None
    for pattern in _ENTRA_ISSUERS:
        match = pattern.fullmatch(issuer)
        if match:
            return match.group(1)
    return None


def _issuer_problem(kind: str, issuer: Any) -> Optional[str]:
    if kind in (SPIFFE, KUBERNETES, GENERIC_OIDC):
        return None if _is_https_url(issuer) else "must be an https URL"
    if kind == GITHUB_ACTIONS:
        if _github_issuer_ok(issuer):
            return None
        return (
            f"must be {GITHUB_ISSUER}, that URL followed by /<enterprise slug>, "
            "or https://<host>/_services/token (GitHub Enterprise Server)"
        )
    if kind == GCP:
        return None if issuer == GCP_ISSUER else f"must be {GCP_ISSUER}"
    if kind == ENTRA:
        if entra_tenant_of(issuer) is not None:
            return None
        return (
            "must be https://login.microsoftonline.com/<tenant GUID>/v2.0 or "
            "https://sts.windows.net/<tenant GUID>/ (the GUID in lower case)"
        )
    return None


def check_idp(row: Mapping[str, Any]) -> None:
    """Refuse (`PresetInvalid`) an identity provider that does not fit its
    workload kind. `row` holds the columns as the save leaves them."""
    kind = row.get("workload_kind")
    protocol = row.get("protocol") or OIDC_PROTOCOL
    lifetime = row.get("max_token_lifetime_s")
    audiences = row.get("workload_audiences") or []

    if kind is not None and kind not in WORKLOAD_KINDS:
        raise PresetInvalid("workload_kind", f"must be one of {list(WORKLOAD_KINDS)} or null")
    if (kind == AWS_IAM) != (protocol == AWS_IAM_PROTOCOL):
        raise PresetInvalid(
            "protocol", "an AWS IAM issuer has protocol 'aws_iam' and workload_kind 'aws_iam', both or neither"
        )
    if kind != SPIFFE and row.get("spiffe_trust_domain") is not None:
        raise PresetInvalid("spiffe_trust_domain", "is set only for workload_kind spiffe")
    if kind != AWS_IAM and row.get("aws_server_id") is not None:
        raise PresetInvalid("aws_server_id", "is set only for workload_kind aws_iam")

    if lifetime is not None:
        if kind == AWS_IAM:
            raise PresetInvalid("max_token_lifetime_s", "is not accepted for an AWS IAM issuer")
        ceiling = ENTRA_LIFETIME_CEILING_S if kind == ENTRA else GLOBAL_LIFETIME_CEILING_S
        if isinstance(lifetime, bool) or not isinstance(lifetime, int) or not MIN_LIFETIME_S <= lifetime <= ceiling:
            raise PresetInvalid("max_token_lifetime_s", f"must be between {MIN_LIFETIME_S} and {ceiling} seconds")

    if kind is None:
        return

    if kind == AWS_IAM:
        server_id = row.get("aws_server_id")
        if not isinstance(server_id, str) or not _AWS_SERVER_ID.fullmatch(server_id):
            raise PresetInvalid(
                "aws_server_id",
                "must be 3 to 255 characters of [A-Za-z0-9._:/-], starting with a letter or digit",
            )
        if audiences:
            raise PresetInvalid("workload_audiences", "is not accepted for an AWS IAM issuer")
        if row.get("jwks_uri"):
            raise PresetInvalid("jwks_uri", "is not accepted for an AWS IAM issuer")
        return

    if kind == SPIFFE:
        _check_spiffe_issuer(row, audiences)
        return

    if not audiences:
        raise PresetInvalid("workload_audiences", "a workload issuer needs at least one accepted audience")
    problem = _issuer_problem(kind, row.get("issuer"))
    if problem:
        raise PresetInvalid("issuer", problem)
    if not row.get("jwks_uri"):
        raise PresetInvalid("jwks_uri", "a workload issuer needs the JWKS URI its tokens are verified against")
    # The keys a workload token is verified with, and the discovery document
    # that may name them, travel over TLS like the issuer: a private CA is
    # trusted through BRUTOR_EXTRA_CA_FILE, never by a plain-http URL.
    if not _is_https_url(row.get("jwks_uri")):
        raise PresetInvalid("jwks_uri", "must be an https URL")
    if row.get("well_known_url") and not _is_https_url(row.get("well_known_url")):
        raise PresetInvalid("well_known_url", "must be an https URL")


def spiffe_issuer_of(trust_domain: str) -> str:
    """The issuer of a SPIFFE issuer verified through its trust bundles only
    (an X.509-SVID issuer has no OIDC issuer URL): `spiffe://<trust domain>`."""
    return f"spiffe://{trust_domain}"


def _check_spiffe_issuer(row: Mapping[str, Any], audiences: List[Any]) -> None:
    """A SPIFFE issuer has one key authority: either its OIDC discovery
    provider's JWKS URI (JWT-SVIDs; an https issuer, audiences), or its trust
    bundle sources (no JWKS URI; X.509-SVIDs, and JWT-SVIDs verified against
    the bundles' JWT authorities when it accepts audiences). Its issuer is an
    https URL, or exactly `spiffe://<trust domain>` for a trust bundle issuer;
    with the latter, accepting no audience means it authenticates
    certificates only. Whether it has sources is the router's to check (a new
    issuer has none yet)."""
    trust_domain = row.get("spiffe_trust_domain")
    if not isinstance(trust_domain, str) or not _TRUST_DOMAIN.fullmatch(trust_domain):
        raise PresetInvalid(
            "spiffe_trust_domain", "a SPIFFE issuer needs its trust domain: 1 to 255 characters of [a-z0-9._-]"
        )
    issuer = row.get("issuer")
    jwks_uri = row.get("jwks_uri")
    if issuer == spiffe_issuer_of(trust_domain):
        if jwks_uri:
            raise PresetInvalid(
                "jwks_uri",
                f"an issuer named {issuer} is verified through its trust bundle sources and has no JWKS URI",
            )
    elif not _is_https_url(issuer):
        raise PresetInvalid(
            "issuer",
            f"must be an https URL, or {spiffe_issuer_of(trust_domain)} for an issuer verified through its "
            "trust bundle sources only",
        )
    elif not audiences:
        raise PresetInvalid("workload_audiences", "a workload issuer needs at least one accepted audience")
    if jwks_uri and not _is_https_url(jwks_uri):
        raise PresetInvalid("jwks_uri", "must be an https URL")
    if row.get("well_known_url") and not _is_https_url(row.get("well_known_url")):
        raise PresetInvalid("well_known_url", "must be an https URL")


# ---------------------------------------------------------------------------
# Agent identities
# ---------------------------------------------------------------------------


def claim_value_problem(claim: Any) -> Optional[str]:
    """Why `claim` is not a value a claim can be pinned to; None when it is.
    A float is refused, 1.0 too: the gateway compares the pinned value with
    the token's by JSON type, so a pinned 1.0 never equals a token's 1."""
    if isinstance(claim, bool):
        return None
    if isinstance(claim, str):
        return None if len(claim) <= MAX_CLAIM_STRING else f"a string value has at most {MAX_CLAIM_STRING} characters"
    if isinstance(claim, int):
        if MIN_CLAIM_INTEGER <= claim <= MAX_CLAIM_INTEGER:
            return None
        return f"an integer value is between {MIN_CLAIM_INTEGER} and {MAX_CLAIM_INTEGER}"
    if isinstance(claim, float):
        only = "a pinned claim is a string, an integer or a boolean only (a token's value is compared with its type)"
        if math.isfinite(claim) and claim.is_integer():
            return f"{claim!r} is a decimal number: {only}; write the integer {int(claim)}"
        return f"{claim!r} is not an integer: {only}"
    return "the value must be a string, an integer or a boolean"


def check_required_claims(value: Any) -> None:
    """Refuse (`RequiredClaimsInvalid`) a `required_claims` value that is
    not null and not an object of 1 to 20 members, each a string, an
    integer or a boolean."""
    if value is None:
        return
    if not isinstance(value, dict):
        raise RequiredClaimsInvalid([{"member": None, "problem": "must be an object, or null for none"}])
    if not 1 <= len(value) <= MAX_REQUIRED_CLAIMS:
        raise RequiredClaimsInvalid(
            [{"member": None, "problem": f"must have 1 to {MAX_REQUIRED_CLAIMS} members (null for none)"}]
        )
    problems: List[Dict[str, Optional[str]]] = []
    for name, claim in value.items():
        if not isinstance(name, str) or not 1 <= len(name) <= MAX_CLAIM_NAME:
            problems.append({"member": str(name)[:MAX_CLAIM_NAME], "problem": f"a name has 1 to {MAX_CLAIM_NAME} characters"})
        elif name in RESERVED_CLAIMS:
            problems.append({"member": name, "problem": "is checked by the verifier and cannot be pinned"})
        else:
            problem = claim_value_problem(claim)
            if problem:
                problems.append({"member": name, "problem": problem})
    if problems:
        raise RequiredClaimsInvalid(problems)


def _k8s_subject_problem(subject: str) -> Optional[str]:
    parts = subject.split(":")
    if len(parts) != 4 or parts[:2] != ["system", "serviceaccount"]:
        return "must be system:serviceaccount:<namespace>:<service account>"
    namespace, account = parts[2], parts[3]
    if len(namespace) > 63 or not _K8S_NAMESPACE.fullmatch(namespace):
        return "the namespace must be a DNS-1123 label (at most 63 characters of [a-z0-9-])"
    if len(account) > 253 or not _K8S_SERVICE_ACCOUNT.fullmatch(account):
        return "the service account must be a DNS-1123 subdomain (at most 253 characters)"
    return None


def _subject_problem(idp: Mapping[str, Any], subject: Optional[str]) -> Optional[str]:
    kind = idp.get("workload_kind")
    if kind not in (SPIFFE, KUBERNETES, GCP, AWS_IAM):
        return None
    if not subject:
        return "missing: an identity of this issuer is matched by its subject"
    if kind == SPIFFE:
        verdict = spiffe_id.subject_verdict(subject, idp.get("spiffe_trust_domain") or "")
        return None if verdict == spiffe_id.OK else verdict
    if kind == KUBERNETES:
        return _k8s_subject_problem(subject)
    if kind == GCP:
        return None if _GCP_SUBJECT.fullmatch(subject) else "must be the service account's unique ID (1 to 32 digits)"
    if not _AWS_ROLE_ARN.fullmatch(subject):
        return "must be a role ARN arn:<aws, aws-us-gov or aws-cn>:iam::<12 digits>:role/<name>, without the role's path"
    return None


def claims_missing(idp: Mapping[str, Any], claims: Optional[Mapping[str, Any]]) -> List[str]:
    """What the issuer's workload preset needs pinned and `claims` do not, in
    words (`repository or repository_id`, `tid = '<tenant>'`); empty when
    nothing is missing or the issuer is not a workload issuer of such a kind."""
    kind = idp.get("workload_kind")
    claims = claims or {}
    missing: List[str] = []
    if kind == GITHUB_ACTIONS:
        if "repository" not in claims and "repository_id" not in claims:
            missing.append("repository or repository_id")
        if "environment" not in claims and "job_workflow_ref" not in claims:
            missing.append("environment or job_workflow_ref")
    elif kind == ENTRA:
        tenant = entra_tenant_of(idp.get("issuer"))
        if claims.get("tid") != tenant or tenant is None:
            missing.append(f"tid = {tenant!r}" if tenant else "tid")
    return missing


def check_agent(idp: Mapping[str, Any], subject: Optional[str], required_claims: Optional[Mapping[str, Any]]) -> None:
    """Refuse (`AgentInvalidForPreset`) an agent identity that its issuer's
    preset would never authenticate. Nothing to check for an issuer that is
    not a workload issuer."""
    kind = idp.get("workload_kind")
    if kind is None:
        return
    problem = _subject_problem(idp, subject)
    if problem:
        raise AgentInvalidForPreset(AgentInvalidForPreset.SUBJECT, kind, problem)
    missing = claims_missing(idp, required_claims)
    if missing:
        raise AgentInvalidForPreset(
            AgentInvalidForPreset.CLAIMS,
            kind,
            "required_claims must pin " + " and ".join(missing),
            missing=missing,
        )


def orphaned_agents(agents: List[Mapping[str, Any]], idp_after: Mapping[str, Any]) -> Tuple[List[str], int]:
    """The ids of the agent identities (`id`, `idp_subject`,
    `required_claims`) that `idp_after` would refuse, at most
    MAX_ORPHANS_NAMED of them, and how many there are in all."""
    orphans: List[str] = []
    total = 0
    for agent in agents:
        try:
            check_agent(idp_after, agent.get("idp_subject"), agent.get("required_claims"))
        except AgentInvalidForPreset:
            total += 1
            if len(orphans) < MAX_ORPHANS_NAMED:
                orphans.append(agent["id"])
    return orphans, total
