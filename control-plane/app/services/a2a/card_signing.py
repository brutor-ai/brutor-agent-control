# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Agent Card signatures: the tenant's own, and its partners'.

## The tenant signs its cards

A card is signed in the form the gateway publishes it, as the A2A
specification (v1.0, "Agent Card Signing") says:

1. The published document is the card in its A2A v1.0 shape
   (`app/services/a2a_v1/translator.py` for a card stored in the v0.3
   shape), advertising the gateway's delegation-chain extension, as the
   Core Gateway serves an unsigned card.
2. The signed payload is that document without its `signatures` member,
   canonicalized with RFC 8785 (`audit_chain_canonical.jcs_canonicalize`).
3. Each signature is an RFC 7515 JWS in the flattened shape of an
   `AgentCardSignature`: `protected` (base64url of `{"alg":"ES256",
   "kid":<the key's JWK thumbprint>,"typ":"JOSE"}`) and `signature`.

The document and its signatures are stored as `agent_cards.signed_card_json`
and the Core Gateway publishes exactly that document, so a partner verifies
the bytes the gateway serves. The card carries one signature per published
key that can sign, the current key's first (`card_keys.sign_payload`); every
key change re-signs (`resign_tenant_cards`). An edit of the card's body
removes the signature: the card is unsigned until it is signed again.

## Partners sign theirs

An imported card that carries `signatures[]` is verified before it is
trusted (`verify_partner_signatures`), with a key from a source the tenant
trusts, never one the card brings:

* the HTTPS JWK Set an administrator pinned on the card
  (`partner_jwks_url`): a `jku` header, when present, must name it; or
* when none is pinned, the `jku` the signature names, if it is HTTPS and on
  the origin the card itself was fetched from over HTTPS.

The algorithms are EdDSA (Ed25519), ES256, ES384, RS256, RS384, RS512,
PS256, PS384 and PS512, the set the Core Gateway's verifier has
(`services/a2a_v1/jws.rs::verify_document`). The algorithm is the header's and must be
the key's own: an EC key verifies only the ES algorithm of its curve, an
RSA key (of at least 2048 bits) only RS or PS, an OKP key only EdDSA; a
JWK that names an `alg` must name the header's; `none`, an HMAC algorithm,
a header that carries a key (`jwk`, `x5c`) or a key reference other than
`jku` (`x5u`), and a critical header are refused. A signature that verifies
makes the card `partner_signed`, with the key id it verified with; anything
else leaves it `unsigned`, with the reason.

A partner card that carries signatures, verified or not, is kept exactly as
it was received (`agent_cards.received_card`, the response body's bytes,
`received_card`) and the Core Gateway publishes those bytes, never its
translation: Brutor adds nothing to what the partner signed (not the
delegation extension), so the partner's signatures still verify for anyone
who checks them. The administrator's record of the card (`card_json`, the
skill settings, the region) stays beside it. A card is published as one
signed document: the received bytes or the tenant's `signed_card_json`,
never both; an edit of the body removes either.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

import jwt
from sqlalchemy.orm import Session
from ulid import ULID

from app.core import validation_errors
from app.core.logging_system import BrutorLogger
from app.database.models.agent_card import (
    AgentCard,
    TRUST_TIER_PARTNER_SIGNED,
    TRUST_TIER_REVOKED,
    TRUST_TIER_TENANT_SIGNED,
    TRUST_TIER_UNSIGNED,
)
from app.database.models.agent_card_capability import AgentCardCapability
from app.services.a2a import card_keys
from app.services.a2a_v1 import dialect
from app.services.audit_chain_canonical import jcs_canonicalize


_logger = BrutorLogger("a2a_signing")

#: The delegation-chain extension every card the gateway serves advertises
#: (the Core Gateway's `a2a_v1::BRUTOR_DELEGATION_EXTENSION_URI`), in the
#: strict A2A v1.0 type's own form: `required` is false, a default, so it is
#: left out, as the gateway's strict type serialises it.
DELEGATION_EXTENSION_URI = "https://brutor.ai/a2a/extensions/delegation-chain/v1"
_DELEGATION_EXTENSION = {
    "uri": DELEGATION_EXTENSION_URI,
    "description": "Brutor HMAC-signed delegation chain — anti-spoofing primitive across gateways.",
}


# =============================================================================
# Exceptions
# =============================================================================


class A2ASigningError(Exception):
    """Base class for A2A signing / verification failures."""


class InvalidCardError(A2ASigningError):
    """Raised when the card JSON fails structural validation; `code` names
    the problem (`card_dialect_unsupported`, `gateway_setting_in_card`,
    `invalid_card`)."""

    def __init__(self, message: str, code: str = "invalid_card") -> None:
        super().__init__(message)
        self.code = code


# =============================================================================
# The published document and its payload
# =============================================================================


def canonical_json(payload: Dict[str, Any]) -> bytes:
    """Sorted keys, no whitespace, UTF-8: the form a discovery collector's
    event is signed in (pinned with the Discovery SDK and Scout by
    `tests/test_canonical_json_pin.py`). A card signature covers the RFC
    8785 form instead (`signing_payload`)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text or any(c in text for c in "=+/ \n"):
        raise ValueError("not base64url without padding")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _ensure_delegation_extension(card: Dict[str, Any]) -> Dict[str, Any]:
    caps = card.setdefault("capabilities", {})
    if not isinstance(caps, dict):
        return card
    extensions = caps.setdefault("extensions", [])
    if isinstance(extensions, list) and not any(
        isinstance(e, dict) and e.get("uri") == DELEGATION_EXTENSION_URI for e in extensions
    ):
        extensions.append(dict(_DELEGATION_EXTENSION))
    return card


def published_document(card_json: Dict[str, Any]) -> Dict[str, Any]:
    """The card as the gateway publishes it: A2A v1.0, with the delegation
    extension, without signatures."""
    from app.services.a2a_v1.translator import translate_v03_to_v1

    if not isinstance(card_json, dict):
        raise InvalidCardError("card_json must be a JSON object")
    try:
        doc = translate_v03_to_v1(card_json)
    except ValueError as e:
        raise InvalidCardError(
            "a card is published in its A2A v1.0 form, and this one has none: "
            f"{e}"
        ) from e
    doc = _ensure_delegation_extension(copy.deepcopy(doc))
    doc.pop("signatures", None)
    strict_card(doc)
    return doc


#: Members the gateway keeps beside a card, never in it: a skill's binding
#: and limits (`skill_settings`, keyed by skill id) and the card's region.
SKILL_SETTING_MEMBERS = dialect.GATEWAY_SKILL_MEMBERS

#: Where each gateway setting belongs, as the admin API names it.
_SETTING_HINTS = {
    "skill": ("a skill's handler, limits, classification and risk classes are the gateway's settings, not the "
              "card's: set them in skill_settings, keyed by the skill id"),
    "region": "the card's region is the gateway's setting, not the card's: set it in region",
}


def card_problem(card: Any, *, extended: bool = False, what: str = "card_json",
                 hints: Optional[Mapping[str, str]] = None) -> Optional[InvalidCardError]:
    """The refusal of a stored card (`extended`: an extended card, A2A v1.0
    only) that is not one the gateway serves, naming where (never what the
    card holds), a gateway setting with where it belongs (`hints`); None
    for a card that is one."""
    found = dialect.problems(card, extended=extended)
    if not found:
        return None
    first = found[0]
    where = validation_errors.dotted(first["loc"])
    text = f"{where}: {first['msg']} ({first['type']})" if where else f"{first['msg']} ({first['type']})"
    member = dialect.gateway_member(first["loc"])
    hint = f"; {(hints or _SETTING_HINTS)[member]}" if member and first["type"] == dialect.GATEWAY_SETTING else ""
    code = first["type"] if first["type"] in (dialect.UNSUPPORTED, dialect.GATEWAY_SETTING) else "invalid_card"
    if code == dialect.UNSUPPORTED:
        return InvalidCardError(f"{what}: {first['msg']} ({code})", code)
    kind = "an A2A v0.3 card" if not extended and dialect.dialect_of(card) == dialect.V03 else "an A2A v1.0 AgentCard"
    return InvalidCardError(f"{what} is not {kind}: {text}{hint}", code)


def strict_card(document: Any, what: str = "card_json") -> None:
    """`document` is exactly an A2A v1.0 AgentCard: every member at every
    level is one the specification defines, by its wire name. Raises
    `InvalidCardError` naming where (never what the card holds)."""
    from app.services.a2a_v1.validator import InvalidV1CardError, validate_card_v1

    try:
        card = validate_card_v1(document)
    except InvalidV1CardError as e:
        problem = str(e)
        where = problem.split(":", 1)[0]
        loc = tuple(int(p) if p.isdigit() else p for p in where.split("."))
        member = dialect.gateway_member(loc)
        hint = f"; {_SETTING_HINTS[member]}" if member else ""
        raise InvalidCardError(f"{what} is not an A2A v1.0 AgentCard: {problem}{hint}") from e
    ids = [skill.id for skill in card.skills]
    if len(set(ids)) != len(ids):
        raise InvalidCardError(f"{what} is not an A2A v1.0 AgentCard: two skills have the same id")


# =============================================================================
# A partner's card, as received
# =============================================================================

#: The members of an `AgentCardSignature` (A2A v1.0): `protected` and
#: `signature` are required.
_SIGNATURE_MEMBERS = frozenset({"protected", "signature", "header"})

_AS_RECEIVED = ("a signed partner card is published exactly as it was received, so the card as received "
                "must be")


def carries_signatures(card_json: Mapping[str, Any]) -> bool:
    """Whether `card_json` carries signatures: a non-empty `signatures`
    array of `AgentCardSignature` objects. Absent, `null` and `[]` carry
    none. Raises `InvalidCardError` for any other `signatures` (not an
    array, or an entry that is not a signature)."""
    signatures = card_json.get("signatures")
    if signatures is None or signatures == []:
        return False
    if not isinstance(signatures, list):
        raise InvalidCardError("signatures is not an array of AgentCardSignature objects")
    for index, entry in enumerate(signatures):
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("protected"), str)
            or not isinstance(entry.get("signature"), str)
            or not set(entry) <= _SIGNATURE_MEMBERS
            or ("header" in entry and not isinstance(entry["header"], dict))
        ):
            raise InvalidCardError(
                f"signatures.{index} is not an AgentCardSignature (protected and signature strings, "
                "an optional header object, nothing else)"
            )
    return True


def _no_duplicate_members(pairs: List[tuple]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise InvalidCardError(f"{_AS_RECEIVED} one JSON object, and a member is named twice")
        out[key] = value
    return out


def _check_strings(value: Any) -> None:
    """Every string (member names included) is valid Unicode: a lone
    surrogate escape (`\\ud83d`) has no UTF-8 form, so no verifier reads the
    same text."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise InvalidCardError(f"{_AS_RECEIVED} valid Unicode, and a string holds a lone surrogate")
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_strings(k)
            _check_strings(v)
    elif isinstance(value, list):
        for v in value:
            _check_strings(v)


def received_card(card_json: Mapping[str, Any], body: bytes) -> Optional[bytes]:
    """The bytes an imported card is published as, or `None`.

    A card that carries signatures (`carries_signatures`) is published
    exactly as it was received, never translated or given Brutor's
    delegation extension, so the signatures cover what a verifier is served:
    `body`, the response body it was fetched as, is returned unchanged
    after checking that it is exactly one strict A2A v1.0 AgentCard as
    received: UTF-8 without a byte order mark, one JSON object with no
    member named twice, no number JSON has not (`NaN`, an infinity, or one
    out of a double's range such as `1e400`, which Python would read as an
    infinity: `validation_errors.non_finite_number`, the check of every
    request body), no lone surrogate, every member one the specification
    defines. A card that carries none is
    published in its v1.0 form (`validate_card_json`) and `None` is
    returned. Raises `InvalidCardError`."""
    if not carries_signatures(card_json):
        validate_card_json(dict(card_json))
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise InvalidCardError(f"{_AS_RECEIVED} UTF-8")
    found = validation_errors.non_finite_number(body)
    if found is not None:
        raise InvalidCardError(f"{_AS_RECEIVED} JSON, and it holds a number JSON has not ({found[1]})")
    try:
        document = json.loads(text, object_pairs_hook=_no_duplicate_members)
    except ValueError as e:
        raise InvalidCardError(f"{_AS_RECEIVED} one JSON document (UTF-8, no byte order mark)") from e
    if not isinstance(document, dict) or document != card_json:
        raise InvalidCardError(f"{_AS_RECEIVED} the JSON object that was read")
    _check_strings(document)
    strict_card(document, f"the card as received ({_AS_RECEIVED} one)")
    return bytes(body)


def signing_payload(document: Mapping[str, Any]) -> bytes:
    """The bytes a card signature covers: the document without `signatures`,
    canonicalized with RFC 8785."""
    return jcs_canonicalize({k: v for k, v in document.items() if k != "signatures"}).encode("utf-8")


# =============================================================================
# The tenant's signatures
# =============================================================================


def _kid_of(signature: Mapping[str, Any]) -> Optional[str]:
    try:
        header = json.loads(_b64url_decode(signature["protected"]))
    except (KeyError, TypeError, ValueError):
        return None
    kid = header.get("kid") if isinstance(header, dict) else None
    return kid if isinstance(kid, str) else None


def _apply_signatures(db: Session, card: AgentCard, document: Dict[str, Any]) -> None:
    signatures = card_keys.sign_payload(db, card.tenant_id, signing_payload(document))
    card.signed_card_json = {**document, "signatures": signatures}
    card.signature_kid = _kid_of(signatures[0])


def sign_card(db: Session, card: AgentCard, signed_by: str) -> AgentCard:
    """Sign the card with the tenant's keys, in the form it is published.
    Mutates the row; the caller commits. A revoked card is never re-signed
    (revocation is terminal: the operator creates a new card)."""
    if card.trust_tier == TRUST_TIER_REVOKED:
        raise A2ASigningError(f"Agent card {card.id} is revoked — create a new card to re-sign")
    document = published_document(card.card_json)
    # The tenant's signature replaces a partner's card as received: a card
    # is published as one signed document.
    card.received_card = None
    _apply_signatures(db, card, document)
    card.signed_by = signed_by
    card.signed_at = datetime.now(timezone.utc)
    card.trust_tier = TRUST_TIER_TENANT_SIGNED
    card.partner_jwks_url = None
    _logger.info(
        "Signed A2A agent card",
        context={"card_id": card.id, "tenant_id": card.tenant_id, "signed_by": signed_by,
                 "kid": card.signature_kid},
    )
    return card


def unsign(card: AgentCard) -> None:
    """The card's body changed: it is published unsigned until it is signed again."""
    if card.trust_tier == TRUST_TIER_REVOKED:
        return
    card.signed_card_json = None
    # A partner's card as received no longer is the card either.
    card.received_card = None
    card.signature_kid = None
    card.trust_tier = TRUST_TIER_UNSIGNED


def resign_tenant_cards(db: Session, tenant_id: str) -> List[str]:
    """Re-sign every tenant-signed card of the tenant with the keys that sign
    now, over the document it was signed as. Returns the card ids."""
    cards = (
        db.query(AgentCard)
        .filter(AgentCard.tenant_id == tenant_id, AgentCard.trust_tier == TRUST_TIER_TENANT_SIGNED)
        .all()
    )
    for card in cards:
        document = {k: v for k, v in (card.signed_card_json or {}).items() if k != "signatures"}
        if not document:
            document = published_document(card.card_json)
        _apply_signatures(db, card, document)
    if cards:
        db.flush()
    return [card.id for card in cards]


# =============================================================================
# Verification
# =============================================================================

#: The algorithms a card signature may use, and the key type and curve each needs.
ALGORITHMS: Dict[str, tuple] = {
    "EdDSA": ("OKP", "Ed25519"),
    "ES256": ("EC", "P-256"),
    "ES384": ("EC", "P-384"),
    "RS256": ("RSA", None),
    "RS384": ("RSA", None),
    "RS512": ("RSA", None),
    "PS256": ("RSA", None),
    "PS384": ("RSA", None),
    "PS512": ("RSA", None),
}
#: The least size of an RSA key, in bits.
MIN_RSA_BITS = 2048
#: Header parameters that carry a key, a key reference besides `jku`, or a
#: critical extension: refused.
_FORBIDDEN_HEADERS = frozenset({"jwk", "x5c", "x5u", "crit", "b64"})


class SignatureRefused(A2ASigningError):
    """A signature that is not verified, with the reason."""


@dataclass(frozen=True)
class Verified:
    kid: str
    alg: str


def _header(signature: Mapping[str, Any]) -> Dict[str, Any]:
    protected = signature.get("protected") if isinstance(signature, Mapping) else None
    if not isinstance(protected, str):
        raise SignatureRefused("the signature has no protected header")
    try:
        header = json.loads(_b64url_decode(protected))
    except ValueError as e:
        raise SignatureRefused("the protected header is not base64url JSON") from e
    if not isinstance(header, dict):
        raise SignatureRefused("the protected header is not a JSON object")
    unprotected = signature.get("header")
    if unprotected is not None:
        if not isinstance(unprotected, dict):
            raise SignatureRefused("the unprotected header is not a JSON object")
        if set(unprotected) & (set(header) | {"alg", "kid", "jku", "typ"} | _FORBIDDEN_HEADERS):
            raise SignatureRefused("the unprotected header repeats or carries a protected parameter")
    return header


def _key_for(jwk: Mapping[str, Any], alg: str):
    kty, crv = ALGORITHMS[alg]
    if jwk.get("kty") != kty:
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is {jwk.get('kty')!r}, and {alg} needs {kty}")
    if crv is not None and jwk.get("crv") != crv:
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is on {jwk.get('crv')!r}, and {alg} needs {crv}")
    if "alg" in jwk and jwk["alg"] != alg:
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is for {jwk['alg']!r}, not {alg}")
    if jwk.get("use", "sig") != "sig":
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is not a signing key")
    ops = jwk.get("key_ops")
    if ops is not None and "verify" not in ops:
        raise SignatureRefused(f"the key {jwk.get('kid')!r} may not verify")
    if any(private in jwk for private in ("d", "p", "q", "dp", "dq", "qi", "k")):
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is not a public key")
    try:
        key = jwt.algorithms.get_default_algorithms()[alg].from_jwk(dict(jwk))
    except Exception as e:  # noqa: BLE001 - a malformed key is one refusal
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is not a valid {kty} key") from e
    if kty == "RSA" and key.key_size < MIN_RSA_BITS:
        raise SignatureRefused(f"the key {jwk.get('kid')!r} is RSA of {key.key_size} bits; at least "
                               f"{MIN_RSA_BITS} are required")
    return key


def verify_signature(document: Mapping[str, Any], signature: Mapping[str, Any],
                     keys: Sequence[Mapping[str, Any]], *, expected_jku: Optional[str] = None,
                     allow_jku: bool = True) -> Verified:
    """Verify one `AgentCardSignature` over `document` with one of `keys`
    (public JWKs). Raises `SignatureRefused` with the reason."""
    header = _header(signature)
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALGORITHMS:
        raise SignatureRefused(f"the algorithm {alg!r} is not one a card may be signed with")
    forbidden = _FORBIDDEN_HEADERS & set(header)
    if forbidden:
        raise SignatureRefused(f"the header carries {', '.join(sorted(forbidden))}")
    if "jku" in header:
        if not allow_jku:
            raise SignatureRefused("the header names a key set (jku); the gateway's own cards name none")
        if expected_jku is not None and header["jku"] != expected_jku:
            raise SignatureRefused("the header names a key set (jku) other than the trusted one")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise SignatureRefused("the header names no key id (kid)")
    matching = [k for k in keys if isinstance(k, Mapping) and k.get("kid") == kid]
    if not matching:
        raise SignatureRefused(f"no trusted key has the id {kid!r}")
    if len(matching) > 1:
        raise SignatureRefused(f"the trusted key set has more than one key {kid!r}")
    key = _key_for(matching[0], alg)
    raw_signature = signature.get("signature")
    if not isinstance(raw_signature, str):
        raise SignatureRefused("the signature has no signature value")
    try:
        _b64url_decode(raw_signature)
    except ValueError as e:
        raise SignatureRefused("the signature value is not base64url") from e
    compact = f"{signature['protected']}.{_b64url(signing_payload(document))}.{raw_signature}"
    try:
        jwt.api_jws.PyJWS().decode_complete(compact, key=key, algorithms=[alg])
    except jwt.InvalidSignatureError as e:
        raise SignatureRefused(f"the signature does not verify with the key {kid!r}") from e
    except jwt.PyJWTError as e:
        raise SignatureRefused(f"the signature is malformed: {e}") from e
    return Verified(kid, alg)


def verify_any(document: Mapping[str, Any], keys: Sequence[Mapping[str, Any]], **kwargs: Any) -> Verified:
    """The first of the document's signatures that verifies. Raises
    `SignatureRefused` with every signature's reason when none does."""
    signatures = document.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise SignatureRefused("the card carries no signatures")
    reasons = []
    for i, signature in enumerate(signatures):
        try:
            return verify_signature(document, signature, keys, **kwargs)
        except SignatureRefused as e:
            reasons.append(f"signature {i + 1}: {e}")
    raise SignatureRefused("; ".join(reasons))


def verify_card_signature(db: Session, card: AgentCard) -> bool:
    """True iff a tenant-signed card's published document verifies with a key
    of the tenant's JWK Set now. Read-only. A revoked or unsigned card is
    False; a partner card is verified when it is imported or refreshed."""
    if card.trust_tier != TRUST_TIER_TENANT_SIGNED or not card.signed_card_json:
        return False
    try:
        verify_any(card.signed_card_json, card_keys.jwk_set(db, card.tenant_id)["keys"], allow_jku=False)
        return True
    except SignatureRefused:
        return False


# ── Partner cards ───────────────────────────────────────────────────────


def _origin(url: str) -> Optional[tuple]:
    parts = urlsplit(url or "")
    if parts.scheme != "https" or not parts.hostname:
        return None
    return parts.scheme, parts.hostname.lower(), parts.port or 443


def partner_key_source(card_json: Mapping[str, Any], source_url: Optional[str],
                       pinned_jwks_url: Optional[str]) -> str:
    """The JWK Set URL a partner card's signatures are verified with.
    Raises `SignatureRefused` when the tenant trusts no source for it."""
    if pinned_jwks_url:
        if _origin(pinned_jwks_url) is None:
            raise SignatureRefused("a partner's key set is read over HTTPS only")
        return pinned_jwks_url
    origin = _origin(source_url or "")
    if origin is None:
        raise SignatureRefused("the card was not fetched over HTTPS and no partner key set is pinned")
    named = set()
    for signature in card_json.get("signatures") or []:
        try:
            jku = _header(signature).get("jku")
        except SignatureRefused:
            continue
        if isinstance(jku, str):
            named.add(jku)
    same_origin = sorted(u for u in named if _origin(u) == origin)
    if not same_origin:
        raise SignatureRefused("no signature names a key set (jku) on the card's own HTTPS origin, and no "
                               "partner key set is pinned")
    if len(same_origin) > 1:
        raise SignatureRefused("the signatures name more than one key set on the card's origin")
    return same_origin[0]


def verify_partner_signatures(card_json: Mapping[str, Any], jwks: Mapping[str, Any], jwks_url: str,
                              pinned: bool) -> Verified:
    """Verify an imported card's signatures with the partner's JWK Set read
    from `jwks_url`. `pinned`: an administrator chose `jwks_url`, so a `jku`
    must name it; otherwise it was the card's own same-origin `jku`."""
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise SignatureRefused("the partner's key set is not a JWK Set")
    document = {k: v for k, v in card_json.items()}
    return verify_any(document, keys, expected_jku=jwks_url, allow_jku=True)


#: The refusal of a verification with no card as received: a closed sentence
#: that repeats nothing the card holds.
NOTHING_TO_VERIFY = ("This card holds no partner card as received, so there is nothing a partner's "
                     "signature could vouch for: import the card again from its source")


def received_document(card: AgentCard) -> Optional[Dict[str, Any]]:
    """The partner card the gateway serves as received (the JSON object
    `card.received_card` holds), or `None`: the card is published in its
    A2A v1.0 form, which no partner signed."""
    if card.received_card is None:
        return None
    try:
        document = json.loads(bytes(card.received_card))
    except ValueError:
        return None
    return document if isinstance(document, dict) else None


def apply_partner_result(card: AgentCard, result: Optional[Verified], jwks_url: Optional[str],
                         pinned_jwks_url: Optional[str]) -> None:
    """Record a partner card's verification on its row. A verified
    signature is recorded (`partner_signed`) only on a card published as
    received: a card served in its A2A v1.0 form is not what the partner
    signed, so its signatures vouch for nothing served. Raises
    `A2ASigningError` for one."""
    if result is not None and received_document(card) is None:
        raise A2ASigningError(NOTHING_TO_VERIFY)
    card.partner_jwks_url = pinned_jwks_url
    card.signed_card_json = None
    if result is None:
        card.trust_tier = TRUST_TIER_UNSIGNED
        card.signature_kid = None
        card.signed_by = None
        card.signed_at = None
        return
    card.trust_tier = TRUST_TIER_PARTNER_SIGNED
    card.signature_kid = result.kid
    card.signed_by = f"partner key {result.kid} ({result.alg}) from {jwks_url}"
    card.signed_at = datetime.now(timezone.utc)


# =============================================================================
# Revocation
# =============================================================================


def revoke_card(db: Session, card: AgentCard, reason: str, revoked_by: str) -> AgentCard:
    """Mark a card permanently revoked. Terminal — new card needed.

    Disables the card so the proxy stops routing to it; keeps the row for
    audit, the signed document included: auditors want to see what was
    signed and by whom."""
    card.revoke(reason)
    _logger.warning(
        "Revoked A2A agent card",
        context={"card_id": card.id, "tenant_id": card.tenant_id, "revoked_by": revoked_by, "reason": reason},
    )
    return card


# =============================================================================
# Capability denormalisation
# =============================================================================


def card_skills(card_json: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The skills of the card as it is published (A2A v1.0): each with its
    `id` and `name`. A card that is not one has none."""
    try:
        return list(published_document(card_json or {}).get("skills") or [])
    except InvalidCardError:
        return []


def sync_capabilities(db: Session, card: AgentCard) -> List[AgentCardCapability]:
    """Regenerate `agent_card_capabilities` rows for a card: one per skill
    the card publishes, named by the skill's name, with the gateway's
    settings of the skill (`agent_cards.skill_settings`, keyed by the skill
    id). The card body carries none of them (`strict_card`).

    Delete-then-insert: the rows follow the body and the settings wholesale,
    and the table is small. Called by the endpoint layer after persisting
    the card; the settings were checked (`skill_settings.checked`) before.
    """
    db.query(AgentCardCapability).filter(
        AgentCardCapability.agent_card_id == card.id
    ).delete(synchronize_session=False)

    settings = card.skill_settings or {}
    new_rows: List[AgentCardCapability] = []
    seen_names: set[str] = set()
    for skill in card_skills(card.card_json):
        name = (skill.get("name") or "").strip()
        if not name or name in seen_names:
            # Two skills of one name would make a policy rule ambiguous:
            # the first is kept.
            _logger.warning(
                "Agent card skill without a name or with a repeated one — skipping",
                context={"card_id": card.id, "skill_id": skill.get("id")},
            )
            continue
        seen_names.add(name)
        entry = settings.get(skill.get("id")) or {}
        row = AgentCardCapability(
            id=str(ULID()),
            agent_card_id=card.id,
            capability_name=name,
            description=skill.get("description"),
            timeout_secs=entry.get("timeout_secs"),
            rate_limit_per_hour=entry.get("rate_limit_per_hour"),
            data_classification=entry.get("data_classification"),
            handler_type=entry.get("handler_type"),
            handler_ref=entry.get("handler_ref"),
            risk_classes=entry.get("risk_classes"),
            enabled=bool(entry.get("enabled", True)),
        )
        db.add(row)
        new_rows.append(row)

    db.flush()
    return new_rows


# =============================================================================
# Card validation
# =============================================================================


def validate_card_json(card_json: Dict[str, Any]) -> None:
    """A card body is saved only when the gateway can publish it: an A2A
    v1.0 card, or a v0.3 one it translates, each closed at every level
    (`a2a_v1.dialect`); its published form is then exactly an A2A v1.0
    AgentCard."""
    refused = card_problem(card_json)
    if refused is not None:
        raise refused
    published_document(card_json)


def validate_extended_card_json(card_json: Dict[str, Any]) -> None:
    """The extended card is served as stored: it is itself exactly an A2A
    v1.0 AgentCard."""
    refused = card_problem(card_json, extended=True, what="extended_card_json")
    if refused is not None:
        raise refused
    strict_card(card_json, "extended_card_json")
