# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The keys an agent signs its outcome basis with

A delegate may sign the outcome basis it reports with a detached JWS
(RFC 7515 Appendix F). The gateway verifies the signature against the public
keys registered on the delegate's agent card, `outcome_signing_jwks`, and
seals only the verdict. This module is the one gate every write of that
column passes (card create and PATCH):

    {"keys": [<JWK>, ...]}                      1 to 8 keys
    {"kty": "OKP", "crv": "Ed25519", "kid": <kid>, "x": <32 bytes>}      EdDSA
    {"kty": "EC",  "crv": "P-256",   "kid": <kid>, "x": <32 bytes>, "y": <32 bytes>}   ES256

each optionally with `alg` (the key's own algorithm) and `use` (`sig`); `kid`
is `[A-Za-z0-9._-]{1,64}` and unique in the set; coordinates are canonical
unpadded base64url, an EC key a point on P-256. A private member (`d`, `p`,
`q`, `dp`, `dq`, `qi`, `oth`, `k`) or any other member is refused: only
public keys are stored, and nothing the gateway would not read rides along.

Rotation: add the new key, later remove the old one. A sealed verdict keeps
the `kid` it was verified under, so it stays explainable after the removal.
"""

from __future__ import annotations

import base64
import re
from typing import Annotated, Any, Dict, List, Optional, Tuple

from pydantic import AfterValidator, ValidationError, WithJsonSchema
from pydantic_core import InitErrorDetails, PydanticCustomError

from app.constants.outcomes import MAX_OUTCOME_SIGNING_KEYS, SIGNING_KID_PATTERN, SIGNING_KID_RE
from app.core.refusal import Refusal

REFUSAL_CODE = "outcome_signing_jwks_invalid"

#: The two key types, the curve and the algorithm each signs with.
KEY_TYPES = {("OKP", "Ed25519"): "EdDSA", ("EC", "P-256"): "ES256"}
#: Private JWK members (RFC 7518 section 6): a set holding one is refused.
PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
OPTIONAL_MEMBERS = ("alg", "use")


class SigningKeysRefused(ValueError):
    """A key set the control plane does not store."""

    def __init__(self, field: str, problem: str, message: str) -> None:
        super().__init__(message)
        self.field = field
        self.problem = problem
        self.message = message


def _coordinate(key: Dict[str, Any], member: str, field: str) -> bytes:
    text = key.get(member)
    if not isinstance(text, str) or not text or "=" in text:
        raise SigningKeysRefused(field, "bad_coordinate", f"{field} must be unpadded base64url of 32 bytes")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise SigningKeysRefused(field, "bad_coordinate", f"{field} must be unpadded base64url of 32 bytes") from None
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise SigningKeysRefused(field, "bad_coordinate", f"{field} must be unpadded base64url of 32 bytes")
    return raw


def _check_point(kty: str, x: bytes, y: Optional[bytes], field: str) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519

    try:
        if kty == "EC":
            ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y or b"", "big"),
                                          ec.SECP256R1()).public_key()
        else:
            ed25519.Ed25519PublicKey.from_public_bytes(x)
    except ValueError:
        raise SigningKeysRefused(field, "not_a_public_key", f"{field} is not a public key of its curve") from None


def _key(raw: Any, index: int) -> Dict[str, Any]:
    field = f"outcome_signing_jwks.keys[{index}]"
    if not isinstance(raw, dict):
        raise SigningKeysRefused(field, "not_an_object", f"{field} must be a JWK object")
    private = sorted(set(raw) & set(PRIVATE_MEMBERS))
    if private:
        raise SigningKeysRefused(
            f"{field}.{private[0]}", "private_key_material",
            f"{field} carries private key material ({', '.join(private)}); register public keys only",
        )
    kt = (raw.get("kty"), raw.get("crv"))
    if kt not in KEY_TYPES:
        raise SigningKeysRefused(
            f"{field}.kty", "unsupported_key_type",
            f"{field} must be an Ed25519 (kty OKP) or P-256 (kty EC) public key",
        )
    alg = KEY_TYPES[kt]
    allowed = {"kty", "crv", "kid", "x"} | ({"y"} if kt[0] == "EC" else set()) | set(OPTIONAL_MEMBERS)
    extra = sorted(set(raw) - allowed)
    if extra:
        raise SigningKeysRefused(f"{field}.{extra[0]}", "unknown_member", f"{field} has an unknown member {extra[0]!r}")
    kid = raw.get("kid")
    if not isinstance(kid, str) or not SIGNING_KID_RE.fullmatch(kid):
        raise SigningKeysRefused(f"{field}.kid", "bad_kid", f"{field}.kid must be 1 to 64 characters of A-Z a-z 0-9 . _ -")
    if "alg" in raw and raw["alg"] != alg:
        raise SigningKeysRefused(f"{field}.alg", "alg_does_not_fit_the_key", f"{field}.alg must be {alg} for this key")
    if "use" in raw and raw["use"] != "sig":
        raise SigningKeysRefused(f"{field}.use", "bad_use", f"{field}.use must be \"sig\"")
    x = _coordinate(raw, "x", f"{field}.x")
    y = _coordinate(raw, "y", f"{field}.y") if kt[0] == "EC" else None
    _check_point(kt[0], x, y, field)
    out = {"kty": kt[0], "crv": kt[1], "kid": kid, "x": raw["x"]}
    if y is not None:
        out["y"] = raw["y"]
    for member in OPTIONAL_MEMBERS:
        if member in raw:
            out[member] = raw[member]
    return out


def normalise(value: Any) -> Optional[Dict[str, Any]]:
    """The stored form of an outcome-signing key set; `None` for none.
    Raises `SigningKeysRefused`."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"keys"} or not isinstance(value["keys"], list):
        raise SigningKeysRefused("outcome_signing_jwks", "not_a_jwk_set",
                                 'outcome_signing_jwks must be a JWK Set: {"keys": [...]}')
    keys: List[Any] = value["keys"]
    if not 1 <= len(keys) <= MAX_OUTCOME_SIGNING_KEYS:
        raise SigningKeysRefused("outcome_signing_jwks.keys", "key_count",
                                 f"outcome_signing_jwks.keys must hold 1 to {MAX_OUTCOME_SIGNING_KEYS} keys")
    out = [_key(k, i) for i, k in enumerate(keys)]
    kids = [k["kid"] for k in out]
    for i, kid in enumerate(kids):
        if kid in kids[:i]:
            raise SigningKeysRefused(f"outcome_signing_jwks.keys[{i}].kid", "duplicate_kid",
                                     f"the key id {kid!r} is registered twice")
    return {"keys": out}


def refusal(refused: SigningKeysRefused) -> Refusal:
    """The 422 for a refused key set."""
    return Refusal(422, REFUSAL_CODE, refused.message, field=refused.field, problem=refused.problem)


def normalised_or_refused(value: Any) -> Optional[Dict[str, Any]]:
    """`normalise`, answering a refused set with its 422."""
    try:
        return normalise(value)
    except SigningKeysRefused as refused:
        raise refusal(refused) from None


# ---------------------------------------------------------------------------
# The published schema: `normalise` as JSON Schema
# ---------------------------------------------------------------------------

#: A coordinate: canonical unpadded base64url of 32 bytes (43 characters,
#: the last one carrying 4 bits and 2 zero bits).
COORDINATE_PATTERN = r"^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"

DESCRIPTION = (
    f"The public keys the agent signs its outcome basis with, a JWK Set (RFC 7517): 1 to "
    f"{MAX_OUTCOME_SIGNING_KEYS} keys, each an Ed25519 key (kty OKP, alg EdDSA) or a P-256 key (kty EC, alg ES256), "
    "with a kid unique in the set; coordinates are canonical unpadded base64url of 32 bytes, an EC key a point "
    "on P-256. Public keys only: a private member (d, p, q, dp, dq, qi, oth, k) or any other member is refused. "
    "Not part of the card the agent publishes nor of its signature"
)


def _jwk(kty: str, crv: str, alg: str, coordinates: Tuple[str, ...]) -> Dict[str, Any]:
    coordinate = {"type": "string", "pattern": COORDINATE_PATTERN,
                  "description": "Canonical unpadded base64url of 32 bytes"}
    return {
        "type": "object",
        "title": f"{crv} public key",
        "additionalProperties": False,
        "required": ["kty", "crv", "kid", *coordinates],
        "properties": {
            "kty": {"const": kty},
            "crv": {"const": crv},
            "kid": {"type": "string", "pattern": SIGNING_KID_PATTERN,
                    "description": "The key id, unique in the set: the signature's kid selects the key"},
            **{c: coordinate for c in coordinates},
            "alg": {"const": alg, "description": "The key's own algorithm"},
            "use": {"const": "sig"},
        },
    }


#: The JWK Set `normalise` stores, as the admin API and the `AgentCard`
#: kind publish it (the kid's uniqueness and an EC point being on its
#: curve are stated, as JSON Schema cannot check them).
JWK_SET_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "description": DESCRIPTION,
    "additionalProperties": False,
    "required": ["keys"],
    "properties": {"keys": {
        "type": "array", "minItems": 1, "maxItems": MAX_OUTCOME_SIGNING_KEYS,
        "items": {"oneOf": [_jwk("OKP", "Ed25519", "EdDSA", ("x",)), _jwk("EC", "P-256", "ES256", ("x", "y"))]},
    }},
}

_FIELD_PART = re.compile(r"\.([A-Za-z_]+)|\[(\d+)\]")


def located(field: str) -> Tuple[Any, ...]:
    """The location inside the set of a refusal's `field`
    (`outcome_signing_jwks.keys[0].x` -> `("keys", 0, "x")`)."""
    rest = field[len("outcome_signing_jwks"):]
    return tuple(name if name else int(index) for name, index in _FIELD_PART.findall(rest))


def file_annotation(code_prefix: str) -> Any:
    """The annotation of a document's key set: checked by `normalise`, each
    refusal at its place in the set (`keys[0].x`), typed `code_prefix` plus
    the refusal's problem; published as `JWK_SET_SCHEMA`."""

    def check(value: Any) -> Any:
        if value is None:
            return None
        try:
            normalise(value)
        except SigningKeysRefused as refused:
            message = refused.message.replace("outcome_signing_jwks", "the key set")
            raise ValidationError.from_exception_data("outcome_signing_jwks", [InitErrorDetails(
                type=PydanticCustomError(code_prefix + refused.problem, "{message}", {"message": message}),
                loc=located(refused.field), input=value)]) from None
        return value

    published = {"anyOf": [JWK_SET_SCHEMA, {"type": "null"}], "description": DESCRIPTION}
    return Annotated[Optional[Any], AfterValidator(check), WithJsonSchema(published)]


#: The admin API's request member: `normalise`d by the request models.
API_SCHEMA = WithJsonSchema({"anyOf": [JWK_SET_SCHEMA, {"type": "null"}]})


__all__ = ["API_SCHEMA", "COORDINATE_PATTERN", "JWK_SET_SCHEMA", "file_annotation", "located", "KEY_TYPES", "REFUSAL_CODE", "SigningKeysRefused", "normalise", "normalised_or_refused", "refusal"]
