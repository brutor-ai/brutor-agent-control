# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The secrets of a guardrail provider entry, and what a Bedrock entry must
have.

A `guardrail_configs.providers[]` entry holds two kinds of secret: its
`api_key`, and for Amazon Bedrock the credential the gateway signs
ApplyGuardrail with, in `config` (`aws_secret_access_key`,
`aws_session_token`). The gateway reads a Bedrock entry in
`brutor-gateway-core/src/services/guardrails/bedrock.rs` (`build`): the
guardrail id, the region and the credential are the entry's own, and an
entry without one of them builds no detector, so the policy's `fail_open`
decides every call.

* `bedrock_problems`: what an enabled Bedrock entry lacks to be built.
* `keep_omitted`: a secret the request did not send is the stored one (no
  response carries it, so an unchanged entry comes back without it). A key
  sent as `null` is removed.
* `public_entry`: an entry as a response gives it: no `api_key`, no secret
  of `config`, and for each secret of `config` whether one is stored.
* `secret_places`: every secret of a providers list with its place
  (`/<index>/api_key`, `/<index>/config/<field>`), as the gateway opens
  them (`GuardrailsCache::decrypt_provider_secrets`: each `api_key`, and
  the `config` secrets of the entry whose `provider` is exactly `bedrock`).
* `seal_for_row`: every secret sealed for its configuration's row and its
  place; a stored secret whose entry moved is opened at its old place and
  sealed for its new one; a sealed value the configuration does not store
  is refused.
* `decrypt_config_secrets`: the secrets of a Bedrock entry's `config` in
  clear, for the connection test: a stored one that does not open refuses.
* `has_secret`: whether an entry carries any secret, for the refusal of a
  save that could not encrypt one.
* `map_secrets`: every secret of a providers list replaced, with its
  place, for a copy into another row (opened for the row and place it came
  from, sealed for the new ones).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

# The keys of a provider entry's `config` whose values are secret.
CONFIG_SECRET_KEYS = ("aws_secret_access_key", "aws_session_token")
# `BedrockGuardrailDetector::build`: what it refuses to build without.
BEDROCK_REQUIRED = ("guardrail_id", "region", "aws_access_key_id", "aws_secret_access_key")


def _is_host_label(name: str) -> bool:
    from app.services.llm.provider_config import is_host_label

    return is_host_label(name)


def _provider_of(entry: Any) -> str:
    return (entry.get("provider") or "").lower() if isinstance(entry, dict) else ""


def bedrock_problems(providers: Optional[List[Any]]) -> List[str]:
    """What each enabled Bedrock entry lacks for the gateway to build its
    detector: one message per missing field, and one for a region that is
    not a region name. Nothing for a disabled entry."""
    issues: List[str] = []
    for entry in providers or []:
        if _provider_of(entry) != "bedrock" or not entry.get("enabled", True):
            continue
        config = entry.get("config") if isinstance(entry.get("config"), dict) else {}
        for field in BEDROCK_REQUIRED:
            value = config.get(field)
            if not (isinstance(value, str) and value):
                issues.append(_MISSING[field])
        region = config.get("region")
        if isinstance(region, str) and region and not _is_host_label(region):
            issues.append(
                "An enabled Bedrock provider's config.region is not an AWS region name (lower-case "
                "letters, digits and '-', such as eu-west-1)."
            )
    return issues


_MISSING = {
    "guardrail_id": (
        "An enabled Bedrock provider requires config.guardrail_id — "
        "the AWS Bedrock guardrail identifier."
    ),
    "region": "An enabled Bedrock provider requires config.region — the AWS region of the guardrail.",
    "aws_access_key_id": (
        "An enabled Bedrock provider requires config.aws_access_key_id — the guardrail's own AWS "
        "credential; the gateway signs with no other."
    ),
    "aws_secret_access_key": (
        "An enabled Bedrock provider requires config.aws_secret_access_key — the guardrail's own AWS "
        "credential; the gateway signs with no other."
    ),
}


def keep_omitted(new_providers: Optional[List[Any]], old_providers: Optional[List[Any]]) -> None:
    """Give each entry of `new_providers`, in place, the secrets of
    `config` it did not send: absent or empty is the stored value of the
    entry of the same provider, `null` removes."""
    stored: Dict[str, Dict[str, Any]] = {}
    for entry in old_providers or []:
        if _provider_of(entry) and isinstance(entry.get("config"), dict):
            stored[_provider_of(entry)] = entry["config"]
    for entry in new_providers or []:
        if not isinstance(entry, dict):
            continue
        config = entry.get("config")
        previous = stored.get(_provider_of(entry)) or {}
        if not isinstance(config, dict):
            kept = {key: previous[key] for key in CONFIG_SECRET_KEYS if previous.get(key)}
            if kept and config is None:
                entry["config"] = kept
            continue
        for key in CONFIG_SECRET_KEYS:
            if key in config and config[key] is None:
                del config[key]
            elif not config.get(key):
                if previous.get(key):
                    config[key] = previous[key]
                else:
                    config.pop(key, None)


def public_entry(entry: Any) -> Any:
    """`entry` as a response gives it: without `api_key` and without the
    secrets of `config`; `config_secrets_stored` says which of those are
    stored."""
    if not isinstance(entry, dict):
        return entry
    public = {key: value for key, value in entry.items() if key != "api_key"}
    config = entry.get("config")
    if isinstance(config, dict):
        public["config"] = {key: value for key, value in config.items() if key not in CONFIG_SECRET_KEYS}
        public["config_secrets_stored"] = {key: bool(config.get(key)) for key in CONFIG_SECRET_KEYS}
    else:
        public["config_secrets_stored"] = {key: False for key in CONFIG_SECRET_KEYS}
    return public


def with_stored_secrets(config: Optional[Dict[str, Any]], stored_entry: Any) -> Optional[Dict[str, Any]]:
    """`config` as a form sent it, with the secrets it left out taken from
    the stored entry: for the connection test of a saved provider."""
    stored = stored_entry.get("config") if isinstance(stored_entry, dict) else None
    if not isinstance(stored, dict):
        return config
    if config is None:
        return dict(stored)
    filled = dict(config)
    for key in CONFIG_SECRET_KEYS:
        if not filled.get(key) and stored.get(key):
            filled[key] = stored[key]
    return filled


def _bedrock_config(entry: Any) -> Optional[Dict[str, Any]]:
    # Exactly `bedrock`, as the gateway matches it.
    if not isinstance(entry, dict) or entry.get("provider") != "bedrock":
        return None
    return entry["config"] if isinstance(entry.get("config"), dict) else None


def has_secret(providers: Optional[List[Any]]) -> bool:
    """True when an entry carries an `api_key` or a secret of a Bedrock
    entry's `config`."""
    for entry in providers or []:
        if isinstance(entry, dict) and entry.get("api_key"):
            return True
        config = _bedrock_config(entry) or {}
        if any(config.get(key) for key in CONFIG_SECRET_KEYS):
            return True
    return False


def secret_places(providers: Optional[List[Any]]) -> List[Tuple[Tuple[Any, ...], Dict[str, Any], str]]:
    """Every secret the entries carry, as `(tokens, holder, key)`: its place
    in the list (`(index, "api_key")`, `(index, "config", field)`; the JSON
    Pointer of the secret in `guardrail_configs.providers`), the dict that
    holds it and its key there. Each `api_key`; each secret of the `config`
    of an entry whose provider is exactly `bedrock`. As the gateway opens
    them (`GuardrailsCache::decrypt_provider_secrets`): the index counts
    every entry of the list."""
    out: List[Tuple[Tuple[Any, ...], Dict[str, Any], str]] = []
    for index, entry in enumerate(providers or []):
        if not isinstance(entry, dict):
            continue
        value = entry.get("api_key")
        if isinstance(value, str) and value:
            out.append(((index, "api_key"), entry, "api_key"))
        config = _bedrock_config(entry)
        for key in CONFIG_SECRET_KEYS if config is not None else ():
            value = config.get(key)
            if isinstance(value, str) and value:
                out.append(((index, "config", key), config, key))
    return out


def map_secrets(providers: Optional[List[Any]], fn: Callable[[str, Tuple[Any, ...]], str]) -> None:
    """Replace, in place, every secret the entries carry with
    `fn(value, tokens)` (`tokens`: its place, `secret_places`): how a
    providers list copied into another row, or another place, is sealed
    for it."""
    for tokens, holder, key in secret_places(providers):
        holder[key] = fn(holder[key], tokens)


class SealedElsewhere(ValueError):
    """A sealed value given for a place it was not stored at: it opens for
    its own row and place only, so it cannot be stored here. Names the
    place, never the value."""

    def __init__(self, pointer: str):
        self.pointer = pointer
        super().__init__(f"the sealed value at {pointer} is not one this configuration stores")


def seal_for_row(
    new_providers: Optional[List[Any]],
    old_providers: Optional[List[Any]],
    row: Any,
    service: Any,
    is_sealed: Callable[[str], bool],
) -> None:
    """Seal, in place, every secret of `new_providers` for its place in
    `row` (`guardrail_configs.providers` of one configuration).

    * A secret in clear is sealed for its place.
    * A sealed secret is one the configuration stores (kept for an entry
      that did not send it, `keep_omitted`): left as it is at the place it
      was stored at, and opened at its old place and sealed for its new one
      where the entry moved (an entry removed or added before it).
    * A sealed value the configuration does not store is refused
      (`SealedElsewhere`): it would not open where it is stored.

    A stored secret that does not open raises `StoredSecretUnreadable`."""
    from app.services.keyring.context import json_pointer

    stored: Dict[str, str] = {}
    for tokens, holder, key in secret_places(old_providers):
        stored.setdefault(holder[key], json_pointer(tokens))
    for tokens, holder, key in secret_places(new_providers):
        value, here = holder[key], json_pointer(tokens)
        if not is_sealed(value):
            holder[key] = service.seal_row(row.at(here), value)
            continue
        was = stored.get(value)
        if was is None:
            raise SealedElsewhere(here)
        if was != here:
            try:
                holder[key] = service.reseal_row(row.at(was), row.at(here), value)
            except Exception:  # noqa: BLE001 - every failure to open is the same refusal
                raise StoredSecretUnreadable(key) from None


class StoredSecretUnreadable(ValueError):
    """A stored secret that does not decrypt: it is never used, and the
    caller refuses. Names the field, never the value."""

    def __init__(self, field: str):
        self.field = field
        super().__init__(f"the stored `{field}` cannot be decrypted with this installation's keyring")


def decrypt_config_secrets(
    config: Optional[Dict[str, Any]], decrypt: Callable[[str, str], str]
) -> Optional[Dict[str, Any]]:
    """A copy of a Bedrock entry's `config` with its secrets in clear. A
    stored secret (ciphertext) is decrypted with `decrypt(value, key)`
    (`key`: the field, which names its place), and one that does not
    decrypt raises `StoredSecretUnreadable`: it is never handed on. A value
    that is not ciphertext was typed into the form and is used as typed."""
    from app.services.oauth.encryption_service import has_ciphertext_shape

    if not isinstance(config, dict):
        return config
    clear = dict(config)
    for key in CONFIG_SECRET_KEYS:
        value = clear.get(key)
        if isinstance(value, str) and value and has_ciphertext_shape(value):
            try:
                clear[key] = decrypt(value, key)
            except Exception:  # noqa: BLE001 - every failure to open is the same refusal
                raise StoredSecretUnreadable(key) from None
    return clear
