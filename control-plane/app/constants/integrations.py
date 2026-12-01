# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Integration sources, credentials and external findings — the vocabulary

A partner (an integration source, named by `source_name`) posts findings to
`/v1/integrations/findings` with an integration credential. The source's
trust policy decides what its findings may do; the credential says how the
partner authenticates. These vocabularies are read by the models' CHECKs, the
admin API and the ingest route; the finding kinds and the scopes are checked
in Python only (a later kind or scope needs no migration).
"""

from __future__ import annotations

from typing import Tuple

#: A source name: what an Inbox item's `source` carries after `external:`.
SOURCE_NAME_PATTERN = "^[a-z0-9][a-z0-9-]{1,31}$"
#: An Inbox item's `source`: NULL (raised by Brutor) or `external:<source_name>`.
ITEM_SOURCE_PATTERN = "^external:[a-z0-9][a-z0-9-]{1,31}$"
ITEM_SOURCE_PREFIX = "external:"

AUTH_METHOD_OIDC = "oidc"
AUTH_METHOD_MTLS = "mtls"
AUTH_METHOD_SECRET = "secret"
#: How a partner authenticates: a workload-identity token or a client
#: certificate (both preferred), or a shared secret (the fallback).
INTEGRATION_AUTH_METHODS: Tuple[str, ...] = (AUTH_METHOD_OIDC, AUTH_METHOD_MTLS, AUTH_METHOD_SECRET)

#: Longest validity of a credential, from its creation or last rotation.
SECRET_MAX_DAYS = 90
BINDING_MAX_DAYS = 365
#: Longest overlap of a rotated secret with its successor.
ROTATION_OVERLAP_MAX_DAYS = 7

SCOPE_FINDINGS_WRITE = "findings:write"
INTEGRATION_SCOPES: Tuple[str, ...] = (SCOPE_FINDINGS_WRITE,)

SUSPENDED_RATE_ABUSE = "rate_abuse"
SUSPENDED_REJECTED_ABUSE = "rejected_abuse"
SUSPENDED_ADMINISTRATOR = "administrator"
SUSPENSION_REASONS: Tuple[str, ...] = (SUSPENDED_RATE_ABUSE, SUSPENDED_REJECTED_ABUSE, SUSPENDED_ADMINISTRATOR)

#: What a partner says it found, sorted (an integration source's default
#: `allowed_kinds` is all of them, in this order).
FINDING_KINDS: Tuple[str, ...] = (
    "anomalous_usage",
    "bot_activity",
    "credential_compromise",
    "credential_leak",
    "other",
    "policy_violation",
)

#: Severities a finding is reported with and capped to (the Inbox's own).
FINDING_SEVERITIES: Tuple[str, ...] = ("info", "warning", "critical")

#: The trust policy a new source starts with.
DEFAULT_MAX_SEVERITY = "warning"
DEFAULT_AFFECTS_HEALTH = False
DEFAULT_MAX_FINDINGS_PER_HOUR_PER_CREDENTIAL = 300
DEFAULT_MAX_FINDINGS_PER_HOUR_PER_SYSTEM = 100
DEFAULT_BURST_PER_MINUTE = 60
DEFAULT_MAX_OPEN_ITEMS = 500
DEFAULT_SUSPEND_ON_ABUSE = True

#: The audit export presets.
EXPORT_PRESET_ABUSE_DETECTION = "abuse_detection"
EXPORT_PRESETS: Tuple[str, ...] = (EXPORT_PRESET_ABUSE_DETECTION,)


def sql_list(values: Tuple[str, ...]) -> str:
    """`('a','b',…)`, for a CHECK."""
    return "(" + ",".join(f"'{v}'" for v in values) + ")"


__all__ = [name for name in dir() if name.isupper() or name == "sql_list"]
