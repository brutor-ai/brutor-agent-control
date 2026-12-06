# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What this control plane can do, as the signed-in `GET /version` reports it.

Two things, both read from the composition and never written down by hand:

**The features.** One entry for every Enterprise feature of the boundary file
(`features.BOUNDARY_FEATURES`, the keys of `enterprise_features` in
`editions.yaml`): `available` when the application is composed of the
feature (a router, a startup step, a seed or provisioning step, a permission,
a principal, a hook, an identity protocol or an Inbox category tagged with
it: `edition.composed_enterprise_features`), and `licensed` as the licence in
force answers for it. The licence is an extension's to answer
(`Extension.feature_licence`); a composition with no such extension, the
Community Edition, has no licence and every `licensed` is null. A Community
application is composed of no Enterprise feature, so it reports every one of
them unavailable.

**The API document.** Its name (`control-plane-community` or
`control-plane-enterprise`, the edition the application was composed as) and
its digest: SHA-256 of the RFC 8785 (JCS) text of the OpenAPI document the
application serves, with `info.version` taken out. The version is the only
member that changes with a release and not with the API, and the recorded
documents mask it (`tests/fixtures/openapi_snapshot_community.json`,
`enterprise/tests/fixtures/openapi_snapshot.json`); the digest of a recording
is the digest of the application it was recorded from. A client generated
from a recording compares the two to know whether the server's API is the
one it was built for. The core gateway computes its own the same way
(`GET /v1/version`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Mapping, Optional

from app.composition.features import BOUNDARY_FEATURES

#: The prefix of the API document's name; the edition follows it.
API_DOCUMENT_PREFIX = "control-plane"

#: What an extension answers for the licence: does it grant this Enterprise
#: feature (an id of `BOUNDARY_FEATURES`)? Asked on each `/version` request,
#: so that a licence that stops granting is reported as it is.
FeatureLicence = Callable[[str], bool]


@dataclass(frozen=True)
class FeatureCapability:
    """One Enterprise feature, as `/version` reports it."""

    available: bool
    #: None: no licence in this composition (the Community Edition).
    licensed: Optional[bool]


def feature_capabilities(
    composed: Iterable[str], licence: Optional[FeatureLicence]
) -> Dict[str, FeatureCapability]:
    """Every feature of the boundary file, sorted by id: whether the
    composition (`composed`, the Enterprise features it holds) mounts it and
    whether `licence` grants it. A feature `composed` names that the boundary
    file does not is a composition nobody described: refused."""
    composed = frozenset(composed)
    unknown = composed - BOUNDARY_FEATURES
    if unknown:
        raise ValueError(f"capabilities: not Enterprise Edition features: {sorted(unknown)}")
    return {
        feature: FeatureCapability(
            available=feature in composed,
            licensed=None if licence is None else licence(feature) is True,
        )
        for feature in sorted(BOUNDARY_FEATURES)
    }


def api_document_name(edition: str) -> str:
    """The name of the API document of an application of `edition`."""
    return f"{API_DOCUMENT_PREFIX}-{edition}"


def api_digest(document: Mapping) -> str:
    """SHA-256 (lowercase hex) of the RFC 8785 text of `document` without
    `info.version`. `document` is not changed."""
    from app.services.audit_chain_canonical import jcs_canonicalize

    released = dict(document)
    info = released.get("info")
    if isinstance(info, Mapping):
        released["info"] = {key: value for key, value in info.items() if key != "version"}
    return hashlib.sha256(jcs_canonicalize(released).encode("utf-8")).hexdigest()
