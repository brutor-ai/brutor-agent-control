# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The headers a model's ``extra_headers`` may not set.

The gateway adds a model's extra headers to every request it sends to the model's
provider, after the provider's authentication. A header on this list would replace the
credential, the organisation or project the request is billed to, the framing of the
request, or a header the gateway sends itself. The gateway drops such a header
(``EXTRA_HEADER_DENIED`` and ``EXTRA_HEADER_DENIED_PREFIXES`` in the core's
``services/providers.rs``); the control plane refuses it at write, 422, naming it. The two
lists are the same, which ``tests/test_extra_headers.py`` checks against the core.

Names compare case-insensitively, surrounding whitespace ignored.
"""

from __future__ import annotations

from typing import Annotated, Dict, Optional

from pydantic import AfterValidator

# Lower case, in the core's order.
EXTRA_HEADER_DENIED = (
    # Credentials, in every scheme a provider reads.
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "anthropic-api-key",
    "xi-api-key",
    # The organisation, project or quota project the request is billed to.
    "openai-organization",
    "openai-project",
    "x-goog-user-project",
    # The request's own framing.
    "host",
    "content-length",
    "cookie",
    # Hop-by-hop (RFC 9110 §7.6.1).
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
)

# The AWS request-signing headers, the proxy headers and the gateway's own.
EXTRA_HEADER_DENIED_PREFIXES = ("x-amz-", "proxy-", "x-brutor-")


def extra_header_denied(name: str) -> bool:
    """Whether a model's ``extra_headers`` may not set the header ``name``."""
    lowered = name.strip().lower()
    return lowered in EXTRA_HEADER_DENIED or any(lowered.startswith(p) for p in EXTRA_HEADER_DENIED_PREFIXES)


def validate_extra_headers(headers: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """Refuse extra headers that name a header a model may not set, naming them (never a value)."""
    if not headers:
        return headers
    denied = sorted(name for name in headers if extra_header_denied(name))
    if denied:
        raise ValueError(
            "extra_headers may not set "
            + ", ".join(f"'{name}'" for name in denied)
            + ": a model's extra headers cannot carry a credential, the organisation or project a request "
            "is billed to, a request-signing, framing or hop-by-hop header, or a header of the gateway's own "
            "(x-brutor-*). The provider credential belongs in the model's api_key or provider_config."
        )
    return headers


ExtraHeaders = Annotated[Dict[str, str], AfterValidator(validate_extra_headers)]
