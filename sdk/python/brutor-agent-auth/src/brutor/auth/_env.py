# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Every environment variable the SDK reads, in one place: the SDK's registry.

Every read goes through ``read``. ``env_registry.json`` beside the package's
``pyproject.toml`` is generated from ``VARIABLES`` (``scripts/env_registry.py``)
so the documentation can list them without importing the SDK; a test holds the
two equal.

The SDK reads nothing else from the environment (botocore's own credential
chain reads the AWS variables it documents). An empty value counts as unset.
"""

from __future__ import annotations

import json
import os

VARIABLES: dict[str, str] = {
    "BRUTOR_WORKLOAD_SOURCE": "the source to use: spiffe, file, github_actions, gcp, entra or aws",
    "BRUTOR_GATEWAY_URL": "the gateway's base URL, for the token exchange",
    "BRUTOR_GATEWAY_PUBLIC_URL": (
        "with dpop: the gateway's public URL, the base of every DPoP proof's htu (unset: the gateway URL)"
    ),
    "BRUTOR_GATEWAY_CA_FILE": (
        "with mtls: a PEM file of the authorities that issue the gateway's server certificate "
        "(unset: the trust bundles of the SPIFFE Workload API)"
    ),
    "BRUTOR_GATEWAY_SPIFFE_ID": "with mtls: the SPIFFE ID the gateway's server certificate must carry as its URI SAN",
    "BRUTOR_WORKLOAD_TIMEOUT_SECS": (
        "seconds each request the SDK makes may take in all (connection, answer and body); "
        "a positive number, default 10; the timeout= argument wins"
    ),
    "BRUTOR_TENANT_ID": "sent as X-Tenant-ID",
    "BRUTOR_RESOURCE_GROUP": "sent as X-Resource-Group",
    "BRUTOR_WORKLOAD_TOKEN_FILE": "a projected token file (Kubernetes service account token)",
    "BRUTOR_ENTRA_RESOURCE": "the App ID URI the Entra issuer's audience names",
    "BRUTOR_AWS_SERVER_ID": "the AWS IAM issuer's server id, sent signed as X-Brutor-Server-Id",
    "SPIFFE_ENDPOINT_SOCKET": "the SPIFFE Workload API socket",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "GitHub Actions' OIDC token endpoint",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "GitHub Actions' bearer for that endpoint",
    "IDENTITY_ENDPOINT": "Azure App Service and Functions' managed identity endpoint",
    "IDENTITY_HEADER": "Azure App Service and Functions' managed identity header",
    "AWS_REGION": "the STS region; unset means the global endpoint",
    "BRUTOR_AWS_STS_FIPS_ENABLED": (
        "true to sign for the region's FIPS STS endpoint (the US regions and GovCloud only; "
        "refused elsewhere and without AWS_REGION); false or unset for the standard one"
    ),
}


def read(name: str) -> str | None:
    """The variable's value, or None when it is unset or empty."""
    if name not in VARIABLES:
        raise KeyError(f"{name} is not a variable of this SDK")
    value = os.environ.get(name)
    return value or None


def registry_json() -> str:
    """The registry as the JSON document ``env_registry.json`` holds."""
    doc = {
        "package": "brutor-agent-auth",
        "variables": [{"name": name, "description": text} for name, text in VARIABLES.items()],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
