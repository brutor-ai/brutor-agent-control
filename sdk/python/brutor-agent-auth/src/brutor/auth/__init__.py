# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Workload identity for agents calling Brutor Agent Control.

    from brutor.auth import WorkloadAuth

    auth = WorkloadAuth(audience="brutor")
    requests.post(url, headers=auth.headers(), json=body, timeout=30)

The token comes from the platform the agent runs on (SPIFFE, a Kubernetes
projected token, GitHub Actions, GCP, Microsoft Entra or AWS IAM), optionally
exchanged at the gateway for a short-lived Brutor token. No secret is stored
in the agent. With ``dpop=True`` the Brutor token is bound to a key pair held
in memory and every request proves the key (RFC 9449); with ``mtls=True`` the
agent presents its SPIFFE X.509-SVID on every connection.
"""

from brutor.auth._auth import WorkloadAuth, workload_token
from brutor.auth._errors import WorkloadTokenError

__version__ = "0.2.0"

__all__ = ["WorkloadAuth", "WorkloadTokenError", "__version__", "workload_token"]
