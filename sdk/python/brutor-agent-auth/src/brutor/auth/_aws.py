# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""AWS: a SigV4-signed ``sts:GetCallerIdentity`` request the gateway sends to STS on the agent's behalf.

The request is signed with botocore's default credential chain and never sent
by the SDK. The issuer's server id travels in ``X-Brutor-Server-Id``, inside
the signature, so a request signed for one Brutor issuer cannot be replayed
at another.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from brutor.auth._errors import WorkloadTokenError

BODY = "Action=GetCallerIdentity&Version=2011-06-15"
CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"
GLOBAL_SIGNING_REGION = "us-east-1"
HEADER_ORDER = ("Content-Type", "Host", "X-Brutor-Server-Id", "X-Amz-Date", "X-Amz-Security-Token", "Authorization")


# AWS's FIPS STS endpoints: the commercial partition's US regions
# (``sts-fips.<region>.amazonaws.com``) and GovCloud, whose regional STS
# endpoints are its FIPS endpoints. Elsewhere, and without a region, there is none.
_COMMERCIAL_US = re.compile(r"^us-(east|west)-[0-9]+$")
_GOVCLOUD = re.compile(r"^us-gov-(east|west)-[0-9]+$")


def sts_host(region: str | None, *, fips: bool = False) -> str:
    """The STS endpoint of ``region``'s partition: China's regions are under
    ``amazonaws.com.cn``, every other region (GovCloud included) under
    ``amazonaws.com``; no region is the global endpoint. With ``fips``, the
    region's FIPS endpoint, refused where AWS has none."""
    if fips:
        if not region:
            raise WorkloadTokenError(
                "BRUTOR_AWS_STS_FIPS_ENABLED needs AWS_REGION: the global STS endpoint has no FIPS endpoint"
            )
        if _COMMERCIAL_US.match(region):
            return f"sts-fips.{region}.amazonaws.com"
        if _GOVCLOUD.match(region):
            return f"sts.{region}.amazonaws.com"
        raise WorkloadTokenError(
            f"BRUTOR_AWS_STS_FIPS_ENABLED: AWS has no FIPS STS endpoint in {region} "
            "(only in the US regions of the commercial partition and in GovCloud)"
        )
    if not region:
        return "sts.amazonaws.com"
    domain = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    return f"sts.{region}.{domain}"


def signed_get_caller_identity(*, server_id: str, region: str | None, fips: bool = False) -> dict[str, Any]:
    """The signed request as ``{method, url, headers, body}``."""
    try:
        import botocore.auth  # noqa: PLC0415 (the optional aws extra)
        import botocore.awsrequest  # noqa: PLC0415
        import botocore.session  # noqa: PLC0415
    except ImportError:
        raise WorkloadTokenError("the aws source needs botocore: pip install 'brutor-agent-auth[aws]'") from None
    try:
        credentials = botocore.session.Session().get_credentials()
        frozen = credentials.get_frozen_credentials() if credentials is not None else None
    except Exception as e:
        raise WorkloadTokenError(f"AWS credentials could not be loaded ({type(e).__name__})") from None
    if frozen is None or not frozen.access_key or not frozen.secret_key:
        raise WorkloadTokenError("no AWS credentials found in botocore's default credential chain")
    host = sts_host(region, fips=fips)
    url = f"https://{host}/"
    request = botocore.awsrequest.AWSRequest(
        method="POST",
        url=url,
        data=BODY,
        headers={"Content-Type": CONTENT_TYPE, "Host": host, "X-Brutor-Server-Id": server_id},
    )
    botocore.auth.SigV4Auth(frozen, "sts", region or GLOBAL_SIGNING_REGION).add_auth(request)
    signed = {str(k).lower(): str(v) for k, v in request.headers.items()}
    headers = {name: signed[name.lower()] for name in HEADER_ORDER if name.lower() in signed}
    return {"method": "POST", "url": url, "headers": headers, "body": BODY}


def encode_subject_token(request: dict[str, Any]) -> str:
    """base64url, without padding, of the request as compact UTF-8 JSON."""
    data = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
