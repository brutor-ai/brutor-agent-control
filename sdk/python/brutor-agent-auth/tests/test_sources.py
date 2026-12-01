# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Where a workload token comes from: detection, each source against its fake, the exchange."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any, ClassVar

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError, _sources, workload_token

from conftest import Clock, FakeServer, exchange_reply, make_jwt

EXCHANGE_PATH = "/v1/auth/token"
GITHUB_PATH = "/_apis/token"


class FakeSvid:
    def __init__(self, token: str) -> None:
        self.token = token


class FakeWorkloadApi:
    """py-spiffe's WorkloadApiClient, replaced at its import boundary."""

    calls: ClassVar[list[dict[str, Any]]] = []
    token: ClassVar[str] = ""

    def __init__(self, socket_path: str | None = None, default_timeout: float | None = None) -> None:
        self.socket_path = socket_path
        self.default_timeout = default_timeout

    def __enter__(self) -> FakeWorkloadApi:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def fetch_jwt_svid(self, audience: set[str], subject: object = None, timeout: float | None = None) -> FakeSvid:
        FakeWorkloadApi.calls.append({"socket": self.socket_path, "audience": audience, "timeout": timeout})
        return FakeSvid(FakeWorkloadApi.token)


@pytest.fixture
def fake_spiffe(monkeypatch: pytest.MonkeyPatch) -> type[FakeWorkloadApi]:
    module = types.ModuleType("spiffe")
    module.WorkloadApiClient = FakeWorkloadApi  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "spiffe", module)
    FakeWorkloadApi.calls = []
    return FakeWorkloadApi


def _jwt(clock: Clock, lifetime: int = 600, **claims: Any) -> str:
    return make_jwt({"sub": "w", "exp": int(clock.now) + lifetime, **claims})


# --------------------------------------------------------------------------- detection


def test_nothing_in_the_environment_is_an_error(clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="no workload identity source found; set source=…"):
        WorkloadAuth()


def test_detection_order_spiffe_then_file_then_github(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_spiffe: type[FakeWorkloadApi], clock: Clock
) -> None:
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1:9/x?a=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "t")
    assert WorkloadAuth().source == "github_actions"
    monkeypatch.setenv("BRUTOR_WORKLOAD_TOKEN_FILE", str(tmp_path / "token"))
    assert WorkloadAuth().source == "file"
    monkeypatch.setenv("SPIFFE_ENDPOINT_SOCKET", "unix:///run/spire/agent.sock")
    assert WorkloadAuth().source == "spiffe"


def test_github_needs_both_variables(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1:9/x?a=1")
    with pytest.raises(WorkloadTokenError, match="no workload identity source found"):
        WorkloadAuth()


@pytest.mark.parametrize(
    "env",
    [
        {"IDENTITY_ENDPOINT": "http://127.0.0.1:9/msi", "IDENTITY_HEADER": "h"},
        {"AWS_ACCESS_KEY_ID": "AKIDFAKE", "AWS_SECRET_ACCESS_KEY": "s"},
        {"GCE_METADATA_HOST": "127.0.0.1:9"},
    ],
)
def test_cloud_sources_are_never_detected(monkeypatch: pytest.MonkeyPatch, env: dict[str, str], clock: Clock) -> None:
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(WorkloadTokenError, match="no workload identity source found"):
        WorkloadAuth()


def test_the_source_variable_chooses_a_cloud_source(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    monkeypatch.setenv("BRUTOR_WORKLOAD_SOURCE", "gcp")
    assert WorkloadAuth().source == "gcp"


def test_an_unknown_source_is_an_error(clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="unknown"):
        WorkloadAuth(source="kerberos")


def test_the_file_source_needs_a_file(clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="BRUTOR_WORKLOAD_TOKEN_FILE"):
        WorkloadAuth(source="file")


# --------------------------------------------------------------------------- each source


def test_spiffe_fetches_a_jwt_svid_for_the_audience(fake_spiffe: type[FakeWorkloadApi], clock: Clock) -> None:
    fake_spiffe.token = _jwt(clock, sub="spiffe://example.org/agent")
    auth = WorkloadAuth(source="spiffe", audience="brutor-gw", spiffe_socket="unix:///tmp/agent.sock", timeout=3.0)
    assert auth.token() == fake_spiffe.token
    assert fake_spiffe.calls == [{"socket": "unix:///tmp/agent.sock", "audience": {"brutor-gw"}, "timeout": 3.0}]


def test_spiffe_reads_the_socket_variable(
    monkeypatch: pytest.MonkeyPatch, fake_spiffe: type[FakeWorkloadApi], clock: Clock
) -> None:
    monkeypatch.setenv("SPIFFE_ENDPOINT_SOCKET", "unix:///run/agent.sock")
    fake_spiffe.token = _jwt(clock)
    WorkloadAuth().token()
    assert fake_spiffe.calls[0]["socket"] == "unix:///run/agent.sock"


def test_spiffe_without_its_extra_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    monkeypatch.setitem(sys.modules, "spiffe", None)
    auth = WorkloadAuth(source="spiffe", spiffe_socket="unix:///tmp/agent.sock")
    with pytest.raises(WorkloadTokenError, match=r"brutor-agent-auth\[spiffe\]"):
        auth.token()


def test_github_actions_asks_for_the_audience(
    monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock
) -> None:
    token = _jwt(clock, sub="repo:o/r:environment:prod")
    server.json("GET", GITHUB_PATH, 200, {"value": token})
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", f"{server.url}{GITHUB_PATH}?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
    assert WorkloadAuth(audience="brutor gw").token() == token
    sent = server.to(GITHUB_PATH)[0]
    assert sent.query == {"api-version": "2.0", "audience": "brutor gw"}
    assert sent.headers["Authorization"] == "bearer request-token"


def test_a_redirect_is_never_followed(monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock) -> None:
    server.route("GET", GITHUB_PATH, lambda _r: (302, {"Location": f"{server.url}/elsewhere"}, b""))
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", f"{server.url}{GITHUB_PATH}?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
    with pytest.raises(WorkloadTokenError, match="302"):
        WorkloadAuth().token()
    assert server.to("/elsewhere") == []


def test_an_oversized_answer_is_refused(monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock) -> None:
    server.text("GET", GITHUB_PATH, 200, "x" * (2 * 1024 * 1024))
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", f"{server.url}{GITHUB_PATH}?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
    with pytest.raises(WorkloadTokenError, match="too large"):
        WorkloadAuth().token()


def test_gcp_asks_the_metadata_server(monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock) -> None:
    path = "/computeMetadata/v1/instance/service-accounts/default/identity"
    token = _jwt(clock, sub="1234567890")
    server.text("GET", path, 200, token)
    monkeypatch.setattr(_sources, "GCP_IDENTITY_URL", f"{server.url}{path}")
    assert WorkloadAuth(source="gcp", audience="brutor").token() == token
    sent = server.to(path)[0]
    assert sent.query == {"audience": "brutor", "format": "full"}
    assert sent.headers["Metadata-Flavor"] == "Google"


def test_gcp_default_endpoint_is_the_metadata_server() -> None:
    assert _sources.GCP_IDENTITY_URL == (
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
    )
    assert _sources.ENTRA_IMDS_URL == "http://169.254.169.254/metadata/identity/oauth2/token"


def test_entra_on_app_service_then_the_exchange(
    monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock
) -> None:
    subject = _jwt(clock, sub="entra-object-id")
    issued = _jwt(clock, 900, sub="agent-1")
    server.json("GET", "/msi/token", 200, {"access_token": subject, "expires_on": str(int(clock.now) + 600)})
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued))
    monkeypatch.setenv("IDENTITY_ENDPOINT", f"{server.url}/msi/token")
    monkeypatch.setenv("IDENTITY_HEADER", "identity-header")
    auth = WorkloadAuth(
        source="entra", entra_resource="api://brutor", gateway_url=server.url + "/", tenant_id="default"
    )
    assert auth.token() == issued
    sent = server.to("/msi/token")[0]
    assert sent.query == {"resource": "api://brutor", "api-version": "2019-08-01"}
    assert sent.headers["X-Identity-Header"] == "identity-header"
    form = dict(server.to(EXCHANGE_PATH)[0].form())
    assert form["subject_token"] == subject
    assert form["subject_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
    assert server.to(EXCHANGE_PATH)[0].headers["X-Tenant-Id"] == "default"


def test_entra_through_imds(monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock) -> None:
    subject = _jwt(clock)
    issued = _jwt(clock, 900, sub="agent-1")
    server.json("GET", "/metadata/identity/oauth2/token", 200, {"access_token": subject})
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued))
    monkeypatch.setattr(_sources, "ENTRA_IMDS_URL", f"{server.url}/metadata/identity/oauth2/token")
    monkeypatch.setenv("BRUTOR_ENTRA_RESOURCE", "api://brutor")
    monkeypatch.setenv("BRUTOR_GATEWAY_URL", server.url)
    assert WorkloadAuth(source="entra").token() == issued
    sent = server.to("/metadata/identity/oauth2/token")[0]
    assert sent.query == {"api-version": "2018-02-01", "resource": "api://brutor"}
    assert sent.headers["Metadata"] == "true"


def test_entra_needs_its_resource(server: FakeServer, clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="BRUTOR_ENTRA_RESOURCE"):
        WorkloadAuth(source="entra", gateway_url=server.url)


@pytest.mark.parametrize("source", ["entra", "aws"])
def test_exchange_only_sources_cannot_turn_the_exchange_off(source: str, clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="exchange"):
        WorkloadAuth(
            source=source,
            exchange=False,
            gateway_url="http://127.0.0.1:9",
            entra_resource="api://b",
            aws_server_id="brutor:default:1",
        )


@pytest.mark.parametrize("source", ["entra", "aws"])
def test_exchange_only_sources_need_the_gateway(source: str, clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="BRUTOR_GATEWAY_URL"):
        WorkloadAuth(source=source, entra_resource="api://b", aws_server_id="brutor:default:1")


def test_aws_needs_the_server_id(clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="BRUTOR_AWS_SERVER_ID"):
        WorkloadAuth(source="aws", gateway_url="http://127.0.0.1:9")


def test_aws_without_credentials_is_an_error(clock: Clock) -> None:
    auth = WorkloadAuth(source="aws", gateway_url="http://127.0.0.1:9", aws_server_id="brutor:default:1")
    with pytest.raises(WorkloadTokenError, match="no AWS credentials"):
        auth.token()


def test_aws_without_its_extra_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    for name in [m for m in sys.modules if m == "botocore" or m.startswith("botocore.")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "botocore", None)
    auth = WorkloadAuth(source="aws", gateway_url="http://127.0.0.1:9", aws_server_id="brutor:default:1")
    with pytest.raises(WorkloadTokenError, match=r"brutor-agent-auth\[aws\]"):
        auth.token()


def test_aws_region_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    auth = WorkloadAuth(source="aws", gateway_url="http://127.0.0.1:9", aws_server_id="brutor:default:1")
    assert auth.aws_region == "eu-west-1"


# --------------------------------------------------------------------------- the exchange and the headers


def test_no_exchange_by_default_for_a_direct_source(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    subject = _jwt(clock)
    f.write_text(subject)
    auth = WorkloadAuth(source="file", token_file=str(f), gateway_url=server.url)
    assert auth.token() == subject
    assert server.requests == []


def test_exchange_true_exchanges_a_direct_source(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(_jwt(clock, 3600))
    issued = _jwt(clock, 900, sub="agent-1")
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued))
    auth = WorkloadAuth(source="file", token_file=str(f), gateway_url=server.url, exchange=True)
    assert auth.token() == issued
    assert auth.expires_at == clock.now + 900


def test_an_expired_subject_is_not_sent(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) - 5}))
    auth = WorkloadAuth(source="file", token_file=str(f), gateway_url=server.url, exchange=True)
    with pytest.raises(WorkloadTokenError, match="expired"):
        auth.token()
    assert server.requests == []


def test_an_unreadable_exchange_answer_is_an_error(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(_jwt(clock))
    server.text("POST", EXCHANGE_PATH, 502, "<html>bad gateway</html>")
    auth = WorkloadAuth(source="file", token_file=str(f), gateway_url=server.url, exchange=True)
    with pytest.raises(WorkloadTokenError) as err:
        auth.token()
    assert err.value.status == 502
    assert err.value.brutor_code is None


def test_an_unreachable_gateway_is_an_error(tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(_jwt(clock))
    auth = WorkloadAuth(source="file", token_file=str(f), gateway_url="http://127.0.0.1:9", exchange=True, timeout=1)
    with pytest.raises(WorkloadTokenError, match="unreachable"):
        auth.token()


def test_headers_name_the_tenant_and_the_group(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    f = tmp_path / "token"
    token = _jwt(clock)
    f.write_text(token)
    monkeypatch.setenv("BRUTOR_WORKLOAD_TOKEN_FILE", str(f))
    monkeypatch.setenv("BRUTOR_TENANT_ID", "default")
    monkeypatch.setenv("BRUTOR_RESOURCE_GROUP", "rg-loans")
    assert WorkloadAuth().headers() == {
        "Authorization": f"Bearer {token}",
        "X-Tenant-ID": "default",
        "X-Resource-Group": "rg-loans",
    }
    assert WorkloadAuth(tenant_id="other", resource_group="").headers() == {
        "Authorization": f"Bearer {token}",
        "X-Tenant-ID": "other",
    }


def test_workload_token_shares_one_instance_per_arguments(tmp_path: Path, clock: Clock) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    ta, tb = _jwt(clock, sub="a"), _jwt(clock, sub="b")
    a.write_text(ta)
    b.write_text(tb)
    assert workload_token(source="file", token_file=str(a)) == ta
    assert workload_token(source="file", token_file=str(b)) == tb
    a.write_text(_jwt(clock, sub="a2"))
    # The same arguments reuse the same instance and so its cached token.
    assert workload_token(source="file", token_file=str(a)) == ta


def test_the_package_exports_its_api() -> None:
    import brutor.auth as pkg

    assert sorted(pkg.__all__) == ["WorkloadAuth", "WorkloadTokenError", "__version__", "workload_token"]
    assert pkg.__version__ == "0.2.0"
    assert not hasattr(sys.modules["brutor"], "__file__") or sys.modules["brutor"].__file__ is None


@pytest.mark.parametrize(
    ("region", "host"),
    [
        (None, "sts.amazonaws.com"),
        ("eu-west-1", "sts.eu-west-1.amazonaws.com"),
        ("us-gov-west-1", "sts.us-gov-west-1.amazonaws.com"),
        ("cn-north-1", "sts.cn-north-1.amazonaws.com.cn"),
        ("cn-northwest-1", "sts.cn-northwest-1.amazonaws.com.cn"),
    ],
)
def test_the_sts_host_is_the_regions_own_partitions(region: str | None, host: str) -> None:
    from brutor.auth._aws import sts_host

    assert sts_host(region) == host


# --------------------------------------------------------------------------- the FIPS STS endpoint


@pytest.mark.parametrize(
    ("region", "host"),
    [
        ("us-east-1", "sts-fips.us-east-1.amazonaws.com"),
        ("us-east-2", "sts-fips.us-east-2.amazonaws.com"),
        ("us-west-1", "sts-fips.us-west-1.amazonaws.com"),
        ("us-west-2", "sts-fips.us-west-2.amazonaws.com"),
        # GovCloud's regional STS endpoints are its FIPS endpoints.
        ("us-gov-west-1", "sts.us-gov-west-1.amazonaws.com"),
        ("us-gov-east-1", "sts.us-gov-east-1.amazonaws.com"),
    ],
)
def test_fips_signs_for_the_regions_fips_endpoint(region: str, host: str) -> None:
    from brutor.auth._aws import sts_host

    assert sts_host(region, fips=True) == host


@pytest.mark.parametrize(
    ("region", "why"),
    [
        (None, "needs AWS_REGION"),
        ("eu-west-1", "no FIPS STS endpoint in eu-west-1"),
        ("ca-central-1", "no FIPS STS endpoint in ca-central-1"),
        ("cn-north-1", "no FIPS STS endpoint in cn-north-1"),
    ],
)
def test_fips_is_refused_where_aws_has_no_fips_endpoint(region: str | None, why: str) -> None:
    from brutor.auth._aws import sts_host

    with pytest.raises(WorkloadTokenError, match=why):
        sts_host(region, fips=True)


def test_fips_comes_from_its_variable_and_is_refused_at_construction(
    monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    common = {"source": "aws", "gateway_url": "http://127.0.0.1:9", "aws_server_id": "brutor:default:1"}
    monkeypatch.setenv("BRUTOR_AWS_STS_FIPS_ENABLED", "true")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    assert WorkloadAuth(**common).aws_sts_fips is True
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    with pytest.raises(WorkloadTokenError, match=r"BRUTOR_AWS_STS_FIPS_ENABLED.*eu-west-1"):
        WorkloadAuth(**common)
    monkeypatch.setenv("BRUTOR_AWS_STS_FIPS_ENABLED", "yes")
    with pytest.raises(WorkloadTokenError, match="BRUTOR_AWS_STS_FIPS_ENABLED must be true or false"):
        WorkloadAuth(**common)
    monkeypatch.delenv("BRUTOR_AWS_STS_FIPS_ENABLED")
    assert WorkloadAuth(**common).aws_sts_fips is False
    # The argument wins over the variable.
    monkeypatch.setenv("AWS_REGION", "us-gov-west-1")
    assert WorkloadAuth(aws_sts_fips=True, **common).aws_sts_fips is True


def test_a_fips_request_is_signed_for_the_fips_host_and_its_region(monkeypatch: pytest.MonkeyPatch) -> None:
    from brutor.auth._aws import signed_get_caller_identity

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFAKEFORTESTS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "not-a-secret")
    req = signed_get_caller_identity(server_id="brutor:default:1", region="us-east-2", fips=True)
    assert req["url"] == "https://sts-fips.us-east-2.amazonaws.com/"
    assert req["headers"]["Host"] == "sts-fips.us-east-2.amazonaws.com"
    assert "/us-east-2/sts/aws4_request" in req["headers"]["Authorization"]
