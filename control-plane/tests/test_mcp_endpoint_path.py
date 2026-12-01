# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server's ``mcp_endpoint_path`` is joined onto its ``base_url`` by the
Core Gateway (`services/mcp_upstream_url.rs`). A path such as
``@169.254.169.254/latest`` would, concatenated, make the IP literal the host
(``https://a.example@169.254.169.254/latest``), past the outbound policy's check
of the base (R2-rv1-1). The Control Plane refuses any endpoint path that is not
a plain path when it is saved, on every write path: the admin API's models, the
deployment models, and the ORM column itself.
"""

import pytest
from pydantic import ValidationError

from app.api.v1.models.admin.mcp_server import ServerCreateRequest, ServerUpdateRequest
from app.database.models.mcp_server import MCPServer
from app.services import outbound_policy as op

# The same table as the Core Gateway's `mcp_upstream_url` tests.
HOSTILE = [
    "@127.0.0.1/",
    "@127.0.0.1:9200/_cat",
    "@169.254.169.254/latest",
    "@169.254.169.254/latest/meta-data/",
    "@[::1]/",
    "%40127.0.0.1/",
    "%40169.254.169.254/latest",
    "\\@127.0.0.1/",
    "\\\\@127.0.0.1/",
    "/..;@127.0.0.1/",
    "/..;/@169.254.169.254/",
    "//127.0.0.1/",
    "//169.254.169.254/latest",
    "/\\169.254.169.254/",
    "\\169.254.169.254/",
    ":@127.0.0.1/",
    "user:pw@127.0.0.1/",
    "?@127.0.0.1/",
    "#@127.0.0.1/",
    "/mcp?x=@127.0.0.1",
    "/mcp#@127.0.0.1",
    "/mcp/../../admin",
    "/mcp/%2e%2e/admin",
    "/%2e%2e/admin",
    "/.well-known/oauth-protected-resource",
    "/mcp%2f..%2fadmin",
    "/mcp%5cadmin",
    "/mcp%3fq",
    "/mcp%23f",
    "/mcp%25252e%25252e",
    "/mcp%09",
    "/mcp\t",
    "/\t../admin",
    "/mcp\n",
    "/mcp\r\n@127.0.0.1",
    "/mcp ",
    "/mcp%zz",
    "/mcp%4",
    "/mcp/[::1]",
    "/mcp//x",
    "//",
    "///",
]

PLAIN = ["", "/", "/mcp", "mcp", "/mcp/", "/api/v1/mcp", "/a:b;c=d/e~f", "/caf%C3%BC", "/report.v1"]


@pytest.mark.parametrize("path", HOSTILE)
def test_a_hostile_endpoint_path_is_refused(path):
    assert op.check_mcp_endpoint_path(path), path


@pytest.mark.parametrize("path", PLAIN)
def test_a_plain_endpoint_path_is_accepted(path):
    assert op.check_mcp_endpoint_path(path) is None, path


@pytest.mark.parametrize("path", ["@169.254.169.254/latest", "%40127.0.0.1/", "/..;@127.0.0.1/", "\\\\@127.0.0.1/"])
def test_the_admin_api_refuses_it_on_create_and_update(path):
    with pytest.raises(ValidationError, match="plain path"):
        ServerCreateRequest(name="s", base_url="https://a.example", mcp_endpoint_path=path)
    with pytest.raises(ValidationError, match="plain path"):
        ServerUpdateRequest(mcp_endpoint_path=path)
    assert ServerCreateRequest(name="s", base_url="https://a.example", mcp_endpoint_path="/mcp").mcp_endpoint_path == "/mcp"
    assert ServerUpdateRequest(mcp_endpoint_path=None).mcp_endpoint_path is None


def test_no_writer_stores_one():
    """Catalog installs and deployments write the column directly: the ORM
    refuses the value whoever writes it."""
    server = MCPServer(id="s", tenant_id="t", name="s", base_url="https://a.example")
    server.mcp_endpoint_path = "/mcp"
    with pytest.raises(ValueError, match="plain path"):
        server.mcp_endpoint_path = "@169.254.169.254/latest"
    with pytest.raises(ValueError, match="plain path"):
        MCPServer(id="s2", tenant_id="t", name="s2", base_url="https://a.example", mcp_endpoint_path="%40127.0.0.1/")

