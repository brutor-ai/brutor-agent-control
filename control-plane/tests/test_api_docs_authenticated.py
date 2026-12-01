# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Control Plane's API description is for administrators only.

`/openapi.json` (the whole admin API, every route and model) and `/docs`
(the interactive page over it) answer 401 without a session; a bearer token
or the console's session cookie opens both. There is no `/redoc` and no
OAuth redirect page.
"""

import pytest
from fastapi.testclient import TestClient

from tests.app_factory import create_app


@pytest.fixture(scope="module")
def client():
    return TestClient(create_app())


@pytest.mark.parametrize("path", ["/openapi.json", "/docs"])
def test_without_a_session_the_description_is_refused(client, path):
    response = client.get(path)
    assert response.status_code == 401
    assert "paths" not in response.text and "swagger" not in response.text.lower()


@pytest.mark.parametrize("path", ["/openapi.json", "/docs"])
def test_a_bad_token_is_refused(client, path):
    assert client.get(path, headers={"Authorization": "Bearer not-a-token"}).status_code == 401


def test_the_other_built_in_pages_are_gone():
    from fastapi.routing import iter_route_contexts

    paths = {context.path or context.original_route.path for context in iter_route_contexts(create_app().router.routes)}
    assert {"/openapi.json", "/docs"} <= paths
    assert not paths & {"/redoc", "/docs/oauth2-redirect"}


def test_an_administrator_opens_both_with_a_token_or_the_console_cookie(monkeypatch):
    from app.api.v1.endpoints.api_docs import create_api_docs_router
    from tests.admin_endpoint_harness import PASSWORD, build_admin_harness

    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", "https://admin.suite.test")
    h = build_admin_harness([])
    try:
        h.app.include_router(create_api_docs_router())
        document = h.client.get("/openapi.json", headers=h.headers("t1"))
        assert document.status_code == 200 and "/v1/admin/users/tenant/login" in document.json()["paths"]
        assert "swagger" in h.client.get("/docs", headers=h.headers("t1")).text.lower()

        browser = TestClient(h.app, base_url="https://testserver", headers={"Origin": "https://admin.suite.test"})
        signed_in = browser.post(
            "/v1/admin/users/tenant/login", json={"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}
        )
        assert signed_in.status_code == 200
        assert browser.get("/openapi.json").status_code == 200
    finally:
        h.close()
