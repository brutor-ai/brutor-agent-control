# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The credential a skill source reads its repository with.

A tenant's source reads its repository with the tenant's own credential,
stored encrypted on the source by the encryption service, or with none. The
platform token (`BRUTOR_GITHUB_TOKEN`) reads only public repositories the
operator lists in `BRUTOR_SKILL_SOURCE_PLATFORM_REPOS`, and never a
tenant's other repository: a tenant that names a repository the platform
token can read gets nothing of it.

Held here, over HTTP against a stand-in for GitHub:

* a credential is tested against the repository when it is saved, its scope
  shown, its value never returned or logged; a rotation gives it a new
  reference, and it goes with the source;
* a source with no credential whose repository is not public is refused,
  at save and at sync;
* the platform token is never sent for a source that is not allow-listed,
  nor for an allow-listed repository that is private;
* tenant A neither reads, tests, rotates nor syncs with tenant B's
  credential;
* every sync is audited with the reference of the credential it used.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os

import httpx
import pytest

os.environ.setdefault("DATABASE_URL", "postgresql://test:test@127.0.0.1:1/test")
os.environ.setdefault("ENCRYPTION_KEY", "a" * 44 + "=")

from app.api.v1.endpoints.admin.skill_sources import create_skill_sources_admin_router  # noqa: E402
from app.core import validation_errors  # noqa: E402
from app.core.logging_system import BrutorLogger  # noqa: E402
from app.database.models.admin import TenantAdminAuditLog  # noqa: E402
from app.database.models.skill_source import SkillSource  # noqa: E402
from app.services.config_manager import ConfigManager  # noqa: E402
from app.services.oauth.encryption_service import EncryptionService  # noqa: E402
from app.services.skill_source_sync import credentials as credentials_module  # noqa: E402
from app.services.skill_source_sync.credentials import credential_row  # noqa: E402
from app.services.skill_source_sync import scheduler  # noqa: E402
from tests.admin_endpoint_harness import build_admin_harness  # noqa: E402

# Test values only, short of any real token's shape.
TOKEN_A = "ghp_tenantAreads"
TOKEN_B = "github_pat_tenantBreads"
PLATFORM = "ghp_platformreads"
WRONG = "ghp_revokedtoken"

PRIVATE_A = "acme-a/private-skills"
PRIVATE_B = "acme-b/private-skills"
PUBLIC = "anthropics/skills"
PUBLIC_OTHER = "someone/public-skills"
PRIVATE_LISTED = "operator/private-but-listed"

SKILL_MD = "---\nname: hello\ndescription: Says hello\n---\n# Hello\n"


class FakeGithub:
    """GitHub's REST API, as far as the sync and the save use it. A private
    repository is a 404 to every caller but its readers (as on GitHub); an
    unknown token is a 401."""

    def __init__(self):
        self.repos = {
            PRIVATE_A: {"private": True, "readers": {TOKEN_A}},
            PRIVATE_B: {"private": True, "readers": {TOKEN_B, PLATFORM}},
            PUBLIC: {"private": False, "readers": set()},
            PUBLIC_OTHER: {"private": False, "readers": set()},
            PRIVATE_LISTED: {"private": True, "readers": {PLATFORM}},
        }
        self.known = {TOKEN_A, TOKEN_B, PLATFORM}
        self.requests = []  # (path, token or None)

    def handler(self, request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization")
        token = auth.removeprefix("Bearer ") if auth else None
        path = request.url.path
        self.requests.append((path, token))
        if token is not None and token not in self.known:
            return httpx.Response(401, json={"message": "Bad credentials"})
        parts = path.split("/")
        # /repos/{owner}/{repo}[/git/trees/{ref} | /git/blobs/{sha}]
        full = f"{parts[2]}/{parts[3]}"
        repo = self.repos.get(full)
        if repo is None or (repo["private"] and token not in repo["readers"]):
            return httpx.Response(404, json={"message": "Not Found"})
        headers = {}
        if token and token.startswith("ghp_"):
            headers["X-OAuth-Scopes"] = "repo, read:org"
        if len(parts) == 4:
            return httpx.Response(
                200,
                headers=headers,
                json={
                    "full_name": full,
                    "private": repo["private"],
                    "permissions": {"admin": False, "push": False, "pull": True},
                },
            )
        if parts[4:6] == ["git", "trees"]:
            return httpx.Response(
                200,
                json={
                    "sha": "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00",  # a commit (40 hex)
                    "truncated": False,
                    "tree": [{"path": "skills/hello/SKILL.md", "type": "blob", "sha": "b10b", "size": len(SKILL_MD)}],
                },
            )
        if parts[4:6] == ["git", "blobs"]:
            return httpx.Response(
                200, json={"content": base64.b64encode(SKILL_MD.encode()).decode(), "encoding": "base64"}
            )
        return httpx.Response(404, json={"message": "Not Found"})

    def tokens_sent_for(self, full: str):
        return {token for path, token in self.requests if path.startswith(f"/repos/{full}")}

    def all_tokens_sent(self):
        return {token for _, token in self.requests}


@pytest.fixture()
def github(monkeypatch):
    fake = FakeGithub()
    # GitHub's stand-in in place of the outbound client's network.
    monkeypatch.setattr(
        credentials_module, "outbound_client",
        lambda **kwargs: httpx.Client(transport=httpx.MockTransport(fake.handler), **kwargs),
    )
    return fake


@pytest.fixture()
def platform_token(monkeypatch):
    monkeypatch.setenv("BRUTOR_GITHUB_TOKEN", PLATFORM)
    monkeypatch.setenv("BRUTOR_SKILL_SOURCE_PLATFORM_REPOS", f"{PUBLIC},{PRIVATE_LISTED}")


def _encryption():
    return EncryptionService(config_manager=ConfigManager(validate=False))


def _open(row) -> str:
    """The credential stored on `row`, opened for that row."""
    return _encryption().open_row(credential_row(row), row.credential_ciphertext)


@pytest.fixture()
def h(monkeypatch, github):
    log = BrutorLogger("test-skill-source-credentials")
    harness = build_admin_harness(
        [create_skill_sources_admin_router(log, encryption_service=_encryption())],
        logger_name="test-skill-source-credentials",
    )
    # As the application factory does: a refused body is answered without
    # its secrets.
    validation_errors.install(harness.app)
    # The sync opens its sessions through the scheduler's session factory.
    monkeypatch.setattr(scheduler, "SessionLocal", harness.Factory)
    # The save route starts no sync of its own in these tests.
    monkeypatch.setattr(scheduler, "trigger_sync_now", lambda _id: None)
    yield harness
    harness.close()


def _create(h, tenant, full, token=None, **extra):
    body = {"name": full, "repo_url": f"https://github.com/{full}", **extra}
    if token is not None:
        body["github_token"] = token
    return h.client.post("/v1/admin/skill-sources", json=body, headers=h.headers(tenant))


def _row(h, source_id) -> SkillSource:
    with h.Factory() as s:
        row = s.get(SkillSource, source_id)
        if row is not None:
            s.expunge(row)
        return row


def _sync(h, github, source_id):
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(github.handler)) as client:
            await scheduler._sync_one_source(client, source_id)

    asyncio.run(run())
    return _row(h, source_id)


def _sync_audits(h, source_id):
    with h.Factory() as s:
        rows = (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.action == "skill_source_sync", TenantAdminAuditLog.resource_id == source_id)
            .all()
        )
        return [(r.tenant_id, r.success, r.details) for r in rows]


def _no_secret_in(text: str):
    for secret in (TOKEN_A, TOKEN_B, PLATFORM, WRONG):
        assert secret not in text


# -- saving a credential --------------------------------------------------------------


def test_a_credential_is_tested_against_the_repository_when_saved_and_never_returned(h, github, caplog):
    caplog.set_level(logging.DEBUG)
    r = _create(h, "t1", PRIVATE_A, TOKEN_A)
    assert r.status_code == 201, r.text
    _no_secret_in(r.text)
    body = r.json()
    cred = body["credential"]
    assert cred["state"] == "valid"
    assert cred["ref"].startswith("skc-")
    assert cred["token_kind"] == "classic personal access token"
    assert cred["scope"] == {
        "repository": PRIVATE_A,
        "repository_private": True,
        "permissions": ["pull"],
        "token_scopes": ["repo", "read:org"],
        "expires_at": None,
    }
    assert "github_token_secret_ref" not in body
    # Tested with the tenant's token, against that repository.
    assert github.tokens_sent_for(PRIVATE_A) == {TOKEN_A}
    # Stored encrypted, by the installation's encryption service.
    row = _row(h, body["id"])
    assert row.credential_ciphertext and TOKEN_A not in row.credential_ciphertext
    assert _encryption().open_row(credential_row(row), row.credential_ciphertext) == TOKEN_A
    # Neither the list, the read, the audit trail nor a log line carries it.
    _no_secret_in(h.client.get("/v1/admin/skill-sources", headers=h.headers("t1")).text)
    _no_secret_in(h.client.get(f"/v1/admin/skill-sources/{body['id']}", headers=h.headers("t1")).text)
    with h.Factory() as s:
        _no_secret_in(json.dumps([a.details for a in s.query(TenantAdminAuditLog).all()], default=str))
    _no_secret_in(caplog.text)


def test_a_credential_github_rejects_is_refused_and_nothing_is_saved(h, github):
    r = _create(h, "t1", PRIVATE_A, WRONG)
    assert r.status_code == 422, r.text
    _no_secret_in(r.text)
    assert "rejected" in r.json()["detail"]
    with h.Factory() as s:
        assert s.query(SkillSource).count() == 0


def test_a_credential_that_cannot_read_the_repository_is_refused(h, github):
    r = _create(h, "t1", PRIVATE_B, TOKEN_A)
    assert r.status_code == 422, r.text
    assert "cannot read" in r.json()["detail"]
    with h.Factory() as s:
        assert s.query(SkillSource).count() == 0


def test_the_old_secret_reference_field_is_refused(h, github):
    r = h.client.post(
        "/v1/admin/skill-sources",
        json={"name": "x", "repo_url": f"https://github.com/{PUBLIC}", "github_token_secret_ref": "arn:x"},
        headers=h.headers("t1"),
    )
    assert r.status_code == 422, r.text


def test_a_validation_refusal_does_not_echo_the_token(h, github):
    r = h.client.post(
        "/v1/admin/skill-sources",
        json={"name": "", "repo_url": f"https://github.com/{PRIVATE_A}", "github_token": TOKEN_A},
        headers=h.headers("t1"),
    )
    assert r.status_code == 422
    _no_secret_in(r.text)


# -- a source without a credential -------------------------------------------------


def test_a_private_repository_without_a_credential_is_refused_at_save(h, github, platform_token):
    r = _create(h, "t1", PRIVATE_B)
    assert r.status_code == 422, r.text
    assert "credential" in r.json()["detail"]
    # Probed without any token: the platform token is not a tenant's.
    assert github.tokens_sent_for(PRIVATE_B) == {None}
    with h.Factory() as s:
        assert s.query(SkillSource).count() == 0


def test_a_public_repository_without_a_credential_is_saved_with_the_credential_not_set(h, github):
    r = _create(h, "t1", PUBLIC_OTHER)
    assert r.status_code == 201, r.text
    assert r.json()["credential"] == {
        "state": "not_set",
        "ref": None,
        "token_kind": None,
        "scope": None,
        "checked_at": None,
        "error": None,
    }
    assert r.json()["platform_token_allowed"] is False


def test_a_source_whose_repository_went_private_is_refused_at_sync(h, github, platform_token):
    r = _create(h, "t1", PUBLIC_OTHER)
    source_id = r.json()["id"]
    github.repos[PUBLIC_OTHER] = {"private": True, "readers": {PLATFORM}}
    github.requests.clear()
    row = _sync(h, github, source_id)
    assert row.status == "failed"
    assert "credential" in row.sync_error
    assert github.all_tokens_sent() == {None}
    assert row.last_sync_credential_ref == "anonymous"


# -- the platform token ------------------------------------------------------------------


def test_the_platform_token_is_never_sent_for_a_source_that_is_not_allow_listed(h, github, platform_token):
    source_id = _create(h, "t1", PUBLIC_OTHER).json()["id"]
    github.requests.clear()
    row = _sync(h, github, source_id)
    assert row.status == "idle", row.sync_error
    assert PLATFORM not in github.all_tokens_sent()
    assert github.all_tokens_sent() == {None}
    assert row.last_sync_credential_ref == "anonymous"


def test_the_platform_token_serves_an_allow_listed_public_repository(h, github, platform_token):
    r = _create(h, "t1", PUBLIC)
    assert r.json()["platform_token_allowed"] is True
    github.requests.clear()
    row = _sync(h, github, r.json()["id"])
    assert row.status == "idle", row.sync_error
    assert github.all_tokens_sent() == {PLATFORM}
    assert row.last_sync_credential_ref == "platform:BRUTOR_GITHUB_TOKEN"


def test_the_platform_token_does_not_serve_an_allow_listed_repository_that_is_private(h, github, platform_token):
    # Saved while it was public; it turned private since.
    github.repos[PRIVATE_LISTED]["private"] = False
    source_id = _create(h, "t1", PRIVATE_LISTED).json()["id"]
    github.repos[PRIVATE_LISTED]["private"] = True
    row = _sync(h, github, source_id)
    assert row.status == "failed"
    assert "public" in row.sync_error
    # Asked about the repository only: nothing of its content was read.
    assert not any("/git/" in path for path, token in github.requests if token == PLATFORM)
    with h.Factory() as s:
        assert s.get(SkillSource, source_id).discovered_skill_count == 0


def test_a_tenant_credential_wins_over_the_platform_token_on_an_allow_listed_repository(h, github, platform_token):
    github.known.add("ghp_ownpublic")
    source_id = _create(h, "t1", PUBLIC, "ghp_ownpublic").json()["id"]
    github.requests.clear()
    row = _sync(h, github, source_id)
    assert row.status == "idle", row.sync_error
    assert github.all_tokens_sent() == {"ghp_ownpublic"}
    assert row.last_sync_credential_ref == row.credential_ref


# -- tenants ----------------------------------------------------------------------------------


def test_tenant_a_cannot_read_test_rotate_or_clear_tenant_b_credential(h, github):
    b_id = _create(h, "t2", PRIVATE_B, TOKEN_B).json()["id"]
    b_ref = _row(h, b_id).credential_ref
    for method, path, body in (
        ("get", f"/v1/admin/skill-sources/{b_id}", None),
        ("post", f"/v1/admin/skill-sources/{b_id}/credential/test", None),
        ("patch", f"/v1/admin/skill-sources/{b_id}", {"github_token": TOKEN_A}),
        ("patch", f"/v1/admin/skill-sources/{b_id}", {"clear_github_token": True}),
        ("post", f"/v1/admin/skill-sources/{b_id}/refresh", None),
        ("delete", f"/v1/admin/skill-sources/{b_id}", None),
    ):
        kwargs = {"headers": h.headers("t1")}
        if body is not None:
            kwargs["json"] = body
        r = getattr(h.client, method)(path, **kwargs)
        assert r.status_code == 404, (method, path, r.text)
        _no_secret_in(r.text)
    listed = h.client.get("/v1/admin/skill-sources", headers=h.headers("t1")).json()
    assert listed["total"] == 0
    row = _row(h, b_id)
    assert row.credential_ref == b_ref
    assert _encryption().open_row(credential_row(row), row.credential_ciphertext) == TOKEN_B


def test_tenant_a_cannot_sync_tenant_b_private_repository(h, github, platform_token):
    # B reads its private repository with its own credential; the platform
    # token can read it too.
    b_id = _create(h, "t2", PRIVATE_B, TOKEN_B).json()["id"]
    assert _sync(h, github, b_id).status == "idle"

    # A names the same repository: refused at save without a credential...
    r = _create(h, "t1", PRIVATE_B)
    assert r.status_code == 422, r.text
    # ...and with A's own, which cannot read it.
    r = _create(h, "t1", PRIVATE_B, TOKEN_A)
    assert r.status_code == 422, r.text

    # A row of A's for it, however it got there, syncs with neither B's
    # credential nor the platform token, and reads nothing.
    h.seed(lambda s: s.add(SkillSource(id="sks-a-steal", tenant_id="t1", name="steal",
                                       repo_url=f"https://github.com/{PRIVATE_B}", git_ref="main")))
    github.requests.clear()
    row = _sync(h, github, "sks-a-steal")
    assert row.status == "failed"
    assert github.all_tokens_sent() == {None}
    assert not any("/git/" in path for path, _ in github.requests)
    assert row.discovered_skill_count == 0


# -- rotation, clearing, deletion, re-testing --------------------------------------------


def test_a_rotation_tests_the_new_credential_and_gives_it_a_new_reference(h, github):
    created = _create(h, "t1", PRIVATE_A, TOKEN_A).json()
    first_ref = created["credential"]["ref"]
    github.repos[PRIVATE_A]["readers"].add("ghp_rotatedA")
    github.known.add("ghp_rotatedA")
    r = h.client.patch(f"/v1/admin/skill-sources/{created['id']}", json={"github_token": "ghp_rotatedA"},
                       headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert "ghp_rotatedA" not in r.text
    assert r.json()["credential"]["state"] == "valid"
    assert r.json()["credential"]["ref"] != first_ref
    assert _open(_row(h, created["id"])) == "ghp_rotatedA"
    with h.Factory() as s:
        audit = s.query(TenantAdminAuditLog).filter(TenantAdminAuditLog.action == "skill_source_update").one()
        assert audit.details["credential"] == {"action": "rotated", "ref": r.json()["credential"]["ref"],
                                               "previous_ref": first_ref}
        assert "ghp_rotatedA" not in json.dumps(audit.details)

    # A rotation to a token GitHub refuses keeps the stored one.
    r = h.client.patch(f"/v1/admin/skill-sources/{created['id']}", json={"github_token": WRONG},
                       headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    _no_secret_in(r.text)
    assert _open(_row(h, created["id"])) == "ghp_rotatedA"


def test_clearing_the_credential_of_a_private_repository_is_refused(h, github):
    source_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]
    r = h.client.patch(f"/v1/admin/skill-sources/{source_id}", json={"clear_github_token": True},
                       headers=h.headers("t1"))
    assert r.status_code == 422, r.text
    assert _row(h, source_id).credential_ciphertext is not None


def test_clearing_the_credential_of_a_public_repository_removes_it(h, github):
    github.known.add("ghp_ownpublic")
    source_id = _create(h, "t1", PUBLIC_OTHER, "ghp_ownpublic").json()["id"]
    r = h.client.patch(f"/v1/admin/skill-sources/{source_id}", json={"clear_github_token": True},
                       headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["credential"]["state"] == "not_set"
    row = _row(h, source_id)
    assert row.credential_ciphertext is None and row.credential_ref is None and row.credential_scope is None


def test_a_token_and_a_clear_together_are_refused(h, github):
    source_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]
    r = h.client.patch(f"/v1/admin/skill-sources/{source_id}",
                       json={"clear_github_token": True, "github_token": TOKEN_A}, headers=h.headers("t1"))
    assert r.status_code == 422
    _no_secret_in(r.text)


def test_the_credential_is_deleted_with_the_source(h, github):
    source_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]
    assert h.client.delete(f"/v1/admin/skill-sources/{source_id}", headers=h.headers("t1")).status_code == 204
    with h.Factory() as s:
        assert s.query(SkillSource).count() == 0


def test_a_revoked_credential_is_shown_invalid_by_a_test_and_its_sync_is_refused(h, github, platform_token):
    source_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]
    github.known.discard(TOKEN_A)
    r = h.client.post(f"/v1/admin/skill-sources/{source_id}/credential/test", headers=h.headers("t1"))
    assert r.status_code == 200, r.text
    assert r.json()["credential"]["state"] == "invalid"
    assert "rejected" in r.json()["credential"]["error"]
    github.requests.clear()
    row = _sync(h, github, source_id)
    assert row.status == "failed"
    assert "invalid" in row.sync_error
    # No fallback: nothing at all was sent.
    assert github.requests == []


def test_a_credential_github_rejects_during_a_sync_is_marked_invalid(h, github, platform_token):
    source_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]
    github.known.discard(TOKEN_A)
    github.requests.clear()
    row = _sync(h, github, source_id)
    assert row.status == "failed"
    assert row.credential_status == "invalid"
    assert github.all_tokens_sent() == {TOKEN_A}


def test_a_credential_that_does_not_decrypt_is_never_replaced_by_another(h, github, platform_token):
    source_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]

    def corrupt(s):
        s.get(SkillSource, source_id).credential_ciphertext = "not-a-ciphertext"

    h.seed(corrupt)
    github.requests.clear()
    row = _sync(h, github, source_id)
    assert row.status == "failed"
    assert "decrypt" in row.sync_error
    assert github.requests == []
    # Shown invalid, with the reason, until it is saved again.
    assert row.credential_status == "invalid"
    assert "decrypt" in row.credential_error


def test_a_test_of_a_source_without_a_credential_is_refused(h, github):
    source_id = _create(h, "t1", PUBLIC_OTHER).json()["id"]
    r = h.client.post(f"/v1/admin/skill-sources/{source_id}/credential/test", headers=h.headers("t1"))
    assert r.status_code == 409


# -- the audit of a sync ----------------------------------------------------------------------


def test_every_sync_is_audited_with_the_reference_of_its_credential(h, github, platform_token):
    a_id = _create(h, "t1", PRIVATE_A, TOKEN_A).json()["id"]
    ref = _row(h, a_id).credential_ref
    row = _sync(h, github, a_id)
    assert row.status == "idle", row.sync_error
    assert row.last_sync_credential_ref == ref
    audits = _sync_audits(h, a_id)
    assert len(audits) == 1
    tenant_id, success, details = audits[0]
    assert tenant_id == "t1" and success is True
    assert details["credential_ref"] == ref
    assert details["credential_source"] == "tenant"
    _no_secret_in(json.dumps(details))

    # A refused sync is audited too.
    github.known.discard(TOKEN_A)
    _sync(h, github, a_id)
    audits = _sync_audits(h, a_id)
    assert [a[1] for a in audits] == [True, False]
    _no_secret_in(json.dumps([a[2] for a in audits]))


# -- the resolution, without HTTP -------------------------------------------------------------


def test_resolution_reads_only_the_row_own_credential(monkeypatch):
    monkeypatch.setenv("BRUTOR_GITHUB_TOKEN", PLATFORM)
    monkeypatch.delenv("BRUTOR_SKILL_SOURCE_PLATFORM_REPOS", raising=False)
    enc = _encryption()
    own = SkillSource(id="s1", tenant_id="t1", repo_url=f"https://github.com/{PRIVATE_A}",
                      credential_ref="skc-1", credential_status="valid")
    own.credential_ciphertext = enc.seal_row(credential_row(own), TOKEN_A)
    none = SkillSource(id="s2", tenant_id="t1", repo_url=f"https://github.com/{PUBLIC}")
    resolved = credentials_module.resolve_for_sync(own, enc)
    assert (resolved.token, resolved.ref, resolved.source) == (TOKEN_A, "skc-1", "tenant")
    assert TOKEN_A not in repr(resolved)
    resolved = credentials_module.resolve_for_sync(none, enc)
    assert (resolved.token, resolved.ref, resolved.source) == (None, "anonymous", "anonymous")


def test_the_allow_list_matches_whole_repository_names_only(monkeypatch):
    monkeypatch.setenv("BRUTOR_SKILL_SOURCE_PLATFORM_REPOS", "Anthropics/Skills")
    allowed = credentials_module.platform_token_allowed
    assert allowed("https://github.com/anthropics/skills")
    assert allowed("https://github.com/anthropics/skills.git")
    assert not allowed("https://github.com/anthropics/skills-private")
    assert not allowed("https://github.com/anthropics-evil/skills")
    monkeypatch.delenv("BRUTOR_SKILL_SOURCE_PLATFORM_REPOS")
    assert not allowed("https://github.com/anthropics/skills")


def test_a_credential_copied_to_another_source_does_not_open_there():
    # Sealed for its own source row: a ciphertext copied into another
    # source (or another tenant's) is refused, never used.
    enc = _encryption()
    own = SkillSource(id="s1", tenant_id="t1", repo_url=f"https://github.com/{PRIVATE_A}",
                      credential_ref="skc-1", credential_status="valid")
    own.credential_ciphertext = enc.seal_row(credential_row(own), TOKEN_A)
    for other in (SkillSource(id="s9", tenant_id="t1"), SkillSource(id="s1", tenant_id="t2")):
        other.credential_ciphertext = own.credential_ciphertext
        with pytest.raises(credentials_module.CredentialRefused):
            credentials_module.open_credential(enc, other)
