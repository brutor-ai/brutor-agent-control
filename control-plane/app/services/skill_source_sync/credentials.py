# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The credential a skill source reads its repository with.

Three kinds, decided per source and never mixed:

* **the tenant's own**: a GitHub token saved on the source, kept as
  ciphertext of the installation's encryption service, like every other
  stored secret (a model's API key, an MCP server's static token). It is
  tested against the repository when it is saved, and its reference
  (`credential_ref`, new at every save) is what the audit trail records;
* **the platform token** (`BRUTOR_GITHUB_TOKEN`): only for a source whose
  repository the operator lists in `BRUTOR_SKILL_SOURCE_PLATFORM_REPOS`,
  and only while GitHub reports that repository public. It is never sent for
  any other source: an operator's token can read repositories no tenant
  should, and a tenant naming one must get nothing of it;
* **none**: a public repository, read anonymously.

A source with a credential that is invalid, or that does not decrypt, is not
synced: nothing replaces the tenant's credential. A source without one whose
repository is not visible anonymously is refused, when it is saved and when
it is synced.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx
from app.services.outbound_http import outbound_client
from ulid import ULID

from app.env_vars import BRUTOR_GITHUB_TOKEN, BRUTOR_SKILL_SOURCE_PLATFORM_REPOS
from app.services.keyring.context import Row
from app.services.skill_source_sync.github_walker import (
    GITHUB_API_BASE,
    GithubError,
    _raise_for_rate_limit,
    github_headers,
    parse_github_url,
)

PLATFORM_REF = f"platform:{BRUTOR_GITHUB_TOKEN.name}"
ANONYMOUS_REF = "anonymous"

SOURCE_TENANT = "tenant"
SOURCE_PLATFORM = "platform"
SOURCE_ANONYMOUS = "anonymous"


UNREADABLE = (
    "the source's credential cannot be decrypted with this control plane's encryption key "
    "(ENCRYPTION_KEY), so the repository was not read. Save the credential again."
)
NO_ENCRYPTION = (
    "a credential cannot be stored: this control plane has no encryption service "
    "(ENCRYPTION_KEY), and a credential is never stored in clear. Nothing was saved."
)


class CredentialRefused(GithubError):
    """The sync is refused by the credential rules: nothing was read."""


class CredentialRejected(GithubError):
    """GitHub refused the token itself (401)."""


class RepositoryNotVisible(GithubError):
    """GitHub shows the caller no such repository (404, or a 403 that is not
    a rate limit): it does not exist, or it is private and the caller cannot
    read it. GitHub does not say which."""


@dataclass(frozen=True)
class ResolvedCredential:
    """What a sync reads with. `ref` is what is recorded; `token` never is."""

    token: Optional[str] = field(repr=False)
    ref: str
    source: str


@dataclass(frozen=True)
class RepoAccess:
    """What GitHub says of a repository to one caller."""

    private: bool
    permissions: List[str]
    token_scopes: Optional[List[str]]
    expires_at: Optional[str]
    #: `owner/repository` as GitHub says it now: another one than was asked
    #: for when the repository was renamed or moved.
    full_name: Optional[str] = None

    @property
    def canonical_url(self) -> Optional[str]:
        return f"https://github.com/{self.full_name}" if self.full_name else None

    def scope(self, repository: str, token: str) -> Dict[str, Any]:
        """The scope as it is stored on the source and shown. The token's
        kind comes from its prefix, never from more of it."""
        return {
            "token_kind": token_kind(token),
            "repository": repository,
            "repository_private": self.private,
            "permissions": self.permissions,
            "token_scopes": self.token_scopes,
            "expires_at": self.expires_at,
        }


def repository_name(repo_url: str) -> str:
    owner, repo = parse_github_url(repo_url)
    return f"{owner}/{repo}"


def platform_token_allowed(repo_url: Optional[str]) -> bool:
    """Whether the operator lists this source's repository for the platform
    token: the whole `owner/repo`, ignoring case."""
    if not repo_url:
        return False
    try:
        name = repository_name(repo_url).lower()
    except GithubError:
        return False
    return name in {item.lower() for item in BRUTOR_SKILL_SOURCE_PLATFORM_REPOS.items()}


def new_ref() -> str:
    return f"skc-{ULID()}"


_TOKEN_KINDS = (
    ("github_pat_", "fine-grained personal access token"),
    ("ghp_", "classic personal access token"),
    ("gho_", "OAuth access token"),
    ("ghu_", "GitHub App user access token"),
    ("ghs_", "GitHub App installation access token"),
)


def token_kind(token: str) -> str:
    for prefix, kind in _TOKEN_KINDS:
        if token.startswith(prefix):
            return kind
    return "token of an unrecognised kind"


def credential_row(row: Any) -> Row:
    """The row a source's credential is sealed for: the skill source row."""
    return Row("skill_sources", "credential_ciphertext", str(row.id), row.tenant_id)


def open_credential(encryption_service: Any, row: Any) -> str:
    """The stored credential of the source `row` in clear. Raises
    `CredentialRefused` when it cannot be read (another key, another row):
    the stored value itself is never used."""
    if encryption_service is None:
        raise CredentialRefused(UNREADABLE)
    try:
        return encryption_service.open_row(credential_row(row), row.credential_ciphertext)
    except Exception:
        raise CredentialRefused(UNREADABLE) from None


def seal(encryption_service: Any, row: Any, token: str) -> str:
    """`token` sealed for the source `row`'s credential."""
    if encryption_service is None:
        raise CredentialRefused(NO_ENCRYPTION)
    return encryption_service.seal_row(credential_row(row), token)


def resolve_for_sync(row: Any, encryption_service: Any) -> ResolvedCredential:
    """The credential a sync of `row` reads with: the row's own, else the
    platform token for an allow-listed repository, else none. Raises
    `CredentialRefused` for a credential that is invalid or unreadable."""
    from app.database.models.skill_source import CREDENTIAL_VALID

    if row.credential_ciphertext:
        if row.credential_status != CREDENTIAL_VALID:
            raise CredentialRefused(
                "the source's credential is invalid"
                + (f" ({row.credential_error})" if row.credential_error else "")
                + ": save a new one, or test it again once it is fixed. Nothing was read."
            )
        return ResolvedCredential(
            token=open_credential(encryption_service, row),
            ref=row.credential_ref,
            source=SOURCE_TENANT,
        )
    if platform_token_allowed(row.repo_url):
        platform = BRUTOR_GITHUB_TOKEN.exact()
        if platform:
            return ResolvedCredential(token=platform, ref=PLATFORM_REF, source=SOURCE_PLATFORM)
    return ResolvedCredential(token=None, ref=ANONYMOUS_REF, source=SOURCE_ANONYMOUS)


def interpret_repo_response(resp: httpx.Response, url: str) -> RepoAccess:
    """`GET /repos/{owner}/{repo}` read: what the caller may do there."""
    _raise_for_rate_limit(resp, url)
    if resp.status_code == 401:
        raise CredentialRejected("GitHub rejected the credential (401): it is wrong, expired or revoked")
    if resp.status_code in (403, 404):
        raise RepositoryNotVisible(f"GitHub shows no such repository to this caller ({resp.status_code})")
    if resp.status_code != 200:
        raise GithubError(f"github: GET {url} returned {resp.status_code} {resp.reason_phrase}")
    try:
        data = resp.json()
    except ValueError as e:
        raise GithubError(f"github: GET {url} returned a body that is not JSON") from e
    raw_permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    permissions = [name for name in ("pull", "triage", "push", "maintain", "admin") if raw_permissions.get(name)]
    scopes_header = resp.headers.get("X-OAuth-Scopes")
    token_scopes = (
        [s.strip() for s in scopes_header.split(",") if s.strip()] if scopes_header is not None else None
    )
    return RepoAccess(
        private=bool(data.get("private", True)),
        permissions=permissions,
        token_scopes=token_scopes,
        expires_at=resp.headers.get("github-authentication-token-expiration"),
        full_name=data.get("full_name") if isinstance(data.get("full_name"), str) else None,
    )


def _repo_url(owner: str, repo: str) -> str:
    return f"{GITHUB_API_BASE}/repos/{owner}/{repo}"


async def fetch_repo_access(
    client: httpx.AsyncClient, owner: str, repo: str, token: Optional[str]
) -> RepoAccess:
    url = _repo_url(owner, repo)
    try:
        resp = await client.get(url, headers=github_headers(token), timeout=30.0)
    except httpx.HTTPError as e:
        raise GithubError(f"github repository lookup failed: {type(e).__name__}") from e
    return interpret_repo_response(resp, url)


def check_repo_access(owner: str, repo: str, token: Optional[str]) -> RepoAccess:
    """The save route's test of a repository and credential."""
    url = _repo_url(owner, repo)
    try:
        # GitHub is a destination outside the installation: the outbound policy
        # judges it and every redirect.
        with outbound_client(
            follow_redirects=True,
            timeout=httpx.Timeout(15.0),
            headers={"User-Agent": "brutor-skill-source-sync/1.0"},
        ) as client:
            resp = client.get(url, headers=github_headers(token))
    except httpx.HTTPError as e:
        raise GithubError(f"github repository lookup failed: {type(e).__name__}") from e
    return interpret_repo_response(resp, url)


def refusal_for(error: GithubError, resolved_source: str, repository: str) -> str:
    """The words a refused repository lookup is reported with."""
    if isinstance(error, RepositoryNotVisible):
        if resolved_source == SOURCE_TENANT:
            return f"the source's credential cannot read {repository} (GitHub shows it no such repository)"
        return (
            f"{repository} is not visible without a credential: it does not exist, or it is "
            "private and needs a credential saved on the source"
        )
    return str(error)


def check_for_sync(access: RepoAccess, resolved: ResolvedCredential, repository: str) -> None:
    """Raise `CredentialRefused` when `resolved` may not read this repository."""
    if resolved.source == SOURCE_PLATFORM and access.private:
        raise CredentialRefused(
            f"the platform token reads public repositories only, and {repository} is private: "
            "save a credential of the tenant's own on the source. Nothing was read."
        )
