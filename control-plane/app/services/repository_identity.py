# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""One spelling of a repository's address, so that a block on it holds.

A repository has many addresses: `https://github.com/Acme/Skills.git`,
`ssh://git@github.com:22/acme/skills`, `git@github.com:acme/skills`,
`github.com/acme/skills/tree/main/x`. `repository_key` gives all of them the
one key `github.com/acme/skills`:

* the scheme, the user information, the port, the query and the fragment are
  dropped: none of them makes another repository;
* the host is lower case, without a final dot and without `www.`, in its
  ASCII form; the other hosts a hosting service answers git on are the service
  (`HOST_ALIASES`);
* the path is percent-decoded, without empty segments, without `.git`, and
  **lower case**. GitHub, GitLab and Bitbucket ignore the case of an owner and
  a repository. A server that does not ignore it could hold two repositories
  whose addresses differ in case only: they have one key here, so a block on
  one holds for both (too much is refused, never too little);
* on a host whose repositories are always `owner/repository`
  (`TWO_LEVEL_HOSTS`) the path ends there, and elsewhere before GitLab's
  `/-/` or after `.git`, so an address copied from a browser is the
  repository's.

A key covers itself and everything under it (`covers`): `github.com/acme` is
every repository of that owner. `parse` therefore refuses an address that
names an owner only, unless the caller says that is what it means.

An address that cannot be read is refused (`RepositoryInvalid`), never
guessed at.
"""

from __future__ import annotations

import re
import unicodedata
from typing import List, Tuple
from urllib.parse import unquote, urlsplit

MAX_CHARS = 1024

#: Hosts whose repositories are `owner/repository`, never deeper.
TWO_LEVEL_HOSTS = frozenset({"github.com", "bitbucket.org", "codeberg.org"})
#: Other names a hosting service serves the same repositories on.
HOST_ALIASES = {
    "ssh.github.com": "github.com",
    "raw.githubusercontent.com": "github.com",
    "codeload.github.com": "github.com",
    "altssh.gitlab.com": "gitlab.com",
    "altssh.bitbucket.org": "bitbucket.org",
}
#: The first path segment of GitHub's own pages about an owner.
_OWNER_PAGES = frozenset({"orgs", "users"})

_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://", re.ASCII)
_SCHEMES = frozenset({"https", "http", "ssh", "git"})
_HOST = re.compile(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?|\[[0-9a-f:.]+\]")
_PORT = re.compile(r"[0-9]{1,5}")


class RepositoryInvalid(ValueError):
    """An address no repository is read from. `code` is for programs."""

    def __init__(self, message: str, code: str = "repository_invalid") -> None:
        super().__init__(message)
        self.code = code


def _split(text: str) -> Tuple[str, str]:
    """(host, path) of an address in one of git's forms, or without a scheme."""
    scheme = _SCHEME.match(text)
    if scheme:
        name = scheme.group(1).lower().removeprefix("git+")
        if name not in _SCHEMES:
            raise RepositoryInvalid(f"{name}:// is not an address of a repository on a server")
        try:
            parts = urlsplit(f"{name}://{text[scheme.end():]}")
            return parts.hostname or "", parts.path
        except ValueError:
            raise RepositoryInvalid("The address of the repository cannot be read") from None
    text = re.split(r"[?#]", text, maxsplit=1)[0]
    # `user@host:path` (git's short form) or `host/path`, the host up to the
    # first of the two.
    head = re.match(r"(\[[^\]]*\]|[^/:]*@\[[^\]]*\]|[^/:]*(?::[^/@]*@[^/:]*)?)([/:]?)(.*)", text, re.DOTALL)
    if head is None:
        raise RepositoryInvalid("The address of the repository cannot be read")
    host, mark, path = head.group(1).rsplit("@", 1)[-1], head.group(2), head.group(3)
    if mark == ":":
        # `host:443/owner/repository`: a port. `host:123/repository` is an
        # owner made of digits.
        first, _, rest = path.partition("/")
        if _PORT.fullmatch(first) and len([s for s in rest.split("/") if s]) >= 2:
            path = rest
    return host.strip("[]") if host.startswith("[") else host, path


def _host(raw: str) -> str:
    host = raw.strip().rstrip(".").lower()
    if ":" in host:
        host = f"[{host}]"
    elif not host.isascii():
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise RepositoryInvalid("The host of the repository's address is not a host name") from None
    host = host.removeprefix("www.")
    if not _HOST.fullmatch(host) or ("." not in host and ":" not in host and host != "localhost"):
        raise RepositoryInvalid(
            "Give the whole address of the repository, with its host, such as https://github.com/owner/repository")
    return HOST_ALIASES.get(host, host)


def _segments(host: str, path: str) -> List[str]:
    decoded = unicodedata.normalize("NFC", unquote(path)).replace("\\", "/")
    if "%" in decoded or any(unicodedata.category(c)[0] == "C" or c.isspace() for c in decoded):
        raise RepositoryInvalid("The path of the repository's address has characters no repository has")
    segments = [s for s in decoded.casefold().split("/") if s not in ("", ".")]
    if ".." in segments:
        raise RepositoryInvalid("The path of the repository's address has '..' in it")
    if host == "github.com" and segments and segments[0] in _OWNER_PAGES:
        segments = segments[1:2]
    if host in TWO_LEVEL_HOSTS:
        segments = segments[:2]
    elif "-" in segments:
        segments = segments[:segments.index("-")]
    out: List[str] = []
    for s in segments:
        bare = s
        while bare.endswith(".git"):
            bare = bare[:-len(".git")]
        if bare:
            out.append(bare)
        if bare != s:
            break
    return out


def _read(raw: str) -> Tuple[str, List[str]]:
    text = (raw or "").strip()
    if not text:
        raise RepositoryInvalid("The address of the repository is empty")
    if len(text) > MAX_CHARS:
        raise RepositoryInvalid(f"The address of the repository is longer than {MAX_CHARS} characters")
    if any(unicodedata.category(c)[0] == "C" or c.isspace() for c in text):
        raise RepositoryInvalid("The address of the repository has a space or a control character in it")
    host, path = _split(text.replace("\\", "/"))
    host = _host(host)
    segments = _segments(host, path)
    if not segments:
        raise RepositoryInvalid("The address names a host and no repository")
    return host, segments


def parse(raw: str, *, whole_owner: bool = False) -> str:
    """The key an administrator's address stands for. An address of an owner
    alone (`github.com/acme`) is refused (`repository_is_owner`) unless
    `whole_owner`, which makes the key the owner's: everything under it. On a
    host with deeper paths (GitLab) that is the owner or group as given."""
    host, segments = _read(raw)
    if whole_owner:
        if host in TWO_LEVEL_HOSTS:
            segments = segments[:1]
    elif len(segments) < 2:
        raise RepositoryInvalid(
            f"{host}/{segments[0]} names an owner and no repository: name the repository, or say that every "
            "repository of the owner is meant", "repository_is_owner")
    return "/".join([host, *segments])


def repository_key(locator: str) -> str:
    """The key of the repository a version came from or a source reads."""
    host, segments = _read(locator)
    return "/".join([host, *segments])


def key_or_text(locator: str) -> str:
    """`repository_key`, or for an address it cannot read the text itself in
    lower case: a version always says where it came from."""
    try:
        return repository_key(locator)
    except RepositoryInvalid:
        return (locator or "").strip().lower()[:MAX_CHARS] or "unknown"


def covering_keys(key: str) -> List[str]:
    """`key` and every key above it, the longest first: a block on any of them
    holds for the repository."""
    parts = key.split("/")
    return ["/".join(parts[:n]) for n in range(len(parts), 0, -1)]


def covers(block: str, key: str) -> bool:
    return key == block or key.startswith(block + "/")


def is_owner(key: str) -> bool:
    """The key names an owner and not one repository (on a two-level host, or
    a path of one segment)."""
    return key.count("/") == 1
