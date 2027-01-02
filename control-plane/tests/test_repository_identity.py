# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A repository has one key whatever its address looks like
(`app/services/repository_identity.py`), so a block on it has no way round."""

from __future__ import annotations

import pytest

from app.services.repository_identity import (
    RepositoryInvalid,
    covering_keys,
    covers,
    key_or_text,
    parse,
    repository_key,
)

SAME = [
    "https://github.com/acme/skills",
    "https://github.com/acme/skills/",
    "https://github.com/acme/skills//",
    "https://github.com//acme/skills",
    "https://github.com/acme/skills.git",
    "https://github.com/acme/skills.git/",
    "https://github.com/acme/skills.GIT",
    "https://github.com/acme/skills.git.git",
    "http://github.com/acme/skills",
    "HTTPS://GitHub.COM/Acme/SKILLS",
    "https://github.com:443/acme/skills",
    "https://github.com:/acme/skills",
    "https://github.com./acme/skills",
    "https://www.github.com/acme/skills",
    "https://user@github.com/acme/skills",
    "https://x-access-token:s3cr@et@github.com/acme/skills",
    "https://github.com/acme/skills?token=1#readme",
    "https://github.com/acme/skills/tree/main/deep/skill",
    "https://github.com/%61cme/skills",
    "https://github.com/acme/./skills",
    "https:\\\\github.com\\acme\\skills",
    "git+https://github.com/acme/skills.git",
    "git://github.com/acme/skills.git",
    "ssh://git@github.com/acme/skills.git",
    "ssh://git@github.com:22/acme/skills",
    "ssh://git@ssh.github.com:443/acme/skills.git",
    "git+ssh://git@github.com/acme/skills",
    "git@github.com:acme/skills.git",
    "git@github.com:/acme/skills",
    "GIT@GITHUB.COM:Acme/skills",
    "github.com:acme/skills",
    "github.com:443/acme/skills",
    "user:pass@github.com/acme/skills",
    "github.com/acme/skills",
    "  github.com/acme/skills  ",
    "https://raw.githubusercontent.com/acme/skills/main/SKILL.md",
]


@pytest.mark.parametrize("raw", SAME)
def test_every_address_of_a_repository_has_its_one_key(raw):
    assert repository_key(raw) == "github.com/acme/skills"
    assert parse(raw) == "github.com/acme/skills"


@pytest.mark.parametrize("raw, key", [
    ("https://gitlab.com/group/sub/repo.git", "gitlab.com/group/sub/repo"),
    ("https://gitlab.com/group/sub/repo/-/tree/main", "gitlab.com/group/sub/repo"),
    # "-" is a repository's name on GitHub, and GitLab's mark of a page.
    ("https://github.com/acme/-", "github.com/acme/-"),
    ("git@github.com:acme/-.git", "github.com/acme/-"),
    ("https://github.com/acme/-/tree/main", "github.com/acme/-"),
    ("git@gitlab.example.org:2222/group/repo.git", "gitlab.example.org/group/repo"),
    ("https://git.example.org/scm/acme/x.git/browse", "git.example.org/scm/acme/x"),
    ("https://[2001:DB8::1]:8443/acme/x", "[2001:db8::1]/acme/x"),
    ("https://bücher.example/acme/x", "xn--bcher-kva.example/acme/x"),
    ("https://github.com:123/repo", "github.com/repo"),
    ("github.com:123/repo", "github.com/123/repo"),
])
def test_other_hosts(raw, key):
    assert repository_key(raw) == key


@pytest.mark.parametrize("raw", [
    "", "   ", "acme/skills", "acme", "https://", "https://github.com", "https://github.com/",
    "file:///tmp/x", "javascript://github.com/a/b", "https://github.com/acme/../other/skills",
    "https://github.com/ac%2561me/skills", "https://github.com/acme/ski lls", "https://github.com/acme/x\nhttps://y",
    "https://github.com/%00/x", "https://github.com/acme/" + "x" * 1100, "https://[broken/acme/x",
])
def test_an_address_that_names_no_repository_is_refused(raw):
    with pytest.raises(RepositoryInvalid):
        parse(raw)


def test_a_whole_owner_is_only_meant_when_it_is_said():
    for raw in ("https://github.com/acme", "git@github.com:acme", "https://github.com/orgs/acme/repositories"):
        with pytest.raises(RepositoryInvalid) as refused:
            parse(raw)
        assert refused.value.code == "repository_is_owner"
        assert parse(raw, whole_owner=True) == "github.com/acme"
    assert parse("https://github.com/acme/skills", whole_owner=True) == "github.com/acme"
    assert parse("https://gitlab.com/group/sub", whole_owner=True) == "gitlab.com/group/sub"


def test_an_owner_covers_its_repositories_and_no_neighbour():
    assert covers("github.com/acme", "github.com/acme/skills")
    assert covers("github.com/acme/skills", "github.com/acme/skills")
    assert not covers("github.com/acme", "github.com/acme-labs/skills")
    assert not covers("github.com/acme/skills", "github.com/acme/skills2")
    assert covering_keys("github.com/acme/skills") == ["github.com/acme/skills", "github.com/acme", "github.com"]


def test_a_version_always_says_where_it_came_from():
    assert key_or_text("https://github.com/Acme/x.git") == "github.com/acme/x"
    assert key_or_text("Something Odd") == "something odd"
    assert key_or_text("") == "unknown"
