# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill file's path is stored in one normal form; a version's egress
allow-list is validated and stored canonical.

Paths: a file's name is its path inside the skill (`scripts/run.py`). It is
stored NFC, with `.` and empty segments removed; `..`, a leading `/`, a
backslash, a drive letter, a control character, a trailing `/`, a reserved
character and an over-long path or segment are refused, and so is a path that
collides with another file of the same skill once case is ignored, or where
one file would be the other's directory, or that names `SKILL.md`. The skill
runner lays the files out by these paths, so the same rules hold there.

Egress: deny-all by default (`[]`). A rule names a DNS host (or a `*.`
wildcard of one, at least two labels below it) or a network, and ports
(default 443). IP literals, single-label and `localhost` names, `/0`,
and every network that is not public are refused
(`test_skill_egress_operator_only.py`: private networks are operator-only).
"""

from __future__ import annotations

import pytest

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.services import agent_skill_egress, agent_skill_paths
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"


class TestPathNormalForm:
    @pytest.mark.parametrize("raw,normal", [
        ("run.py", "run.py"),
        ("scripts/run.py", "scripts/run.py"),
        ("./scripts/run.py", "scripts/run.py"),
        ("scripts//lib/./util.py", "scripts/lib/util.py"),
        ("refe\u0301rences/caf\u00e9.md", "ref\u00e9rences/caf\u00e9.md"),
        ("assets/my file.txt", "assets/my file.txt"),
        (".config/settings.json", ".config/settings.json"),
    ])
    def test_it_normalises(self, raw, normal):
        assert agent_skill_paths.normalise(raw) == normal

    @pytest.mark.parametrize("raw", [
        "", ".", "./", "/etc/passwd", "../x", "a/../b", "a/..", "a\\b", "C:/x", "c:x",
        "scripts/", "a\x00b", "a\nb", "a\tb", "a\x7fb", "a\u0085b", "a<b", "a>b", 'a"b', "a|b",
        "a?b", "a*b", "x" * 256, "/".join(["d"] * 129) + "/f", ("d" * 300) + "/f",
    ])
    def test_it_refuses(self, raw):
        with pytest.raises(agent_skill_paths.PathRefused):
            agent_skill_paths.normalise(raw)

    def test_skill_md_is_reserved(self):
        for raw in ("SKILL.md", "skill.MD", "./SKILL.md"):
            with pytest.raises(agent_skill_paths.PathRefused):
                agent_skill_paths.normalise(raw)
        assert agent_skill_paths.normalise("docs/SKILL.md") == "docs/SKILL.md"

    @pytest.mark.parametrize("existing,new", [
        (["scripts/Run.py"], "scripts/run.py"),
        (["Scripts/run.py"], "scripts/other.py"),
        (["scripts"], "scripts/run.py"),
        (["scripts/run.py"], "scripts"),
        (["a/b/c.txt"], "a/b"),
    ])
    def test_a_colliding_path_is_refused(self, existing, new):
        with pytest.raises(agent_skill_paths.PathRefused):
            agent_skill_paths.refuse_collision(new, existing)

    def test_distinct_paths_do_not_collide(self):
        agent_skill_paths.refuse_collision("scripts/b.py", ["scripts/a.py", "references/b.md"])
        agent_skill_paths.refuse_collision("a.py", ["a.py"], replacing="a.py")


class TestEgressRules:
    def test_the_default_is_deny_all(self):
        assert agent_skill_egress.canonical(None) == []
        assert agent_skill_egress.canonical([]) == []

    def test_rules_are_stored_canonical(self):
        rules = agent_skill_egress.canonical([
            {"host": "API.Example.COM", "ports": [8443, 443, 443]},
            {"cidr": "8.8.0.0/16", "ports": [5432]},
            {"host": "*.example.org"},
            {"cidr": "2606:4700::/32", "ports": [443]},
        ])
        assert rules == [
            {"host": "*.example.org", "ports": [443]},
            {"host": "api.example.com", "ports": [443, 8443]},
            {"cidr": "2606:4700::/32", "ports": [443]},
            {"cidr": "8.8.0.0/16", "ports": [5432]},
        ]

    @pytest.mark.parametrize("rule", [
        {"host": "localhost"}, {"host": "api.localhost"}, {"host": "intranet"}, {"host": "*.com"},
        {"host": "*"}, {"host": "a.*.example.com"}, {"host": "10.0.0.1"}, {"host": "[::1]"},
        {"host": "bücher.example"}, {"host": "-bad.example.com"}, {"host": "bad-.example.com"},
        {"host": "example.com."}, {"host": "a" * 64 + ".example.com"}, {"host": "ex_ample.com"},
        {"host": "api.example.com:443"}, {"host": "https://api.example.com"},
        {"cidr": "0.0.0.0/0"}, {"cidr": "::/0"}, {"cidr": "10.0.0.1/8"}, {"cidr": "127.0.0.0/8"},
        {"cidr": "::1/128"}, {"cidr": "169.254.0.0/16"}, {"cidr": "169.254.169.254/32"}, {"cidr": "fe80::/10"},
        {"cidr": "224.0.0.0/4"}, {"cidr": "0.0.0.0/8"}, {"cidr": "not-a-net"},
        {"host": "a.example.com", "cidr": "10.0.0.0/8"}, {}, {"host": "a.example.com", "ports": []},
        {"host": "a.example.com", "ports": [0]}, {"host": "a.example.com", "ports": [65536]},
        {"host": "a.example.com", "ports": ["443"]}, {"host": "a.example.com", "proto": "udp"},
    ])
    def test_a_bad_rule_is_refused(self, rule):
        with pytest.raises(agent_skill_egress.EgressRefused):
            agent_skill_egress.canonical([rule])

    def test_duplicates_and_too_many_rules_are_refused(self):
        with pytest.raises(agent_skill_egress.EgressRefused):
            agent_skill_egress.canonical([{"host": "a.example.com"}, {"host": "A.example.com", "ports": [80]}])
        many = [{"host": f"h{i}.example.com"} for i in range(agent_skill_egress.MAX_RULES + 1)]
        with pytest.raises(agent_skill_egress.EgressRefused):
            agent_skill_egress.canonical(many)


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skill_paths"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-paths"))], database_url=url
        )
        yield harness
        harness.close()


_n = {"i": 0}


def _skill(h, **over) -> dict:
    _n["i"] += 1
    r = h.client.post(BASE, json={"name": f"paths-{_n['i']}", "description": "d", "skill_md_content": "# x", **over},
                      headers=h.headers("t1"))
    return r


class TestTheEndpoints:
    def test_a_file_is_stored_under_its_normal_form(self, h):
        skill = _skill(h).json()["skill"]["id"]
        r = h.client.post(f"{BASE}/{skill}/scripts", json={"filename": "./scripts//run.py", "script_content": "x"},
                          headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        assert r.json()["script"]["filename"] == "scripts/run.py"

    def test_a_path_colliding_across_kinds_is_refused(self, h):
        skill = _skill(h).json()["skill"]["id"]
        hd = h.headers("t1")
        assert h.client.post(f"{BASE}/{skill}/scripts", json={"filename": "lib/Util.py", "script_content": "x"},
                             headers=hd).status_code == 201
        r = h.client.post(f"{BASE}/{skill}/resources", json={"filename": "lib/util.py", "content": "x"}, headers=hd)
        assert r.status_code == 422, r.text
        r = h.client.post(f"{BASE}/{skill}/assets", json={"filename": "lib", "content": "x"}, headers=hd)
        assert r.status_code == 422, r.text

    @pytest.mark.parametrize("kind,body", [
        ("scripts", {"script_content": "x"}), ("resources", {"content": "x"}), ("assets", {"content": "x"}),
    ])
    @pytest.mark.parametrize("filename", ["scripts/", "a\nb", "SKILL.md", "C:/x", "a|b"])
    def test_a_bad_path_is_refused(self, h, kind, body, filename):
        skill = _skill(h).json()["skill"]["id"]
        r = h.client.post(f"{BASE}/{skill}/{kind}", json={**body, "filename": filename}, headers=h.headers("t1"))
        assert r.status_code == 422, r.text

    def test_a_new_skill_denies_all_egress(self, h):
        assert _skill(h).json()["skill"]["egress_allowlist"] == []

    def test_the_allow_list_is_saved_canonical_and_refused_when_bad(self, h):
        r = _skill(h, egress_allowlist=[{"host": "API.example.com", "ports": [443]}])
        assert r.status_code == 201, r.text
        skill = r.json()["skill"]
        assert skill["egress_allowlist"] == [{"host": "api.example.com", "ports": [443]}]
        bad = h.client.patch(f"{BASE}/{skill['id']}", json={"egress_allowlist": [{"cidr": "0.0.0.0/0"}]},
                             headers=h.headers("t1"))
        assert bad.status_code == 422, bad.text
        good = h.client.patch(f"{BASE}/{skill['id']}", json={"egress_allowlist": []}, headers=h.headers("t1"))
        assert good.status_code == 200, good.text
        assert good.json()["skill"]["egress_allowlist"] == []
