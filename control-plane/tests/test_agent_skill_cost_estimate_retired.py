# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`cost_estimate_usd` (a skill field that was shown and never charged) is gone:
the skill's declared price (`pricing.per_invocation`) is what a call costs.

Under the strict Agent Skills format nothing can carry it as a setting: a
SKILL.md field of that name is an unknown field (refused), and the gateway
settings (`gateway_config`, `brutor.skill.yaml` `gateway:`) have no such key
(refused). In the specification's `metadata` it would be one of the author's
own strings, which nothing reads: no price, no catalog entry shows it.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill
from tests.admin_endpoint_harness import build_admin_harness


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router

    harness = build_admin_harness([create_agent_skills_admin_router(logger=BrutorLogger("test-ce"))])
    harness.db = harness.Factory()
    yield harness
    harness.db.close()
    harness.close()


def _body(**over):
    body = {"name": "refund-check", "description": "Applies the refund policy", "skill_md_content": "# Refund\n"}
    body.update(over)
    return body


def _zip(skill_md: str, settings: str | None = None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("alpha/SKILL.md", skill_md)
        if settings:
            zf.writestr("alpha/brutor.skill.yaml", settings)
    return ("bundle.zip", buffer.getvalue(), "application/zip")


def test_a_gateway_setting_of_that_name_is_refused(h):
    r = h.client.post("/v1/admin/agent-skills", json=_body(gateway_config={"cost_estimate_usd": 0.05}),
                      headers=h.headers())
    assert r.status_code == 422, r.text
    assert h.db.query(AgentSkill).count() == 0


def test_a_frontmatter_field_of_that_name_is_an_unknown_field(h):
    md = "---\nname: alpha\ndescription: The alpha skill\ncost_estimate_usd: 0.02\n---\n# alpha\n"
    r = h.client.post("/v1/admin/agent-skills/import", files=[("files", _zip(md))], headers=h.headers())
    result = r.json()["results"][0]
    assert (result["status"], result["reason"]) == ("refused", "frontmatter_unknown_field"), result


def test_a_settings_file_key_of_that_name_is_refused(h):
    md = "---\nname: alpha\ndescription: The alpha skill\n---\n# alpha\n"
    settings = 'format: brutor.skill/1\nversion: "1.0.0"\ngateway:\n  cost_estimate_usd: "0.02"\n'
    r = h.client.post("/v1/admin/agent-skills/import", files=[("files", _zip(md, settings))], headers=h.headers())
    result = r.json()["results"][0]
    assert (result["status"], result["reason"]) == ("refused", "sidecar_unknown_key"), result


def test_an_authors_metadata_string_of_that_name_is_inert(h):
    r = h.client.post("/v1/admin/agent-skills", json=_body(metadata={"cost_estimate_usd": "0.05"}),
                      headers=h.headers())
    assert r.status_code in (200, 201), r.text
    skill = h.db.query(AgentSkill).one()
    assert skill.pricing is None
    assert "cost_estimate_usd" not in skill.to_catalog_dict()
    assert not hasattr(AgentSkill, "get_cost_estimate")


def test_the_seeded_skills_do_not_carry_it():
    import inspect

    from app.database import seed_agent_skills

    assert "cost_estimate_usd" not in inspect.getsource(seed_agent_skills)
