# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Typed answers and pagination of six control-plane operations:

    GET  /v1/admin/agent-skills                  offset list, `skills` by id
    POST /v1/admin/agent-skills/import           typed import report
    POST /v1/admin/agent-skills/{id}/export      a zip, nothing else
    GET  /v1/admin/agent-skills/{id}/scans       offset list, `evidence`
    GET  /v1/admin/llms                          offset list, `models` by id
    GET  /v1/admin/mcp-servers                   offset list, `servers` by id

Per operation, through the real route with rows that fill every member:
nothing the handler returned is dropped by the response model
(`assert_every_answer_kept`) and every served member is declared
(`assert_answer_declared`). Per list: the pagination contract, with ties in
the sort key. And a plant: a deliberately incomplete model makes the
fidelity assertion fail.
"""

from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from typing import List

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.api.v1.endpoints.admin.agent_skills import SKILL_LIST_LIMIT_MAX, create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_admission import create_agent_skills_admission_router
from app.api.v1.endpoints.admin.agent_skills_export import create_agent_skills_export_router
from app.api.v1.endpoints.admin.llm_models import LLM_LIST_LIMIT_MAX, create_llm_models_router
from app.api.v1.endpoints.admin.mcp_servers import MCP_SERVER_LIST_LIMIT_MAX, create_mcp_server_router
from app.api.v1.pagination import EXTENSION
from app.core.logging_system import BrutorLogger
from app.database.models.agent_skill import AgentSkill
from app.database.models.agent_skill_admission import AgentSkillScanEvidence, AgentSkillScanRequest
from app.database.models.llm_provider import LlmProvider
from app.database.models.resource_group import ResourceGroup
from app.services.llm.model.llm_models_manager import LLModelsManager
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from tests.admin_endpoint_harness import build_admin_harness
from tests.response_fidelity import (
    ServedAnswer,
    answer_schema,
    assert_answer_declared,
    assert_no_member_lost,
    served_answers,
)

TIE = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)
HASH = "a" * 64


def assert_every_answer_kept(records: List[ServedAnswer]) -> None:
    """`response_fidelity.assert_every_answer_kept`, for a FastAPI that
    serialises the answer to JSON text inside `serialize_response` (0.141)."""
    assert records, "no answer was serialised through a response model"
    for record in records:
        served = json.loads(record.served) if isinstance(record.served, (str, bytes)) else record.served
        assert_no_member_lost(record.raw, served)


def _check_answer(h, path: str, response) -> None:
    """The served answer is declared by the document, member by member."""
    assert_answer_declared(h.app, "GET", path, response.json())


def _declared(h, method: str, path: str) -> dict:
    return h.app.openapi()["paths"][path][method][EXTENSION]


def _pages(h, url: str, items: str, *, step: int, headers=None) -> list:
    """Walk the list `step` at a time; every page's `total`, `limit` and
    `offset` are checked; returns the ids in the order served."""
    served: list = []
    offset = 0
    while True:
        r = h.client.get(f"{url}{'&' if '?' in url else '?'}limit={step}&offset={offset}", headers=headers or h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["limit"], body["offset"]) == (step, offset)
        page = list(body[items]) if isinstance(body[items], dict) else [x["id"] for x in body[items]]
        served.extend(page)
        offset += step
        if offset >= body["total"]:
            assert len(served) == body["total"]
            return served
        assert len(page) == step


# ---------------------------------------------------------------------------
# Agent skills: list, import, export
# ---------------------------------------------------------------------------

SKILLS = "/v1/admin/agent-skills"


@pytest.fixture(scope="module")
def skills():
    log = BrutorLogger("test-typed-answers-d2-skills")
    h = build_admin_harness(
        [create_agent_skills_admin_router(logger=log), create_agent_skills_export_router(log),
         create_agent_skills_admission_router(log)],
        logger_name="test-typed-answers-d2-skills",
    )
    h.ids = []
    for i in range(5):
        r = h.client.post(SKILLS, headers=h.headers(), json={
            "name": f"skill-{i}", "description": f"The skill {i}",
            "skill_md_content": f"# Skill {i}\n\nSteps.\n",
        })
        assert r.status_code == 201, r.text
        h.ids.append(r.json()["skill"]["id"])
    first = h.ids[0]
    assert h.client.post(f"{SKILLS}/{first}/resources", headers=h.headers(),
                         json={"filename": "references/note.md", "content": "note"}).status_code == 201

    def fill(s):
        group = s.query(ResourceGroup).filter_by(id="group-default-t1").one()
        for skill in s.query(AgentSkill).filter(AgentSkill.tenant_id == "t1"):
            skill.created_at = TIE  # ties in the sort key: the id breaks them
            skill.workflow_definition = {"status": "draft", "nodes": []}
            skill.content_hash = HASH
            if group not in skill.resource_groups:
                skill.resource_groups.append(group)

    h.seed(fill)
    yield h
    h.close()


class TestSkillList:
    def test_the_answer_keeps_and_declares_every_member(self, skills):
        h = skills
        with served_answers() as rec:
            r = h.client.get(f"{SKILLS}?include_content=true", headers=h.headers())
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        _check_answer(h, SKILLS, r)
        skill = r.json()["skills"][h.ids[0]]
        for member in ("groups", "skill_md_content", "skill_md", "skill_sidecar", "content_manifest",
                       "resource_filenames", "script_filenames", "asset_filenames", "has_workflow",
                       "workflow_status"):
            assert member in skill, member
        assert skill["resource_filenames"] == ["references/note.md"]
        assert skill["has_workflow"] is True and skill["workflow_status"] == "draft"
        assert skill["groups"] and skill["groups"][0]["id"] == "group-default-t1"
        assert skill["skill_md_content"].startswith("# Skill")

    def test_the_flags_decide_what_is_filled(self, skills):
        h = skills
        bare = h.client.get(f"{SKILLS}?include_groups=false", headers=h.headers()).json()["skills"][h.ids[0]]
        assert bare["groups"] is None and bare["skill_md_content"] is None
        assert bare["group_ids"] == ["group-default-t1"]

    def test_pagination_is_declared(self, skills):
        assert _declared(skills, "get", SKILLS) == {
            "style": "offset", "limit_max": SKILL_LIST_LIMIT_MAX, "items": "skills"}

    def test_pages_with_tied_sort_keys_concatenate_to_the_whole_set(self, skills):
        h = skills
        whole = list(h.client.get(SKILLS, headers=h.headers()).json()["skills"])
        assert sorted(whole) == sorted(h.ids)
        assert whole == sorted(h.ids, reverse=True)  # ties broken by the id, newest id first
        for step in (1, 2, 3, 5):
            assert _pages(h, SKILLS, "skills", step=step) == whole

    def test_the_map_keeps_the_page_order(self, skills):
        h = skills
        page = h.client.get(f"{SKILLS}?limit=2&offset=1", headers=h.headers()).json()
        assert list(page["skills"]) == sorted(h.ids, reverse=True)[1:3]
        assert page["total"] == 5

    def test_total_counts_every_match_over_all_pages(self, skills):
        h = skills
        r = h.client.get(f"{SKILLS}?limit=1&enabled=true", headers=h.headers()).json()
        assert r["total"] == len(h.client.get(f"{SKILLS}?enabled=true", headers=h.headers()).json()["skills"])
        assert h.client.get(f"{SKILLS}?limit=1&status=published", headers=h.headers()).json()["total"] == 0

    def test_the_category_filter_counts_before_it_slices(self, skills):
        h = skills
        r = h.client.get(f"{SKILLS}?category=nothing&limit=1", headers=h.headers()).json()
        assert (r["total"], r["skills"]) == (0, {})

    def test_the_bounds_are_422(self, skills):
        h = skills
        for query in (f"limit={SKILL_LIST_LIMIT_MAX + 1}", "limit=0", "offset=-1"):
            assert h.client.get(f"{SKILLS}?{query}", headers=h.headers()).status_code == 422, query

    def test_the_default_page_is_the_largest(self, skills):
        h = skills
        assert h.client.get(SKILLS, headers=h.headers()).json()["limit"] == SKILL_LIST_LIMIT_MAX

    def test_another_tenant_sees_none_of_them(self, skills):
        h = skills
        r = h.client.get(SKILLS, headers=h.headers("t2")).json()
        assert (r["total"], r["skills"]) == (0, {})


def _zip(entries: dict, filename: str = "bundle.zip") -> tuple:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return (filename, buffer.getvalue(), "application/zip")


def _skill_md(name: str) -> str:
    return f"---\nname: {name}\ndescription: The {name} skill\n---\n# {name}\n"


class TestImport:
    PATH = f"{SKILLS}/import"

    def test_the_report_keeps_and_declares_every_member(self, skills):
        h = skills
        uploads = [
            _zip({"fresh/SKILL.md": _skill_md("fresh"), "fresh/references/a.md": "a",
                  "fresh/scripts/run.py": "print(1)", "stray.txt": "x", "__MACOSX/junk": "j"}, "fresh.zip"),
            _zip({"Bad Name/SKILL.md": _skill_md("Bad Name")}, "bad.zip"),
            ("notes.txt", b"not a zip", "text/plain"),
        ]
        with served_answers() as rec:
            r = h.client.post(self.PATH, headers=h.headers(), files=[("files", u) for u in uploads])
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        assert_answer_declared(h.app, "POST", self.PATH, r.json())
        # An import of the same skill again: skipped, declared and kept too.
        with served_answers() as rec:
            again = h.client.post(self.PATH, headers=h.headers(), files=[("files", uploads[0])])
        assert_every_answer_kept(rec)
        assert_answer_declared(h.app, "POST", self.PATH, again.json())
        body = r.json()
        statuses = {x["zip_filename"]: x["status"] for x in body["results"]}
        assert statuses["fresh.zip"] == "imported" and statuses["bad.zip"] == "refused"
        assert statuses["notes.txt"] == "refused"
        assert again.json()["results"][0]["status"] == "skipped"
        archive = next(a for a in body["archives"] if a["zip_filename"] == "fresh.zip")
        assert archive["unassigned_files"] == ["stray.txt"] and archive["ignored_files"] == ["__MACOSX/junk"]
        assert body["limits"]["skill_max_files"] > 0
        assert any(x["diagnostics"] for x in body["results"] if x["zip_filename"] == "bad.zip")

    def test_the_operation_declares_a_typed_answer(self, skills):
        h = skills
        _doc, schema = answer_schema(h.app, "POST", self.PATH)
        assert schema == {"$ref": "#/components/schemas/SkillImportResponse"}


class TestExport:
    PATH = "/v1/admin/agent-skills/{skill_id}/export"

    def test_the_only_declared_answer_is_the_zip(self, skills):
        content = skills.app.openapi()["paths"][self.PATH]["post"]["responses"]["200"]["content"]
        assert list(content) == ["application/zip"]

    def test_the_route_serves_the_zip(self, skills):
        h = skills
        r = h.client.post(f"{SKILLS}/{h.ids[0]}/export", headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.headers["content-type"] == "application/zip"
        assert "skill-0/SKILL.md" in zipfile.ZipFile(io.BytesIO(r.content)).namelist()
        assert r.headers["x-brutor-bundle-digest"].startswith("sha256:")

    def test_another_tenant_cannot_export_it(self, skills):
        h = skills
        assert h.client.post(f"{SKILLS}/{h.ids[0]}/export", headers=h.headers("t2")).status_code == 404


# ---------------------------------------------------------------------------
# Scan evidence
# ---------------------------------------------------------------------------


def _evidence(i: int, skill_id: str, when: datetime) -> list:
    request = AgentSkillScanRequest(
        id=f"sq-{i:03d}", tenant_id="t1", skill_id=skill_id, content_hash=HASH, scanner_id="cisco-skill-scanner",
        scanner_version="2.3.2", status="done", trigger="manual", requested_by="admin_t1", attempts=1,
        next_attempt_at=when, deadline_at=when + timedelta(minutes=5), created_at=when, started_at=when,
        completed_at=when)
    evidence = AgentSkillScanEvidence(
        id=f"scan-{i:03d}", scan_request_id=request.id, tenant_id="t1", skill_id=skill_id, content_hash=HASH,
        scanner_id="cisco-skill-scanner", scanner_version="2.3.2", rules_digest="d" * 64,
        policy_fingerprint="e" * 64, status="findings", error_code=None, max_severity="critical",
        findings_count=2,
        findings=[{"rule_id": "PROMPT_INJECTION_IGNORE", "category": "prompt_injection", "severity": "critical",
                   "analyzer": "static", "file_path": "SKILL.md", "line": 3},
                  {"rule_id": "TOOL_ABUSE", "category": "unauthorized_tool_use", "severity": "medium",
                   "analyzer": "static", "file_path": None, "line": None}],
        findings_truncated=False, analyzers=["static_analyzer", "bytecode"], incomplete_reasons=["runtime_limit"],
        trigger="manual", requested_by="admin_t1", started_at=when, completed_at=when, duration_ms=3000)
    return [request, evidence]


@pytest.fixture(scope="module")
def scanned(skills):
    h = skills
    sid = h.ids[1]

    def fill(s):
        for i in range(5):  # all five settled at the same instant: the id breaks the tie
            rows = _evidence(i, sid, TIE)
            s.add(rows[0])
            s.flush()
            s.add(rows[1])

    h.seed(fill)
    return h, f"{SKILLS}/{sid}/scans"


class TestScans:
    def test_the_answer_keeps_and_declares_every_member(self, scanned):
        h, url = scanned
        with served_answers() as rec:
            r = h.client.get(url, headers=h.headers())
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        assert_answer_declared(h.app, "GET", f"{SKILLS}/{{skill_id}}/scans", r.json())
        body = r.json()
        assert body["content_hash"] == HASH and body["total"] == 5
        row = body["evidence"][0]
        assert row["findings"][0]["rule_id"] == "PROMPT_INJECTION_IGNORE" and row["findings"][1]["line"] is None
        assert row["analyzers"] == ["static_analyzer", "bytecode"] and row["incomplete_reasons"] == ["runtime_limit"]

    def test_pagination_is_declared(self, scanned):
        h, _ = scanned
        assert _declared(h, "get", f"{SKILLS}/{{skill_id}}/scans") == {
            "style": "offset", "limit_max": 200, "items": "evidence"}

    def test_pages_with_tied_sort_keys_concatenate_to_the_whole_set(self, scanned):
        h, url = scanned
        whole = [x["id"] for x in h.client.get(url, headers=h.headers()).json()["evidence"]]
        assert whole == [f"scan-{i:03d}" for i in (4, 3, 2, 1, 0)]
        for step in (1, 2, 4):
            assert _pages(h, url, "evidence", step=step) == whole

    def test_current_counts_only_the_current_content(self, scanned):
        h, url = scanned
        assert h.client.get(f"{url}?current=true&limit=1", headers=h.headers()).json()["total"] == 5

    def test_the_bounds_are_422(self, scanned):
        h, url = scanned
        for query in ("limit=201", "limit=0", "offset=-1"):
            assert h.client.get(f"{url}?{query}", headers=h.headers()).status_code == 422, query

    def test_another_tenant_gets_404(self, scanned):
        h, url = scanned
        assert h.client.get(url, headers=h.headers("t2")).status_code == 404


# ---------------------------------------------------------------------------
# LLM models and MCP servers
# ---------------------------------------------------------------------------

LLMS = "/v1/admin/llms"


@pytest.fixture(scope="module")
def llms():
    log = BrutorLogger("test-typed-answers-d2-llm")
    manager = LLModelsManager(logger=log, encryption_service=None)
    h = build_admin_harness([create_llm_models_router(manager, log, encryption_service=None)],
                            logger_name="test-typed-answers-d2-llm")
    h.seed(lambda s: [s.add(LlmProvider(id=f"prov-{t}", tenant_id=t, key="openai", display_name="OpenAI"))
                      for t in ("t1", "t2")])
    h.ids = []
    for i in range(5):
        r = h.client.post(LLMS, headers=h.headers(), json={
            "name": f"gpt-{i}", "provider_id": "prov-t1", "model_name": "gpt-4o-mini", "mode": "chat",
            "enabled": True, "description": "A model", "tags": ["a", "b"], "system_prompt": "Be brief.",
            "default_temperature": 0.2, "default_max_tokens": 512, "top_p": 0.9, "stop_sequences": ["END"],
            "seed": 7, "supports_streaming": True, "supports_vision": True})
        assert r.status_code in (200, 201), r.text
        body = r.json()
        h.ids.append(body.get("model", body)["id"])

    def fill(s):
        from app.database.models.llm_model import LLModel
        group = s.query(ResourceGroup).filter_by(id="group-default-t1").one()
        for m in s.query(LLModel).filter(LLModel.tenant_id == "t1"):
            m.created_at = TIE
            m.total_requests, m.failed_requests = 10, 1
            if group not in m.resource_groups:
                m.resource_groups.append(group)

    h.seed(fill)
    yield h
    h.close()


class TestLlmList:
    def test_the_answer_keeps_and_declares_every_member(self, llms):
        h = llms
        with served_answers() as rec:
            r = h.client.get(LLMS, headers=h.headers())
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        _check_answer(h, LLMS, r)
        assert next(iter(r.json()["models"].values()))["groups"]

    def test_the_user_filtered_answer_is_kept_too(self, llms):
        h = llms
        with served_answers() as rec:
            r = h.client.get(f"{LLMS}?user_id=nobody&limit=2", headers=h.headers())
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        _check_answer(h, LLMS, r)

    def test_pagination_is_declared(self, llms):
        assert _declared(llms, "get", LLMS) == {"style": "offset", "limit_max": LLM_LIST_LIMIT_MAX, "items": "models"}

    def test_pages_with_tied_sort_keys_concatenate_to_the_whole_set(self, llms):
        h = llms
        whole = list(h.client.get(LLMS, headers=h.headers()).json()["models"])
        assert whole == sorted(h.ids, reverse=True)
        for step in (1, 2, 3):
            assert _pages(h, LLMS, "models", step=step) == whole

    def test_total_counts_every_match(self, llms):
        h = llms
        r = h.client.get(f"{LLMS}?provider=openai&mode=chat&limit=1", headers=h.headers()).json()
        assert (r["total"], len(r["models"])) == (5, 1)
        assert h.client.get(f"{LLMS}?mode=embedding&limit=1", headers=h.headers()).json()["total"] == 0

    def test_the_bounds_are_422(self, llms):
        h = llms
        for query in (f"limit={LLM_LIST_LIMIT_MAX + 1}", "limit=0", "offset=-1"):
            assert h.client.get(f"{LLMS}?{query}", headers=h.headers()).status_code == 422, query

    def test_another_tenant_sees_none_of_them(self, llms):
        h = llms
        assert h.client.get(LLMS, headers=h.headers("t2")).json()["total"] == 0


MCPS = "/v1/admin/mcp-servers"


@pytest.fixture(scope="module")
def mcps():
    log = BrutorLogger("test-typed-answers-d2-mcp")
    h = build_admin_harness([create_mcp_server_router(MCPServerManager(log), log)], logger_name="test-typed-answers-d2-mcp")
    h.ids = []
    for i in range(5):
        r = h.client.post(f"{MCPS}?discover_capabilities=false", headers=h.headers(), json={
            "name": f"tools-{i}", "description": "A toolbox", "base_url": f"http://tools{i}.internal:3000",
            "mcp_endpoint_path": "/mcp", "auth_type": "none", "timeout": 30, "max_concurrent_requests": 4})
        assert r.status_code in (200, 201), r.text
        body = r.json()
        h.ids.append(body.get("server", body)["id"])

    def fill(s):
        from app.database.models.mcp_server import MCPServer
        for m in s.query(MCPServer).filter(MCPServer.tenant_id == "t1"):
            m.created_at = TIE
            m.capabilities = {"tools": [{"name": "t"}], "resources": [], "prompts": []}
            m.discovered_at = TIE
            m.protocol_version = "2025-06-18"
            m.server_info = {"name": "tools", "version": "1.0"}

    h.seed(fill)
    yield h
    h.close()


class TestMcpList:
    def test_the_answer_keeps_and_declares_every_member(self, mcps):
        h = mcps
        with served_answers() as rec:
            r = h.client.get(MCPS, headers=h.headers())
        assert r.status_code == 200, r.text
        assert_every_answer_kept(rec)
        _check_answer(h, MCPS, r)

    def test_the_shared_server_info_carries_what_the_server_answers(self, mcps):
        """MCPServerInfo (nested in every server configuration) names every
        member the server answer carries that a console reads there."""
        from app.api.v1.models.admin.mcp_server import ServerResponse
        from app.api.v1.models.admin.server_config import MCPServerInfo

        shared = set(MCPServerInfo.model_fields)
        assert shared <= set(ServerResponse.model_fields), shared - set(ServerResponse.model_fields)

    def test_pagination_is_declared(self, mcps):
        assert _declared(mcps, "get", MCPS) == {
            "style": "offset", "limit_max": MCP_SERVER_LIST_LIMIT_MAX, "items": "servers"}

    def test_pages_with_tied_sort_keys_concatenate_to_the_whole_set(self, mcps):
        h = mcps
        whole = list(h.client.get(MCPS, headers=h.headers()).json()["servers"])
        assert whole == sorted(h.ids, reverse=True)
        for step in (1, 2, 3):
            assert _pages(h, MCPS, "servers", step=step) == whole

    def test_the_bounds_are_422(self, mcps):
        h = mcps
        for query in (f"limit={MCP_SERVER_LIST_LIMIT_MAX + 1}", "limit=0", "offset=-1"):
            assert h.client.get(f"{MCPS}?{query}", headers=h.headers()).status_code == 422, query

    def test_another_tenant_sees_none_of_them(self, mcps):
        h = mcps
        assert h.client.get(MCPS, headers=h.headers("t2")).json()["total"] == 0


# ---------------------------------------------------------------------------
# The plant: an incomplete model fails the fidelity assertion
# ---------------------------------------------------------------------------


def test_an_incomplete_model_is_caught():
    class Complete(BaseModel):
        id: str
        tags: List[str]

    class Incomplete(BaseModel):
        id: str  # `tags` forgotten: the response model would drop it

    def served(model):
        app = FastAPI()
        router = APIRouter()

        @router.get("/things", response_model=model)
        def things():
            return {"id": "x", "tags": ["a"]}

        app.include_router(router)
        with served_answers() as rec:
            assert TestClient(app).get("/things").status_code == 200
        return rec

    assert_every_answer_kept(served(Complete))
    with pytest.raises(AssertionError, match="tags"):
        assert_every_answer_kept(served(Incomplete))
    with pytest.raises(AssertionError):
        assert_no_member_lost({"id": "x", "tags": []}, {"id": "x"})
