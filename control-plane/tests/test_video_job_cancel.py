# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A video job's cancel reaches the provider.

The admin route changes a job the way the gateway's own cancel route does,
with the gateway's statement (`video_pipeline::CANCEL_SET_SQL`): a job not yet
sent is `cancelled`; a job the provider has is `cancelling`, and the gateway's
video pipeline cancels it at the provider. The route used to mark every job
`cancelled` and tell the provider nothing, so the provider made and billed the
clip anyway.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.api.v1.endpoints.admin.video_generation_jobs import create_video_generation_jobs_admin_router
from app.api.v1.models.admin.video_generation_job import VIDEO_JOB_CANCEL_SET_SQL
from app.core.logging_system import BrutorLogger
from app.database.models.video_generation_job import VideoGenerationJob
from tests.admin_endpoint_harness import build_admin_harness

CORE = Path(__file__).resolve().parents[2] / "core-gateway" / "src" / "services" / "video_pipeline.rs"


def _core_cancel_sql() -> str:
    source = CORE.read_text()
    found = re.search(r'pub const CANCEL_SET_SQL: &str = "(.*?)";', source, re.S)
    assert found, "video_pipeline.rs defines no CANCEL_SET_SQL"
    # Rust's `\` + newline continuation drops the newline and the indent.
    return re.sub(r"\\\n\s*", "", found.group(1))


def test_the_statement_is_the_gateways():
    assert _core_cancel_sql() == VIDEO_JOB_CANCEL_SET_SQL


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [create_video_generation_jobs_admin_router(BrutorLogger("video-cancel"))],
        logger_name="video-cancel",
    )
    yield harness
    harness.close()


def _job(job_id: str, status: str, provider_request_id: str | None, tenant: str = "t1"):
    return VideoGenerationJob(
        id=job_id, tenant_id=tenant, prompt="a cat", status=status,
        provider_request_id=provider_request_id,
    )


def _cancel(h, job_id: str, tenant: str = "t1"):
    return h.client.post(f"/v1/admin/video-generation-jobs/{job_id}/cancel", headers=h.headers(tenant))


def _status(h, job_id: str) -> str:
    with h.Factory() as s:
        return s.get(VideoGenerationJob, job_id).status


def test_a_job_not_yet_sent_is_cancelled_at_once(h):
    h.seed(lambda s: s.add(_job("v-pending", "pending", None)))
    r = _cancel(h, "v-pending")
    assert r.status_code == 200, r.text
    assert r.json()["new_status"] == "cancelled"
    assert _status(h, "v-pending") == "cancelled"


def test_a_job_the_provider_has_is_cancelled_there(h):
    h.seed(lambda s: s.add(_job("v-sent", "submitted", "https://queue.fal.run/fal-ai/x/requests/r1")))
    r = _cancel(h, "v-sent")
    assert r.status_code == 200, r.text
    assert r.json()["new_status"] == "cancelling"
    assert "provider" in r.json()["message"]
    assert _status(h, "v-sent") == "cancelling"
    # Asked again: unchanged, the cancel is under way.
    again = _cancel(h, "v-sent")
    assert again.json()["new_status"] == "cancelling"


def test_a_pending_job_the_pipeline_already_sent_is_cancelled_there(h):
    # The pipeline wrote the provider's id and has not yet moved the row on.
    h.seed(lambda s: s.add(_job("v-racing", "pending", "r-2")))
    assert _cancel(h, "v-racing").json()["new_status"] == "cancelling"


def test_a_pending_job_whose_submission_is_unsettled_is_cancelled_there(h):
    # The pipeline recorded the submission and lost fal's answer: fal may have the job,
    # and the gateway finds it in fal's list and cancels it there.
    def seed(s):
        job = _job("v-unsettled", "pending", None)
        job.submit_started_at = datetime.now(timezone.utc)
        s.add(job)

    h.seed(seed)
    assert _cancel(h, "v-unsettled").json()["new_status"] == "cancelling"
    assert _status(h, "v-unsettled") == "cancelling"


def test_a_finished_job_and_another_tenants_are_not_changed(h):
    h.seed(lambda s: s.add(_job("v-done", "succeeded", "r-3")))
    h.seed(lambda s: s.add(_job("v-other", "submitted", "r-4", tenant="t2")))
    assert _cancel(h, "v-done").json()["new_status"] == "succeeded"
    assert _cancel(h, "v-other").status_code == 404
    assert _status(h, "v-other") == "submitted"
