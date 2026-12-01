# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A refused skill import says what is wrong with the upload in the product's
own words, never an exception's text: an OS error names server paths, and
the import's answer goes to the Admin Console (CodeQL
py/stack-trace-exposure, public alert 16). The text goes to the log.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from app.core.logging_system import BrutorLogger
from tests.admin_endpoint_harness import build_admin_harness


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router

    harness = build_admin_harness([create_agent_skills_admin_router(logger=BrutorLogger("test-skill-text"))])
    yield harness
    harness.close()


def _post(h, filename: str, data: bytes):
    r = h.client.post(
        "/v1/admin/agent-skills/import",
        files=[("files", (filename, data, "application/zip"))],
        headers=h.headers(),
    )
    assert r.status_code == 200, r.text
    (result,) = r.json()["results"]
    return result


def _zip(entries: dict, compression=zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buffer.getvalue()


SKILL_MD = b"---\nname: crc\ndescription: The crc skill\n---\n# crc\n"


def test_a_corrupt_member_is_refused_in_fixed_words(h):
    data = bytearray(_zip({"crc/SKILL.md": SKILL_MD}))
    at = bytes(data).index(b"# crc")
    data[at] = ord("X")  # the stored bytes no longer match the member's CRC
    result = _post(h, "crc.zip", bytes(data))
    assert result["status"] == "refused" and result["reason"] == "archive_member_corrupt"
    assert result["error"] == (
        "The file 'crc/SKILL.md' cannot be read from the zip: the archive is corrupt, truncated or uses an "
        "unsupported compression.")


def test_a_skill_md_that_is_not_utf8_names_the_offset_only(h):
    result = _post(h, "latin.zip", _zip({"latin/SKILL.md": b"---\nname: caf\xe9\n---\n"}))
    assert result["status"] == "refused" and result["reason"] == "skill_md_encoding"
    assert "codec" not in result["error"]
    assert result["error"] == "SKILL.md is not UTF-8 (an invalid byte at offset 13)."


def test_an_unreadable_upload_answers_without_the_os_error(h, monkeypatch):
    from starlette.datastructures import UploadFile

    async def broken(self, size=-1):
        raise OSError(28, "No space left on device", "/var/lib/brutor/spool/secret-upload-7f3a")

    monkeypatch.setattr(UploadFile, "read", broken)
    result = _post(h, "any.zip", _zip({"x/SKILL.md": SKILL_MD}))
    assert result["status"] == "refused" and result["reason"] == "invalid_archive"
    assert "/var/lib" not in result["error"] and "secret-upload" not in result["error"]
    assert "OSError" in result["error"]
