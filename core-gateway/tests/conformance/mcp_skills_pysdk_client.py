# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Black-box client of the Agent Skills server's MCP Skills extension: the
reference MCP Python SDK's own Skills client (modelcontextprotocol/python-sdk
#3485, merge commit 9a754b0aabb873d9707d52dc165b569fb442ec8c).

Run by `tests/integration/mcp_skills_pysdk.rs` with an isolated interpreter
(`python -I`) that has that SDK installed:

    python -I mcp_skills_pysdk_client.py <server url> <api key>

It connects (the SDK negotiates the protocol and reads `server/discover`),
lists every skill (following `nextCursor`), gets each by URI, reads every
listed file with `resources/read` and checks its SHA-256 digest and size and
the frontmatter against the entry (as a host must), and reads every directory
of each skill with `resources/directory/read`. Prints one JSON line with what
it saw; exits non-zero on the first thing that does not hold. The SDK's own
validators reject a non-conformant entry or result.
"""

import asyncio
import base64
import hashlib
import json
import sys

import httpx2
from mcp import Client
from mcp.client.extensions.skills import Skills
from mcp.client.streamable_http import streamable_http_client


def _bytes(content) -> bytes:
    text = getattr(content, "text", None)
    if text is not None:
        return text.encode("utf-8")
    return base64.b64decode(content.blob)


def _frontmatter(skill_md: str) -> dict:
    """The canonical frontmatter's fields (double-quoted scalars only)."""
    lines = skill_md.split("\n")
    assert lines[0] == "---", "SKILL.md starts with its frontmatter"
    fields: dict = {}
    metadata = None
    for line in lines[1:]:
        if line == "---":
            break
        if line == "metadata:":
            metadata = {}
            fields["metadata"] = metadata
            continue
        if line.startswith("  ") and metadata is not None:
            key, _, value = line.strip().partition(": ")
            metadata[json.loads(key)] = json.loads(value)
            continue
        key, _, value = line.partition(": ")
        fields[key] = json.loads(value.replace("\\x2D", "-"))
    return fields


async def main(url: str, key: str) -> None:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}, timeout=30)
    async with Client(streamable_http_client(url, http_client=http), extensions=[Skills()]) as client:
        skills_client = client.extension(Skills)
        listed = await skills_client.list_skills()
        seen = {"skills": [], "files": 0, "directories": 0}
        for entry in listed:
            got = await skills_client.get_skill(entry.uri)
            assert got.model_dump() == entry.model_dump(), "skills/get is the listed entry"
            assert isinstance(entry.resources, list), "a served skill has a complete manifest"
            for res in entry.resources:
                read = await client.read_resource(res.uri)
                data = _bytes(read.contents[0])
                assert len(data) == res.size, f"size of {res.uri}"
                assert "sha256:" + hashlib.sha256(data).hexdigest() == res.digest, f"digest of {res.uri}"
                if res.uri == entry.uri:
                    assert _frontmatter(data.decode("utf-8")) == dict(entry.frontmatter), "frontmatter"
                seen["files"] += 1
            root = entry.uri.rsplit("/", 1)[0]
            pending = [root]
            while pending:
                d = pending.pop()
                children = await skills_client.read_directory(d)
                seen["directories"] += 1
                pending.extend(c.uri for c in children if c.mime_type == "inode/directory")
            seen["skills"].append(entry.uri)
        print(json.dumps(seen, sort_keys=True))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2]))
