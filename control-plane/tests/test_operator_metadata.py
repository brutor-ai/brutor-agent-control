# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Operator metadata (a model's `modelMetadata`, a provider's `metadata`, a
routing group's `customMetadata`): open by design, bounded, and never read
by the product.

* The bound (`kinds/operator_metadata.py`) holds in the kinds, offline and
  at plan time, and in the admin API's request models.
* The gateway has no field for these columns and no query names them; the
  control plane only stores and echoes them, at the sites listed here (a
  read planted anywhere fails the guard).
* What the gateway used to read from a model's metadata is its closed
  provider settings now: a Bedrock row's `aws_region`, a Vertex AI row's
  `gcp_project_id` and `gcp_location`, and a Google Speech-to-Text row's
  `gcs_staging_bucket` (`providerConfig.gcsStagingBucket` in a file).
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.api.v1.models.admin.llm_model import LLModelCreate, LLModelUpdate
from app.api.v1.models.admin.llm_provider import LLProviderCreate, LLProviderUpdate
from app.api.v1.models.admin.llm_routing_group import RoutingGroupCreate, RoutingGroupUpdate
from app.composition.config_kinds import CONFIG_KINDS
from app.services.config_as_code.kinds import operator_metadata as om
from app.services.llm import provider_config as pc
from tests.core_repo import core_repo_path

CONTROL = Path(__file__).resolve().parents[1]

KINDS = {
    "Model": ({"providerRef": {"name": "openai"}, "modelName": "gpt-5.2", "mode": "chat"}, "modelMetadata"),
    "Provider": ({"displayName": "vLLM", "category": "self_hosted", "defaultApiUrl": "https://vllm.example.com/v1"},
                 "metadata"),
    "RoutingGroup": ({"mode": "chat", "routingStrategy": "simple-shuffle"}, "customMetadata"),
}


def _deep(levels: int) -> Dict[str, Any]:
    node: Dict[str, Any] = {"leaf": 1}
    for _ in range(levels - 1):
        node = {"level": node}
    return node


GOOD = {"owner": "platform-team", "costCentre": "cc-114", "cost_center": "cc-114",
        "tags": ["eu", "chat"], "review": {"by": "ops", "at": "2026-11-01"}}
BAD = {
    "too many members": {f"m{i}": i for i in range(om.MAX_MEMBERS + 1)},
    "too deep": _deep(om.MAX_DEPTH + 1),
    "too deep in a list": {"a": [[[[{"b": 1}]]]]},
    "too large": {"note": "x" * om.MAX_BYTES},
    "a long name": {"n" * (om.MAX_NAME + 1): 1},
    "an empty name": {"": 1},
    "a secret by name": {"apiKey": "sk-not-a-real-key"},
    "a nested secret": {"vendor": {"client_secret": "s"}},
    "a password": {"password": "p"},
    "not an object": ["a"],
}


def _problems(kind: str, spec: Dict[str, Any]) -> List[Tuple[str, str]]:
    try:
        CONFIG_KINDS.handler(kind).spec_model.model_validate(spec)
    except ValidationError as e:
        return [(".".join(map(str, err["loc"])), err["msg"]) for err in e.errors()]
    return []


def _schema(kind: str) -> Draft202012Validator:
    return Draft202012Validator(CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True))


# ── the bound ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_operator_metadata_is_taken_as_written(kind):
    base, member = KINDS[kind]
    assert _problems(kind, {**base, member: GOOD}) == []
    assert _schema(kind).is_valid({**base, member: GOOD})
    assert getattr(CONFIG_KINDS.handler(kind).spec_model.model_validate({**base, member: GOOD}),
                   {"modelMetadata": "model_metadata", "customMetadata": "custom_metadata"}.get(member, member)) == GOOD
    assert _problems(kind, {**base, member: _deep(om.MAX_DEPTH)}) == []
    assert _problems(kind, {**base, member: {f"m{i}": i for i in range(om.MAX_MEMBERS)}}) == []


@pytest.mark.parametrize("kind", sorted(KINDS))
@pytest.mark.parametrize("case", sorted(BAD))
def test_operator_metadata_out_of_bounds_is_refused(kind, case):
    base, member = KINDS[kind]
    problems = _problems(kind, {**base, member: BAD[case]})
    assert problems and problems[0][0] == member, problems
    if "secret" in case or case == "a password":
        assert "exported in plain text" in problems[0][1]


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_the_published_schema_states_the_bound(kind):
    base, member = KINDS[kind]
    schema = CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True)["properties"][member]["anyOf"][0]
    assert schema["maxProperties"] == om.MAX_MEMBERS
    assert schema["propertyNames"] == {"minLength": 1, "maxLength": om.MAX_NAME}
    assert "Never read by the product" in schema["description"] and om.BOUND in schema["description"]
    validator = _schema(kind)
    for case in ("too many members", "a long name", "an empty name", "not an object"):
        assert not validator.is_valid({**base, member: BAD[case]}), case


@pytest.mark.parametrize("model, base, field", [
    (LLModelCreate, {"name": "m", "model_name": "gpt-5.2", "provider": "openai", "mode": "chat"}, "model_metadata"),
    (LLModelUpdate, {}, "model_metadata"),
    (LLProviderCreate, {"key": "vllm-x", "display_name": "vLLM"}, "metadata"),
    (LLProviderUpdate, {}, "metadata"),
    (RoutingGroupCreate, {"id": "pool", "name": "Pool", "mode": "chat"}, "custom_metadata"),
    (RoutingGroupUpdate, {}, "custom_metadata"),
])
def test_the_admin_api_holds_the_same_bound(model, base, field):
    assert getattr(model(**base, **{field: GOOD}), field) == GOOD
    for case, value in BAD.items():
        with pytest.raises(ValidationError):
            model(**base, **{field: value})


# ── never read ───────────────────────────────────────────────────────────


#: Every place the control plane names a column: it stores or echoes it,
#: never decides by it. A new mention (a read) fails the guard.
CONTROL_SITES = {
    "model_metadata": {
        "app/database/models/llm_model.py": 1,            # the column
        "app/api/v1/models/admin/llm_model.py": 3,        # the request and response members
        "app/services/llm/model/llm_models_manager.py": 2,  # the response, as stored
        "app/services/llm/model/llm_search_service.py": 2,  # the search response, as stored
        "app/database/init_llms.py": 3,                   # the seed stores none
    },
    "metadata_": {
        "app/database/models/llm_provider.py": 3,         # the column (and its comment), to_dict
        "app/services/llm_providers.py": 3,               # create and update store it
        "app/database/init_llm_providers.py": 1,          # the seed stores the catalogue's (none)
        "app/services/config_as_code/kinds/provider.py": 1,  # export reads it back as stored
    },
    "custom_metadata": {
        "app/database/models/llm_routing_group.py": 1,
        "app/api/v1/models/admin/llm_routing_group.py": 3,
        "app/services/llm/router/llm_router_service.py": 5,  # the updatable fields, the response, create
    },
}


def _python_files() -> Iterable[Path]:
    for root in ("app", "enterprise/brutor_enterprise"):
        yield from (CONTROL / root).rglob("*.py")


def mentions(column: str, files: Iterable[Tuple[str, str]]) -> Counter:
    """How many times each file names `column` (a routing group's
    `custom_metadata` only in a file about routing groups; a proxy log has
    a column of the same name)."""
    out: Counter = Counter()
    pattern = re.compile(rf"\b{re.escape(column)}\b")
    for name, text in files:
        if column == "custom_metadata" and not re.search(r"routing_group|RoutingGroup|LLMRoutingGroup", text):
            continue
        count = len(pattern.findall(text))
        if count:
            out[name] = count
    return out


def _control_files() -> List[Tuple[str, str]]:
    return [(p.relative_to(CONTROL).as_posix(), p.read_text(encoding="utf-8")) for p in _python_files()]


@pytest.mark.parametrize("column", sorted(CONTROL_SITES))
def test_the_control_plane_only_stores_and_echoes_operator_metadata(column):
    assert dict(mentions(column, _control_files())) == CONTROL_SITES[column]


def test_the_guard_catches_a_planted_read():
    files = _control_files()
    planted = files + [("app/services/llm/planted.py",
                        "def region(row):\n    return (row.model_metadata or {}).get('aws_region')\n")]
    assert mentions("model_metadata", planted) != CONTROL_SITES["model_metadata"]
    sneaky = [(n, t + "\nx = group.custom_metadata['tier']\n") if n.endswith("llm_router_service.py") else (n, t)
              for n, t in files]
    assert mentions("custom_metadata", sneaky) != CONTROL_SITES["custom_metadata"]


def _rust_sources() -> List[Tuple[str, str]]:
    root = core_repo_path()
    out = []
    for path in [*(root / "src").rglob("*.rs"), *(root / "enterprise" / "src").rglob("*.rs")]:
        out.append((path.relative_to(root).as_posix(), path.read_text(encoding="utf-8")))
    return out


def gateway_reads(sources: Iterable[Tuple[str, str]]) -> List[str]:
    """Where the gateway's code could read operator metadata: a field of a
    model or routing group row for it, a mention of a model's metadata, or a
    query naming a provider's or a routing group's metadata column."""
    found = []
    for name, text in sources:
        # The code, without its tests and comments.
        text = re.sub(r"//[^\n]*", "", text.split("#[cfg(test)]", 1)[0])
        if re.search(r"\bmodel_metadata\b", text):
            found.append(f"{name}: model_metadata")
        for struct in ("LlmModel", "LlmRoutingGroup"):
            m = re.search(rf"pub struct {struct} \{{(.*?)\n\}}", text, re.S)
            if m and re.search(r"pub (model_metadata|custom_metadata|metadata):", m.group(1)):
                found.append(f"{name}: a {struct} field for its metadata")
        for sql in re.findall(r'"([^"]*\b(?:llm_routing_groups|llm_providers)\b[^"]*)"', text):
            if re.search(r"\b(custom_metadata|metadata)\b", sql):
                found.append(f"{name}: a query of {sql!r}")
    return found


def test_the_gateway_never_reads_operator_metadata():
    assert gateway_reads(_rust_sources()) == []


def test_the_gateway_guard_catches_a_planted_read():
    planted = [("src/x.rs", 'let r = model.model_metadata.as_ref();'),
               ("src/models/db.rs", "pub struct LlmRoutingGroup {\n    pub custom_metadata: Option<Value>,\n}\n"),
               ("src/y.rs", 'sqlx::query("SELECT metadata FROM llm_providers WHERE id = $1")')]
    assert len(gateway_reads(planted)) == 3


# ── where the gateway reads what the metadata held ──────────────────────


def test_the_staging_bucket_is_a_provider_setting_of_a_google_speech_row():
    assert pc.GCP_STAGING_BUCKET in pc.KNOWN_KEYS and pc.GCP_STAGING_BUCKET not in pc.VERTEX_KEYS
    assert pc.problem("google", {"gcs_staging_bucket": "stt-staging"}) is None
    assert "bucket name" in pc.problem("google", {"gcs_staging_bucket": "Not A Bucket"})
    assert "only for a Google Cloud Speech-to-Text" in pc.problem("openai", {"gcs_staging_bucket": "stt-staging"})
    assert "not read by the gateway" in pc.problem("vertex_ai", {"gcs_staging_bucket": "stt-staging"})
    assert pc.public_view({"gcs_staging_bucket": "stt-staging"})["gcs_staging_bucket"] == "stt-staging"
    # The kind's closed providerConfig names it in camelCase.
    schema = CONFIG_KINDS.handler("Model").spec_model.model_json_schema(by_alias=True)
    config = schema["$defs"]["ModelProviderConfig"] if "$defs" in schema and "ModelProviderConfig" in schema["$defs"] \
        else schema["properties"]["providerConfig"]["anyOf"][0]
    assert "gcsStagingBucket" in config["properties"]


def test_the_gateway_reads_the_staging_bucket_from_the_provider_config():
    source = (core_repo_path() / "src/routes/audio_transcribe.rs").read_text(encoding="utf-8")
    body = source[source.index("fn google_staging_bucket("):][:600]
    assert ".and_then(|c| c.gcs_staging_bucket)" in body and "provider_config" in body
    auth = (core_repo_path() / "src/services/cloud_auth.rs").read_text(encoding="utf-8")
    assert "pub gcs_staging_bucket: Option<String>," in auth


@pytest.mark.parametrize("provider, config, metadata, word", [
    ("bedrock", {"aws_access_key_id": "AKIAEXAMPLE0000000", "aws_secret_access_key": "x"},
     {"aws_region": "eu-west-1"}, "aws_region"),
    ("vertex_ai", {"gcp_credentials_json": "{}", "gcp_location": "europe-west4"}, {"project": "acme"},
     "gcp_project_id"),
    ("vertex_ai", {"gcp_credentials_json": "{}", "gcp_project_id": "acme"}, {"region": "europe-west4"},
     "gcp_location"),
])
def test_a_setting_only_in_the_metadata_is_no_setting(provider, config, metadata, word):
    problem = pc.enabled_row_problem(provider, "m", None, config)
    assert problem and word in problem
    with pytest.raises(TypeError):
        pc.enabled_row_problem(provider, "m", None, config, metadata)  # the metadata is no argument
