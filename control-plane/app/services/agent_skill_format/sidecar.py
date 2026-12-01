# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""`brutor.skill.yaml`: the product's settings of a skill version, beside its SKILL.md.

A SKILL.md holds the six fields of the Agent Skills specification and no
other. What this product adds to a version travels in one file of its own,
`brutor.skill.yaml` at the root of the skill's directory. An export writes it
(the admin export; the Portal's local-install bundle does not: an agent on a
laptop has no use for it), an import and a skill-source sync read it, and
any other host ignores it as one more file of the directory (the
specification allows any). It is never stored as a file of the skill: it is
the version's own settings, and a skill's file may not have its name.

Format version 1, read with the format's strict YAML reader (every scalar a
string; see `yaml_strict`)::

    format: brutor.skill/1                  required, the first key
    version: "1.2.0"                        required: major.minor.patch
    disclosure_mode: progressive            progressive | execute | both (default progressive)
    risk_classes:                           absent: not declared; [] declared none
      - read_only                           destructive | idempotent | open_world | read_only
    egress_allowlist:                       absent or []: no network
      - host: api.example.com               or cidr: 203.0.113.0/24
        ports: [443]                        1-65535 (default [443])
    gateway:                                the gateway settings (`gateway.py`), every key optional
      approval_required: true               true | false
      required_mcp_servers: [sc-01J...]
      required_llm_models: [chat]
      oauth_scopes_required: [read:data]
      rate_limit_tier: standard             standard | premium | enterprise
      tags: [finance]
      category: reporting
      icon_name: BarChart3
      input_schema: '{"type": "object", ...}'   a JSON object, as JSON text
      parameters: '[{"name": "q"}]'             a JSON list, as JSON text
    bundle_digest: "sha256:<hex>"           written by an export, last; see below

`bundle_digest` is the version's portable bundle digest
(`app/services/agent_skill_identity.py`): the SHA-256 of the listing of
SKILL.md and every file of the directory (raw bytes; this file is not in
it). An export appends it; an import (a zip, a skill-source sync) that finds
it checks the directory against it and refuses the skill when they differ
(`sidecar.bundle_digest_mismatch`). It is never stored as a setting: the
stored rendering (`agent_skills.skill_sidecar`) has no such line.

An unknown key, a missing `format` or `version`, or a value of the wrong
shape is refused (`sidecar.*` rules). An egress rule is judged as the admin
API judges it (private destinations only inside the operator's setting).

Not in the file: what belongs to the skill rather than to one version, or to
the installation (`enabled`, `distribution_enabled`, `trusted_fact_source`,
the price, the tenant limits, the groups); no tenant, no row id, no date.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.constants.agent_skill import SkillDisclosureMode
from app.services import agent_skill_egress, agent_skill_risk
from app.services.agent_skill_format import gateway as gateway_config
from app.services.agent_skill_format import yaml_strict
from app.services.agent_skill_format.diagnostics import BRUTOR, Diagnostic, FormatRefused
from app.services.agent_skill_format.skill_md import quote as skill_md_quote

SIDECAR_FILENAME = "brutor.skill.yaml"
FORMAT = "brutor.skill/1"
MAX_SIDECAR_BYTES = 262_144
DEFAULT_VERSION = "1.0.0"

_KEYS = ("format", "version", "disclosure_mode", "risk_classes", "egress_allowlist", "gateway", "bundle_digest")
_BUNDLE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_PORT = re.compile(r"[1-9][0-9]{0,4}")
_GATEWAY_LISTS = ("required_mcp_servers", "required_llm_models", "oauth_scopes_required", "tags")
_GATEWAY_TEXTS = ("rate_limit_tier", "category", "icon_name")
_GATEWAY_JSON = {"input_schema": dict, "parameters": list}


def version_problem(value: object) -> Optional[str]:
    """Why `value` is not a version (major.minor.patch, numbers without
    leading zeros), or None."""
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        return f"the version {value!r} is not major.minor.patch (for example '1.0.0')"
    return None


def validate_version(value: object) -> str:
    problem = version_problem(value)
    if problem:
        raise ValueError(problem[0].upper() + problem[1:])
    assert isinstance(value, str)
    return value


@dataclass(frozen=True)
class SkillSettings:
    """A version's product settings, as stored."""

    version: str = DEFAULT_VERSION
    disclosure_mode: SkillDisclosureMode = SkillDisclosureMode.PROGRESSIVE
    risk_classes: Optional[List[str]] = None
    egress_allowlist: List[Dict[str, Any]] = field(default_factory=list)
    gateway: Dict[str, Any] = field(default_factory=dict)
    #: The bundle digest the file states (an export's), or None. Not a
    #: setting: the importer checks the directory against it.
    bundle_digest: Optional[str] = None


def _d(rule: str, message: str, key: Optional[str] = None) -> Diagnostic:
    return Diagnostic(f"sidecar.{rule}", message, BRUTOR, key, SIDECAR_FILENAME)


def _string_list(value: Any, key: str, found: List[Diagnostic]) -> Optional[List[str]]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        found.append(_d("type", f"'{key}' must be a list of strings.", key))
        return None
    return value


def _gateway(value: Any, outer: List[Diagnostic]) -> Dict[str, Any]:
    found: List[Diagnostic] = []
    try:
        return _gateway_typed(value, found)
    finally:
        outer.extend(found)


def _gateway_typed(value: Any, found: List[Diagnostic]) -> Dict[str, Any]:
    if not isinstance(value, dict):
        found.append(_d("type", "'gateway' must be a mapping.", "gateway"))
        return {}
    typed: Dict[str, Any] = {}
    for key, item in value.items():
        where = f"gateway.{key}"
        if key == "approval_required":
            if item not in ("true", "false"):
                found.append(_d("type", f"'{where}' must be true or false.", where))
                continue
            typed[key] = item == "true"
        elif key in _GATEWAY_LISTS:
            listed = _string_list(item, where, found)
            if listed is not None:
                typed[key] = listed
        elif key in _GATEWAY_TEXTS:
            if not isinstance(item, str):
                found.append(_d("type", f"'{where}' must be a string.", where))
                continue
            typed[key] = item
        elif key in _GATEWAY_JSON:
            kind = _GATEWAY_JSON[key]
            try:
                decoded = json.loads(item) if isinstance(item, str) else None
            except ValueError:
                decoded = None
            if not isinstance(decoded, kind):
                found.append(_d("type", f"'{where}' must be a JSON {'object' if kind is dict else 'list'}, "
                                        "written as JSON text.", where))
                continue
            typed[key] = decoded
        else:
            found.append(_d("unknown_key", f"'gateway' has no setting {key!r}.", where))
    if found:
        return {}
    try:
        return gateway_config.canonical(typed)
    except gateway_config.GatewayConfigRefused as e:
        found.append(_d("gateway", str(e), "gateway"))
        return {}


def check_sidecar(raw: object) -> Tuple[Optional[SkillSettings], List[Diagnostic]]:
    """Read a `brutor.skill.yaml` (bytes or text): (the settings, []) when it
    conforms, else (None, every diagnostic)."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            return None, [_d("encoding", f"{SIDECAR_FILENAME} is not UTF-8 (an invalid byte at offset {e.start}).")]
    elif isinstance(raw, str):
        text = raw
    else:
        return None, [_d("encoding", f"{SIDECAR_FILENAME} must be text.")]
    try:
        doc = yaml_strict.load(text, max_bytes=MAX_SIDECAR_BYTES, path=SIDECAR_FILENAME)
    except yaml_strict.YamlRefused as e:
        return None, [e.diagnostic]
    if not isinstance(doc, dict):
        return None, [_d("not_mapping", f"{SIDECAR_FILENAME} must be a YAML mapping.")]

    found: List[Diagnostic] = []
    keys = list(doc)
    if not keys or keys[0] != "format":
        found.append(_d("format", f"{SIDECAR_FILENAME} must start with 'format: {FORMAT}'.", "format"))
    elif doc["format"] != FORMAT:
        found.append(_d("format", f"{SIDECAR_FILENAME} is format {doc['format']!r}; this product reads {FORMAT!r}.",
                        "format"))
    for key in keys:
        if key not in _KEYS:
            found.append(_d("unknown_key", f"{SIDECAR_FILENAME} has no setting {key!r} "
                                           f"(it takes {', '.join(_KEYS)}).", key))

    version = doc.get("version")
    if version is None:
        found.append(_d("version", f"{SIDECAR_FILENAME} must give the version ('version: \"1.0.0\"').", "version"))
    elif version_problem(version):
        found.append(_d("version", f"In {SIDECAR_FILENAME}, {version_problem(version)}.", "version"))

    disclosure = SkillDisclosureMode.PROGRESSIVE
    if "disclosure_mode" in doc:
        try:
            disclosure = SkillDisclosureMode(doc["disclosure_mode"])
        except ValueError:
            found.append(_d("disclosure_mode", "'disclosure_mode' must be progressive, execute or both.",
                            "disclosure_mode"))

    risk: Optional[List[str]] = None
    if "risk_classes" in doc:
        listed = _string_list(doc["risk_classes"], "risk_classes", found)
        if listed is not None:
            try:
                risk = agent_skill_risk.canonical(listed)
            except agent_skill_risk.RiskClassesRefused as e:
                found.append(_d("risk_classes", f"'risk_classes': {e}.", "risk_classes"))

    egress: List[Dict[str, Any]] = []
    if "egress_allowlist" in doc:
        rules = doc["egress_allowlist"]
        typed_rules: List[Any] = []
        if not isinstance(rules, list):
            found.append(_d("type", "'egress_allowlist' must be a list of rules.", "egress_allowlist"))
        else:
            for rule in rules:
                if isinstance(rule, dict) and "ports" in rule:
                    ports = rule["ports"]
                    if isinstance(ports, list) and all(isinstance(p, str) and _PORT.fullmatch(p) for p in ports):
                        rule = {**rule, "ports": [int(p) for p in ports]}
                    else:
                        found.append(_d("type", "An egress rule's 'ports' must be a list of port numbers.",
                                        "egress_allowlist"))
                        continue
                typed_rules.append(rule)
            try:
                egress = agent_skill_egress.canonical(typed_rules)
            except agent_skill_egress.EgressRefused as e:
                found.append(_d("egress_allowlist", f"'egress_allowlist': {e}.", "egress_allowlist"))

    gateway: Dict[str, Any] = {}
    if "gateway" in doc:
        gateway = _gateway(doc["gateway"], found)

    bundle_digest: Optional[str] = None
    if "bundle_digest" in doc:
        stated = doc["bundle_digest"]
        if isinstance(stated, str) and _BUNDLE_DIGEST.fullmatch(stated):
            bundle_digest = stated
        else:
            found.append(_d("bundle_digest", "'bundle_digest' must be 'sha256:' and 64 lowercase hex digits.",
                            "bundle_digest"))

    if found:
        return None, found
    assert isinstance(version, str)
    return SkillSettings(version=version, disclosure_mode=disclosure, risk_classes=risk,
                         egress_allowlist=egress, gateway=gateway, bundle_digest=bundle_digest), []


def parse_sidecar(raw: object) -> SkillSettings:
    settings, found = check_sidecar(raw)
    if found or settings is None:
        raise FormatRefused(found)
    return settings


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


_q = skill_md_quote


def _list(key: str, values: List[str], indent: str) -> List[str]:
    if not values:
        return [f"{indent}{key}: []"]
    return [f"{indent}{key}:"] + [f"{indent}  - {_q(v)}" for v in values]


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def render_sidecar(settings: SkillSettings) -> str:
    """The canonical `brutor.skill.yaml` of `settings`: keys in the order of
    the format, the gateway's in its schema's order, every string
    double-quoted, nothing that varies between two exports of one version."""
    disclosure = settings.disclosure_mode
    lines = [f"format: {FORMAT}", f"version: {_q(settings.version)}",
             f"disclosure_mode: {disclosure.value if isinstance(disclosure, SkillDisclosureMode) else disclosure}"]
    if settings.risk_classes is not None:
        lines += _list("risk_classes", list(settings.risk_classes), "")
    if settings.egress_allowlist:
        lines.append("egress_allowlist:")
        for rule in settings.egress_allowlist:
            kind = "host" if "host" in rule else "cidr"
            lines.append(f"  - {kind}: {_q(rule[kind])}")
            lines.append("    ports: [" + ", ".join(str(p) for p in rule["ports"]) + "]")
    gw = gateway_config.canonical(settings.gateway)
    if gw:
        lines.append("gateway:")
        for key in gateway_config.SkillGatewayConfig.model_fields:
            if key not in gw:
                continue
            value = gw[key]
            if key == "approval_required":
                lines.append(f"  {key}: {'true' if value else 'false'}")
            elif key in _GATEWAY_LISTS:
                lines += _list(key, value, "  ")
            elif key in _GATEWAY_JSON:
                lines.append(f"  {key}: {_q(_json(value))}")
            else:
                lines.append(f"  {key}: {_q(value)}")
    if settings.bundle_digest is not None:
        lines.append(f"bundle_digest: {_q(settings.bundle_digest)}")
    return "\n".join(lines) + "\n"
