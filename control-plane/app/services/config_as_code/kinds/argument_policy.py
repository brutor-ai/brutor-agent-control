# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `ArgumentPolicy` kind: an AST-aware policy over a tool call's arguments
(`/v1/admin/argument-policies`).

    apiVersion: ai.brutor/config/v1
    kind: ArgumentPolicy
    metadata: {name: no-sql-writes}
    spec:
      surface: mcp_input
      target: db/query          # mcp_input: <server name>/<tool>, each a name or *
      argumentKey: sql
      analyzer: sql
      rules:
        - {denyIf: writes, message: "no writes"}
      severity: deny            # deny | approval_required | warn
      enabled: true
      duringSkill: refund-*     # omitted: a baseline policy

On `mcp_input` the target names the MCP server by its name (an `MCPServer`
of the same apply or a live one) or `*`, then the tool by its name or `*`
(`kinds/mcp_names.py`): the apply writes the server's id, an export the name.

`analyzerConfig` is the analyzer's own settings, in camelCase, closed per
analyzer: the sql analyzer's `dialect`; the json analyzer's `schema`
(`{required: [paths]}`), `strictNumbers` and the limits of its analysis
(`maxLeaves`, `maxDepth`, `maxArrayElements`); the url, shell and path
analyzers read none. The policy's resource groups are not
part of it: a `ResourceGroup` document binds its policies. Writes go
through `app/services/argument_policies.py`, which runs every save-time
check of the admin API (the analyzer's predicates, the presence guard, the
surfaces a save may name, the revision).
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import ConfigDict, Field, ValidationError

from app.core import validation_errors
from pydantic.alias_generators import to_camel

from app.api.v1.models.admin.argument_policy import (
    COMMUNITY_SURFACES,
    ANALYZER_CONFIGS,
    ArgumentPolicyCreateRequest,
    ArgumentPolicyUpdateRequest,
    JsonAnalyzerConfig,
    validate_policy_as_stored,
)
from app.core.admin_user.permissions import Permission
from app.database.models.argument_policy import ArgumentPolicy
from app.services import argument_policies
from app.services.config_as_code.kinds import closed, doc_case, mcp_names
from app.services.mcp_targets import MCP_INPUT
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    Problem,
    Reference,
    SpecModel,
    Unplannable,
    dump,
)


class ArgumentPolicyRuleSpec(SpecModel):
    deny_if: Optional[str] = Field(None, description="A predicate that, when true, refuses the call")
    allow_only_if: Optional[str] = Field(None, description="A predicate that, when false, refuses the call")
    values: Optional[List[Any]] = Field(None, description="The predicate's list operand")
    field: Optional[str] = Field(None, max_length=256, description="A dotted path into the arguments")
    value: Optional[Any] = Field(None, description="The comparison predicates' operand")
    severity: Optional[Literal["deny", "approval_required", "warn"]] = Field(
        None, description="The rule's own severity (over the policy's)"
    )
    message: Optional[str] = Field(None, description="Shown to the caller when the rule refuses")


#: The analyzer's settings as a file writes them: the closed settings of
#: the document's analyzer, in camelCase.
AnalyzerConfigDoc = closed.Tied(
    "analyzer", {a: m if m is not None else closed.NO_BLOCK for a, m in ANALYZER_CONFIGS.items()},
    "The analyzer's own settings (camelCase), closed per analyzer: sql takes dialect; json takes schema "
    "({required: [paths]}), strictNumbers and the limits of its analysis (maxLeaves, maxDepth, maxArrayElements); "
    "url, shell and path take none", what="the analyzer")

#: Every member name a policy's sentences may name, as the product names it.
_VOCABULARY = frozenset({*JsonAnalyzerConfig.model_fields, "analyzer_config", "argument_key", "deny_if",
                         "allow_only_if", "during_skill"})


def _file_message(message: str) -> str:
    return doc_case.file_message(message, _VOCABULARY)


def _config_product(value: Any) -> Any:
    return doc_case.to_product(value) if value else None


def _config_file(value: Any) -> Any:
    return doc_case.to_file(value) if value else None


def _ties(schema: Dict[str, Any]) -> None:
    schema["allOf"] = AnalyzerConfigDoc.ties("analyzerConfig", "analyzer")


class ArgumentPolicySpec(SpecModel):
    surface: str = Field(..., description="Where the policy runs: " + ", ".join(COMMUNITY_SURFACES))
    target: str = Field(..., min_length=1, max_length=255,
                        description="What the policy judges: on mcp_input `<server name>/<tool>`, the server an "
                                    "MCPServer's name or `*`, the tool a name or `*`; else the tool's or skill's name, "
                                    "or `*`")
    argument_key: str = Field(..., min_length=1, max_length=255, description="The argument the analyzer reads")
    analyzer: Literal["sql", "url", "shell", "path", "json"]
    analyzer_config: AnalyzerConfigDoc.annotation = Field(None)
    rules: List[ArgumentPolicyRuleSpec] = Field(default_factory=list)
    enabled: bool = True
    severity: Literal["deny", "approval_required", "warn"] = "deny"
    during_skill: Optional[str] = Field(
        None, pattern=r"^[a-z0-9*?-]{1,128}$", description="Only while a skill this names (a glob) scopes the call"
    )

    model_config = ConfigDict(json_schema_extra=_ties)


def _rule_dict(rule: ArgumentPolicyRuleSpec) -> Dict[str, Any]:
    return {k: v for k, v in rule.model_dump().items() if v is not None}


def _rules_spec(stored: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    out = []
    for rule in stored or []:
        camel = {to_camel(k): v for k, v in rule.items() if v is not None}
        out.append(dump_rule(ArgumentPolicyRuleSpec.model_validate(camel)))
    return out


def dump_rule(rule: ArgumentPolicyRuleSpec) -> Dict[str, Any]:
    return rule.model_dump(by_alias=True, mode="json", exclude_none=True)


def _spec_path(loc: Tuple[Any, ...]) -> str:
    path = "spec"
    for part in loc:
        path += f"[{part}]" if isinstance(part, int) else f".{to_camel(str(part))}"
    return path


class ArgumentPolicyKind(KindHandler):
    kind = "ArgumentPolicy"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "ArgumentPolicy",
        "metadata": {"name": "no-sql-writes"},
        "spec": {
            "surface": "mcp_input",
            "target": "crm/query",
            "argumentKey": "sql",
            "analyzer": "sql",
            "rules": [{"denyIf": "writes", "message": "The CRM is read-only for agents"}],
        },
    },)
    description = "An AST-aware policy over a tool call's arguments (/v1/admin/argument-policies)"
    spec_model = ArgumentPolicySpec
    references_to = ("MCPServer",)
    permissions = KindPermissions(
        read=Permission.ARGUMENT_POLICY_READ.value,
        create=Permission.ARGUMENT_POLICY_CREATE.value,
        update=Permission.ARGUMENT_POLICY_UPDATE.value,
        delete=Permission.ARGUMENT_POLICY_DELETE.value,
    )

    def references(self, spec: ArgumentPolicySpec) -> List[Reference]:
        return mcp_names.reference(spec.target, "spec.target") if spec.surface == MCP_INPUT else []

    def _create_fields(self, name: str, description: Optional[str], spec: ArgumentPolicySpec,
                       target: Optional[str] = None) -> Dict[str, Any]:
        """The admin API's create request of the document, as its fields;
        `target` the stored form of the document's (default: as written)."""
        return dict(
            name=name,
            description=description,
            surface=spec.surface,
            target=spec.target if target is None else target,
            argument_key=spec.argument_key,
            analyzer=spec.analyzer,
            analyzer_config=_config_product(spec.analyzer_config),
            rules=[_rule_dict(r) for r in spec.rules],
            enabled=spec.enabled,
            severity=spec.severity,
            during_skill=spec.during_skill,
        )

    def _target(self, ctx: Context, spec: ArgumentPolicySpec) -> str:
        """The stored form of the document's target: on mcp_input its
        server's name resolved to the server's id."""
        return mcp_names.to_stored(ctx, spec.target, "spec.target") if spec.surface == MCP_INPUT else spec.target

    def _create_request(self, ctx: Context, name: str, description: Optional[str],
                        spec: ArgumentPolicySpec) -> ArgumentPolicyCreateRequest:
        return ArgumentPolicyCreateRequest(**self._create_fields(name, description, spec, self._target(ctx, spec)))

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: ArgumentPolicySpec) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        if spec.surface == MCP_INPUT:
            wrong = mcp_names.problem(spec.target, any_server=True, what="an mcp_input policy target")
            if wrong:
                raise Unplannable([Problem(document, "spec.target", wrong, "argument_policy_target_invalid")])
        live = self.find_by_name(ctx, name, False)
        if spec.surface not in COMMUNITY_SURFACES and live is not None and live.surface == spec.surface:
            # An Enterprise surface the stored policy names already is kept
            # (the admin API's rule); the checks of the rest still run.
            rules = [_rule_dict(r) for r in spec.rules]
            try:
                argument_policies.validate_merged_predicates(spec.analyzer, rules)
                validate_policy_as_stored(rules, _config_product(spec.analyzer_config), spec.argument_key,
                                          spec.severity, spec.surface, analyzer=spec.analyzer)
            except HTTPException as e:
                raise Unplannable([Problem(document, "spec", _file_message(str(e.detail)))]) from None
            except ValueError as e:
                raise Unplannable([Problem(document, "spec", _file_message(str(e)))]) from None
        else:
            # The admin API's checks of a whole policy, on the policy as it
            # will be stored (an mcp_input target names its server's id: a
            # stand-in here): the request model of a create runs every one.
            fields = self._create_fields(name, description, spec, mcp_names.stand_in(spec.target, {})
                                         if spec.surface == MCP_INPUT else None)
            try:
                ArgumentPolicyCreateRequest(**fields)
            except ValidationError as e:
                raise Unplannable([
                    Problem(document, _spec_path(tuple(err["loc"])),
                            _file_message(err["msg"].removeprefix("Value error, ")))
                    for err in validation_errors.problems(e, fields, ArgumentPolicyCreateRequest)
                ]) from None
        out = dump(spec)
        out["analyzerConfig"] = spec.analyzer_config or None  # the file's form, closed
        out["rules"] = [dump_rule(r) for r in spec.rules]
        return out

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[ArgumentPolicy]:
        q = ctx.db.query(ArgumentPolicy).filter(ArgumentPolicy.tenant_id == ctx.tenant_id, ArgumentPolicy.name == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[ArgumentPolicy]:
        q = ctx.db.query(ArgumentPolicy).filter(
            ArgumentPolicy.tenant_id == ctx.tenant_id, ArgumentPolicy.id == resource_id
        )
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[ArgumentPolicy]:
        return (
            ctx.db.query(ArgumentPolicy)
            .filter(ArgumentPolicy.tenant_id == ctx.tenant_id)
            .order_by(ArgumentPolicy.name)
            .all()
        )

    def live_document(self, ctx: Context, row: ArgumentPolicy) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        warnings: List[str] = []
        target = row.target
        if row.surface == MCP_INPUT:
            target = mcp_names.to_document(row.target, mcp_names.server_names(ctx, [row.target]),
                                           f"ArgumentPolicy/{row.name}: the target", warnings)
        spec = {
            "surface": row.surface,
            "target": target,
            "argumentKey": row.argument_key,
            "analyzer": row.analyzer,
            "analyzerConfig": _config_file(row.analyzer_config),
            "rules": _rules_spec(row.rules),
            "enabled": bool(row.enabled),
            "severity": row.severity,
            "duringSkill": row.during_skill,
        }
        return row.name, row.description, spec, warnings

    def dependents(self, ctx: Context, row: ArgumentPolicy) -> List[Tuple[str, str]]:
        return [("ResourceGroup", g.name) for g in (row.groups or [])]

    def create(self, ctx: Context, name: str, description: Optional[str], spec: ArgumentPolicySpec) -> ArgumentPolicy:
        body = self._create_request(ctx, name, description, spec)
        return argument_policies.create(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, body, ctx.audit)

    def update(self, ctx: Context, row: ArgumentPolicy, name: str, description: Optional[str],
               spec: ArgumentPolicySpec) -> ArgumentPolicy:
        # Every field set (a null clears), the groups left out, at the
        # revision the apply holds the row at.
        body = ArgumentPolicyUpdateRequest(
            name=name,
            description=description,
            surface=spec.surface,
            target=self._target(ctx, spec),
            argument_key=spec.argument_key,
            analyzer=spec.analyzer,
            analyzer_config=_config_product(spec.analyzer_config),
            rules=[_rule_dict(r) for r in spec.rules],
            enabled=spec.enabled,
            severity=spec.severity,
            during_skill=spec.during_skill,
            revision=row.revision,
        )
        return argument_policies.update(
            ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, body, ctx.audit
        )

    def delete(self, ctx: Context, row: ArgumentPolicy) -> None:
        argument_policies.delete(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, row, ctx.audit)
