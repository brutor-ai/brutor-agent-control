# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `Skill` kind: an Agent Skill, by its name, and the version a document
delivers.

A document names the skill's directory (`spec.source`, which the client
packs into the request as the bundle `<metadata.name>.zip`) and what is
decided about the version that directory holds: whether it is published,
enabled and distributed, which version of the name is the tenant's active
one, and whether the skill is a trusted fact source. The rest of a skill's
life stays imperative (deprecation, archive, revocation, admission
exceptions, scans on request).

The product's rules, as its endpoints hold them, through their services
(`app/services/agent_skill_admin.py`):

* **Versions.** The version is the bundle's (`brutor.skill.yaml`). A version
  is never replaced: the same version with different content is refused
  (409 `version_content_mismatch`; raise the version). A document delivers
  the skill's newest version (an older one is selected with
  `activeVersion`); a deprecated, archived or revoked version cannot be
  delivered again, nor a published one return to draft.
* **The content** is compared as the product stores it: the portable bundle
  digest (SKILL.md as the product renders it, every file's bytes) and the
  digest of `brutor.skill.yaml` as the product renders it.
* **Admission.** A version is published only when admission admits it, as
  `POST /agent-skills/{id}/publish` would: the plan rehearses the import and
  the validation in a savepoint (the database computes the content hash)
  and asks admission. Until it admits, the apply imports and validates the
  version, queues its scans (follow-up `skill_scan`) and leaves its
  publication, and its selection as active version and any pin to it, for
  an apply after it clears (`deferred`, follow-up `skill_publication`
  pending, action `pending` when nothing else changes). An apply never
  publishes, selects or pins what admission has not cleared.
* **The price** (`pricing`) is the delivered version's declared price, as
  the admin API's price change writes it (`PATCH /agent-skills/{id}`, which
  never republishes the skill): compared as declared (its currency and
  amounts), converted at the tenant's rate when it is saved, exported as
  declared. Omitted: the version is unpriced.
* **Assignment and pins** are the groups': a `ResourceGroup` or `AISystem`
  document's `skills` (the kinds after this one reference skills by name).

Its natural key is the name; its resource id too (every version of it).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from pydantic import Field

from app.constants.agent_skill import SkillStatus
from app.core.admin_user.permissions import Permission
from app.database.models.agent_skill import AgentSkill, resource_group_agent_skills
from app.database.models.resource_group import GroupType, ResourceGroup
from app.services import agent_skill_admin as skill_admin
from app.services import agent_skill_block_list, agent_skill_provenance
from app.services.agent_skill_format import archive as skill_archive
from app.services.agent_skill_format.sidecar import version_problem
from app.services.agent_skill_versions import semver_key
from app.services.config_as_code.kinds.price_tables import SKILL_PRICING
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    Problem,
    SpecModel,
    Unplannable,
)

#: Admission's requirement states that wait on something that will happen
#: (a validation, a scan that is queued, running or not asked for yet).
_WAITING = frozenset({"draft", "not_scanned", "stale", "queued", "running"})
#: The statuses a delivered version may not have.
_RETIRED = (SkillStatus.DEPRECATED, SkillStatus.ARCHIVED, SkillStatus.REVOKED)
PENDING_ADMISSION = "pending_admission"


class SkillSpec(SpecModel):
    """An Agent Skill and the version its directory holds."""

    source: str = Field(
        ..., min_length=1, max_length=4096,
        description=("The skill's directory (SKILL.md, brutor.skill.yaml and its files), for the client: it packs "
                     "it deterministically and sends it as the bundle `<metadata.name>.zip`. A skill's name is one "
                     "string in three places: the document's `metadata.name`, the `name` in the front matter of "
                     "the directory's `SKILL.md` and the directory's name are the same, compared exactly (no case "
                     "folding, no Unicode normalisation); a document that generates `Skill` documents takes the "
                     "name from the directory. A document whose three differ is refused (`bundle_name_mismatch`): "
                     "by the client before it sends anything (a `SKILL.md` without a `name` too), and when the "
                     "server plans it"),
    )
    publish: bool = Field(True, description="Publish the version, once admission admits it")
    enabled: bool = Field(True, description="Whether the version is served once published")
    distribution: bool = Field(
        False, description="Standard distribution of the version: callers who may use it may retrieve its files")
    active_version: Optional[str] = Field(
        None, max_length=64,
        description="The tenant's active version of the name (a published one; a rollback names an older one); "
                    "omitted: none, a group reaches the highest published version assigned to it")
    trusted_fact_source: bool = Field(
        False, description="Whether run policies may rely on the skill's outputs as facts (every version; needs "
                           "run_policy:manage to change)")
    pricing: SKILL_PRICING.annotation = Field(None)


@dataclass
class SkillName:
    """The live skill: every version of the name, highest first."""

    name: str
    versions: List[AgentSkill] = field(default_factory=list)

    @property
    def head(self) -> AgentSkill:
        return self.versions[0]

    def version(self, version: str) -> Optional[AgentSkill]:
        return next((v for v in self.versions if v.version == version), None)


@dataclass
class Delivery:
    """What normalize learned of a document, for the plan and the write."""

    version: str
    bundle: Any
    inspected: Any
    provenance: Any
    identity: skill_admin.ContentIdentity
    new_version: bool
    admission: str
    requirements: List[Dict[str, Any]]
    policy_version: Optional[int]
    content_hash: Optional[str]
    validates: bool
    deferred: List[str]
    pricing: Optional[Dict[str, Any]] = None  # what the price change sends (the product's form)
    declared: Optional[Dict[str, Any]] = None  # the price as it is stored, seen as declared (the file's form)


def _admission_state(decision: Any) -> str:
    if decision.admitted:
        return "admitted"
    if all(r.state in _WAITING for r in decision.refused()):
        return "pending"
    return "refused"


class SkillKind(KindHandler):
    kind = "Skill"
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "Skill",
        "metadata": {"name": "refund-check"},
        "spec": {"source": "./skills/refund-check"},
    },)
    description = "An Agent Skill: its bundle, the version it delivers, publication, active version, distribution"
    spec_model = SkillSpec
    permissions = KindPermissions(
        read=Permission.AGENT_SKILL_READ.value,
        create=Permission.AGENT_SKILL_CREATE.value,
        update=Permission.AGENT_SKILL_UPDATE.value,
        delete=Permission.AGENT_SKILL_DELETE.value,
    )
    takes_bundle = True

    # -- documents ---------------------------------------------------------

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: SkillSpec) -> Dict[str, Any]:
        document = f"{self.kind}/{name}"
        problems: List[Problem] = []
        if description is not None:
            problems.append(Problem(document, "metadata.description", "a skill's description is its SKILL.md's"))
        bundle = ctx.bundles.get(name)
        if bundle is None:
            raise Unplannable(problems)  # `bundle_missing`, from the engine
        inspection = skill_archive.inspect_archive(bundle.data, bundle.filename)
        for d in inspection.diagnostics:
            problems.append(Problem(document, "spec.source", f"{d.rule}: {d.message}", "bundle_nonconforming"))
        if not inspection.diagnostics and len(inspection.skills) != 1:
            problems.append(Problem(document, "spec.source", f"the bundle holds {len(inspection.skills)} skills: a "
                                    "Skill document's bundle holds one", "bundle_nonconforming"))
        if problems:
            raise Unplannable(problems)
        inspected = inspection.skills[0]
        if not inspected.conforms or inspected.settings is None:
            raise Unplannable([Problem(document, "spec.source" + (f" ({d.path})" if d.path else ""),
                                       f"{d.rule}: {d.message}", "bundle_nonconforming")
                               for d in inspected.diagnostics] or
                              [Problem(document, "spec.source", "the skill does not conform", "bundle_nonconforming")])
        if inspected.name != name:
            raise Unplannable([Problem(document, "spec.source", f"the bundle holds the skill {inspected.name!r}: the "
                                       "document's name is the skill's", "bundle_name_mismatch")])
        if spec.active_version is not None and version_problem(spec.active_version):
            raise Unplannable([Problem(document, "spec.activeVersion", version_problem(spec.active_version) or "")])

        pricing = self._declared_price(ctx, document, spec)

        actor = getattr(ctx.admin, "username", None) or str(getattr(ctx.admin, "id", ""))
        provenance = agent_skill_provenance.zip_archive(bundle.data, bundle.filename)
        row = skill_admin.version_row(inspected, ctx.tenant_id, actor, provenance)
        identity = skill_admin.content_identity_of_inspected(row, inspected)
        version = inspected.settings.version
        live = self.find_by_name(ctx, name, False)
        existing = live.version(version) if live is not None else None

        if existing is not None and skill_admin.content_identity_of_row(ctx.db, existing) != identity:
            problems.append(Problem(document, "spec.source", f"version {version} of {name!r} exists with other "
                                    "content: a version is never replaced; raise `version` in brutor.skill.yaml",
                                    "version_content_mismatch"))
        if live is not None:
            head = live.head
            if (semver_key(version), version) < (semver_key(head.version), head.version):
                problems.append(Problem(document, "spec.source", f"the bundle holds version {version}, and {name!r} "
                                        f"has {head.version}: a document delivers the newest version (an older "
                                        "one is chosen with activeVersion)", "skill_version_behind"))
        if existing is not None and existing.status in _RETIRED:
            problems.append(Problem(document, "spec.source", f"version {version} of {name!r} is "
                                    f"{existing.status.value}: it cannot be delivered again; raise `version`",
                                    "skill_version_retired"))
        if existing is not None and existing.status == SkillStatus.PUBLISHED and not spec.publish:
            problems.append(Problem(document, "spec.publish", f"version {version} of {name!r} is published: a "
                                    "published version does not return to draft", "skill_version_published"))
        if problems:
            raise Unplannable(problems)

        admission, requirements, policy_version, content_hash, validates = self._admission(
            ctx, document, spec, inspected, provenance, existing, bundle)

        deferred: List[str] = []
        waits = spec.publish and admission not in ("published", "admitted")
        if waits:
            deferred.append(f"spec.publish: {PENDING_ADMISSION}")
        if spec.active_version is not None:
            chosen = existing if spec.active_version == version else (
                live.version(spec.active_version) if live is not None else None)
            if spec.active_version == version:
                if not spec.publish:
                    problems.append(Problem(document, "spec.activeVersion", "the active version is a published one: "
                                            "this document does not publish it", "skill_version_not_published"))
                elif waits:
                    deferred.append(f"spec.activeVersion: {PENDING_ADMISSION}")
            elif chosen is None:
                problems.append(Problem(document, "spec.activeVersion", f"{name!r} has no version "
                                        f"{spec.active_version}", "skill_version_not_found"))
            elif chosen.status != SkillStatus.PUBLISHED:
                problems.append(Problem(document, "spec.activeVersion", f"version {spec.active_version} of {name!r} "
                                        f"is {chosen.status.value}: only a published version is selected",
                                        "skill_version_not_published"))
        if problems:
            raise Unplannable(problems)

        ctx.planned[("skill_delivery", name)] = Delivery(
            version=version, bundle=bundle, inspected=inspected, provenance=provenance, identity=identity,
            new_version=existing is None, admission=admission, requirements=requirements,
            policy_version=policy_version, content_hash=content_hash, validates=validates, deferred=deferred,
            pricing=SKILL_PRICING.to_product(spec.pricing), declared=pricing,
        )
        return {
            "version": version,
            "bundleDigest": identity.bundle_digest,
            "settingsDigest": identity.settings_digest,
            "publish": spec.publish,
            "enabled": spec.enabled,
            "distribution": spec.distribution,
            "activeVersion": spec.active_version,
            "trustedFactSource": spec.trusted_fact_source,
            "pricing": pricing,
        }

    def _declared_price(self, ctx: Context, document: str, spec: SkillSpec) -> Optional[Dict[str, Any]]:
        """The document's price as it will be stored, seen as declared (in the
        file's form): the reader the price change runs, at the tenant's rate;
        its refusal at the file's path."""
        from fastapi import HTTPException

        from app.services import currency_rates
        from app.services.pricing import skill_pricing

        if spec.pricing is None:
            return None
        try:
            stored = currency_rates.normalise_table(ctx.db, ctx.tenant_id, currency_rates.KIND_SKILL,
                                                    SKILL_PRICING.to_product(spec.pricing))
        except HTTPException as e:
            detail = e.detail if isinstance(e.detail, dict) else {"message": e.detail}
            problem = SKILL_PRICING.problem(document, "spec.pricing", detail)
            raise Unplannable([problem or Problem(document, "spec.pricing", str(detail.get("message") or detail),
                                                  str(detail.get("code") or "invalid"))])
        return SKILL_PRICING.to_file(skill_pricing.declared_view(stored)) if stored is not None else None

    def _admission(self, ctx: Context, document: str, spec: SkillSpec, inspected: Any, provenance: Any,
                   existing: Optional[AgentSkill], bundle: Any) -> Tuple[str, List[Dict[str, Any]], Optional[int],
                                                                        Optional[str], bool]:
        """Admission's decision on the delivered version, as the apply's
        publish would take it: on the stored version, or for a version the
        apply imports (or a draft it validates) on a rehearsal of the import
        and the validation in a savepoint, rolled back. Answers the state,
        the requirements, the policy version, the content hash and whether
        the apply validates the version."""
        from app.services.agent_skill_admission import service as admission_service

        if not spec.publish:
            return "not_requested", [], None, getattr(existing, "content_hash", None), False
        if existing is not None and existing.status == SkillStatus.PUBLISHED:
            return "published", [], None, existing.content_hash, False
        publisher = admission_service.principal_ids(ctx.admin)
        rehearsal = ctx.db.begin_nested()
        try:
            if existing is None:
                result = skill_admin.import_inspected(bundle.filename, inspected, ctx.db, ctx.tenant_id, ctx.admin.id,
                                                      getattr(ctx.admin, "username", None) or str(ctx.admin.id),
                                                      ctx.logger, provenance)
                if result["status"] != "imported":
                    raise Unplannable([Problem(document, "spec.source", result.get("error") or result["status"],
                                               result.get("reason") or "skill_import_refused")])
                skill = ctx.db.get(AgentSkill, result["skill_id"])
            else:
                skill = existing
            validates = skill.status == SkillStatus.DRAFT
            if validates:
                errors = skill_admin.validate(ctx.db, skill)
                if errors:
                    raise Unplannable([Problem(document, "spec.source", e, "skill_invalid") for e in errors])
            decision = admission_service.decide(ctx.db, skill, publisher=publisher,
                                                publisher_label=str(ctx.admin.id))
            return (_admission_state(decision), [r.as_dict() for r in decision.requirements], decision.policy_version,
                    skill.content_hash, validates)
        finally:
            rehearsal.rollback()
            if existing is not None:
                ctx.db.expire(existing)

    def contribute(self, ctx: Context, name: str, normalized: Dict[str, Any]) -> None:
        delivery: Delivery = ctx.planned[("skill_delivery", name)]
        live = self.find_by_name(ctx, name, False)
        versions = {v.version: v.status.value for v in (live.versions if live is not None else [])}
        published = {v for v, s in versions.items() if s == SkillStatus.PUBLISHED.value}
        if delivery.admission == "admitted":
            published.add(delivery.version)
        ctx.planned[("skill", name)] = {
            "versions": sorted(set(versions) | {delivery.version}, key=lambda v: (semver_key(v), v)),
            "published": published,
            "pending": {delivery.version} if delivery.deferred else set(),
        }

    def annotate(self, ctx: Context, name: str, normalized: Dict[str, Any], row: Optional[Any], planned: Any) -> None:
        from app.services.config_as_code.documents import ConfigBundle, ConfigSkillAdmission, ConfigSkillPlan

        delivery: Delivery = ctx.planned[("skill_delivery", name)]
        planned.deferred = [d for d in delivery.deferred
                            if any(c.path == d.split(":", 1)[0] for c in planned.changes)]
        planned.skill = ConfigSkillPlan(
            version=delivery.version,
            new_version=delivery.new_version,
            bundle=ConfigBundle(filename=delivery.bundle.filename, sha256=delivery.bundle.sha256,
                                bytes=len(delivery.bundle.data)),
            bundle_digest=delivery.identity.bundle_digest,
            settings_digest=delivery.identity.settings_digest,
            content_hash=delivery.content_hash,
            admission=ConfigSkillAdmission(state=delivery.admission, requirements=delivery.requirements,
                                           policy_version=delivery.policy_version),
        )

    def extra_permissions(self, ctx: Context, name: str, desired: Optional[Dict[str, Any]],
                          live: Optional[Dict[str, Any]]) -> List[str]:
        if desired is None:
            return []
        before = live or {}
        out: List[str] = []
        # Publishing, choosing the version callers get and distributing it
        # need agent_skill:publish, as their endpoints do.
        if (desired["publish"] and not before.get("publish")) or \
                desired["activeVersion"] != before.get("activeVersion") or \
                desired["distribution"] != before.get("distribution", False):
            out.append(Permission.AGENT_SKILL_PUBLISH.value)
        if desired["trustedFactSource"] != before.get("trustedFactSource", False):
            out += [Permission.AGENT_SKILL_UPDATE.value, Permission.RUN_POLICY_MANAGE.value]
        if live is not None and desired["version"] != live.get("version"):
            out.append(Permission.AGENT_SKILL_CREATE.value)
        if desired.get("pricing") != before.get("pricing"):
            # A price change is the version's update (`PATCH /agent-skills/{id}`).
            out.append(Permission.AGENT_SKILL_UPDATE.value)
        return out

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[SkillName]:
        versions = skill_admin.versions_of(ctx.db, ctx.tenant_id, name, lock=lock)
        return SkillName(name, versions) if versions else None

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[SkillName]:
        return self.find_by_name(ctx, resource_id, lock)

    def list_live(self, ctx: Context) -> List[SkillName]:
        return [s for s in (self.find_by_name(ctx, n, False) for n in skill_admin.names(ctx.db, ctx.tenant_id))
                if s is not None]

    def resource_id(self, row: SkillName) -> str:
        return row.name

    def _active(self, ctx: Context, name: str) -> Optional[AgentSkill]:
        from app.database.models.agent_skill_active_version import AgentSkillActiveVersion

        active = ctx.db.query(AgentSkillActiveVersion).filter(
            AgentSkillActiveVersion.tenant_id == ctx.tenant_id, AgentSkillActiveVersion.skill_name == name).first()
        return ctx.db.get(AgentSkill, active.agent_skill_id) if active is not None else None

    def live_document(self, ctx: Context, row: SkillName) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        head = row.head
        identity = skill_admin.content_identity_of_row(ctx.db, head)
        active = self._active(ctx, row.name)
        return row.name, None, {
            "version": head.version,
            "bundleDigest": identity.bundle_digest,
            "settingsDigest": identity.settings_digest,
            "publish": head.status == SkillStatus.PUBLISHED,
            "enabled": bool(head.enabled),
            "distribution": bool(head.distribution_enabled),
            "activeVersion": active.version if active is not None else None,
            "trustedFactSource": skill_admin.skill_trust(ctx.db, ctx.tenant_id, row.name),
            "pricing": self._declared_of(head),
        }, []

    def export_spec(self, ctx: Context, name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
        """The document's spec: the directory the client writes the version's
        bundle to (named after the skill), and the decisions."""
        return {"source": name, **{k: v for k, v in spec.items()
                                   if k not in ("version", "bundleDigest", "settingsDigest")}}

    def dependents(self, ctx: Context, row: SkillName) -> List[Tuple[str, str]]:
        ids = [v.id for v in row.versions]
        # The two columns only: DISTINCT over the whole row compares its JSON
        # columns, which Postgres cannot (json has no equality operator).
        groups = ctx.db.query(ResourceGroup.name, ResourceGroup.group_type).join(
            resource_group_agent_skills, resource_group_agent_skills.c.resource_group_id == ResourceGroup.id
        ).filter(resource_group_agent_skills.c.agent_skill_id.in_(ids)).distinct().all() if ids else []
        return sorted({("AISystem" if g.group_type == GroupType.AI_SYSTEM else "ResourceGroup", g.name) for g in groups})

    # -- follow-ups --------------------------------------------------------

    def followups(self, resource: Any) -> List[str]:
        out = ["proxy_cache_invalidation"] if resource.action != "pending" else []
        skill = getattr(resource, "skill", None)
        if skill is not None:
            if resource.action != "pending" and (skill.new_version or skill.content_hash is not None) \
                    and skill.admission.state in ("pending", "refused") and self._scan_needed(skill):
                out.append("skill_scan")
            if any(d.startswith("spec.publish:") for d in resource.deferred):
                out.append("skill_publication")
        return out

    @staticmethod
    def _scan_needed(skill: Any) -> bool:
        """Whether a required scanner has no result for the content yet (a
        scan of it is not queued or running)."""
        return any(r.get("state") in ("not_scanned", "stale", "draft") for r in skill.admission.requirements
                   if not r.get("satisfied"))

    def waiting_followups(self, resource: Any) -> List[str]:
        return ["skill_publication"]

    def run_followup(self, ctx: Context, followup: Any) -> Any:
        if followup.kind != "skill_scan":
            return super().run_followup(ctx, followup)
        from app.constants.agent_skill_admission import ScanTrigger
        from app.services.agent_skill_admission import service as admission_service

        live = self.find_by_name(ctx, followup.resource.name, False)
        if live is None or live.head.status == SkillStatus.DRAFT:
            return followup.model_copy(update={"state": "skipped", "detail": "no validated version to scan"})
        try:
            requests = admission_service.scan(ctx.db, live.head, requested_by=str(ctx.admin.id),
                                              trigger=ScanTrigger.MANUAL)
            ctx.db.commit()
        except admission_service.ScanRefused as e:
            ctx.db.rollback()
            return followup.model_copy(update={"state": "failed", "code": e.code, "detail": str(e)})
        return followup.model_copy(update={
            "state": "done",
            "detail": f"version {live.head.version}: " + ", ".join(f"{r.scanner_id} {r.status}" for r in requests),
        })

    # -- writes ------------------------------------------------------------

    def create(self, ctx: Context, name: str, description: Optional[str], spec: SkillSpec) -> SkillName:
        self._import(ctx, name)
        row = self.find_by_name(ctx, name, True)
        assert row is not None
        return self._converge(ctx, name, spec, row)

    def update(self, ctx: Context, row: SkillName, name: str, description: Optional[str], spec: SkillSpec) -> SkillName:
        delivery: Delivery = ctx.planned[("skill_delivery", name)]
        if delivery.new_version:
            self._import(ctx, name)
            row = self.find_by_name(ctx, name, True) or row
        return self._converge(ctx, name, spec, row)

    def _import(self, ctx: Context, name: str) -> None:
        from fastapi import HTTPException

        delivery: Delivery = ctx.planned[("skill_delivery", name)]
        result = skill_admin.import_inspected(delivery.bundle.filename, delivery.inspected, ctx.db, ctx.tenant_id,
                                              ctx.admin.id, getattr(ctx.admin, "username", None) or str(ctx.admin.id),
                                              ctx.logger, delivery.provenance)
        skill_admin.audit_import(ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id, ctx.audit, 1, [result],
                                 [{"zip_filename": delivery.bundle.filename, "unassigned_files": []}])
        if result["status"] != "imported":
            raise HTTPException(409, f"spec.source: {result.get('error') or result['status']}")

    def _converge(self, ctx: Context, name: str, spec: SkillSpec, row: SkillName) -> SkillName:
        """Make the delivered version and the name what the document states,
        through the endpoints' services, leaving what waits on admission."""
        from app.api.v1.models.admin.agent_skill import AgentSkillUpdate

        delivery: Delivery = ctx.planned[("skill_delivery", name)]
        agent_skill_block_list.lock(ctx.db, ctx.tenant_id)
        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id)
        skill = row.version(delivery.version)
        assert skill is not None
        if bool(skill.enabled) != spec.enabled:
            skill_admin.update(*args, skill, AgentSkillUpdate(enabled=spec.enabled), ctx.logger)
        if self._declared_of(skill) != delivery.declared:
            # The price change the admin API makes: the version is not republished.
            skill_admin.update(*args, skill, AgentSkillUpdate(pricing=delivery.pricing), ctx.logger)
        if skill_admin.skill_trust(ctx.db, ctx.tenant_id, name) != spec.trusted_fact_source:
            skill_admin.update(*args, skill, AgentSkillUpdate(trusted_fact_source=spec.trusted_fact_source),
                               ctx.logger)
        if spec.publish and skill.status != SkillStatus.PUBLISHED:
            if delivery.admission == "admitted":
                # Admission decides again, in this transaction: a version it no
                # longer admits refuses the apply.
                skill_admin.publish(*args, skill, ctx.audit, ctx.logger)
            elif skill.status == SkillStatus.DRAFT:
                # Validated, so its content hash is fixed and its scans can run.
                errors = skill_admin.validate(ctx.db, skill)
                skill_admin.audit_validate(*args, ctx.audit, skill, errors)
        if bool(skill.distribution_enabled) != spec.distribution:
            skill_admin.set_distribution(*args, skill, spec.distribution, ctx.logger)
        active = self._active(ctx, name)
        wanted = spec.active_version
        if wanted is None:
            if active is not None:
                skill_admin.clear_active(*args, name)
        elif f"spec.activeVersion: {PENDING_ADMISSION}" not in delivery.deferred and \
                (active is None or active.version != wanted):
            target = row.version(wanted)
            assert target is not None
            skill_admin.select_active(*args, name, target.id, "configuration as code")
        ctx.db.flush()
        return self.find_by_name(ctx, name, False) or row

    @staticmethod
    def _declared_of(skill: AgentSkill) -> Optional[Dict[str, Any]]:
        from app.services.pricing import skill_pricing

        """The version's stored price as declared, in the file's form."""
        return SKILL_PRICING.to_file(skill_pricing.declared_view(skill.pricing)) if skill.pricing else None

    def delete(self, ctx: Context, row: SkillName) -> None:
        args = (ctx.request, ctx.db, ctx.admin, ctx.admin_type, ctx.tenant_id)
        if self._active(ctx, row.name) is not None:
            skill_admin.clear_active(*args, row.name)
        for version in reversed(row.versions):
            skill_admin.delete(*args, version, ctx.audit, ctx.logger)
