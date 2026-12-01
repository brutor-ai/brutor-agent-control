# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Identity policy routes (Community Edition).

* `GET|PUT /admin/resource-groups/{group_id}/identity-policy`: a group's
  explicit identity policy, its effective policy and where each value comes
  from. A write that relaxes what the group inherits is refused with every
  such field named.
* `GET /admin/ai-systems/{ai_system_id}/identity/summary` and
  `/identity/credentials`: the credentials the core recorded on the calls of
  an AI System's subtree, aggregated in SQL.
* `GET /admin/ai-systems/{ai_system_id}/identity/networks`: the networks and
  clients the system's credentials were used from (the network sightings).
* `GET /admin/identity/network-classification`: which cloud IP range files
  and operator databases the core has loaded, how old they are, and whether
  a rule refusing keys by network class can be enforced with them.

The resolution itself is `app/services/identity_policy.py`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.refusal import Refusal
from app.api.v1.models.admin.identity_policy import (
    CredentialFormsResponse,
    IdentityCredentialsResponse,
    IdentityNetworksResponse,
    NetworkClassificationResponse,
    IdentityPolicyPut,
    IdentityPolicyResponse,
    IdentitySummaryResponse,
)
from app.constants.identity import CREDENTIAL_LEVELS
from app.core.admin_user.dependencies import (
    acting_tenant_id,
    get_audit_logger,
    get_current_admin,
    require_permission,
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.logging_system import BrutorLogger
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.resource_group import ResourceGroup
from app.middleware.trusted_proxies import client_ip
from app.services import core_identity_client
from app.services import identity_policy as ip
from app.services.identity_detection import views as network_views
from app.services.identity_policy import SUBTREE_CTE, since_clause
from app.services.governed_calls import is_identity_call_sql
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.compliance.profile import system_frameworks

AUDIT_ACTION = "resource_group.identity_policy.update"

#: Between an X.509-SVID's SPIFFE ID and the first 16 hex digits of its
#: leaf's SHA-256, in its reference (`x509:<spiffe_id>#<hex>`).
X509_REF_SEPARATOR = "#"


def credential_group_sql(db: Session, alias: str) -> str:
    """The reference a credential is listed under: an X.509-SVID's SPIFFE ID
    (`x509:<spiffe_id>`, one row per SPIFFE ID whatever its certificates), a
    Brutor token's parent reference, every other reference as it is."""
    ref, kind = f"{alias}.credential_ref", f"{alias}.credential_kind"
    sep = X509_REF_SEPARATOR
    if db.get_bind().dialect.name == "postgresql":
        prefix, has_sep = f"split_part({ref}, '{sep}', 1)", f"strpos({ref}, '{sep}') > 0"
    else:
        prefix, has_sep = f"substr({ref}, 1, instr({ref}, '{sep}') - 1)", f"instr({ref}, '{sep}') > 0"
    return f"(CASE WHEN {kind} = 'x509_svid' AND {has_sep} THEN {prefix} ELSE {ip.credential_group_sql(db, alias)} END)"

def identity_policy_response(db: Session, group: ResourceGroup, resolution: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "group_id": group.id,
        "group_name": group.name,
        "is_ai_system": ip.is_ai_system(group),
        "lifecycle_stage": group.lifecycle_stage,
        "eu_ai_act_risk_tier": group.eu_ai_act_risk_tier,
        "compliance_frameworks": system_frameworks(db, group),
        "attributed_to_ai_system": resolution["attributed_to_ai_system"],
        "policy": group.identity_policy,
        "effective": resolution["effective"],
        "inherited_floor": resolution["inherited_floor"],
        "sources": resolution["sources"],
        "max_user_key_ttl_days": resolution["max_user_key_ttl_days"],
    }


def refuse_unknown_issuers(db: Session, tenant_id: str, issuers) -> None:
    unknown = ip.unknown_issuers(db, tenant_id, issuers)
    if unknown:
        raise Refusal(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "identity_policy_unknown_issuer",
            "allowed_issuers names identity providers that are not workload issuers of this tenant",
            issuers=unknown,
        )


def create_identity_policy_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(tags=["Identity Policy"])

    def _managing_tenant(
        request: Request, admin=Depends(require_permission(Permission.IDENTITY_POLICY_MANAGE))
    ) -> str:
        """The tenant a write acts on, resolved before the body is read: a
        caller that acts on no tenant is refused before anything else."""
        return acting_tenant_id(request, admin)

    def _group(db: Session, tenant_id: str, group_id: str) -> ResourceGroup:
        group = (
            db.query(ResourceGroup)
            .filter(ResourceGroup.id == group_id, ResourceGroup.tenant_id == tenant_id)
            .first()
        )
        if group is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Resource group '{group_id}' not found")
        return group

    def _system(db: Session, tenant_id: str, ai_system_id: str) -> ResourceGroup:
        group = _group(db, tenant_id, ai_system_id)
        if not ip.is_ai_system(group):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"AI System '{ai_system_id}' not found")
        return group

    # ------------------------------------------------------------------
    # The policy of a group
    # ------------------------------------------------------------------

    @router.get(
        "/admin/resource-groups/{group_id}/identity-policy",
        response_model=IdentityPolicyResponse,
        summary="Get a group's identity policy",
        description=(
            "The group's explicit identity policy (or null), its effective policy, the floor it "
            "inherits (the policy without its own), and where each effective value comes from."
        ),
    )
    def get_identity_policy(
        group_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        group = _group(db, acting_tenant_id(request, admin), group_id)
        return identity_policy_response(db, group, ip.resolve_group(db, group))

    @router.put(
        "/admin/resource-groups/{group_id}/identity-policy",
        response_model=IdentityPolicyResponse,
        summary="Set a group's identity policy",
        description=(
            "Stores the group's explicit identity policy (`{\"policy\": null}` clears it). A policy "
            "looser than what the group inherits in any field is refused with 422 "
            "`identity_policy_below_floor`, naming every such field, the floor and its source."
        ),
    )
    def put_identity_policy(
        group_id: str,
        body: IdentityPolicyPut,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_MANAGE)),
        tenant_id: str = Depends(_managing_tenant),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        _, admin_type = admin_and_type
        group = _group(db, tenant_id, group_id)
        new = body.policy.model_dump() if body.policy is not None else None
        if new is not None:
            refuse_unknown_issuers(db, tenant_id, new["allowed_issuers"])

            groups = ip.group_chain(group)
            names = {g.id: g.name for g in groups}
            floor = ip.resolve_chain(db, tenant_id, groups, without_own_policy=True)
            refused = ip.looser_fields(new, floor["effective"])
            if refused:
                sources = ip.named_sources(floor["sources"], names)
                problems = [
                    {
                        "field": field,
                        "requested": new[field],
                        "floor": floor["effective"][field],
                        "source": sources[field],
                    }
                    for field in refused
                ]
                raise Refusal(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "identity_policy_below_floor",
                    "The policy relaxes what this group inherits: " + ", ".join(refused),
                    problems=problems,
                )

        before = group.identity_policy
        group.identity_policy = new
        db.flush()

        block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, group.id, action="update"))
        audit.log(
            action=AUDIT_ACTION,
            admin=admin,
            admin_type=admin_type,
            tenant_id=tenant_id,
            success=True,
            resource_type="resource_group",
            resource_id=group.id,
            details={"group_name": group.name, "before": before, "after": new},
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
            db=db,
        )
        logger.info("Identity policy updated", context={"group_id": group.id, "cleared": new is None})
        return identity_policy_response(db, group, ip.resolve_group(db, group))

    # ------------------------------------------------------------------
    # What reached an AI System
    # ------------------------------------------------------------------

    @router.get(
        "/admin/ai-systems/{ai_system_id}/identity/summary",
        response_model=IdentitySummaryResponse,
        summary="Credential assurance of an AI System's calls",
        description=(
            "Calls of the system's subtree in the last `days` days by credential level and by the "
            "identity policy's verdict, its runs by their lowest credential level, and the number "
            "of distinct credentials. `network_attributed_share` is the share of the calls on the "
            "credential ladder made at `bound_key` (attributed by network and key, not by "
            "workload), null when there are none; `lowered_by` names what lowered the system's "
            "production floor to `bound_key` (`gate_exception`, `tenant_setting`). `networks` counts "
            "the distinct networks (/24 or /48) the system's credentials were used from, by class; "
            "`open_findings` the open identity findings per finding (below policy, key in "
            "production, first seen network, concurrent networks, first seen client) and the open "
            "findings partners posted (`external`); `network_findings_guarded` is true when the "
            "floor is lowered, and the network findings of its keys then run with nothing able to "
            "switch them off (they never can)."
        ),
    )
    def identity_summary(
        ai_system_id: str,
        request: Request,
        days: int = Query(7, ge=1, le=90),
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        system = _system(db, tenant_id, ai_system_id)
        params: Dict[str, Any] = {"tenant_id": tenant_id, "ai_system_id": system.id}
        window, extra = since_clause(db, "pl.timestamp", days)
        params.update(extra)
        by_level, outcomes = ip.credential_call_counts(db, window, params)

        distinct = db.execute(
            text(
                SUBTREE_CTE
                + f"""
                SELECT COUNT(DISTINCT {credential_group_sql(db, "pl")})
                  FROM proxy_logs pl
                 WHERE pl.tenant_id = :tenant_id
                   AND pl.resource_group_id IN (SELECT id FROM subtree)
                   AND {window}
                   AND {is_identity_call_sql("pl")}
                """
            ),
            params,
        ).scalar()

        run_window, run_extra = since_clause(db, "started_at", days)
        runs = db.execute(
            text(
                f"""
                SELECT credential_assurance_min, COUNT(*)
                  FROM ai_system_runs
                 WHERE tenant_id = :tenant_id AND ai_system_id = :ai_system_id AND {run_window}
                 GROUP BY credential_assurance_min
                """
            ),
            {"tenant_id": tenant_id, "ai_system_id": system.id, **run_extra},
        ).fetchall()
        by_run = {level: 0 for level in CREDENTIAL_LEVELS}
        by_run["none"] = 0
        for level, n in runs:
            by_run[level if level in by_run else "none"] += n

        resolution = ip.resolve_group(db, system)
        lowered_by = ip.lowered_by(resolution)
        return {
            "ai_system_id": system.id,
            "window_days": days,
            "effective": resolution["effective"],
            "lowered_by": lowered_by,
            "network_attributed_share": ip.network_attributed_share(by_level),
            "calls_by_level": by_level,
            "outcomes": outcomes,
            "runs_by_min_level": by_run,
            "credentials": int(distinct or 0),
            "networks": network_views.network_counts(db, system, since=_days_ago(days)),
            "open_findings": network_views.open_findings(db, system),
            "network_findings_guarded": bool(lowered_by),
        }

    @router.get(
        "/admin/ai-systems/{ai_system_id}/identity/credentials",
        response_model=IdentityCredentialsResponse,
        summary="Credentials that reached an AI System",
        description=(
            "One item per credential that made calls in the system's subtree in the last `days` "
            "days, newest first: calls, calls below the policy and refused, first and last seen, "
            "and the key or agent behind it, the distinct client networks of its calls "
            "(`networks`) and the network class of its latest call (`last_network_class`). Brutor "
            "tokens are listed once per credential they were exchanged from (`credential_ref` is "
            "that credential's reference), with `token_count`, the number of tokens; X.509-SVIDs once "
            "per SPIFFE ID (`x509:<spiffe_id>`), with `certificate_count`, the number of certificates. "
            "An item that names an agent carries `certificate_denial_count`, the agent's live "
            "certificate denials."
        ),
    )
    def identity_credentials(
        ai_system_id: str,
        request: Request,
        days: int = Query(30, ge=1, le=90),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        system = _system(db, tenant_id, ai_system_id)
        window, extra = since_clause(db, "pl.timestamp", days)
        params: Dict[str, Any] = {
            "tenant_id": tenant_id,
            "ai_system_id": system.id,
            "limit": limit,
            "offset": offset,
            **extra,
        }
        # A Brutor token's reference names the token and the credential it
        # was exchanged from (`brutor_token:<jti>←<parent>`): one row per
        # parent, with the number of tokens, instead of one per token.
        scoped = f"""
            SELECT {credential_group_sql(db, "pl")} AS credential_ref,
                   pl.credential_ref AS raw_ref, pl.credential_kind, pl.credential_assurance,
                   pl.credential_policy_outcome, pl.timestamp, pl.api_key_id, pl.api_key_name,
                   pl.actor_agent_id, pl.source_network, pl.network_class
              FROM proxy_logs pl
             WHERE pl.tenant_id = :tenant_id
               AND pl.resource_group_id IN (SELECT id FROM subtree)
               AND {window}
               AND pl.credential_kind IS NOT NULL
               AND {is_identity_call_sql("pl")}
        """
        ranked = """
            SELECT scoped.*,
                   ROW_NUMBER() OVER (
                       PARTITION BY credential_ref, credential_kind, credential_assurance
                       ORDER BY timestamp DESC
                   ) AS rn
              FROM scoped
        """
        total = db.execute(
            text(
                SUBTREE_CTE
                + f""", scoped AS ({scoped})
                SELECT COUNT(*) FROM (
                    SELECT 1 FROM scoped
                     GROUP BY credential_ref, credential_kind, credential_assurance
                ) AS credentials
                """
            ),
            params,
        ).scalar()
        # The live certificate denials of the agent each item names, by a
        # grouped join in the same query (never a query per item).
        now, now_params = ip.now_clause(db)
        rows = db.execute(
            text(
                SUBTREE_CTE
                + f""", scoped AS ({scoped}), ranked AS ({ranked}),
                grouped AS (
                SELECT credential_ref, credential_kind, credential_assurance,
                       COUNT(*) AS calls,
                       SUM(CASE WHEN credential_policy_outcome = 'below_policy' THEN 1 ELSE 0 END) AS below,
                       SUM(CASE WHEN credential_policy_outcome = 'refused' THEN 1 ELSE 0 END) AS refused,
                       MIN(timestamp) AS first_seen,
                       MAX(timestamp) AS last_seen,
                       MAX(CASE WHEN rn = 1 THEN api_key_id END) AS api_key_id,
                       MAX(CASE WHEN rn = 1 THEN api_key_name END) AS api_key_name,
                       MAX(CASE WHEN rn = 1 THEN actor_agent_id END) AS agent_id,
                       COUNT(DISTINCT raw_ref) AS distinct_refs,
                       COUNT(DISTINCT source_network) AS networks,
                       MAX(CASE WHEN rn = 1 THEN network_class END) AS last_network_class
                  FROM ranked
                 GROUP BY credential_ref, credential_kind, credential_assurance
                 ORDER BY last_seen DESC, credential_ref
                 LIMIT :limit OFFSET :offset
                ),
                denials AS (
                SELECT agent_id, COUNT(*) AS n
                  FROM agent_certificate_denials
                 WHERE tenant_id = :tenant_id AND (not_after IS NULL OR not_after > {now})
                 GROUP BY agent_id
                )
                SELECT g.credential_ref, g.credential_kind, g.credential_assurance, g.calls, g.below, g.refused,
                       g.first_seen, g.last_seen, g.api_key_id, g.api_key_name, g.agent_id, g.distinct_refs,
                       g.networks, g.last_network_class,
                       CASE WHEN g.agent_id IS NULL THEN NULL ELSE COALESCE(d.n, 0) END
                  FROM grouped g
                  LEFT JOIN denials d ON d.agent_id = g.agent_id
                 ORDER BY g.last_seen DESC, g.credential_ref
                """
            ),
            {**params, **now_params},
        ).fetchall()
        items: List[Dict[str, Any]] = [
            {
                "credential_ref": r[0],
                "credential_kind": r[1],
                "credential_assurance": r[2],
                "calls": int(r[3]),
                "below_policy_calls": int(r[4] or 0),
                "refused_calls": int(r[5] or 0),
                "first_seen": r[6],
                "last_seen": r[7],
                "api_key_id": r[8],
                "api_key_name": r[9],
                "agent_id": r[10],
                "token_count": int(r[11] or 0) if r[1] == "brutor_token" else None,
                "networks": int(r[12] or 0),
                "last_network_class": r[13],
                "certificate_count": int(r[11] or 0) if r[1] == "x509_svid" else None,
                "certificate_denial_count": None if r[14] is None else int(r[14]),
            }
            for r in rows
        ]
        return {"items": items, "total": int(total or 0)}

    @router.get(
        "/admin/ai-systems/{ai_system_id}/identity/credential-forms",
        response_model=CredentialFormsResponse,
        summary="The credential forms of an AI System",
        description=(
            "Every credential form of the registry with whether this installation offers it to the tenant "
            "(and the code of why not), the gateway's proof-of-possession capabilities (null: the gateway "
            "could not be asked, so no certificate form is offered), and for each agent identity of the system "
            "which forms it can present and the codes of why not, judged at the floor of the group it acts in "
            "for the stage the system is in (in production) or would enter (`active`): the same verdicts the "
            "lifecycle gate's `required_level_not_presentable` names."
        ),
    )
    def credential_forms_of(
        ai_system_id: str,
        request: Request,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        from app.constants.identity import PRODUCTION_STAGES
        from app.services import core_identity_client
        from app.services import credential_forms as forms
        from app.services import production_presentability as presentability

        tenant_id = acting_tenant_id(request, admin)
        system = _system(db, tenant_id, ai_system_id)
        stage = system.lifecycle_stage if system.lifecycle_stage in PRODUCTION_STAGES else "active"
        verdict = presentability.evaluate(db, system, stage)
        try:
            capabilities = core_identity_client.pop_capabilities(tenant_id)
        except core_identity_client.CoreUnavailable:
            capabilities = None
        agents = verdict.agent_forms
        return {
            "required": verdict.required,
            "stage": stage,
            "forms": [forms.offer_view(f, verdict.offer_reasons.get(f.id)) for f in forms.registered()],
            "capabilities": capabilities,
            "agents": [
                {k: a[k] for k in ("agent_id", "name", "idp_server_id", "credential_binding", "forms")}
                for a in agents[offset : offset + limit]
            ],
            "total": len(agents),
            "limit": limit,
            "offset": offset,
        }

    @router.get(
        "/admin/ai-systems/{ai_system_id}/identity/networks",
        response_model=IdentityNetworksResponse,
        summary="Where an AI System's credentials were used from",
        description=(
            "One item per credential of the system used in the last `days` days, most recently "
            "used first: its API keys (of its group and the groups below it, not below a nested AI "
            "System) and the workload credentials of the agent identities that are members of those "
            "groups. Per credential, the networks (the client address's /24 or /48, never a full "
            "address, with its class and label) and client labels (`<product>/<major>` from the "
            "user agent) it was used from, newest first, at most 20 each, with first and last use "
            "and calls. The network findings are raised from these."
        ),
    )
    def identity_networks(
        ai_system_id: str,
        request: Request,
        days: int = Query(30, ge=1, le=90),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        system = _system(db, tenant_id, ai_system_id)
        return network_views.networks(db, system, since=_days_ago(days), limit=limit, offset=offset)

    @router.get(
        "/admin/identity/network-classification",
        response_model=NetworkClassificationResponse,
        summary="What the core classifies client networks with",
        description=(
            "The core's network classification status: per cloud provider, whether its published "
            "range file is loaded, when it was fetched, its digest and prefix count, its age `level` "
            "(`fresh`; `warning` past 14 days; `critical` past 25; `stale` past 30 days or ahead of "
            "the clock) and whether it is stale; the operator's IP intelligence databases (type and "
            "build, never a path). `key_rule.ranges_usable` says whether an identity policy that "
            "refuses API keys from `cloud` or `other` networks can be enforced now: while false "
            "such a rule refuses keys from public addresses. 503 "
            "`network_classification_core_unavailable` when the core does not answer."
        ),
    )
    def network_classification(
        request: Request,
        admin=Depends(require_permission(Permission.IDENTITY_POLICY_READ)),
    ):
        tenant_id = acting_tenant_id(request, admin)
        try:
            body = core_identity_client.network_classification(tenant_id)
            answer = NetworkClassificationResponse.model_validate({
                **body,
                "key_rule": {"ranges_usable": ip.ranges_usable(body),
                             "stale_after_days": ip.RANGES_STALE_AFTER_DAYS},
            })
        except (core_identity_client.CoreUnavailable, ValidationError) as unavailable:
            reason = (
                str(unavailable)
                if isinstance(unavailable, core_identity_client.CoreUnavailable)
                else "the core's answer is not a classification status"
            )
            raise Refusal(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "network_classification_core_unavailable",
                f"The network classification status cannot be read now: {reason}.",
            )
        return answer

    return router


def _days_ago(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


__all__ = ["create_identity_policy_router", "credential_group_sql", "refuse_unknown_issuers"]
