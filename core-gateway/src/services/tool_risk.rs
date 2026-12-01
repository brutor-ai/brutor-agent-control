// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The risk classes of the MCP tool a call invokes: the input of a grant's
//! `deny_tool_risk` and of autonomy's read/write classification.
//!
//! A tool's risk is read from a definition of the tool, its MCP annotation
//! hints. The definitions, in the order they are asked:
//!
//! 1. the server's discovered capabilities as the gateway has it cached
//!    (`mcp_servers.capabilities`, written by the control plane's
//!    discovery);
//! 2. when the cached copy has no usable definition of the tool, the same
//!    column read again from the database: discovery may have run after the
//!    server was cached;
//! 3. the last `tools/list` of the server this gateway relayed (within ten
//!    minutes): a tool that appeared after discovery and that the upstream
//!    has listed since;
//! 4. the control plane's latest capability snapshot of the server.
//!
//! The first definition that lists the tool decides: its classes, or
//! unknown when its annotations are not an object. No definition listing the
//! tool is unknown (`not discovered`); a database error is unknown
//! (`definitions unreadable`). Unknown is never an empty set of classes
//! (`agent_authz::ToolRisk`), and a grant that denies tool risk refuses it.
//!
//! The answer of steps 2 to 4 is kept for [`REFRESH_TTL`] per server and
//! tool, so a tool nothing defines does not cost database reads on every
//! call; an error is never kept.
//!
//! A skill and an agent card's capability have risk classes too: the ones
//! each declares ([`declared`]). Neither model carries a declaration of risk
//! classes yet ([`skill`], [`card_capability`]), so the risk of every skill
//! and capability is unknown (`no risk classes declared`), and a grant that
//! denies tool risk refuses it, as it refuses an MCP tool nothing defines.

use std::sync::OnceLock;
use std::time::Duration;

use moka::sync::Cache;
use serde_json::Value;
use sqlx::PgPool;

use crate::services::agent_authz::{RiskUnknown, ToolRisk};

/// How long a refreshed answer is kept.
pub const REFRESH_TTL: Duration = Duration::from_secs(30);

fn refreshed() -> &'static Cache<(String, String), ToolRisk> {
    static C: OnceLock<Cache<(String, String), ToolRisk>> = OnceLock::new();
    C.get_or_init(|| {
        Cache::builder()
            .max_capacity(50_000)
            .time_to_live(REFRESH_TTL)
            .build()
    })
}

/// Forget every refreshed answer (a test's seam).
#[cfg(any(test, feature = "db-tests"))]
pub fn forget_for_tests() {
    refreshed().invalidate_all();
}

/// The tool objects of a capabilities document (`{"tools": [...]}` or a bare
/// list), when it has that shape.
fn tools_of(capabilities: &Value) -> Option<&Vec<Value>> {
    capabilities
        .get("tools")
        .and_then(Value::as_array)
        .or_else(|| capabilities.as_array())
        .or_else(|| {
            capabilities
                .pointer("/result/tools")
                .and_then(Value::as_array)
        })
}

/// What `capabilities` says of `tool`: `None` when it does not list it.
pub fn from_capabilities(capabilities: Option<&Value>, tool: &str) -> Option<ToolRisk> {
    let tools = tools_of(capabilities?)?;
    tools
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(tool))
        .map(ToolRisk::of_definition)
}

/// The risk of `tool` on the server `server_id` of `tenant_id`, whose cached
/// capabilities are `cached`.
pub async fn resolve(
    db: &PgPool,
    tenant_id: &str,
    server_id: &str,
    cached: Option<&Value>,
    tool: &str,
) -> ToolRisk {
    if let Some(known) = from_capabilities(cached, tool).filter(ToolRisk::is_known) {
        return known;
    }
    let key = (server_id.to_string(), tool.to_string());
    if let Some(answer) = refreshed().get(&key) {
        return answer;
    }
    match refresh(db, tenant_id, server_id, tool).await {
        Ok(answer) => {
            refreshed().insert(key, answer.clone());
            answer
        }
        Err(e) => {
            tracing::error!(server_id, tool, error = %e, "tool definitions unreadable; the tool's risk is unknown");
            ToolRisk::Unknown(RiskUnknown::LookupFailed)
        }
    }
}

/// Steps 2 to 4 of the module's order.
async fn refresh(
    db: &PgPool,
    tenant_id: &str,
    server_id: &str,
    tool: &str,
) -> Result<ToolRisk, sqlx::Error> {
    let fresh: Option<(Option<Value>,)> =
        sqlx::query_as("SELECT capabilities FROM mcp_servers WHERE id = $1 AND tenant_id = $2")
            .bind(server_id)
            .bind(tenant_id)
            .fetch_optional(db)
            .await?;
    if let Some(risk) = from_capabilities(fresh.and_then(|(c,)| c).as_ref(), tool) {
        return Ok(risk);
    }
    if let Some(risk) = crate::services::tool_provenance::listed_risk(server_id, tool) {
        return Ok(risk);
    }
    let snapshot: Option<(Value,)> = sqlx::query_as(
        "SELECT capabilities FROM mcp_capability_snapshots \
          WHERE tenant_id = $1 AND mcp_server_id = $2 \
          ORDER BY snapshot_at DESC LIMIT 1",
    )
    .bind(tenant_id)
    .bind(server_id)
    .fetch_optional(db)
    .await?;
    Ok(from_capabilities(snapshot.as_ref().map(|(c,)| c), tool)
        .unwrap_or(ToolRisk::Unknown(RiskUnknown::NotDiscovered)))
}

/// The risk a target declares: `declaration` is its list of risk classes
/// (the classes [`crate::services::agent_authz::TOOL_RISK_CLASSES`] names).
/// No declaration is unknown (`no risk classes declared`); a declaration that
/// is not a list of known classes is unknown (`annotations unreadable`),
/// never an empty set.
pub fn declared(declaration: Option<&Value>) -> ToolRisk {
    ToolRisk::of_declaration(declaration)
}

/// The risk of the skill `skill`: what it declares. The skill model holds no
/// declaration of risk classes, so it is not known.
pub fn skill(_skill: &crate::models::db::AgentSkill) -> ToolRisk {
    declared(None)
}

/// The risk of an agent card's capability (an A2A agent skill): what the
/// card declares for it. The capability model holds no declaration of risk
/// classes, so it is not known, whichever capability the call reaches.
pub fn card_capability() -> ToolRisk {
    declared(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_declaration_is_the_classes_it_lists_and_nothing_else() {
        assert_eq!(declared(None), ToolRisk::Unknown(RiskUnknown::NotDeclared));
        assert_eq!(
            declared(Some(&json!(null))),
            ToolRisk::Unknown(RiskUnknown::NotDeclared)
        );
        assert_eq!(
            declared(Some(&json!(["read_only", "idempotent", "read_only"]))),
            ToolRisk::Classes(vec!["idempotent".into(), "read_only".into()])
        );
        // Declared and empty: known to have no classes.
        assert_eq!(declared(Some(&json!([]))), ToolRisk::Classes(Vec::new()));
        for unreadable in [
            json!("destructive"),
            json!(["harmless"]),
            json!([1]),
            json!({}),
        ] {
            assert_eq!(
                declared(Some(&unreadable)),
                ToolRisk::Unknown(RiskUnknown::Unreadable),
                "{unreadable}"
            );
        }
        // Nothing declares risk classes yet: every skill and capability is
        // unknown, never "no classes".
        assert_eq!(
            card_capability(),
            ToolRisk::Unknown(RiskUnknown::NotDeclared)
        );
    }

    #[test]
    fn a_listed_tool_has_its_classes_and_an_unlisted_one_none() {
        let caps = json!({"tools": [
            {"name": "read", "annotations": {"readOnlyHint": true}},
            {"name": "bare"},
            {"name": "odd", "annotations": "read-only"},
            {"name": "null", "annotations": null},
        ]});
        assert_eq!(
            from_capabilities(Some(&caps), "read"),
            Some(ToolRisk::Classes(vec![
                "read_only".into(),
                "idempotent".into(),
                "open_world".into()
            ]))
        );
        // No annotations: the MCP defaults (destructive, open world).
        assert_eq!(
            from_capabilities(Some(&caps), "bare"),
            Some(ToolRisk::Classes(vec![
                "destructive".into(),
                "open_world".into()
            ]))
        );
        assert_eq!(
            from_capabilities(Some(&caps), "null"),
            from_capabilities(Some(&caps), "bare")
        );
        assert_eq!(
            from_capabilities(Some(&caps), "odd"),
            Some(ToolRisk::Unknown(RiskUnknown::Unreadable))
        );
        assert_eq!(from_capabilities(Some(&caps), "missing"), None);
        assert_eq!(from_capabilities(None, "read"), None);
        assert_eq!(
            from_capabilities(Some(&json!({"prompts": []})), "read"),
            None
        );
        // A bare list and a tools/list response are definitions too.
        assert!(from_capabilities(Some(&json!([{"name": "x"}])), "x").is_some());
        assert!(
            from_capabilities(Some(&json!({"result": {"tools": [{"name": "x"}]}})), "x").is_some()
        );
    }
}
