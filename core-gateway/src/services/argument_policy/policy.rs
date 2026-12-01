// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Argument policy schema (mirrors the control plane's Pydantic shape).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Where an argument policy applies: the schema's vocabulary
/// (`ck_argument_policies_surface`), one name per surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    /// The tool calls a model returns.
    LlmOutputToolCalls,
    /// The arguments of an MCP tool call.
    McpInput,
    /// The input of a skill execution.
    SkillInput,
    /// The input of a tool the agent's own host runs, reported by the
    /// Enterprise runtime hooks. A value of the schema, never asked for by a
    /// Community surface: a Community gateway enforces no policy stored
    /// under it, and Community requests cannot write it.
    HostToolInput,
}

impl Surface {
    /// Every surface, in the schema's order.
    pub const ALL: [Surface; 4] = [
        Surface::LlmOutputToolCalls,
        Surface::McpInput,
        Surface::SkillInput,
        Surface::HostToolInput,
    ];

    /// The name the schema stores and the wire carries.
    pub const fn as_str(self) -> &'static str {
        match self {
            Surface::LlmOutputToolCalls => "llm_output_tool_calls",
            Surface::McpInput => "mcp_input",
            Surface::SkillInput => "skill_input",
            Surface::HostToolInput => "host_tool_input",
        }
    }

    /// The surface a stored name names, or `None` for a name this build
    /// does not know (never another surface).
    pub fn from_stored(stored: &str) -> Option<Surface> {
        Surface::ALL.into_iter().find(|s| s.as_str() == stored)
    }
}

/// How hard a tripped rule bites.
///
/// `ApprovalRequired` is the band between the two: the call is not refused,
/// it is held for a human through the existing approval queue. Without it a
/// threshold policy has to be a hard block, which kills the agent above the
/// threshold rather than supervising it.
///
/// `#[serde(rename_all = "snake_case")]` so the wire value is
/// `approval_required`, matching the control plane's
/// `ALLOWED_SEVERITIES`. `deny` and `warn` are unchanged under snake_case,
/// so existing stored policies deserialize exactly as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Deny,
    ApprovalRequired,
    Warn,
}

impl Severity {
    /// Strictness rank — higher is stricter. `Deny` outranks
    /// `ApprovalRequired` outranks `Warn`, matching
    /// `agent_authz::Decision::rank` so the two planes merge consistently.
    pub fn rank(self) -> u8 {
        match self {
            Severity::Warn => 1,
            Severity::ApprovalRequired => 2,
            Severity::Deny => 3,
        }
    }
}

/// What is wrong with an `mcp_input` policy target that does not name its
/// server, word for word what the Control Plane answers when it refuses one.
pub const MCP_POLICY_TARGET_UNQUALIFIED: &str = "an mcp_input policy target names its server: \
     <server id>/<tool>, each part a name or *";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArgumentPolicy {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub surface: Surface,
    /// What the policy judges: on `mcp_input` the server and the tool
    /// (`<server id>/<tool>`, each part a name or `*`); else the tool-call
    /// or skill name. `"*"` matches any.
    pub target: String,
    pub argument_key: String,
    /// One of "sql" / "url" / "shell" / "path" / "json".
    pub analyzer: String,
    #[serde(default)]
    pub analyzer_config: Option<Value>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_deny")]
    pub severity: Severity,
    /// `argument_policies.revision`: which version of the policy this is,
    /// named beside its id in every decision it judged.
    pub revision: i32,
    /// `argument_policies.during_skill`: a skill name (or a glob of one).
    /// When set, the policy applies only while an activation of a skill it
    /// names scopes the call (`run_policy::scoped`); `None`: a baseline
    /// policy, applied always.
    #[serde(default)]
    pub during_skill: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_deny() -> Severity {
    Severity::Deny
}

/// One predicate. Exactly one of `deny_if` / `allow_only_if` is
/// set per the control plane's Pydantic validator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_if: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_only_if: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Value>>,
    /// Dotted path into the flattened JSON argument, e.g. `amount` or
    /// `transfer.amount` or `items.0.qty`. Read by the comparison
    /// predicates; ignored by every other predicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The operand a comparison predicate tests `field` against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// Overrides the policy-level severity for this rule only.
    ///
    /// This is what makes a *band* expressible in one policy: every rule
    /// is evaluated and the strictest that trips decides, so
    /// `> 10000 → deny` and `> 1000 → approval_required` read as
    /// "deny over ten thousand, hold for a human over one thousand,
    /// allow below", in either order. A looser rule never masks a stricter
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl ArgumentPolicy {
    /// Whether this policy applies to a given tool/skill name.
    /// Whether the policy applies to the call on `name`. A `skill_input`
    /// target is a skill name or `<skill name>/<script>` (a script run):
    /// a policy on the skill applies to each of its scripts, a policy on a
    /// script to that script only.
    /// Whether the policy applies under the call's skill scopes: a baseline
    /// one always; a skill-scoped one while a scope names its skill. With
    /// the scopes unknown (`None`: a surface that judges outside the action
    /// gate), every policy applies (stricter, never looser).
    pub fn applies_under(
        &self,
        scopes: Option<&[crate::services::run_policy::scoped::ScopeActivation]>,
    ) -> bool {
        match (&self.during_skill, scopes) {
            (None, _) | (Some(_), None) => true,
            (Some(skill), Some(scopes)) => scopes
                .iter()
                .any(|s| crate::services::run_policy::glob_match(skill, &s.skill_name)),
        }
    }

    /// Whether the policy judges the call on `name` (a tool or a skill),
    /// by name. On `mcp_input` a policy names the server and the tool
    /// (`<server id>/<tool>`, each part a name or `*`); this answers its
    /// tool part (the whole target when it names no server), and
    /// [`Self::matches_call`] the server too.
    pub fn matches_target(&self, name: &str) -> bool {
        let target = match self.surface {
            Surface::McpInput => self.mcp_reading().1,
            _ => self.target.as_str(),
        };
        target == "*"
            || target == name
            || (self.surface == Surface::SkillInput
                && name
                    .split_once('/')
                    .is_some_and(|(skill, _)| target == skill))
    }

    /// Whether the policy judges the call on `name` of the MCP server
    /// `server_id` (`None` off `mcp_input`). An `mcp_input` policy judges
    /// the calls of its server's tool only, never a tool of the same name on
    /// another server. One that names no server ([`Self::target_unreadable`])
    /// cannot say which server's tool it judges, and is held to every
    /// server's (it refuses the call). A call on `mcp_input` whose server is
    /// not known is judged by every policy on the tool (stricter, never
    /// looser).
    pub fn matches_call(&self, server_id: Option<&str>, name: &str) -> bool {
        if !self.matches_target(name) {
            return false;
        }
        match (self.surface, server_id) {
            (Surface::McpInput, Some(call_server)) => {
                let server = self.mcp_reading().0;
                server == "*" || server == call_server
            }
            _ => true,
        }
    }

    /// The `(server, tool)` of an `mcp_input` target that names its server.
    fn mcp_parts(&self) -> Option<(&str, &str)> {
        crate::services::agent_authz::mcp_parts(&self.target)
    }

    /// The `(server, tool)` an `mcp_input` target is read as: its parts; for
    /// one that names no server ([`Self::target_unreadable`]) the tool it
    /// states (`*` when it states none) on every server: `x` and `/x` read
    /// `*/x`, `srv/` and an empty target `*/*`. It refuses there.
    fn mcp_reading(&self) -> (&str, &str) {
        if let Some(parts) = self.mcp_parts() {
            return parts;
        }
        let tool = self
            .target
            .split_once('/')
            .map_or(self.target.as_str(), |(_, tool)| tool);
        ("*", if tool.is_empty() { "*" } else { tool })
    }

    /// Why the policy's stored target cannot be read, when it cannot: an
    /// `mcp_input` policy whose target names no server
    /// ([`MCP_POLICY_TARGET_UNQUALIFIED`]). The Control Plane refuses to save
    /// one and the schema refuses to store one; a policy that is read anyway
    /// refuses every call of the tool it names, on every server.
    pub fn target_unreadable(&self) -> Option<&'static str> {
        (self.surface == Surface::McpInput && self.mcp_parts().is_none())
            .then_some(MCP_POLICY_TARGET_UNQUALIFIED)
    }

    pub fn kind(&self) -> Option<super::ArgKind> {
        match self.analyzer.as_str() {
            "sql" => Some(super::ArgKind::Sql),
            "url" => Some(super::ArgKind::Url),
            "shell" => Some(super::ArgKind::Shell),
            "path" => Some(super::ArgKind::Path),
            "json" => Some(super::ArgKind::Json),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(target: &str) -> ArgumentPolicy {
        ArgumentPolicy {
            id: "id".into(),
            tenant_id: "t".into(),
            name: "n".into(),
            surface: Surface::LlmOutputToolCalls,
            target: target.into(),
            argument_key: "query".into(),
            analyzer: "sql".into(),
            analyzer_config: None,
            rules: vec![],
            enabled: true,
            severity: Severity::Deny,
            revision: 1,
            during_skill: None,
        }
    }

    #[test]
    fn a_skill_input_policy_on_a_skill_covers_its_scripts() {
        let on = |target: &str| ArgumentPolicy {
            surface: Surface::SkillInput,
            ..p(target)
        };
        assert!(on("ledger").matches_target("ledger/scripts/report.py"));
        assert!(on("ledger/scripts/report.py").matches_target("ledger/scripts/report.py"));
        assert!(!on("ledger/scripts/report.py").matches_target("ledger/scripts/delete.py"));
        assert!(!on("ledger/scripts/report.py").matches_target("ledger"));
        assert!(!on("other").matches_target("ledger/scripts/report.py"));
        // Another surface's target is matched as a whole.
        assert!(!p("fs").matches_target("fs/read"));
    }

    fn mcp(target: &str) -> ArgumentPolicy {
        ArgumentPolicy {
            surface: Surface::McpInput,
            ..p(target)
        }
    }

    /// Two servers offer a tool of the same name: a policy on one server's
    /// tool judges that server's calls only.
    #[test]
    fn an_mcp_input_policy_judges_its_servers_tool_only() {
        let on_a = mcp("srv-a/transfer_funds");
        assert!(on_a.matches_call(Some("srv-a"), "transfer_funds"));
        assert!(!on_a.matches_call(Some("srv-b"), "transfer_funds"));
        assert!(!on_a.matches_call(Some("srv-a"), "other"));
        assert!(on_a.target_unreadable().is_none());

        let any_tool_of_a = mcp("srv-a/*");
        assert!(any_tool_of_a.matches_call(Some("srv-a"), "anything"));
        assert!(!any_tool_of_a.matches_call(Some("srv-b"), "anything"));

        let tool_on_any = mcp("*/transfer_funds");
        assert!(tool_on_any.matches_call(Some("srv-a"), "transfer_funds"));
        assert!(tool_on_any.matches_call(Some("srv-b"), "transfer_funds"));
        assert!(!tool_on_any.matches_call(Some("srv-b"), "other"));

        // No other glob: a part is a name or `*`.
        assert!(!mcp("srv-*/transfer_funds").matches_call(Some("srv-a"), "transfer_funds"));
        // A call whose server is not known is judged by the policy.
        assert!(on_a.matches_call(None, "transfer_funds"));
    }

    /// A stored `mcp_input` policy that names no server is held to the tool
    /// on every server, and is unreadable (it refuses the call).
    #[test]
    fn an_mcp_input_policy_that_names_no_server_is_unreadable_on_every_server() {
        for target in ["transfer_funds", "*", "/transfer_funds", "srv-a/"] {
            let bare = mcp(target);
            assert_eq!(
                bare.target_unreadable(),
                Some(MCP_POLICY_TARGET_UNQUALIFIED),
                "{target:?}"
            );
        }
        let bare = mcp("transfer_funds");
        assert!(bare.matches_call(Some("srv-a"), "transfer_funds"));
        assert!(bare.matches_call(Some("srv-b"), "transfer_funds"));
        assert!(!bare.matches_call(Some("srv-b"), "other"));
        // What a part it does not state is: any, on every server.
        assert!(mcp("/transfer_funds").matches_call(Some("srv-b"), "transfer_funds"));
        assert!(mcp("srv-a/").matches_call(Some("srv-b"), "anything"));
        assert!(mcp("").matches_call(Some("srv-b"), "anything"));
        // Another surface names no server, and is read as it is.
        assert!(p("transfer_funds").target_unreadable().is_none());
        assert!(p("transfer_funds").matches_call(None, "transfer_funds"));
    }

    #[test]
    fn wildcard_matches_any_target() {
        assert!(p("*").matches_target("anything"));
        assert!(p("*").matches_target(""));
    }

    #[test]
    fn exact_target_only_matches_itself() {
        assert!(p("postgres_query").matches_target("postgres_query"));
        assert!(!p("postgres_query").matches_target("other_query"));
    }

    #[test]
    fn analyzer_field_maps_to_arg_kind() {
        let mut pol = p("*");
        pol.analyzer = "url".into();
        assert_eq!(pol.kind(), Some(super::super::ArgKind::Url));
        pol.analyzer = "shell".into();
        assert_eq!(pol.kind(), Some(super::super::ArgKind::Shell));
        pol.analyzer = "unknown".into();
        assert_eq!(pol.kind(), None);
    }

    /// Every surface, as the schema stores it, as the wire carries it and
    /// as it is read back: the three agree for each, and the list is the
    /// schema's (`ck_argument_policies_surface`).
    #[test]
    fn each_surface_is_stored_and_read_under_one_name() {
        let names: Vec<&str> = Surface::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            names,
            [
                "llm_output_tool_calls",
                "mcp_input",
                "skill_input",
                "host_tool_input"
            ]
        );
        for surface in Surface::ALL {
            let wire = serde_json::to_value(surface).unwrap();
            assert_eq!(wire, serde_json::json!(surface.as_str()), "{surface:?}");
            assert_eq!(
                serde_json::from_value::<Surface>(wire).unwrap(),
                surface,
                "{surface:?}"
            );
            assert_eq!(Surface::from_stored(surface.as_str()), Some(surface));
        }
    }

    /// A stored name this build does not know is no surface: never read as
    /// another one (it used to be read as the model's tool calls).
    #[test]
    fn an_unknown_stored_surface_is_no_surface() {
        for unknown in [
            "",
            "llm",
            "MCP_INPUT",
            "mcp_input ",
            "host_tool",
            "host_output",
        ] {
            assert_eq!(Surface::from_stored(unknown), None, "{unknown:?}");
        }
    }
}
