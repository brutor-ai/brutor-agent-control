// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Surface entry point — the function each route calls to enforce
//! argument policies. Every applicable policy for the given (tenant,
//! group, surface, target_tool, arguments) is judged, every rule of each,
//! and the [`Judgement`] reports every violation; the strictest effect
//! decides (`deny` over `approval_required` over `warn`), so no policy or
//! rule masks a stricter one by sorting first.

use serde_json::Value;
use sqlx::PgPool;

use super::cache::ArgumentPolicyCache;
use super::evaluator::{Violation, evaluate_all, strictest};
use super::policy::Surface;

/// The refusal when argument policies exist but cannot be applied
/// (fail closed): a `deny` violation naming no particular rule.
fn unenforceable(target_tool: &str, why: &str) -> Violation {
    Violation {
        policy_id: "argument_policy_unavailable".to_string(),
        policy_revision: None,
        policy_name: "argument policy unavailable".to_string(),
        tool: target_tool.to_string(),
        argument_key: "*".to_string(),
        analyzer: String::new(),
        rule: "policy_unavailable".to_string(),
        message: format!("Refused: {why}"),
        severity: super::policy::Severity::Deny,
        field: None,
        observed: None,
        threshold: None,
        facts: Default::default(),
    }
}

/// Every argument-policy violation of one call, in judging order (policy
/// name, then rule order).
///
/// The decisive violation is the strictest (`deny` over
/// `approval_required` over `warn`; of equal ones the first): what the
/// surface acts on. The others are reported beside it, the warnings
/// always, so a `warn` that sorts first neither masks a stricter policy
/// nor is lost under it.
#[derive(Debug, Clone, Default)]
pub struct Judgement {
    violations: Vec<Violation>,
    judged: Vec<JudgingPolicy>,
}

/// A policy that judged a call: its id, the revision it judged at, and
/// the strictest effect it found (`None`: it found nothing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgingPolicy {
    pub id: String,
    pub revision: i32,
    pub found: Option<super::policy::Severity>,
}

impl JudgingPolicy {
    /// Record a violation the policy found: the strictest stays.
    fn found(&mut self, severity: super::policy::Severity) {
        if self.found.is_none_or(|f| severity.rank() > f.rank()) {
            self.found = Some(severity);
        }
    }
}

impl Judgement {
    /// Every policy that judged the call, whatever it found, in judging
    /// order: each applicable policy once.
    pub fn judged(&self) -> &[JudgingPolicy] {
        &self.judged
    }

    /// Every violation, in judging order.
    pub fn violations(&self) -> &[Violation] {
        &self.violations
    }

    /// No policy tripped.
    pub fn is_clear(&self) -> bool {
        self.violations.is_empty()
    }

    /// The strictest violation; of equally strict ones, the first.
    pub fn decisive(&self) -> Option<&Violation> {
        let mut decisive: Option<&Violation> = None;
        for v in &self.violations {
            if decisive.is_none_or(|d| v.severity.rank() > d.severity.rank()) {
                decisive = Some(v);
            }
        }
        decisive
    }

    /// The `warn` violations, in judging order.
    pub fn warnings(&self) -> impl Iterator<Item = &Violation> {
        self.violations
            .iter()
            .filter(|v| v.severity == super::policy::Severity::Warn)
    }

    /// What a surface acts on: the decisive violation when it is stricter
    /// than a warning, every `warn` violation, in judging order (the
    /// warnings are reported whatever decides), and every policy that
    /// judged the call.
    pub fn into_effect(self) -> Effect {
        let (warnings, stricter): (Vec<Violation>, Vec<Violation>) = self
            .violations
            .into_iter()
            .partition(|v| v.severity == super::policy::Severity::Warn);
        Effect {
            decisive: strictest(stricter),
            warnings,
            judged: self.judged,
        }
    }

    /// The violations of another judgement of the same call (another tool
    /// call of one model answer), after these.
    pub fn extend(&mut self, other: Judgement) {
        self.violations.extend(other.violations);
        for p in other.judged {
            match self
                .judged
                .iter_mut()
                .find(|j| j.id == p.id && j.revision == p.revision)
            {
                Some(j) => {
                    if let Some(f) = p.found {
                        j.found(f);
                    }
                }
                None => self.judged.push(p),
            }
        }
    }

    /// A violation of the policy judged last.
    fn record(&mut self, v: Violation) {
        if let Some(j) = self.judged.last_mut() {
            j.found(v.severity);
        }
        self.violations.push(v);
    }

    fn refused(v: Violation) -> Self {
        Judgement {
            violations: vec![v],
            judged: Vec::new(),
        }
    }
}

/// What a surface acts on ([`Judgement::into_effect`]).
#[derive(Debug, Clone)]
pub struct Effect {
    /// The decisive violation, when it is stricter than a warning.
    pub decisive: Option<Violation>,
    /// Every `warn` violation, in judging order.
    pub warnings: Vec<Violation>,
    /// Every policy that judged the call.
    pub judged: Vec<JudgingPolicy>,
}

/// The arguments a policy judges.
#[derive(Debug, Clone)]
pub enum Arguments<'a> {
    /// One value: a tool call's arguments, a skill's input.
    Whole(&'a Value),
    /// An argument that arrives in parts, judged as one set of fields: the
    /// data parts of an A2A message (`argument_policy::analyze_parts`).
    Parts(Vec<&'a Value>),
}

/// The members of an A2A Message other than its parts. A `message` whose
/// members are all among these and that has a `parts` array is a Message;
/// anything else is an opaque body.
const A2A_MESSAGE_MEMBERS: [&str; 9] = [
    "parts",
    "kind",
    "messageId",
    "role",
    "contextId",
    "taskId",
    "metadata",
    "extensions",
    "referenceTaskIds",
];

impl<'a> Arguments<'a> {
    /// What an argument policy judges of a skill input that arrived as an
    /// A2A message.
    ///
    /// A Message carries structured input in its data parts, and which
    /// part carries a field is the caller's choice. So the policy judges
    /// the data parts' values (`data_scope::a2a_arguments`, the view the
    /// run's data scope judges) as one set of fields: an author addresses
    /// `amount`, on every A2A version, as on every other surface.
    ///
    /// A `message` that is not a Message is an opaque body and is judged
    /// whole. That includes a body that has a `parts` member beside members
    /// a Message does not have: reading it as a Message would hide those
    /// members from the policy while the skill still receives them.
    pub fn of_a2a_message(message: &'a Value) -> Self {
        let is_message = message.as_object().is_some_and(|m| {
            m.get("parts").is_some_and(Value::is_array)
                && m.keys().all(|k| A2A_MESSAGE_MEMBERS.contains(&k.as_str()))
        });
        if is_message {
            Arguments::Parts(crate::services::data_scope::a2a_arguments(message))
        } else {
            Arguments::Whole(message)
        }
    }
}

/// [`enforce_view`] for arguments that are one value.
pub async fn enforce(
    cache: &ArgumentPolicyCache,
    db: &PgPool,
    tenant_id: &str,
    group_id: &str,
    surface: Surface,
    target_tool: &str,
    arguments: &Value,
) -> Judgement {
    enforce_view(
        cache,
        db,
        &ScopedCall {
            tenant_id,
            group_id,
            surface,
            target_tool,
            // A surface judged here names no MCP server.
            server_id: None,
            arguments: &Arguments::Whole(arguments),
            // Outside the action gate the scopes are unknown: every policy
            // applies.
            scopes: None,
        },
    )
    .await
}

/// What `policy` analyzes of one value: the whole of it for
/// `argument_key: "*"`, the named member of an object, the value itself
/// when it is not an object. Empty when the object has no such member.
///
/// The named member in any letter case (`strict_json::fold_key`): Go's
/// `encoding/json` and `System.Text.Json` with web defaults bind `"Query"`
/// to `query`, so a policy on `query` analyzes it rather than skipping the
/// call. More than one spelling is more than one value, judged like the
/// parts of an argument (`analyze_parts`: undecidable where they differ).
fn target_of<'a>(policy: &super::policy::ArgumentPolicy, value: &'a Value) -> Vec<&'a Value> {
    if policy.argument_key == "*" {
        return vec![value];
    }
    match value.as_object() {
        Some(obj) => {
            let folded = crate::services::strict_json::fold_key(&policy.argument_key);
            obj.iter()
                .filter(|(k, _)| {
                    *k == &policy.argument_key
                        || crate::services::strict_json::fold_key(k) == folded
                })
                .map(|(_, v)| v)
                .collect()
        }
        None => vec![value],
    }
}

/// Run every argument policy bound to the given resource group on
/// the given (surface, target_tool, arguments) tuple: every applicable
/// policy, every rule of each, whatever tripped before it. The
/// [`Judgement`] reports each violation; its decisive one is the strictest.
///
/// Arguments are passed as a JSON object — each policy's
/// `argument_key` looks up its target inside that object.
/// Policies that name a missing key are skipped (a missing arg
/// can't violate a rule that asks "is this SQL a write").
///
/// Cheap on the hot path: cache lookup is O(1) once warm and analyzers
/// run only on the args they target. Nothing short-circuits: a policy that
/// sorts after a tripped one may be the stricter.
/// A call [`enforce_view`] judges: what it names, and its skill scopes (a
/// policy with `during_skill` applies only while a scope names its skill).
#[derive(Clone, Copy)]
pub struct ScopedCall<'a> {
    pub tenant_id: &'a str,
    pub group_id: &'a str,
    pub surface: Surface,
    pub target_tool: &'a str,
    /// The MCP server whose tool `target_tool` is, on `mcp_input`: a policy
    /// there names its server, and judges that server's calls only.
    pub server_id: Option<&'a str>,
    pub arguments: &'a Arguments<'a>,
    /// The call's skill scopes (the action gate's). `None`: unknown, and
    /// every policy applies (stricter, never looser).
    pub scopes: Option<&'a [crate::services::run_policy::scoped::ScopeActivation]>,
}

pub async fn enforce_view(
    cache: &ArgumentPolicyCache,
    db: &PgPool,
    call: &ScopedCall<'_>,
) -> Judgement {
    let ScopedCall {
        tenant_id,
        group_id,
        surface,
        target_tool,
        server_id,
        arguments,
        scopes,
    } = *call;
    let policies = match cache.get_for_group(tenant_id, group_id, surface, db).await {
        Ok(p) if !p.is_empty() => p,
        Ok(_) => return Judgement::default(),
        Err(e) => {
            tracing::error!(
                tenant_id,
                group_id,
                surface = ?surface,
                error = %e,
                "argument-policy cache load failed — refusing (fail closed)"
            );
            return Judgement::refused(unenforceable(
                target_tool,
                "argument policies could not be loaded, so the call cannot be checked",
            ));
        }
    };

    let mut judgement = Judgement::default();
    for policy in &policies {
        // A disabled policy refuses nothing, whatever is wrong with it;
        // `evaluate` skips it too.
        if !policy.enabled
            || !policy.matches_call(server_id, target_tool)
            || !policy.applies_under(scopes)
        {
            continue;
        }
        // Every enabled policy on the call's target judges it, whatever it
        // finds (a named argument the call does not have passes it).
        judgement.judged.push(JudgingPolicy {
            id: policy.id.clone(),
            revision: policy.revision,
            found: None,
        });
        // A policy whose target names no server cannot say which server's
        // tool it judges: it is not a passed one, on any server.
        if let Some(problem) = policy.target_unreadable() {
            tracing::error!(
                policy_id = %policy.id,
                problem,
                "argument policy target names no server — refusing (should have been rejected at admin write)"
            );
            let mut v = unenforceable(
                target_tool,
                "an argument policy on this tool names no MCP server, so the call cannot be checked",
            );
            v.policy_id = policy.id.clone();
            v.policy_revision = Some(policy.revision);
            v.policy_name = policy.name.clone();
            v.analyzer = policy.analyzer.clone();
            judgement.record(v);
            continue;
        }
        let kind = match policy.kind() {
            Some(k) => k,
            None => {
                // A policy this build cannot run is not a passed one.
                tracing::error!(
                    policy_id = %policy.id,
                    analyzer = %policy.analyzer,
                    "unknown analyzer in policy — refusing (should have been rejected at admin write)"
                );
                let mut v = unenforceable(
                    target_tool,
                    "an argument policy uses an analyzer this gateway does not support",
                );
                v.policy_id = policy.id.clone();
                v.policy_revision = Some(policy.revision);
                v.policy_name = policy.name.clone();
                v.analyzer = policy.analyzer.clone();
                judgement.record(v);
                continue;
            }
        };

        // The value to analyze.
        //
        // `argument_key: "*"` means the WHOLE argument object, mirroring the
        // `target: "*"` convention. Banded policies need this: a
        // threshold on `amount` is a field INSIDE the tool's arguments, and
        // the comparison predicates address it by dotted path, so the
        // analyzer has to see the object rather than one extracted member.
        // Naming a single key still works, and still means "analyze that
        // one argument" — which is what the SQL, URL, shell and path
        // analyzers want. A policy on a named key that the arguments do not
        // have is skipped.
        //
        // Arguments in parts are judged as one set of fields: every part's
        // target, merged (`analyze_parts`).
        let targets: Vec<&Value> = match arguments {
            Arguments::Whole(value) => {
                let targets = target_of(policy, value);
                if targets.is_empty() {
                    continue;
                }
                targets
            }
            Arguments::Parts(parts) => {
                let targets: Vec<&Value> =
                    parts.iter().flat_map(|p| target_of(policy, p)).collect();
                if targets.is_empty() && policy.argument_key != "*" {
                    continue;
                }
                targets
            }
        };
        // The limits were checked when the policy was loaded. A policy that
        // reached here another way with limits this gateway does not accept
        // is not one it can apply.
        if kind == super::ArgKind::Json
            && let Err(invalid) =
                super::AnalysisLimits::from_config(policy.analyzer_config.as_ref())
        {
            tracing::error!(
                policy_id = %policy.id,
                key = invalid.key,
                "argument policy states an analysis limit this gateway does not accept — refusing"
            );
            let mut v = unenforceable(
                target_tool,
                "an argument policy states an analysis limit this gateway does not accept",
            );
            v.policy_id = policy.id.clone();
            v.policy_revision = Some(policy.revision);
            v.policy_name = policy.name.clone();
            v.analyzer = policy.analyzer.clone();
            judgement.record(v);
            continue;
        }
        let facts = match arguments {
            Arguments::Whole(_) if targets.len() == 1 => {
                super::analyze(targets[0], kind, policy.analyzer_config.as_ref())
            }
            Arguments::Whole(_) | Arguments::Parts(_) => {
                super::analyze_parts(&targets, kind, policy.analyzer_config.as_ref())
            }
        };

        for v in evaluate_all(policy, target_tool, &facts) {
            judgement.record(v);
        }
    }
    judgement
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::argument_policy::policy::{ArgumentPolicy, Rule, Severity};
    use serde_json::json;

    // Construct a small in-memory cache and pre-seed it via
    // direct access (test-only) so we can drive `enforce` without
    // a real DB.
    fn cache_with(
        policies: Vec<ArgumentPolicy>,
        tenant: &str,
        group: &str,
        surface: Surface,
    ) -> ArgumentPolicyCache {
        let c = ArgumentPolicyCache::new(300);
        let surface_s = surface.as_str();
        let key = format!("{tenant}:{group}:{surface_s}");
        // Reach in via cache.inner; only legal because we're in
        // the same crate as `cache.rs` — production code uses
        // `get_for_group` which goes through the DB.
        let mut guard = futures::executor::block_on(c.inner_write_for_test());
        guard.insert(
            key,
            crate::services::argument_policy::cache::test_only_make_entry(policies),
        );
        drop(guard);
        c
    }

    fn pol(target: &str, analyzer: &str, arg_key: &str, rule: Rule) -> ArgumentPolicy {
        ArgumentPolicy {
            id: "p".into(),
            tenant_id: "t".into(),
            name: "n".into(),
            surface: Surface::LlmOutputToolCalls,
            target: target.into(),
            argument_key: arg_key.into(),
            analyzer: analyzer.into(),
            analyzer_config: None,
            rules: vec![rule],
            enabled: true,
            severity: Severity::Deny,
            revision: 1,
            during_skill: None,
        }
    }

    #[tokio::test]
    async fn enforce_returns_none_when_no_policies() {
        let c = ArgumentPolicyCache::new(300);
        // Empty cache → the load_for_group path would try the DB,
        // which we can't reach in unit tests; we exercise only the
        // "policies empty" branch by skipping DB entirely.
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        // Pre-populate empty entry so cache hit returns []
        let mut g = c.inner_write_for_test().await;
        g.insert(
            "t:g:llm_output_tool_calls".into(),
            crate::services::argument_policy::cache::test_only_make_entry(vec![]),
        );
        drop(g);
        let v = enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::LlmOutputToolCalls,
            "anything",
            &json!({}),
        )
        .await
        .decisive()
        .cloned();
        assert!(v.is_none());
    }

    /// A disabled policy refuses nothing, whatever is wrong
    /// with it: its analyzer was looked up (and an unknown one refused the
    /// call) before anything asked whether the policy was enabled.
    #[tokio::test]
    async fn a_disabled_policy_with_an_unknown_analyzer_refuses_nothing() {
        let mut p = pol(
            "transfer_funds",
            "analyzer-from-a-newer-build",
            "*",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: None,
            },
        );
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        let call = |policy: ArgumentPolicy| {
            let pool = pool.clone();
            async move {
                let c = ArgumentPolicyCache::new(300);
                c.inner_write_for_test().await.insert(
                    "t:g:llm_output_tool_calls".into(),
                    crate::services::argument_policy::cache::test_only_make_entry(vec![policy]),
                );
                enforce(
                    &c,
                    &pool,
                    "t",
                    "g",
                    Surface::LlmOutputToolCalls,
                    "transfer_funds",
                    &json!({"amount": 1}),
                )
                .await
                .decisive()
                .cloned()
            }
        };
        // Enabled: refused, the premise.
        assert_eq!(
            call(p.clone()).await.map(|v| v.rule),
            Some("policy_unavailable".to_string())
        );
        p.enabled = false;
        assert!(call(p).await.is_none());
    }

    /// Pins the fail-closed arm: a policy load that fails is a
    /// refusal carrying `policy_unavailable`, never "no policies".
    #[tokio::test]
    async fn a_failed_policy_load_refuses_the_call() {
        let c = ArgumentPolicyCache::new(300);
        // A closed pool: every query fails at once, as in an outage.
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        pool.close().await;
        let v = enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::McpInput,
            "transfer_funds",
            &json!({"amount": 1}),
        )
        .await
        .decisive()
        .cloned()
        .expect("a policy load that failed must refuse the call");
        assert_eq!(v.rule, "policy_unavailable");
        assert_eq!(v.policy_id, "argument_policy_unavailable");
        assert_eq!(v.tool, "transfer_funds");
        assert!(matches!(v.severity, Severity::Deny));
        // And the failure is not cached as an answer: the next call asks
        // again (and is refused again).
        assert!(c.inner_write_for_test().await.is_empty());
    }

    #[tokio::test]
    async fn enforce_skips_when_argument_key_missing_from_args() {
        let p = pol(
            "*",
            "sql",
            "missing_key",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: Some("nope".into()),
            },
        );
        let c = cache_with(vec![p], "t", "g", Surface::LlmOutputToolCalls);
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        let v = enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::LlmOutputToolCalls,
            "tool",
            &json!({"other_key": "DELETE FROM users WHERE 1"}),
        )
        .await
        .decisive()
        .cloned();
        assert!(v.is_none(), "policy's argument_key absent → skip, not deny");
    }

    #[tokio::test]
    async fn enforce_denies_write_sql_in_named_arg() {
        let p = pol(
            "*",
            "sql",
            "query",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: Some("no writes".into()),
            },
        );
        let c = cache_with(vec![p], "t", "g", Surface::LlmOutputToolCalls);
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        let v = enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::LlmOutputToolCalls,
            "postgres_query",
            &json!({"query": "DELETE FROM orders WHERE id = 1"}),
        )
        .await
        .decisive()
        .cloned();
        assert!(v.is_some());
        assert_eq!(v.as_ref().unwrap().rule, "writes");
        assert_eq!(v.unwrap().message, "no writes");
    }

    /// R2-rv3-1. A case-insensitive upstream (Go `encoding/json`) reads
    /// `"Query"` (or `"querſ"`... any case-fold variant) as `query`: the
    /// policy on `query` analyzes it, never skips it.
    #[tokio::test]
    async fn a_named_argument_in_another_case_is_analyzed_not_skipped() {
        let p = pol(
            "*",
            "sql",
            "query",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: Some("no writes".into()),
            },
        );
        let c = cache_with(vec![p], "t", "g", Surface::LlmOutputToolCalls);
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        for arguments in [
            json!({"Query": "DELETE FROM orders WHERE id = 1"}),
            json!({"QUERY": "DELETE FROM orders WHERE id = 1"}),
            // Both spellings (a surface whose reader did not refuse them):
            // the reader's choice, so neither is the one value.
            json!({"query": "SELECT 1", "Query": "DELETE FROM orders WHERE id = 1"}),
        ] {
            let v = enforce(
                &c,
                &pool,
                "t",
                "g",
                Surface::LlmOutputToolCalls,
                "postgres_query",
                &arguments,
            )
            .await
            .decisive()
            .cloned();
            assert!(v.is_some(), "{arguments}");
        }
    }

    #[tokio::test]
    async fn enforce_passes_through_select() {
        let p = pol(
            "*",
            "sql",
            "query",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: Some("no writes".into()),
            },
        );
        let c = cache_with(vec![p], "t", "g", Surface::LlmOutputToolCalls);
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        let v = enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::LlmOutputToolCalls,
            "postgres_query",
            &json!({"query": "SELECT * FROM products WHERE active = true"}),
        )
        .await
        .decisive()
        .cloned();
        assert!(v.is_none());
    }

    #[tokio::test]
    async fn enforce_respects_target_narrowing() {
        let mut p = pol(
            "only_this_tool",
            "sql",
            "query",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: Some("no".into()),
            },
        );
        p.target = "only_this_tool".into();
        let c = cache_with(vec![p], "t", "g", Surface::LlmOutputToolCalls);
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        let v = enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::LlmOutputToolCalls,
            "different_tool",
            &json!({"query": "DELETE FROM x"}),
        )
        .await
        .decisive()
        .cloned();
        assert!(v.is_none(), "policy targeting different tool must not fire");
    }

    fn threshold(id: &str, config: Option<serde_json::Value>) -> ArgumentPolicy {
        let mut p = pol(
            "transfer_funds",
            "json",
            "*",
            Rule {
                deny_if: Some("field_gt".into()),
                allow_only_if: None,
                values: None,
                field: Some("amount".into()),
                value: Some(json!(1000)),
                severity: None,
                message: None,
            },
        );
        p.id = id.into();
        p.name = id.into();
        p.surface = Surface::McpInput;
        // An `mcp_input` policy names its server.
        p.target = format!("srv/{}", p.target);
        p.analyzer_config = config;
        p
    }

    /// `amount` after `padding` other leaves (keys sort before `amount`).
    fn padded(padding: usize, amount: i64) -> serde_json::Value {
        let mut map: serde_json::Map<String, serde_json::Value> = (0..padding)
            .map(|i| (format!("_{i:05}"), json!(i)))
            .collect();
        map.insert("amount".into(), json!(amount));
        serde_json::Value::Object(map)
    }

    async fn judgement_of(
        policies: Vec<ArgumentPolicy>,
        arguments: serde_json::Value,
    ) -> Judgement {
        let c = ArgumentPolicyCache::new(300);
        c.inner_write_for_test().await.insert(
            "t:g:mcp_input".into(),
            crate::services::argument_policy::cache::test_only_make_entry(policies),
        );
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        enforce(
            &c,
            &pool,
            "t",
            "g",
            Surface::McpInput,
            "transfer_funds",
            &arguments,
        )
        .await
    }

    async fn judged(
        policies: Vec<ArgumentPolicy>,
        arguments: serde_json::Value,
    ) -> Option<Violation> {
        judgement_of(policies, arguments).await.decisive().cloned()
    }

    /// A policy that states a larger `max_leaves` judges an argument the
    /// defaults would refuse as too large: the comparison is made, and it
    /// is made on the field the padding sorted behind.
    #[tokio::test]
    async fn a_policy_analyses_under_the_limits_it_states() {
        use crate::services::argument_policy::evaluator::RULE_ARGUMENTS_TRUNCATED;
        // Under the defaults 600 leaves are too many.
        let v = judged(vec![threshold("default", None)], padded(600, 5)).await;
        assert_eq!(v.map(|v| v.rule).as_deref(), Some(RULE_ARGUMENTS_TRUNCATED));

        let roomy = || threshold("roomy", Some(json!({"max_leaves": 2000})));
        assert!(judged(vec![roomy()], padded(600, 5)).await.is_none());
        let v = judged(vec![roomy()], padded(600, 5000))
            .await
            .expect("the amount behind the padding is compared");
        assert_eq!(v.rule, "field_gt");
        assert_eq!(v.observed, Some(5000.0));
        // Beyond the stated limit it is still a refusal, and an
        // unconditional one: the policy's own severity does not soften it.
        let mut warn_only = roomy();
        warn_only.severity = Severity::Warn;
        let v = judged(vec![warn_only], padded(2000, 5))
            .await
            .expect("2001 leaves under a limit of 2000");
        assert_eq!(v.rule, RULE_ARGUMENTS_TRUNCATED);
        assert!(matches!(v.severity, Severity::Deny));
    }

    /// Several policies on one tool: each analyses under its OWN limits, so
    /// the call passes only when it fits every one of them. A policy with
    /// room does not lend it to its neighbour, in either order.
    #[tokio::test]
    async fn each_policy_on_a_tool_analyses_under_its_own_limits() {
        use crate::services::argument_policy::evaluator::RULE_ARGUMENTS_TRUNCATED;
        let roomy = || threshold("roomy", Some(json!({"max_leaves": 2000})));
        let default = || threshold("default", None);
        for policies in [vec![roomy(), default()], vec![default(), roomy()]] {
            let v = judged(policies, padded(600, 5))
                .await
                .expect("the policy with default limits cannot analyse 601 leaves");
            assert_eq!(v.rule, RULE_ARGUMENTS_TRUNCATED);
            assert_eq!(v.policy_id, "default");
        }
        // An argument that fits both is judged by both.
        assert!(
            judged(vec![roomy(), default()], padded(100, 5))
                .await
                .is_none()
        );
        // A stricter neighbour refuses what the defaults would analyse.
        let strict = threshold("strict", Some(json!({"max_leaves": 50})));
        let v = judged(vec![default(), strict], padded(100, 5))
            .await
            .expect("101 leaves under a limit of 50");
        assert_eq!(
            (v.rule.as_str(), v.policy_id.as_str()),
            (RULE_ARGUMENTS_TRUNCATED, "strict")
        );
    }

    /// A policy that reaches enforcement with a limit this gateway does not
    /// accept refuses the call as a policy it cannot apply. It is not
    /// analysed under the nearest acceptable limit.
    #[tokio::test]
    async fn a_policy_with_an_unacceptable_limit_refuses_the_call() {
        use crate::services::argument_policy::AnalysisLimits;
        for config in [
            json!({"max_leaves": AnalysisLimits::CEILING.max_leaves + 1}),
            json!({"max_depth": 0}),
            json!({"max_array_elements": -1}),
            json!({"max_leaves": "many"}),
        ] {
            let v = judged(
                vec![threshold("odd", Some(config.clone()))],
                json!({"amount": 5}),
            )
            .await
            .unwrap_or_else(|| panic!("{config} must refuse"));
            assert_eq!(v.rule, "policy_unavailable", "{config}");
            assert_eq!(v.policy_id, "odd");
            assert!(matches!(v.severity, Severity::Deny));
        }
    }

    // ---- arguments that arrive in parts ----------------------------------

    fn rule(kind: &str, predicate: &str, field: &str, value: serde_json::Value) -> Rule {
        let list = value
            .is_array()
            .then(|| value.as_array().cloned().unwrap_or_default());
        Rule {
            deny_if: (kind == "deny_if").then(|| predicate.to_string()),
            allow_only_if: (kind == "allow_only_if").then(|| predicate.to_string()),
            values: list.clone(),
            field: Some(field.to_string()),
            value: list.is_none().then_some(value),
            severity: None,
            message: None,
        }
    }

    async fn judged_view(
        policies: Vec<ArgumentPolicy>,
        arguments: Arguments<'_>,
    ) -> Option<Violation> {
        let c = ArgumentPolicyCache::new(300);
        c.inner_write_for_test().await.insert(
            "t:g:skill_input".into(),
            crate::services::argument_policy::cache::test_only_make_entry(policies),
        );
        let pool = PgPool::connect_lazy("postgres://nobody@localhost/nope").unwrap();
        enforce_view(
            &c,
            &pool,
            &ScopedCall {
                tenant_id: "t",
                group_id: "g",
                surface: Surface::SkillInput,
                target_tool: "transfer_funds",
                server_id: None,
                arguments: &arguments,
                scopes: None,
            },
        )
        .await
        .decisive()
        .cloned()
    }

    /// The policies a judgement reports, in order.
    type Judged = Vec<String>;
    fn judged_names(j: &Judgement) -> Judged {
        j.violations().iter().map(|v| v.policy_id.clone()).collect()
    }
    fn decisive_of(j: Judgement) -> Option<Violation> {
        j.decisive().cloned()
    }
    fn assert_judged(named: &Judged, expected: &[&str]) {
        assert_eq!(named, expected, "every violation is reported");
    }

    fn guarded_band() -> ArgumentPolicy {
        let mut p = threshold("band", None);
        p.surface = Surface::SkillInput;
        // A skill's policy names the skill alone.
        p.target = "transfer_funds".into();
        p.rules = vec![
            Rule {
                allow_only_if: Some("field_present".into()),
                deny_if: None,
                values: Some(vec![json!("amount")]),
                field: None,
                value: None,
                severity: Some(Severity::Deny),
                message: None,
            },
            Rule {
                severity: Some(Severity::ApprovalRequired),
                ..rule("deny_if", "field_gt", "amount", json!(1000))
            },
        ];
        p
    }

    /// The data parts of a message are one set of fields: `amount` is
    /// addressed by its name wherever its part sits, and beside whatever
    /// other parts the message has.
    #[tokio::test]
    async fn a_field_in_a_data_part_is_addressed_by_its_name_not_its_position() {
        let (small, big) = (json!({"amount": 500}), json!({"amount": 5000}));
        let other = json!({"memo": "invoice", "to": {"account": "A-1"}});
        for parts in [vec![&big], vec![&other, &big], vec![&big, &other]] {
            let v = judged_view(vec![guarded_band()], Arguments::Parts(parts))
                .await
                .expect("the threshold sees the amount");
            assert_eq!(v.rule, "field_gt");
            assert_eq!(v.observed, Some(5000.0));
            assert!(matches!(v.severity, Severity::ApprovalRequired));
        }
        for parts in [vec![&small], vec![&other, &small], vec![&small, &other]] {
            assert!(
                judged_view(vec![guarded_band()], Arguments::Parts(parts))
                    .await
                    .is_none()
            );
        }
        // No data part, or none with the field: the presence guard refuses.
        for parts in [vec![], vec![&other]] {
            let v = judged_view(vec![guarded_band()], Arguments::Parts(parts))
                .await
                .expect("the guard refuses a message that states no amount");
            assert_eq!(v.rule, "field_present");
            assert!(matches!(v.severity, Severity::Deny));
        }
    }

    /// A compared path that more than one data part gives has no one
    /// value: the comparison is undecidable, a violation at the rule's
    /// severity under `deny_if` and under `allow_only_if`, for every
    /// comparison predicate, whatever the values are. The presence guard
    /// is satisfied: the field is there.
    #[tokio::test]
    async fn a_compared_path_in_more_than_one_data_part_is_undecidable() {
        let (a, b) = (
            json!({"amount": 5, "currency": "GBP"}),
            json!({"amount": 5}),
        );
        let v = judged_view(vec![guarded_band()], Arguments::Parts(vec![&a, &b]))
            .await
            .expect("an amount given twice cannot be compared");
        assert_eq!(v.rule, "field_gt");
        assert!(matches!(v.severity, Severity::ApprovalRequired));
        assert_eq!(v.observed, None);
        assert!(
            v.message.contains("more than one data part"),
            "{}",
            v.message
        );

        for (kind, predicate, value) in [
            ("deny_if", "field_gt", json!(1000)),
            ("deny_if", "field_gte", json!(1000)),
            ("deny_if", "field_lt", json!(0)),
            ("deny_if", "field_lte", json!(0)),
            ("deny_if", "field_eq", json!(99)),
            ("deny_if", "field_ne", json!(5)),
            ("deny_if", "field_in", json!([99])),
            ("deny_if", "field_not_in", json!([5])),
            ("allow_only_if", "field_lt", json!(1000)),
            ("allow_only_if", "field_eq", json!(5)),
            ("allow_only_if", "field_in", json!([5])),
            ("allow_only_if", "field_not_in", json!([99])),
        ] {
            let mut p = threshold("p", None);
            p.surface = Surface::SkillInput;
            // A skill's policy names the skill alone.
            p.target = "transfer_funds".into();
            p.rules = vec![rule(kind, predicate, "amount", value)];
            // One part: decided, and it does not trip.
            assert!(
                judged_view(vec![p.clone()], Arguments::Parts(vec![&a]))
                    .await
                    .is_none(),
                "{kind} {predicate}: premise"
            );
            let v = judged_view(vec![p], Arguments::Parts(vec![&a, &b])).await;
            assert_eq!(
                v.map(|v| v.rule).as_deref(),
                Some(predicate),
                "{kind} {predicate}: undecidable"
            );
        }

        // A path only one part gives is compared, beside an ambiguous one.
        let mut p = threshold("p", None);
        p.surface = Surface::SkillInput;
        // A skill's policy names the skill alone.
        p.target = "transfer_funds".into();
        p.rules = vec![rule("deny_if", "field_eq", "currency", json!("RUB"))];
        assert!(
            judged_view(vec![p], Arguments::Parts(vec![&a, &b]))
                .await
                .is_none()
        );
        // A scalar in one part and an object in another is the same path twice.
        let nested = json!({"amount": {"value": 50_000}});
        let v = judged_view(vec![guarded_band()], Arguments::Parts(vec![&b, &nested])).await;
        assert_eq!(v.map(|v| v.rule).as_deref(), Some("field_gt"));
    }

    /// The policy's analysis limits bound the parts together, and the
    /// number of parts.
    #[tokio::test]
    async fn the_analysis_limits_bound_the_parts_together() {
        use crate::services::argument_policy::evaluator::RULE_ARGUMENTS_TRUNCATED;
        let part = |from: usize, n: usize| -> serde_json::Value {
            serde_json::Value::Object(
                (from..from + n)
                    .map(|i| (format!("k{i:05}"), json!(i)))
                    .collect(),
            )
        };
        let (a, b, amount) = (part(0, 300), part(300, 300), json!({"amount": 5}));
        let mut p = threshold("p", None);
        p.surface = Surface::SkillInput;
        // A skill's policy names the skill alone.
        p.target = "transfer_funds".into();
        // 300 + 1 leaves fit the default limit; 300 + 300 + 1 do not.
        assert!(
            judged_view(vec![p.clone()], Arguments::Parts(vec![&a, &amount]))
                .await
                .is_none()
        );
        let v = judged_view(vec![p.clone()], Arguments::Parts(vec![&a, &b, &amount])).await;
        assert_eq!(v.map(|v| v.rule).as_deref(), Some(RULE_ARGUMENTS_TRUNCATED));
        // More parts than an array may have elements.
        let many: Vec<serde_json::Value> = (0..65).map(|i| json!({ format!("f{i}"): i })).collect();
        let v = judged_view(vec![p.clone()], Arguments::Parts(many.iter().collect())).await;
        assert_eq!(v.map(|v| v.rule).as_deref(), Some(RULE_ARGUMENTS_TRUNCATED));
        assert!(
            judged_view(vec![p], Arguments::Parts(many.iter().take(64).collect()))
                .await
                .is_none()
        );
    }

    /// An analyzer that reads one value (here SQL on `query`): one part
    /// offering it is analyzed, none skips the policy, two are undecidable.
    #[tokio::test]
    async fn a_named_argument_given_by_two_parts_is_undecidable() {
        let mut p = pol(
            "transfer_funds",
            "sql",
            "query",
            Rule {
                deny_if: Some("writes".into()),
                allow_only_if: None,
                values: None,
                field: None,
                value: None,
                severity: None,
                message: None,
            },
        );
        p.surface = Surface::SkillInput;
        // A skill's policy names the skill alone.
        p.target = "transfer_funds".into();
        let (read, write, other) = (
            json!({"query": "SELECT 1"}),
            json!({"query": "DELETE FROM t"}),
            json!({"memo": "x"}),
        );
        let judge = |parts: Vec<&serde_json::Value>| {
            let p = p.clone();
            let parts: Vec<serde_json::Value> = parts.into_iter().cloned().collect();
            async move { judged_view(vec![p], Arguments::Parts(parts.iter().collect())).await }
        };
        assert!(judge(vec![&other, &read]).await.is_none());
        assert!(judge(vec![&other]).await.is_none());
        assert!(judge(vec![&write, &other]).await.is_some());
        assert_eq!(
            judge(vec![&read, &read]).await.map(|v| v.rule).as_deref(),
            Some("writes"),
            "two parts offering the query: undecidable"
        );
    }

    /// A stored `mcp_input` policy that names no server refuses the call,
    /// whatever its rules find: it cannot say which server's tool it judges.
    #[tokio::test]
    async fn an_mcp_input_policy_that_names_no_server_refuses_the_call() {
        let mut bare = threshold("bare", None);
        bare.target = "transfer_funds".into();
        let v = judged(vec![bare], json!({"amount": 1}))
            .await
            .expect("an unreadable target must refuse");
        assert_eq!(v.policy_id, "bare");
        assert!(matches!(v.severity, Severity::Deny));
        // Qualified, the same policy passes the same arguments.
        assert!(
            judged(vec![threshold("ok", None)], json!({"amount": 1}))
                .await
                .is_none()
        );
    }

    // ---- several policies on one call -------------------------------------

    /// A threshold policy named `name` on `amount`, of `severity`.
    fn over(name: &str, value: i64, severity: Severity) -> ArgumentPolicy {
        let mut p = threshold(name, None);
        p.rules = vec![Rule {
            severity: Some(severity),
            message: Some(format!("{name} over {value}")),
            ..rule("deny_if", "field_gt", "amount", json!(value))
        }];
        p
    }

    /// The decisive violation of a judgement, and the policies it names in
    /// the order they were judged.
    async fn combined(policies: Vec<ArgumentPolicy>, amount: i64) -> (Option<Violation>, Judged) {
        let j = judgement_of(policies, json!({"amount": amount})).await;
        let named = judged_names(&j);
        (decisive_of(j), named)
    }

    /// A `warn` whose name sorts before a `deny` does not mask the deny.
    #[tokio::test]
    async fn a_warn_that_sorts_first_does_not_mask_a_deny() {
        let (v, named) = combined(
            vec![
                over("a-warn", 0, Severity::Warn),
                over("z-deny", 10_000, Severity::Deny),
            ],
            50_000,
        )
        .await;
        let v = v.expect("a violation");
        assert_eq!(v.severity, Severity::Deny, "the strictest effect decides");
        assert_eq!(v.policy_id, "z-deny");
        assert_judged(&named, &["a-warn", "z-deny"]);
    }

    /// A `warn` whose name sorts before a hold does not mask the hold.
    #[tokio::test]
    async fn a_warn_that_sorts_first_does_not_mask_a_hold() {
        let (v, named) = combined(
            vec![
                over("a-warn", 0, Severity::Warn),
                over("m-hold", 1_000, Severity::ApprovalRequired),
            ],
            5_000,
        )
        .await;
        let v = v.expect("a violation");
        assert_eq!(v.severity, Severity::ApprovalRequired);
        assert_eq!(v.policy_id, "m-hold");
        assert_judged(&named, &["a-warn", "m-hold"]);
    }

    /// A hold whose name sorts before a `deny` does not mask the deny, and
    /// every violation is reported: the warning, the hold and the deny.
    #[tokio::test]
    async fn a_hold_that_sorts_first_does_not_mask_a_deny() {
        let (v, named) = combined(
            vec![
                over("a-warn", 0, Severity::Warn),
                over("b-hold", 1_000, Severity::ApprovalRequired),
                over("z-deny", 10_000, Severity::Deny),
            ],
            50_000,
        )
        .await;
        let v = v.expect("a violation");
        assert_eq!(v.severity, Severity::Deny);
        assert_eq!(v.policy_id, "z-deny");
        assert_judged(&named, &["a-warn", "b-hold", "z-deny"]);
    }

    /// Of equally strict violations the first in name order is the one
    /// named; a policy that does not trip is not reported.
    #[tokio::test]
    async fn of_equal_effects_the_first_by_name_decides() {
        let (v, named) = combined(
            vec![
                over("a-deny", 10_000, Severity::Deny),
                over("b-quiet", 100_000, Severity::Deny),
                over("c-deny", 20_000, Severity::Deny),
            ],
            50_000,
        )
        .await;
        assert_eq!(v.expect("a violation").policy_id, "a-deny");
        assert_judged(&named, &["a-deny", "c-deny"]);
    }

    /// Inside one policy a looser rule placed above a stricter one does not
    /// mask it either: `> 1000 → warn` above `> 10000 → deny` refuses 50,000.
    #[tokio::test]
    async fn a_looser_rule_above_a_stricter_one_does_not_mask_it() {
        let mut p = threshold("band", None);
        p.rules = vec![
            Rule {
                severity: Some(Severity::Warn),
                ..rule("deny_if", "field_gt", "amount", json!(1000))
            },
            Rule {
                severity: Some(Severity::ApprovalRequired),
                ..rule("deny_if", "field_gt", "amount", json!(5000))
            },
            Rule {
                severity: Some(Severity::Deny),
                ..rule("deny_if", "field_gt", "amount", json!(10_000))
            },
        ];
        for (amount, effect) in [
            (50_000, Some(Severity::Deny)),
            (8_000, Some(Severity::ApprovalRequired)),
            (2_000, Some(Severity::Warn)),
            (500, None),
        ] {
            let (v, _) = combined(vec![p.clone()], amount).await;
            assert_eq!(v.map(|v| v.severity), effect, "amount {amount}");
        }
    }

    /// A policy this gateway cannot apply refuses the call even when a
    /// `warn` sorts before it.
    #[tokio::test]
    async fn an_unenforceable_policy_after_a_warn_still_refuses() {
        let mut unknown = over("z-unknown", 10_000, Severity::Warn);
        unknown.analyzer = "analyzer-from-a-newer-build".into();
        let (v, _) = combined(vec![over("a-warn", 0, Severity::Warn), unknown], 50).await;
        let v = v.expect("a violation");
        assert_eq!(v.severity, Severity::Deny);
        assert_eq!(v.policy_id, "z-unknown");
        assert_eq!(v.rule, "policy_unavailable");
    }

    /// What is a Message and what is an opaque body.
    #[test]
    fn an_a2a_message_is_judged_on_its_data_parts_and_an_opaque_body_whole() {
        let parts_of = |m: &serde_json::Value| match Arguments::of_a2a_message(m) {
            Arguments::Parts(p) => Some(p.into_iter().cloned().collect::<Vec<_>>()),
            Arguments::Whole(_) => None,
        };
        let v1 = json!({"messageId": "m", "role": "ROLE_USER", "metadata": {"capability": "x"},
                        "parts": [{"text": "please"}, {"data": {"amount": 5}}]});
        assert_eq!(parts_of(&v1), Some(vec![json!({"amount": 5})]));
        let v03 = json!({"kind": "message", "messageId": "m", "role": "user",
                         "parts": [{"kind": "data", "data": {"amount": 5}},
                                   {"kind": "text", "text": "hi"}]});
        assert_eq!(parts_of(&v03), Some(vec![json!({"amount": 5})]));
        assert_eq!(parts_of(&json!({"parts": []})), Some(vec![]));
        // Opaque bodies, the last two with a `parts` member of their own.
        for opaque in [
            json!({"amount": 5}),
            json!("text"),
            json!({"amount": 50_000, "parts": []}),
            json!({"parts": "three", "role": "user"}),
        ] {
            assert_eq!(parts_of(&opaque), None, "{opaque}");
        }
    }
}
