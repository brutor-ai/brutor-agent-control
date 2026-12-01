// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Run continuity: what an AI System asks of a step's run
//!
//! An AI System says how firmly its steps must belong to a run the gateway
//! can follow (`resource_groups.run_continuity`):
//!
//! * `optional`: nothing is asked; every step is recorded with how it
//!   joined its run;
//! * `required_for_protected`: a **protected action** (a tool, skill or
//!   agent its `enforce` data scope names) needs a run handle or a verified
//!   delegation chain;
//! * `required`: every governed step needs one, model calls included.
//!
//! The value in force (the **effective** value) is the strictest over the
//! AI Systems of the acting group's chain, each at least its production
//! default (`required_for_protected` for an `active` or `deprecated` system
//! with an `enforce` data-scope rule). An explicit `optional` never relaxes
//! that default, and a parent's `required` binds every descendant. What
//! cannot be read is `required` (fail closed).
//!
//! A caller with no principal cannot hold a handle. The platform's own
//! service key is the one such caller let through unjudged (the control
//! plane's and the internal services' calls); any other (an anonymous
//! caller, a platform key bound to an agent) is judged like everyone, so a
//! `required` system refuses it.

use std::sync::Arc;

use crate::models::auth::{AuthContext, CredentialKind};
use crate::services::data_scope;
use crate::services::identity_policy::ChainNode;
use crate::services::run_controls::StepKind;
use crate::services::run_identity::{Continuity, RunContextReason};

/// A stored or effective run continuity, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RunContinuity {
    Optional,
    RequiredForProtected,
    Required,
}

impl RunContinuity {
    pub const ALL: [RunContinuity; 3] = [
        RunContinuity::Optional,
        RunContinuity::RequiredForProtected,
        RunContinuity::Required,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RunContinuity::Optional => "optional",
            RunContinuity::RequiredForProtected => "required_for_protected",
            RunContinuity::Required => "required",
        }
    }

    /// A stored value. An unknown one is the strictest (fail closed).
    pub fn parse(value: &str) -> Self {
        match value {
            "optional" => RunContinuity::Optional,
            "required_for_protected" => RunContinuity::RequiredForProtected,
            _ => RunContinuity::Required,
        }
    }
}

/// Why the effective value is what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuitySource {
    /// A system's stored value, above its production default.
    Setting { group_id: String },
    /// A system's production default.
    ProductionDefault { group_id: String },
}

/// The run continuity in force for a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveContinuity {
    pub value: RunContinuity,
    /// `None` for `optional`, and for the fail-closed `required`.
    pub source: Option<ContinuitySource>,
}

impl EffectiveContinuity {
    /// What a chain or a data-scope configuration that cannot be read
    /// means: every step needs a run.
    pub fn fail_closed() -> Self {
        Self {
            value: RunContinuity::Required,
            source: None,
        }
    }
}

/// One group of the acting group's chain, as the effective value reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContinuityNode<'a> {
    pub id: &'a str,
    pub is_ai_system: bool,
    pub stage: Option<&'a str>,
    pub stored: RunContinuity,
    /// The node's data scope is `enforce` with at least one rule.
    pub has_enforce_rule: bool,
}

/// The lifecycle stages a production default applies in.
pub const DEFAULT_STAGES: [&str; 2] = ["active", "deprecated"];

/// The effective run continuity of a chain, root first.
pub fn effective(chain: &[ContinuityNode<'_>]) -> EffectiveContinuity {
    let mut best: Option<(RunContinuity, ContinuitySource)> = None;
    for node in chain.iter().filter(|n| n.is_ai_system) {
        let default =
            if node.has_enforce_rule && node.stage.is_some_and(|s| DEFAULT_STAGES.contains(&s)) {
                RunContinuity::RequiredForProtected
            } else {
                RunContinuity::Optional
            };
        let value = node.stored.max(default);
        let source = if node.stored > default {
            ContinuitySource::Setting {
                group_id: node.id.to_owned(),
            }
        } else {
            ContinuitySource::ProductionDefault {
                group_id: node.id.to_owned(),
            }
        };
        // Strictly stronger replaces; a tie keeps the first, root first.
        if best.as_ref().is_none_or(|(v, _)| value > *v) {
            best = Some((value, source));
        }
    }
    match best {
        Some((value, source)) if value > RunContinuity::Optional => EffectiveContinuity {
            value,
            source: Some(source),
        },
        _ => EffectiveContinuity {
            value: RunContinuity::Optional,
            source: None,
        },
    }
}

/// Who a step's caller is, for continuity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerClass {
    /// A caller with a principal: judged.
    Principal,
    /// The platform's own service key (seeded by the control plane, bound
    /// to no agent): the internal callers' credential, not judged.
    PlatformService,
    /// No principal and not the platform's key (anonymous, a platform key
    /// bound to an agent): judged, and it can hold no handle.
    Unidentified,
}

impl CallerClass {
    /// The class of `auth`.
    pub fn of(auth: &AuthContext) -> Self {
        if crate::services::run_identity::principal_ref(auth).is_some() {
            return CallerClass::Principal;
        }
        if is_internal_platform_caller(auth) {
            CallerClass::PlatformService
        } else {
            CallerClass::Unidentified
        }
    }
}

/// The internal identities that may take a governed step with no principal:
/// the platform service key (`api_keys.is_platform_service`, seeded by the
/// control plane, never minted by a tenant), used by the control plane and
/// the internal services, and bound to no agent. Nothing else.
pub fn is_internal_platform_caller(auth: &AuthContext) -> bool {
    auth.credential_kind == CredentialKind::PlatformService
        && auth.api_key_is_platform
        && auth.actor_agent_id.as_deref().is_none_or(str::is_empty)
}

/// Whether `name` is a protected action of `config`: an `enforce` data
/// scope with a rule whose tool is `name`, exactly. A `model:` rule
/// protects nothing (an inference request is not the tool call).
pub fn is_protected(config: Option<&data_scope::Config>, name: Option<&str>) -> bool {
    match (config, name) {
        (Some(config), Some(name)) => data_scope::names(config, name),
        _ => false,
    }
}

/// What continuity refuses: `None` when the step may go on.
pub fn judge(
    effective: RunContinuity,
    caller: CallerClass,
    protected: bool,
    presented: Continuity,
) -> Option<RunContextReason> {
    if caller == CallerClass::PlatformService {
        return None;
    }
    let continued = matches!(presented, Continuity::Handle | Continuity::Chain);
    match effective {
        RunContinuity::Optional => None,
        RunContinuity::RequiredForProtected if protected && !continued => {
            Some(RunContextReason::ProtectedAction)
        }
        RunContinuity::RequiredForProtected => None,
        RunContinuity::Required if !continued => Some(RunContextReason::ContinuityRequired),
        RunContinuity::Required => None,
    }
}

/// What the run step reads about the group a step acts in.
#[derive(Debug, Clone)]
pub struct StepSubject {
    /// The AI System the step is attributed to.
    pub ai_system_id: Option<String>,
    pub ai_system_name: Option<String>,
    pub group_name: Option<String>,
    pub effective: EffectiveContinuity,
    /// The attributed AI System's data scope (`None`: it has none);
    /// `Err` when it cannot be read.
    pub data_scope: Result<Arc<Option<data_scope::Config>>, ()>,
    /// The attributed AI System's run policies (`None`: it is no AI
    /// System); `Err` when they cannot be read.
    pub run_policies: Result<Option<Arc<crate::services::run_policy::CompiledSet>>, ()>,
}

impl StepSubject {
    /// Whether the step is a protected action: its data-scope name is named
    /// by an `enforce` data scope rule, or its canonical action (an
    /// action's, or a model call's `llm:<model>`) is matched by an enforced
    /// run policy that denies or holds (`run_policy::run_policy_protects`;
    /// a `model:` rule protects nothing). What cannot be read protects
    /// (fail closed): a data scope every named action, a run-policy set
    /// every step.
    pub fn protects(&self, name: Option<&str>, action: Option<&str>, kind: StepKind) -> bool {
        let model_call = kind == StepKind::ModelCall;
        let by_policy = match (&self.run_policies, action) {
            (Ok(Some(set)), Some(action)) => crate::services::run_policy::run_policy_protects(
                &set.protect_rules(),
                model_call,
                action,
            ),
            (Err(()), Some(_)) => true,
            _ => false,
        };
        if by_policy || model_call {
            return by_policy;
        }
        match &self.data_scope {
            Ok(config) => is_protected(config.as_ref().as_ref(), name),
            Err(()) => name.is_some(),
        }
    }
}

/// Read what the run step needs about `group_id`: its chain (cached with
/// the group), the AI System it is attributed to, each AI System's data
/// scope (cached), the effective continuity. Fail closed: what cannot be
/// read makes the value `required`.
pub async fn subject(
    state: &crate::services::AppState,
    tenant_id: &str,
    group_id: Option<&str>,
) -> StepSubject {
    let none = || StepSubject {
        ai_system_id: None,
        ai_system_name: None,
        group_name: None,
        effective: EffectiveContinuity {
            value: RunContinuity::Optional,
            source: None,
        },
        data_scope: Ok(Arc::new(None)),
        run_policies: Ok(None),
    };
    let Some(group_id) = group_id else {
        return none();
    };
    let group = match state
        .group_cache
        .try_get_effective_group(tenant_id, group_id)
        .await
    {
        Ok(Some(group)) => group,
        Ok(None) => return none(),
        Err(e) => {
            tracing::error!(tenant_id, group_id, error = %e, "the acting group's chain cannot be read; run continuity is required (fail closed)");
            return StepSubject {
                effective: EffectiveContinuity::fail_closed(),
                data_scope: Err(()),
                run_policies: Err(()),
                ..none()
            };
        }
    };
    let chain = &group.identity.chain;
    let attributed = group.identity.ai_system();
    let mut nodes = Vec::with_capacity(chain.len());
    let mut unreadable = false;
    let mut attributed_scope: Result<Arc<Option<data_scope::Config>>, ()> = Ok(Arc::new(None));
    let mut attributed_policies: Result<Option<Arc<crate::services::run_policy::CompiledSet>>, ()> =
        Ok(None);
    for (i, node) in chain.iter().enumerate() {
        let has_enforce_rule = if node.is_ai_system {
            let by_scope = match data_scope::load_config(&state.db, tenant_id, &node.id).await {
                Ok(config) => {
                    let enforce = config.as_ref().as_ref().is_some_and(|c| {
                        c.mode == data_scope::mode::ENFORCE && !c.rules.is_empty()
                    });
                    if Some(i) == attributed {
                        attributed_scope = Ok(config);
                    }
                    enforce
                }
                Err(e) => {
                    tracing::error!(tenant_id, ai_system_id = %node.id, error = %e, "a data scope cannot be read; run continuity is required (fail closed)");
                    if Some(i) == attributed {
                        attributed_scope = Err(());
                    }
                    unreadable = true;
                    false
                }
            };
            // An enforced run policy that denies or holds is an enforce
            // rule too: the lifecycle default then applies to the system.
            let by_policy = match crate::services::run_controls::run_policy_set(
                state, tenant_id, &node.id,
            )
            .await
            {
                Ok(set) => {
                    let enforce =
                        crate::services::run_policy::has_enforce_rule(&set.protect_rules());
                    if Some(i) == attributed {
                        attributed_policies = Ok(Some(set));
                    }
                    enforce
                }
                Err(_) => {
                    tracing::error!(tenant_id, ai_system_id = %node.id, "run policies cannot be read; run continuity is required (fail closed)");
                    if Some(i) == attributed {
                        attributed_policies = Err(());
                    }
                    unreadable = true;
                    false
                }
            };
            by_scope || by_policy
        } else {
            false
        };
        nodes.push(node_of(node, has_enforce_rule));
    }
    let effective = if unreadable {
        EffectiveContinuity::fail_closed()
    } else {
        effective(&nodes)
    };
    StepSubject {
        ai_system_id: attributed.map(|i| chain[i].id.clone()),
        ai_system_name: attributed.and_then(|i| group.identity.names.get(i).cloned()),
        group_name: group.identity.names.last().cloned(),
        effective,
        data_scope: attributed_scope,
        run_policies: attributed_policies,
    }
}

fn node_of(node: &ChainNode, has_enforce_rule: bool) -> ContinuityNode<'_> {
    ContinuityNode {
        id: &node.id,
        is_ai_system: node.is_ai_system,
        stage: node.lifecycle_stage.as_deref(),
        stored: node
            .run_continuity
            .as_deref()
            .map_or(RunContinuity::Optional, RunContinuity::parse),
        has_enforce_rule,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node<'a>(
        id: &'a str,
        ai: bool,
        stage: Option<&'a str>,
        stored: RunContinuity,
        rule: bool,
    ) -> ContinuityNode<'a> {
        ContinuityNode {
            id,
            is_ai_system: ai,
            stage,
            stored,
            has_enforce_rule: rule,
        }
    }

    #[test]
    fn the_production_default_needs_a_production_stage_and_an_enforce_rule() {
        use RunContinuity::*;
        assert_eq!(
            effective(&[node("s", true, Some("active"), Optional, true)]).value,
            RequiredForProtected
        );
        assert_eq!(
            effective(&[node("s", true, Some("active"), Optional, false)]).value,
            Optional
        );
        assert_eq!(
            effective(&[node("s", true, Some("retired"), Optional, true)]).value,
            Optional
        );
        assert_eq!(
            effective(&[node("s", true, Some("approved"), Optional, true)]).value,
            Optional
        );
    }

    #[test]
    fn an_unknown_stored_value_is_the_strictest() {
        assert_eq!(RunContinuity::parse("sometimes"), RunContinuity::Required);
    }

    #[test]
    fn the_platform_service_key_alone_is_let_through() {
        use RunContinuity::*;
        for presented in [Continuity::Minted, Continuity::Asserted] {
            assert_eq!(
                judge(Required, CallerClass::PlatformService, true, presented),
                None
            );
            assert_eq!(
                judge(Required, CallerClass::Unidentified, false, presented),
                Some(RunContextReason::ContinuityRequired)
            );
            assert_eq!(
                judge(
                    RequiredForProtected,
                    CallerClass::Unidentified,
                    true,
                    presented
                ),
                Some(RunContextReason::ProtectedAction)
            );
        }
    }
}
