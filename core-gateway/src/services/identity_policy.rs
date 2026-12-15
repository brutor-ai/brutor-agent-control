// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Identity policy: which credentials an AI System accepts
//!
//! Three pure parts and one call:
//!
//! * [`IdentityPolicy`]: the eight-member policy a group (and the tenant
//!   default) stores, with the writer's validation rules ([`IdentityPolicy::validate`]).
//!   A stored value that fails them is read as the strictest policy
//!   ([`IdentityPolicy::from_stored`]): a writer bug never opens the floor.
//! * [`resolve`]: the effective policy of a call from the tenant default and
//!   the acting group's ancestor chain. Every contribution (the development
//!   default, the tenant default, each group's explicit policy, the
//!   production lifecycle default of an AI System, the high-risk floor of a
//!   `high` or `unacceptable` risk tier) is a floor; field by field, the
//!   stricter wins. The control plane resolves
//!   the same way; both are held to `tests/fixtures/identity_policy_resolver.json`.
//! * [`judge`]: a credential against an effective policy: `met`,
//!   `below_policy` (audit mode: the call proceeds and the row says so),
//!   `refused` (enforce mode), or `exempt` (a person's session, the
//!   platform's own credential: outside the ladder).
//! * [`judge_call`]: what every governed surface calls after authentication
//!   (`tests/identity_policy_surface_guard.rs` holds that). It stores the
//!   verdict on the context, writes the one `proxy_logs` row of a refused
//!   call, and turns a refusal into
//!   [`AuthError::CredentialAssuranceInsufficient`], which carries the
//!   [`CredentialRequirement`] every surface's envelope states
//!   ([`refusal_response`], [`CredentialRequirement::refusal`]). Before the
//!   ladder it applies the policy's refused network classes to an API key
//!   (`key_refused_network_classes`, decided in the one module that may read
//!   a call's network class): enforce mode refuses with
//!   [`AuthError::NetworkPolicyRefused`], audit mode records the audit
//!   verdict.
//!
//! The policy store: [`policy_for_call`] reads the caller's bound group's
//! chain from the group cache ([`GroupIdentity`], loaded with the group) and
//! the tenant's `identity_policy_default` from the tenant cache. A caller no
//! group governs is judged by the tenant default, else the development
//! default (`audit`, `key`). A store that cannot be read refuses the call
//! (503): no floor is ever read as open.

use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{Map, Value};

use crate::models::auth::{AuthContext, CredentialAssurance, CredentialKind};
use crate::services::auth::AuthError;
use crate::services::risk_tier::{high_risk_classification, is_high_risk_tier};

/// The public documentation site. The refusal body's `docs_url` is built
/// from it and [`CREDENTIAL_ERRORS_PATH`].
pub const DOCS_BASE_URL: &str = "https://docs.brutor.ai";

/// Where the documentation explains a credential refusal.
pub const CREDENTIAL_ERRORS_PATH: &str =
    "/build-demo-system-agent/identity/errors/#credential_assurance_insufficient";

/// The code of a credential refusal: the first word of its sentence, and the
/// `code` of every envelope that has one.
pub const REFUSAL_CODE: &str = "CREDENTIAL_ASSURANCE_INSUFFICIENT";

/// The response header that names the level a refused call needed.
pub const CREDENTIAL_REQUIRED_HEADER: &str = "brutor-credential-required";

/// The `@type` of the requirement in a `google.rpc` error's `details`.
pub const REQUIREMENT_DETAIL_TYPE: &str = "type.brutor.ai/CredentialRequirement";

/// `proxy_logs.error_type` of a refused call's row.
pub const ERROR_TYPE: &str = "credential_policy";

/// `proxy_logs.error_type` of the row of an API key refused for the network
/// it was used from: sighted like a bound key's refusal.
pub const NETWORK_ERROR_TYPE: &str = "credential_network";

/// The eight members of a policy, in their stored order.
pub const POLICY_FIELDS: [&str; 8] = [
    "mode",
    "min_assurance",
    "allow_user_keys",
    "allowed_issuers",
    "max_token_lifetime_s",
    "max_key_ttl_days",
    "network_findings_include_workload",
    "key_refused_network_classes",
];

/// The network classes a policy refuses API keys from: a set of the six
/// class names. Empty refuses nothing. Stored and returned sorted (byte
/// order); combined by union, so a child may add a class and never remove
/// an inherited one. What a call's own class is, and whether it is in the
/// set, is decided only by the rule's module (see [`judge_call`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct RefusedClasses(u8);

impl RefusedClasses {
    /// The class names, in the vocabulary's order (bit `i` is name `i`).
    pub const VOCABULARY: [&'static str; 6] = [
        "loopback",
        "private",
        "cgnat",
        "link_local",
        "cloud",
        "other",
    ];

    /// Refuses nothing.
    pub const fn none() -> Self {
        Self(0)
    }

    /// Refuses every class.
    pub const fn all() -> Self {
        Self((1 << Self::VOCABULARY.len()) - 1)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether the set holds the class named `name`.
    pub fn contains(self, name: &str) -> bool {
        Self::VOCABULARY
            .iter()
            .position(|n| *n == name)
            .is_some_and(|i| self.0 & (1 << i) != 0)
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every class `other` refuses, this refuses too.
    pub const fn covers(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// The names, sorted (the stored form).
    pub fn names(self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = Self::VOCABULARY
            .iter()
            .enumerate()
            .filter(|(i, _)| self.0 & (1 << i) != 0)
            .map(|(_, n)| *n)
            .collect();
        names.sort_unstable();
        names
    }

    /// The writer's rules: a JSON array (never null) of distinct class
    /// names, lower case, any order, 0 to 6 of them.
    fn parse(value: &Value) -> Result<Self, &'static str> {
        let items = value.as_array().ok_or(
            "an array of class names (loopback, private, cgnat, link_local, cloud, other)",
        )?;
        let mut set = Self::none();
        for item in items {
            let name = item.as_str().ok_or(
                "entries are class names (loopback, private, cgnat, link_local, cloud, other)",
            )?;
            let i = Self::VOCABULARY.iter().position(|n| *n == name).ok_or(
                "entries are class names (loopback, private, cgnat, link_local, cloud, other)",
            )?;
            if set.0 & (1 << i) != 0 {
                return Err("entries must be distinct");
            }
            set.0 |= 1 << i;
        }
        Ok(set)
    }
}

/// Lifecycle stages in which an AI System is in production.
pub const PRODUCTION_STAGES: [&str; 3] = ["active", "deprecated", "retired"];

/// The lifetime ceiling of a workload token, whatever the policy says.
pub const TOKEN_LIFETIME_CEILING_S: u32 = 3600;

/// The personal-key ceiling when no tenant default sets one.
pub const DEFAULT_MAX_USER_KEY_TTL_DAYS: u32 = 90;

/// The key-lifetime ceiling of a lowered production floor (a gate exception
/// or the tenant's "network-bound keys accepted in production" setting).
pub const PRODUCTION_BOUND_KEY_TTL_DAYS: u32 = 90;

/// The narrowest a bound key's networks must be under a lowered production
/// floor when the tenant states no narrower lengths: an IPv4 range of at
/// least this prefix length...
pub const BOUND_KEY_MIN_IPV4_PREFIX: u8 = 28;
/// ...and an IPv6 range of at least this one.
pub const BOUND_KEY_MIN_IPV6_PREFIX: u8 = 64;

/// `audit` lets a call below the policy through and records it; `enforce`
/// refuses it. `audit` < `enforce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    Audit,
    Enforce,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "audit" => Some(Mode::Audit),
            "enforce" => Some(Mode::Enforce),
            _ => None,
        }
    }
}

/// A complete identity policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPolicy {
    pub mode: Mode,
    pub min_assurance: CredentialAssurance,
    pub allow_user_keys: bool,
    /// `None`: any issuer. Otherwise the identity providers whose workload
    /// credentials count (sorted; may be empty after an intersection, which
    /// accepts no workload credential).
    pub allowed_issuers: Option<Vec<String>>,
    pub max_token_lifetime_s: u32,
    /// `None`: no ceiling.
    pub max_key_ttl_days: Option<u32>,
    /// Workload credentials are included in the network findings (a
    /// credential on a new network, on two at once, used by a new client),
    /// which the control plane raises; key credentials always are. `true`
    /// is the stricter value. Carried and validated here, never read by an
    /// enforcement path.
    pub network_findings_include_workload: bool,
    /// The network classes API keys of the group may not be used from
    /// (plain and bound keys; no other credential kind). Combined by union.
    pub key_refused_network_classes: RefusedClasses,
}

/// Why a stored policy is not one: the first member that fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPolicy {
    pub field: String,
    pub problem: &'static str,
}

impl IdentityPolicy {
    /// The policy of a call nothing else governs: audit, at level `key`.
    pub fn development_default() -> Self {
        Self {
            mode: Mode::Audit,
            min_assurance: CredentialAssurance::Key,
            allow_user_keys: true,
            allowed_issuers: None,
            max_token_lifetime_s: TOKEN_LIFETIME_CEILING_S,
            max_key_ttl_days: None,
            network_findings_include_workload: false,
            key_refused_network_classes: RefusedClasses::none(),
        }
    }

    /// What a stored value that is not a valid policy contributes: the
    /// strictest policy there is.
    pub fn strictest() -> Self {
        Self {
            mode: Mode::Enforce,
            min_assurance: CredentialAssurance::WorkloadPop,
            allow_user_keys: false,
            allowed_issuers: Some(Vec::new()),
            max_token_lifetime_s: 60,
            max_key_ttl_days: Some(1),
            network_findings_include_workload: true,
            key_refused_network_classes: RefusedClasses::all(),
        }
    }

    /// The writer's rules: exactly the eight members, each of its type and in
    /// its range.
    pub fn validate(value: &Value) -> Result<Self, InvalidPolicy> {
        let object = value.as_object().ok_or(InvalidPolicy {
            field: String::new(),
            problem: "a policy is a JSON object",
        })?;
        Self::from_members(object, &POLICY_FIELDS)
    }

    /// A stored value, read the way an enforcement path must: a value that
    /// is not a valid policy is the strictest one, and the error is logged.
    pub fn from_stored(value: &Value, owner: &str) -> Self {
        match Self::validate(value) {
            Ok(policy) => policy,
            Err(invalid) => {
                tracing::error!(
                    owner,
                    field = %invalid.field,
                    problem = invalid.problem,
                    "stored identity policy is invalid; read as the strictest policy"
                );
                Self::strictest()
            }
        }
    }

    fn from_members(object: &Map<String, Value>, allowed: &[&str]) -> Result<Self, InvalidPolicy> {
        let invalid = |field: &str, problem| InvalidPolicy {
            field: field.to_string(),
            problem,
        };
        if let Some(extra) = object.keys().find(|k| !allowed.contains(&k.as_str())) {
            return Err(invalid(extra, "not a member of an identity policy"));
        }
        let member = |field: &str| object.get(field).ok_or_else(|| invalid(field, "missing"));

        let mode = member("mode")?
            .as_str()
            .and_then(Mode::parse)
            .ok_or_else(|| invalid("mode", "must be audit or enforce"))?;
        let min_assurance = member("min_assurance")?
            .as_str()
            .and_then(CredentialAssurance::parse)
            .ok_or_else(|| invalid("min_assurance", "must be a credential level"))?;
        let allow_user_keys = member("allow_user_keys")?
            .as_bool()
            .ok_or_else(|| invalid("allow_user_keys", "must be a JSON boolean"))?;
        let allowed_issuers = match member("allowed_issuers")? {
            Value::Null => None,
            Value::Array(items) => {
                let mut issuers = Vec::with_capacity(items.len());
                for item in items {
                    let id = item
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| invalid("allowed_issuers", "entries are IdP ids"))?;
                    if issuers.iter().any(|seen: &String| seen == id) {
                        return Err(invalid("allowed_issuers", "entries must be distinct"));
                    }
                    issuers.push(id.to_string());
                }
                if issuers.is_empty() || issuers.len() > 50 {
                    return Err(invalid("allowed_issuers", "1 to 50 IdP ids, or null"));
                }
                issuers.sort();
                Some(issuers)
            }
            _ => return Err(invalid("allowed_issuers", "an array of IdP ids, or null")),
        };
        let max_token_lifetime_s = member("max_token_lifetime_s")?
            .as_u64()
            .filter(|n| (60..=u64::from(TOKEN_LIFETIME_CEILING_S)).contains(n))
            .ok_or_else(|| invalid("max_token_lifetime_s", "an integer from 60 to 3600"))?
            as u32;
        let max_key_ttl_days = match member("max_key_ttl_days")? {
            Value::Null => None,
            value => Some(
                value
                    .as_u64()
                    .filter(|n| (1..=3650).contains(n))
                    .ok_or_else(|| {
                        invalid("max_key_ttl_days", "an integer from 1 to 3650, or null")
                    })? as u32,
            ),
        };
        let network_findings_include_workload = member("network_findings_include_workload")?
            .as_bool()
            .ok_or_else(|| {
                invalid(
                    "network_findings_include_workload",
                    "must be a JSON boolean",
                )
            })?;
        let key_refused_network_classes =
            RefusedClasses::parse(member("key_refused_network_classes")?)
                .map_err(|problem| invalid("key_refused_network_classes", problem))?;
        Ok(Self {
            mode,
            min_assurance,
            allow_user_keys,
            allowed_issuers,
            max_token_lifetime_s,
            max_key_ttl_days,
            network_findings_include_workload,
            key_refused_network_classes,
        })
    }

    /// The stored JSON form.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "mode": self.mode.as_str(),
            "min_assurance": self.min_assurance.as_str(),
            "allow_user_keys": self.allow_user_keys,
            "allowed_issuers": self.allowed_issuers,
            "max_token_lifetime_s": self.max_token_lifetime_s,
            "max_key_ttl_days": self.max_key_ttl_days,
            "network_findings_include_workload": self.network_findings_include_workload,
            "key_refused_network_classes": self.key_refused_network_classes.names(),
        })
    }

    /// Field by field, the stricter of the two.
    pub fn stricter(&self, other: &Self) -> Self {
        Self {
            mode: self.mode.max(other.mode),
            min_assurance: self.min_assurance.max(other.min_assurance),
            allow_user_keys: self.allow_user_keys && other.allow_user_keys,
            allowed_issuers: match (&self.allowed_issuers, &other.allowed_issuers) {
                (None, None) => None,
                (Some(a), None) | (None, Some(a)) => Some(a.clone()),
                (Some(a), Some(b)) => Some(intersect(a, b)),
            },
            max_token_lifetime_s: self.max_token_lifetime_s.min(other.max_token_lifetime_s),
            max_key_ttl_days: min_ceiling(self.max_key_ttl_days, other.max_key_ttl_days),
            network_findings_include_workload: self.network_findings_include_workload
                || other.network_findings_include_workload,
            key_refused_network_classes: self
                .key_refused_network_classes
                .union(other.key_refused_network_classes),
        }
    }
}

/// The tenant default: a policy, and the personal-key ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityPolicyDefault {
    pub policy: IdentityPolicy,
    pub max_user_key_ttl_days: u32,
}

impl IdentityPolicyDefault {
    /// The writer's rules for the tenant default.
    pub fn validate(value: &Value) -> Result<Self, InvalidPolicy> {
        let object = value.as_object().ok_or(InvalidPolicy {
            field: String::new(),
            problem: "a tenant default is a JSON object",
        })?;
        let mut allowed = POLICY_FIELDS.to_vec();
        allowed.push("max_user_key_ttl_days");
        let policy = IdentityPolicy::from_members(object, &allowed)?;
        let max_user_key_ttl_days = object
            .get("max_user_key_ttl_days")
            .and_then(Value::as_u64)
            .filter(|n| (1..=3650).contains(n))
            .ok_or(InvalidPolicy {
                field: "max_user_key_ttl_days".into(),
                problem: "an integer from 1 to 3650",
            })? as u32;
        Ok(Self {
            policy,
            max_user_key_ttl_days,
        })
    }

    /// A stored tenant default, read fail closed (as [`IdentityPolicy::from_stored`]).
    pub fn from_stored(value: &Value, tenant_id: &str) -> Self {
        match Self::validate(value) {
            Ok(default) => default,
            Err(invalid) => {
                tracing::error!(
                    tenant_id,
                    field = %invalid.field,
                    problem = invalid.problem,
                    "stored tenant identity default is invalid; read as the strictest policy"
                );
                Self {
                    policy: IdentityPolicy::strictest(),
                    max_user_key_ttl_days: 1,
                }
            }
        }
    }
}

/// One group of the acting group's ancestor chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainNode {
    pub id: String,
    pub is_ai_system: bool,
    pub lifecycle_stage: Option<String>,
    pub risk_tier: Option<String>,
    /// The group's compliance profile framework blocks (an AI System with a
    /// profile): read with `risk_tier` for the high-risk decision (Korea's
    /// classification lives there).
    pub frameworks: Option<Value>,
    pub identity_policy: Option<IdentityPolicy>,
    /// An unexpired, unrevoked exception to the workload-identity gate
    /// requirement (expiry judged by whoever builds the node:
    /// [`GroupIdentity::chain_at`]).
    pub gate_exception: bool,
    /// The run continuity the group stores (`resource_groups.run_continuity`),
    /// as stored; read for AI Systems only (`run_continuity`).
    pub run_continuity: Option<String>,
    /// Whether the AI System's governed calls must present a skill
    /// activation handle (`resource_groups.skill_activation`: `optional` or
    /// `required`), as stored; read for AI Systems only (`skill_activation`).
    pub skill_activation: Option<String>,
    /// The sliding lifetime of the system's skill activations, in seconds
    /// (`resource_groups.skill_activation_ttl_secs`).
    pub skill_activation_ttl_secs: Option<i32>,
}

impl ChainNode {
    fn in_production(&self) -> bool {
        self.is_ai_system
            && self
                .lifecycle_stage
                .as_deref()
                .is_some_and(|stage| PRODUCTION_STAGES.contains(&stage))
    }

    fn high_risk(&self) -> bool {
        is_high_risk_tier(self.risk_tier.as_deref(), self.frameworks.as_ref())
    }
}

/// What a call's effective policy is resolved from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolverInput {
    pub tenant_default: Option<IdentityPolicyDefault>,
    /// Root first, the acting group last. Empty: no group governs the call.
    pub chain: Vec<ChainNode>,
    /// The AI System the call is attributed to: the acting group or one of
    /// its ancestors.
    pub attributed_ai_system_id: Option<String>,
    /// The tenant's "network-bound keys accepted in production" setting is
    /// on: it lowers every production floor as a gate exception does.
    pub network_bound_keys_in_production: bool,
}

/// Where a winning value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Default,
    TenantDefault,
    Explicit,
    Lifecycle,
    RiskFloor,
    Intersection,
    /// Two or more contributions refuse network classes: their union.
    Union,
}

impl SourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SourceKind::Default => "default",
            SourceKind::TenantDefault => "tenant_default",
            SourceKind::Explicit => "explicit",
            SourceKind::Lifecycle => "lifecycle",
            SourceKind::RiskFloor => "risk_floor",
            SourceKind::Intersection => "intersection",
            SourceKind::Union => "union",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySource {
    pub kind: SourceKind,
    pub group_id: Option<String>,
    pub stage: Option<String>,
    pub risk_tier: Option<String>,
    pub lowered_by_exception: bool,
    pub lowered_by_tenant_setting: bool,
}

impl PolicySource {
    fn of(kind: SourceKind) -> Self {
        Self {
            kind,
            group_id: None,
            stage: None,
            risk_tier: None,
            lowered_by_exception: false,
            lowered_by_tenant_setting: false,
        }
    }

    /// The JSON form: members that do not apply are absent.
    pub fn to_json(&self) -> Value {
        let mut object = Map::new();
        object.insert("kind".into(), Value::from(self.kind.as_str()));
        if let Some(id) = &self.group_id {
            object.insert("group_id".into(), Value::from(id.as_str()));
        }
        if let Some(stage) = &self.stage {
            object.insert("stage".into(), Value::from(stage.as_str()));
        }
        if let Some(tier) = &self.risk_tier {
            object.insert("risk_tier".into(), Value::from(tier.as_str()));
        }
        if self.lowered_by_exception {
            object.insert("lowered_by_exception".into(), Value::Bool(true));
        }
        if self.lowered_by_tenant_setting {
            object.insert("lowered_by_tenant_setting".into(), Value::Bool(true));
        }
        Value::Object(object)
    }

    /// Whether this source is a lowered production floor.
    pub fn lowered(&self) -> bool {
        self.lowered_by_exception || self.lowered_by_tenant_setting
    }
}

/// The source of each policy member, in [`POLICY_FIELDS`] order.
pub type PolicySources = [PolicySource; 8];

/// A call's resolved policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePolicy {
    /// What the call is judged by.
    pub effective: IdentityPolicy,
    /// Where each member's value came from.
    pub sources: PolicySources,
    /// The policy without the acting group's own explicit policy: what a
    /// write of that policy may not relax.
    pub inherited_floor: IdentityPolicy,
    /// The members in which the acting group's own policy is looser than
    /// the inherited floor.
    pub put_refused_fields: Vec<&'static str>,
    /// The personal-key ceiling.
    pub max_user_key_ttl_days: u32,
}

/// One contribution: the members it sets (`None`: not set) and its source.
/// For the two nullable members, `Some(None)` sets null.
#[derive(Debug, Clone)]
struct Contribution {
    source: PolicySource,
    mode: Option<Mode>,
    min_assurance: Option<CredentialAssurance>,
    allow_user_keys: Option<bool>,
    allowed_issuers: Option<Option<Vec<String>>>,
    max_token_lifetime_s: Option<u32>,
    max_key_ttl_days: Option<Option<u32>>,
    network_findings_include_workload: Option<bool>,
    key_refused_network_classes: Option<RefusedClasses>,
}

impl Contribution {
    fn whole(policy: &IdentityPolicy, source: PolicySource) -> Self {
        Self {
            source,
            mode: Some(policy.mode),
            min_assurance: Some(policy.min_assurance),
            allow_user_keys: Some(policy.allow_user_keys),
            allowed_issuers: Some(policy.allowed_issuers.clone()),
            max_token_lifetime_s: Some(policy.max_token_lifetime_s),
            max_key_ttl_days: Some(policy.max_key_ttl_days),
            network_findings_include_workload: Some(policy.network_findings_include_workload),
            key_refused_network_classes: Some(policy.key_refused_network_classes),
        }
    }

    fn partial(source: PolicySource) -> Self {
        Self {
            source,
            mode: None,
            min_assurance: None,
            allow_user_keys: None,
            allowed_issuers: None,
            max_token_lifetime_s: None,
            max_key_ttl_days: None,
            network_findings_include_workload: None,
            key_refused_network_classes: None,
        }
    }
}

/// The contributions of an input, in resolution order. A production
/// lifecycle floor is lowered to `bound_key` with a 90-day key ceiling by a
/// gate exception on its node or by the tenant setting, never when any node
/// of the chain is high risk.
fn contributions(
    tenant_default: Option<&IdentityPolicyDefault>,
    chain: &[ChainNode],
    tenant_setting: bool,
) -> Vec<Contribution> {
    let mut out = vec![Contribution::whole(
        &IdentityPolicy::development_default(),
        PolicySource::of(SourceKind::Default),
    )];
    if let Some(default) = tenant_default {
        out.push(Contribution::whole(
            &default.policy,
            PolicySource::of(SourceKind::TenantDefault),
        ));
    }
    let any_high_risk = chain.iter().any(ChainNode::high_risk);
    for node in chain {
        if let Some(policy) = &node.identity_policy {
            let mut source = PolicySource::of(SourceKind::Explicit);
            source.group_id = Some(node.id.clone());
            out.push(Contribution::whole(policy, source));
        }
        if node.in_production() {
            let mut source = PolicySource::of(SourceKind::Lifecycle);
            source.group_id = Some(node.id.clone());
            source.stage = node.lifecycle_stage.clone();
            source.lowered_by_exception = node.gate_exception && !any_high_risk;
            source.lowered_by_tenant_setting = tenant_setting && !any_high_risk;
            let lowered = source.lowered();
            let mut c = Contribution::partial(source);
            c.mode = Some(Mode::Enforce);
            c.allow_user_keys = Some(false);
            if lowered {
                c.min_assurance = Some(CredentialAssurance::BoundKey);
                c.max_key_ttl_days = Some(Some(PRODUCTION_BOUND_KEY_TTL_DAYS));
            } else {
                c.min_assurance = Some(CredentialAssurance::Workload);
            }
            out.push(c);
        }
        if node.high_risk() {
            let mut c = Contribution::partial(risk_source(node));
            c.mode = Some(Mode::Enforce);
            c.allow_user_keys = Some(false);
            out.push(c);
        }
    }
    if let Some(first_high) = chain.iter().find(|n| n.high_risk())
        && chain.iter().any(ChainNode::in_production)
    {
        let mut c = Contribution::partial(risk_source(first_high));
        c.min_assurance = Some(CredentialAssurance::WorkloadPop);
        out.push(c);
    }
    out
}

fn risk_source(node: &ChainNode) -> PolicySource {
    let mut source = PolicySource::of(SourceKind::RiskFloor);
    source.group_id = Some(node.id.clone());
    // What made the group high risk: its EU AI Act tier, or another
    // framework's classification (Korea's `high_impact`).
    source.risk_tier =
        high_risk_classification(node.risk_tier.as_deref(), node.frameworks.as_ref())
            .map(str::to_string);
    source
}

/// The strictest value of one member over the contributions that set it,
/// and the first contribution that holds it. `stricter(a, b)`: is `a`
/// stricter than `b`.
fn winner<T: Clone + PartialEq>(
    contributions: &[Contribution],
    get: impl Fn(&Contribution) -> Option<T>,
    stricter: impl Fn(&T, &T) -> bool,
) -> (T, PolicySource) {
    let mut best: Option<(T, PolicySource)> = None;
    for c in contributions {
        if let Some(value) = get(c) {
            let replace = match &best {
                None => true,
                Some((current, _)) => stricter(&value, current),
            };
            if replace {
                best = Some((value, c.source.clone()));
            }
        }
    }
    // The development default sets every member, so there is always one.
    best.unwrap_or_else(|| unreachable!("the development default sets every member"))
}

fn combine(contributions: &[Contribution]) -> (IdentityPolicy, PolicySources) {
    let (mode, mode_src) = winner(contributions, |c| c.mode, |a, b| a > b);
    let (min_assurance, min_src) = winner(contributions, |c| c.min_assurance, |a, b| a > b);
    let (allow_user_keys, users_src) = winner(contributions, |c| c.allow_user_keys, |a, b| !a & b);
    let (max_token_lifetime_s, lifetime_src) =
        winner(contributions, |c| c.max_token_lifetime_s, |a, b| a < b);
    let (max_key_ttl_days, ttl_src) = winner(
        contributions,
        |c| c.max_key_ttl_days,
        |a, b| match (a, b) {
            (Some(a), Some(b)) => a < b,
            (Some(_), None) => true,
            (None, _) => false,
        },
    );

    let (network_findings_include_workload, workload_findings_src) = winner(
        contributions,
        |c| c.network_findings_include_workload,
        |a, b| *a && !*b,
    );

    // Refused network classes: the union of every contribution's. The
    // source is the one contribution that refuses any, or the union of two
    // or more; when none refuses any, the first that carries the member.
    let carried: Vec<(RefusedClasses, &PolicySource)> = contributions
        .iter()
        .filter_map(|c| c.key_refused_network_classes.map(|set| (set, &c.source)))
        .collect();
    let refusing: Vec<&(RefusedClasses, &PolicySource)> =
        carried.iter().filter(|(set, _)| !set.is_empty()).collect();
    let (key_refused_network_classes, refused_classes_src) = match refusing.as_slice() {
        [] => (
            RefusedClasses::none(),
            carried.first().map_or_else(
                || PolicySource::of(SourceKind::Default),
                |(_, s)| (*s).clone(),
            ),
        ),
        [(set, source)] => (*set, (*source).clone()),
        many => (
            many.iter()
                .fold(RefusedClasses::none(), |acc, (set, _)| acc.union(*set)),
            PolicySource::of(SourceKind::Union),
        ),
    };

    // Issuers: the intersection of every list.
    let lists: Vec<(&Vec<String>, &PolicySource)> = contributions
        .iter()
        .filter_map(|c| match &c.allowed_issuers {
            Some(Some(list)) => Some((list, &c.source)),
            _ => None,
        })
        .collect();
    let (allowed_issuers, issuers_src) = match lists.as_slice() {
        [] => {
            let first_null = contributions
                .iter()
                .find(|c| matches!(c.allowed_issuers, Some(None)))
                .map(|c| c.source.clone())
                .unwrap_or_else(|| PolicySource::of(SourceKind::Default));
            (None, first_null)
        }
        [(list, source)] => {
            let mut list = (*list).clone();
            list.sort();
            (Some(list), (*source).clone())
        }
        [(first, _), rest @ ..] => {
            let mut acc = (*first).clone();
            for (list, _) in rest {
                acc = intersect(&acc, list);
            }
            (Some(acc), PolicySource::of(SourceKind::Intersection))
        }
    };

    (
        IdentityPolicy {
            mode,
            min_assurance,
            allow_user_keys,
            allowed_issuers,
            max_token_lifetime_s,
            max_key_ttl_days,
            network_findings_include_workload,
            key_refused_network_classes,
        },
        [
            mode_src,
            min_src,
            users_src,
            issuers_src,
            lifetime_src,
            ttl_src,
            workload_findings_src,
            refused_classes_src,
        ],
    )
}

fn intersect(a: &[String], b: &[String]) -> Vec<String> {
    let mut out: Vec<String> = a.iter().filter(|x| b.contains(x)).cloned().collect();
    out.sort();
    out.dedup();
    out
}

fn min_ceiling(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

/// The members in which `own` is looser than `floor`, in member order.
fn looser_fields(own: &IdentityPolicy, floor: &IdentityPolicy) -> Vec<&'static str> {
    let mut out = Vec::new();
    if own.mode < floor.mode {
        out.push("mode");
    }
    if own.min_assurance < floor.min_assurance {
        out.push("min_assurance");
    }
    if own.allow_user_keys && !floor.allow_user_keys {
        out.push("allow_user_keys");
    }
    if let Some(floor_list) = &floor.allowed_issuers {
        let within = own
            .allowed_issuers
            .as_ref()
            .is_some_and(|list| list.iter().all(|id| floor_list.contains(id)));
        if !within {
            out.push("allowed_issuers");
        }
    }
    if own.max_token_lifetime_s > floor.max_token_lifetime_s {
        out.push("max_token_lifetime_s");
    }
    if let Some(floor_ttl) = floor.max_key_ttl_days
        && own.max_key_ttl_days.is_none_or(|ttl| ttl > floor_ttl)
    {
        out.push("max_key_ttl_days");
    }
    if floor.network_findings_include_workload && !own.network_findings_include_workload {
        out.push("network_findings_include_workload");
    }
    if !own
        .key_refused_network_classes
        .covers(floor.key_refused_network_classes)
    {
        out.push("key_refused_network_classes");
    }
    out
}

/// The effective policy of a call (the one algorithm both planes run).
pub fn resolve(input: &ResolverInput) -> EffectivePolicy {
    let tenant_default = input.tenant_default.as_ref();
    let setting = input.network_bound_keys_in_production;
    let (mut effective, sources) = combine(&contributions(tenant_default, &input.chain, setting));

    // A call attributed to an ancestor AI System is judged by the stricter
    // of the acting chain and the chain cut at that system.
    if let Some(attributed) = &input.attributed_ai_system_id
        && let Some(at) = input.chain.iter().position(|n| &n.id == attributed)
    {
        let (cut, _) = combine(&contributions(tenant_default, &input.chain[..=at], setting));
        effective = effective.stricter(&cut);
    }

    let mut without_own = input.chain.clone();
    let own = without_own
        .last_mut()
        .and_then(|acting| acting.identity_policy.take());
    let (inherited_floor, _) = combine(&contributions(tenant_default, &without_own, setting));
    let put_refused_fields = own
        .map(|own| looser_fields(&own, &inherited_floor))
        .unwrap_or_default();

    EffectivePolicy {
        effective,
        sources,
        inherited_floor,
        put_refused_fields,
        max_user_key_ttl_days: tenant_default
            .map_or(DEFAULT_MAX_USER_KEY_TTL_DAYS, |d| d.max_user_key_ttl_days),
    }
}

// ---------------------------------------------------------------------------
// The judge
// ---------------------------------------------------------------------------

/// What the judge decided about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The credential meets the policy.
    Met,
    /// Below the policy, in audit mode: served, and recorded so.
    BelowPolicy,
    /// Below the policy, in enforce mode: refused.
    Refused,
    /// Outside the ladder: a person's session, the platform's credential.
    Exempt,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Outcome::Met => "met",
            Outcome::BelowPolicy => "below_policy",
            Outcome::Refused => "refused",
            Outcome::Exempt => "exempt",
        }
    }
}

/// Why a credential falls below a policy, in order of precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    BelowMinimum,
    TokenLifetimeExceedsPolicy,
    IssuerNotAllowed,
    UserKeyNotAllowed,
}

impl Reason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::BelowMinimum => "below_minimum",
            Reason::TokenLifetimeExceedsPolicy => "token_lifetime_exceeds_policy",
            Reason::IssuerNotAllowed => "issuer_not_allowed",
            Reason::UserKeyNotAllowed => "user_key_not_allowed",
        }
    }
}

/// The judge's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityVerdict {
    pub outcome: Outcome,
    /// The first reason in precedence order; `None` when met or exempt.
    pub reason: Option<Reason>,
    /// The policy's minimum level.
    pub required: CredentialAssurance,
    /// The policy's refused network classes refuse (enforce mode) or would
    /// refuse (audit mode) this API key's call; `None` when they decide
    /// nothing for it.
    pub network: Option<crate::services::KeyNetworkVerdict>,
}

/// The facts the judge reads about a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgedCredential<'a> {
    pub kind: CredentialKind,
    pub assurance: Option<CredentialAssurance>,
    pub is_user_key: bool,
    pub idp_server_id: Option<&'a str>,
    pub token_lifetime_s: Option<i64>,
}

impl<'a> JudgedCredential<'a> {
    pub fn of(auth: &'a AuthContext) -> Self {
        Self {
            kind: auth.credential_kind,
            assurance: auth.credential_assurance,
            is_user_key: auth.is_personal_key(),
            idp_server_id: auth.credential_detail.idp_server_id.as_deref(),
            token_lifetime_s: auth.credential_detail.token_lifetime_s,
        }
    }
}

/// A credential against a policy. Pure.
pub fn judge_credential(
    credential: &JudgedCredential<'_>,
    policy: &IdentityPolicy,
) -> IdentityVerdict {
    let required = policy.min_assurance;
    if credential.kind.is_exempt() {
        return IdentityVerdict {
            outcome: Outcome::Exempt,
            reason: None,
            required,
            network: None,
        };
    }
    let mut reasons = Vec::new();
    if credential.assurance.is_none_or(|level| level < required) {
        reasons.push(Reason::BelowMinimum);
    }
    // A certificate's lifetime counts its backdated `notBefore` (SPIRE: 10 s),
    // which the certificate verifier admits on top of the ceiling: so does the
    // policy's lifetime, or a 1 h X.509-SVID would meet no policy at all.
    let backdating = if credential.kind == CredentialKind::X509Svid {
        crate::mtls::svid::BACKDATING_SECS
    } else {
        0
    };
    if credential
        .token_lifetime_s
        .is_some_and(|lifetime| lifetime > i64::from(policy.max_token_lifetime_s) + backdating)
    {
        reasons.push(Reason::TokenLifetimeExceedsPolicy);
    }
    if let Some(allowed) = &policy.allowed_issuers
        && credential.kind.is_workload()
        && !credential
            .idp_server_id
            .is_some_and(|idp| allowed.iter().any(|a| a == idp))
    {
        reasons.push(Reason::IssuerNotAllowed);
    }
    if credential.is_user_key && !policy.allow_user_keys {
        reasons.push(Reason::UserKeyNotAllowed);
    }
    match reasons.into_iter().min() {
        None => IdentityVerdict {
            outcome: Outcome::Met,
            reason: None,
            required,
            network: None,
        },
        Some(reason) => IdentityVerdict {
            outcome: match policy.mode {
                Mode::Enforce => Outcome::Refused,
                Mode::Audit => Outcome::BelowPolicy,
            },
            reason: Some(reason),
            required,
            network: None,
        },
    }
}

/// An authenticated caller against a policy. Pure: reads the credential
/// facts authentication stated on the context.
pub fn judge(auth: &AuthContext, policy: &IdentityPolicy) -> IdentityVerdict {
    judge_credential(&JudgedCredential::of(auth), policy)
}

// ---------------------------------------------------------------------------
// The policy store
// ---------------------------------------------------------------------------

/// The identity facts of a group's chain, as the group cache keeps them:
/// every group from the root to the group itself, each with its name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupIdentity {
    /// Root first, the group itself last. `gate_exception` is never set
    /// here: whether an exception is in force depends on the time
    /// ([`Self::chain_at`]).
    pub chain: Vec<ChainNode>,
    /// Each node's display name, in [`Self::chain`] order.
    pub names: Vec<String>,
    /// When each node's active gate exception expires (epoch seconds), in
    /// [`Self::chain`] order; `None`: none in force when loaded.
    pub exceptions_until: Vec<Option<i64>>,
}

impl GroupIdentity {
    /// The chain as it stands at `now` (epoch seconds): an exception counts
    /// until its expiry, on the process clock, whether or not a change
    /// notification has arrived since.
    pub fn chain_at(&self, now: i64) -> Vec<ChainNode> {
        self.chain
            .iter()
            .enumerate()
            .map(|(i, node)| ChainNode {
                gate_exception: self
                    .exceptions_until
                    .get(i)
                    .copied()
                    .flatten()
                    .is_some_and(|until| until > now),
                ..node.clone()
            })
            .collect()
    }

    /// The position of the AI System a call of this group is attributed to:
    /// the group itself or its nearest ancestor that is one.
    pub fn ai_system(&self) -> Option<usize> {
        self.chain.iter().rposition(|node| node.is_ai_system)
    }
}

/// Read the identity facts of a chain. `self_first` is the group and its
/// ancestors, the group first (the order the group cache walks them in).
/// A group of the chain that is not found fails the read: a chain cut short
/// would lose a floor.
pub async fn load_group_identity(
    db: &sqlx::PgPool,
    tenant_id: &str,
    self_first: &[String],
) -> Result<GroupIdentity, sqlx::Error> {
    type Row = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Value>,
        Option<Value>,
        String,
        Option<i64>,
        String,
        String,
        i32,
    );
    // The latest expiry of the node's exceptions to the workload-identity
    // requirement that are unrevoked and unexpired now (at most one is, the
    // control plane holds that).
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT rg.id, rg.group_type::text, rg.lifecycle_stage, rg.eu_ai_act_risk_tier, \
                (SELECT p.frameworks FROM ai_system_compliance_profiles p \
                  WHERE p.tenant_id = rg.tenant_id AND p.ai_system_id = rg.id), \
                rg.identity_policy, COALESCE(NULLIF(rg.display_name, ''), rg.name), \
                (SELECT CAST(EXTRACT(EPOCH FROM MAX(e.expires_at)) AS BIGINT) \
                   FROM ai_system_gate_exceptions e \
                  WHERE e.tenant_id = rg.tenant_id AND e.ai_system_id = rg.id \
                    AND e.requirement = 'workload_identity_enforced' \
                    AND e.revoked_at IS NULL AND e.expires_at > now()), \
                rg.run_continuity, rg.skill_activation, rg.skill_activation_ttl_secs \
           FROM resource_groups rg WHERE rg.tenant_id = $1 AND rg.id = ANY($2)",
    )
    .bind(tenant_id)
    .bind(self_first)
    .fetch_all(db)
    .await?;
    let mut identity = GroupIdentity::default();
    for id in self_first.iter().rev() {
        let (
            _,
            group_type,
            stage,
            tier,
            frameworks,
            policy,
            name,
            exception_until,
            continuity,
            activation,
            activation_ttl,
        ) = rows
            .iter()
            .find(|row| &row.0 == id)
            .ok_or(sqlx::Error::RowNotFound)?;
        identity.chain.push(ChainNode {
            id: id.clone(),
            // The enum stores member names (`AI_SYSTEM`); the API speaks
            // values (`ai_system`).
            is_ai_system: group_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("ai_system")),
            lifecycle_stage: stage.as_deref().map(str::to_ascii_lowercase),
            risk_tier: tier.as_deref().map(str::to_ascii_lowercase),
            frameworks: frameworks.clone().filter(|v| !v.is_null()),
            identity_policy: policy
                .as_ref()
                .filter(|v| !v.is_null())
                .map(|v| IdentityPolicy::from_stored(v, id)),
            gate_exception: false,
            run_continuity: Some(continuity.clone()),
            skill_activation: Some(activation.clone()),
            skill_activation_ttl_secs: Some(*activation_ttl),
        });
        identity.names.push(name.clone());
        identity.exceptions_until.push(*exception_until);
    }
    Ok(identity)
}

/// The policy a call is judged by, and the groups the refusal names.
#[derive(Debug, Clone)]
pub struct CallPolicy {
    pub resolved: EffectivePolicy,
    /// The narrowest a bound key's networks must be under a lowered
    /// production floor: the tenant setting's lengths, else the defaults.
    pub min_prefix: MinPrefix,
    /// The acting group (the caller's bound group) and its name.
    pub group: Option<(String, String)>,
    /// The AI System the call is attributed to, and its name.
    pub ai_system: Option<(String, String)>,
}

impl CallPolicy {
    /// The policy of `identity` (the acting group's chain, possibly empty)
    /// under the tenant's default and its network-bound keys setting, at
    /// `now` (epoch seconds).
    pub fn of(
        tenant_default: Option<IdentityPolicyDefault>,
        setting: Option<NetworkBoundSetting>,
        identity: &GroupIdentity,
        now: i64,
    ) -> Self {
        let named = |i: usize| (identity.chain[i].id.clone(), identity.names[i].clone());
        let ai_system = identity.ai_system().map(named);
        let group = identity.chain.len().checked_sub(1).map(named);
        let resolved = resolve(&ResolverInput {
            tenant_default,
            chain: identity.chain_at(now),
            attributed_ai_system_id: ai_system.as_ref().map(|(id, _)| id.clone()),
            network_bound_keys_in_production: setting.is_some(),
        });
        Self {
            resolved,
            min_prefix: setting.map_or_else(MinPrefix::default, |s| s.min_prefix),
            group,
            ai_system,
        }
    }

    /// Whether the effective minimum level comes from a lowered production
    /// floor (a gate exception, or the tenant setting).
    pub fn lowered(&self) -> bool {
        self.resolved.sources[1].lowered()
    }

    /// Who a refusal under this policy names: the AI System, else the
    /// acting group, else the tenant.
    pub fn subject(&self) -> String {
        subject(
            self.ai_system.as_ref().map(|(_, name)| name.as_str()),
            self.group.as_ref().map(|(_, name)| name.as_str()),
        )
    }
}

/// Who refused: the AI System, else the acting group, else the tenant.
fn subject(ai_system_name: Option<&str>, group_name: Option<&str>) -> String {
    match (ai_system_name, group_name) {
        (Some(name), _) => format!("AI System '{name}'"),
        (None, Some(name)) => format!("Resource group '{name}'"),
        (None, None) => "This tenant's identity policy".to_string(),
    }
}

/// The effective policy of an authenticated call: the caller's bound group's
/// chain (a group-scoped key's group, a workload agent's group) under the
/// tenant default. A caller no group governs (a person's session, the
/// platform service key, an anonymous caller) is judged by the tenant
/// default, else the development default. A store that cannot be read is an
/// error: the call is refused, never judged by a floor read as open.
pub async fn policy_for_call(
    state: &crate::services::AppState,
    auth: &AuthContext,
) -> Result<CallPolicy, AuthError> {
    let unavailable = |what: &str| {
        AuthError::Unavailable(format!(
            "the identity policy of this call could not be read ({what})"
        ))
    };
    let group_unreadable = |e: &sqlx::Error, tenant_id: &str, group_id: &str| {
        tracing::error!(error = %e, tenant_id, group_id, "group identity policy unreadable; refusing");
        unavailable("the caller's resource group")
    };
    // The group governs the credential, and its tenant's default with it:
    // a key that a listed tenant accepts is still judged by its own group.
    let (policy_tenant, identity) = match auth.bound_group_id() {
        None => (auth.tenant_id.clone(), GroupIdentity::default()),
        Some(group_id) => {
            let in_request = state
                .group_cache
                .try_get_effective_group(&auth.tenant_id, group_id)
                .await
                .map_err(|e| group_unreadable(&e, &auth.tenant_id, group_id))?;
            match in_request {
                Some(group) => (auth.tenant_id.clone(), group.identity.clone()),
                None => {
                    let owner: Option<String> = sqlx::query_scalar(
                        "SELECT tenant_id FROM resource_groups WHERE id = $1 AND is_active = true",
                    )
                    .bind(group_id)
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|e| group_unreadable(&e, &auth.tenant_id, group_id))?;
                    let Some(owner) = owner.filter(|owner| owner != &auth.tenant_id) else {
                        return Err(unavailable("the caller's resource group"));
                    };
                    let group = state
                        .group_cache
                        .try_get_effective_group(&owner, group_id)
                        .await
                        .map_err(|e| group_unreadable(&e, &owner, group_id))?
                        .ok_or_else(|| unavailable("the caller's resource group"))?;
                    (owner, group.identity.clone())
                }
            }
        }
    };
    let tenant_default = match crate::services::tenant_features::status(state, &policy_tenant).await
    {
        Ok(Some(status)) => status.identity_policy_default,
        Ok(None) => return Err(unavailable("no such tenant")),
        Err(e) => {
            tracing::error!(error = %e, tenant_id = %policy_tenant, "tenant identity default unreadable; refusing");
            return Err(unavailable("the tenant"));
        }
    };
    let setting = match crate::services::tenant_cache::network_bound_setting(state, &policy_tenant)
        .await
    {
        Ok(setting) => setting,
        Err(e) => {
            tracing::error!(error = %e, tenant_id = %policy_tenant, "tenant network-bound keys setting unreadable; refusing");
            return Err(unavailable("the tenant"));
        }
    };
    Ok(CallPolicy::of(
        tenant_default,
        setting,
        &identity,
        now_epoch_s(),
    ))
}

// ---------------------------------------------------------------------------
// Bound keys: the tenant setting and the level a key reaches
// ---------------------------------------------------------------------------

/// The narrowest a bound key's networks must be under a lowered production
/// floor: an IPv4 range at least `/ipv4`, an IPv6 range at least `/ipv6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinPrefix {
    pub ipv4: u8,
    pub ipv6: u8,
}

impl Default for MinPrefix {
    fn default() -> Self {
        Self {
            ipv4: BOUND_KEY_MIN_IPV4_PREFIX,
            ipv6: BOUND_KEY_MIN_IPV6_PREFIX,
        }
    }
}

/// The tenant's "network-bound keys accepted in production" setting
/// (`tenants.network_bound_keys_in_production`), when it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkBoundSetting {
    pub min_prefix: MinPrefix,
}

impl NetworkBoundSetting {
    /// The stored value, read the way an enforcement path must: null is
    /// off, and so is a value that is not the setting (the setting only
    /// lowers floors, so the strict reading of a bad value is "off"; the
    /// error is logged).
    pub fn from_stored(value: Option<&Value>, tenant_id: &str) -> Option<Self> {
        let value = value.filter(|v| !v.is_null())?;
        let length = |object: &Map<String, Value>,
                      member: &str,
                      range: std::ops::RangeInclusive<u64>,
                      default: u8| {
            match object.get(member) {
                None => Some(default),
                Some(v) => v
                    .as_u64()
                    .filter(|n| range.contains(n))
                    .and_then(|n| u8::try_from(n).ok()),
            }
        };
        let parsed = value.as_object().and_then(|object| {
            let known = [
                "min_ipv4_prefix_length",
                "min_ipv6_prefix_length",
                "enabled_at",
                "enabled_by",
            ];
            if object.keys().any(|k| !known.contains(&k.as_str())) {
                return None;
            }
            Some(Self {
                min_prefix: MinPrefix {
                    ipv4: length(
                        object,
                        "min_ipv4_prefix_length",
                        28..=32,
                        BOUND_KEY_MIN_IPV4_PREFIX,
                    )?,
                    ipv6: length(
                        object,
                        "min_ipv6_prefix_length",
                        64..=128,
                        BOUND_KEY_MIN_IPV6_PREFIX,
                    )?,
                },
            })
        });
        if parsed.is_none() {
            tracing::error!(
                tenant_id,
                "stored network-bound keys setting is invalid; read as off"
            );
        }
        parsed
    }
}

/// A network-bound key used from outside its networks (or from an unknown
/// address): refused at authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutsideAllowedNetworks;

/// The level a key reaches at authentication: `bound_key` when it has
/// allowed networks, the client is inside one of them, and it has an
/// expiry; otherwise `key`. A key with allowed networks used from outside
/// them, or by a client whose address is unknown, is refused.
pub fn provisional_key_level(
    binding: Option<&crate::models::auth::KeyBinding>,
    client_ip: Option<std::net::IpAddr>,
) -> Result<CredentialAssurance, OutsideAllowedNetworks> {
    let Some(binding) = binding else {
        return Ok(CredentialAssurance::Key);
    };
    let inside = client_ip.is_some_and(|ip| binding.allowed_cidrs.iter().any(|c| c.contains(ip)));
    if !inside {
        return Err(OutsideAllowedNetworks);
    }
    Ok(if binding.expires_at.is_some() {
        CredentialAssurance::BoundKey
    } else {
        CredentialAssurance::Key
    })
}

/// Whether some network is wider than `min` allows.
fn wider_than(cidrs: &[crate::services::trusted_proxies::Cidr], min: MinPrefix) -> bool {
    cidrs
        .iter()
        .any(|c| c.prefix_len() < if c.is_ipv4() { min.ipv4 } else { min.ipv6 })
}

/// The level a key reaches once the call's policy is known: a provisional
/// `bound_key` drops to `key` when the key lives longer than the policy's
/// key ceiling allows (its expiry beyond `now` plus `max_key_ttl_days`), or
/// when the minimum level comes from a lowered production floor and one of
/// its networks is wider than `min_prefix`. Pure.
pub fn final_key_level(
    provisional: CredentialAssurance,
    binding: Option<&crate::models::auth::KeyBinding>,
    effective: &IdentityPolicy,
    lowered: bool,
    min_prefix: MinPrefix,
    now: i64,
) -> CredentialAssurance {
    let Some(binding) = binding.filter(|_| provisional == CredentialAssurance::BoundKey) else {
        return provisional;
    };
    let beyond_ceiling = match (effective.max_key_ttl_days, binding.expires_at) {
        (Some(days), Some(expires_at)) => {
            expires_at > now.saturating_add(i64::from(days).saturating_mul(86_400))
        }
        // `bound_key` was reached with an expiry; none here is a
        // contradiction, read strictly.
        (_, None) => true,
        (None, Some(_)) => false,
    };
    if beyond_ceiling || (lowered && wider_than(&binding.allowed_cidrs, min_prefix)) {
        CredentialAssurance::Key
    } else {
        CredentialAssurance::BoundKey
    }
}

/// Settle the level `auth` presents under `call` before it is judged and
/// recorded: a bound key's provisional level may drop ([`final_key_level`]).
/// Every other credential is left as authentication stated it.
pub fn finalize_level(auth: &mut AuthContext, call: &CallPolicy, now: i64) {
    if auth.credential_kind != CredentialKind::ApiKey {
        return;
    }
    let Some(level) = auth.credential_assurance else {
        return;
    };
    auth.credential_assurance = Some(final_key_level(
        level,
        auth.credential_detail.key_binding.as_ref(),
        &call.resolved.effective,
        call.lowered(),
        call.min_prefix,
        now,
    ));
}

/// Now, in epoch seconds (the process clock).
pub fn now_epoch_s() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------------------
// The refusal
// ---------------------------------------------------------------------------

/// What a refused caller is told: which policy refused it, what it needed,
/// what it presented and why that was not enough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequirement {
    /// The AI System the call is attributed to (`None` when no AI System
    /// governs the acting group).
    pub ai_system_id: Option<String>,
    pub ai_system_name: Option<String>,
    /// The acting group (`None` for a caller no group governs).
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    /// The effective `min_assurance`.
    pub required: CredentialAssurance,
    pub presented: Option<CredentialAssurance>,
    pub presented_kind: CredentialKind,
    pub reason: Reason,
    /// The effective `max_token_lifetime_s`, and the token's lifetime.
    pub max_token_lifetime_s: u32,
    pub token_lifetime_s: Option<i64>,
}

impl CredentialRequirement {
    /// A refused verdict on `auth` under `call`.
    pub fn of(auth: &AuthContext, call: &CallPolicy, verdict: &IdentityVerdict) -> Self {
        Self {
            ai_system_id: call.ai_system.as_ref().map(|(id, _)| id.clone()),
            ai_system_name: call.ai_system.as_ref().map(|(_, name)| name.clone()),
            group_id: call.group.as_ref().map(|(id, _)| id.clone()),
            group_name: call.group.as_ref().map(|(_, name)| name.clone()),
            required: verdict.required,
            presented: auth.credential_assurance,
            presented_kind: auth.credential_kind,
            // A refusal always names its reason; one that does not is
            // still a refusal.
            reason: verdict.reason.unwrap_or(Reason::BelowMinimum),
            max_token_lifetime_s: call.resolved.effective.max_token_lifetime_s,
            token_lifetime_s: auth.credential_detail.token_lifetime_s,
        }
    }

    /// Who refused: the AI System, else the acting group, else the tenant.
    fn subject(&self) -> String {
        subject(self.ai_system_name.as_deref(), self.group_name.as_deref())
    }

    /// The human sentence, without the code.
    pub fn sentence(&self) -> String {
        let subject = self.subject();
        match self.reason {
            Reason::BelowMinimum => format!(
                "{subject} requires credential level {}; this request presented {} ({})",
                self.required.as_str(),
                self.presented
                    .map_or("no credential", CredentialAssurance::as_str),
                self.presented_kind.as_str()
            ),
            Reason::TokenLifetimeExceedsPolicy => format!(
                "{subject} accepts workload tokens that live at most {} s; this token lives {} s",
                self.max_token_lifetime_s,
                self.token_lifetime_s.unwrap_or_default()
            ),
            Reason::IssuerNotAllowed => {
                format!("{subject} does not accept tokens from this identity provider")
            }
            Reason::UserKeyNotAllowed => format!("{subject} does not accept personal API keys"),
        }
    }

    /// The message every envelope carries: the code, then the sentence.
    pub fn message(&self) -> String {
        format!("{REFUSAL_CODE}: {}", self.sentence())
    }

    /// The `credential_requirement` member.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "ai_system_id": self.ai_system_id,
            "ai_system_name": self.ai_system_name,
            "group_id": self.group_id,
            "required": self.required.as_str(),
            "presented": self.presented.map(CredentialAssurance::as_str),
            "presented_kind": self.presented_kind.as_str(),
            "reason": self.reason.as_str(),
            "docs_url": format!("{DOCS_BASE_URL}{CREDENTIAL_ERRORS_PATH}"),
        })
    }
}

impl std::fmt::Display for CredentialRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl CredentialRequirement {
    /// The refusal as every envelope carries it
    /// ([`refusal_envelope`](crate::services::refusal_envelope)): 403, the
    /// code, the sentence, the `credential_requirement` member and the
    /// `Brutor-Credential-Required` header naming the required level.
    pub fn refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        crate::services::refusal_envelope::Refusal {
            status: StatusCode::FORBIDDEN,
            code: REFUSAL_CODE,
            sentence: self.sentence(),
            member: Some(("credential_requirement", self.to_json())),
            detail_type: Some(REQUIREMENT_DETAIL_TYPE),
            fields: Vec::new(),
            header: Some((
                axum::http::HeaderName::from_static(CREDENTIAL_REQUIRED_HEADER),
                HeaderValue::from_static(self.required.as_str()),
            )),
        }
    }
}

/// The surface's own refusal `envelope` for `error`; a credential refusal
/// also gets its requirement in the body and the header. Every surface
/// answers a failed [`judge_call`] through here.
pub async fn refusal_response(error: &AuthError, envelope: Response) -> Response {
    match error {
        AuthError::CredentialAssuranceInsufficient(requirement) => {
            crate::services::refusal_envelope::respond(&requirement.refusal(), envelope).await
        }
        AuthError::NetworkPolicyRefused(refusal) => {
            crate::services::refusal_envelope::respond(refusal, envelope).await
        }
        _ => envelope,
    }
}

/// Write the one `proxy_logs` row of a refused call: on the surface of the
/// request's route (outside the evidence surfaces, an authentication row),
/// status 403, `access_denied`, `error_type` [`ERROR_TYPE`] (a credential
/// below the ladder) or [`NETWORK_ERROR_TYPE`] (an API key from a refused
/// network), the refusal's text, the acting group, and the credential facts
/// with the `refused` verdict.
fn record_refusal(
    state: &crate::services::AppState,
    auth: &AuthContext,
    group_id: Option<String>,
    error_type: &'static str,
    error_message: &str,
) {
    let (route, label, method) = crate::services::refused_agent_credential::current_request()
        .unwrap_or_else(|| {
            (
                None,
                crate::services::refused_agent_credential::ENDPOINT.to_string(),
                None,
            )
        });
    let (proxy_type, endpoint) = match route {
        Some(route) => (route.proxy_type, route.label),
        None => (crate::constants::proxy::OAUTH, label),
    };
    let correlation_id = ulid::Ulid::new().to_string();
    let mut log = crate::services::proxy_logger::build_proxy_log(
        proxy_type,
        auth,
        method.as_deref().unwrap_or("AUTH"),
        &endpoint,
        None,
        None,
        StatusCode::FORBIDDEN.as_u16(),
        0.0,
        false,
        Some(error_message),
        &correlation_id,
    );
    log.proxy_subtype = Some(crate::constants::proxy_subtype::ACCESS_DENIED.to_string());
    log.error_type = Some(error_type.to_string());
    log.resource_group_id = group_id;
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

/// What every governed surface calls once authentication made `auth`:
/// resolve the call's policy ([`policy_for_call`]), settle the key's level
/// ([`finalize_level`]), apply the policy's refused network classes to an
/// API key, [`judge`] the credential, store the verdict on the context, and
/// refuse when the verdict is `refused`. The first refusal of a context
/// writes its row ([`record_refusal`]); a context judged before keeps its
/// first verdict, so a surface that judges in two places writes one row.
///
/// The network rule is decided before the ladder and by the effective
/// policy's mode, like every other member: in enforce mode a refused
/// network is answered with [`AuthError::NetworkPolicyRefused`] (whatever
/// the ladder would say); in audit mode the call proceeds and its verdict
/// is `below_policy` (the audit verdict its row records).
pub async fn judge_call(
    state: &crate::services::AppState,
    auth: &mut AuthContext,
) -> Result<IdentityVerdict, AuthError> {
    if let Some(verdict) = auth.identity_verdict
        && verdict.outcome != Outcome::Refused
    {
        return Ok(verdict);
    }
    let call = policy_for_call(state, auth).await?;
    finalize_level(auth, &call, now_epoch_s());
    let (verdict, first) = match auth.identity_verdict {
        Some(verdict) => (verdict, false),
        None => {
            let network = crate::services::source_network::key_refusal::judge(
                auth,
                &call,
                &state.network_classification.snapshot(),
                brutor_time::UtcDateTime::now(),
            );
            let verdict = with_network(judge(auth, &call.resolved.effective), network);
            auth.identity_verdict = Some(verdict);
            (verdict, true)
        }
    };
    if verdict.outcome != Outcome::Refused {
        return Ok(verdict);
    }
    if let Some(network) = verdict.network.filter(|n| n.enforced()) {
        if first {
            record_refusal(
                state,
                auth,
                call.group.as_ref().map(|(id, _)| id.clone()),
                NETWORK_ERROR_TYPE,
                &network.message(&call),
            );
        }
        return Err(AuthError::NetworkPolicyRefused(Box::new(
            network.refusal(&call),
        )));
    }
    let requirement = CredentialRequirement::of(auth, &call, &verdict);
    if first {
        record_refusal(
            state,
            auth,
            requirement.group_id.clone(),
            ERROR_TYPE,
            &requirement.sentence(),
        );
    }
    Err(AuthError::CredentialAssuranceInsufficient(Box::new(
        requirement,
    )))
}

/// The ladder's verdict with the network rule's: a refusal (enforce mode)
/// refuses the call whatever the ladder said; a would-be refusal (audit
/// mode) makes a met call `below_policy`, and a ladder verdict below the
/// policy stays one. Either is kept on the verdict.
pub fn with_network(
    ladder: IdentityVerdict,
    network: Option<crate::services::KeyNetworkVerdict>,
) -> IdentityVerdict {
    let Some(rule) = network else {
        return ladder;
    };
    let outcome = if rule.enforced() {
        Outcome::Refused
    } else if ladder.outcome == Outcome::Met {
        Outcome::BelowPolicy
    } else {
        ladder.outcome
    };
    IdentityVerdict {
        outcome,
        network: Some(rule),
        ..ladder
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::auth::{AuthType, make_auth_context};

    fn policy(mode: Mode, min: CredentialAssurance) -> IdentityPolicy {
        IdentityPolicy {
            mode,
            min_assurance: min,
            ..IdentityPolicy::development_default()
        }
    }

    /// An X.509-SVID's lifetime is `notAfter - notBefore`, and SPIRE backdates
    /// `notBefore` (10 s): its default 1 h certificate lives 3610 s. The
    /// certificate verifier admits that backdating on top of the ceiling, and
    /// so does the judge's `max_token_lifetime_s`; a token gets no such allowance.
    #[test]
    fn a_spire_certificate_backdated_within_the_allowance_meets_the_lifetime() {
        let pop = IdentityPolicy {
            max_token_lifetime_s: 3600,
            ..policy(Mode::Enforce, CredentialAssurance::WorkloadPop)
        };
        let certificate = |lifetime: i64| JudgedCredential {
            kind: CredentialKind::X509Svid,
            assurance: Some(CredentialAssurance::WorkloadPop),
            is_user_key: false,
            idp_server_id: Some("idp-spire"),
            token_lifetime_s: Some(lifetime),
        };
        let spire = judge_credential(&certificate(3610), &pop);
        assert_eq!((spire.outcome, spire.reason), (Outcome::Met, None));
        let edge = judge_credential(
            &certificate(3600 + crate::mtls::svid::BACKDATING_SECS),
            &pop,
        );
        assert_eq!(edge.outcome, Outcome::Met);
        let longer = judge_credential(
            &certificate(3600 + crate::mtls::svid::BACKDATING_SECS + 1),
            &pop,
        );
        assert_eq!(longer.reason, Some(Reason::TokenLifetimeExceedsPolicy));
        let shorter = IdentityPolicy {
            max_token_lifetime_s: 600,
            ..pop.clone()
        };
        assert_eq!(
            judge_credential(&certificate(610), &shorter).outcome,
            Outcome::Met
        );
        assert_eq!(
            judge_credential(&certificate(3610), &shorter).reason,
            Some(Reason::TokenLifetimeExceedsPolicy)
        );
        let token = JudgedCredential {
            kind: CredentialKind::WorkloadToken,
            assurance: Some(CredentialAssurance::WorkloadPop),
            ..certificate(3610)
        };
        assert_eq!(
            judge_credential(&token, &pop).reason,
            Some(Reason::TokenLifetimeExceedsPolicy)
        );
    }

    #[test]
    fn an_empty_chain_resolves_to_the_development_default() {
        let resolved = resolve(&ResolverInput::default());
        assert_eq!(resolved.effective, IdentityPolicy::development_default());
        assert_eq!(resolved.effective.mode, Mode::Audit);
        assert_eq!(resolved.effective.min_assurance, CredentialAssurance::Key);
        assert!(resolved.put_refused_fields.is_empty());
        assert_eq!(resolved.max_user_key_ttl_days, 90);
    }

    #[test]
    fn the_development_default_serves_every_authenticated_kind() {
        let default = IdentityPolicy::development_default();
        for auth_type in AuthType::ALL {
            let auth = make_auth_context(auth_type.clone(), "t");
            let verdict = judge(&auth, &default);
            assert_ne!(verdict.outcome, Outcome::Refused, "{auth_type:?}");
        }
    }

    #[test]
    fn a_production_floor_refuses_a_key_and_meets_a_workload_token() {
        let floor = policy(Mode::Enforce, CredentialAssurance::Workload);
        let key = make_auth_context(AuthType::ApiKey, "t");
        let verdict = judge(&key, &floor);
        assert_eq!(verdict.outcome, Outcome::Refused);
        assert_eq!(verdict.reason, Some(Reason::BelowMinimum));
        assert_eq!(verdict.required, CredentialAssurance::Workload);
        let token = make_auth_context(AuthType::IdpOauth, "t");
        assert_eq!(judge(&token, &floor).outcome, Outcome::Met);
        // Audit mode: below, served.
        let audit = policy(Mode::Audit, CredentialAssurance::Workload);
        assert_eq!(judge(&key, &audit).outcome, Outcome::BelowPolicy);
    }

    #[test]
    fn the_platform_service_key_and_a_session_are_exempt_everywhere() {
        let strictest = IdentityPolicy::strictest();
        let mut platform = make_auth_context(AuthType::ApiKey, "t");
        platform.credential_kind = CredentialKind::PlatformService;
        platform.credential_assurance = None;
        assert_eq!(judge(&platform, &strictest).outcome, Outcome::Exempt);
        let session = make_auth_context(AuthType::GatewayJwt, "t");
        assert_eq!(judge(&session, &strictest).outcome, Outcome::Exempt);
        // Anonymous is not exempt: below every level.
        let anonymous = make_auth_context(AuthType::Anonymous, "t");
        assert_eq!(judge(&anonymous, &strictest).outcome, Outcome::Refused);
    }

    #[test]
    fn a_personal_key_is_refused_where_user_keys_are_not_allowed() {
        let mut no_users = IdentityPolicy::development_default();
        no_users.mode = Mode::Enforce;
        no_users.allow_user_keys = false;
        let mut personal = make_auth_context(AuthType::ApiKey, "t");
        personal.api_key_user_id = Some(7);
        let verdict = judge(&personal, &no_users);
        assert_eq!(verdict.reason, Some(Reason::UserKeyNotAllowed));
        let mut scoped = make_auth_context(AuthType::ApiKey, "t");
        scoped.api_key_scope = Some("user".into());
        assert_eq!(judge(&scoped, &no_users).outcome, Outcome::Refused);
        let shared = make_auth_context(AuthType::ApiKey, "t");
        assert_eq!(judge(&shared, &no_users).outcome, Outcome::Met);
    }

    #[test]
    fn an_invalid_stored_policy_is_read_as_the_strictest() {
        let stored = serde_json::json!({"mode": "monitor"});
        assert_eq!(
            IdentityPolicy::from_stored(&stored, "rg"),
            IdentityPolicy::strictest()
        );
        let good = IdentityPolicy::development_default().to_json();
        assert_eq!(
            IdentityPolicy::from_stored(&good, "rg"),
            IdentityPolicy::development_default()
        );
    }

    /// The network rule's verdict for a key from a private address under a
    /// tenant default of `mode` refusing `private`.
    fn private_refused(mode: Mode) -> crate::services::KeyNetworkVerdict {
        let mut policy = IdentityPolicy::development_default();
        policy.mode = mode;
        policy.key_refused_network_classes =
            RefusedClasses::parse(&serde_json::json!(["private"])).unwrap();
        let call = CallPolicy::of(
            Some(IdentityPolicyDefault {
                policy,
                max_user_key_ttl_days: 90,
            }),
            None,
            &GroupIdentity::default(),
            0,
        );
        let mut auth = make_auth_context(AuthType::ApiKey, "t");
        auth.client_ip = Some("10.0.0.1".into());
        crate::services::source_network::key_refusal::judge(
            &auth,
            &call,
            &crate::services::source_network::Snapshot::default(),
            brutor_time::UtcDateTime::now(),
        )
        .expect("refused")
    }

    #[test]
    fn the_network_rule_composes_with_the_ladder_by_mode() {
        let met = IdentityVerdict {
            outcome: Outcome::Met,
            reason: None,
            required: CredentialAssurance::Key,
            network: None,
        };
        let below = IdentityVerdict {
            outcome: Outcome::BelowPolicy,
            reason: Some(Reason::BelowMinimum),
            required: CredentialAssurance::Workload,
            network: None,
        };
        assert_eq!(with_network(met, None), met);

        // Enforce: refused whatever the ladder said, the ladder's facts kept.
        let enforced = private_refused(Mode::Enforce);
        for ladder in [met, below] {
            let v = with_network(ladder, Some(enforced));
            assert_eq!(v.outcome, Outcome::Refused);
            assert_eq!((v.reason, v.required), (ladder.reason, ladder.required));
            assert_eq!(v.network, Some(enforced));
        }
        // Audit: a met call is below policy; one below stays below.
        let audit = private_refused(Mode::Audit);
        assert!(!audit.enforced());
        let v = with_network(met, Some(audit));
        assert_eq!((v.outcome, v.network), (Outcome::BelowPolicy, Some(audit)));
        let v = with_network(below, Some(audit));
        assert_eq!(
            (v.outcome, v.reason),
            (Outcome::BelowPolicy, Some(Reason::BelowMinimum))
        );
    }

    #[test]
    fn refused_classes_parse_store_sorted_and_combine_by_union() {
        let set = |v: serde_json::Value| RefusedClasses::parse(&v);
        assert_eq!(set(serde_json::json!([])), Ok(RefusedClasses::none()));
        let two = set(serde_json::json!(["private", "cgnat"])).unwrap();
        assert_eq!(two.names(), vec!["cgnat", "private"]);
        assert!(two.contains("cgnat") && !two.contains("cloud") && !two.contains("Cgnat"));
        assert_eq!(
            RefusedClasses::all().names(),
            vec![
                "cgnat",
                "cloud",
                "link_local",
                "loopback",
                "other",
                "private"
            ]
        );
        for bad in [
            serde_json::json!(null),
            serde_json::json!("cloud"),
            serde_json::json!(["Cloud"]),
            serde_json::json!(["cloud", "cloud"]),
            serde_json::json!([1]),
            serde_json::json!(["public"]),
        ] {
            assert!(set(bad.clone()).is_err(), "{bad}");
        }
        let cloud = set(serde_json::json!(["cloud"])).unwrap();
        let both = cloud.union(two);
        assert!(both.covers(cloud) && both.covers(two) && !cloud.covers(both));
        assert!(cloud.covers(RefusedClasses::none()));
    }

    /// A refusal for a refused network is answered through the surface's own
    /// envelope with its code and `network_requirement` member.
    #[tokio::test]
    async fn a_network_refusal_is_answered_through_the_envelope() {
        use axum::response::IntoResponse;
        let refusal =
            AuthError::NetworkPolicyRefused(Box::new(crate::services::refusal_envelope::Refusal {
                status: StatusCode::FORBIDDEN,
                code: "API_KEY_NETWORK_CLASS_REFUSED",
                sentence: "AI System 'x' refuses API keys used from cloud networks".into(),
                member: Some(("network_requirement", serde_json::json!({"reason": "r"}))),
                detail_type: Some("type.brutor.ai/NetworkRequirement"),
                fields: Vec::new(),
                header: None,
            }));
        assert_eq!(refusal.status_code(), StatusCode::FORBIDDEN);
        assert!(
            refusal
                .to_string()
                .starts_with("API_KEY_NETWORK_CLASS_REFUSED: AI System")
        );
        let envelope = (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": {"message": refusal.to_string()}})),
        )
            .into_response();
        let response = refusal_response(&refusal, envelope).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["error"]["network_requirement"]["reason"], "r",
            "{body}"
        );
    }

    fn requirement(reason: Reason) -> CredentialRequirement {
        CredentialRequirement {
            ai_system_id: Some("sys-1".into()),
            ai_system_name: Some("Loan Pre-screening".into()),
            group_id: Some("rg-1".into()),
            group_name: Some("Screening".into()),
            required: CredentialAssurance::Workload,
            presented: Some(CredentialAssurance::Key),
            presented_kind: CredentialKind::ApiKey,
            reason,
            max_token_lifetime_s: 300,
            token_lifetime_s: Some(900),
        }
    }

    #[test]
    fn every_sentence_starts_with_the_code_and_names_who_refused() {
        let cases = [
            (
                Reason::BelowMinimum,
                "AI System 'Loan Pre-screening' requires credential level workload; this request presented key (api_key)",
            ),
            (
                Reason::TokenLifetimeExceedsPolicy,
                "AI System 'Loan Pre-screening' accepts workload tokens that live at most 300 s; this token lives 900 s",
            ),
            (
                Reason::IssuerNotAllowed,
                "AI System 'Loan Pre-screening' does not accept tokens from this identity provider",
            ),
            (
                Reason::UserKeyNotAllowed,
                "AI System 'Loan Pre-screening' does not accept personal API keys",
            ),
        ];
        for (reason, sentence) in cases {
            let r = requirement(reason);
            assert_eq!(r.sentence(), sentence);
            assert_eq!(
                r.message(),
                format!("CREDENTIAL_ASSURANCE_INSUFFICIENT: {sentence}")
            );
            let e = AuthError::CredentialAssuranceInsufficient(Box::new(r));
            assert!(
                e.to_string()
                    .starts_with("CREDENTIAL_ASSURANCE_INSUFFICIENT: ")
            );
            assert_eq!(e.status_code(), StatusCode::FORBIDDEN);
        }
        // Not an AI System: the group; no group: the tenant.
        let mut r = requirement(Reason::BelowMinimum);
        r.ai_system_id = None;
        r.ai_system_name = None;
        assert!(
            r.sentence()
                .starts_with("Resource group 'Screening' requires")
        );
        r.group_name = None;
        r.presented = None;
        r.presented_kind = CredentialKind::Anonymous;
        assert_eq!(
            r.sentence(),
            "This tenant's identity policy requires credential level workload; this request presented no credential (anonymous)"
        );
    }

    #[test]
    fn the_requirement_names_the_docs_page_from_the_one_constant() {
        let json = requirement(Reason::BelowMinimum).to_json();
        assert_eq!(
            json,
            serde_json::json!({
                "ai_system_id": "sys-1",
                "ai_system_name": "Loan Pre-screening",
                "group_id": "rg-1",
                "required": "workload",
                "presented": "key",
                "presented_kind": "api_key",
                "reason": "below_minimum",
                "docs_url": "https://docs.brutor.ai/build-demo-system-agent/identity/errors/#credential_assurance_insufficient",
            })
        );
    }

    /// The requirement put into a body as every surface's envelope does.
    fn attach_requirement(body: &mut Value, r: &CredentialRequirement) {
        crate::services::refusal_envelope::attach(body, &r.refusal());
    }

    #[test]
    fn each_envelope_carries_the_requirement_where_it_has_room() {
        let r = requirement(Reason::BelowMinimum);
        let members = r.to_json();
        let msg = r.message();

        // OpenAI-compatible (`canonical_error_response`).
        let mut body = serde_json::json!({"error": {"message": msg}});
        attach_requirement(&mut body, &r);
        assert_eq!(
            body,
            serde_json::json!({"error": {
                "message": msg, "type": "permission_error",
                "code": "CREDENTIAL_ASSURANCE_INSUFFICIENT", "credential_requirement": members,
            }})
        );

        // A coded refusal.
        let mut body = serde_json::json!({"error": msg});
        attach_requirement(&mut body, &r);
        assert_eq!(
            body,
            serde_json::json!({"error": msg, "code": "CREDENTIAL_ASSURANCE_INSUFFICIENT", "credential_requirement": members})
        );

        // Anthropic.
        let mut body = serde_json::json!({"type": "error", "error": {"type": "permission_error", "message": msg}});
        attach_requirement(&mut body, &r);
        assert_eq!(
            body,
            serde_json::json!({"type": "error", "error": {
                "type": "permission_error", "message": msg, "credential_requirement": members,
            }})
        );

        // google.rpc (Gemini; A2A v1 with its ErrorInfo already present).
        let mut body =
            serde_json::json!({"error": {"code": 403, "message": msg, "status": "Forbidden"}});
        attach_requirement(&mut body, &r);
        let mut detail = members.as_object().unwrap().clone();
        detail.insert(
            "@type".into(),
            "type.brutor.ai/CredentialRequirement".into(),
        );
        assert_eq!(
            body,
            serde_json::json!({"error": {
                "code": 403, "message": msg, "status": "PERMISSION_DENIED", "details": [detail],
            }})
        );
        let info = serde_json::json!({"@type": "type.googleapis.com/google.rpc.ErrorInfo"});
        let mut body = serde_json::json!({"error": {"code": 403, "message": msg, "status": "PERMISSION_DENIED", "details": [info]}});
        attach_requirement(&mut body, &r);
        assert_eq!(body["error"]["details"].as_array().unwrap().len(), 2);
        assert_eq!(body["error"]["details"][0], info);
    }

    #[tokio::test]
    async fn a_refusal_response_carries_the_header_and_the_member() {
        let r = requirement(Reason::BelowMinimum);
        let e = AuthError::CredentialAssuranceInsufficient(Box::new(r));
        let envelope = crate::services::error_envelope::canonical_error_response(
            e.status_code(),
            &e.to_string(),
        );
        let response = refusal_response(&e, envelope).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get("Brutor-Credential-Required")
                .unwrap(),
            "workload"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "CREDENTIAL_ASSURANCE_INSUFFICIENT");
        assert_eq!(
            body["error"]["credential_requirement"]["reason"],
            "below_minimum"
        );

        // Any other refusal is the envelope as it was.
        let other = AuthError::GroupNotMember;
        let envelope = crate::services::error_envelope::canonical_error_response(
            other.status_code(),
            &other.to_string(),
        );
        let response = refusal_response(&other, envelope).await;
        assert!(
            response
                .headers()
                .get("Brutor-Credential-Required")
                .is_none()
        );
    }

    #[test]
    fn the_stored_tenant_setting_is_read_fail_closed_as_off() {
        let read = |v: Value| NetworkBoundSetting::from_stored(Some(&v), "t");
        assert_eq!(NetworkBoundSetting::from_stored(None, "t"), None);
        assert_eq!(read(Value::Null), None);
        assert_eq!(
            read(serde_json::json!({})).unwrap().min_prefix,
            MinPrefix::default()
        );
        let stored = read(serde_json::json!({
            "min_ipv4_prefix_length": 30, "min_ipv6_prefix_length": 96,
            "enabled_at": "2026-11-18T12:00:00Z", "enabled_by": "admin"
        }))
        .unwrap();
        assert_eq!(stored.min_prefix, MinPrefix { ipv4: 30, ipv6: 96 });
        for bad in [
            serde_json::json!({"min_ipv4_prefix_length": 24}),
            serde_json::json!({"min_ipv6_prefix_length": 129}),
            serde_json::json!({"min_ipv4_prefix_length": "28"}),
            serde_json::json!({"trusted": true}),
            serde_json::json!([28, 64]),
            serde_json::json!(true),
        ] {
            assert_eq!(read(bad.clone()), None, "{bad}");
        }
    }

    /// An exception counts until its expiry, on the clock the chain is read
    /// at.
    #[test]
    fn an_exception_counts_until_its_expiry() {
        let identity = GroupIdentity {
            chain: vec![ChainNode {
                id: "sys".into(),
                is_ai_system: true,
                lifecycle_stage: Some("active".into()),
                ..Default::default()
            }],
            names: vec!["Sys".into()],
            exceptions_until: vec![Some(1_000)],
        };
        assert!(identity.chain_at(999)[0].gate_exception);
        assert!(!identity.chain_at(1_000)[0].gate_exception);
        let before = CallPolicy::of(None, None, &identity, 999);
        assert_eq!(
            before.resolved.effective.min_assurance,
            CredentialAssurance::BoundKey
        );
        assert!(before.lowered());
        let after = CallPolicy::of(None, None, &identity, 1_000);
        assert_eq!(
            after.resolved.effective.min_assurance,
            CredentialAssurance::Workload
        );
        assert!(!after.lowered());
        // The tenant setting, with its own lengths.
        let setting = NetworkBoundSetting {
            min_prefix: MinPrefix { ipv4: 30, ipv6: 64 },
        };
        let by_setting = CallPolicy::of(None, Some(setting), &identity, 1_000);
        assert!(by_setting.lowered());
        assert_eq!(by_setting.min_prefix.ipv4, 30);
        assert_eq!(by_setting.resolved.effective.max_key_ttl_days, Some(90));
    }

    /// Only an API key's level is settled again; a key judged `bound_key`
    /// under a lowered floor with a wide range drops to `key`.
    #[test]
    fn finalize_level_lowers_only_a_bound_key() {
        use crate::models::auth::KeyBinding;
        use crate::services::trusted_proxies::Cidr;
        let identity = GroupIdentity {
            chain: vec![ChainNode {
                id: "sys".into(),
                is_ai_system: true,
                lifecycle_stage: Some("active".into()),
                ..Default::default()
            }],
            names: vec!["Sys".into()],
            exceptions_until: vec![Some(i64::MAX)],
        };
        let call = CallPolicy::of(None, None, &identity, 0);
        let mut key = make_auth_context(AuthType::ApiKey, "t");
        key.credential_assurance = Some(CredentialAssurance::BoundKey);
        key.credential_detail.key_binding = Some(KeyBinding {
            allowed_cidrs: vec![Cidr::parse("10.0.0.0/24").unwrap()],
            expires_at: Some(86_400),
        });
        finalize_level(&mut key, &call, 0);
        assert_eq!(key.credential_assurance, Some(CredentialAssurance::Key));
        let mut token = make_auth_context(AuthType::IdpOauth, "t");
        finalize_level(&mut token, &call, 0);
        assert_eq!(
            token.credential_assurance,
            Some(CredentialAssurance::Workload)
        );
    }

    #[test]
    fn a_chain_attributes_the_call_to_its_nearest_ai_system() {
        let node = |id: &str, ai: bool, stage: Option<&str>| ChainNode {
            id: id.into(),
            is_ai_system: ai,
            lifecycle_stage: stage.map(Into::into),
            ..Default::default()
        };
        let identity = GroupIdentity {
            chain: vec![
                node("root", false, None),
                node("sys", true, Some("active")),
                node("team", false, None),
            ],
            names: vec!["Root".into(), "Screening".into(), "Team".into()],
            exceptions_until: vec![None, None, None],
        };
        let call = CallPolicy::of(None, None, &identity, 0);
        assert_eq!(call.ai_system, Some(("sys".into(), "Screening".into())));
        assert_eq!(call.group, Some(("team".into(), "Team".into())));
        assert_eq!(call.resolved.effective.mode, Mode::Enforce);
        assert_eq!(
            call.resolved.effective.min_assurance,
            CredentialAssurance::Workload
        );
        // No group: the tenant default, else the development default.
        let none = CallPolicy::of(None, None, &GroupIdentity::default(), 0);
        assert_eq!(none.group, None);
        assert_eq!(
            none.resolved.effective,
            IdentityPolicy::development_default()
        );
    }
}
