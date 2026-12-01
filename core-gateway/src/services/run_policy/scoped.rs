// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Skill-scoped run policies (BEH-02): the `during` selector every kind
//! takes, and the `confines` kind (an allow-list that applies while a skill
//! is active).
//!
//! **No second engine.** A scoped policy is an ordinary run policy of its AI
//! System: it is stored, diffed, backtested and moved from `audit` to
//! `enforce` as every other one. `during` only narrows *when* it applies.
//!
//! **Which policies apply to a step.** The step's scopes are the skill
//! activations that bind its principal in its run
//! (`skill_activation::StepActivations`): every activation the principal
//! made, and every one a principal that delegated to it made, until the run
//! ends (closing an activation ends its attribution, never its
//! restrictions). Applicable = every baseline policy (no `during`) plus every
//! `during` policy some scope matches. The verdict is the strictest of the
//! applicable verdicts, by the gate's existing order. Since no policy grants
//! anything, adding a scope only removes or holds steps:
//!
//! * allow-lists intersect: a step must match every applicable `confines`;
//! * numeric limits are judged independently, so the smallest one binds;
//! * a counting kind counts only the events of the activation it is judged
//!   under (the event records its scopes, `RunEvent::activation_ids`), once
//!   per matching activation: two activations of a skill have two budgets.
//!
//! **The window.** A scoped count is judged over the activation's own events
//! in the run's hot window. Every event of an activation is after its issue
//! (`ScopeActivation::issued_seq`); while the run has folded nothing after
//! that point, the hot window holds them all and the judgement is exact.
//! Past it (an activation whose run folded more than the hot window's
//! events since its issue) the policy cannot be judged: an enforced one
//! refuses the step (`history_unavailable`, fail closed), never undercounts.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{Mode, Probs, ValidationRefusal, glob_action_ok, glob_match, pm, refusal};

/// The rule member of the selector.
pub const DURING: &str = "during";

/// The verb that is always allowed under a `confines`: closing an
/// activation (it can only end attribution, never widen anything).
pub const ALWAYS_ALLOWED: &str = "system:skills__close";

/// The most `allow` patterns a `confines` holds.
pub const ALLOW_MAX: usize = 64;

/// The longest skill-name glob a selector takes.
pub const SKILL_GLOB_MAX: usize = 128;

pub mod problems {
    pub const DURING: &str =
        "must be an object with skill (a skill name or a glob of one) and an optional content_hash";
    pub const SKILL_GLOB: &str = "must be 1 to 128 characters of a-z, 0-9, '-', '*' and '?'";
    pub const CONTENT_HASH: &str =
        "must be the 64 lower-case hex characters of a skill version's content hash";
    pub const DURING_REQUIRED: &str =
        "a confines policy applies only while a skill is active: during is required";
    pub const ALLOW_COUNT: &str = "must hold 1 to 64 action patterns";
}

/// The selector: the skill by name (a glob of the `skill:` family's names),
/// optionally pinned to one version by its content hash. Never a row id,
/// which changes at every version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct During {
    pub skill: String,
    pub content_hash: Option<String>,
}

/// One activation as a policy sees it: what the selector matches, and
/// where its events start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeActivation {
    pub id: String,
    pub skill_name: String,
    pub content_hash: Option<String>,
    /// The run's history seq when the activation was issued: every event
    /// the activation scopes has a higher one.
    pub issued_seq: u32,
}

impl During {
    /// The selector of a validated rule (`None`: the rule has none).
    pub fn of(rule: &Value) -> Option<Self> {
        let d = rule.get(DURING)?.as_object()?;
        Some(Self {
            skill: d.get("skill")?.as_str()?.to_owned(),
            content_hash: d
                .get("content_hash")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    /// Whether `a` is one of the activations this selector names.
    pub fn matches(&self, a: &ScopeActivation) -> bool {
        glob_match(&self.skill, &a.skill_name)
            && self
                .content_hash
                .as_ref()
                .is_none_or(|h| a.content_hash.as_deref() == Some(h.as_str()))
    }

    /// The activations of `live` this selector names, in order.
    pub fn matching<'a>(&self, live: &'a [ScopeActivation]) -> Vec<&'a ScopeActivation> {
        live.iter().filter(|a| self.matches(a)).collect()
    }

    /// The selector as it enters the clause fingerprint.
    pub fn clause_obj(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("skill".into(), Value::from(self.skill.as_str()));
        if let Some(h) = &self.content_hash {
            m.insert("content_hash".into(), Value::from(h.as_str()));
        }
        Value::Object(m)
    }
}

/// A skill-name glob: the characters of a skill name (Agent Skills: lower
/// case, digits, hyphens) and the two wildcards.
pub fn skill_glob_ok(s: &str) -> bool {
    (1..=SKILL_GLOB_MAX).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'*' | b'?')
        })
}

/// A content hash as the identity stream writes it (manifest v2): 64 lower
/// hex characters, opaque.
pub fn content_hash_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a rule's `during` member, when it has one.
pub(super) fn validate_during(v: Option<&Value>, p: &mut Probs) {
    let Some(v) = v else {
        return;
    };
    let Some(o) = v.as_object() else {
        p.add("/during", problems::DURING);
        return;
    };
    for k in o.keys() {
        if k != "skill" && k != "content_hash" {
            p.add(format!("/during/{k}"), pm::UNKNOWN_MEMBER);
        }
    }
    match o.get("skill") {
        None => p.add("/during/skill", pm::REQUIRED),
        Some(Value::String(s)) if skill_glob_ok(s) => {}
        Some(_) => p.add("/during/skill", problems::SKILL_GLOB),
    }
    match o.get("content_hash") {
        None => {}
        Some(Value::String(h)) if content_hash_ok(h) => {}
        Some(_) => p.add("/during/content_hash", problems::CONTENT_HASH),
    }
}

/// The compiled allow-list of a `confines` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confines {
    pub allow: Vec<String>,
}

impl Confines {
    /// The allow-list of a validated rule.
    pub fn of(rule: &Value) -> Option<Self> {
        let allow: Vec<String> = rule
            .get("allow")?
            .as_array()?
            .iter()
            .map(|a| a.as_str().map(str::to_owned))
            .collect::<Option<_>>()?;
        (!allow.is_empty()).then_some(Self { allow })
    }

    /// Whether a step of `action` is inside the allow-list (closing an
    /// activation always is).
    pub fn allows(&self, action: &str) -> bool {
        action == ALWAYS_ALLOWED || self.allow.iter().any(|g| glob_match(g, action))
    }
}

/// The members a `confines` rule takes.
const CONFINES_MEMBERS: [&str; 8] = [
    "id",
    "kind",
    "applies_to",
    "effect",
    "mode",
    "message",
    DURING,
    "allow",
];

/// Validate a `confines` rule as it is written and sent.
pub(super) fn validate_confines(
    r: &serde_json::Map<String, Value>,
    ctx: &super::RuleCtx<'_>,
) -> Result<Mode, ValidationRefusal> {
    let mut p = Probs(Vec::new());
    for k in r.keys().filter(|k| !CONFINES_MEMBERS.contains(&k.as_str())) {
        p.add(format!("/{k}"), pm::UNKNOWN_MEMBER);
    }
    for k in ["id", "kind", "applies_to", "effect", "allow"] {
        if !r.contains_key(k) {
            p.add(format!("/{k}"), pm::REQUIRED);
        }
    }
    if !r.contains_key(DURING) {
        p.add("/during", problems::DURING_REQUIRED);
    }
    validate_during(r.get(DURING), &mut p);
    if let Some(id) = r.get("id") {
        match id.as_str() {
            Some(s) if super::policy_id_ok(s) => {
                if ctx.path_id.is_some_and(|pid| pid != s) {
                    p.add("/id", pm::ID_PATH);
                }
            }
            _ => p.add("/id", pm::ID),
        }
    }
    if r.get("effect")
        .is_some_and(|e| e.as_str().and_then(super::Effect::parse).is_none())
    {
        p.add("/effect", pm::EFFECT);
    }
    if r.get("mode")
        .is_some_and(|m| m.as_str().and_then(Mode::parse).is_none())
    {
        p.add("/mode", pm::MODE);
    }
    if let Some(m) = r.get("message") {
        let ok = m
            .as_str()
            .is_some_and(|s| (1..=500).contains(&s.chars().count()) && !super::control_chars(s));
        if !ok {
            p.add("/message", pm::MESSAGE);
        }
    }
    if let Some(at) = r.get("applies_to") {
        match at.as_object() {
            None => p.add("/applies_to", pm::OBJECT),
            Some(at) => {
                for k in at.keys().filter(|k| *k != "action") {
                    p.add(format!("/applies_to/{k}"), pm::UNKNOWN_MEMBER);
                }
                match at.get("action") {
                    None => p.add("/applies_to/action", pm::REQUIRED),
                    Some(Value::String(a)) if a == "*" || glob_action_ok(a) => {}
                    Some(Value::String(_)) => p.add("/applies_to/action", pm::ACTION_GLOB),
                    Some(_) => p.add("/applies_to/action", pm::STRING),
                }
            }
        }
    }
    if let Some(allow) = r.get("allow") {
        match allow.as_array() {
            Some(list) if (1..=ALLOW_MAX).contains(&list.len()) => {
                let mut seen = BTreeSet::new();
                for (i, a) in list.iter().enumerate() {
                    match a.as_str() {
                        Some(s) if glob_action_ok(s) && seen.insert(s) => {}
                        Some(_) => p.add(format!("/allow/{i}"), pm::ACTION_GLOB),
                        None => p.add(format!("/allow/{i}"), pm::STRING),
                    }
                }
            }
            _ => p.add("/allow", problems::ALLOW_COUNT),
        }
    }
    if ctx.policy_count + 1 > super::POLICIES_PER_SYSTEM {
        p.add("", pm::POLICY_LIMIT);
    }
    if !p.0.is_empty() {
        return Err(refusal(422, "run_policy_invalid", p.0));
    }
    Ok(r.get("mode")
        .and_then(Value::as_str)
        .and_then(Mode::parse)
        .unwrap_or(Mode::Audit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn act(id: &str, name: &str, hash: Option<&str>) -> ScopeActivation {
        ScopeActivation {
            id: id.into(),
            skill_name: name.into(),
            content_hash: hash.map(str::to_owned),
            issued_seq: 0,
        }
    }

    #[test]
    fn a_selector_names_skills_by_name_and_pins_by_content_hash() {
        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let by_name = During::of(&json!({"during": {"skill": "crm-*"}})).unwrap();
        assert!(by_name.matches(&act("1", "crm-export", Some(&h1))));
        assert!(by_name.matches(&act("1", "crm-export", None)));
        assert!(!by_name.matches(&act("1", "hr-export", Some(&h1))));
        let pinned =
            During::of(&json!({"during": {"skill": "crm-export", "content_hash": h1}})).unwrap();
        assert!(pinned.matches(&act("1", "crm-export", Some(&h1))));
        // Another version of the same skill is another selector.
        assert!(!pinned.matches(&act("1", "crm-export", Some(&h2))));
        // A draft has no content identity: a pin never matches it.
        assert!(!pinned.matches(&act("1", "crm-export", None)));
    }

    #[test]
    fn closing_is_always_inside_an_allow_list_and_nothing_else_is_implied() {
        let c = Confines::of(&json!({"allow": ["mcp:crm/read_*"]})).unwrap();
        assert!(c.allows("mcp:crm/read_account"));
        assert!(c.allows(ALWAYS_ALLOWED));
        assert!(!c.allows("mcp:crm/delete_account"));
        // Not the other skill verbs: a confined skill lists what it uses.
        assert!(!c.allows("system:skills__run_script"));
        assert!(!c.allows("system:skills__load"));
        assert!(Confines::of(&json!({"allow": []})).is_none());
    }

    #[test]
    fn a_skill_glob_is_a_skill_name_with_wildcards() {
        for ok in ["crm-export", "crm-*", "?", "a1-b2"] {
            assert!(skill_glob_ok(ok), "{ok}");
        }
        for bad in ["", "CRM", "crm export", "skill:crm", &"a".repeat(129)] {
            assert!(!skill_glob_ok(bad), "{bad}");
        }
        assert!(content_hash_ok(&"0f".repeat(32)));
        assert!(!content_hash_ok(&format!("sha256:{}", "0f".repeat(32))));
        assert!(!content_hash_ok(&"0F".repeat(32)));
    }
}
