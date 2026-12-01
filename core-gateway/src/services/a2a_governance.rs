// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A2A policy: ONE evaluation for every A2A route of both protocol versions.
//!
//! A policy document can be set in three places, and all of them apply to a
//! call:
//!
//! * the caller's resource group (`resource_groups.a2a_global_governance`),
//! * every ancestor of that group, up to the root (the root's document is
//!   the tenant's; it is also what a caller with no group is judged by),
//! * the agent card the call addresses (`agent_cards.tenant_governance`).
//!
//! The document:
//!
//! ```json
//! {
//!   "capability": {"default_access": "enabled|approval_required|disabled",
//!                  "approval_timeout_seconds": 900},
//!   "data":       {"deny_classifications": ["PII", "PHI"]},
//!   "remote":     {"allowed_globs": ["https://*.partner.example/*"]}
//! }
//! ```
//!
//! ## The strictest level wins
//!
//! Each level is judged on its own and the strictest verdict is the call's:
//! a refusal anywhere refuses, else a hold anywhere holds, else the call is
//! allowed. Nothing is merged into one document first. A merge of two
//! allow-lists by the patterns they share is empty when they share none, and
//! an empty list restricts nothing: two levels that each restricted the call
//! used to cancel each other out. Judged per level, the address has to match
//! the list of every level that states one.
//!
//! ## What each control says
//!
//! * `default_access: disabled` refuses every A2A call, reading verbs
//!   included. `approval_required` holds a call that does work (a message,
//!   an invocation) for a person through the approval queue
//!   (`agent_approval::require_or_enqueue`); a call that only reads is not
//!   held. A value that is not one of the three refuses.
//! * `deny_classifications` refuses a call judged by a capability that
//!   carries one of the tags (compared without case).
//! * `allowed_globs` is about the address an OUTBOUND call leaves for. An
//!   inbound call has no remote address, so the list does not judge it. A
//!   non-empty list that names no readable pattern allows nothing.
//!
//! A document, or a part of one, that cannot be read refuses (fail closed).
//!
//! ## One place
//!
//! Every A2A route asks the action gate (`services::action_gate`), which
//! judges the policy ([`Policy::judge`]) with the caller's own grants and
//! autonomy and raises one hold for both; `tests/a2a_governance_guard.rs`
//! refuses a route that does not, and a second evaluation anywhere else.

use globset::Glob;
use serde_json::Value;
use sqlx::PgPool;

use crate::services::cache::EffectiveGroupData;

/// The action an A2A call is, to an agent's grants, to the autonomy gate and
/// on an approval.
pub const ACTION: &str = "a2a_call";

/// The message a call is refused with when its policy cannot be loaded.
pub const UNAVAILABLE_MESSAGE: &str =
    "A2A policy is unavailable; refusing the call until it can be read";

/// Where a policy document is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A resource group: the caller's own, an ancestor, or the tenant root.
    Group,
    /// The agent card the call addresses.
    Card,
}

impl Source {
    fn names(self) -> &'static str {
        match self {
            Source::Group => "Group governance",
            Source::Card => "Agent card policy",
        }
    }

    fn allow_list(self) -> &'static str {
        match self {
            Source::Group => "the group's allow-list",
            Source::Card => "the agent card's allow-list",
        }
    }
}

/// Every policy document that applies to one call, each judged on its own.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    levels: Vec<(Source, Value)>,
}

impl Policy {
    /// A policy of the given documents (`null` documents state nothing).
    pub fn of(levels: impl IntoIterator<Item = (Source, Value)>) -> Self {
        Self {
            levels: levels.into_iter().filter(|(_, v)| !v.is_null()).collect(),
        }
    }

    /// Whether no level states anything.
    pub fn is_empty(&self) -> bool {
        self.levels.is_empty()
    }

    /// The verdict on `subject`: the strictest any level gives.
    pub fn judge(&self, subject: &Subject<'_>) -> Verdict {
        let mut hold = false;
        let mut window: Option<i32> = None;
        for (source, doc) in &self.levels {
            match judge_level(*source, doc, subject) {
                Level::Refuse(reason) => return Verdict::Refuse(reason),
                Level::Hold => hold = true,
                Level::Allow => {}
            }
            // The shortest window any level states is the hold's.
            if let Some(w) = stated_window(doc) {
                window = Some(window.map_or(w, |cur| cur.min(w)));
            }
        }
        if hold {
            Verdict::Hold {
                window_seconds: window,
            }
        } else {
            Verdict::Allow
        }
    }
}

/// Which way the call goes.
#[derive(Debug, Clone, Copy)]
pub enum Direction<'a> {
    /// The call leaves for a remote agent at this address.
    Outbound { remote_url: &'a str },
    /// The call arrives for an agent this gateway serves: no remote address.
    Inbound,
}

/// What a policy is asked about.
#[derive(Debug, Clone)]
pub struct Subject<'a> {
    pub direction: Direction<'a>,
    /// `data_classification` of every capability the call is judged by (the
    /// one it names or is dispatched to). Empty for a call that addresses no
    /// capability (a reading verb).
    pub classifications: Vec<&'a Value>,
    /// Whether the call does work (a message, an invocation). Only work is
    /// held for approval; `disabled` refuses a reading call as well.
    pub work: bool,
}

/// A policy's verdict on one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Held for a person; `window_seconds` is the window the policy states.
    Hold {
        window_seconds: Option<i32>,
    },
    Refuse(String),
}

enum Level {
    Allow,
    Hold,
    Refuse(String),
}

fn stated_window(doc: &Value) -> Option<i32> {
    doc.get("capability")
        .and_then(|c| c.get("approval_timeout_seconds"))
        .and_then(Value::as_i64)
        .filter(|w| *w > 0)
        .map(|w| i32::try_from(w).unwrap_or(i32::MAX))
}

fn unreadable(source: Source, what: &str) -> Level {
    Level::Refuse(format!(
        "{} cannot be read ({what}); refusing the call",
        source.names()
    ))
}

/// The tags of one capability's `data_classification`: a list of strings, or
/// one string. `None` when it is neither (it cannot be read).
fn tags(classification: &Value) -> Option<Vec<&str>> {
    match classification {
        Value::Null => Some(Vec::new()),
        Value::String(s) => Some(vec![s.as_str()]),
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

fn judge_level(source: Source, doc: &Value, subject: &Subject<'_>) -> Level {
    let Value::Object(doc) = doc else {
        return unreadable(source, "the policy is not an object");
    };
    let mut hold = false;

    // capability.default_access
    match doc.get("capability") {
        None | Some(Value::Null) => {}
        Some(Value::Object(cap)) => match cap.get("default_access") {
            None | Some(Value::Null) => {}
            Some(Value::String(access)) => match access.as_str() {
                "enabled" => {}
                "disabled" => {
                    return Level::Refuse(format!(
                        "{} disables this capability (default_access=disabled)",
                        source.names()
                    ));
                }
                "approval_required" => hold = subject.work,
                other => {
                    return Level::Refuse(format!(
                        "{} states an access the gateway does not know \
                         (default_access={other}); refusing the call",
                        source.names()
                    ));
                }
            },
            Some(_) => return unreadable(source, "capability.default_access is not a string"),
        },
        Some(_) => return unreadable(source, "capability is not an object"),
    }

    // data.deny_classifications
    match doc.get("data") {
        None | Some(Value::Null) => {}
        Some(Value::Object(data)) => match data.get("deny_classifications") {
            None | Some(Value::Null) => {}
            Some(Value::Array(deny)) => {
                let Some(deny) = deny
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<&str>>>()
                else {
                    return unreadable(source, "data.deny_classifications is not a list of tags");
                };
                if !deny.is_empty() {
                    for classification in &subject.classifications {
                        let Some(tags) = tags(classification) else {
                            return Level::Refuse(format!(
                                "{} denies data classifications and the capability's \
                                 classification cannot be read; refusing the call",
                                source.names()
                            ));
                        };
                        for tag in tags {
                            if deny.iter().any(|d| d.eq_ignore_ascii_case(tag)) {
                                return Level::Refuse(format!(
                                    "{} denies data classification `{tag}`",
                                    source.names()
                                ));
                            }
                        }
                    }
                }
            }
            Some(_) => return unreadable(source, "data.deny_classifications is not a list"),
        },
        Some(_) => return unreadable(source, "data is not an object"),
    }

    // remote.allowed_globs: the address an outbound call leaves for.
    if let Direction::Outbound { remote_url } = subject.direction {
        match doc.get("remote") {
            None | Some(Value::Null) => {}
            Some(Value::Object(remote)) => match remote.get("allowed_globs") {
                None | Some(Value::Null) => {}
                Some(Value::Array(globs)) => {
                    // A pattern that cannot be read matches nothing, so a
                    // list of only such patterns allows nothing.
                    let allowed = globs.is_empty()
                        || globs
                            .iter()
                            .filter_map(Value::as_str)
                            .filter_map(|p| Glob::new(p).ok())
                            .any(|g| g.compile_matcher().is_match(remote_url));
                    if !allowed {
                        return Level::Refuse(format!(
                            "Remote URL `{remote_url}` is not in {}",
                            source.allow_list()
                        ));
                    }
                }
                Some(_) => return unreadable(source, "remote.allowed_globs is not a list"),
            },
            Some(_) => return unreadable(source, "remote is not an object"),
        }
    }

    if hold { Level::Hold } else { Level::Allow }
}

/// The tenant's own policy: the document of each root resource group. It is
/// what judges a caller that has no group (a caller with one reaches it
/// through its chain). An error is returned, never read as "no policy".
pub async fn tenant_root_policies(db: &PgPool, tenant_id: &str) -> Result<Vec<Value>, sqlx::Error> {
    let rows: Vec<(Option<Value>,)> = sqlx::query_as(
        "SELECT a2a_global_governance FROM resource_groups \
         WHERE tenant_id = $1 AND parent_group_id IS NULL AND is_active = true",
    )
    .bind(tenant_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(g,)| g)
        .filter(|g| !g.is_null())
        .collect())
}

/// Every policy document that applies to a call by a caller of `group` (its
/// chain; the tenant's roots when it has none) to the card whose own policy
/// is `card_policy`.
pub async fn policy_for(
    db: &PgPool,
    tenant_id: &str,
    group: Option<&EffectiveGroupData>,
    card_policy: Option<&Value>,
) -> Result<Policy, sqlx::Error> {
    let group_levels = match group {
        Some(g) => g.a2a_governance_levels.clone(),
        None => tenant_root_policies(db, tenant_id).await?,
    };
    Ok(Policy::of(
        group_levels
            .into_iter()
            .map(|doc| (Source::Group, doc))
            .chain(card_policy.cloned().map(|doc| (Source::Card, doc))),
    ))
}

/// What a hold the A2A policy asks for tells the person who answers.
pub fn hold_metadata() -> Value {
    serde_json::json!({
        "held_by": "a2a_policy",
        "policy": "capability.default_access=approval_required",
    })
}

/// What an approval of one A2A call is for: the call the approver is shown
/// (`call_arguments` of the hold) and the content its token is bound to.
pub struct ApprovalSubject {
    /// The card capability and the message, as an outbound hold shows them.
    /// An inbound hold does not store it: the message is an outside caller's
    /// input, which an input guardrail may redact before anything runs (the
    /// skill hold behind it shows the input as the guardrail left it), and
    /// the approval row never holds what a guardrail removes.
    pub shown: Value,
    /// The keyed digest the token is compared on
    /// (`agent_approval::keyring_content_binding`).
    pub binding: crate::services::agent_approval::ContentBinding,
}

/// The approval subject of a call to `card_id`'s `capability` carrying
/// `message`, the message as the caller sent it.
///
/// An approval is for the message: the card, the capability, and what the
/// message says and asks (its role, parts, metadata, `referenceTaskIds` and
/// `extensions`). Not where it lands: `messageId` is drawn anew on every
/// attempt, and the retry of a held message continues the task (and the
/// context) its hold created, so `taskId` and `contextId` differ from the
/// held attempt by design; the run the approval is bound to holds the task. The question an approval answers (card, action, run) names
/// no content, so without the binding an approval of "summarise doc 1"
/// let the same run send "wire funds" with its token. The digest is keyed:
/// the approval row holds nothing from which a message a guardrail later
/// redacts could be confirmed.
pub fn approval_subject(
    encryption: &crate::services::encryption::EncryptionService,
    card_id: &str,
    capability: Option<&str>,
    message: &Value,
) -> ApprovalSubject {
    let mut content = message.clone();
    if let Some(m) = content.as_object_mut() {
        for placement in ["messageId", "taskId", "contextId"] {
            m.remove(placement);
        }
    }
    let binding = crate::services::agent_approval::keyring_content_binding(
        encryption,
        Some(&serde_json::json!({
            "card": card_id,
            "capability": capability,
            "message": content,
        })),
    );
    ApprovalSubject {
        shown: serde_json::json!({"capability": capability, "message": message}),
        binding,
    }
}

/// The A2A protocol version a surface speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// The legacy `/v1/proxy/a2a` routes: the message is opaque JSON,
    /// relayed as it is.
    Legacy,
    /// A2A v1.0.0: a `Message` with a role and typed parts.
    V1,
}

/// The message a policy attachment's transform of an outbound hop relays:
/// the `message` member of the transformed `{"message": …}`, valid in the
/// surface's version. An `Err` names what the surface cannot carry.
pub fn relayed_message(transformed: &Value, version: Version) -> Result<Value, &'static str> {
    let Some(object) = transformed.as_object() else {
        return Err("the value is not {\"message\": …}");
    };
    let Some(message) = object.get("message") else {
        return Err("the value is not {\"message\": …}");
    };
    if object.len() != 1 {
        return Err("the value carries more than the message");
    }
    match version {
        Version::Legacy => Ok(message.clone()),
        Version::V1 => valid_v1_message(message).map(|()| message.clone()),
    }
}

/// Whether `message` is an A2A v1 `Message`: an object with a role of the
/// user or the agent and a list of typed parts (each carrying exactly one
/// of `text`, `data`, `file`, `raw` or `url`).
pub fn valid_v1_message(message: &Value) -> Result<(), &'static str> {
    let Some(m) = message.as_object() else {
        return Err("the message is not an object");
    };
    match m.get("role").and_then(Value::as_str) {
        Some("ROLE_USER" | "ROLE_AGENT" | "user" | "agent") => {}
        _ => return Err("the message's role is not the user's or the agent's"),
    }
    let Some(parts) = m.get("parts").and_then(Value::as_array) else {
        return Err("the message has no parts");
    };
    for part in parts {
        let Some(p) = part.as_object() else {
            return Err("a part is not an object");
        };
        let typed = ["text", "data", "file", "raw", "url"]
            .iter()
            .filter(|k| p.contains_key(**k))
            .count();
        if typed != 1 {
            return Err("a part is not one typed content");
        }
        if p.get("text").is_some_and(|t| !t.is_string()) {
            return Err("a text part's text is not a string");
        }
    }
    Ok(())
}

/// The kind of a relayed reply event (`kind`, or the A2A v1 `oneof` member
/// it carries, or the JSON-RPC result's).
pub fn event_kind(event: &Value) -> Option<&str> {
    if let Some(k) = event.get("kind").and_then(Value::as_str) {
        return Some(k);
    }
    if let Some(result) = event.get("result") {
        return event_kind(result);
    }
    ["task", "message", "statusUpdate", "artifactUpdate", "msg"]
        .into_iter()
        .find(|k| event.get(*k).is_some())
}

/// Whether a transformed reply event can be relayed in place of `old`: the
/// same kind of event, still an object (and, for A2A v1, a message stays a
/// valid message).
pub fn check_relayed_event(old: &Value, new: &Value, version: Version) -> Result<(), &'static str> {
    if old.is_object() != new.is_object() {
        return Err("the event is no longer of its shape");
    }
    if event_kind(old) != event_kind(new) {
        return Err("the event's kind changed");
    }
    if version == Version::V1 {
        for key in ["message", "msg"] {
            if let Some(m) = new.get(key) {
                valid_v1_message(m)?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Declared task prices
// ---------------------------------------------------------------------------

/// The declared price of an A2A request at a card (`agent_cards.task_pricing`).
///
/// A task is charged once, on the request that creates it: a message that
/// names no task. A message on an existing task, a read, a cancel or a
/// subscription creates none and is not priceable. A request that continues
/// a verified delegation chain arrives from a hop the sending gateway already
/// charged at this card, so the receiving route does not charge it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskPrice {
    /// The task's price; `None`: the request is not priceable.
    pub price: Option<crate::services::tool_pricing::ToolPrice>,
    /// The card skill the task is for (the request's, else the card's only
    /// skill); `default` when it names none.
    pub item: String,
}

impl TaskPrice {
    /// A request that creates no task (or was charged on another hop).
    pub fn not_priceable() -> Self {
        Self {
            price: None,
            item: String::new(),
        }
    }

    /// What the request states to the run controls.
    pub fn step_price<'a>(
        &'a self,
        card_id: &'a str,
        card_name: &'a str,
    ) -> crate::services::tool_pricing::StepPrice<'a> {
        match self.price {
            Some(price) => crate::services::tool_pricing::StepPrice::of(
                crate::services::tool_pricing::PriceKind::A2aTask,
                price,
                card_id,
                card_name,
                &self.item,
            ),
            None => crate::services::tool_pricing::StepPrice::NotPriceable,
        }
    }
}

/// Whether an A2A message creates a task: it names no task (`taskId`, or
/// `task_id` in the legacy dialect), at its top or inside `message`.
pub fn message_creates_task(message: &Value) -> bool {
    let names_task = |v: &Value| {
        ["taskId", "task_id"]
            .iter()
            .any(|k| v.get(k).is_some_and(|t| !t.is_null()))
    };
    !(names_task(message) || message.get("message").is_some_and(names_task))
}

/// The card skill a message names (`metadata.skill_id`, at its top or inside
/// `message`).
pub fn message_skill_id(message: &Value) -> Option<&str> {
    fn of(v: &Value) -> Option<&str> {
        v.get("metadata")
            .and_then(|m| m.get("skill_id"))
            .and_then(Value::as_str)
    }
    of(message).or_else(|| message.get("message").and_then(of))
}

/// The ids of a card's skills (`skills[*].id`).
pub fn card_skill_ids(card_json: &Value) -> Vec<&str> {
    card_json
        .get("skills")
        .and_then(Value::as_array)
        .map(|skills| {
            skills
                .iter()
                .filter_map(|s| s.get("id").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

/// The price of a request at a card whose compiled `task_pricing` is
/// `pricing`: `creates_task` says whether the request creates a task,
/// `skill_id` the card skill it names.
pub fn task_price(
    pricing: &crate::services::tool_pricing::CompiledTaskPricing,
    card_json: &Value,
    skill_id: Option<&str>,
    creates_task: bool,
) -> TaskPrice {
    if !creates_task {
        return TaskPrice::not_priceable();
    }
    let skills = card_skill_ids(card_json);
    let skill = crate::services::tool_pricing::task_skill_id(skill_id, &skills);
    TaskPrice {
        price: Some(pricing.task(skill)),
        item: skill.unwrap_or("default").to_owned(),
    }
}

/// How a task-creating request went, for a price charged on success: a 2xx
/// answer with no JSON-RPC error whose task did not fail or get rejected.
pub fn task_answer(status: u16, body: &[u8]) -> crate::services::tool_pricing::Answer {
    use crate::services::tool_pricing::Answer;
    if !(200..300).contains(&status) {
        return Answer::Error;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(body)
        && v.get("error").is_some_and(|e| !e.is_null())
    {
        return Answer::Error;
    }
    match crate::services::a2a_task_state::from_reply(body).as_deref() {
        Some("failed" | "rejected") => Answer::Error,
        _ => Answer::Success,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_transformed_hop_relays_a_valid_message_of_its_version() {
        use super::{Version, relayed_message};
        use serde_json::json;
        let v1 = json!({"message": {"role": "ROLE_USER", "messageId": "m",
            "parts": [{"text": "hi"}]}});
        assert!(relayed_message(&v1, Version::V1).is_ok());
        for bad in [
            json!({"message": {"role": "robot", "parts": []}}),
            json!({"message": {"role": "ROLE_USER"}}),
            json!({"message": {"role": "ROLE_USER", "parts": [{"text": "a", "data": {}}]}}),
            json!({"message": {"role": "ROLE_USER", "parts": [{"text": 3}]}}),
            json!({"msg": {}}),
            json!({"message": {}, "extra": 1}),
            json!("text"),
        ] {
            assert!(relayed_message(&bad, Version::V1).is_err(), "{bad}");
        }
        assert_eq!(
            relayed_message(&json!({"message": {"text": "x"}}), Version::Legacy).unwrap(),
            json!({"text": "x"})
        );
    }

    #[test]
    fn a_transformed_reply_event_keeps_its_kind() {
        use super::{Version, check_relayed_event};
        use serde_json::json;
        let old = json!({"kind": "status-update", "status": {}});
        assert!(
            check_relayed_event(&old, &json!({"kind": "status-update"}), Version::Legacy).is_ok()
        );
        assert!(
            check_relayed_event(&old, &json!({"kind": "artifact-update"}), Version::Legacy)
                .is_err()
        );
        assert!(check_relayed_event(&old, &json!("x"), Version::Legacy).is_err());
        let v1 = json!({"msg": {"role": "ROLE_AGENT", "parts": [{"text": "a"}]}});
        assert!(
            check_relayed_event(
                &v1,
                &json!({"msg": {"role": "ROLE_AGENT", "parts": []}}),
                Version::V1
            )
            .is_ok()
        );
        assert!(check_relayed_event(&v1, &json!({"msg": {"parts": []}}), Version::V1).is_err());
    }

    use super::*;
    use serde_json::json;

    fn inbound<'a>(classifications: Vec<&'a Value>) -> Subject<'a> {
        Subject {
            direction: Direction::Inbound,
            classifications,
            work: true,
        }
    }

    fn outbound(url: &str) -> Subject<'_> {
        Subject {
            direction: Direction::Outbound { remote_url: url },
            classifications: Vec::new(),
            work: true,
        }
    }

    fn group(doc: Value) -> (Source, Value) {
        (Source::Group, doc)
    }

    fn refused(v: &Verdict) -> bool {
        matches!(v, Verdict::Refuse(_))
    }

    #[test]
    fn no_policy_allows() {
        assert!(Policy::default().is_empty());
        assert!(Policy::of([group(Value::Null)]).is_empty());
        assert_eq!(
            Policy::of([group(json!({}))]).judge(&inbound(vec![])),
            Verdict::Allow
        );
    }

    #[test]
    fn the_strictest_access_of_any_level_wins_in_either_order() {
        let enabled = json!({"capability": {"default_access": "enabled"}});
        let hold = json!({"capability": {"default_access": "approval_required"}});
        let disabled = json!({"capability": {"default_access": "disabled"}});
        for levels in [
            [enabled.clone(), hold.clone()],
            [hold.clone(), enabled.clone()],
        ] {
            assert_eq!(
                Policy::of(levels.map(group)).judge(&inbound(vec![])),
                Verdict::Hold {
                    window_seconds: None
                }
            );
        }
        for levels in [[hold.clone(), disabled.clone()], [disabled, hold]] {
            assert!(refused(
                &Policy::of(levels.map(group)).judge(&inbound(vec![]))
            ));
        }
    }

    #[test]
    fn the_shortest_stated_window_is_the_holds() {
        let p = Policy::of([
            group(json!({"capability": {"default_access": "approval_required",
                                        "approval_timeout_seconds": 300}})),
            group(json!({"capability": {"approval_timeout_seconds": 120}})),
            (
                Source::Card,
                json!({"capability": {"approval_timeout_seconds": 900}}),
            ),
        ]);
        assert_eq!(
            p.judge(&inbound(vec![])),
            Verdict::Hold {
                window_seconds: Some(120)
            }
        );
    }

    #[test]
    fn a_read_is_refused_by_disabled_and_not_held_by_approval_required() {
        let read = Subject {
            direction: Direction::Inbound,
            classifications: Vec::new(),
            work: false,
        };
        let hold = Policy::of([group(
            json!({"capability": {"default_access": "approval_required"}}),
        )]);
        assert_eq!(hold.judge(&read), Verdict::Allow);
        let disabled = Policy::of([group(json!({"capability": {"default_access": "disabled"}}))]);
        assert!(refused(&disabled.judge(&read)));
    }

    #[test]
    fn an_unknown_or_unreadable_access_refuses() {
        for doc in [
            json!({"capability": {"default_access": "audit_only"}}),
            json!({"capability": {"default_access": 1}}),
            json!({"capability": "disabled"}),
            json!("disabled"),
            json!([]),
        ] {
            assert!(
                refused(&Policy::of([group(doc.clone())]).judge(&inbound(vec![]))),
                "{doc}"
            );
        }
    }

    #[test]
    fn every_levels_denied_tags_apply_without_case() {
        let p = Policy::of([
            group(json!({"data": {"deny_classifications": ["pii"]}})),
            (
                Source::Card,
                json!({"data": {"deny_classifications": ["Secret"]}}),
            ),
        ]);
        let pii = json!(["PII"]);
        let secret = json!("SECRET");
        let public = json!(["public"]);
        assert_eq!(
            p.judge(&inbound(vec![&pii])),
            Verdict::Refuse("Group governance denies data classification `PII`".into())
        );
        assert_eq!(
            p.judge(&inbound(vec![&public, &secret])),
            Verdict::Refuse("Agent card policy denies data classification `SECRET`".into())
        );
        assert_eq!(p.judge(&inbound(vec![&public])), Verdict::Allow);
        assert_eq!(p.judge(&inbound(vec![])), Verdict::Allow);
    }

    #[test]
    fn a_classification_that_cannot_be_read_refuses_only_under_a_deny_list() {
        let odd = json!({"level": "PII"});
        let deny = Policy::of([group(json!({"data": {"deny_classifications": ["pii"]}}))]);
        assert!(refused(&deny.judge(&inbound(vec![&odd]))));
        let none = Policy::of([group(json!({"data": {"deny_classifications": []}}))]);
        assert_eq!(none.judge(&inbound(vec![&odd])), Verdict::Allow);
        let unreadable = Policy::of([group(json!({"data": {"deny_classifications": [1]}}))]);
        assert!(refused(&unreadable.judge(&inbound(vec![]))));
    }

    #[test]
    fn the_address_must_match_every_level_that_states_a_list() {
        let parent = json!({"remote": {"allowed_globs": ["https://*.partner.example/*"]}});
        let child = json!({"remote": {"allowed_globs": ["https://a.partner.example/*"]}});
        let p = Policy::of([group(parent.clone()), group(child)]);
        assert_eq!(
            p.judge(&outbound("https://a.partner.example/a2a")),
            Verdict::Allow
        );
        assert!(refused(
            &p.judge(&outbound("https://b.partner.example/a2a"))
        ));

        // Two lists with no pattern in common: nothing matches both. They
        // do not cancel out into "unrestricted".
        let other = json!({"remote": {"allowed_globs": ["https://other.example/*"]}});
        for levels in [[parent.clone(), other.clone()], [other, parent.clone()]] {
            let p = Policy::of(levels.map(group));
            assert!(refused(
                &p.judge(&outbound("https://a.partner.example/a2a"))
            ));
            assert!(refused(&p.judge(&outbound("https://other.example/a2a"))));
        }

        // A level with an empty list states nothing.
        let p = Policy::of([
            group(parent),
            group(json!({"remote": {"allowed_globs": []}})),
        ]);
        assert_eq!(
            p.judge(&outbound("https://a.partner.example/a2a")),
            Verdict::Allow
        );
    }

    #[test]
    fn a_list_with_no_readable_pattern_allows_nothing() {
        for globs in [json!(["http://[bad"]), json!([7]), json!("https://*")] {
            let p = Policy::of([group(json!({"remote": {"allowed_globs": globs}}))]);
            assert!(
                refused(&p.judge(&outbound("https://a.example/a2a"))),
                "{globs}"
            );
        }
    }

    #[test]
    fn an_allow_list_says_nothing_about_an_inbound_call() {
        let p = Policy::of([group(
            json!({"remote": {"allowed_globs": ["https://partner.example/*"]}}),
        )]);
        assert_eq!(p.judge(&inbound(vec![])), Verdict::Allow);
        // Not even an unreadable one: there is no address to compare.
        let p = Policy::of([group(json!({"remote": {"allowed_globs": ["http://[bad"]}}))]);
        assert_eq!(p.judge(&inbound(vec![])), Verdict::Allow);
    }

    #[test]
    fn the_refusal_names_where_the_list_is_set() {
        let p = Policy::of([(
            Source::Card,
            json!({"remote": {"allowed_globs": ["https://partner.example/*"]}}),
        )]);
        assert_eq!(
            p.judge(&outbound("https://x.example/a2a")),
            Verdict::Refuse(
                "Remote URL `https://x.example/a2a` is not in the agent card's allow-list".into()
            )
        );
    }

    #[test]
    fn a_task_is_priced_once_on_the_request_that_creates_it() {
        use crate::services::tool_pricing::{ChargeOn, Price, StepPrice, ToolPrice, compile_task};
        let pricing = compile_task(Some(&serde_json::json!({
            "currency": "USD", "default_per_task": 0.5,
            "skills": {"fraud_screen": {"per_task": 1.2, "charge_on": "success"}}
        })));
        let card = serde_json::json!({"skills": [{"id": "fraud_screen"}, {"id": "ping"}]});
        let new = serde_json::json!({"message": {"messageId": "m1", "metadata": {"skill_id": "fraud_screen"}}});
        assert!(message_creates_task(&new));
        let price = task_price(&pricing, &card, message_skill_id(&new), true);
        assert_eq!(
            price.price,
            Some(ToolPrice::Priced(Price {
                micros: 1_200_000,
                charge_on: ChargeOn::Success,
                list: crate::services::tool_pricing::ListPrice::usd(1_200_000),
            }))
        );
        assert_eq!(price.item, "fraud_screen");
        let follow_up = serde_json::json!({"message": {"messageId": "m2", "taskId": "t-1"}});
        assert!(!message_creates_task(&follow_up));
        let none = task_price(&pricing, &card, None, message_creates_task(&follow_up));
        assert_eq!(none.step_price("c", "n"), StepPrice::NotPriceable);
        let unnamed = task_price(&pricing, &card, None, true);
        assert_eq!(unnamed.item, "default");
    }

    #[test]
    fn a_failed_task_is_an_error_answer() {
        use crate::services::tool_pricing::Answer;
        assert_eq!(
            task_answer(
                200,
                br#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"}}}"#
            ),
            Answer::Success
        );
        assert_eq!(
            task_answer(200, br#"{"task":{"status":{"state":"TASK_STATE_FAILED"}}}"#),
            Answer::Error
        );
        assert_eq!(
            task_answer(200, br#"{"jsonrpc":"2.0","id":1,"error":{"code":-1}}"#),
            Answer::Error
        );
        assert_eq!(task_answer(502, b"{}"), Answer::Error);
    }
}
