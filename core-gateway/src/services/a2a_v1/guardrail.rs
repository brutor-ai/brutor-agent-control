// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Shared guardrail glue used by both the inbound A2A v1.0 routes
//! (`routes::a2a_v1`) and the outbound delegation route
//! (`routes::a2a`). Keeps the guardrail surface, the structured
//! `PolicyBlocked` error envelope and the `proxy_guardrail_blocks_total`
//! metric in a single place so both directions stay symmetric.

use serde_json::Value;

use crate::models::auth::AuthContext;
use crate::services::SharedState;
use crate::services::a2a_v1::errors::{A2aError, A2aErrorKind};
use crate::services::a2a_v1::{Artifact, Message, Part, PartContent, Task};
use crate::services::{guardrails, proxy_metrics};

/// Every text part of `parts`, in order: the slots a redaction is written
/// back into.
fn text_parts(parts: &[Part]) -> impl Iterator<Item = &str> {
    parts.iter().filter_map(|p| match &p.content {
        PartContent::Text(t) => Some(t.as_str()),
        _ => None,
    })
}

fn text_parts_mut(parts: &mut [Part]) -> impl Iterator<Item = &mut String> {
    parts.iter_mut().filter_map(|p| match &mut p.content {
        PartContent::Text(t) => Some(t),
        _ => None,
    })
}

use crate::services::guardrails::write_back::{join, splice, split_back};

/// The refusal of a guardrail redaction that cannot be written back into
/// the content it was made for (the detector changed its line structure,
/// two keys would merge): the content is refused, never passed on
/// unredacted.
pub fn redaction_unwritable(surface: &'static str) -> A2aError {
    A2aError::new(
        A2aErrorKind::PolicyBlocked,
        "the guardrail's redaction cannot be written back into the content, so it is refused",
    )
    .with_metadata("surface", surface)
    .with_metadata(
        "check",
        crate::services::guardrails::write_back::UNWRITABLE_CHECK,
    )
}

/// The scanned slots of a free-form JSON value, in order: an object's
/// keys, each followed by its value's slots; an array's entries; every
/// string; every number (its JSON text). Everything in the value that
/// carries content is a slot, so nothing leaves unscanned, and
/// [`apply_outbound_redactions`] writes every slot back.
fn json_slots(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Array(arr) => {
            for x in arr {
                json_slots(x, out);
            }
        }
        Value::Object(map) => {
            for (k, x) in map {
                out.push(k.clone());
                json_slots(x, out);
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

/// `v` rebuilt with each slot's redacted text, in [`json_slots`] order. A
/// number whose text is unchanged stays a number; a redacted one becomes
/// the redacted string. `None` when two keys of one object would be
/// written to the same name (one would silently overwrite the other).
fn json_rewrite(v: &Value, written: &mut std::vec::IntoIter<String>) -> Option<Value> {
    Some(match v {
        Value::String(_) => Value::String(written.next()?),
        Value::Number(n) => {
            let text = written.next()?;
            if text == n.to_string() {
                Value::Number(n.clone())
            } else {
                Value::String(text)
            }
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| json_rewrite(x, written))
                .collect::<Option<_>>()?,
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (_, x) in map {
                let key = written.next()?;
                let value = json_rewrite(x, written)?;
                if out.insert(key, value).is_some() {
                    tracing::warn!(
                        target: "guardrails",
                        "Redaction merges two keys of one object; the content is withheld",
                    );
                    return None;
                }
            }
            Value::Object(out)
        }
        Value::Bool(_) | Value::Null => v.clone(),
    })
}

/// Concatenate every text part on a Message into a single string for
/// guardrail scanning. Non-text parts (raw bytes, URLs, structured
/// data) are intentionally skipped — guardrail providers are
/// text-oriented, and a binary attachment is best treated as
/// out-of-scope rather than fed through banned-words / Lakera.
pub fn message_text(msg: &Message) -> String {
    join(text_parts(&msg.parts))
}

/// Concatenate every text part on an [`Artifact`] into one string,
/// mirroring [`message_text`]. Used by the output-guardrail path to
/// scan an artifact we're about to return to an external caller.
pub fn artifact_text(artifact: &Artifact) -> String {
    join(text_parts(&artifact.parts))
}

/// Splice `redacted` text back into a single [`Artifact`], the inverse of
/// [`artifact_text`] ([`splice`]). `false`: nothing was written, and the
/// caller withholds the artifact.
#[must_use = "a redaction that is not written back leaves the original content in place"]
pub fn apply_artifact_redactions(artifact: &mut Artifact, redacted: &str) -> bool {
    splice(
        text_parts_mut(&mut artifact.parts).collect(),
        redacted,
        "a2a_outbound",
    )
}

/// Extract the scannable OUTPUT text for a [`Task`] result we're about
/// to hand back to an external caller: every text part of every
/// artifact, followed by the status message's text parts, joined with
/// `\n` ([`apply_task_output_redactions`] is its inverse).
///
/// History is NOT included: it carries the *inbound* messages, judged on
/// the `a2a_inbound` input surface (a stored task's history is judged
/// there again when it is read).
pub fn task_output_text(task: &Task) -> String {
    let artifacts = task.artifacts.iter().flat_map(|a| text_parts(&a.parts));
    let status = task
        .status
        .message
        .iter()
        .flat_map(|m| text_parts(&m.parts));
    join(artifacts.chain(status))
}

/// Splice `redacted` text back into a [`Task`]'s output (artifacts, then
/// the status message), the inverse of [`task_output_text`]
/// ([`splice`]). `false`: nothing was written, and the caller withholds
/// the output.
#[must_use = "a redaction that is not written back leaves the original content in place"]
pub fn apply_task_output_redactions(task: &mut Task, redacted: &str) -> bool {
    let mut slots: Vec<&mut String> = Vec::new();
    for artifact in &mut task.artifacts {
        slots.extend(text_parts_mut(&mut artifact.parts));
    }
    if let Some(msg) = &mut task.status.message {
        slots.extend(text_parts_mut(&mut msg.parts));
    }
    splice(slots, redacted, "a2a_outbound")
}

/// The scannable text of a free-form JSON payload (the legacy A2A
/// routes' messages and answers, a skill's input): every slot of
/// [`json_slots`] (keys, strings, numbers), an empty one included, joined
/// with `\n`. [`apply_outbound_redactions`] is its exact inverse. The
/// false-positive rate (matching e.g. URL fragments or key names) is
/// acceptable: the policy is opt-in per tenant.
pub fn extract_outbound_text(payload: &Value) -> String {
    let mut slots = Vec::new();
    json_slots(payload, &mut slots);
    join(slots.iter().map(String::as_str))
}

/// Outcome of an A2A guardrail check from the caller's
/// perspective. `Pass` means forward the original body
/// unchanged; `Redacted(text)` means the detector rewrote one or
/// more substrings and the caller MUST splice the new text back
/// into the request body (via `apply_message_redactions` for
/// strongly-typed inbound `Message`, or `apply_outbound_redactions`
/// for the free-form outbound JSON `Value`). Block is signalled
/// via `Err` and never reaches the caller as `Ok`.
#[derive(Debug, Clone)]
pub enum CheckResult {
    Pass,
    Redacted(String),
}

/// Apply tenant guardrails to a chunk of A2A message text. Loads the
/// caller's effective guardrail configs (Agent Card → bound user/group)
/// then runs `guardrails::check_input` with the supplied surface
/// (`"a2a_inbound"` or `"a2a_outbound"`).
///
/// On block: emits the `proxy_guardrail_blocks_total{surface=…}`
/// metric + a warn log, then returns a v1.0 `PolicyBlocked` structured
/// error with `surface`, `check`, `config` metadata so the calling
/// agent can surface the refusal to its operator.
///
/// On redact: returns `Ok(CheckResult::Redacted(new_text))`. The
/// caller MUST splice the new text back into the request body —
/// otherwise the redaction is a no-op. The splice helpers
/// (`apply_message_redactions` / `apply_outbound_redactions`) do
/// the body-shape-specific work.
///
/// On internal failure (DB hiccup loading configs): fail-open with a
/// warn log, matching the LLM/MCP path's behaviour. A transient DB
/// problem must not take down legitimate A2A traffic.
pub async fn check(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    text: &str,
    surface: &'static str,
) -> Result<CheckResult, A2aError> {
    run(state, auth_ctx, tenant_id, text, surface, Direction::Input).await
}

/// OUTPUT-direction counterpart of [`check`]. Runs the tenant's
/// OUTPUT guardrails (each check's `*_output_enabled` toggle) over a
/// chunk of A2A *response* / *artifact* text. Same block / redact
/// contract as [`check`]:
///
///   * the dispatch RESULT we return to an external caller — checked
///     on the `a2a_outbound` surface (data LEAVING our tenant);
///   * the peer's RESPONSE relayed back from an outbound call —
///     checked on the `a2a_inbound` surface (data ENTERING our
///     tenant).
///
/// On block the caller MUST refuse the response with the
/// A2A-appropriate error frame (it must never forward the offending
/// text). On `Redacted` the caller splices the rewritten text back
/// into the response body before returning it.
pub async fn check_output(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    text: &str,
    surface: &'static str,
) -> Result<CheckResult, A2aError> {
    run(state, auth_ctx, tenant_id, text, surface, Direction::Output).await
}

/// Which guardrail direction (input vs output) the orchestrator
/// should evaluate. Kept private — callers pick via [`check`] /
/// [`check_output`].
#[derive(Debug, Clone, Copy)]
enum Direction {
    Input,
    Output,
}

/// Shared core for [`check`] and [`check_output`]. Loads the
/// caller's effective guardrail configs (Agent Card → bound
/// user/group) then runs the input- or output-direction
/// orchestrator with the supplied surface. Same fail-closed-on-DB-error
/// and block/redact envelope for both directions.
async fn run(
    state: &SharedState,
    auth_ctx: &AuthContext,
    tenant_id: &str,
    text: &str,
    surface: &'static str,
    direction: Direction,
) -> Result<CheckResult, A2aError> {
    if text.is_empty() {
        return Ok(CheckResult::Pass);
    }

    let configs = match state
        .guardrails_cache
        .get_configs(
            tenant_id,
            auth_ctx.guardrail_user_id().as_deref(),
            auth_ctx.guardrail_group_id(),
            &state.db,
        )
        .await
    {
        Ok(c) => c,
        // Fail closed. A message the gateway cannot check is refused,
        // never passed as if it had been checked and found clean.
        Err(e) => {
            tracing::error!(error = %e, surface = %surface, "guardrail configs unavailable for A2A; refusing (fail closed)");
            proxy_metrics::record_guardrail_block(surface, "guardrails_unavailable");
            return Err(A2aError::new(
                A2aErrorKind::GuardrailsUnavailable,
                "guardrails_unavailable: the gateway cannot load this tenant's guardrails, so it cannot check the message",
            )
            .with_metadata("surface", surface)
            .with_metadata("check", "guardrails_unavailable"));
        }
    };

    if configs.is_empty() {
        return Ok(CheckResult::Pass);
    }

    let outcome = match direction {
        Direction::Input => {
            guardrails::check_input(
                text,
                &configs,
                surface,
                &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
            )
            .await
        }
        Direction::Output => {
            guardrails::check_output(
                text,
                &configs,
                surface,
                &state.http_client(crate::services::tenant_networks::Purpose::Guardrails),
            )
            .await
        }
    };

    match outcome {
        guardrails::CheckOutcome::Block(violation) => {
            tracing::warn!(
                guardrail = %violation.config_name,
                check = %violation.check,
                surface = %surface,
                "A2A guardrail violation — 403 returned"
            );
            proxy_metrics::record_guardrail_block(surface, &violation.check);

            Err(A2aError::new(
                A2aErrorKind::PolicyBlocked,
                format!(
                    "Request blocked by tenant guardrail '{}' (check={})",
                    violation.config_name, violation.check
                ),
            )
            .with_metadata("surface", surface)
            .with_metadata("check", violation.check)
            .with_metadata("config", violation.config_name))
        }
        guardrails::CheckOutcome::Redacted {
            content: redacted,
            warnings,
        } => {
            for w in &warnings {
                tracing::warn!(
                    target: "guardrails",
                    check = %w.check,
                    surface = %surface,
                    "{}",
                    w.message
                );
            }
            Ok(CheckResult::Redacted(redacted))
        }
        guardrails::CheckOutcome::Warn { warnings } => {
            for w in &warnings {
                tracing::warn!(
                    target: "guardrails",
                    check = %w.check,
                    surface = %surface,
                    "{}",
                    w.message
                );
            }
            Ok(CheckResult::Pass)
        }
        guardrails::CheckOutcome::Pass => Ok(CheckResult::Pass),
    }
}

/// Splice `redacted` text back into an A2A `Message`, the inverse of
/// [`message_text`] ([`splice`]). Non-text parts (bytes, URLs,
/// structured data) pass through unchanged. `false`: nothing was written,
/// and the caller refuses or withholds the message.
#[must_use = "a redaction that is not written back leaves the original content in place"]
pub fn apply_message_redactions(msg: &mut Message, redacted: &str) -> bool {
    splice(text_parts_mut(&mut msg.parts).collect(), redacted, "a2a")
}

/// Write `redacted` back into a free-form JSON payload, the inverse of
/// [`extract_outbound_text`]: every string, number and key takes its
/// redacted text. `false`, and nothing written, when the redaction cannot
/// be mapped back ([`split_back`], or two keys would merge): the caller
/// refuses the content, never passes the original on.
#[must_use = "a redaction that is not written back leaves the original content in place"]
pub fn apply_outbound_redactions(payload: &mut Value, redacted: &str) -> bool {
    let mut slots = Vec::new();
    json_slots(payload, &mut slots);
    let Some(written) = split_back(slots.iter().map(String::as_str), redacted, "a2a_outbound")
    else {
        return false;
    };
    let mut written = written.into_iter();
    match json_rewrite(payload, &mut written) {
        Some(rebuilt) if written.next().is_none() => {
            *payload = rebuilt;
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::a2a_v1::{Message, Part, PartContent, Role};
    use serde_json::json;

    fn msg(parts: Vec<Part>) -> Message {
        Message {
            message_id: "m1".to_string(),
            context_id: None,
            task_id: None,
            role: Role::RoleUser,
            parts,
            metadata: None,
            extensions: vec![],
            reference_task_ids: vec![],
        }
    }

    fn text_part(t: &str) -> Part {
        Part {
            content: PartContent::Text(t.to_string()),
            metadata: None,
            filename: None,
            media_type: None,
        }
    }

    #[test]
    fn message_text_concatenates_text_parts() {
        let m = msg(vec![text_part("hello"), text_part("world")]);
        assert_eq!(message_text(&m), "hello\nworld");
    }

    #[test]
    fn message_text_skips_non_text_parts() {
        let m = msg(vec![
            text_part("kept"),
            Part {
                content: PartContent::Url("https://x.example".to_string()),
                metadata: None,
                filename: None,
                media_type: None,
            },
            text_part("also-kept"),
        ]);
        assert_eq!(message_text(&m), "kept\nalso-kept");
    }

    #[test]
    fn message_text_empty_for_no_text_parts() {
        let m = msg(vec![Part {
            content: PartContent::Raw(vec![1, 2, 3]),
            metadata: None,
            filename: None,
            media_type: None,
        }]);
        assert_eq!(message_text(&m), "");
    }

    // ── output extraction + splice (G10) ────────────────────────────

    fn artifact(parts: Vec<Part>) -> Artifact {
        Artifact {
            artifact_id: "a1".to_string(),
            name: None,
            description: None,
            parts,
            metadata: None,
            extensions: vec![],
        }
    }

    fn task_with(artifacts: Vec<Artifact>, status_msg: Option<Message>) -> Task {
        use crate::services::a2a_v1::{TaskState, TaskStatus};
        Task {
            id: "t1".to_string(),
            context_id: Some("c1".to_string()),
            status: TaskStatus {
                state: TaskState::TaskStateCompleted,
                message: status_msg,
                timestamp: None,
            },
            artifacts,
            history: vec![],
            metadata: None,
        }
    }

    #[test]
    fn artifact_text_concatenates_text_parts() {
        let a = artifact(vec![text_part("one"), text_part("two")]);
        assert_eq!(artifact_text(&a), "one\ntwo");
    }

    #[test]
    fn task_output_text_walks_artifacts_then_status() {
        let t = task_with(
            vec![
                artifact(vec![text_part("art-a"), text_part("art-b")]),
                artifact(vec![text_part("art-c")]),
            ],
            Some(msg(vec![text_part("status-msg")])),
        );
        // Artifacts first (each part in order), then status message.
        assert_eq!(task_output_text(&t), "art-a\nart-b\nart-c\nstatus-msg");
    }

    #[test]
    fn task_output_text_excludes_history() {
        // History carries inbound messages (already scanned on input);
        // it must NOT appear in the output text.
        let mut t = task_with(vec![], Some(msg(vec![text_part("only-status")])));
        t.history = vec![msg(vec![text_part("inbound-secret")])];
        assert_eq!(task_output_text(&t), "only-status");
    }

    #[test]
    fn apply_artifact_redactions_overwrites_in_order() {
        let mut a = artifact(vec![text_part("one"), text_part("two")]);
        assert!(apply_artifact_redactions(&mut a, "ONE\nTWO"));
        let texts: Vec<&str> = a
            .parts
            .iter()
            .filter_map(|p| match &p.content {
                PartContent::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, vec!["ONE", "TWO"]);
    }

    #[test]
    fn apply_artifact_redactions_no_op_on_split_mismatch() {
        let mut a = artifact(vec![text_part("one"), text_part("two")]);
        assert!(!apply_artifact_redactions(&mut a, "single"));
        assert!(matches!(&a.parts[0].content, PartContent::Text(t) if t == "one"));
    }

    #[test]
    fn apply_task_output_redactions_overwrites_artifacts_then_status() {
        let mut t = task_with(
            vec![artifact(vec![text_part("art-a")])],
            Some(msg(vec![text_part("status-msg")])),
        );
        assert!(apply_task_output_redactions(&mut t, "ART-A\nSTATUS-MSG"));
        assert!(matches!(&t.artifacts[0].parts[0].content, PartContent::Text(x) if x == "ART-A"));
        let sm = t.status.message.unwrap();
        assert!(matches!(&sm.parts[0].content, PartContent::Text(x) if x == "STATUS-MSG"));
    }

    #[test]
    fn apply_task_output_redactions_no_op_on_split_mismatch() {
        let mut t = task_with(
            vec![artifact(vec![text_part("art-a")])],
            Some(msg(vec![text_part("status-msg")])),
        );
        // One redacted line vs. two text slots → no-op.
        assert!(!apply_task_output_redactions(&mut t, "only-one"));
        assert!(matches!(&t.artifacts[0].parts[0].content, PartContent::Text(x) if x == "art-a"));
    }

    /// A redaction of a text part that spans several lines is written back
    /// into that part. The splice split the redacted text on every newline
    /// and wanted one piece per part, so a multi-line answer never matched
    /// and was relayed unredacted.
    #[test]
    fn a_multi_line_text_part_is_redacted_in_place() {
        let mut t = task_with(
            vec![artifact(vec![text_part("line one\nsecret 4242")])],
            Some(msg(vec![text_part("status")])),
        );
        let redacted = task_output_text(&t).replace("4242", "[REDACTED]");
        assert!(apply_task_output_redactions(&mut t, &redacted));
        assert!(
            matches!(&t.artifacts[0].parts[0].content, PartContent::Text(x) if x == "line one\nsecret [REDACTED]")
        );
        let sm = t.status.message.unwrap();
        assert!(matches!(&sm.parts[0].content, PartContent::Text(x) if x == "status"));

        let mut a = artifact(vec![text_part("a\nb 4242"), text_part("c")]);
        let redacted = artifact_text(&a).replace("4242", "[R]");
        assert!(apply_artifact_redactions(&mut a, &redacted));
        assert!(matches!(&a.parts[0].content, PartContent::Text(x) if x == "a\nb [R]"));
        assert!(matches!(&a.parts[1].content, PartContent::Text(x) if x == "c"));
    }

    /// An empty text part keeps its place: the extractor left it out of the
    /// joined text, so the splice saw one piece too few and wrote nothing.
    #[test]
    fn an_empty_text_part_keeps_its_place_in_a_redaction() {
        let mut m = msg(vec![text_part(""), text_part("secret 4242")]);
        let redacted = message_text(&m).replace("4242", "[R]");
        assert!(apply_message_redactions(&mut m, &redacted));
        assert!(matches!(&m.parts[0].content, PartContent::Text(x) if x.is_empty()));
        assert!(matches!(&m.parts[1].content, PartContent::Text(x) if x == "secret [R]"));
    }

    #[test]
    fn extract_outbound_text_walks_nested_json() {
        let v = json!({
            "message": {
                "parts": [{ "text": "hello" }, { "text": "world" }],
                "metadata": { "user_note": "extra" }
            },
            "ignored_int": 42,
            "ignored_bool": true,
        });
        let out = extract_outbound_text(&v);
        assert!(out.contains("hello"));
        assert!(out.contains("world"));
        assert!(out.contains("extra"));
    }

    /// Keys and numbers carry content (an e-mail as a key, a card number
    /// as a number) and are scanned; only booleans and nulls are not.
    #[test]
    fn extract_outbound_text_scans_keys_and_numbers() {
        let v = json!({"a": 1, "b": [2, 3], "c": null});
        assert_eq!(extract_outbound_text(&v), "a\n1\nb\n2\n3\nc");
        assert_eq!(extract_outbound_text(&json!([true, null])), "");
    }

    // ── apply_message_redactions ────────────────────────────────────

    #[test]
    fn apply_message_redactions_overwrites_text_parts_in_order() {
        let mut m = msg(vec![
            text_part("alpha"),
            text_part("beta"),
            text_part("gamma"),
        ]);
        let redacted = "ALPHA\nBETA\nGAMMA";
        assert!(apply_message_redactions(&mut m, redacted));
        let texts: Vec<&str> = m
            .parts
            .iter()
            .filter_map(|p| match &p.content {
                PartContent::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, vec!["ALPHA", "BETA", "GAMMA"]);
    }

    #[test]
    fn apply_message_redactions_skips_non_text_parts() {
        // Mixed parts: text, url, text. The url should not be
        // overwritten — only the two text parts.
        let mut m = msg(vec![
            text_part("first"),
            Part {
                content: PartContent::Url("https://example.test".into()),
                metadata: None,
                filename: None,
                media_type: None,
            },
            text_part("second"),
        ]);
        assert!(apply_message_redactions(&mut m, "FIRST\nSECOND"));
        assert!(matches!(&m.parts[0].content, PartContent::Text(t) if t == "FIRST"));
        assert!(matches!(&m.parts[1].content, PartContent::Url(u) if u == "https://example.test"));
        assert!(matches!(&m.parts[2].content, PartContent::Text(t) if t == "SECOND"));
    }

    #[test]
    fn apply_message_redactions_no_op_on_split_mismatch() {
        let mut m = msg(vec![text_part("a"), text_part("b")]);
        // Only one part in the redacted string vs. two text parts.
        assert!(!apply_message_redactions(&mut m, "single-line"));
        // Original parts unchanged.
        assert!(matches!(&m.parts[0].content, PartContent::Text(t) if t == "a"));
        assert!(matches!(&m.parts[1].content, PartContent::Text(t) if t == "b"));
    }

    // ── apply_outbound_redactions ───────────────────────────────────

    #[test]
    fn apply_outbound_redactions_replaces_strings_in_traversal_order() {
        // serde_json without the `preserve_order` feature iterates
        // object keys in BTreeMap (alphabetical) order, each key
        // followed by its value's slots. Walk order for the payload below:
        //   nested, list, list[0] ("third"), list[1] ("fourth"),
        //   second, "second-val", outer, "first"
        // The detector sees them concatenated in that order; the
        // redacted string must mirror it.
        let mut v = json!({
            "outer": "first",
            "nested": {
                "second": "second-val",
                "list": ["third", "fourth"]
            }
        });
        let original_text = extract_outbound_text(&v);
        // Sanity: pin the traversal order so an accidental switch
        // to `preserve_order` becomes a loud test failure rather
        // than a silent semantics drift.
        assert_eq!(
            original_text,
            "nested\nlist\nthird\nfourth\nsecond\nsecond-val\nouter\nfirst"
        );

        let redacted = "nested\nlist\nTHIRD\nFOURTH\nsecond\nSECOND-VAL\nouter\nFIRST";
        assert!(apply_outbound_redactions(&mut v, redacted));
        assert_eq!(v["outer"], "FIRST");
        assert_eq!(v["nested"]["second"], "SECOND-VAL");
        assert_eq!(v["nested"]["list"][0], "THIRD");
        assert_eq!(v["nested"]["list"][1], "FOURTH");
    }

    #[test]
    fn apply_outbound_redactions_no_op_on_split_mismatch() {
        let mut v = json!({"a": "x", "b": "y"});
        assert!(!apply_outbound_redactions(&mut v, "only-one"));
        assert_eq!(v["a"], "x");
        assert_eq!(v["b"], "y");
    }

    /// A string leaf spanning several lines is redacted in place. The
    /// splice split the redacted text on every newline and wanted one piece
    /// per leaf, so a multi-line message never matched and the delegation
    /// went out unredacted.
    #[test]
    fn a_multi_line_string_leaf_is_redacted_in_place() {
        let mut v = json!({"parts": [{"kind": "text", "text": "line one\nsecret 4242"}]});
        let redacted = extract_outbound_text(&v).replace("4242", "[R]");
        assert!(apply_outbound_redactions(&mut v, &redacted));
        assert_eq!(v["parts"][0]["text"], "line one\nsecret [R]");
        assert_eq!(v["parts"][0]["kind"], "text");
    }

    /// An empty string leaf keeps its place: the walker left a leading empty
    /// leaf out of the joined text, so the splice saw one piece too few and
    /// wrote nothing.
    #[test]
    fn an_empty_string_leaf_keeps_its_place_in_a_redaction() {
        let mut v = json!({"a": "", "b": "secret 4242"});
        let redacted = extract_outbound_text(&v).replace("4242", "[R]");
        assert!(apply_outbound_redactions(&mut v, &redacted));
        assert_eq!(v["a"], "");
        assert_eq!(v["b"], "secret [R]");
    }

    /// A number leaf and an object key are content that leaves the
    /// platform: both are scanned, and a redaction of either is written
    /// back (the number as the redacted string, the key renamed).
    #[test]
    fn numbers_and_keys_are_scanned_and_redacted() {
        let mut v = json!({"card": 4111111111111111u64, "data": {"alice@example.com": true}});
        let text = extract_outbound_text(&v);
        assert!(text.contains("4111111111111111"), "{text}");
        assert!(text.contains("alice@example.com"), "{text}");
        let redacted = text
            .replace("4111111111111111", "[CARD]")
            .replace("alice@example.com", "[EMAIL]");
        assert!(apply_outbound_redactions(&mut v, &redacted));
        assert_eq!(v["card"], "[CARD]");
        assert_eq!(v["data"]["[EMAIL]"], true);
        assert!(v["data"].get("alice@example.com").is_none());
        // An unredacted number keeps its type.
        let mut n = json!({"n": 7, "s": "secret"});
        let redacted = extract_outbound_text(&n).replace("secret", "[R]");
        assert!(apply_outbound_redactions(&mut n, &redacted));
        assert_eq!(n["n"], 7);
    }

    /// A redaction the writer cannot map writes nothing and says so: a span
    /// joining two leaves (the line structure changed), or two keys
    /// redacted to the same name (one would overwrite the other).
    #[test]
    fn a_redaction_that_cannot_be_mapped_writes_nothing() {
        let mut v = json!({"a": "4242", "b": "4343"});
        let original = v.clone();
        let text = extract_outbound_text(&v);
        assert!(!apply_outbound_redactions(&mut v, &text.replace('\n', " ")));
        assert_eq!(v, original);

        let mut k = json!({"x@a.io": 1, "y@a.io": 2});
        let original = k.clone();
        let redacted = extract_outbound_text(&k)
            .replace("x@a.io", "[EMAIL]")
            .replace("y@a.io", "[EMAIL]");
        assert!(!apply_outbound_redactions(&mut k, &redacted));
        assert_eq!(k, original);
    }

    #[test]
    fn apply_outbound_redactions_no_op_on_empty_payload() {
        let mut v = json!([true, null, {}]);
        assert!(!apply_outbound_redactions(&mut v, "anything"));
        assert_eq!(v, json!([true, null, {}]));
    }
}
