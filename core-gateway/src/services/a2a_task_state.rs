// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The A2A task state a caller received.
//!
//! `proxy_logs.a2a_task_state` is written by the gateway on every
//! OUTBOUND A2A row whose reply named a task state. It is the single source
//! for everything downstream that asks "what did the delegate answer?": the
//! run ledger's segment outcome ([`crate::services::run_segments`]) and the
//! control plane's boundary metrics for external dependencies. Neither
//! re-parses response bodies any more — a body can be pruned, truncated or
//! reduced to metadata by retention, but the column is decided once, from
//! the bytes the caller actually received, before any of that happens.
//!
//! ## Normalisation
//!
//! Every dialect is folded to one vocabulary (the column's contract):
//! the v1.0 `TASK_STATE_` prefix is dropped, the value is lower-cased and
//! `-` becomes `_` (v0.3 `input-required` → `input_required`). British
//! `cancelled` is read as `canceled`. Anything else is not a task state and
//! yields `None` — never a guess.
//!
//! ## Shapes read
//!
//! A reply is one JSON document or an SSE stream of them:
//!
//! | shape                                   | path                               |
//! |-----------------------------------------|------------------------------------|
//! | bare Task (v0.3 REST / relay)           | `status.state`                     |
//! | v1.0 HTTP+JSON `SendMessageResponse`    | `task.status.state`                |
//! | JSON-RPC result = Task (v0.3)           | `result.status.state`              |
//! | JSON-RPC result = `SendMessageResponse` | `result.task.status.state`         |
//! | v1.0 stream frame (`StreamResponse`)    | `statusUpdate.status.state`        |
//! | JSON-RPC stream frame                   | `result.statusUpdate.status.state` |
//!
//! A v0.3 `status-update` stream frame is `result.status.state` already.
//! For a stream the state is the LAST one any frame carried — the final
//! status the caller was left with. A plain message reply names no task, and
//! so no state.

use serde_json::Value;

/// The column's vocabulary. Every value fits `String(32)`.
pub const TASK_STATES: [&str; 9] = [
    "submitted",
    "working",
    "completed",
    "failed",
    "canceled",
    "rejected",
    "input_required",
    "auth_required",
    "unspecified",
];

/// Where each dialect puts the state, tried in order.
const STATE_PATHS: [&[&str]; 6] = [
    &["status", "state"],
    &["task", "status", "state"],
    &["result", "status", "state"],
    &["result", "task", "status", "state"],
    &["statusUpdate", "status", "state"],
    &["result", "statusUpdate", "status", "state"],
];

/// Normalise an A2A task state across dialects: v1.0
/// `TASK_STATE_INPUT_REQUIRED` and v0.3 `input-required` both become
/// `input_required`. Unknown → `None`.
pub fn normalize(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase().replace('-', "_");
    let s = s.strip_prefix("task_state_").unwrap_or(&s).to_string();
    let s = if s == "cancelled" {
        "canceled".to_string()
    } else {
        s
    };
    TASK_STATES.contains(&s.as_str()).then_some(s)
}

/// The state one JSON document names, wherever its dialect puts it.
pub fn of_document(v: &Value) -> Option<String> {
    STATE_PATHS.iter().find_map(|path| {
        path.iter()
            .try_fold(v, |node, key| node.get(*key))
            .and_then(Value::as_str)
            .and_then(normalize)
    })
}

/// The task state a reply handed the caller: one JSON document, or the last
/// state any frame of an SSE stream carried. Bytes that are neither say
/// nothing.
pub fn from_reply(body: &[u8]) -> Option<String> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return of_document(&v);
    }
    let text = std::str::from_utf8(body).ok()?;
    sse_events(text)
        .filter_map(|data| serde_json::from_str::<Value>(&data).ok())
        .filter_map(|v| of_document(&v))
        .last()
}

/// The messages of a reply, in order: the one JSON document, or each SSE
/// event's JSON `data`. Bytes that are neither yield none.
pub fn messages_of(body: &[u8]) -> Vec<Value> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return vec![v];
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return Vec::new();
    };
    sse_events(text)
        .filter_map(|data| serde_json::from_str::<Value>(&data).ok())
        .collect()
}

/// Where a message carries its Task (the object with `status`), tried in
/// order: v1 `task`, JSON-RPC `result.task`, JSON-RPC `result`, the bare
/// Task.
const TASK_PATHS: [&[&str]; 4] = [&["task"], &["result", "task"], &["result"], &[]];

/// The Task a message carries (the document a fact path points into), when
/// it carries one.
pub fn task_of(v: &Value) -> Option<&Value> {
    TASK_PATHS
        .iter()
        .filter_map(|p| at_path(v, p))
        .find(|t| t.get("status").is_some_and(Value::is_object))
}

/// The task id a message names: its Task's `id`, or a status-update
/// frame's `taskId`.
pub fn task_id_of(v: &Value) -> Option<String> {
    if let Some(id) = task_of(v).and_then(|t| t.get("id")).and_then(Value::as_str) {
        return Some(id.to_owned());
    }
    [
        &["statusUpdate", "taskId"][..],
        &["result", "statusUpdate", "taskId"],
        &["result", "taskId"],
        &["taskId"],
    ]
    .iter()
    .find_map(|p| at_path(v, p).and_then(Value::as_str).map(str::to_owned))
}

/// The `data` payload of each SSE event (multi-line `data:` fields joined by
/// `\n`, per the SSE spec). Other fields (`event:`, `id:`, comments) are
/// ignored.
fn sse_events(text: &str) -> impl Iterator<Item = String> + '_ {
    let mut out: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if let Some(d) = current.take() {
                out.push(d);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let rest = rest.strip_prefix(' ').unwrap_or(rest);
            match current.as_mut() {
                Some(d) => {
                    d.push('\n');
                    d.push_str(rest);
                }
                None => current = Some(rest.to_string()),
            }
        }
    }
    if let Some(d) = current {
        out.push(d);
    }
    out.into_iter()
}

// ---------------------------------------------------------------------------
// The delegate's declared outcome on a reply
// ---------------------------------------------------------------------------

/// Where a reply can carry a Task (or message) whose `metadata` holds the
/// delegate's outcome, tried in order. The bare document (`[]`) is a v0.3
/// Task; the rest mirror [`STATE_PATHS`] plus plain message replies.
const CARRIER_PATHS: [&[&str]; 8] = [
    &["task"],
    &["result", "task"],
    &["statusUpdate"],
    &["result", "statusUpdate"],
    &["result"],
    &[],
    &["message"],
    &["result", "message"],
];

fn at_path<'v>(v: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(v, |node, key| node.get(*key))
}

/// The outcome a delegate reported in a reply's Task metadata, with the
/// basis and the signature the SAME metadata object carries (never another
/// frame's or another document's).
#[derive(Debug, Clone, PartialEq)]
pub struct MetadataOutcome {
    /// The stored form of `brutor.outcome.id` (verbatim, truncated).
    pub id: String,
    /// `brutor.outcome.basis` beside it; `None` when the key is absent.
    pub basis: Option<Value>,
    /// `brutor.outcome.basis_signature` beside it; `None` when absent.
    pub signature: Option<Value>,
}

fn carried_outcome(v: &Value) -> Option<MetadataOutcome> {
    use crate::services::run_outcome::{
        METADATA_OUTCOME_BASIS, METADATA_OUTCOME_BASIS_SIGNATURE, METADATA_OUTCOME_ID,
    };
    CARRIER_PATHS.iter().find_map(|p| {
        let meta = at_path(v, p)?.get("metadata")?;
        let id = meta
            .get(METADATA_OUTCOME_ID)?
            .as_str()
            .and_then(crate::services::run_outcome::stored)?;
        Some(MetadataOutcome {
            id,
            basis: meta.get(METADATA_OUTCOME_BASIS).cloned(),
            signature: meta.get(METADATA_OUTCOME_BASIS_SIGNATURE).cloned(),
        })
    })
}

/// The outcome a delegate reported in its reply's final Task metadata
/// (`metadata["brutor.outcome.id"]`), with its basis and signature from the
/// same metadata object: one JSON document, or the LAST frame of an SSE
/// stream that carried one. Validated by the caller against the delegate's
/// contract.
pub fn reported_outcome_from_reply(body: &[u8]) -> Option<MetadataOutcome> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return carried_outcome(&v);
    }
    let text = std::str::from_utf8(body).ok()?;
    sse_events(text)
        .filter_map(|data| serde_json::from_str::<Value>(&data).ok())
        .filter_map(|v| carried_outcome(&v))
        .last()
}

/// What the gateway hands the caller about the delegate's outcome, in
/// headers and in the final Task metadata alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedOutcome<'a> {
    /// The reported id as stored; `None` when nothing was reported.
    pub outcome_id: Option<&'a str>,
    /// The outcome conformance.
    pub conformance: &'a str,
    /// The gateway's basis text, when the basis may be relied on.
    pub basis: Option<&'a str>,
    /// The basis conformance, when judged.
    pub basis_conformance: Option<&'a str>,
}

/// Write the gateway's checked outcome into one document's Task metadata.
/// The target is the carrier that already holds an outcome, else the first
/// object carrier that looks like a Task (`status` or `id`). `false` when
/// the document has no carrier (nothing to annotate).
fn annotate_document(v: &mut Value, checked: &CheckedOutcome<'_>) -> bool {
    use crate::services::run_outcome::{
        METADATA_OUTCOME_BASIS, METADATA_OUTCOME_BASIS_CONFORMANCE,
        METADATA_OUTCOME_BASIS_SIGNATURE, METADATA_OUTCOME_CONFORMANCE, METADATA_OUTCOME_ID,
    };
    let path = CARRIER_PATHS
        .iter()
        .find(|p| {
            at_path(v, p)
                .and_then(|n| n.get("metadata"))
                .and_then(|m| m.get(METADATA_OUTCOME_ID))
                .is_some()
        })
        .or_else(|| {
            CARRIER_PATHS.iter().find(|p| {
                at_path(v, p).is_some_and(|n| {
                    n.is_object() && (n.get("status").is_some() || n.get("id").is_some())
                })
            })
        });
    let Some(path) = path else {
        return false;
    };
    let mut node = v;
    for key in path.iter() {
        match node.get_mut(*key) {
            Some(n) => node = n,
            None => return false,
        }
    }
    let Some(obj) = node.as_object_mut() else {
        return false;
    };
    let meta = obj
        .entry("metadata")
        .or_insert_with(|| Value::Object(Default::default()));
    if !meta.is_object() {
        *meta = Value::Object(Default::default());
    }
    if let Some(m) = meta.as_object_mut() {
        let mut put = |key: &str, value: Option<&str>| match value {
            Some(v) => {
                m.insert(key.into(), Value::String(v.into()));
            }
            None => {
                m.remove(key);
            }
        };
        put(METADATA_OUTCOME_ID, checked.outcome_id);
        put(METADATA_OUTCOME_CONFORMANCE, Some(checked.conformance));
        // Whatever the delegate put here is replaced by the gateway's word,
        // or removed when the gateway has none.
        put(METADATA_OUTCOME_BASIS, checked.basis);
        put(
            METADATA_OUTCOME_BASIS_CONFORMANCE,
            checked.basis_conformance,
        );
        // The delegate's signature covers its own text, not the caller's.
        put(METADATA_OUTCOME_BASIS_SIGNATURE, None);
    }
    true
}

/// The reply with the gateway's checked outcome written into its final
/// Task metadata (`brutor.outcome.id` as reported, `brutor.outcome.conformance`
/// as judged, and the basis and its conformance), so a caller reading either
/// carrier — headers or metadata — reads the same checked values. For a
/// stream, the last frame that carries a Task is rewritten. `None` when the
/// reply has nowhere to carry it (a plain body, or no Task): the response
/// headers still do.
pub fn annotate_reply(body: &[u8], checked: &CheckedOutcome<'_>) -> Option<Vec<u8>> {
    if let Ok(mut v) = serde_json::from_slice::<Value>(body) {
        return annotate_document(&mut v, checked)
            .then(|| serde_json::to_vec(&v).ok())
            .flatten();
    }
    let mut stream = SseReply::parse(body)?;
    for (index, data) in stream.events().into_iter().rev() {
        let Ok(mut v) = serde_json::from_str::<Value>(&data) else {
            continue;
        };
        if !annotate_document(&mut v, checked) {
            continue;
        }
        stream.set(index, &v)?;
        return Some(stream.into_bytes());
    }
    None
}

/// A buffered SSE reply, split into its events so that each can be read and
/// rewritten in place: the bytes it gives back are the same events, with
/// only the `data` of a rewritten event changed (its `event:`, `id:` and
/// comment lines are kept).
#[derive(Debug, Clone)]
pub struct SseReply {
    blocks: Vec<String>,
    sep: &'static str,
    nl: &'static str,
}

impl SseReply {
    /// The reply as a stream; `None` when it is not UTF-8. The caller reads
    /// a single JSON document as one first: one parses as a stream with
    /// no event.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(body).ok()?;
        let (sep, nl) = if text.contains("\r\n\r\n") {
            ("\r\n\r\n", "\r\n")
        } else {
            ("\n\n", "\n")
        };
        Some(Self {
            blocks: text.split(sep).map(str::to_string).collect(),
            sep,
            nl,
        })
    }

    /// The events that carry data, in order: the event's index (for
    /// [`SseReply::set`]) and its data (multi-line `data:` fields joined by
    /// `\n`).
    pub fn events(&self) -> Vec<(usize, String)> {
        self.blocks
            .iter()
            .enumerate()
            .filter_map(|(i, block)| {
                let data: Vec<&str> = block
                    .split(self.nl)
                    .filter_map(|l| {
                        l.strip_prefix("data:")
                            .map(|d| d.strip_prefix(' ').unwrap_or(d))
                    })
                    .collect();
                (!data.is_empty()).then(|| (i, data.join("\n")))
            })
            .collect()
    }

    /// Replace the data of the event at `index` by `value`, as one `data:`
    /// line. `None` when there is no such event or `value` cannot be
    /// written.
    pub fn set(&mut self, index: usize, value: &Value) -> Option<()> {
        let json = serde_json::to_string(value).ok()?;
        let block = self.blocks.get_mut(index)?;
        let mut rebuilt: Vec<String> = block
            .split(self.nl)
            .filter(|l| !l.starts_with("data:"))
            .map(str::to_string)
            .collect();
        rebuilt.push(format!("data: {json}"));
        *block = rebuilt.join(self.nl);
        Some(())
    }

    /// Replace the data of the event at `index` by the text `text`, one
    /// `data:` line per line of it (a text event stays a text event).
    /// `None` when there is no such event.
    pub fn set_text(&mut self, index: usize, text: &str) -> Option<()> {
        let block = self.blocks.get_mut(index)?;
        let mut rebuilt: Vec<String> = block
            .split(self.nl)
            .filter(|l| !l.starts_with("data:"))
            .map(str::to_string)
            .collect();
        rebuilt.extend(text.split('\n').map(|l| format!("data: {l}")));
        *block = rebuilt.join(self.nl);
        Some(())
    }

    /// The stream's bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.blocks.join(self.sep).into_bytes()
    }
}

/// Whether a stored reply is a JSON-RPC error envelope. Not a task state —
/// the one fact about the reply the segment outcome still reads from the
/// body (a 2xx carrying a JSON-RPC `error` is not an answer).
pub fn is_jsonrpc_error(body: Option<&str>) -> bool {
    body.and_then(|b| serde_json::from_str::<Value>(b).ok())
        .is_some_and(|v| v.get("error").is_some_and(Value::is_object))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(body: &str) -> Option<String> {
        from_reply(body.as_bytes())
    }

    #[test]
    fn states_normalise_across_dialects() {
        assert_eq!(
            normalize("TASK_STATE_INPUT_REQUIRED").as_deref(),
            Some("input_required")
        );
        assert_eq!(
            normalize("input-required").as_deref(),
            Some("input_required")
        );
        assert_eq!(normalize("completed").as_deref(), Some("completed"));
        assert_eq!(normalize("cancelled").as_deref(), Some("canceled"));
        assert_eq!(
            normalize("TASK_STATE_AUTH_REQUIRED").as_deref(),
            Some("auth_required")
        );
        assert_eq!(normalize("mystery"), None);
        for s in TASK_STATES {
            assert!(s.len() <= 32, "{s} does not fit proxy_logs.a2a_task_state");
        }
    }

    #[test]
    fn every_documented_shape_yields_its_state() {
        // bare Task
        assert_eq!(
            state(r#"{"id":"t","status":{"state":"completed"}}"#).as_deref(),
            Some("completed")
        );
        // v1.0 HTTP+JSON SendMessageResponse
        assert_eq!(
            state(r#"{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED"}}}"#).as_deref(),
            Some("completed")
        );
        // JSON-RPC result = Task (v0.3)
        assert_eq!(
            state(r#"{"jsonrpc":"2.0","id":1,"result":{"status":{"state":"failed"}}}"#).as_deref(),
            Some("failed")
        );
        // JSON-RPC result = SendMessageResponse (v1.0)
        assert_eq!(
            state(
                r#"{"jsonrpc":"2.0","id":1,"result":{"task":{"status":{"state":"auth-required"}}}}"#
            )
            .as_deref(),
            Some("auth_required")
        );
        // v1.0 stream frame, as one document
        assert_eq!(
            state(r#"{"statusUpdate":{"taskId":"t","contextId":"c","status":{"state":"TASK_STATE_WORKING"},"final":false}}"#)
                .as_deref(),
            Some("working")
        );
        // JSON-RPC stream frame
        assert_eq!(
            state(r#"{"jsonrpc":"2.0","id":1,"result":{"statusUpdate":{"status":{"state":"TASK_STATE_REJECTED"}}}}"#)
                .as_deref(),
            Some("rejected")
        );
    }

    #[test]
    fn a_stream_yields_its_final_state() {
        let sse = "event: message\n\
                   data: {\"task\":{\"id\":\"t\",\"status\":{\"state\":\"TASK_STATE_SUBMITTED\"}}}\n\n\
                   data: {\"statusUpdate\":{\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}\n\n\
                   data: {\"artifactUpdate\":{\"taskId\":\"t\"}}\n\n\
                   data: {\"statusUpdate\":{\"status\":{\"state\":\"TASK_STATE_COMPLETED\"},\"final\":true}}\n\n";
        assert_eq!(state(sse).as_deref(), Some("completed"));
        // CRLF framing and a JSON-RPC-wrapped v0.3 status-update.
        let rpc = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"status\":{\"state\":\"working\"}}}\r\n\r\n\
                   data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"status\":{\"state\":\"input-required\"},\"final\":true}}\r\n\r\n";
        assert_eq!(state(rpc).as_deref(), Some("input_required"));
        // A data field split across lines is one event.
        let split = "data: {\"status\":\ndata: {\"state\":\"failed\"}}\n\n";
        assert_eq!(state(split).as_deref(), Some("failed"));
    }

    #[test]
    fn a_reply_without_a_state_says_nothing() {
        assert_eq!(state(""), None);
        assert_eq!(state("{\"status\":"), None);
        assert_eq!(state("<4 bytes of non-utf8 body>"), None);
        assert_eq!(from_reply(&[0xff, 0xfe, 0x00]), None);
        // A plain message reply (no task) is an answer with no state.
        assert_eq!(state(r#"{"message":{"role":"agent","parts":[]}}"#), None);
        assert_eq!(state(r#"{"task":{"status":{"state":"mystery"}}}"#), None);
        assert_eq!(state("data: {\"message\":{}}\n\n"), None);
    }

    // -- the delegate's outcome on a reply ------------------------

    #[test]
    fn the_outcome_is_read_from_every_task_carrier() {
        for body in [
            r#"{"id":"t","status":{"state":"completed"},"metadata":{"brutor.outcome.id":"screening_completed.hit"}}"#,
            r#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"},"metadata":{"brutor.outcome.id":"screening_completed.hit"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"status":{"state":"completed"},"metadata":{"brutor.outcome.id":"screening_completed.hit"}}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"task":{"metadata":{"brutor.outcome.id":"screening_completed.hit"}}}}"#,
        ] {
            assert_eq!(
                reported_outcome_from_reply(body.as_bytes())
                    .map(|o| o.id)
                    .as_deref(),
                Some("screening_completed.hit"),
                "{body}"
            );
        }
        assert_eq!(
            reported_outcome_from_reply(br#"{"task":{"status":{}}}"#),
            None
        );
        assert_eq!(reported_outcome_from_reply(b"not json"), None);
    }

    #[test]
    fn a_stream_yields_the_outcome_of_its_final_task() {
        let sse = "data: {\"task\":{\"id\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}\n\n\
                   data: {\"statusUpdate\":{\"status\":{\"state\":\"TASK_STATE_COMPLETED\"},\"final\":true,\"metadata\":{\"brutor.outcome.id\":\"screening_completed.clear\"}}}\n\n";
        assert_eq!(
            reported_outcome_from_reply(sse.as_bytes())
                .map(|o| o.id)
                .as_deref(),
            Some("screening_completed.clear")
        );
    }

    #[test]
    fn the_checked_pair_is_written_where_the_caller_reads_it() {
        let body = br#"{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED"},"metadata":{"brutor.outcome.id":"screening_completed.maybe","x":1}}}"#;
        let out = annotate_reply(
            body,
            &CheckedOutcome {
                outcome_id: Some("screening_completed.maybe"),
                conformance: "undeclared",
                basis: None,
                basis_conformance: None,
            },
        )
        .unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            v["task"]["metadata"]["brutor.outcome.conformance"],
            "undeclared"
        );
        assert_eq!(
            v["task"]["metadata"]["brutor.outcome.id"],
            "screening_completed.maybe"
        );
        assert_eq!(
            v["task"]["metadata"]["x"], 1,
            "the delegate's other metadata is kept"
        );
        // A Task with no metadata gains it; an unreported outcome carries no id.
        let out = annotate_reply(
            br#"{"id":"t","status":{"state":"completed"}}"#,
            &CheckedOutcome {
                outcome_id: None,
                conformance: "unreported",
                basis: None,
                basis_conformance: None,
            },
        )
        .unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["metadata"]["brutor.outcome.conformance"], "unreported");
        assert!(v["metadata"].get("brutor.outcome.id").is_none());
        // Nothing to carry it: headers only.
        assert_eq!(
            annotate_reply(
                br#"{"ok":true}"#,
                &CheckedOutcome {
                    outcome_id: None,
                    conformance: "unreported",
                    basis: None,
                    basis_conformance: None
                }
            ),
            None
        );
        assert_eq!(
            annotate_reply(
                b"plain text",
                &CheckedOutcome {
                    outcome_id: None,
                    conformance: "unreported",
                    basis: None,
                    basis_conformance: None
                }
            ),
            None
        );
    }

    #[test]
    fn a_stream_is_annotated_on_its_final_task_frame() {
        let sse = "event: message\ndata: {\"task\":{\"id\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}\n\n\
                   data: {\"statusUpdate\":{\"status\":{\"state\":\"TASK_STATE_COMPLETED\"},\"metadata\":{\"brutor.outcome.id\":\"screening_completed.clear\"}}}\n\n";
        let out = annotate_reply(
            sse.as_bytes(),
            &CheckedOutcome {
                outcome_id: Some("screening_completed.clear"),
                conformance: "declared",
                basis: None,
                basis_conformance: None,
            },
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        let frames: Vec<String> = sse_events(&text).collect();
        assert_eq!(frames.len(), 2);
        let last: Value = serde_json::from_str(&frames[1]).unwrap();
        assert_eq!(
            last["statusUpdate"]["metadata"]["brutor.outcome.conformance"],
            "declared"
        );
        let first: Value = serde_json::from_str(&frames[0]).unwrap();
        assert!(
            first["task"].get("metadata").is_none(),
            "earlier frames untouched"
        );
        assert!(text.starts_with("event: message\n"), "non-data fields kept");
        // The task state is still read the same way.
        assert_eq!(from_reply(text.as_bytes()).as_deref(), Some("completed"));
    }

    #[test]
    fn a_text_event_is_rewritten_as_text_in_place() {
        let sse = "event: status\ndata: {\"a\":1}\n\nevent: note\nid: 7\ndata: one\ndata: two\n\n";
        let mut stream = SseReply::parse(sse.as_bytes()).unwrap();
        let events = stream.events();
        assert_eq!(events[1], (1, "one\ntwo".to_string()));
        stream.set_text(1, "one\n[X]").unwrap();
        assert_eq!(
            String::from_utf8(stream.into_bytes()).unwrap(),
            "event: status\ndata: {\"a\":1}\n\nevent: note\nid: 7\ndata: one\ndata: [X]\n\n",
            "only the event's data is rewritten; its other fields and events are kept"
        );
        let mut stream = SseReply::parse(sse.as_bytes()).unwrap();
        assert!(stream.set_text(9, "x").is_none(), "no such event");
    }

    #[test]
    fn the_basis_and_signature_come_from_the_same_metadata_object() {
        let body = br#"{"task":{"status":{"state":"completed"},"metadata":{"brutor.outcome.id":"screening_completed.clear","brutor.outcome.basis":"record=a:1@1","brutor.outcome.basis_signature":"e30..AA"}}}"#;
        let got = reported_outcome_from_reply(body).unwrap();
        assert_eq!(got.basis, Some(Value::String("record=a:1@1".into())));
        assert_eq!(got.signature, Some(Value::String("e30..AA".into())));
        // A basis in another frame than the id's is not the id's basis.
        let sse = "data: {\"task\":{\"id\":\"t\",\"status\":{\"state\":\"working\"},\"metadata\":{\"brutor.outcome.basis\":\"record=a:1@1\"}}}\n\n\
                   data: {\"statusUpdate\":{\"status\":{\"state\":\"completed\"},\"metadata\":{\"brutor.outcome.id\":\"screening_completed.clear\"}}}\n\n";
        let got = reported_outcome_from_reply(sse.as_bytes()).unwrap();
        assert_eq!(
            (got.id.as_str(), got.basis, got.signature),
            ("screening_completed.clear", None, None)
        );
        // `null` is carried as null (not reported, judged by the parser).
        let body =
            br#"{"metadata":{"brutor.outcome.id":"o","brutor.outcome.basis":null},"id":"t"}"#;
        assert_eq!(
            reported_outcome_from_reply(body).unwrap().basis,
            Some(Value::Null)
        );
    }

    #[test]
    fn the_gateway_basis_replaces_the_delegates_and_its_signature_is_removed() {
        let body = br#"{"task":{"id":"t","status":{"state":"completed"},"metadata":{"brutor.outcome.id":"o","brutor.outcome.basis":"delegate text","brutor.outcome.basis_conformance":"ok","brutor.outcome.basis_signature":"e30..AA"}}}"#;
        let checked = CheckedOutcome {
            outcome_id: Some("o"),
            conformance: "declared",
            basis: Some("record=a:1@1; expires=2026-11-18T10:17:11.000000Z"),
            basis_conformance: Some("capped"),
        };
        let v: Value = serde_json::from_slice(&annotate_reply(body, &checked).unwrap()).unwrap();
        let m = &v["task"]["metadata"];
        assert_eq!(
            m["brutor.outcome.basis"],
            "record=a:1@1; expires=2026-11-18T10:17:11.000000Z"
        );
        assert_eq!(m["brutor.outcome.basis_conformance"], "capped");
        assert!(m.get("brutor.outcome.basis_signature").is_none());
        // No gateway value: the delegate's is removed, never relayed.
        let checked = CheckedOutcome {
            basis: None,
            basis_conformance: Some("invalid"),
            ..checked
        };
        let v: Value = serde_json::from_slice(&annotate_reply(body, &checked).unwrap()).unwrap();
        let m = &v["task"]["metadata"];
        assert!(m.get("brutor.outcome.basis").is_none());
        assert_eq!(m["brutor.outcome.basis_conformance"], "invalid");
        let checked = CheckedOutcome {
            basis_conformance: None,
            ..checked
        };
        let v: Value = serde_json::from_slice(&annotate_reply(body, &checked).unwrap()).unwrap();
        assert!(
            v["task"]["metadata"]
                .get("brutor.outcome.basis_conformance")
                .is_none()
        );
    }

    #[test]
    fn a_jsonrpc_error_is_recognised_and_is_not_a_state() {
        let err = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"x"}}"#;
        assert!(is_jsonrpc_error(Some(err)));
        assert_eq!(state(err), None);
        assert!(!is_jsonrpc_error(Some(
            r#"{"error":"a string is not an envelope"}"#
        )));
        assert!(!is_jsonrpc_error(Some("not json")));
        assert!(!is_jsonrpc_error(None));
    }
}
