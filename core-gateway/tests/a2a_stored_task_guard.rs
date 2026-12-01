// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A stored A2A v1 task leaves the gateway only as it was judged.
//!
//! A handler's answer was judged on the way out of `message:send` and the
//! stream, but stored as the handler returned it, and `GET tasks/{id}`,
//! `GET tasks`, `:subscribe` and `:cancel` served the stored copy with no
//! check: an answer the `a2a_outbound` guardrail or a policy attachment
//! blocked was readable a moment later. Two rules close the class, in
//! `src/routes/a2a_v1.rs`:
//!
//! 1. **Stored judged.** A handler's answer reaches the task store only
//!    through `apply_dispatch_outcome`, and every call of it is preceded,
//!    in the same function, by `judge_outcome` (the attachments and the
//!    output guardrails). `task_store::append_artifact` is called nowhere
//!    else, and every other `task_store::update_status` writes no status
//!    message (`None`).
//! 2. **Served judged.** Every function that serves a task (`Json(task)`,
//!    a `ListTasksResponse`, a `StreamResponse::Task` or
//!    `SendMessageResponse::Task` frame) calls `served_task`, which judges
//!    the stored history and output by the guardrails in force at the read.
//!
//! Each rule is proven against the shape it forbids (the plants below).

use std::fs;
use std::path::Path;

const ROUTE: &str = "src/routes/a2a_v1.rs";

/// Markers of a function that hands a task to the caller.
const SERVES: &[&str] = &[
    "Json(task)",
    "ListTasksResponse {",
    "StreamResponse::Task(",
    "SendMessageResponse::Task(",
];

/// The top-level functions of `src`: (name, body), the body running to the
/// next top-level item. The test module is left out.
fn functions(src: &str) -> Vec<(String, String)> {
    let src = match src.find("#[cfg(test)]\nmod tests") {
        Some(at) => &src[..at],
        None => src,
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for line in src.split_inclusive('\n') {
        let head = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line);
        let head = head.strip_prefix("async ").unwrap_or(head);
        if let Some(rest) = head.strip_prefix("fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            out.push((name, String::new()));
        } else if !line.starts_with(' ')
            && !line.starts_with('}')
            && !line.trim().is_empty()
            && !line.starts_with("//")
            && !line.starts_with("#[")
            && !line.starts_with(')')
            && !line.starts_with('>')
            && !line.starts_with("where")
        {
            // Another top-level item ends the function before it.
            out.push((String::new(), String::new()));
        }
        if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
        }
    }
    out.retain(|(name, _)| !name.is_empty());
    out
}

/// Each call of `callee(` in `body`: the text from the call to its closing
/// parenthesis.
fn calls<'a>(body: &'a str, callee: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = body[from..].find(callee) {
        let start = from + at;
        let mut depth = 0i32;
        let mut end = body.len();
        for (i, c) in body[start..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push(&body[start..end]);
        from = start + callee.len();
    }
    out
}

/// The violations of both rules in `src`.
fn violations(src: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (name, body) in functions(src) {
        if SERVES.iter().any(|m| body.contains(m)) && !body.contains("served_task(") {
            found.push(format!(
                "`{name}` serves a task without `served_task` (the guardrails in force at the read)"
            ));
        }
        if name != "apply_dispatch_outcome" {
            if body.contains("task_store::append_artifact(") {
                found.push(format!(
                    "`{name}` stores an artifact outside `apply_dispatch_outcome`"
                ));
            }
            for call in calls(&body, "task_store::update_status(") {
                let args = call.trim_end_matches(')').trim_end().trim_end_matches(',');
                if !args.trim_end().ends_with("None") {
                    found.push(format!(
                        "`{name}` stores a status message outside `apply_dispatch_outcome`"
                    ));
                }
            }
            if let Some(at) = body.find("apply_dispatch_outcome(")
                && !body[..at].contains("judge_outcome(")
            {
                found.push(format!(
                    "`{name}` stores a handler's answer not judged first (`judge_outcome`)"
                ));
            }
        }
    }
    found
}

#[test]
fn a_stored_task_is_stored_and_served_only_as_judged() {
    let src = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(ROUTE))
        .expect("read the A2A v1 route");
    let found = violations(&src);
    assert!(found.is_empty(), "{ROUTE}:\n{}", found.join("\n"));
    // The scan sees the functions it is about.
    let names: Vec<String> = functions(&src).into_iter().map(|(n, _)| n).collect();
    for expected in [
        "get_task",
        "list_tasks",
        "cancel_task",
        "build_task_stream",
        "send_message",
        "send_streaming_message",
        "apply_dispatch_outcome",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "the scan no longer finds `{expected}`"
        );
    }
}

#[test]
fn the_guard_catches_a_read_that_serves_the_stored_task() {
    let plant = "pub(crate) async fn get_task() -> Response {\n    \
                 let task = task_store::get_scoped(db, t, id, g).await?;\n    \
                 Json(task).into_response()\n}\n";
    assert_eq!(violations(plant).len(), 1, "{plant}");
    let fixed = plant.replace(
        "    Json(task)",
        "    let task = served_task(s, a, t, task).await?;\n    Json(task)",
    );
    assert!(violations(&fixed).is_empty(), "{fixed}");
}

#[test]
fn the_guard_catches_an_answer_stored_unjudged() {
    let plant = "async fn send_message() {\n    \
                 apply_dispatch_outcome(&db, t, id, outcome).await;\n}\n";
    assert_eq!(violations(plant).len(), 1, "{plant}");
    let judged = "async fn send_message() {\n    \
                  let (outcome, r) = judge_outcome(s, a, t, None, id, outcome).await;\n    \
                  apply_dispatch_outcome(&db, t, id, outcome).await;\n}\n";
    assert!(violations(judged).is_empty(), "{judged}");
    let artifact = "fn elsewhere() {\n    task_store::append_artifact(db, t, id, a);\n}\n";
    assert_eq!(violations(artifact).len(), 1);
    let status = "fn elsewhere() {\n    \
                  task_store::update_status(db, t, id, TaskState::Failed, Some(message));\n}\n";
    assert_eq!(violations(status).len(), 1);
    let bare = "fn elsewhere() {\n    \
                task_store::update_status(db, t, id, TaskState::Failed, None,\n    );\n}\n";
    assert!(violations(bare).is_empty(), "{bare}");
}
