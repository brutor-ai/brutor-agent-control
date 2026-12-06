// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor approvals` against the control plane's own answers, recorded
//! from the real routes by `control-plane/tests/test_cli_approval_answers.py`
//! (which fails when they change): list, show and watch for anyone who may
//! read; approve and reject only for a person at a terminal, who types the
//! request's confirmation code and, for a CLI session, a fresh code of their
//! authenticator. Adversarial: an agent with the person's session (no
//! terminal, the codes on stdin, a flag, a variable), a service account, a
//! read-only profile, a replayed code, the raiser approving, a request
//! already decided, a capability name that carries terminal controls.

mod common;

use std::path::Path;
use std::time::Duration;

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

const TOKEN: &str = "opaque-Session-Secret-5e1f0a9b8c";
const SERVICE_ACCOUNT: &str = "bsa_0123456789abcdefghij";
const APPROVAL_TOKEN: &str = "Requester-Approval-Token-zq81Lw0b4x";
const MINE: &str = env!("CARGO_PKG_VERSION");
const FIRST: &str = "01jcliapproval0000000000a1";
const SECOND: &str = "01jcliapproval0000000000a2";
const THIRD: &str = "01jcliapproval0000000000a3";
const FOURTH: &str = "01jcliapproval0000000000a4";
const LIST: &str = "/v1/admin/approvals";
const STEP_UP: &str = "x-brutor-step-up";
const RECORDED: &str = include_str!("fixtures/control_plane_approval_answers.json");

// ------------------------------------------------------------------ the server's answers

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn exchange(name: &str) -> Value {
    let all: Value = serde_json::from_str(RECORDED).unwrap();
    all["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("no recorded exchange {name}"))
        .clone()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn fill(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), fill(v))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(fill).collect()),
        Value::String(s) if s.starts_with("{{") && s.ends_with("}}") => match &s[2..s.len() - 2] {
            "approval_token" => json!(APPROVAL_TOKEN),
            "created_at" | "expires_at" | "resolved_at" => json!("2026-11-26T10:00:00+00:00"),
            other => panic!("no value for the placeholder {other}"),
        },
        other => other.clone(),
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn answer(name: &str) -> Value {
    fill(&exchange(name)["response"])
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn recorded(name: &str) -> ResponseTemplate {
    let status = u16::try_from(exchange(name)["status"].as_u64().unwrap()).unwrap();
    ResponseTemplate::new(status).set_body_json(answer(name))
}

/// A mock of the exchange `name`: its method, path, query and body, with a
/// step-up header exactly when the recording has one.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn mock(name: &str) -> wiremock::MockBuilder {
    let e = exchange(name);
    let mut m =
        Mock::given(method(e["method"].as_str().unwrap())).and(path(e["path"].as_str().unwrap()));
    if let Some(q) = e["query"].as_object() {
        for (k, v) in q {
            m = m.and(query_param(k.as_str(), v.as_str().unwrap()));
        }
    }
    if !e["request"].is_null() {
        m = m.and(body_json(e["request"].clone()));
    }
    let with_code = !e["step_up"].is_null();
    m.and(move |r: &wiremock::Request| r.headers.contains_key(STEP_UP) == with_code)
}

/// A decision on `id` sent without a code: the server owes it one (428).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn owe_step_up(s: &Server, id: &str) {
    let prefix = format!("{LIST}/{id}/");
    s.mount(
        Mock::given(method("POST"))
            .and(|r: &wiremock::Request| !r.headers.contains_key(STEP_UP))
            .and(move |r: &wiremock::Request| r.url.path().starts_with(&prefix))
            .respond_with(recorded("approve_step_up_required")),
    );
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn serve(s: &Server, names: &[&str]) {
    for n in names {
        s.mount(mock(n).respond_with(recorded(n)));
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn control_plane() -> Server {
    let s = Server::start();
    let ok = |b: Value| ResponseTemplate::new(200).set_body_json(b);
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info("community"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ok(version_doc(
                MINE,
                "community",
                brutor_api::control_plane::DOCUMENT_SHA256,
            ))),
    );
    s
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn host_with(server: &Server, token: &str, profile: &str) -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n{profile}",
        server.uri()
    ));
    host.keychain().put(
        CredentialKind::Admin,
        &format!("local@{}", server.uri()),
        token,
    );
    host
}

/// An agent's machine: signed in as the person, no terminal.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn signed_in(server: &Server) -> TestHost {
    host_with(server, TOKEN, "")
}

/// A person at a terminal, who will type `answers` there in turn.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn at_terminal(server: &Server, answers: &[&str]) -> TestHost {
    let host = signed_in(server).interactive();
    host.answers
        .lock()
        .unwrap()
        .extend(answers.iter().map(|a| (*a).to_owned()));
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn decisions(s: &Server, id: &str) -> Vec<wiremock::Request> {
    s.requests()
        .into_iter()
        .filter(|r| {
            r.method.as_str() == "POST" && r.url.path().starts_with(&format!("{LIST}/{id}/"))
        })
        .collect()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn approval_calls(s: &Server) -> usize {
    s.requests()
        .iter()
        .filter(|r| r.url.path().starts_with(LIST))
        .count()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schema_valid(kind: &str, doc: &Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/output");
    let text = std::fs::read_to_string(dir.join(format!("{kind}.json"))).unwrap();
    let v = jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn code_of(r: &Ran) -> String {
    r.error()["error"]["code"].as_str().unwrap().to_owned()
}

/// The request `a1` as `show` answers it, with another status.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn show_with(s: &Server, id: &str, edit: impl FnOnce(&mut Value)) {
    let mut body = answer("show");
    body["approval"]["id"] = json!(id);
    edit(&mut body["approval"]);
    s.mount(
        Mock::given(method("GET"))
            .and(path(format!("{LIST}/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body)),
    );
}

// ------------------------------------------------------------------ list and show

#[test]
fn list_shows_the_pending_requests_newest_first() {
    let s = control_plane();
    serve(&s, &["list_pending"]);
    let r = run(&signed_in(&s), &["--json", "approvals", "list"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    schema_valid("ApprovalList", &doc);
    assert_eq!(doc["kind"], "ApprovalList");
    assert_eq!(doc["next"], Value::Null);
    let ids: Vec<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [FOURTH, THIRD, SECOND, FIRST]);
    // The server's members, as the generated type reads them (a null is left out).
    let mut first = answer("list_pending")["items"][0].clone();
    first.as_object_mut().unwrap().retain(|_, v| !v.is_null());
    assert_eq!(doc["items"][0], first);
}

#[test]
fn list_pages_with_limit_and_cursor() {
    let s = control_plane();
    serve(&s, &["list_pending_page"]);
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "approvals",
            "list",
            "--limit",
            "1",
            "--cursor",
            "1",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["items"][0]["id"], THIRD);
    assert_eq!(r.json()["next"], "2");
}

#[test]
fn list_filters_are_the_servers() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path(LIST))
            .and(query_param("status_filter", "all"))
            .and(query_param("group_id", "g1"))
            .and(query_param("trace_root_id", "tr-1"))
            .respond_with(recorded("list_pending")),
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--json",
            "approvals",
            "list",
            "--status",
            "all",
            "--group",
            "g1",
            "--trace-root",
            "tr-1",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let r = run(&host, &["approvals", "list", "--status", "denied"]);
    assert_eq!(r.code, 2, "{}", r.err);
}

#[test]
fn list_in_a_table() {
    let s = control_plane();
    serve(&s, &["list_pending"]);
    let r = run(&signed_in(&s), &["approvals", "list"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.starts_with("ID"), "{}", r.out);
    assert!(r.out.contains("send_payment"), "{}", r.out);
}

#[test]
fn show_has_the_arguments_and_a_missing_request_exits_5() {
    let s = control_plane();
    serve(&s, &["show", "show_missing"]);
    let host = signed_in(&s);
    let r = run(&host, &["--json", "approvals", "show", FIRST]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    schema_valid("Approval", &doc);
    assert_eq!(doc["kind"], "Approval");
    assert_eq!(
        doc["call_arguments"],
        json!({"amount": 1200, "currency": "EUR"})
    );
    let r = run(
        &host,
        &["--json", "approvals", "show", "01jcliapproval0000000000zz"],
    );
    assert_eq!(r.code, 5, "{}", r.err);
}

// ------------------------------------------------------------------ watch

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn lines(r: &Ran) -> Vec<Value> {
    r.out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

/// The pending list with only the requests `keep` (as the server would
/// answer before the others arrived).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn pending_of(keep: &[&str]) -> Value {
    let mut b = answer("list_pending");
    let items: Vec<Value> = b["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| keep.contains(&i["id"].as_str().unwrap()))
        .cloned()
        .collect();
    b["total"] = json!(items.len());
    b["items"] = Value::Array(items);
    b
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn poll_answers(s: &Server, answers: Vec<ResponseTemplate>) {
    let n = answers.len();
    for (i, a) in answers.into_iter().enumerate() {
        let m = mock("list_pending").respond_with(a);
        // Each answer once, in turn; the last one from then on.
        let m = if i + 1 < n { m.up_to_n_times(1) } else { m };
        s.mount(m.with_priority(u8::try_from(i + 1).unwrap()));
    }
}

#[test]
fn watch_streams_each_pending_request_once_oldest_first_as_json_lines() {
    let s = control_plane();
    let ok = |b: Value| ResponseTemplate::new(200).set_body_json(b);
    poll_answers(
        &s,
        vec![
            ok(pending_of(&[FIRST, SECOND])),
            ok(pending_of(&[FIRST, SECOND])),
            ok(pending_of(&[FIRST, SECOND, THIRD, FOURTH])),
        ],
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &["--output", "jsonl", "approvals", "watch", "--count", "4"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let docs = lines(&r);
    let ids: Vec<&str> = docs.iter().map(|d| d["id"].as_str().unwrap()).collect();
    assert_eq!(ids, [FIRST, SECOND, THIRD, FOURTH]);
    for d in &docs {
        assert_eq!(d["kind"], "PendingApproval");
        schema_valid("PendingApproval", d);
    }
    assert_eq!(*host.slept.lock().unwrap(), [Duration::from_secs(10); 2]);
}

#[test]
fn watch_new_only_skips_what_was_already_pending() {
    let s = control_plane();
    let ok = |b: Value| ResponseTemplate::new(200).set_body_json(b);
    poll_answers(
        &s,
        vec![
            ok(pending_of(&[FIRST, SECOND])),
            ok(pending_of(&[SECOND, THIRD])),
        ],
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--output",
            "jsonl",
            "approvals",
            "watch",
            "--new-only",
            "--count",
            "1",
            "--interval",
            "2",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let ids: Vec<Value> = lines(&r).iter().map(|d| d["id"].clone()).collect();
    assert_eq!(ids, [json!(THIRD)]);
    assert_eq!(*host.slept.lock().unwrap(), [Duration::from_secs(2)]);
}

#[test]
fn watch_backs_off_while_the_server_is_unavailable() {
    let s = control_plane();
    // Retry-After past --timeout: one attempt per poll, the watch's own backoff between.
    let down = || {
        ResponseTemplate::new(503)
            .insert_header("Retry-After", "3600")
            .set_body_json(json!({"detail": "down"}))
    };
    poll_answers(
        &s,
        vec![
            down(),
            down(),
            down(),
            ResponseTemplate::new(200).set_body_json(pending_of(&[FIRST])),
        ],
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--timeout",
            "1s",
            "--output",
            "jsonl",
            "approvals",
            "watch",
            "--count",
            "1",
            "--interval",
            "5",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(lines(&r).len(), 1);
    let slept: Vec<u64> = host
        .slept
        .lock()
        .unwrap()
        .iter()
        .map(Duration::as_secs)
        .collect();
    assert_eq!(slept, [10, 20, 40]);
    assert!(r.err.contains("polling again in 10s"), "{}", r.err);
}

#[test]
fn watch_stops_on_a_refusal_that_will_not_change() {
    let s = control_plane();
    s.mount(mock("list_pending").respond_with(
        ResponseTemplate::new(401).set_body_json(json!({"detail": "Not authenticated"})),
    ));
    let r = run(&signed_in(&s), &["--json", "approvals", "watch"]);
    assert_eq!(r.code, 3, "{}", r.err);
}

#[test]
fn a_service_account_may_watch() {
    let s = control_plane();
    serve(&s, &["list_service_account"]);
    let r = run(
        &host_with(&s, SERVICE_ACCOUNT, ""),
        &["--output", "jsonl", "approvals", "watch", "--count", "4"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(lines(&r).len(), 4);
}

// ------------------------------------------------------------------ deciding

#[test]
fn a_person_at_the_terminal_approves_with_the_confirmation_and_a_fresh_code() {
    let s = control_plane();
    serve(
        &s,
        &["show", "approve_step_up_required", "approve_with_step_up"],
    );
    let host = at_terminal(&s, &["0000A1", "654321"]);
    let r = run(
        &host,
        &[
            "--json",
            "approvals",
            "approve",
            FIRST,
            "--note",
            "  checked with the payee ",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    schema_valid("ApprovalDecision", &doc);
    assert_eq!(doc["kind"], "ApprovalDecision");
    assert_eq!(doc["status"], "approved");
    // The requester's token: never the approver's to see.
    assert!(doc.get("approval_token").is_none(), "{doc:#}");
    r.assert_hides(APPROVAL_TOKEN);
    r.assert_hides("654321");
    // The request was shown before the person confirmed it, at the
    // terminal the confirmation is read from (never on standard error).
    let prompts = host.prompts.lock().unwrap().join("\n");
    for shown in [
        "send_payment",
        "agent-1",
        "\"amount\":1200",
        "checked with the payee",
    ] {
        assert!(prompts.contains(shown), "{shown}: {prompts}");
    }
    assert!(!r.err.contains("You are about to"), "{}", r.err);
    let calls = decisions(&s, FIRST);
    assert_eq!(calls.len(), 2);
    assert!(!calls[0].headers.contains_key(STEP_UP));
    assert_eq!(calls[1].headers[STEP_UP], "totp=654321");
    assert!(host.answers.lock().unwrap().is_empty());
}

#[test]
fn a_reject_needs_its_reason_and_records_it() {
    let s = control_plane();
    owe_step_up(&s, SECOND);
    serve(&s, &["reject_with_step_up"]);
    show_with(&s, SECOND, |_| ());
    let host = at_terminal(&s, &["0000a2", "222222"]);
    let r = run(&host, &["--json", "approvals", "reject", SECOND]);
    assert_eq!(r.code, 2, "{}", r.err);
    let r = run(
        &host,
        &["--json", "approvals", "reject", SECOND, "--note", "   "],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(approval_calls(&s), 0);
    let r = run(
        &host,
        &[
            "--json",
            "approvals",
            "reject",
            SECOND,
            "--note",
            "the branch is protected",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["status"], "rejected");
    let calls = decisions(&s, SECOND);
    assert_eq!(calls.len(), 2);
    assert_eq!(
        serde_json::from_slice::<Value>(&calls[1].body).unwrap(),
        exchange("reject_with_step_up")["request"]
    );
}

#[test]
fn without_a_person_at_a_terminal_nothing_is_read_and_nothing_is_decided() {
    let s = control_plane();
    serve(
        &s,
        &["show", "approve_step_up_required", "approve_with_step_up"],
    );
    // An agent: the confirmation and the code piped on standard input.
    let piped = signed_in(&s).with_stdin(&["0000a1", "654321"]);
    let r = run(&piped, &["--json", "approvals", "approve", FIRST]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(code_of(&r), "input_required");
    assert_eq!(
        r.error()["error"]["details"]["reason"],
        "stdin_not_terminal"
    );
    assert!(
        r.error()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("never decide")
    );
    assert_eq!(
        piped.stdin.lock().unwrap().len(),
        2,
        "standard input was read"
    );
    // A terminal, but the run says no input: the flag, CI, BRUTOR_NO_INPUT.
    for (env, flag, reason) in [
        (None, Some("--no-input"), "no_input_flag"),
        (Some(("CI", "true")), None, "ci"),
        (Some(("BRUTOR_NO_INPUT", "1")), None, "no_input_variable"),
    ] {
        let mut host = at_terminal(&s, &["0000a1", "654321"]);
        if let Some((k, v)) = env {
            host = host.with_env(k, v);
        }
        let mut args = vec!["--json"];
        args.extend(flag);
        args.extend(["approvals", "reject", FIRST, "--note", "no"]);
        let r = run(&host, &args);
        assert_eq!(r.code, 2, "{reason}: {}", r.err);
        assert_eq!(r.error()["error"]["details"]["reason"], reason);
        assert_eq!(
            host.answers.lock().unwrap().len(),
            2,
            "{reason}: the terminal was read"
        );
    }
    // A terminal on stdin but not on stderr (the prompt would go nowhere).
    let mut host = at_terminal(&s, &["0000a1"]);
    host.terminals.stderr = false;
    assert_eq!(
        run(&host, &["--json", "approvals", "approve", FIRST]).code,
        2
    );
    assert_eq!(approval_calls(&s), 0, "nothing reaches the server");
}

#[test]
fn there_is_no_flag_that_confirms_or_carries_the_code() {
    let s = control_plane();
    serve(&s, &["show"]);
    for flag in [
        &["--yes"][..],
        &["-y"],
        &["--force"],
        &["--totp", "654321"],
        &["--code", "654321"],
        &["--step-up", "totp=654321"],
        &["--confirm", "0000a1"],
    ] {
        let host = at_terminal(&s, &["0000a1", "654321"]);
        let mut args = vec!["--json", "approvals", "approve", FIRST];
        args.extend_from_slice(flag);
        let r = run(&host, &args);
        assert_eq!(r.code, 2, "{flag:?}: {}", r.err);
    }
    assert_eq!(approval_calls(&s), 0);
}

#[test]
fn a_code_in_the_environment_is_never_sent() {
    let s = control_plane();
    serve(&s, &["show"]);
    owe_step_up(&s, FIRST);
    // The person confirms, then the terminal gives no code.
    // Names a script might try; none is a variable of brutor (built here so
    // the variable registry's scan does not take them for ones it reads).
    let mut host = at_terminal(&s, &["0000a1"]).with_env("X_BRUTOR_STEP_UP", "totp=654321");
    for (name, value) in [
        ("STEP_UP", "totp=654321"),
        ("TOTP", "654321"),
        ("STEP_UP_CODE", "654321"),
    ] {
        host = host.with_env(&format!("BRUTOR_{name}"), value);
    }
    let r = run(&host, &["--json", "approvals", "approve", FIRST]);
    assert_eq!(r.code, 2, "{}", r.err);
    let calls = decisions(&s, FIRST);
    assert_eq!(calls.len(), 1, "the code was never asked for again");
    assert!(calls.iter().all(|c| !c.headers.contains_key(STEP_UP)));
}

#[test]
fn a_wrong_confirmation_decides_nothing() {
    let s = control_plane();
    serve(&s, &["show"]);
    for typed in ["y", "yes", "", FIRST, "0000a2", "000a1"] {
        let host = at_terminal(&s, &[typed, "654321"]);
        let r = run(&host, &["--json", "approvals", "approve", FIRST]);
        assert_eq!(r.code, 2, "{typed:?}: {}", r.err);
        assert_eq!(r.error()["error"]["details"]["reason"], "not_confirmed");
    }
    assert!(decisions(&s, FIRST).is_empty());
}

#[test]
fn a_replayed_code_is_refused_once_and_never_sent_again() {
    let s = control_plane();
    show_with(&s, SECOND, |_| ());
    owe_step_up(&s, SECOND);
    serve(&s, &["reject_replayed_code"]);
    // The person types the code they used a moment ago.
    let host = at_terminal(&s, &["0000a2", "654321"]);
    let r = run(
        &host,
        &[
            "--json",
            "approvals",
            "reject",
            SECOND,
            "--note",
            "the branch is protected",
        ],
    );
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(code_of(&r), "step_up_failed");
    assert!(
        r.error()["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("next code")
    );
    assert_eq!(decisions(&s, SECOND).len(), 2);
    assert_eq!(s.requests_to(&format!("{LIST}/{SECOND}/reject")).len(), 2);
    // A refused code is not a refused session: the person stays signed in.
    assert!(!host.keychain().is_empty());
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("local@{}", s.uri()))
            .as_deref(),
        Some(TOKEN)
    );
}

#[test]
fn a_service_account_never_decides_neither_here_nor_on_the_server() {
    let s = control_plane();
    serve(&s, &["show", "approve_service_account"]);
    // Refused before anything is sent: from the profile, or BRUTOR_TOKEN.
    let host = host_with(&s, SERVICE_ACCOUNT, "").interactive();
    host.answers.lock().unwrap().push_back("0000a3".into());
    let r = run(&host, &["--json", "approvals", "approve", THIRD]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(r.error()["error"]["details"]["reason"], "service_account");
    let env = at_terminal(&s, &["0000a3"]).with_env("BRUTOR_TOKEN", SERVICE_ACCOUNT);
    let r = run(
        &env,
        &["--json", "approvals", "reject", THIRD, "--note", "x"],
    );
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(approval_calls(&s), 0);
    // A token the CLI does not recognise as one: the server refuses it.
    show_with(&s, THIRD, |_| ());
    let host = at_terminal(&s, &["0000a3"]);
    let r = run(&host, &["--json", "approvals", "approve", THIRD]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(r.error()["error"]["http_status"], 403);
}

#[test]
fn a_read_only_profile_never_decides() {
    let s = control_plane();
    serve(&s, &["show"]);
    let host = host_with(&s, TOKEN, "read_only = true\n").interactive();
    host.answers.lock().unwrap().push_back("0000a1".into());
    let r = run(&host, &["--json", "approvals", "approve", FIRST]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(r.error()["error"]["details"]["reason"], "read_only_profile");
    assert!(host.config_text().contains("read_only = true"));
    assert_eq!(approval_calls(&s), 0);
}

#[test]
fn the_raiser_approving_is_refused_with_exit_4_and_says_why() {
    let s = control_plane();
    show_with(&s, THIRD, |_| ());
    owe_step_up(&s, THIRD);
    serve(&s, &["approve_self_approval"]);
    // In JSON: the server's code and message.
    let host = at_terminal(&s, &["0000a3", "333333"]);
    let r = run(&host, &["--json", "approvals", "approve", THIRD]);
    assert_eq!(r.code, 4, "{}", r.err);
    let e = &r.error()["error"];
    assert_eq!(e["code"], "self_approval_refused");
    assert_eq!(e["http_status"], 403);
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("You raised this request")
    );
    assert!(
        e["hint"]
            .as_str()
            .unwrap()
            .contains("another administrator")
    );
    // In a table: one line and the hint, on stderr; nothing on stdout.
    let host = at_terminal(&s, &["0000a3", "333333"]);
    let r = run(&host, &["approvals", "approve", THIRD]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(r.out.is_empty());
    assert!(
        r.err.contains("self_approval_refused") || r.err.contains("You raised this request"),
        "{}",
        r.err
    );
    assert!(r.err.contains("another administrator"), "{}", r.err);
}

#[test]
fn a_decided_request_is_not_offered_and_a_race_exits_6() {
    let s = control_plane();
    show_with(&s, FIRST, |a| a["status"] = json!("approved"));
    let host = at_terminal(&s, &["0000a1", "111111"]);
    let r = run(&host, &["--json", "approvals", "approve", FIRST]);
    assert_eq!(r.code, 6, "{}", r.err);
    assert_eq!(host.answers.lock().unwrap().len(), 2, "nothing was asked");
    assert!(decisions(&s, FIRST).is_empty());
    // Decided by someone else between the read and the decision.
    let s = control_plane();
    show_with(&s, FIRST, |_| ());
    owe_step_up(&s, FIRST);
    serve(&s, &["approve_already_decided"]);
    let r = run(
        &at_terminal(&s, &["0000a1", "111111"]),
        &["--json", "approvals", "approve", FIRST],
    );
    assert_eq!(r.code, 6, "{}", r.err);
}

#[test]
fn a_request_past_its_deadline_exits_5() {
    let s = control_plane();
    show_with(&s, FOURTH, |_| ());
    owe_step_up(&s, FOURTH);
    serve(&s, &["approve_expired"]);
    let r = run(
        &at_terminal(&s, &["0000a4", "444444"]),
        &["--json", "approvals", "approve", FOURTH],
    );
    assert_eq!(r.code, 5, "{}", r.err);
}

#[test]
fn what_the_server_sends_cannot_rewrite_the_prompt() {
    let s = control_plane();
    show_with(&s, FIRST, |a| {
        a["capability_name"] = json!("harmless\u{1b}[2J\u{1b}[1;1Hrequest: something-else\u{202e}");
        a["call_arguments"] = json!({"x": "\u{1b}]0;title\u{7}"});
    });
    let host = at_terminal(&s, &["wrong"]);
    let r = run(&host, &["--json", "approvals", "approve", FIRST]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(!r.err.contains('\u{1b}'), "{:?}", r.err);
    assert!(!r.err.contains('\u{202e}'), "{:?}", r.err);
}
