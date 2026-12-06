// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor systems`, `runs`, `contracts` and `drift` against a mock control
//! plane and gateway: the requests the CLI sends, the documents and exit
//! codes it ends with; and the controls of a contract decision, which no
//! flag, variable or pipe can bypass.

mod common;

use std::path::Path;

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use std::sync::OnceLock;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

const TOKEN: &str = "opaque-Session-Secret-5e1f0a9b8c";
const KEY: &str = "sk_brutor_api_Runtime-Secret-7c41d09e";
const MINE: &str = env!("CARGO_PKG_VERSION");
/// The AI Systems of the recording (`control-plane/tests/test_cli_governance_answers.py`).
const SYS: &str = "sys-gov";
const BARE: &str = "sys-gov-bare";
/// The contract the recording mints, approves and promotes, and its hash.
const HASH: &str = "sha256:9f2c4e1ab7d03c55e8a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4c0ffee";
const CODE: &str = "c0ffee";
const RECORDED: &str = include_str!("fixtures/governance_answers.json");

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn control_plane() -> Server {
    let s = Server::start();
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
fn signed_in(server: &Server) -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{0}\"\ngateway = \"{0}\"\n",
        server.uri()
    ));
    host.keychain().put(
        CredentialKind::Admin,
        &format!("local@{}", server.uri()),
        TOKEN,
    );
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schema_valid(kind: &str, doc: &Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/output");
    let text = std::fs::read_to_string(dir.join(format!("{kind}.json")))
        .unwrap_or_else(|e| panic!("{kind}: {e}"));
    let v = jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

/// The document of a run that ended with `code`, of kind `kind`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn doc(r: &Ran, code: u8, kind: &str) -> Value {
    assert_eq!(r.code, code, "stdout: {}\nstderr: {}", r.out, r.err);
    let d = r.json();
    assert_eq!(d["kind"], kind, "{d:#}");
    schema_valid(kind, &d);
    r.assert_hides(TOKEN);
    r.assert_hides(KEY);
    d
}

/// The error document of a run that ended with `code`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn error(r: &Ran, code: u8) -> Value {
    assert_eq!(r.code, code, "stdout: {}\nstderr: {}", r.out, r.err);
    assert!(r.out.is_empty(), "stdout on failure: {}", r.out);
    let e = r.error();
    schema_valid("Error", &e);
    r.assert_hides(TOKEN);
    e["error"].clone()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn body(r: &wiremock::Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn query(r: &wiremock::Request, name: &str) -> Option<String> {
    r.url
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

// ================================================================== the server's answers

/// One recorded exchange: what the CLI sends, and what the server answers.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn exchange(name: &str) -> &'static Value {
    static ALL: OnceLock<Value> = OnceLock::new();
    let all = ALL.get_or_init(|| serde_json::from_str(RECORDED).unwrap());
    all["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .unwrap_or_else(|| panic!("no recorded exchange {name:?}"))
}

/// The server's answer of `name`, with `edit` applied (for a state the
/// recording does not have, derived from it).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn answer(name: &str) -> Value {
    exchange(name)["response"].clone()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn template(status: u64, response: &Value) -> ResponseTemplate {
    let t = ResponseTemplate::new(u16::try_from(status).unwrap());
    if response.is_null() {
        t
    } else {
        // The server's bytes: members in its order.
        t.set_body_raw(serde_json::to_string(response).unwrap(), "application/json")
    }
}

/// Serve the recorded exchange `name` (matched on its method, path and query).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn serve(s: &Server, name: &str) {
    serve_as(s, name, answer(name));
}

/// Serve exchange `name`'s request with `response` instead of the recorded answer.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn serve_as(s: &Server, name: &str, response: Value) {
    let e = exchange(name);
    let mut m =
        Mock::given(method(e["method"].as_str().unwrap())).and(path(e["path"].as_str().unwrap()));
    for (k, v) in e["query"].as_object().unwrap() {
        m = m.and(query_param(k.as_str(), v.as_str().unwrap()));
    }
    s.mount(m.respond_with(template(e["status"].as_u64().unwrap(), &response)));
}

/// The CLI sent exchange `name`'s request: its body, and its query (the CLI
/// may send a member the recording leaves to the server's default only when
/// it equals that default, which the recording then names).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn sent_as_recorded(s: &Server, name: &str) {
    let e = exchange(name);
    let matching: Vec<wiremock::Request> = s
        .requests_to(e["path"].as_str().unwrap())
        .into_iter()
        .filter(|r| r.method.as_str() == e["method"])
        .filter(|r| {
            e["query"]
                .as_object()
                .unwrap()
                .iter()
                .all(|(k, v)| query(r, k).as_deref() == v.as_str())
        })
        .collect();
    assert!(
        !matching.is_empty(),
        "{name}: the CLI did not send the recorded request"
    );
    for r in &matching {
        if e["request"].is_null() {
            assert!(
                r.body.is_empty() || body(r) == json!({}),
                "{name}: a body the server takes none of"
            );
        } else {
            assert_eq!(
                body(r),
                e["request"],
                "{name}: the body differs from the one recorded"
            );
        }
    }
}

/// `v` without its null and empty members, at every depth.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn meaningful(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), meaningful(x)))
                .filter(|(_, x)| {
                    !(x.is_null()
                        || x.as_object().is_some_and(|o| o.is_empty())
                        || x.as_array().is_some_and(|a| a.is_empty()))
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(meaningful).collect()),
        other => other.clone(),
    }
}

// ================================================================== systems

#[test]
fn systems_list_sends_the_recorded_query_and_keeps_the_servers_members() {
    let s = control_plane();
    serve(&s, "systems_list");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "systems", "list"]),
        0,
        "AiSystemList",
    );
    sent_as_recorded(&s, "systems_list");
    let ids: Vec<&str> = d["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&SYS) && ids.contains(&BARE), "{ids:?}");
    let served = &answer("systems_list")["systems"][0];
    let listed = d["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == served["id"])
        .unwrap();
    // Every member the server sent, as it sent it (the generated type
    // leaves out a member that is null or empty).
    assert_eq!(meaningful(listed), meaningful(served));
    assert_eq!(d["next"], Value::Null);
    let t = run(&host, &["systems", "list"]);
    assert!(t.out.contains("SYSTEM") && t.out.contains(SYS), "{}", t.out);
}

#[test]
fn systems_list_filters() {
    let s = control_plane();
    serve(&s, "systems_list");
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/ai-systems"))
            .respond_with(ok(answer("systems_list"))),
    );
    let host = signed_in(&s);
    doc(
        &run(
            &host,
            &[
                "--json",
                "systems",
                "list",
                "--stage",
                "active",
                "--risk-tier",
                "high",
                "--owner",
                "ops",
                "--kind",
                "agent",
                "--undocumented",
                "--include-inactive",
                "--limit",
                "2",
            ],
        ),
        0,
        "AiSystemList",
    );
    let req = s.requests_to("/v1/admin/ai-systems").pop().unwrap();
    for (k, v) in [
        ("lifecycle_stage", "active"),
        ("risk_tier", "high"),
        ("owner", "ops"),
        ("system_kind", "agent"),
        ("undocumented_only", "true"),
        ("include_inactive", "true"),
        ("limit", "2"),
    ] {
        assert_eq!(query(&req, k).as_deref(), Some(v), "{k}");
    }
    assert_eq!(
        run(&host, &["systems", "list", "--stage", "shipped"]).code,
        2
    );
}

#[test]
fn systems_show_and_a_group_that_is_not_an_ai_system() {
    let s = control_plane();
    serve(&s, "system_show");
    serve(&s, "system_show_default_group");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "systems", "show", SYS]),
        0,
        "AiSystem",
    );
    assert_eq!(d["group_type"], "ai_system");
    assert_eq!(d["name"], answer("system_show")["name"]);
    let e = error(
        &run(&host, &["--json", "systems", "show", "group-default-t1"]),
        5,
    );
    assert_eq!(e["code"], "not_found");
    assert!(
        e["message"].as_str().unwrap().contains("not an AI System"),
        "{e:#}"
    );
}

#[test]
fn systems_health() {
    let s = control_plane();
    serve(&s, "system_health");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "systems", "health", SYS]),
        0,
        "AiSystemHealth",
    );
    sent_as_recorded(&s, "system_health");
    assert_eq!(d["health_state"], answer("system_health")["health_state"]);
}

const LIFECYCLE_BARE: &str = "/v1/admin/ai-systems/sys-gov-bare/lifecycle";

#[test]
fn lifecycle_without_to_reads_what_each_move_requires() {
    let s = control_plane();
    serve(&s, "lifecycle_options");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "systems", "lifecycle", BARE]),
        0,
        "Lifecycle",
    );
    assert_eq!(d["current_stage"], "proposed");
    let t = run(&host, &["systems", "lifecycle", BARE]);
    assert!(
        t.out.contains("-> approved") && t.out.contains("[MISSING]"),
        "{}",
        t.out
    );
}

#[test]
fn lifecycle_check_exits_9_with_every_unmet_requirement_and_moves_nothing() {
    let s = control_plane();
    serve(&s, "lifecycle_check_refused");
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--json",
            "systems",
            "lifecycle",
            BARE,
            "--to",
            "approved",
            "--check",
        ],
    );
    let d = doc(&r, 9, "LifecycleCheck");
    sent_as_recorded(&s, "lifecycle_check_refused");
    assert_eq!(d["dry_run"], true);
    let unmet: Vec<&str> = d["decision"]["unmet"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["key"].as_str().unwrap())
        .collect();
    assert!(
        unmet.contains(&"contract_minted") && unmet.contains(&"owner_set"),
        "{unmet:?}"
    );
    for k in &unmet {
        assert!(r.err.contains(k), "the note names {k}: {}", r.err);
    }
    let t = run(
        &host,
        &["systems", "lifecycle", BARE, "--to", "approved", "--check"],
    );
    assert_eq!(t.code, 9);
    assert!(
        t.out.contains("FAILED") && t.out.contains("[MISSING] An accountable owner is named"),
        "{}",
        t.out
    );
    // Only dry runs were sent.
    assert!(
        s.requests_to(LIFECYCLE_BARE)
            .iter()
            .all(|r| query(r, "dry_run").as_deref() == Some("true"))
    );
}

#[test]
fn lifecycle_check_exits_0_when_the_move_would_be_made() {
    let s = control_plane();
    serve(&s, "lifecycle_check_allowed");
    let host = signed_in(&s);
    let d = doc(
        &run(
            &host,
            &[
                "--json",
                "systems",
                "lifecycle",
                SYS,
                "--to",
                "proposed",
                "--check",
                "--approved-by",
                "Risk Owner",
            ],
        ),
        0,
        "LifecycleCheck",
    );
    sent_as_recorded(&s, "lifecycle_check_allowed");
    assert_eq!(d["decision"]["allowed"], true);
}

#[test]
fn a_check_the_server_did_not_run_as_a_dry_run_is_never_reported_as_one() {
    // A control plane that ignores `dry_run` made the move: exit 1, not 0.
    let s = control_plane();
    let mut made = answer("lifecycle_check_allowed");
    made.as_object_mut().unwrap().remove("dry_run");
    serve_as(&s, "lifecycle_check_allowed", made);
    let host = signed_in(&s);
    let e = error(
        &run(
            &host,
            &[
                "--json",
                "systems",
                "lifecycle",
                SYS,
                "--to",
                "proposed",
                "--check",
                "--approved-by",
                "Risk Owner",
            ],
        ),
        1,
    );
    assert_eq!(e["code"], "invalid_response");
}

#[test]
fn a_move_the_gate_refuses_is_exit_6_naming_what_is_missing() {
    let s = control_plane();
    serve(&s, "lifecycle_move_refused");
    let host = signed_in(&s);
    let e = error(
        &run(
            &host,
            &["--json", "systems", "lifecycle", BARE, "--to", "approved"],
        ),
        6,
    );
    sent_as_recorded(&s, "lifecycle_move_refused");
    assert_eq!(e["code"], "lifecycle_gate_refused");
    assert_eq!(e["details"]["decision"]["allowed"], false);
    let hint = e["hint"].as_str().unwrap();
    assert!(
        hint.contains("An accountable owner is named") && hint.contains("--check"),
        "{hint}"
    );
}

#[test]
fn a_move_the_gate_allows_is_reported_as_made() {
    let s = control_plane();
    serve(&s, "lifecycle_moved");
    let host = signed_in(&s);
    let d = doc(
        &run(
            &host,
            &[
                "--json",
                "systems",
                "lifecycle",
                SYS,
                "--to",
                "proposed",
                "--approved-by",
                "Risk Owner",
            ],
        ),
        0,
        "LifecycleTransition",
    );
    sent_as_recorded(&s, "lifecycle_moved");
    assert_eq!(d["dry_run"], false);
    assert_eq!(d["approved_by"], "Risk Owner");
}

#[test]
fn lifecycle_flags_that_shape_a_move_need_one() {
    let s = control_plane();
    let host = signed_in(&s);
    for args in [
        &["systems", "lifecycle", SYS, "--check"][..],
        &["systems", "lifecycle", SYS, "--approved-by", "x"][..],
        &[
            "systems",
            "lifecycle",
            SYS,
            "--to",
            "active",
            "--successor",
            "sys-2",
            "--no-successor",
        ][..],
        &["systems", "lifecycle", SYS, "--to", "shipped"][..],
    ] {
        assert_eq!(run(&host, args).code, 2, "{args:?}");
    }
    assert!(
        s.requests()
            .iter()
            .all(|r| !r.url.path().contains("/lifecycle"))
    );
}

#[test]
fn gate_exceptions_grant_list_and_revoke() {
    let s = control_plane();
    serve(&s, "gate_exceptions_list");
    serve(&s, "gate_exception_revoke");
    // The grant's body names a moment; the CLI sends the one it is given.
    let grant = exchange("gate_exception_grant");
    s.mount(
        Mock::given(method("POST"))
            .and(path(grant["path"].as_str().unwrap()))
            .respond_with(template(201, &grant["response"])),
    );
    let host = signed_in(&s);
    let d = doc(
        &run(
            &host,
            &[
                "--json",
                "systems",
                "gate-exceptions",
                "grant",
                SYS,
                "--requirement",
                "workload_identity_enforced",
                "--level",
                "bound_key",
                "--justification",
                "Workload identity rollout finishes in Q1",
                "--expires",
                "2026-11-26T10:00:00Z",
            ],
        ),
        0,
        "GateException",
    );
    assert_eq!(d["id"], grant["response"]["id"]);
    let sent = s
        .requests_to(grant["path"].as_str().unwrap())
        .into_iter()
        .find(|r| r.method.as_str() == "POST")
        .unwrap();
    assert_eq!(body(&sent), grant["request"]);
    let l = doc(
        &run(
            &host,
            &["--json", "systems", "gate-exceptions", "list", SYS],
        ),
        0,
        "GateExceptionList",
    );
    sent_as_recorded(&s, "gate_exceptions_list");
    assert_eq!(l["items"][0]["id"], grant["response"]["id"]);
    let id = grant["response"]["id"].as_str().unwrap();
    let rv = doc(
        &run(
            &host,
            &["--json", "systems", "gate-exceptions", "revoke", SYS, id],
        ),
        0,
        "GateExceptionRevoked",
    );
    assert_eq!(
        rv,
        json!({"apiVersion": "ai.brutor/cli/v1", "kind": "GateExceptionRevoked",
                          "ai_system_id": SYS, "exception_id": id, "revoked": true})
    );
    assert_eq!(
        run(
            &host,
            &[
                "systems",
                "gate-exceptions",
                "grant",
                SYS,
                "--requirement",
                "owner_set",
                "--level",
                "bound_key",
                "--justification",
                "x",
                "--expires",
                "2027-01-01T00:00:00Z"
            ]
        )
        .code,
        2
    );
}

#[test]
fn documentation_is_written_as_the_server_sealed_it() {
    let s = control_plane();
    serve(&s, "documentation");
    let host = signed_in(&s);
    let file = host.config.path().join("annex-iv.json");
    let r = run(
        &host,
        &[
            "--json",
            "systems",
            "documentation",
            SYS,
            "--framework",
            "eu-ai-act",
            "-o",
            file.to_str().unwrap(),
        ],
    );
    let d = doc(&r, 0, "ExportedFile");
    sent_as_recorded(&s, "documentation");
    let served = answer("documentation");
    assert_eq!(d["facts"]["digest"], served["digest"]);
    let written: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_string(&written).unwrap(),
        serde_json::to_string(&served).unwrap()
    );
    let shown = doc(
        &run(
            &host,
            &[
                "--json",
                "systems",
                "documentation",
                SYS,
                "--framework",
                "eu-ai-act",
            ],
        ),
        0,
        "Documentation",
    );
    assert_eq!(shown["digest"], served["digest"]);
    assert_eq!(
        run(&host, &["systems", "documentation", SYS]).code,
        2,
        "--framework is required"
    );
}

// ================================================================== drift

#[test]
fn drift_list_reads_the_feed_or_one_systems_findings() {
    let s = control_plane();
    serve(&s, "drift_feed");
    serve(&s, "drift_system");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "drift", "list"]),
        0,
        "DriftFindingList",
    );
    sent_as_recorded(&s, "drift_feed");
    assert_eq!(
        d["items"].as_array().unwrap().len(),
        answer("drift_feed")["events"].as_array().unwrap().len()
    );
    assert_eq!(
        query(&s.requests_to("/v1/admin/drift")[0], "status"),
        None,
        "the feed's default is the server's"
    );
    doc(
        &run(
            &host,
            &[
                "--json", "drift", "list", "--system", SYS, "--status", "active",
            ],
        ),
        0,
        "DriftFindingList",
    );
    sent_as_recorded(&s, "drift_system");
    assert_eq!(run(&host, &["drift", "list", "--status", "closed"]).code, 2);
}

#[test]
fn drift_show_reads_one_finding() {
    let s = control_plane();
    serve(&s, "drift_show");
    serve(&s, "drift_show_unknown");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "drift", "show", "drift-1"]),
        0,
        "DriftFinding",
    );
    assert_eq!(d["id"], "drift-1");
    assert_eq!(
        error(&run(&host, &["--json", "drift", "show", "drift-none"]), 5)["code"],
        "not_found"
    );
}

#[test]
fn ack_resolve_and_false_positive_send_what_the_server_takes() {
    let s = control_plane();
    for n in [
        "drift_ack",
        "drift_resolve_accepted",
        "drift_resolve_cause_fixed",
        "drift_false_positive",
    ] {
        serve(&s, n);
    }
    let host = signed_in(&s);
    let a = doc(
        &run(
            &host,
            &["--json", "drift", "ack", "drift-1", "--note", "looking"],
        ),
        0,
        "DriftFinding",
    );
    assert_eq!(a["status"], "acknowledged");
    sent_as_recorded(&s, "drift_ack");
    let r = doc(
        &run(
            &host,
            &[
                "--json",
                "drift",
                "resolve",
                "drift-1",
                "--kind",
                "accepted_change",
                "--note",
                "The new model is the new normal",
            ],
        ),
        0,
        "DriftResolution",
    );
    sent_as_recorded(&s, "drift_resolve_accepted");
    assert!(
        !r["baseline_epoch"].is_null(),
        "accepted_change writes a baseline epoch"
    );
    let c = doc(
        &run(
            &host,
            &[
                "--json",
                "drift",
                "resolve",
                "drift-2",
                "--kind",
                "cause_fixed",
                "--note",
                "Provider outage",
                "--cause-category",
                "provider_outage",
            ],
        ),
        0,
        "DriftResolution",
    );
    sent_as_recorded(&s, "drift_resolve_cause_fixed");
    assert!(
        !c["incident_window"].is_null(),
        "cause_fixed declares an incident window"
    );
    let f = doc(
        &run(
            &host,
            &[
                "--json",
                "drift",
                "false-positive",
                "drift-3",
                "--note",
                "Seasonal traffic",
            ],
        ),
        0,
        "DriftResolution",
    );
    sent_as_recorded(&s, "drift_false_positive");
    assert_eq!(f["status"], "false_positive");
    let t = run(
        &host,
        &[
            "drift",
            "resolve",
            "drift-2",
            "--kind",
            "cause_fixed",
            "--note",
            "Provider outage",
            "--cause-category",
            "provider_outage",
        ],
    );
    assert!(t.out.contains("incident window"), "{}", t.out);
}

#[test]
fn a_finding_closed_already_is_exit_6() {
    let s = control_plane();
    serve(&s, "drift_resolve_closed");
    let host = signed_in(&s);
    let e = error(
        &run(
            &host,
            &[
                "--json",
                "drift",
                "resolve",
                "drift-1",
                "--kind",
                "accepted_change",
                "--note",
                "again",
            ],
        ),
        6,
    );
    sent_as_recorded(&s, "drift_resolve_closed");
    assert!(
        e["message"].as_str().unwrap().contains("already closed"),
        "{e:#}"
    );
}

#[test]
fn resolve_refuses_flags_its_kind_has_no_use_for() {
    let s = control_plane();
    let host = signed_in(&s);
    for args in [
        // A window belongs to cause_fixed alone.
        &[
            "drift",
            "resolve",
            "d1",
            "--kind",
            "accepted_change",
            "--note",
            "n",
            "--window-start",
            "2026-11-20T00:00:00Z",
        ][..],
        &[
            "drift",
            "resolve",
            "d1",
            "--kind",
            "accepted_change",
            "--note",
            "n",
            "--tenant-wide",
        ][..],
        &[
            "drift",
            "resolve",
            "d1",
            "--kind",
            "accepted_change",
            "--note",
            "n",
            "--incident-window",
            "iw-1",
        ][..],
        // An existing window, or a new one: not both.
        &[
            "drift",
            "resolve",
            "d1",
            "--kind",
            "cause_fixed",
            "--note",
            "n",
            "--incident-window",
            "iw-1",
            "--tenant-wide",
        ][..],
        // A false positive is a command of its own; a close always has a note.
        &[
            "drift",
            "resolve",
            "d1",
            "--kind",
            "false_positive",
            "--note",
            "n",
        ][..],
        &["drift", "resolve", "d1", "--kind", "accepted_change"][..],
        &["drift", "false-positive", "d1"][..],
    ] {
        assert_eq!(run(&host, args).code, 2, "{args:?}");
    }
    assert!(
        s.requests()
            .iter()
            .all(|r| !r.url.path().starts_with("/v1/admin/drift"))
    );
}

// ================================================================== runs

#[test]
fn runs_list_needs_a_system_and_pages_its_runs() {
    let s = control_plane();
    serve(&s, "runs_list");
    let host = signed_in(&s);
    assert_eq!(run(&host, &["runs", "list"]).code, 2);
    let d = doc(
        &run(&host, &["--json", "runs", "list", "--system", SYS]),
        0,
        "RunList",
    );
    sent_as_recorded(&s, "runs_list");
    assert_eq!(d["items"][0]["id"], "run-gov");
}

#[test]
fn runs_show_and_policy_decisions() {
    let s = control_plane();
    serve(&s, "run_show");
    serve(&s, "run_policy_decisions");
    let host = signed_in(&s);
    let d = doc(
        &run(&host, &["--json", "runs", "show", "root-gov"]),
        0,
        "Run",
    );
    assert_eq!(d["id"], "run-gov");
    doc(
        &run(&host, &["--json", "runs", "policy-decisions", "root-gov"]),
        0,
        "RunPolicyDecisionList",
    );
    sent_as_recorded(&s, "run_policy_decisions");
}

#[test]
fn the_recorded_trajectory_and_consequences() {
    // Read with Postgres-only SQL on the server, so recorded with
    // BRUTOR_PG_TESTS=1: the CLI asks for the largest page from offset 0.
    let s = control_plane();
    serve(&s, "run_trajectory");
    serve(&s, "run_consequences");
    let host = signed_in(&s);
    let t = doc(
        &run(&host, &["--json", "runs", "trajectory", "root-gov"]),
        0,
        "RunTrajectory",
    );
    sent_as_recorded(&s, "run_trajectory");
    assert_eq!(t["run_id"], "run-gov", "{t}");
    assert_eq!(t["action_count"], 3, "{t}");
    doc(
        &run(&host, &["--json", "runs", "consequences", "root-gov"]),
        0,
        "RunConsequenceList",
    );
    sent_as_recorded(&s, "run_consequences");
}

#[test]
fn the_trajectory_of_a_run_with_no_turns_is_an_empty_one() {
    // A run that made one call and no turn yet (found live): the server's
    // `turns` is `[]`, which the typed answer drops; the document still has
    // its lists, empty, and the command succeeds.
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/runs/root-gov/trajectory"))
            .respond_with(ok(json!({
                "run_id": "run-gov", "root_task_id": "root-gov", "step_count": 0, "turn_count": 0,
                "action_count": 1, "turn_attribution": "inferred", "unphased": true,
                "steps": [], "turns": [], "total": 0, "limit": 200, "offset": 0
            }))),
    );
    let host = signed_in(&s);
    let t = doc(
        &run(&host, &["--json", "runs", "trajectory", "root-gov"]),
        0,
        "RunTrajectory",
    );
    assert_eq!(t["turns"], json!([]), "{t}");
    assert_eq!(t["steps"], json!([]), "{t}");
    assert_eq!(t["action_count"], 1, "{t}");
}

#[test]
fn trajectory_and_consequences() {
    // Pages of turns and a consequence pair, which the recorded run has
    // none of: built from the API document's types (the recorded answers:
    // `the_recorded_trajectory_and_consequences`).
    let s = control_plane();
    // The turns are paged on the server: the CLI reads every page.
    let page = |offset: i64, turn: &str| {
        json!({
            "run_id": "run-gov", "root_task_id": "root-gov", "step_count": 1, "turn_count": 2, "action_count": 3,
            "steps": [{"step_id": "s1", "step_name": "lookup", "turns": 2, "actions": 3, "tokens": 4200,
                       "cost_usd": 0.021, "first_at": "2026-11-26T10:00:00Z"}],
            "turns": [{"turn_id": turn, "step_id": "s1", "tools": ["crm/lookup"], "action_count": 3}],
            "total": 2, "limit": 1, "offset": offset
        })
    };
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/runs/root-gov/trajectory"))
            .and(query_param("offset", "0"))
            .respond_with(ok(page(0, "t1"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/runs/root-gov/trajectory"))
            .and(query_param("offset", "1"))
            .respond_with(ok(page(1, "t2"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/runs/root-gov/consequences"))
            .and(query_param("within", "3"))
            .respond_with(ok(json!({"run_id": "run-gov", "within": 3, "total": 1, "limit": 500, "offset": 0,
                                     "pairs": [{"actions_apart": 1, "trip_action_no": 2, "after_action_no": 3,
                                                "trip_check": "pii", "trip_blocked": false,
                                                "after_capability": "crm/lookup"}]}))),
    );
    let host = signed_in(&s);
    let t = doc(
        &run(&host, &["--json", "runs", "trajectory", "root-gov"]),
        0,
        "RunTrajectory",
    );
    assert_eq!(t["steps"][0]["step_id"], "s1");
    assert_eq!(
        t["turns"].as_array().unwrap().len(),
        2,
        "every page of the turns"
    );
    assert_eq!(
        (
            t["turns"][0]["turn_id"].as_str(),
            t["turns"][1]["turn_id"].as_str()
        ),
        (Some("t1"), Some("t2"))
    );
    let table = run(&host, &["runs", "trajectory", "root-gov"]);
    assert!(
        table.out.contains("STEP") && table.out.contains("lookup"),
        "{}",
        table.out
    );
    let c = doc(
        &run(
            &host,
            &[
                "--json",
                "runs",
                "consequences",
                "root-gov",
                "--within",
                "3",
            ],
        ),
        0,
        "RunConsequenceList",
    );
    assert_eq!(c["items"][0]["trip_check"], "pii");
}

#[test]
fn run_events_page_by_sequence_never_by_offset() {
    let s = control_plane();
    serve(&s, "run_events_first");
    serve(&s, "run_events_rest");
    let host = signed_in(&s);
    let first = doc(
        &run(
            &host,
            &["--json", "runs", "events", "root-gov", "--limit", "2"],
        ),
        0,
        "RunEventList",
    );
    sent_as_recorded(&s, "run_events_first");
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    assert_eq!(first["next"], "2");
    let second = doc(
        &run(
            &host,
            &[
                "--json", "runs", "events", "root-gov", "--limit", "2", "--cursor", "2",
            ],
        ),
        0,
        "RunEventList",
    );
    sent_as_recorded(&s, "run_events_rest");
    assert_eq!(second["items"][0]["seq"], 3);
    assert_eq!(second["next"], Value::Null);
    let all = doc(
        &run(
            &host,
            &[
                "--json", "runs", "events", "root-gov", "--limit", "2", "--all",
            ],
        ),
        0,
        "RunEventList",
    );
    assert_eq!(
        all["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["seq"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert!(s.requests().iter().all(|r| query(r, "offset").is_none()));
    assert_eq!(
        run(&host, &["runs", "events", "root-gov", "--cursor", "-1"]).code,
        2
    );
}

#[test]
fn follow_prints_each_event_once_as_it_is_recorded_until_the_run_is_finalized() {
    let s = control_plane();
    // While the run is open (derived from the recording: no run id yet, no
    // next page), its first two events; then the third, and it is finalized.
    let mut open = answer("run_events_first");
    open["run_id"] = Value::Null;
    open["next_after_seq"] = Value::Null;
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/runs/root-gov/events"))
            .and(query_param("after_seq", "0"))
            .respond_with(ok(open)),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/runs/root-gov/events"))
            .and(query_param("after_seq", "2"))
            .respond_with(ok(answer("run_events_rest"))),
    );
    let host = signed_in(&s);
    let r = run(
        &host,
        &[
            "--json",
            "runs",
            "events",
            "root-gov",
            "--follow",
            "--interval",
            "1",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let lines: Vec<Value> = r
        .out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines
            .iter()
            .map(|l| l["seq"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    for l in &lines {
        assert_eq!(l["kind"], "RunEvent");
        schema_valid("RunEvent", l);
    }
    assert_eq!(s.requests_to("/v1/admin/runs/root-gov/events").len(), 2);
    assert_eq!(
        run(&host, &["runs", "events", "root-gov", "--follow", "--all"]).code,
        2
    );
    assert_eq!(
        run(&host, &["runs", "events", "root-gov", "--interval", "1"]).code,
        2
    );
}

#[test]
fn runs_open_and_end_go_to_the_gateway_with_the_runtime_key() {
    // The Core Gateway's answers, as its API document types them.
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/runs"))
            .and(header("x-api-key", KEY))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "run": "rh_opaque", "root_task_id": "rt-9", "opened_by": "api",
                "expires_at": "2026-11-26T10:10:00Z", "ai_system_id": SYS
            }))),
    );
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/runs/rh_opaque/end"))
            .and(header("x-api-key", KEY))
            .respond_with(ok(json!({
                "run_id": "run-9", "root_task_id": "rt-9", "terminal_state": "exhausted",
                "chain_integrity": "verified", "action_count": 7, "total_cost_usd": 0.02,
                "reopened": false, "outcome_conformance": "declared", "run_class": "failed",
                "outcome_id": "answered"
            }))),
    );
    let host = signed_in(&s);
    // No runtime key: exit 3, nothing sent.
    let e = error(&run(&host, &["--json", "runs", "open"]), 3);
    assert_eq!(e["code"], "no_credential");
    assert!(s.requests_to("/v1/runs").is_empty());
    host.keychain()
        .put(CredentialKind::Runtime, &format!("local@{}", s.uri()), KEY);
    assert!(!host.keychain().is_empty() && host.config_text().contains("[profiles.local]"));
    assert!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("local@{}", s.uri()))
            .is_some()
    );
    let d = doc(
        &run(&host, &["--json", "runs", "open", "--group", "grp-1"]),
        0,
        "RunOpened",
    );
    assert_eq!(d["run"], "rh_opaque");
    let opened = &s.requests_to("/v1/runs")[0];
    assert_eq!(body(opened), json!({}));
    assert_eq!(opened.headers.get("x-resource-group").unwrap(), "grp-1");
    assert!(
        opened.headers.get("authorization").is_none(),
        "the admin session never reaches the gateway"
    );
    let d = doc(
        &run(
            &host,
            &[
                "--json",
                "runs",
                "end",
                "rh_opaque",
                "--state",
                "exhausted",
                "--outcome",
                "answered",
            ],
        ),
        0,
        "RunEnded",
    );
    assert_eq!(d["terminal_state"], "exhausted");
    assert_eq!(
        body(&s.requests_to("/v1/runs/rh_opaque/end")[0]),
        json!({"state": "exhausted", "outcome_id": "answered"})
    );
    assert_eq!(
        run(&host, &["runs", "end", "rh_opaque", "--state", "abandoned"]).code,
        2
    );
}

// ================================================================== contracts

const VERSION: &str = "/v1/admin/ai-systems/sys-gov/contracts/1";
const APPROVE: &str = "/v1/admin/contracts/ctr-uuid-2/approve";

/// A control plane that serves the recorded draft (v1).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn contracts_server() -> Server {
    let s = control_plane();
    serve(&s, "contract_version");
    s
}

/// A person at a terminal who will type `answers` there.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn at_terminal(s: &Server, answers: &[&str]) -> TestHost {
    let host = signed_in(s).interactive();
    host.answers
        .lock()
        .unwrap()
        .extend(answers.iter().map(|a| (*a).to_owned()));
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn decisions_sent(s: &Server) -> usize {
    s.requests()
        .iter()
        .filter(|r| r.url.path().starts_with("/v1/admin/contracts/"))
        .count()
}

#[test]
fn contracts_list_show_current_and_diff() {
    let s = control_plane();
    for n in [
        "contracts_list",
        "contract_version",
        "contract_current",
        "contract_diff",
    ] {
        serve(&s, n);
    }
    let host = signed_in(&s);
    let l = doc(
        &run(&host, &["--json", "contracts", "list", SYS]),
        0,
        "ContractList",
    );
    sent_as_recorded(&s, "contracts_list");
    assert_eq!(l["items"][0]["contract_hash"], HASH);
    let t = run(&host, &["contracts", "list", SYS]);
    assert!(
        t.out.contains("SELF-APPROVED") && t.out.contains("9f2c4e1ab7d0"),
        "{}",
        t.out
    );
    let v = doc(
        &run(&host, &["--json", "contracts", "show", SYS, "1"]),
        0,
        "Contract",
    );
    assert!(
        v["resolved_closure"].is_object(),
        "a version shows the closure it pins"
    );
    let c = doc(
        &run(&host, &["--json", "contracts", "show", SYS]),
        0,
        "Contract",
    );
    assert_eq!(c["is_active"], true);
    let d = doc(
        &run(&host, &["--json", "contracts", "diff", SYS, "1"]),
        0,
        "ContractDiff",
    );
    assert_eq!(d["summary"], answer("contract_diff")["summary"]);
    assert_eq!(run(&host, &["contracts", "show", SYS, "0"]).code, 2);
}

#[test]
fn a_self_approved_contract_says_so() {
    // An installation may let the minter approve their own draft; the server
    // then records it (`self_approved`) and the CLI never shows it as a
    // second person's approval.
    let s = control_plane();
    let mut own = answer("contract_version");
    own["approved_by"] = own["created_by"].clone();
    own["self_approved"] = json!(true);
    serve_as(&s, "contract_version", own);
    let host = signed_in(&s);
    let shown = run(&host, &["contracts", "show", SYS, "1"]);
    assert_eq!(shown.code, 0, "{}", shown.err);
    assert!(
        shown.out.contains("self-approved") && shown.out.contains("no second person"),
        "{}",
        shown.out
    );
    let plain = run(&host, &["contracts", "list", SYS]);
    assert!(!plain.out.contains("no second person"));
}

#[test]
fn export_writes_the_contract_document_byte_for_byte() {
    let s = control_plane();
    serve(&s, "contract_export");
    let host = signed_in(&s);
    let served = serde_json::to_string(&answer("contract_export")).unwrap();
    let out = run(&host, &["contracts", "export", SYS, "1", "-o", "-"]);
    assert_eq!(out.code, 0, "{}", out.err);
    let printed: Value = serde_json::from_str(&out.out).unwrap();
    assert_eq!(
        serde_json::to_string(&printed).unwrap(),
        served,
        "member order and every member kept"
    );
    let file = host.config.path().join("contract-v1.json");
    let d = doc(
        &run(
            &host,
            &[
                "--json",
                "contracts",
                "export",
                SYS,
                "1",
                "-o",
                file.to_str().unwrap(),
            ],
        ),
        0,
        "ExportedFile",
    );
    assert_eq!(d["facts"]["contract_hash"], HASH);
    let written: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(serde_json::to_string(&written).unwrap(), served);
    let doc_kind = doc(
        &run(&host, &["--json", "contracts", "export", SYS, "1"]),
        0,
        "ContractDocument",
    );
    assert_eq!(doc_kind["contract"]["hash"], HASH);
}

#[test]
fn mint_reports_a_draft_and_who_must_approve_it() {
    let s = control_plane();
    serve(&s, "contract_mint");
    let host = signed_in(&s);
    let r = run(&host, &["--json", "contracts", "mint", SYS]);
    let d = doc(&r, 0, "ContractMinted");
    sent_as_recorded(&s, "contract_mint");
    assert_eq!(d["created"], true);
    assert!(r.err.contains("not yours, you minted it"), "{}", r.err);
}

#[test]
fn a_decision_is_never_made_without_a_person_at_a_terminal() {
    let s = contracts_server();
    // Each way of being non-interactive: piped standard input, CI, the
    // variable, the flag; each with the right code waiting at the terminal.
    let piped = signed_in(&s).with_stdin(&[CODE]);
    piped.answers.lock().unwrap().push_back(CODE.into());
    let ci = at_terminal(&s, &[CODE]).with_env("CI", "true");
    let variable = at_terminal(&s, &[CODE]).with_env("BRUTOR_NO_INPUT", "1");
    let flagged = at_terminal(&s, &[CODE]);
    let cases: [(&TestHost, &[&str], &str); 4] = [
        (&piped, &[], "stdin_not_terminal"),
        (&ci, &[], "ci"),
        (&variable, &[], "no_input_variable"),
        (&flagged, &["--no-input"], "no_input_flag"),
    ];
    for (decision, extra) in [
        ("approve", &[][..]),
        ("reject", &["--reason", "no"][..]),
        ("promote", &[][..]),
    ] {
        for (host, flags, reason) in &cases {
            let mut args = vec!["--json"];
            args.extend_from_slice(flags);
            args.extend_from_slice(&["contracts", decision, SYS, "1"]);
            args.extend_from_slice(extra);
            let e = error(&run(host, &args), 2);
            assert_eq!(e["code"], "input_required", "{decision} {reason}");
            assert_eq!(e["details"]["reason"], *reason, "{decision}");
            assert!(
                e["message"]
                    .as_str()
                    .unwrap()
                    .contains("there is no flag for it"),
                "{e:#}"
            );
        }
    }
    // Refused before anything was read or sent.
    assert!(s.requests_to(VERSION).is_empty());
    assert_eq!(decisions_sent(&s), 0);
}

#[test]
fn there_is_no_yes_for_a_decision() {
    let s = contracts_server();
    let host = at_terminal(&s, &[CODE]);
    for args in [
        &["contracts", "approve", SYS, "1", "--yes"][..],
        &["contracts", "promote", SYS, "1", "-y"][..],
        &["contracts", "reject", SYS, "1", "--reason", "x", "--yes"][..],
        &["contracts", "approve", SYS, "1", "--force"][..],
    ] {
        assert_eq!(run(&host, args).code, 2, "{args:?}");
    }
    assert_eq!(decisions_sent(&s), 0);
}

#[test]
fn the_confirmation_is_read_at_the_terminal_and_a_wrong_one_sends_nothing() {
    let s = contracts_server();
    // The right code on standard input, nothing at the terminal: not confirmed.
    let piped_code = signed_in(&s).interactive().with_stdin(&[CODE]);
    let e = error(
        &run(&piped_code, &["--json", "contracts", "approve", SYS, "1"]),
        2,
    );
    assert_eq!(e["code"], "usage");
    // A wrong code, the hash's first characters, the full hash, nothing.
    for wrong in ["c0ffef", "9f2c4e", HASH, ""] {
        let host = at_terminal(&s, &[wrong]);
        let e = error(
            &run(&host, &["--json", "contracts", "approve", SYS, "1"]),
            2,
        );
        assert!(
            e["message"].as_str().unwrap().contains("not confirmed"),
            "{wrong}: {e:#}"
        );
    }
    assert_eq!(decisions_sent(&s), 0);
}

#[test]
fn a_confirmed_approval_shows_the_contract_at_the_terminal_and_sends_the_decision() {
    let s = contracts_server();
    serve(&s, "contract_approve");
    // Case and surrounding spaces do not matter.
    let host = at_terminal(&s, &["  C0FFEE "]);
    let r = run(
        &host,
        &[
            "--json",
            "contracts",
            "approve",
            SYS,
            "1",
            "--note",
            "reviewed",
        ],
    );
    let d = doc(&r, 0, "Contract");
    sent_as_recorded(&s, "contract_approve");
    assert_eq!(d["approved_by"], answer("contract_approve")["approved_by"]);
    // What the person was shown before typing, at the terminal (never
    // standard error, which carries only the error document in JSON mode).
    let prompts = host.prompts.lock().unwrap().join("\n");
    for shown in [
        "You are about to approve this contract",
        HASH,
        "by admin_t1",
        "Type c0ffee (the last 6 characters of its hash)",
    ] {
        assert!(prompts.contains(shown), "{shown:?} not shown:\n{prompts}");
    }
    assert!(!r.err.contains("You are about to"), "{}", r.err);
    let sent = &s.requests_to(APPROVE)[0];
    assert!(
        sent.headers.get("x-brutor-step-up").is_none(),
        "no code until the server asks for one"
    );
}

#[test]
fn the_minter_is_refused_with_exit_4_and_told_why() {
    let s = contracts_server();
    serve(&s, "contract_approve_self");
    let host = at_terminal(&s, &[CODE, CODE]);
    let e = error(
        &run(
            &host,
            &[
                "--json",
                "contracts",
                "approve",
                SYS,
                "1",
                "--note",
                "reviewed",
            ],
        ),
        4,
    );
    sent_as_recorded(&s, "contract_approve_self");
    assert_eq!(e["code"], "self_approval_refused");
    assert_eq!(e["http_status"], 403);
    assert!(
        e["hint"]
            .as_str()
            .unwrap()
            .contains("you minted this draft"),
        "{e:#}"
    );
    // In a table: the server's sentence and the hint.
    let t = run(
        &host,
        &["contracts", "approve", SYS, "1", "--note", "reviewed"],
    );
    assert_eq!(t.code, 4);
    assert!(
        t.err.contains("You minted contract v1") && t.err.contains("another person holding"),
        "{}",
        t.err
    );
}

#[test]
fn promote_reject_and_a_decided_contract() {
    let s = control_plane();
    serve(&s, "contract_version");
    serve(&s, "contract_promote");
    // v2: the forced mint, rejected, then promoted in vain.
    let v2 = exchange("contract_mint_forced")["response"]["contract"].clone();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/ai-systems/sys-gov/contracts/2"))
            .respond_with(ok(v2)),
    );
    serve(&s, "contract_reject");
    serve(&s, "contract_promote_rejected");
    let host = at_terminal(&s, &[CODE, CODE, CODE]);
    assert_eq!(
        run(&host, &["contracts", "reject", SYS, "2"]).code,
        2,
        "a rejection needs its reason"
    );
    let p = doc(
        &run(&host, &["--json", "contracts", "promote", SYS, "1"]),
        0,
        "Contract",
    );
    sent_as_recorded(&s, "contract_promote");
    assert_eq!(p["is_active"], true);
    let r = doc(
        &run(
            &host,
            &[
                "--json",
                "contracts",
                "reject",
                SYS,
                "2",
                "--reason",
                "Widens the tool set",
            ],
        ),
        0,
        "Contract",
    );
    sent_as_recorded(&s, "contract_reject");
    assert_eq!(r["status"], "rejected");
    let e = error(
        &run(&host, &["--json", "contracts", "promote", SYS, "2"]),
        6,
    );
    assert!(
        e["message"]
            .as_str()
            .unwrap()
            .contains("only a draft contract can be promoted"),
        "{e:#}"
    );
}

/// A host signed in with `token`, its profile carrying `extra`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn signed_in_with(server: &Server, token: &str, extra: &str) -> TestHost {
    let host = TestHost::new().interactive();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n{extra}",
        server.uri()
    ));
    host.keychain().put(
        CredentialKind::Admin,
        &format!("local@{}", server.uri()),
        token,
    );
    host.answers.lock().unwrap().push_back(CODE.into());
    host
}

#[test]
fn a_service_account_or_a_read_only_profile_never_decides() {
    let s = contracts_server();
    let sa = signed_in_with(&s, "bsa_0123456789abcdefghij", "");
    let e = error(&run(&sa, &["--json", "contracts", "approve", SYS, "1"]), 4);
    assert_eq!(e["details"]["reason"], "service_account");
    let ro = signed_in_with(&s, TOKEN, "read_only = true\n");
    let e = error(&run(&ro, &["--json", "contracts", "promote", SYS, "1"]), 4);
    assert_eq!(e["details"]["reason"], "read_only_profile");
    assert!(s.requests_to(VERSION).is_empty());
    assert_eq!(decisions_sent(&s), 0);
}

const TOTP: &str = "314159";

/// The draft the recording approves with a CLI session (v3), and its
/// approval: `428` without a code, the recorded answer `with` one.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn step_up_server(with: &str) -> (Server, &'static str) {
    let s = control_plane();
    let v3 = exchange("contract_mint_for_step_up")["response"]["contract"].clone();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/ai-systems/sys-gov/contracts/3"))
            .respond_with(ok(v3)),
    );
    let owed = exchange("contract_approve_step_up_required");
    let approve = owed["path"].as_str().unwrap();
    let answered = exchange(with);
    s.mount(
        Mock::given(method("POST"))
            .and(path(approve))
            .and(header("x-brutor-step-up", format!("totp={TOTP}").as_str()))
            .respond_with(template(
                answered["status"].as_u64().unwrap(),
                &answered["response"],
            ))
            .with_priority(1),
    );
    s.mount(
        Mock::given(method("POST"))
            .and(path(approve))
            .respond_with(template(
                owed["status"].as_u64().unwrap(),
                &owed["response"],
            )),
    );
    (s, approve)
}

#[test]
fn a_decision_owing_a_step_up_asks_the_person_for_a_fresh_code_and_sends_it_once() {
    let (s, approve) = step_up_server("contract_approve_with_step_up");
    let host = at_terminal(&s, &[CODE, TOTP]);
    let r = run(
        &host,
        &[
            "--json",
            "contracts",
            "approve",
            SYS,
            "3",
            "--note",
            "reviewed",
        ],
    );
    let d = doc(&r, 0, "Contract");
    assert_eq!(d["id"], answer("contract_approve_with_step_up")["id"]);
    let sent = s.requests_to(approve);
    assert_eq!(sent.len(), 2, "once without a code, once with it");
    assert!(sent[0].headers.get("x-brutor-step-up").is_none());
    assert_eq!(
        sent[1].headers.get("x-brutor-step-up").unwrap(),
        &format!("totp={TOTP}")
    );
    for r in &sent {
        assert_eq!(
            body(r),
            exchange("contract_approve_with_step_up")["request"]
        );
    }
    r.assert_hides(TOTP);
    let prompts = host.prompts.lock().unwrap().join("\n");
    assert!(prompts.contains("authenticator"), "{prompts}");
}

#[test]
fn a_wrong_step_up_code_is_exit_3_and_decides_nothing() {
    let (s, approve) = step_up_server("contract_approve_step_up_failed");
    let host = at_terminal(&s, &[CODE, TOTP]);
    let r = run(
        &host,
        &[
            "--json",
            "contracts",
            "approve",
            SYS,
            "3",
            "--note",
            "reviewed",
        ],
    );
    let e = error(&r, 3);
    assert_eq!(e["code"], "step_up_failed");
    assert!(e["hint"].as_str().unwrap().contains("fresh code"), "{e:#}");
    r.assert_hides(TOTP);
    assert_eq!(s.requests_to(approve).len(), 2);
}

#[test]
fn a_step_up_code_is_never_read_from_standard_input() {
    // The terminal has only the confirmation; the code waits on standard input.
    let (s, approve) = step_up_server("contract_approve_with_step_up");
    let host = at_terminal(&s, &[CODE]).with_stdin(&[TOTP]);
    let r = run(
        &host,
        &[
            "--json",
            "contracts",
            "approve",
            SYS,
            "3",
            "--note",
            "reviewed",
        ],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    let sent = s.requests_to(approve);
    assert_eq!(
        sent.len(),
        1,
        "never sent with a code it did not get at the terminal"
    );
}

#[test]
fn confirmation_codes() {
    use brutor_cli::decision::{confirmation_code, confirms};
    let digest = HASH.rsplit(':').next().unwrap();
    assert_eq!(confirmation_code(digest), CODE);
    assert!(confirms(" C0FFEE\n", digest));
    assert!(!confirms("c0ffe", digest));
    assert!(!confirms(HASH, digest));
}
