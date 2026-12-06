// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Configuration as code against the control plane's own answers
//! (`tests/fixtures/config_answers.json`, recorded by the control plane's
//! `tests/test_cli_config_answers.py`, which fails when they drift): the
//! mock serves an answer only to the request the server was recorded
//! with, so the CLI must send exactly that. And the configuration
//! providers: a test provider (a `brutor-example` script on PATH that
//! describes itself, and a mock service), its merged plan, the order of
//! applies, and every refusal of an expansion.

mod common;

use std::path::Path;

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Match, Mock, Request, ResponseTemplate};

const TOKEN: &str = "opaque-Session-Secret-5e1f0a9b8c";
const SECRET: &str = "lakera-test-secret-value-42f0c1";
const MINE: &str = env!("CARGO_PKG_VERSION");
const STACK: &str = "cli-answers";

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn recording() -> Value {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config_answers.json"),
    )
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A recorded value for each placeholder.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn fill(v: &Value) -> Value {
    match v {
        Value::String(s) if s.starts_with("{{") && s.ends_with("}}") => {
            json!(match &s[2..s.len() - 2] {
                "secret" => SECRET.to_owned(),
                "resource_id" => "01JRESOURCE0000000000000000".to_owned(),
                "generated_at" => "2026-11-26T10:00:00Z".to_owned(),
                "expires_at" => "2999-12-31T00:00:00Z".to_owned(),
                "signature" => "kid.signature".to_owned(),
                "plan_digest" => format!("sha256:{}", "a".repeat(64)),
                "applied_at" | "last_applied_at" => "2026-11-26T10:00:00+00:00".to_owned(),
                "fingerprint_kid" => "kid".to_owned(),
                "fingerprint" => "hmac-fingerprint".to_owned(),
                _ => format!("sha256:{}", "b".repeat(64)),
            })
        }
        Value::Array(a) => Value::Array(a.iter().map(fill).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), fill(v))).collect()),
        other => other.clone(),
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn exchange(name: &str) -> Value {
    recording()["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == name)
        .cloned()
        .unwrap_or_else(|| panic!("no exchange {name}"))
}

/// The JSON a request carries: its body, or a multipart body's `request` part.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn sent(r: &Request) -> Option<Value> {
    serde_json::from_slice(&r.body).ok()
}

/// Matches a request whose JSON body is `want`.
#[derive(Debug)]
struct Body(Value);

impl Match for Body {
    fn matches(&self, r: &Request) -> bool {
        sent(r).as_ref() == Some(&self.0)
    }
}

/// Serve the recorded exchange `name` (only to its recorded request).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn serve(s: &Server, name: &str) {
    let e = exchange(name);
    let m = e["method"].as_str().unwrap();
    let p = e["path"].as_str().unwrap();
    let mut mock = Mock::given(method(m)).and(path(p));
    for (k, v) in e["query"].as_object().unwrap() {
        mock = mock.and(wiremock::matchers::query_param(
            k.as_str(),
            v.as_str().unwrap(),
        ));
    }
    if !e["request"].is_null() {
        mock = mock.and(Body(fill(&e["request"])));
    }
    s.mount(
        mock.respond_with(
            ResponseTemplate::new(e["status"].as_u64().unwrap() as u16)
                .set_body_json(fill(&e["response"])),
        ),
    );
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn control_plane() -> Server {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_info("community"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ResponseTemplate::new(200).set_body_json(version_doc(
                MINE,
                "community",
                brutor_api::control_plane::DOCUMENT_SHA256,
            ))),
    );
    serve(&s, "kinds");
    serve(&s, "schema");
    s
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn signed_in(server: &Server, extra: &str) -> TestHost {
    let host = TestHost::new().with_env("LAKERA_API_KEY", SECRET);
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n{extra}",
        server.uri()
    ));
    host.keychain().put(
        CredentialKind::Admin,
        &format!("local@{}", server.uri()),
        TOKEN,
    );
    host
}

/// The recorded documents of `name`'s request, written as a file.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn docs_file(dir: &Path, name: &str) -> String {
    let docs = exchange(name)["request"]["documents"].clone();
    let p = dir.join(format!("{name}.json"));
    std::fs::write(&p, serde_json::to_string_pretty(&docs).unwrap()).unwrap();
    p.display().to_string()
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
fn json_of(r: &Ran, kind: &str) -> Value {
    let doc = r.json();
    assert_eq!(doc["kind"], kind, "{doc:#}\n{}", r.err);
    schema_valid(kind, &doc);
    doc
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn args<'a>(base: &[&'a str], file: &'a str) -> Vec<&'a str> {
    let mut v = base.to_vec();
    v.extend(["-f", file, "--json"]);
    v
}

// ------------------------------------------------------------------ recorded answers

#[test]
fn the_cli_computes_the_servers_canonical_json() {
    for v in recording()["jcs"].as_array().unwrap() {
        assert_eq!(
            brutor_cli::config::jcs::canonical(&v["value"]),
            v["canonical"].as_str().unwrap()
        );
        assert_eq!(
            brutor_cli::config::jcs::digest(&v["value"]),
            v["digest"].as_str().unwrap()
        );
    }
}

#[test]
fn the_builtin_schemas_are_the_recorded_servers() {
    let kinds = exchange("kinds")["response"].clone();
    let b = brutor_cli::config::schemas::AgentControl::builtin();
    let names: Vec<&str> = kinds["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["feature"].is_null())
        .map(|k| k["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        b.kinds.iter().map(|k| k.kind.as_str()).collect::<Vec<_>>(),
        names
    );
    for k in &names {
        assert_eq!(
            b.schemas[*k],
            exchange("schema")["response"]["kinds"][*k],
            "{k}"
        );
    }
    // The Skill kind carries a bundle: its schema names the directory.
    assert!(
        b.schemas["Skill"]["properties"]["spec"]
            .to_string()
            .contains("source")
            || b.schemas["Skill"].to_string().contains("\"source\"")
    );
}

#[test]
fn diff_sends_the_recorded_plan_and_never_a_secret() {
    let s = control_plane();
    serve(&s, "plan_create");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_create");
    let host = signed_in(&s, "");
    let saved = d.path().join("plan.json");
    let saved_s = saved.display().to_string();
    let r = run(
        &host,
        &[
            "--verbose",
            "diff",
            "-f",
            &f,
            "--save-plan",
            &saved_s,
            "--json",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "Plan");
    // The stack's own document, the guardrail and the argument policy.
    assert_eq!(doc["summary"]["create"], 3);
    assert_eq!(doc["changes"], true);
    assert_eq!(doc["parts"][0]["owner"], "agent-control");
    assert_eq!(doc["parts"][0]["stack"], STACK);
    r.assert_hides(SECRET);
    let text = std::fs::read_to_string(&saved).unwrap();
    assert!(!text.contains(SECRET), "the saved plan holds the secret");
    let plan: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (plan["api_version"].as_str(), plan["kind"].as_str()),
        (Some("ai.brutor/config-plan/v1"), Some("Plan"))
    );
    assert!(
        plan["required_permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "argument_policy:create")
    );
    assert_eq!(doc["digest"], plan["plan_digest"]);
    // --exit-code: 8 with changes.
    let r = run(&host, &["diff", "-f", &f, "--exit-code", "--json"]);
    assert_eq!(r.code, 8, "{}", r.err);
}

#[test]
fn diff_exit_code_is_zero_without_changes() {
    let s = control_plane();
    serve(&s, "plan_noop");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_noop");
    let r = run(&signed_in(&s, ""), &args(&["diff", "--exit-code"], &f));
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(json_of(&r, "Plan")["changes"], false);
    // The table: one section, no changes.
    let r = run(&signed_in(&s, ""), &["diff", "-f", &f]);
    assert!(
        r.out.contains("Agent Control, stack cli-answers") && r.out.contains("no changes"),
        "{}",
        r.out
    );
}

#[test]
fn apply_applies_the_plan_it_planned() {
    let s = control_plane();
    serve(&s, "plan_create");
    serve(&s, "apply_saved_plan");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_create");
    let r = run(&signed_in(&s, ""), &args(&["apply"], &f));
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "ApplyResult");
    assert_eq!(doc["results"][0]["state"], "committed");
    assert_eq!(doc["committed"], json!(["agent-control/cli-answers"]));
    r.assert_hides(SECRET);
}

#[test]
fn a_saved_plan_that_went_stale_is_refused_and_an_edited_one_never_sent() {
    let s = control_plane();
    serve(&s, "plan_update");
    serve(&s, "apply_stale_plan");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_update");
    let host = signed_in(&s, "");
    let saved = d.path().join("plan.json").display().to_string();
    assert_eq!(
        run(&host, &["diff", "-f", &f, "--save-plan", &saved, "--json"]).code,
        0
    );
    let r = run(&host, &["apply", "--plan", &saved, "--json"]);
    assert_eq!(r.code, 6, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "stale_plan");
    // Edited by hand: refused here, before a request.
    let before = s.requests_to("/v1/admin/config/apply").len();
    let text = std::fs::read_to_string(&saved)
        .unwrap()
        .replace("\"update\"", "\"noop\"");
    std::fs::write(&saved, text).unwrap();
    let r = run(&host, &["apply", "--plan", &saved, "--json"]);
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (7, Some("plan_invalid")),
        "{}",
        r.err
    );
    assert_eq!(s.requests_to("/v1/admin/config/apply").len(), before);
}

#[test]
fn the_servers_refusals_keep_their_codes() {
    let s = control_plane();
    serve(&s, "plan_invalid");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_invalid");
    let r = run(&signed_in(&s, ""), &args(&["diff"], &f));
    assert_eq!(r.code, 7, "{}", r.err);
    let e = r.error();
    assert_eq!(e["error"]["code"], "config_invalid");
    assert!(
        e["error"]["details"]["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["path"] == "spec.target")
    );

    let s = control_plane();
    let e = exchange("apply_unowned");
    // The files have no Stack document (`--stack another-stack`): none is sent.
    let docs = e["request"]["documents"].as_array().unwrap().clone();
    assert!(docs.iter().all(|d| d["kind"] != "Stack"));
    std::fs::write(
        d.path().join("unowned.json"),
        Value::Array(docs).to_string(),
    )
    .unwrap();
    let mut plan = exchange("plan_adopt");
    plan["name"] = json!("plan_unowned");
    // The plan the CLI makes first (adopt: false) says adopt; the apply refuses it.
    let mut req = plan["request"].clone();
    req["adopt"] = json!(false);
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/config/plan"))
            .and(Body(fill(&req)))
            .respond_with(ResponseTemplate::new(200).set_body_json(fill(&plan["response"]))),
    );
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/config/apply"))
            .respond_with(ResponseTemplate::new(409).set_body_json(fill(&e["response"]))),
    );
    let f = d.path().join("unowned.json").display().to_string();
    let r = run(
        &signed_in(&s, ""),
        &[
            "apply",
            "-f",
            &f,
            "--stack",
            "another-stack",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (6, Some("unowned_exists")),
        "{}",
        r.err
    );
}

/// The server's plan is the authority on a skill's name: its refusal keeps
/// its code and exits 7, the code the CLI's own packer uses before a request.
#[test]
fn the_servers_skill_name_refusal_keeps_its_code() {
    let s = control_plane();
    let mut e = exchange("plan_invalid");
    e["response"] = json!({"detail": {
        "code": "config_invalid",
        "message": "1 problem(s) in the documents; nothing was planned",
        "problems": [{
            "document": "Skill/pdf-tools",
            "path": "spec.source",
            "code": "bundle_name_mismatch",
            "message": "the bundle holds the skill 'other': the document's name is the skill's"
        }]
    }});
    s.mount(
        Mock::given(method("POST"))
            .and(path(e["path"].as_str().unwrap()))
            .and(Body(fill(&e["request"])))
            .respond_with(ResponseTemplate::new(422).set_body_json(e["response"].clone())),
    );
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_invalid");
    let r = run(&signed_in(&s, ""), &args(&["diff"], &f));
    assert_eq!(r.code, 7, "{}", r.err);
    let e = r.error();
    assert_eq!(e["error"]["code"], "config_invalid");
    assert_eq!(
        e["error"]["details"]["problems"][0]["code"],
        "bundle_name_mismatch"
    );
}

#[test]
fn diff_reports_the_floor_a_new_ancestor_imposes() {
    // A new parent with a strict identity policy and a new child below it
    // with a looser one: the plan (`diff`) refuses what the apply would,
    // naming the child's document, its path and the code. The answer is the
    // server's own (`plan_new_ancestor_floor`, recorded by
    // `test_cli_config_answers.py`; `test_config_as_code_groups_and_systems.py`
    // `TestNewAncestorAtPlan` holds the server to the apply's refusal).
    let s = control_plane();
    serve(&s, "plan_new_ancestor_floor");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_new_ancestor_floor");
    let host = signed_in(&s, "");
    let r = run(&host, &["diff", "-f", &f, "--json"]);
    assert_eq!(r.code, 7, "{}", r.err);
    let e = r.error();
    assert_eq!(e["error"]["code"], "config_invalid", "{e:#}");
    let problems = e["error"]["details"]["problems"].as_array().unwrap();
    assert_eq!(problems.len(), 1, "{e:#}");
    assert_eq!(
        (
            &problems[0]["document"],
            &problems[0]["path"],
            &problems[0]["code"]
        ),
        (
            &json!("ResourceGroup/lending"),
            &json!("spec.identityPolicy"),
            &json!("identity_policy_below_floor")
        )
    );
    // Without --json the refusal names the document, the path and the code.
    let r = run(&host, &["diff", "-f", &f]);
    assert_eq!(r.code, 7, "{}", r.err);
    for want in [
        "ResourceGroup/lending",
        "spec.identityPolicy",
        "identity_policy_below_floor",
    ] {
        assert!(
            r.err.contains(want) || r.out.contains(want),
            "{want}: {}\n{}",
            r.out,
            r.err
        );
    }
    // The plan was asked once per run and nothing was applied.
    assert_eq!(s.requests_to("/v1/admin/config/plan").len(), 2);
    assert!(s.requests_to("/v1/admin/config/apply").is_empty());
}

#[test]
fn delete_needs_yes_when_no_one_is_asked() {
    let s = control_plane();
    serve(&s, "ownership");
    serve(&s, "plan_prune_only");
    serve(&s, "apply_prune_only");
    let host = signed_in(&s, "");
    // A stack's own document goes only with the stack.
    let r = run(&host, &["delete", "Stack", STACK, "--yes", "--json"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(r.err.contains("brutor stacks release"), "{}", r.err);
    let r = run(&host, &["delete", "ArgumentPolicy", "other", "--json"]);
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (2, Some("input_required")),
        "{}",
        r.err
    );
    assert!(s.requests_to("/v1/admin/config/apply").is_empty());
    let r = run(
        &host,
        &["delete", "ArgumentPolicy", "other", "--yes", "--json"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "ApplyResult");
    assert_eq!(doc["summary"]["delete"], 1);
    // A resource no stack owns.
    let r = run(
        &host,
        &[
            "delete",
            "ArgumentPolicy",
            "nobody-owns-this",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (6, Some("not_owned")),
        "{}",
        r.err
    );
}

#[test]
fn export_get_and_stacks() {
    let s = control_plane();
    serve(&s, "export_stack");
    serve(&s, "stacks");
    serve(&s, "stack");
    serve(&s, "stack_missing");
    serve(&s, "release");
    let host = signed_in(&s, "");
    let r = run(&host, &["export", "--stack", STACK, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "ConfigExport");
    let g = doc["documents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["kind"] == "Guardrail")
        .unwrap()
        .clone();
    assert_eq!(
        g["spec"]["providers"][0]["apiKey"]["secretRef"]["env"],
        "GUARDRAIL_PII_STRICT_LAKERA_API_KEY"
    );
    // To files, then read back by `validate` offline.
    let out = tempfile::tempdir().unwrap();
    let dir = out.path().join("exported");
    let dir_s = dir.display().to_string();
    let r = run(&host, &["export", "--stack", STACK, "-o", &dir_s, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let files = json_of(&r, "ConfigExport")["files"].clone();
    assert!(
        files
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "guardrail/pii-strict.yaml"),
        "{files}"
    );
    // The stack's stored document is the directory's stack.yaml, with the
    // client's include naming every file; no second copy of it.
    let files = files.as_array().unwrap();
    assert!(files.iter().any(|f| f == "stack.yaml"), "{files:?}");
    assert!(
        !files
            .iter()
            .any(|f| f.as_str().unwrap().starts_with("stack/")),
        "{files:?}"
    );
    let stack_yaml = std::fs::read_to_string(dir.join("stack.yaml")).unwrap();
    assert!(
        stack_yaml.contains("include:") && stack_yaml.contains(&format!("name: {STACK}")),
        "{stack_yaml}"
    );
    let r = run(&TestHost::new(), &["validate", "-f", &dir_s, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(json_of(&r, "ConfigValidation")["stack"], STACK);
    // stdout: the documents alone.
    let r = run(&host, &["export", "--stack", STACK, "-o", "-"]);
    assert!(
        r.out.starts_with("---\napiVersion: ai.brutor/config/v1\n"),
        "{}",
        r.out
    );

    let r = run(&host, &["stacks", "list", "--json"]);
    assert_eq!(json_of(&r, "ConfigStackList")["stacks"][0]["name"], STACK);
    let r = run(&host, &["stacks", "show", STACK, "--json"]);
    assert_eq!(json_of(&r, "ConfigStack")["resources"], 2);
    assert_eq!(
        run(&host, &["stacks", "show", "no-such-stack", "--json"]).code,
        5
    );
    assert_eq!(run(&host, &["stacks", "release", STACK, "--json"]).code, 2);
    let r = run(&host, &["stacks", "release", STACK, "--yes", "--json"]);
    assert_eq!(json_of(&r, "ConfigStackReleased")["released"], 2);
}

#[test]
fn get_shows_the_documents_of_a_kind() {
    let s = control_plane();
    let e = exchange("export_stack");
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/config/export"))
            .and(wiremock::matchers::query_param("kind", "Guardrail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(fill(&e["response"]))),
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["get", "Guardrail", "pii-strict", "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        json_of(&r, "ConfigDocumentList")["items"][0]["metadata"]["name"],
        "pii-strict"
    );
    assert_eq!(run(&host, &["get", "Guardrail", "nope", "--json"]).code, 5);
    assert_eq!(run(&host, &["get", "Wormhole", "--json"]).code, 12);
}

#[test]
fn at_a_terminal_apply_shows_the_plan_and_asks() {
    let s = control_plane();
    serve(&s, "plan_create");
    serve(&s, "apply_saved_plan");
    let d = tempfile::tempdir().unwrap();
    let f = docs_file(d.path(), "plan_create");
    let host = signed_in(&s, "").interactive();
    host.answers.lock().unwrap().push_back("n".into());
    let before = host.config_text();
    let r = run(&host, &["apply", "-f", &f]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.err.contains("Agent Control, stack cli-answers") && r.err.contains("not confirmed"),
        "{}",
        r.err
    );
    assert!(s.requests_to("/v1/admin/config/apply").is_empty());
    assert_eq!(host.config_text(), before);
    assert!(!host.keychain().is_empty());
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("local@{}", s.uri()))
            .as_deref(),
        Some(TOKEN)
    );
    host.answers.lock().unwrap().push_back("yes".into());
    assert_eq!(run(&host, &["apply", "-f", &f]).code, 0);
}

#[test]
fn documents_can_come_from_standard_input() {
    let s = control_plane();
    serve(&s, "plan_create");
    let docs = exchange("plan_create")["request"]["documents"].to_string();
    let host = signed_in(&s, "").with_stdin(&[&docs]);
    let r = run(&host, &["diff", "-f", "-", "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(json_of(&r, "Plan")["summary"]["create"], 3);
}

// ------------------------------------------------------------------ offline

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn write(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.display().to_string()
}

const GUARDRAIL: &str = "apiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {name: pii-strict, stack: lending}\nspec:\n  enabled: true\n  surfaces: [chat_input]\n  providers:\n    - provider: lakera\n      apiKey: {secretRef: {env: LAKERA_API_KEY}}\n";

#[test]
fn validate_works_offline_and_never_passes_silently() {
    let d = tempfile::tempdir().unwrap();
    // No profile, no server.
    let host = TestHost::new();
    let ok = write(d.path(), "ok.yaml", GUARDRAIL);
    let r = run(&host, &["validate", "-f", &ok, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "ConfigValidation");
    assert_eq!(
        (doc["schemas"].as_str(), doc["owners"]["Guardrail"].as_str()),
        (Some("builtin"), Some("agent-control"))
    );

    let literal = write(
        d.path(),
        "literal.yaml",
        &GUARDRAIL.replace(
            "{secretRef: {env: LAKERA_API_KEY}}",
            "sk-live-literal-value-123",
        ),
    );
    let r = run(&host, &["validate", "-f", &literal, "--json"]);
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (2, Some("secret_literal")),
        "{}",
        r.err
    );
    r.assert_hides("sk-live-literal-value-123");

    let unknown = write(
        d.path(),
        "agent.yaml",
        "apiVersion: ai.brutor/config/v1\nkind: Agent\nmetadata: {name: a}\n",
    );
    let r = run(&host, &["validate", "-f", &unknown, "--json"]);
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (12, Some("kind_not_available")),
        "{}",
        r.err
    );

    let bad = write(
        d.path(),
        "bad.yaml",
        &GUARDRAIL.replace("enabled: true", "enabled: maybe"),
    );
    let r = run(&host, &["validate", "-f", &bad, "--json"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.error()["error"]["details"]["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["code"] == "schema" && p["path"] == "spec.enabled")
    );

    let exec = write(
        d.path(),
        "exec.yaml",
        &GUARDRAIL.replace(
            "{env: LAKERA_API_KEY}",
            "{command: \"cat ~/.aws/credentials\"}",
        ),
    );
    assert_eq!(run(&host, &["validate", "-f", &exec, "--json"]).code, 2);

    let alias = write(
        d.path(),
        "alias.yaml",
        "apiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: &m {name: x}\n",
    );
    assert_eq!(run(&host, &["validate", "-f", &alias, "--json"]).code, 2);
    let reserved = write(
        d.path(),
        "reserved.yaml",
        &GUARDRAIL.replace(
            "stack: lending}",
            "stack: lending, labels: {ai.brutor/owner: me}}",
        ),
    );
    assert_eq!(run(&host, &["validate", "-f", &reserved, "--json"]).code, 2);
}

/// A server whose schemas differ from this CLI's: its Guardrail's `enabled`
/// is a string (a server newer than the CLI, say, that takes what the CLI's
/// own schema refuses).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn newer_control_plane() -> Server {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_info("community"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ResponseTemplate::new(200).set_body_json(version_doc(
                MINE,
                "community",
                brutor_api::control_plane::DOCUMENT_SHA256,
            ))),
    );
    serve(&s, "kinds");
    let mut schema = fill(&exchange("schema")["response"]);
    schema["kinds"]["Guardrail"]["properties"]["spec"]["properties"]["enabled"] =
        json!({"type": "string"});
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/config/schema"))
            .respond_with(ResponseTemplate::new(200).set_body_json(schema)),
    );
    s
}

#[test]
fn validate_checks_with_the_servers_schemas_cached_per_api_digest() {
    let s = newer_control_plane();
    let host = signed_in(&s, "");
    let d = tempfile::tempdir().unwrap();
    let newer = write(
        d.path(),
        "newer.yaml",
        &GUARDRAIL.replace("enabled: true", "enabled: \"on\""),
    );
    // The server's schemas: what this CLI's own would refuse passes.
    let r = run(&host, &["validate", "-f", &newer, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "ConfigValidation");
    assert_eq!(
        (doc["schemas"].as_str(), doc["api_sha256"].as_str()),
        (
            Some("server"),
            Some(brutor_api::control_plane::DOCUMENT_SHA256)
        )
    );
    // And what they refuse is refused, at its path.
    let ok = write(d.path(), "ok.yaml", GUARDRAIL);
    let r = run(&host, &["validate", "-f", &ok, "--json"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.error()["error"]["details"]["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["code"] == "schema" && p["path"] == "spec.enabled")
    );
    // Cached for the API digest: asked for once, whatever the runs.
    assert_eq!(s.requests_to("/v1/admin/config/schema").len(), 1);
    let r = run(&host, &["validate", "-f", &newer, "--json"]);
    assert_eq!(json_of(&r, "ConfigValidation")["schemas"], "cache");
    assert_eq!(s.requests_to("/v1/admin/config/schema").len(), 1);
    // --offline asks nothing: the profile's cache of its server.
    let before = s.requests().len();
    let r = run(&host, &["validate", "--offline", "-f", &newer, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(json_of(&r, "ConfigValidation")["schemas"], "cache");
    assert_eq!(s.requests().len(), before);
    // Without a profile: this CLI's own schemas, which refuse it.
    let r = run(&TestHost::new(), &["validate", "-f", &newer, "--json"]);
    assert_eq!(r.code, 2, "{}", r.err);
}

#[test]
fn validate_falls_back_to_its_own_schemas_when_the_server_cannot_be_reached() {
    let host = TestHost::new().with_env("LAKERA_API_KEY", SECRET);
    // A profile signed in to a server that is not there.
    let gone = "http://127.0.0.1:9";
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{gone}\"\n"
    ));
    host.keychain()
        .put(CredentialKind::Admin, &format!("local@{gone}"), TOKEN);
    let d = tempfile::tempdir().unwrap();
    let ok = write(d.path(), "ok.yaml", GUARDRAIL);
    let r = run(&host, &["validate", "-f", &ok, "--json"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = json_of(&r, "ConfigValidation");
    assert_eq!(doc["schemas"], "builtin");
    assert!(
        doc["notes"].as_array().unwrap().iter().any(|n| n
            .as_str()
            .unwrap()
            .starts_with("the server's schemas could not be read")),
        "{doc:#}"
    );
    r.assert_hides(TOKEN);
}

#[test]
fn a_kind_no_one_owns_is_refused_before_anything_is_sent() {
    let s = control_plane();
    let d = tempfile::tempdir().unwrap();
    let f = write(
        d.path(),
        "x.yaml",
        &format!(
            "{GUARDRAIL}---\napiVersion: ai.brutor/config/v1\nkind: Agent\nmetadata: {{name: a}}\n"
        ),
    );
    let r = run(&signed_in(&s, ""), &["apply", "-f", &f, "--yes", "--json"]);
    assert_eq!(
        (r.code, r.error()["error"]["code"].as_str()),
        (12, Some("kind_not_available")),
        "{}",
        r.err
    );
    assert!(s.requests_to("/v1/admin/config/plan").is_empty());
}

#[test]
fn an_unresolvable_secret_is_refused_before_anything_is_sent() {
    let s = control_plane();
    let d = tempfile::tempdir().unwrap();
    let f = write(
        d.path(),
        "x.yaml",
        &GUARDRAIL.replace("LAKERA_API_KEY", "NOT_SET_ANYWHERE"),
    );
    let r = run(&signed_in(&s, ""), &["diff", "-f", &f, "--json"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(r.err.contains("NOT_SET_ANYWHERE"));
    assert!(s.requests_to("/v1/admin/config/plan").is_empty());
}

// ------------------------------------------------------------------ providers

#[cfg(all(test, unix))]
mod providers {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TEMPLATE: &str = "apiVersion: ai.brutor/config/v1\nkind: ServiceTemplate\nmetadata: {name: payments, stack: cli-answers}\nspec: {owner: team-payments, tier: standard}\n";

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    pub(super) fn description(expand: bool) -> Value {
        json!({
            "apiVersion": "ai.brutor/provider/v1", "kind": "ProviderDescription",
            "provider": {"name": "example", "version": "0.1.0"},
            "kinds": [{"kind": "ServiceTemplate", "expands": true, "schema": {
                "type": "object", "required": ["apiVersion", "kind", "metadata", "spec"],
                "properties": {"spec": {"type": "object", "required": ["owner"], "properties": {"owner": {"type": "string"}, "tier": {"enum": ["standard", "critical"]}}}}}}],
            "endpoints": {"plan": "/v1/config/plan", "apply": "/v1/config/apply", "export": "/v1/config/export", "expand": if expand { json!("/v1/config/expand") } else { Value::Null }},
            "service": "example"
        })
    }

    /// A `brutor-example` on PATH answering `config describe --json` with `desc`.
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    pub(super) fn install(dir: &Path, desc: &Value) -> String {
        let script = dir.join("brutor-example");
        std::fs::write(
            &script,
            format!("#!/bin/sh\n[ -z \"$BRUTOR_TOKEN\" ] || exit 3\ncat <<'EOF'\n{desc}\nEOF\n"),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        format!("{}:/usr/bin:/bin", dir.display())
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn system_doc(owner: &str) -> Value {
        json!({"apiVersion": "ai.brutor/config/v1", "kind": "AISystem",
               "metadata": {"name": "payments", "stack": "svc-payments", "labels": {"ai.brutor/generated-by": owner}},
               "spec": {"systemKind": "agent", "outcomes": []}})
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    pub(super) fn expand_result(req: &Value, docs: Vec<Value>, stacks: Value) -> Value {
        let mut all = vec![
            json!({"apiVersion": "ai.brutor/config/v1", "kind": "Stack", "metadata": {"name": "svc-payments"}, "spec": {"prune": true}}),
        ];
        all.extend(docs);
        json!({"apiVersion": "ai.brutor/provider/v1", "kind": "ExpandResult", "inputDigest": req["inputDigest"],
               "stacks": stacks, "documents": all,
               "outputDigest": brutor_cli::config::jcs::digest(&Value::Array(all.clone())), "warnings": []})
    }

    /// Answers `expand` from the request.
    struct Expander(Box<dyn Fn(&Value) -> Value + Send + Sync>);

    impl wiremock::Respond for Expander {
        fn respond(&self, r: &Request) -> ResponseTemplate {
            let req: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            ResponseTemplate::new(200).set_body_json((self.0)(&req))
        }
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn provider_plan(action: &str) -> Value {
        let mut p = fill(&exchange("plan_noop")["response"]);
        p["resources"] = json!([{"kind": "ServiceTemplate", "name": "payments", "action": action, "changes": []}]);
        p["summary"] = json!({"create": u8::from(action == "create"), "update": 0, "delete": 0, "adopt": 0, "noop": u8::from(action == "noop"), "pending": 0, "conflict": 0, "retained": 0});
        p["required_permissions"] = json!(["template:write"]);
        p
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn generated_plan() -> Value {
        let mut p = fill(&exchange("plan_create")["response"]);
        p["stack"] = json!("svc-payments");
        p["resources"] = json!([{"kind": "AISystem", "name": "payments", "action": "create", "generated_by": "ServiceTemplate/payments", "changes": [],
            "dependents": [], "effects": [], "deferred": [], "required_permission": "ai_system:create"}]);
        p["summary"] = json!({"create": 1, "update": 0, "delete": 0, "adopt": 0, "noop": 0, "pending": 0, "conflict": 0, "retained": 0});
        p["followups"] = json!([]);
        p
    }

    struct Setup {
        cp: Server,
        svc: Server,
        _bin: tempfile::TempDir,
        dir: tempfile::TempDir,
        host: TestHost,
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn setup(desc: &Value, expander: impl Fn(&Value) -> Value + Send + Sync + 'static) -> Setup {
        let cp = control_plane();
        let svc = Server::start();
        svc.mount(
            Mock::given(method("POST"))
                .and(path("/v1/config/expand"))
                .respond_with(Expander(Box::new(expander))),
        );
        let bin = tempfile::tempdir().unwrap();
        let path_var = install(bin.path(), desc);
        let host = signed_in(
            &cp,
            &format!(
                "config_providers = [\"example\"]\n[profiles.local.services]\nexample = \"{}\"\n",
                svc.uri()
            ),
        )
        .with_env("PATH", &path_var);
        Setup {
            cp,
            svc,
            _bin: bin,
            dir: tempfile::tempdir().unwrap(),
            host,
        }
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn good(req: &Value) -> Value {
        expand_result(
            req,
            vec![system_doc("ServiceTemplate/payments")],
            json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
        )
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn mount_plans(s: &Setup) {
        // Agent Control: the hand-written stack, then the generated one.
        serve(&s.cp, "plan_create");
        s.cp.mount(
            Mock::given(method("POST"))
                .and(path("/v1/admin/config/plan"))
                .and(StackIs("svc-payments"))
                .respond_with(ResponseTemplate::new(200).set_body_json(generated_plan())),
        );
        s.svc.mount(
            Mock::given(method("POST"))
                .and(path("/v1/config/plan"))
                .respond_with(ResponseTemplate::new(200).set_body_json(provider_plan("create"))),
        );
    }

    #[derive(Debug)]
    struct StackIs(&'static str);
    impl Match for StackIs {
        fn matches(&self, r: &Request) -> bool {
            sent(r).is_some_and(|v| v["stack"] == self.0)
        }
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn files(s: &Setup) -> String {
        let docs = exchange("plan_create")["request"]["documents"].clone();
        let dir = s.dir.path();
        std::fs::write(dir.join("ac.json"), docs.to_string()).unwrap();
        std::fs::write(dir.join("templates.yaml"), TEMPLATE).unwrap();
        dir.display().to_string()
    }

    #[test]
    fn the_merged_plan_has_a_part_per_owner_and_marks_generated_resources() {
        let s = setup(&description(true), good);
        mount_plans(&s);
        let f = files(&s);
        let r = run(&s.host, &["diff", "-f", &f, "--json"]);
        assert_eq!(r.code, 0, "{}", r.err);
        let doc = json_of(&r, "Plan");
        let owners: Vec<(String, String)> = doc["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["owner"].as_str().unwrap().to_owned(),
                    p["stack"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            owners,
            [
                ("agent-control".into(), STACK.into()),
                ("agent-control".into(), "svc-payments".into()),
                ("provider:example".into(), STACK.into())
            ]
        );
        assert_eq!(
            doc["parts"][1]["generated_from"],
            "ServiceTemplate/payments"
        );
        // The hand-written part's three (its Stack document among them), the
        // generated one and the provider's own.
        assert_eq!(doc["summary"]["create"], 5);
        assert_eq!(
            doc["expansions"][0]["generated"],
            json!(["AISystem/payments"])
        );
        // The generated documents were planned through Agent Control's own plan.
        let gen_plan =
            s.cp.requests_to("/v1/admin/config/plan")
                .into_iter()
                .filter_map(|r| sent(&r))
                .find(|b| b["stack"] == "svc-payments")
                .unwrap();
        assert_eq!(
            gen_plan["documents"][1]["metadata"]["labels"]["ai.brutor/generated-by"],
            "ServiceTemplate/payments"
        );
        // Its Stack document names the stack's owner as its generator: the
        // stored stack is generated and takes only what the provider generates.
        assert_eq!(
            gen_plan["documents"][0],
            json!({"apiVersion": "ai.brutor/config/v1", "kind": "Stack",
                "metadata": {"name": "svc-payments", "labels": {"ai.brutor/generated-by": "ServiceTemplate/payments"}},
                "spec": {"prune": true}})
        );
        // A hand-written Stack document is sent without its `include`.
        let hand =
            s.cp.requests_to("/v1/admin/config/plan")
                .into_iter()
                .filter_map(|r| sent(&r))
                .find(|b| b["stack"] == STACK)
                .unwrap();
        assert!(
            hand["documents"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["kind"] != "Stack" || d["spec"].get("include").is_none())
        );
        // The provider received its documents, the credential as a bearer, and no secret.
        let expand = &s.svc.requests_to("/v1/config/expand")[0];
        assert_eq!(
            expand
                .headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("Bearer {TOKEN}")
        );
        let body: Value = serde_json::from_slice(&expand.body).unwrap();
        assert_eq!(
            body["inputDigest"],
            brutor_cli::config::jcs::digest(&body["documents"])
        );
        let r = run(&s.host, &["diff", "-f", &f]);
        assert!(
            r.out
                .contains("(generated by example from ServiceTemplate/payments)")
                && r.out.contains("Provider example"),
            "{}",
            r.out
        );
    }

    #[test]
    fn agent_control_applies_first_and_a_later_failure_is_reported_honestly() {
        let s = setup(&description(true), good);
        mount_plans(&s);
        serve(&s.cp, "apply_saved_plan");
        let mut gen_applied = fill(&exchange("apply_saved_plan")["response"]);
        gen_applied["stack"] = json!("svc-payments");
        s.cp.mount(
            Mock::given(method("POST"))
                .and(path("/v1/admin/config/apply"))
                .and(StackIs("svc-payments"))
                .respond_with(ResponseTemplate::new(200).set_body_json(gen_applied)),
        );
        s.svc.mount(
            Mock::given(method("POST"))
                .and(path("/v1/config/apply"))
                .respond_with(
                    ResponseTemplate::new(503)
                        .set_body_json(json!({"detail": {"code": "busy", "message": "try later"}})),
                ),
        );
        let f = files(&s);
        let r = run(&s.host, &["apply", "-f", &f, "--json"]);
        assert_eq!(r.code, 11, "{}", r.err);
        let doc = json_of(&r, "ApplyResult");
        let states: Vec<&str> = doc["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["state"].as_str().unwrap())
            .collect();
        assert_eq!(states, ["committed", "committed", "failed"]);
        assert_eq!(
            doc["committed"],
            json!(["agent-control/cli-answers", "agent-control/svc-payments"])
        );
        assert_eq!(r.error()["error"]["details"]["committed"], doc["committed"]);
        // Agent Control's applies came before the provider's.
        assert_eq!(s.cp.requests_to("/v1/admin/config/apply").len(), 2);
    }

    #[test]
    fn every_refusal_of_an_expansion() {
        type Tweak = fn(&Value) -> Value;
        let cases: Vec<(&str, Tweak, &str, u8)> = vec![
            (
                "provider kind",
                |r| {
                    expand_result(
                        r,
                        vec![{
                            let mut d = system_doc("ServiceTemplate/payments");
                            d["kind"] = json!("ServiceTemplate");
                            d
                        }],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "expand_kind_not_allowed",
                7,
            ),
            (
                "unknown kind",
                |r| {
                    expand_result(
                        r,
                        vec![{
                            let mut d = system_doc("ServiceTemplate/payments");
                            d["kind"] = json!("Wormhole");
                            d
                        }],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "expand_kind_not_allowed",
                7,
            ),
            (
                "no label",
                |r| {
                    expand_result(
                        r,
                        vec![{
                            let mut d = system_doc("x");
                            d["metadata"]["labels"] = json!({});
                            d
                        }],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "expand_label_missing",
                7,
            ),
            (
                "extra label",
                |r| {
                    expand_result(
                        r,
                        vec![{
                            let mut d = system_doc("ServiceTemplate/payments");
                            d["metadata"]["labels"]["ai.brutor/owner"] = json!("x");
                            d
                        }],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "expand_label_missing",
                7,
            ),
            (
                "undeclared stack",
                |r| {
                    expand_result(
                        r,
                        vec![{
                            let mut d = system_doc("ServiceTemplate/payments");
                            d["metadata"]["stack"] = json!("elsewhere");
                            d
                        }],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "expand_label_missing",
                7,
            ),
            (
                "secret literal",
                |r| {
                    expand_result(
                        r,
                        vec![
                            json!({"apiVersion": "ai.brutor/config/v1", "kind": "MCPServer", "metadata": {"name": "m", "stack": "svc-payments", "labels": {"ai.brutor/generated-by": "ServiceTemplate/payments"}}, "spec": {"url": "https://m.example", "authToken": "literal-token-value"}}),
                        ],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "secret_literal",
                2,
            ),
            (
                "conflict",
                |r| {
                    expand_result(
                        r,
                        vec![{
                            let mut d = system_doc("ServiceTemplate/payments");
                            d["kind"] = json!("Guardrail");
                            d["metadata"]["name"] = json!("pii-strict");
                            d
                        }],
                        json!([{"name": "svc-payments", "owner": "ServiceTemplate/payments"}]),
                    )
                },
                "generated_conflict",
                6,
            ),
            (
                "input digest",
                |r| {
                    let mut a = good(r);
                    a["inputDigest"] = json!(brutor_cli::config::jcs::digest(&json!("other")));
                    a
                },
                "expand_digest_mismatch",
                1,
            ),
            (
                "output digest",
                |r| {
                    let mut a = good(r);
                    a["outputDigest"] = json!(brutor_cli::config::jcs::digest(&json!([])));
                    a
                },
                "expand_digest_mismatch",
                1,
            ),
            (
                "not a result",
                |_| json!({"hello": "world"}),
                "provider_contract",
                12,
            ),
        ];
        for (what, tweak, code, exit) in cases {
            let s = setup(&description(true), tweak);
            mount_plans(&s);
            let f = files(&s);
            let r = run(&s.host, &["diff", "-f", &f, "--json"]);
            assert_eq!(
                (r.code, r.error()["error"]["code"].as_str()),
                (exit, Some(code)),
                "{what}: {}",
                r.err
            );
            assert!(
                s.cp.requests_to("/v1/admin/config/plan").is_empty(),
                "{what}: planned anyway"
            );
            r.assert_hides("literal-token-value");
        }
        // A kind that expands, from a provider without `expand`.
        let s = setup(&description(false), good);
        let f = files(&s);
        let r = run(&s.host, &["diff", "-f", &f, "--json"]);
        assert_eq!(
            (r.code, r.error()["error"]["code"].as_str()),
            (12, Some("provider_contract")),
            "{}",
            r.err
        );
    }

    #[test]
    fn a_provider_that_cannot_be_reached_is_unavailable() {
        let s = setup(&description(true), good);
        let f = files(&s);
        let host = TestHost::new()
            .with_env("LAKERA_API_KEY", SECRET)
            .with_env("PATH", &install(s._bin.path(), &description(true)));
        host.write_config(&format!("current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\nconfig_providers = [\"example\"]\n[profiles.local.services]\nexample = \"http://127.0.0.1:9\"\n", s.cp.uri()));
        host.keychain().put(
            CredentialKind::Admin,
            &format!("local@{}", s.cp.uri()),
            TOKEN,
        );
        let r = run(&host, &["diff", "-f", &f, "--json"]);
        assert_eq!(
            (r.code, r.error()["error"]["code"].as_str()),
            (11, Some("provider_unavailable")),
            "{}",
            r.err
        );
        // Not installed at all.
        let host =
            signed_in(&s.cp, "config_providers = [\"example\"]\n").with_env("PATH", "/nonexistent");
        let r = run(&host, &["diff", "-f", &f, "--json"]);
        assert_eq!(
            (r.code, r.error()["error"]["code"].as_str()),
            (12, Some("provider_not_installed")),
            "{}",
            r.err
        );
    }

    #[test]
    fn apply_of_a_saved_plan_refuses_a_changed_expansion() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        let s = setup(&description(true), move |r| {
            let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut a = good(r);
            if n > 0 {
                // Not deterministic: a second expansion differs.
                let mut docs = a["documents"].as_array().unwrap().clone();
                docs[1]["spec"]["systemKind"] = json!("assistant");
                a["outputDigest"] =
                    json!(brutor_cli::config::jcs::digest(&Value::Array(docs.clone())));
                a["documents"] = Value::Array(docs);
            }
            a
        });
        mount_plans(&s);
        let f = files(&s);
        let saved = s.dir.path().join("plan.json").display().to_string();
        assert_eq!(
            run(
                &s.host,
                &["diff", "-f", &f, "--save-plan", &saved, "--json"]
            )
            .code,
            0
        );
        let r = run(&s.host, &["apply", "--plan", &saved, "--json"]);
        assert_eq!(
            (r.code, r.error()["error"]["code"].as_str()),
            (6, Some("stale_plan")),
            "{}",
            r.err
        );
        assert!(s.cp.requests_to("/v1/admin/config/apply").is_empty());
    }

    #[test]
    fn validate_reads_a_providers_schema_offline() {
        let s = setup(&description(true), good);
        let d = tempfile::tempdir().unwrap();
        let ok = write(d.path(), "t.yaml", TEMPLATE);
        let r = run(&s.host, &["validate", "-f", &ok, "--json"]);
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            json_of(&r, "ConfigValidation")["owners"]["ServiceTemplate"],
            "provider:example"
        );
        let bad = write(
            d.path(),
            "bad.yaml",
            &TEMPLATE.replace("tier: standard", "tier: platinum"),
        );
        assert_eq!(run(&s.host, &["validate", "-f", &bad, "--json"]).code, 2);
        // The provider gone: its cached description still checks offline.
        let mut gone = TestHost::new();
        gone.env = s.host.env.clone().with("PATH", "/nonexistent");
        let r = run(&gone, &["validate", "-f", &ok, "--json"]);
        assert_eq!(r.code, 0, "{}", r.err);
        // Without a cache: exit 12, never a silent pass.
        let mut fresh = TestHost::new();
        fresh.env = fresh
            .env
            .clone()
            .with("BRUTOR_CONFIG_PROVIDERS", "example")
            .with("PATH", "/nonexistent");
        let r = run(&fresh, &["validate", "-f", &ok, "--json"]);
        assert_eq!(r.code, 12, "{}", r.err);
    }
}

// ------------------------------------------------------------------ agent-runtime

/// The `agent-runtime` provider's agents: an agent directory goes with its
/// `Agent` document as a `bundle` part, and the per-environment documents
/// its expansion generates (one AI System, run policy and fact extractor
/// per environment, of one name) are planned side by side. The provider's
/// answers are the Runtime's own (`tests/fixtures/agent_runtime_answers.json`,
/// recorded by replaying this test's requests against the Runtime's
/// configuration handlers); the agent directory is a copy of the Runtime's
/// `examples/loan-screener` with the platform's runtime targets in its
/// `runtime/` folder.
#[cfg(all(test, unix))]
mod agent_runtime {
    use super::*;
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn answers() -> Value {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/agent_runtime_answers.json"),
        )
        .unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// The variables the expansion's generated Agent Control documents read
    /// their secrets from (`secretRef: {env: ...}`): the operator's, which
    /// the CLI resolves when it plans them. Read from the Runtime's answers,
    /// so the names stay the Runtime's.
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn generated_secret_vars() -> BTreeSet<String> {
        fn walk(v: &Value, out: &mut BTreeSet<String>) {
            match v {
                Value::Object(m) => {
                    if let Some(Value::String(name)) = m.get("secretRef").and_then(|r| r.get("env"))
                    {
                        out.insert(name.clone());
                    }
                    m.values().for_each(|v| walk(v, out));
                }
                Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
                _ => {}
            }
        }
        let mut out = BTreeSet::new();
        walk(&answers()["expand"]["response"]["documents"], &mut out);
        assert!(
            !out.is_empty(),
            "the expansion generates documents with secrets"
        );
        out
    }

    /// The Runtime's answer `k` as served: a recorded plan expires an hour
    /// after it was recorded, so the served one expires far in the future.
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn served(k: &str) -> Value {
        let mut v = answers()[k]["response"].clone();
        if k == "plan" {
            v["expires_at"] = json!("2999-12-31T00:00:00Z");
        }
        v
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn description() -> Value {
        let kind = |k: &str, expands: bool| json!({"kind": k, "schema": {"type": "object"}, "expands": expands});
        json!({
            "apiVersion": "ai.brutor/provider/v1", "kind": "ProviderDescription",
            "provider": {"name": "agent-runtime", "version": "0.1.0"},
            "kinds": [kind("RuntimeTarget", false), kind("Agent", true), kind("EvalSuite", false)],
            "endpoints": {"plan": "/v1/config/plan", "apply": "/v1/config/apply",
                          "export": "/v1/config/export", "expand": "/v1/config/expand"},
            "service": "agents"
        })
    }

    /// The parts of a `multipart/form-data` body: `(name, filename, content type, bytes)`.
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    pub(super) fn multipart(r: &Request) -> Vec<(String, Option<String>, String, Vec<u8>)> {
        let ct = r.headers.get("content-type").unwrap().to_str().unwrap();
        assert!(ct.starts_with("multipart/form-data"), "{ct}");
        let boundary = ct.split("boundary=").nth(1).unwrap().trim_matches('"');
        let delim = format!("--{boundary}").into_bytes();
        let body = &r.body;
        let mut at: Vec<usize> = Vec::new();
        let mut i = 0;
        while i + delim.len() <= body.len() {
            if body[i..i + delim.len()] == delim[..] {
                at.push(i);
                i += delim.len();
            } else {
                i += 1;
            }
        }
        let mut out = Vec::new();
        for w in at.windows(2) {
            let part = &body[w[0] + delim.len()..w[1]];
            let part = part.strip_prefix(b"\r\n").unwrap_or(part);
            let part = part.strip_suffix(b"\r\n").unwrap_or(part);
            let split = part.windows(4).position(|x| x == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&part[..split]).to_string();
            let bytes = part[split + 4..].to_vec();
            let field = |k: &str| {
                head.split(';')
                    .map(str::trim)
                    .find_map(|s| s.strip_prefix(&format!("{k}=\"")))
                    .map(|s| s.split('"').next().unwrap().to_owned())
            };
            let ctype = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-type:")
                        .map(|v| v.trim().to_owned())
                })
                .unwrap_or_default();
            out.push((field("name").unwrap(), field("filename"), ctype, bytes));
        }
        out
    }

    /// The JSON of a request: its body, or its multipart `request` part
    /// (beside the generated skill's bundle).
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn request_of(r: &Request) -> Value {
        sent(r).unwrap_or_else(|| {
            let parts = multipart(r);
            assert!(parts.iter().skip(1).all(|p| p.0 == "bundle"));
            serde_json::from_slice(&parts[0].3).unwrap()
        })
    }

    /// Answers Agent Control's apply of a generated stack: committed.
    struct GeneratedApply;

    impl wiremock::Respond for GeneratedApply {
        fn respond(&self, r: &Request) -> ResponseTemplate {
            let req = request_of(r);
            let mut a = fill(&exchange("apply_saved_plan")["response"]);
            a["stack"] = req["stack"].clone();
            ResponseTemplate::new(200).set_body_json(a)
        }
    }

    /// Answers Agent Control's plan of a generated stack: each document created.
    struct GeneratedPlan;

    impl wiremock::Respond for GeneratedPlan {
        fn respond(&self, r: &Request) -> ResponseTemplate {
            let req = request_of(r);
            let docs: Vec<&Value> = req["documents"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|d| d["kind"] != "Stack")
                .collect();
            let mut p = fill(&exchange("plan_create")["response"]);
            p["stack"] = req["stack"].clone();
            p["resources"] = docs
                .iter()
                .map(|d| {
                    // The server's name: `<system>/<name>` for a per-system kind.
                    let name = brutor_cli::config::identity::Identity::of(d).qualified_name();
                    json!({"kind": d["kind"], "name": name, "action": "create",
                           "generated_by": d["metadata"]["labels"]["ai.brutor/generated-by"], "changes": [],
                           "dependents": [], "effects": [], "deferred": [], "required_permission": "ai_system:create"})
                })
                .collect();
            p["summary"] = json!({"create": docs.len(), "update": 0, "delete": 0, "adopt": 0, "noop": 0, "pending": 0, "conflict": 0, "retained": 0});
            p["followups"] = json!([]);
            ResponseTemplate::new(200).set_body_json(p)
        }
    }

    struct Setup {
        cp: Server,
        svc: Server,
        _bin: tempfile::TempDir,
        dir: tempfile::TempDir,
        host: TestHost,
    }

    /// The Runtime's apply of a plan that changes a prod-class environment:
    /// `428 confirmation_required` unless `X-Brutor-Confirm` names the stack
    /// (the Runtime's own document).
    struct ProdApply;

    impl wiremock::Respond for ProdApply {
        fn respond(&self, r: &Request) -> ResponseTemplate {
            let presented = r
                .headers
                .get("x-brutor-confirm")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if presented.as_deref() == Some("agents") {
                return ResponseTemplate::new(200).set_body_json(served("apply"));
            }
            ResponseTemplate::new(428).set_body_json(json!({"error": {
                "code": "confirmation_required",
                "message": "a config.prod change needs its typed confirmation: X-Brutor-Confirm: agents",
                "httpStatus": 428, "requestId": "req_01JD0Z3V8Q6X2N4M7R9T1B5C8E",
                "details": {"header": "X-Brutor-Confirm", "object": "agents", "class": "config.prod",
                            "presented": presented.is_some()}}}))
        }
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn setup() -> Setup {
        setup_with(false)
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn setup_with(prod: bool) -> Setup {
        let cp = control_plane();
        cp.mount(
            Mock::given(method("POST"))
                .and(path("/v1/admin/config/plan"))
                .respond_with(GeneratedPlan),
        );
        cp.mount(
            Mock::given(method("POST"))
                .and(path("/v1/admin/config/apply"))
                .respond_with(GeneratedApply),
        );
        let svc = Server::start();
        if prod {
            svc.mount(
                Mock::given(method("POST"))
                    .and(path("/v1/config/apply"))
                    .respond_with(ProdApply),
            );
        }
        for (p, k) in [
            ("/v1/config/expand", "expand"),
            ("/v1/config/plan", "plan"),
            ("/v1/config/apply", "apply"),
        ]
        .into_iter()
        .filter(|(_, k)| !(prod && *k == "apply"))
        {
            svc.mount(
                Mock::given(method("POST"))
                    .and(path(p))
                    .respond_with(ResponseTemplate::new(200).set_body_json(served(k))),
            );
        }
        let bin = tempfile::tempdir().unwrap();
        let script = bin.path().join("brutor-agent-runtime");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ -z \"$BRUTOR_TOKEN\" ] || exit 3\ncat <<'EOF'\n{}\nEOF\n",
                description()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut host = signed_in(
            &cp,
            &format!(
                "config_providers = [\"agent-runtime\"]\n[profiles.local.services]\nagents = \"{}\"\n",
                svc.uri()
            ),
        )
        .with_env("PATH", &format!("{}:/usr/bin:/bin", bin.path().display()));
        // The tokens the generated memory and fixture servers reference (the operator's).
        for name in generated_secret_vars() {
            let value = format!("{}-test-value", name.to_ascii_lowercase());
            host = host.with_env(&name, &value);
        }
        // A copy of the example: the agent directory as an author has it.
        let dir = tempfile::tempdir().unwrap();
        copy(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/agent-runtime/loan-screener"),
            &dir.path().join("loan-screener"),
        );
        Setup {
            cp,
            svc,
            _bin: bin,
            dir,
            host,
        }
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                copy(&e.path(), &to.join(e.file_name()));
            } else {
                std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
            }
        }
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn zip_entries(bytes: &[u8]) -> Vec<String> {
        let mut a = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        (0..a.len())
            .map(|i| a.by_index(i).unwrap().name().unwrap().into_owned())
            .collect()
    }

    /// Where this test leaves the requests it sent, for the replay against
    /// the Runtime's handlers that records the answers.
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn keep(name: &str, r: &Request) {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agent-runtime-exchange");
        std::fs::create_dir_all(&dir).unwrap();
        let ct = r
            .headers
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        std::fs::write(dir.join(format!("{name}.content-type")), ct).unwrap();
        std::fs::write(dir.join(format!("{name}.body")), &r.body).unwrap();
    }

    #[test]
    fn the_merged_plan_of_an_agent_directory_round_trips() {
        let s = setup();
        let agent = s.dir.path().join("loan-screener");
        std::fs::write(agent.join(".env"), "TOKEN=never-sent").unwrap();
        let f = agent.display().to_string();
        let plan_file = s.dir.path().join("plan.json").display().to_string();
        let r = run(
            &s.host,
            &[
                "diff",
                "-f",
                &f,
                "--stack",
                "agents",
                "--save-plan",
                &plan_file,
                "--json",
            ],
        );
        for (name, p) in [("expand", "/v1/config/expand"), ("plan", "/v1/config/plan")] {
            if let Some(req) = s.svc.requests_to(p).first() {
                keep(name, req);
            }
        }
        assert_eq!(r.code, 0, "{}", r.err);
        let doc = json_of(&r, "Plan");

        // The expansion: one name per environment, side by side, no conflict.
        let expand = &s.svc.requests_to("/v1/config/expand")[0];
        assert_eq!(sent(expand).unwrap(), answers()["expand"]["request"]);
        let generated: Vec<&str> = doc["expansions"][0]["generated"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for kind in ["RunPolicy", "FactExtractor"] {
            let scoped: Vec<&&str> = generated
                .iter()
                .filter(|g| g.starts_with(&format!("{kind}/")))
                .collect();
            assert!(scoped.len() >= 2, "{kind}: {generated:?}");
            assert!(
                scoped.iter().all(|g| g.matches('/').count() == 2),
                "{generated:?}"
            );
        }
        let owners: Vec<&str> = doc["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["owner"].as_str().unwrap())
            .collect();
        assert_eq!(owners.last(), Some(&"provider:agent-runtime"), "{owners:?}");
        assert!(
            owners[..owners.len() - 1]
                .iter()
                .all(|o| *o == "agent-control")
        );
        // (The output redacts by field name: an environment's `identity.credential` reads `[redacted]`.)
        let rt_part = &doc["parts"].as_array().unwrap().last().unwrap()["plan"];
        assert_eq!(
            rt_part["plan_digest"],
            answers()["plan"]["response"]["plan_digest"]
        );
        assert_eq!(rt_part["resources"].as_array().unwrap().len(), 4);

        // The plan request: the documents as JSON, the directory as `loan-screener.zip`.
        let plan = &s.svc.requests_to("/v1/config/plan")[0];
        let parts = multipart(plan);
        let names: Vec<(&str, Option<&str>, &str)> = parts
            .iter()
            .map(|(n, f, c, _)| (n.as_str(), f.as_deref(), c.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("request", None, ""),
                ("bundle", Some("loan-screener.zip"), "application/zip")
            ]
        );
        let request: Value = serde_json::from_slice(&parts[0].3).unwrap();
        assert_eq!(request, answers()["plan"]["request"]);
        let kinds: Vec<&str> = request["documents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "Stack",
                "Agent",
                "EvalSuite",
                "RuntimeTarget",
                "RuntimeTarget"
            ]
        );
        assert!(request.get("secrets").is_none());
        let entries = zip_entries(&parts[1].3);
        assert!(entries.contains(&"agent.yaml".to_owned()), "{entries:?}");
        assert!(entries.contains(&"evals/fixtures/applications/app-1001.json".to_owned()));
        assert!(entries.contains(&"code/affordability/scripts/check.py".to_owned()));
        assert!(
            !entries
                .iter()
                .any(|e| e.starts_with('.') || e.contains("/.")),
            "{entries:?}"
        );
        assert_eq!(
            parts[1].3,
            answers()["bundle"]["base64"].as_str().map(b64).unwrap()
        );

        // Applied from the saved plan: the same bundle, the saved plan's part.
        let r = run(&s.host, &["apply", "--plan", &plan_file, "--yes", "--json"]);
        assert_eq!(r.code, 0, "{}", r.err);
        let apply = &s.svc.requests_to("/v1/config/apply")[0];
        keep("apply", apply);
        // Nothing asked for a confirmation: none is sent.
        assert!(apply.headers.get("x-brutor-confirm").is_none());
        let parts = multipart(apply);
        assert_eq!(parts[1].1.as_deref(), Some("loan-screener.zip"));
        let request: Value = serde_json::from_slice(&parts[0].3).unwrap();
        assert_eq!(request["plan"], served("plan"));
        assert_eq!(
            parts[1].3,
            answers()["bundle"]["base64"].as_str().map(b64).unwrap()
        );

        // A changed agent directory: the saved plan is stale, nothing is sent.
        std::fs::write(agent.join("prompts/classify.md.j2"), "changed").unwrap();
        let r = run(&s.host, &["apply", "--plan", &plan_file, "--yes", "--json"]);
        assert_eq!(r.code, 6, "{}", r.err);
        assert_eq!(r.error()["error"]["code"], "stale_plan");
        assert!(r.err.contains("Agent/loan-screener"), "{}", r.err);
        assert_eq!(s.svc.requests_to("/v1/config/apply").len(), 1);
        drop(s.cp);
    }

    /// The saved plan of the example, against a Runtime that asks for the
    /// typed confirmation.
    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn prod_plan() -> (Setup, String) {
        let s = setup_with(true);
        let f = s.dir.path().join("loan-screener").display().to_string();
        let plan_file = s.dir.path().join("plan.json").display().to_string();
        let r = run(
            &s.host,
            &[
                "diff",
                "-f",
                &f,
                "--stack",
                "agents",
                "--save-plan",
                &plan_file,
                "--json",
            ],
        );
        assert_eq!(r.code, 0, "{}", r.err);
        (s, plan_file)
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn confirmations(s: &Setup) -> Vec<Option<String>> {
        s.svc
            .requests_to("/v1/config/apply")
            .iter()
            .map(|r| {
                r.headers
                    .get("x-brutor-confirm")
                    .map(|v| v.to_str().unwrap().to_owned())
            })
            .collect()
    }

    #[test]
    fn an_apply_that_reaches_prod_needs_the_stacks_name_and_never_sends_it_silently() {
        let (s, plan_file) = prod_plan();
        // No terminal, no --confirm: the Runtime's refusal, exit 2, the flag to pass.
        // --yes is not a confirmation of a prod-class change.
        let r = run(&s.host, &["apply", "--plan", &plan_file, "--yes", "--json"]);
        assert_eq!(r.code, 2, "{}", r.err);
        let e = r.error()["error"].clone();
        assert_eq!(e["code"], "confirmation_required");
        assert_eq!(e["http_status"], 428);
        assert_eq!(e["details"]["object"], "agents");
        assert_eq!(e["details"]["pass"], "--confirm agents");
        assert!(
            e["hint"].as_str().unwrap().contains("--confirm agents"),
            "{e}"
        );
        // Agent Control's part went first and stands: apply again converges.
        assert!(
            !e["details"]["committed"].as_array().unwrap().is_empty(),
            "{e}"
        );
        assert_eq!(confirmations(&s), [None]);

        // A name that is not the plan's stack: refused before anything is sent.
        let ac_before = s.cp.requests_to("/v1/admin/config/apply").len();
        let r = run(
            &s.host,
            &[
                "apply",
                "--plan",
                &plan_file,
                "--yes",
                "--confirm",
                "agent",
                "--json",
            ],
        );
        assert_eq!(r.code, 2, "{}", r.err);
        assert_eq!(r.error()["error"]["code"], "usage");
        assert!(r.err.contains("nothing was changed"), "{}", r.err);
        assert_eq!(s.cp.requests_to("/v1/admin/config/apply").len(), ac_before);
        assert_eq!(confirmations(&s).len(), 1);

        // --confirm: the Runtime's apply carries it, Agent Control's never does.
        let r = run(
            &s.host,
            &[
                "apply",
                "--plan",
                &plan_file,
                "--yes",
                "--confirm",
                "agents",
                "--json",
            ],
        );
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(confirmations(&s), [None, Some("agents".to_owned())]);
        assert!(
            s.cp.requests_to("/v1/admin/config/apply")
                .iter()
                .all(|r| r.headers.get("x-brutor-confirm").is_none())
        );
        drop(s.cp);
    }

    #[test]
    fn at_a_terminal_the_stacks_name_is_typed() {
        let (mut s, plan_file) = prod_plan();
        s.host = s.host.interactive();
        // Go ahead, then a wrong name: nothing more is sent to the Runtime.
        for a in ["yes", "agent"] {
            s.host.answers.lock().unwrap().push_back(a.into());
        }
        let r = run(&s.host, &["apply", "--plan", &plan_file]);
        assert_eq!(r.code, 2, "{}", r.err);
        assert!(
            s.host
                .prompts
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.contains("Type the stack's name")),
            "{:?}",
            s.host.prompts.lock().unwrap()
        );
        assert!(r.err.contains("not confirmed"), "{}", r.err);
        assert_eq!(confirmations(&s), [None]);
        // The name typed: the apply is sent once more, with it.
        for a in ["yes", "agents"] {
            s.host.answers.lock().unwrap().push_back(a.into());
        }
        let r = run(&s.host, &["apply", "--plan", &plan_file]);
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(confirmations(&s), [None, None, Some("agents".to_owned())]);
        drop(s.cp);
    }

    #[cfg(test)] // helpers of the tests: a panic is how a test fails
    fn b64(s: &str) -> Vec<u8> {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.decode(s).unwrap()
    }
}
