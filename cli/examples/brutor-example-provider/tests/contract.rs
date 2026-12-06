// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The example provider keeps the provider contract: its description and
//! its expansion are valid documents of `cli/schemas/provider/v1/`, pass
//! the CLI's own checks, generate valid Agent Control documents, and are
//! deterministic (expanded twice, the same digest); its plan and apply keep
//! the saved-plan rules. `tests/fixtures/expanded.json` is the expansion of
//! `tests/fixtures/templates.json`, which the control plane's
//! `tests/test_cli_config_answers.py` plans through Agent Control.
//! `BRUTOR_UPDATE_CLI_SCHEMAS=1` re-records it.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use brutor_cli::config::expand;
use brutor_cli::config::load::{Doc, Source};
use brutor_cli::config::provider::{
    Provider, ProviderDescription, check_description, expand_request,
};
use brutor_cli::config::schemas::AgentControl;
use brutor_example_provider as p;
use serde_json::{Value, json};

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn cli() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn valid(schema_path: &str, doc: &Value) {
    let s: Value =
        serde_json::from_str(&std::fs::read_to_string(cli().join(schema_path)).unwrap()).unwrap();
    let v = jsonschema::validator_for(&s).unwrap();
    let errors: Vec<String> = v
        .iter_errors(doc)
        .map(|e| format!("{}: {e}", e.instance_path))
        .collect();
    assert!(errors.is_empty(), "{schema_path}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn templates() -> Vec<Value> {
    serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/templates.json"),
        )
        .unwrap(),
    )
    .unwrap()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn provider() -> Provider {
    Provider {
        name: p::NAME.into(),
        description: serde_json::from_value::<ProviderDescription>(p::describe()).unwrap(),
        cached: false,
    }
}

#[test]
fn the_description_keeps_the_contract() {
    valid(
        "schemas/provider/v1/ProviderDescription.json",
        &p::describe(),
    );
    check_description(p::NAME, &provider().description, &AgentControl::builtin()).unwrap();
    for t in templates() {
        valid_template(&t);
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn valid_template(t: &Value) {
    let v = jsonschema::validator_for(&p::template_schema()).unwrap();
    assert!(v.is_valid(t), "{t:#}");
}

#[test]
fn the_expansion_is_deterministic_valid_and_passes_the_clis_checks() {
    let req = expand_request(None, templates());
    let req_v = serde_json::to_value(&req).unwrap();
    valid("schemas/provider/v1/ExpandRequest.json", &req_v);
    let a = p::expand(&req_v).unwrap();
    let b = p::expand(&req_v).unwrap();
    assert_eq!(
        a["outputDigest"], b["outputDigest"],
        "expanded twice, two results"
    );
    assert_eq!(a, b);
    valid("schemas/provider/v1/ExpandResult.json", &a);
    let docs: Vec<Doc> = templates()
        .into_iter()
        .enumerate()
        .map(|(i, value)| Doc {
            value,
            source: Source {
                file: "templates.json".into(),
                index: i,
                dir: ".".into(),
                root: ".".into(),
            },
        })
        .collect();
    let refs: Vec<&Doc> = docs.iter().collect();
    let ac = AgentControl::builtin();
    let e = expand::check(&provider(), &[provider()], &ac, &req, &refs, a.clone()).unwrap();
    assert_eq!(e.docs.len(), docs.len());
    for g in &e.docs {
        valid("schemas/config/AISystem.json", &g.value);
        assert_eq!(
            g.value["metadata"]["labels"]["ai.brutor/generated-by"],
            format!(
                "ServiceTemplate/{}",
                g.from.trim_start_matches("ServiceTemplate/")
            )
        );
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/expanded.json");
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&a["documents"]).unwrap()
    );
    if std::env::var_os("BRUTOR_UPDATE_CLI_SCHEMAS").is_some_and(|v| v == "1") {
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap_or_default(),
        text,
        "the expansion changed: BRUTOR_UPDATE_CLI_SCHEMAS=1 re-records it"
    );
    // A changed input is refused, never expanded against the wrong digest.
    let mut bad = req_v.clone();
    bad["inputDigest"] = json!("sha256:0");
    assert_eq!(p::expand(&bad).unwrap_err().status, 422);
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn request(docs: Vec<Value>, prune: bool) -> Value {
    let mut all = vec![
        json!({"apiVersion": p::API_VERSION, "kind": "Stack", "metadata": {"name": "platform"}, "spec": {"prune": prune}}),
    ];
    all.extend(docs);
    json!({"documents": all, "stack": "platform", "adopt": false, "mint_contracts": false})
}

#[test]
fn plan_and_apply_keep_the_saved_plan_rules() {
    let mut state = p::State {
        key: "k".into(),
        ..Default::default()
    };
    let t = templates();
    let plan = p::plan(&state, &request(t.clone(), false), 1000).unwrap();
    valid("schemas/provider/v1/Plan.json", &plan);
    assert_eq!(plan["summary"]["create"], t.len());
    let mut with_plan = request(t.clone(), false);
    with_plan["plan"] = plan.clone();
    let applied = p::apply(&mut state, &with_plan, 1001).unwrap();
    valid("schemas/provider/v1/ApplyResult.json", &applied);
    assert_eq!(applied["committed"], true);
    // Idempotent: the second plan is empty.
    let again = p::plan(&state, &request(t.clone(), false), 1002).unwrap();
    assert_eq!(again["summary"]["noop"], t.len());
    // A plan made before a change is stale; an expired one is refused; a forged one does not verify.
    let mut changed = t.clone();
    changed[0]["spec"]["tier"] = json!("critical");
    let stale = p::plan(&state, &request(changed.clone(), false), 1003).unwrap();
    let mut other = state.clone();
    p::apply(
        &mut other,
        &request(
            vec![{
                let mut x = t[0].clone();
                x["spec"]["owner"] = json!("someone-else");
                x
            }],
            false,
        ),
        1004,
    )
    .unwrap();
    let mut r = request(changed.clone(), false);
    r["plan"] = stale.clone();
    assert_eq!(
        p::apply(&mut other, &r, 1005).unwrap_err().body["detail"]["code"],
        "stale_plan"
    );
    assert_eq!(
        p::apply(&mut state, &r, 1003 + 3600).unwrap_err().body["detail"]["code"],
        "plan_expired"
    );
    let mut forged = stale.clone();
    forged["plan_digest"] = json!("sha256:forged");
    r["plan"] = forged;
    assert_eq!(
        p::apply(&mut state, &r, 1005).unwrap_err().body["detail"]["code"],
        "plan_invalid"
    );
    // Prune deletes only what the stack owns and the documents no longer name.
    let pruned = p::plan(&state, &request(t[..1].to_vec(), true), 1006).unwrap();
    assert_eq!(pruned["summary"]["delete"], t.len() - 1);
    let kept = p::plan(&state, &request(t[..1].to_vec(), false), 1006).unwrap();
    assert_eq!(kept["summary"]["retained"], t.len() - 1);
}

#[test]
fn the_service_answers_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state.json");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_brutor-example-provider"))
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--state",
            &state.display().to_string(),
        ])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    let addr = line.trim().rsplit("http://").next().unwrap().to_owned();
    let call = |method: &str, path: &str, body: &Value, auth: bool| -> (u16, Value) {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        let text = body.to_string();
        let a = if auth {
            "authorization: Bearer token\r\n"
        } else {
            ""
        };
        write!(s, "{method} {path} HTTP/1.1\r\nhost: x\r\n{a}content-type: application/json\r\ncontent-length: {}\r\n\r\n{text}", text.len()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let status = out[9..12].parse().unwrap();
        let body = out
            .split_once("\r\n\r\n")
            .map(|(_, b)| serde_json::from_str(b).unwrap())
            .unwrap();
        (status, body)
    };
    let req = serde_json::to_value(expand_request(None, templates())).unwrap();
    assert_eq!(call("POST", "/v1/config/expand", &req, false).0, 401);
    let (s1, a) = call("POST", "/v1/config/expand", &req, true);
    let (_, b) = call("POST", "/v1/config/expand", &req, true);
    assert_eq!((s1, &a["outputDigest"]), (200, &b["outputDigest"]));
    let (s2, plan) = call(
        "POST",
        "/v1/config/plan",
        &request(templates(), false),
        true,
    );
    assert_eq!(s2, 200, "{plan}");
    let mut r = request(templates(), false);
    r["plan"] = plan;
    let (s3, applied) = call("POST", "/v1/config/apply", &r, true);
    assert_eq!((s3, &applied["committed"]), (200, &json!(true)));
    let (_, exported) = call(
        "GET",
        "/v1/config/export?stack=platform",
        &Value::Null,
        true,
    );
    assert_eq!(
        exported["documents"].as_array().unwrap().len(),
        templates().len()
    );
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        std::fs::read_to_string(&state)
            .unwrap()
            .contains("platform")
    );
}
