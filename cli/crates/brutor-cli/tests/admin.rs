// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor keys`, `service-accounts`, `audit`, and the administrator's
//! `models` and `mcp`, against a mock control plane: each command's request
//! and document, and the exit codes.
//!
//! The secret-once rules, adversarially: a new key or token is written once,
//! only to a terminal or an explicit `--output` document; a table to a pipe
//! and `BRUTOR_OUTPUT` alone are refused before anything is minted; it never
//! reaches `--verbose`, a note or an error document; `--for-me` never prints
//! it. `--from-plan` grants exactly the plan's permissions and refuses a plan
//! that asks for more than it lists, another tenant's, or a permission no
//! service account may hold, before anything is created.

mod common;

use std::path::Path;

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, method, path, query_param};
use wiremock::{Mock, ResponseTemplate};

const TOKEN: &str = "opaque-Session-Secret-5e1f0a9b8c";
const MINE: &str = env!("CARGO_PKG_VERSION");
const KEY: &str = "sk_brutor_api_Q7vX2mP9kL4nR8tW1yZ6bC3dF5gH0jKa";
const ROTATED: &str = "sk_brutor_api_Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp";
const SA_TOKEN: &str = "bsa_9f8e7d6c5b4a39281706f5e4d3c2b1a0";
const GROUP: &str = "grp-0001";
const KEY_ID: &str = "key-0001";
const ACCOUNT: &str = "sa-0001";

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn made(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(201).set_body_json(body)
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
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/resource-groups"))
            .respond_with(ok(
                json!({"groups": [group_doc()], "total": 1, "limit": 100, "offset": 0}),
            )),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/session"))
            .respond_with(ok(
                json!({"admin_type": "tenant", "is_installation_operator": false, "channel": "cli", "tenant_id": "default",
                                   "session_kind": "cli", "scope": null, "expires_at": null}),
            )),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/service-accounts"))
            .respond_with(ok(json!({"service_accounts": [account_info()], "total": 1, "limit": 500,
                                   "offset": 0, "not_grantable": ["service_account:manage", "roles:assign"]}))),
    );
    s
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn group_doc() -> Value {
    json!({"id": GROUP, "name": "ci-agents", "display_name": null, "description": null, "group_type": null,
           "hierarchy_level": 0, "hierarchy_path": null, "inherit_resources": false, "icon": null, "color": null,
           "is_active": true, "created_by": null, "created_at": "2026-11-01T00:00:00Z",
           "updated_at": "2026-11-01T00:00:00Z"})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn signed_in(server: &Server) -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n",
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
    let text = std::fs::read_to_string(dir.join(format!("{kind}.json"))).unwrap();
    let v = jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn json_of(r: &Ran, kind: &str) -> Value {
    assert_eq!(r.code, 0, "{}\n{}", r.out, r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], kind, "{doc:#}");
    schema_valid(kind, &doc);
    doc
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn body(r: &wiremock::Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn occurrences(text: &str, needle: &str) -> usize {
    text.matches(needle).count()
}

// ------------------------------------------------------------------ keys

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn summary(id: &str, enabled: bool, revoked: bool, expired: bool) -> Value {
    json!({"id": id, "key_prefix": "sk_brutor_api_Q7vX2m", "name": format!("key {id}"), "scope": "global",
           "enabled": enabled, "revoked": revoked, "is_valid": enabled && !revoked && !expired,
           "is_expired": expired, "usage_count": 3, "created_at": "2026-11-01T00:00:00Z",
           "expires_at": null, "last_used_at": null, "group_id": GROUP, "group_name": "ci-agents"})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn created(secret: &str) -> Value {
    json!({"id": KEY_ID, "key_value": secret, "full_key": secret, "key": secret,
           "key_prefix": &secret[..20], "name": "ci", "description": null, "scope": "global",
           "access_mode": "shared", "group_id": GROUP, "group_name": "ci-agents", "enabled": true,
           "expires_at": null, "created_at": "2026-11-26T10:00:00Z"})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn with_create(s: &Server) {
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!("/v1/admin/resource-groups/{GROUP}/api-keys")))
            .respond_with(made(created(KEY))),
    );
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn creates(s: &Server) -> usize {
    s.requests_to(&format!("/v1/admin/resource-groups/{GROUP}/api-keys"))
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count()
}

#[test]
fn keys_list_finds_the_group_by_name_and_states_each_key() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path(format!("/v1/admin/resource-groups/{GROUP}/api-keys")))
            .respond_with(ok(json!({"group_id": GROUP, "group_name": "ci-agents", "group_type": null, "total": 4, "limit": 500, "offset": 0,
                "keys": [summary("k1", true, false, false), summary("k2", false, false, false),
                         summary("k3", true, true, false), summary("k4", true, false, true)]}))),
    );
    let r = run(
        &signed_in(&s),
        &["--json", "keys", "list", "--group", "ci-agents"],
    );
    let doc = json_of(&r, "ApiKeyList");
    let states: Vec<&str> = doc["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["state"].as_str().unwrap())
        .collect();
    assert_eq!(states, ["active", "disabled", "revoked", "expired"]);
    let q = s.requests_to("/v1/admin/resource-groups");
    assert!(q[0].url.query().unwrap().contains("q=ci-agents"));
    let table = run(&signed_in(&s), &["keys", "list", "--group", "ci-agents"]);
    assert!(
        table.out.contains("PREFIX") && table.out.contains("revoked"),
        "{}",
        table.out
    );
}

#[test]
fn keys_create_to_a_pipe_as_a_table_is_refused_before_the_key_exists() {
    let s = control_plane();
    with_create(&s);
    let r = run(
        &signed_in(&s),
        &["keys", "create", "--group", GROUP, "--name", "ci"],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(r.err.contains("shown once"), "{}", r.err);
    assert_eq!(creates(&s), 0);
    r.assert_hides(KEY);
}

#[test]
fn keys_a_refused_create_reads_nothing_and_keeps_nothing() {
    let s = control_plane();
    with_create(&s);
    let host = TestHost::new()
        .with_env("BRUTOR_TOKEN", TOKEN)
        .with_stdin(&["unread"]);
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n",
        s.uri()
    ));
    let r = run(
        &host,
        &[
            "--output", "table", "keys", "create", "--group", GROUP, "--name", "ci",
        ],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(
        host.stdin.lock().unwrap().len(),
        1,
        "the refusal read stdin"
    );
    assert!(
        host.keychain().is_empty(),
        "the refusal stored a credential"
    );
    assert!(
        !host.config_text().contains("sk_brutor_api_"),
        "the refusal wrote a key"
    );
    assert_eq!(creates(&s), 0);
}

#[test]
fn keys_create_with_only_brutor_output_set_is_refused_before_the_key_exists() {
    let s = control_plane();
    with_create(&s);
    let host = signed_in(&s).with_env("BRUTOR_OUTPUT", "json");
    let r = run(&host, &["keys", "create", "--group", GROUP, "--name", "ci"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(
        r.error()["error"]["details"]["reason"],
        "secret_not_to_a_pipe"
    );
    assert_eq!(creates(&s), 0);
}

#[test]
fn keys_create_with_an_explicit_output_shows_the_key_exactly_once() {
    for format in [
        &["--output", "json"][..],
        &["--json"][..],
        &["--output", "yaml"][..],
    ] {
        let s = control_plane();
        with_create(&s);
        let mut args = vec!["--verbose"];
        args.extend_from_slice(format);
        args.extend_from_slice(&[
            "keys",
            "create",
            "--group",
            GROUP,
            "--name",
            "ci",
            "--expires-in",
            "30d",
        ]);
        let r = run(&signed_in(&s), &args);
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(occurrences(&r.out, KEY), 1, "{format:?}\n{}", r.out);
        assert!(!r.err.contains(KEY), "--verbose shows the key:\n{}", r.err);
        if format != ["--output", "yaml"] {
            let doc = json_of(&r, "ApiKeyCreated");
            assert_eq!(doc["key_value"], KEY);
            assert!(
                doc.get("full_key").is_none() && doc.get("key").is_none(),
                "{doc:#}"
            );
            assert!(doc["stored"].is_null());
        }
        let sent = body(&s.requests_to(&format!("/v1/admin/resource-groups/{GROUP}/api-keys"))[0]);
        assert_eq!(sent["name"], "ci");
        assert_eq!(sent["access_mode"], "shared");
        assert!(sent["expires_at"].as_str().unwrap().ends_with('Z'));
    }
}

#[test]
fn keys_create_at_a_terminal_shows_the_key_once_in_the_table() {
    let s = control_plane();
    with_create(&s);
    let r = run(
        &signed_in(&s).interactive(),
        &["keys", "create", "--group", GROUP, "--name", "ci"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(occurrences(&r.out, KEY), 1, "{}", r.out);
    assert!(r.out.contains(&format!("key_value: {KEY}")), "{}", r.out);
    assert!(!r.err.contains(KEY));
}

#[test]
fn keys_create_for_me_keeps_the_key_in_the_keychain_and_never_prints_it() {
    for args in [&["--verbose", "--json"][..], &["--verbose"][..]] {
        let s = control_plane();
        with_create(&s);
        let host = signed_in(&s);
        let mut argv = args.to_vec();
        argv.extend_from_slice(&["keys", "create", "--group", "ci-agents", "--for-me"]);
        let r = run(&host, &argv);
        assert_eq!(r.code, 0, "{}", r.err);
        r.assert_hides(KEY);
        assert_eq!(
            host.keychain()
                .get(CredentialKind::Runtime, &format!("local@{}", s.uri()))
                .as_deref(),
            Some(KEY)
        );
        let sent = body(&s.requests_to(&format!("/v1/admin/resource-groups/{GROUP}/api-keys"))[0]);
        assert_eq!(sent["name"], "brutor-cli on test-host (local)");
        if args.contains(&"--json") {
            let doc = json_of(&r, "ApiKeyCreated");
            assert_eq!(doc["stored"], "keychain");
            assert_eq!(doc["profile"], "local");
            assert!(doc.get("key_value").is_none());
        }
    }
}

#[test]
fn keys_create_for_me_without_a_keychain_mints_nothing() {
    let s = control_plane();
    with_create(&s);
    let mut host = signed_in(&s);
    host.keychain = None;
    host.env = host.env.with("BRUTOR_TOKEN", TOKEN);
    let r = run(
        &host,
        &["--json", "keys", "create", "--group", GROUP, "--for-me"],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "keychain_unavailable");
    assert_eq!(creates(&s), 0);
}

#[test]
fn keys_an_error_document_never_carries_a_key() {
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!("/v1/admin/resource-groups/api-keys/{KEY_ID}/rotate")))
            .respond_with(ResponseTemplate::new(409).set_body_json(
                json!({"detail": {"code": "rotation_in_progress", "message": format!("already rotated to {ROTATED}")}}),
            )),
    );
    for format in [&["--json"][..], &[][..]] {
        let host = if format.is_empty() {
            signed_in(&s).interactive()
        } else {
            signed_in(&s)
        };
        let mut argv = vec!["--verbose"];
        argv.extend_from_slice(format);
        argv.extend_from_slice(&["keys", "rotate", KEY_ID]);
        let r = run(&host, &argv);
        assert_eq!(r.code, 6, "{}", r.err);
        r.assert_hides(ROTATED);
    }
}

#[test]
fn keys_rotate_shows_the_successor_once_and_what_became_of_the_old_key() {
    let s = control_plane();
    let mut answer = created(ROTATED);
    answer["predecessor"] = json!({"id": "key-0000", "expires_at": null, "rotation_overlap_until": "2026-11-27T10:00:00Z"});
    answer["rotated_from_id"] = json!("key-0000");
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/admin/resource-groups/api-keys/{KEY_ID}/rotate"
            )))
            .and(body_partial_json(json!({"overlap_hours": 24})))
            .respond_with(made(answer)),
    );
    let r = run(
        &signed_in(&s),
        &[
            "--output",
            "json",
            "keys",
            "rotate",
            KEY_ID,
            "--overlap-hours",
            "24",
        ],
    );
    let doc = json_of(&r, "ApiKeyCreated");
    assert_eq!(doc["key_value"], ROTATED);
    assert_eq!(doc["predecessor"]["id"], "key-0000");
    assert_eq!(occurrences(&r.out, ROTATED), 1);
    let pipe = run(&signed_in(&s), &["keys", "rotate", KEY_ID]);
    assert_eq!(pipe.code, 2);
}

#[test]
fn keys_an_answer_without_its_secret_is_an_error_not_an_empty_key() {
    let s = control_plane();
    let mut answer = created(KEY);
    for k in ["key_value", "full_key", "key"] {
        answer[k] = json!("");
    }
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!("/v1/admin/resource-groups/{GROUP}/api-keys")))
            .respond_with(made(answer)),
    );
    let r = run(
        &signed_in(&s),
        &["--json", "keys", "create", "--group", GROUP, "--name", "ci"],
    );
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.out.is_empty());
    assert_eq!(r.error()["error"]["code"], "invalid_response");
}

#[test]
fn keys_disable_enable_and_revoke() {
    let s = control_plane();
    for action in ["disable", "enable", "revoke"] {
        s.mount(
            Mock::given(method("POST"))
                .and(path(format!(
                    "/v1/admin/resource-groups/api-keys/{KEY_ID}/{action}"
                )))
                .respond_with(ok(
                    json!({"key_id": KEY_ID, "message": format!("{action}d")}),
                )),
        );
    }
    let doc = json_of(
        &run(&signed_in(&s), &["--json", "keys", "disable", KEY_ID]),
        "ApiKeyChange",
    );
    assert_eq!(doc["change"], "disabled");
    json_of(
        &run(&signed_in(&s), &["--json", "keys", "enable", KEY_ID]),
        "ApiKeyChange",
    );
    let refused = run(&signed_in(&s), &["--json", "keys", "revoke", KEY_ID]);
    assert_eq!(refused.code, 2, "{}", refused.err);
    assert!(
        s.requests_to(&format!(
            "/v1/admin/resource-groups/api-keys/{KEY_ID}/revoke"
        ))
        .is_empty()
    );
    let doc = json_of(
        &run(
            &signed_in(&s),
            &[
                "--json", "keys", "revoke", KEY_ID, "--yes", "--reason", "leaked",
            ],
        ),
        "ApiKeyChange",
    );
    assert_eq!(doc["change"], "revoked");
    let sent = body(
        &s.requests_to(&format!(
            "/v1/admin/resource-groups/api-keys/{KEY_ID}/revoke"
        ))[0],
    );
    assert_eq!(sent["reason"], "leaked");
}

#[test]
fn keys_refusals_keep_their_exit_codes() {
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/resource-groups/api-keys/nope/disable"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"detail": "API key not found"})),
            ),
    );
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/resource-groups/api-keys/theirs/disable"))
            .respond_with(
                ResponseTemplate::new(403).set_body_json(json!({"detail": "Permission required"})),
            ),
    );
    assert_eq!(
        run(&signed_in(&s), &["--json", "keys", "disable", "nope"]).code,
        5
    );
    assert_eq!(
        run(&signed_in(&s), &["--json", "keys", "disable", "theirs"]).code,
        4
    );
}

// ------------------------------------------------------------------ service accounts

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn account_info() -> Value {
    json!({"id": ACCOUNT, "tenant_id": "default", "name": "release-ci", "description": null,
           "permissions": ["ai_system:read"], "is_active": true, "created_by": "admin",
           "created_at": "2026-11-01T00:00:00Z", "updated_at": null, "last_used_at": null})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn account_detail(permissions: &[&str]) -> Value {
    let mut a = account_info();
    a["permissions"] = json!(permissions);
    a
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn token_doc(id: &str) -> Value {
    json!({"id": id, "service_account_id": ACCOUNT, "name": format!("ci-{id}"), "token_prefix": "bsa_abcd",
           "permissions": null, "created_at": "2026-11-01T00:00:00Z", "created_by": "admin",
           "expires_at": "2027-11-01T00:00:00Z", "last_used_at": null, "last_used_ip": null,
           "revoked_at": null, "revoked_by": null, "state": "active"})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn plan_file(dir: &Path, tenant: &str, required: &[&str], resources: Value) -> String {
    let plan = json!({"api_version": "ai.brutor/config-plan/v1", "kind": "Plan", "tenant_id": tenant,
        "stack": "prod", "prune": true, "adopt": false, "generated_at": "2026-11-26T10:00:00Z",
        "expires_at": "2026-11-26T11:00:00Z", "plan_digest": "sha256:0f0f", "signature": "sig",
        "resources": resources, "retained": [], "forgotten": [],
        "summary": {"create": 1, "update": 1, "delete": 1, "adopt": 0, "noop": 0, "conflict": 0, "retained": 0},
        "required_permissions": required, "missing_permissions": [], "warnings": [], "followups": []});
    let p = dir.join("plan.json");
    std::fs::write(&p, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
    p.display().to_string()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn resources() -> Value {
    json!([
        {"kind": "Guardrail", "name": "pii", "action": "create", "required_permission": "guardrail:create"},
        {"kind": "Model", "name": "gpt", "action": "update", "required_permission": "llm:update"},
        {"kind": "MCPServer", "name": "old", "action": "delete", "required_permission": "mcp_server:delete"},
        {"kind": "Model", "name": "same", "action": "noop", "required_permission": null}
    ])
}

const PLAN_PERMS: [&str; 6] = [
    "guardrail:create",
    "guardrail:read",
    "llm:read",
    "llm:update",
    "mcp_server:delete",
    "mcp_server:read",
];

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn sa_creates(s: &Server) -> Vec<wiremock::Request> {
    s.requests_to("/v1/admin/service-accounts")
        .into_iter()
        .filter(|r| r.method.as_str() == "POST")
        .collect()
}

#[test]
fn service_accounts_from_a_plan_get_exactly_its_permissions() {
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/service-accounts"))
            .respond_with(made(account_detail(&PLAN_PERMS))),
    );
    let dir = tempfile::tempdir().unwrap();
    // Listed out of order and with a duplicate: the grant is the set.
    let mut listed = PLAN_PERMS.to_vec();
    listed.reverse();
    listed.push("llm:read");
    let plan = plan_file(dir.path(), "default", &listed, resources());
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "prod-apply",
            "--from-plan",
            &plan,
        ],
    );
    let doc = json_of(&r, "ServiceAccount");
    let sent = body(&sa_creates(&s)[0]);
    assert_eq!(sent["permissions"], json!(PLAN_PERMS));
    assert_eq!(sent["name"], "prod-apply");
    assert_eq!(doc["from_plan"]["stack"], "prod");
    assert_eq!(
        doc["from_plan"]["reasons"]["mcp_server:delete"],
        json!(["MCPServer old: delete"])
    );
}

#[test]
fn service_accounts_dry_run_proposes_and_creates_nothing() {
    let s = control_plane();
    let dir = tempfile::tempdir().unwrap();
    let plan = plan_file(dir.path(), "default", &PLAN_PERMS, resources());
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "prod-apply",
            "--from-plan",
            &plan,
            "--dry-run",
        ],
    );
    let doc = json_of(&r, "ServiceAccountProposal");
    assert_eq!(doc["permissions"], json!(PLAN_PERMS));
    assert!(sa_creates(&s).is_empty());
}

#[test]
fn service_accounts_a_plan_that_asks_for_more_than_it_lists_grants_nothing() {
    let s = control_plane();
    let dir = tempfile::tempdir().unwrap();
    // A resource needs `mcp_server:delete`, which the list leaves out.
    let plan = plan_file(
        dir.path(),
        "default",
        &["guardrail:create", "llm:update"],
        resources(),
    );
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "x",
            "--from-plan",
            &plan,
        ],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "invalid_file");
    assert!(sa_creates(&s).is_empty());
}

#[test]
fn service_accounts_another_tenants_plan_grants_nothing() {
    let s = control_plane();
    let dir = tempfile::tempdir().unwrap();
    let plan = plan_file(dir.path(), "acme", &PLAN_PERMS, resources());
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "x",
            "--from-plan",
            &plan,
        ],
    );
    assert_eq!(r.code, 6, "{}", r.err);
    assert!(sa_creates(&s).is_empty());
}

#[test]
fn service_accounts_a_plan_needing_a_permission_no_account_may_hold_grants_nothing() {
    let s = control_plane();
    let dir = tempfile::tempdir().unwrap();
    let plan = plan_file(
        dir.path(),
        "default",
        &[
            "roles:assign",
            "guardrail:create",
            "guardrail:read",
            "llm:update",
            "mcp_server:delete",
        ],
        resources(),
    );
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "x",
            "--from-plan",
            &plan,
        ],
    );
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(
        r.error()["error"]["details"]["not_grantable"],
        json!(["roles:assign"])
    );
    assert!(sa_creates(&s).is_empty());
}

#[test]
fn service_accounts_what_is_not_a_plan_grants_nothing() {
    let s = control_plane();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("result.json");
    std::fs::write(
        &p,
        br#"{"api_version": "ai.brutor/config-plan/v1", "kind": "ApplyResult"}"#,
    )
    .unwrap();
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "x",
            "--from-plan",
            p.to_str().unwrap(),
        ],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    let both = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "create",
            "x",
            "--from-plan",
            p.to_str().unwrap(),
            "--permission",
            "system:admin",
        ],
    );
    assert_eq!(both.code, 2, "{}", both.err);
    assert!(sa_creates(&s).is_empty());
}

#[test]
fn service_accounts_list_show_by_name_update_and_delete() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}")))
            .respond_with(ok(account_detail(&["ai_system:read"]))),
    );
    // The account's tokens are their own paged list: `show` reads every page.
    s.mount(
        Mock::given(method("GET"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}/tokens")))
            .and(query_param("offset", "0"))
            .respond_with(ok(
                json!({"tokens": [token_doc("tok-2")], "total": 2, "limit": 1, "offset": 0}),
            )),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}/tokens")))
            .and(query_param("offset", "1"))
            .respond_with(ok(
                json!({"tokens": [token_doc("tok-1")], "total": 2, "limit": 1, "offset": 1}),
            )),
    );
    s.mount(
        Mock::given(method("PATCH"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}")))
            .respond_with(ok(account_detail(&["ai_system:read", "evidence:read"]))),
    );
    s.mount(
        Mock::given(method("DELETE"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}")))
            .respond_with(ResponseTemplate::new(204)),
    );
    let list = json_of(
        &run(&signed_in(&s), &["--json", "service-accounts", "list"]),
        "ServiceAccountList",
    );
    assert_eq!(list["items"][0]["name"], "release-ci");
    let shown = json_of(
        &run(
            &signed_in(&s),
            &["--json", "service-accounts", "show", "release-ci"],
        ),
        "ServiceAccount",
    );
    assert_eq!(shown["id"], ACCOUNT);
    let tokens: Vec<&str> = shown["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        tokens,
        ["tok-2", "tok-1"],
        "every page of the account's tokens, newest first"
    );
    json_of(
        &run(
            &signed_in(&s),
            &[
                "--json",
                "service-accounts",
                "update",
                "release-ci",
                "--permission",
                "ai_system:read",
                "--permission",
                "evidence:read",
                "--disable",
            ],
        ),
        "ServiceAccount",
    );
    let patch = s
        .requests_to(&format!("/v1/admin/service-accounts/{ACCOUNT}"))
        .into_iter()
        .find(|r| r.method.as_str() == "PATCH")
        .unwrap();
    assert_eq!(
        body(&patch),
        json!({"permissions": ["ai_system:read", "evidence:read"], "is_active": false})
    );
    assert_eq!(
        run(
            &signed_in(&s),
            &["--json", "service-accounts", "delete", ACCOUNT]
        )
        .code,
        2
    );
    let deleted = json_of(
        &run(
            &signed_in(&s),
            &["--json", "service-accounts", "delete", ACCOUNT, "--yes"],
        ),
        "ServiceAccountDeleted",
    );
    assert_eq!(deleted["deleted"], true);
    assert_eq!(
        run(
            &signed_in(&s),
            &["--json", "service-accounts", "show", "nobody"]
        )
        .code,
        5
    );
}

#[test]
fn service_accounts_a_token_is_shown_once_and_never_to_a_pipe_as_a_table() {
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}/tokens")))
            .respond_with(made(json!({"id": "tok-1", "service_account_id": ACCOUNT, "name": "github-release",
                "token_prefix": "bsa_9f8e", "permissions": ["ai_system:read"], "state": "active",
                "created_by": "admin", "created_at": "2026-11-26T10:00:00Z", "expires_at": "2027-02-24T10:00:00Z",
                "last_used_at": null, "last_used_ip": null, "revoked_at": null, "revoked_by": null,
                "token": SA_TOKEN}))),
    );
    let tokens = format!("/v1/admin/service-accounts/{ACCOUNT}/tokens");
    let refused = run(
        &signed_in(&s),
        &[
            "service-accounts",
            "token",
            "issue",
            "release-ci",
            "--name",
            "github-release",
        ],
    );
    assert_eq!(refused.code, 2);
    assert!(s.requests_to(&tokens).is_empty());
    let r = run(
        &signed_in(&s),
        &[
            "--verbose",
            "--output",
            "json",
            "service-accounts",
            "token",
            "issue",
            "release-ci",
            "--name",
            "github-release",
            "--expires-in-days",
            "90",
        ],
    );
    let doc = json_of(&r, "ServiceAccountToken");
    assert_eq!(doc["token"], SA_TOKEN);
    assert_eq!(occurrences(&r.out, SA_TOKEN), 1);
    assert!(!r.err.contains(SA_TOKEN));
    assert_eq!(body(&s.requests_to(&tokens)[0])["expires_in_days"], 90);
}

#[test]
fn service_accounts_a_token_from_a_plan_is_narrowed_to_it() {
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!("/v1/admin/service-accounts/{ACCOUNT}/tokens")))
            .respond_with(made(json!({"id": "tok-2", "service_account_id": ACCOUNT, "name": "apply",
                "token_prefix": "bsa_9f8e", "permissions": PLAN_PERMS, "state": "active", "created_by": "admin",
                "created_at": null, "expires_at": null, "last_used_at": null, "last_used_ip": null,
                "revoked_at": null, "revoked_by": null, "token": SA_TOKEN}))),
    );
    let dir = tempfile::tempdir().unwrap();
    let plan = plan_file(dir.path(), "default", &PLAN_PERMS, resources());
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "service-accounts",
            "token",
            "issue",
            ACCOUNT,
            "--name",
            "apply",
            "--from-plan",
            &plan,
        ],
    );
    json_of(&r, "ServiceAccountToken");
    let sent = body(&s.requests_to(&format!("/v1/admin/service-accounts/{ACCOUNT}/tokens"))[0]);
    assert_eq!(sent["permissions"], json!(PLAN_PERMS));
}

// ------------------------------------------------------------------ audit

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn audit_row(id: &str, channel: &str, client: Option<&str>) -> Value {
    json!({"id": id, "tenant_id": "default", "admin_id": "adm-1", "admin_type": "tenant", "action": "llm.update",
           "resource_type": "llm", "resource_id": "m1", "success": true, "details": {}, "ip_address": "10.0.0.1",
           "user_agent": "brutor-cli/0.12.0", "channel": channel, "client": client, "request_method": "PATCH",
           "request_path": "/v1/admin/llms/m1", "timestamp": "2026-11-26T10:00:00Z"})
}

#[test]
fn audit_list_filters_by_channel_and_client_and_pages() {
    let s = control_plane();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/audit-logs"))
            .and(query_param("offset", "0"))
            .respond_with(ok(json!({"logs": [audit_row("a1", "cli", Some("brutor-cli/0.12.0; agent=claude-code"))],
                                   "total": 2, "limit": 1, "offset": 0, "filters_applied": {}}))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/audit-logs"))
            .and(query_param("offset", "1"))
            .respond_with(ok(
                json!({"logs": [audit_row("a2", "service_account", Some("terraform/1.9"))],
                                   "total": 2, "limit": 1, "offset": 1, "filters_applied": {}}),
            )),
    );
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "audit",
            "list",
            "--channel",
            "cli",
            "--channel",
            "service_account",
            "--client",
            "terraform/1.9",
            "--since",
            "7d",
            "--failed",
            "--limit",
            "1",
        ],
    );
    let doc = json_of(&r, "AuditLogList");
    assert_eq!(doc["next"], "1");
    assert_eq!(
        doc["items"][0]["client"],
        "brutor-cli/0.12.0; agent=claude-code"
    );
    let q = s.requests_to("/v1/admin/users/audit-logs")[0]
        .url
        .query()
        .unwrap()
        .to_owned();
    for part in [
        "channels=cli",
        "channels=service_account",
        "clients=terraform%2F1.9",
        "hours_ago=168",
        "success=false",
        "limit=1",
    ] {
        assert!(q.contains(part), "{part} not in {q}");
    }
    let all = json_of(
        &run(
            &signed_in(&s),
            &["--json", "audit", "list", "--limit", "1", "--all"],
        ),
        "AuditLogList",
    );
    assert_eq!(all["items"].as_array().unwrap().len(), 2);
    assert!(all["next"].is_null());
    assert_eq!(
        run(
            &signed_in(&s),
            &["--json", "audit", "list", "--channel", "root"]
        )
        .code,
        2
    );
}

#[test]
fn audit_export_writes_the_file_with_its_row_count() {
    let s = control_plane();
    let file = "{\"_meta\": {\"row_count\": 1, \"attribution\": {}}}\n{\"id\": \"a1\", \"channel\": \"cli\"}\n";
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/audit-logs/export"))
            .and(query_param("format", "jsonl"))
            .and(query_param("channels", "cli"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(file, "application/x-ndjson")),
    );
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("audit.jsonl");
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "audit",
            "export",
            "--channel",
            "cli",
            "-o",
            out.to_str().unwrap(),
        ],
    );
    let doc = json_of(&r, "ExportedFile");
    assert_eq!(doc["facts"]["rows"], 1);
    assert_eq!(doc["content"], "ai.brutor/admin-audit-log");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), file);
}

#[test]
fn audit_facets_count_by_column() {
    let s = control_plane();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/audit-logs/facets"))
            .and(body_partial_json(json!({"fields": ["channel", "success"], "per_field_limit": 5, "clients": ["x/1"]})))
            .respond_with(ok(json!({"facets": {"channel": [{"value": "cli", "count": 3}],
                                              "success": [{"value": true, "count": 2}, {"value": false, "count": 1}]}}))),
    );
    let r = run(
        &signed_in(&s),
        &[
            "--json", "audit", "facets", "--field", "channel", "--field", "success", "--top", "5",
            "--client", "x/1",
        ],
    );
    let doc = json_of(&r, "AuditFacets");
    assert_eq!(doc["facets"]["channel"][0]["count"], 3);
    let table = run(
        &signed_in(&s),
        &[
            "audit", "facets", "--field", "channel", "--field", "success", "--top", "5",
            "--client", "x/1",
        ],
    );
    assert!(
        table.out.contains("COLUMN") && table.out.contains("cli"),
        "{}",
        table.out
    );
}

// ------------------------------------------------------------------ models, mcp

#[test]
fn models_list_keeps_the_servers_order_and_show_and_probe_find_by_name() {
    let s = control_plane();
    let model = |id: &str, name: &str| {
        json!({"id": id, "name": name, "provider": "openai", "model_name": "gpt-x", "mode": "chat",
               "enabled": true, "health_status": {"status": "healthy"}, "performance_metrics": {},
               "created_at": "2026-11-01T00:00:00Z", "updated_at": "2026-11-01T00:00:00Z",
               "api_url_auto_discovered": false, "auth_type": "api_key", "default_temperature": 0.7,
               "default_max_tokens": 1024, "supports_streaming": true, "supports_function_calling": true,
               "supports_vision": false, "routing_weight": 1, "timeout": 60.0, "tenant_id": "default"})
    };
    // Newest first, which is not the ids' order.
    let page = format!(
        "{{\"models\": {{\"m-zz\": {}, \"m-aa\": {}}}, \"total\": 2, \"limit\": 1000, \"offset\": 0}}",
        model("m-zz", "newest"),
        model("m-aa", "oldest")
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/llms"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(page, "application/json")),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/llms/m-aa"))
            .respond_with(ok(json!({"model": model("m-aa", "oldest")}))),
    );
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/llms/m-aa/health-check"))
            .respond_with(ok(json!({"model_id": "m-aa", "model_name": "oldest", "status": "unhealthy",
                                   "timestamp": "2026-11-26T10:00:00Z", "error_message": "401 from provider"}))),
    );
    let list = json_of(
        &run(
            &signed_in(&s),
            &["--json", "models", "list", "--provider", "openai"],
        ),
        "ModelList",
    );
    let ids: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["m-zz", "m-aa"]);
    assert!(
        s.requests_to("/v1/admin/llms")[0]
            .url
            .query()
            .unwrap()
            .contains("provider=openai")
    );
    let shown = json_of(
        &run(&signed_in(&s), &["--json", "models", "show", "oldest"]),
        "Model",
    );
    assert_eq!(shown["id"], "m-aa");
    // A model that is not healthy: the document is written, and the exit is 9.
    let r = run(&signed_in(&s), &["--json", "models", "probe", "oldest"]);
    assert_eq!(r.code, 9, "{}\n{}", r.out, r.err);
    let probe = r.json();
    assert_eq!(probe["kind"], "ModelProbe");
    schema_valid("ModelProbe", &probe);
    assert_eq!(probe["status"], "unhealthy");
    assert_eq!(probe["error_message"], "401 from provider");
    assert!(
        r.err.is_empty(),
        "a verdict writes no error document: {}",
        r.err
    );
}

#[test]
fn models_probe_exits_0_only_for_a_healthy_model() {
    let probe = |status: &str| {
        json!({"model_id": "m-1", "model_name": "chat", "status": status,
               "timestamp": "2026-11-26T10:00:00Z", "response_time_ms": 120.0, "probe_type": "catalog"})
    };
    let with_model = || {
        let s = control_plane();
        let model = json!({"id": "m-1", "name": "chat", "provider": "openai", "model_name": "gpt-x", "mode": "chat",
               "enabled": true, "health_status": {"status": "healthy"}, "performance_metrics": {},
               "created_at": "2026-11-01T00:00:00Z", "updated_at": "2026-11-01T00:00:00Z",
               "api_url_auto_discovered": false, "auth_type": "api_key", "default_temperature": 0.7,
               "default_max_tokens": 1024, "supports_streaming": true, "supports_function_calling": true,
               "supports_vision": false, "routing_weight": 1, "timeout": 60.0, "tenant_id": "default"});
        s.mount(
            Mock::given(method("GET"))
                .and(path("/v1/admin/llms"))
                .respond_with(ok(
                    json!({"models": {"m-1": model}, "total": 1, "limit": 1000, "offset": 0}),
                )),
        );
        s
    };
    for (status, code) in [
        ("healthy", 0),
        ("unhealthy", 9),
        ("timeout", 9),
        ("degraded", 9),
    ] {
        let s = with_model();
        s.mount(
            Mock::given(method("POST"))
                .and(path("/v1/admin/llms/m-1/health-check"))
                .respond_with(ok(probe(status))),
        );
        let r = run(&signed_in(&s), &["--json", "models", "probe", "m-1"]);
        assert_eq!(r.code, code, "{status}: {}\n{}", r.out, r.err);
        let doc = r.json();
        assert_eq!(doc["status"], status);
        schema_valid("ModelProbe", &doc);
    }
    // A probe that could not run at all is the server's failure, not a verdict.
    let s = with_model();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/llms/m-1/health-check"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"detail": "Model m-1 not found"})),
            ),
    );
    let r = run(&signed_in(&s), &["--json", "models", "probe", "m-1"]);
    assert_eq!(r.code, 5, "{}", r.err);
    assert!(r.out.is_empty());
}

#[test]
fn mcp_list_show_and_refresh_with_an_accepted_review() {
    let s = control_plane();
    let server = json!({"id": "srv-1", "name": "github", "url": "https://mcp.example/github", "enabled": true,
                        "base_url": "https://mcp.example", "mcp_endpoint_path": "/github", "timeout": 30.0,
                        "auth_type": "bearer", "has_auth_token": true,
                        "capabilities_summary": {"tools_count": 12, "resources_count": 0,
                            "resource_templates_count": 0, "prompts_count": 0, "has_capabilities": true}});
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/mcp-servers"))
            .respond_with(ok(
                json!({"servers": {"srv-1": server}, "total": 1, "limit": 500, "offset": 0}),
            )),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/mcp-servers/srv-1"))
            .respond_with(ok(json!({"server": server}))),
    );
    let hash = "a".repeat(64);
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/mcp-servers/srv-1/discover-capabilities"))
            .and(body_partial_json(json!({"metadata_hash": hash})))
            .respond_with(ok(json!({"success": true, "server_id": "srv-1", "discovered": true, "tools_count": 12,
                                   "poisoned_tools": [], "tool_pricing_unknown_prompts": [],
                                   "tool_pricing_unknown_tools": [], "tool_pricing_unmatched_patterns": []}))),
    );
    json_of(
        &run(&signed_in(&s), &["--json", "mcp", "list"]),
        "McpServerList",
    );
    json_of(
        &run(&signed_in(&s), &["--json", "mcp", "show", "github"]),
        "McpServer",
    );
    let r = run(
        &signed_in(&s),
        &[
            "--json",
            "mcp",
            "refresh",
            "github",
            "--accept-metadata",
            &hash,
            "--reason",
            "reviewed the new tool texts",
        ],
    );
    let doc = json_of(&r, "McpRefresh");
    assert_eq!(doc["tools_count"], 12);
    assert_eq!(
        run(
            &signed_in(&s),
            &[
                "--json",
                "mcp",
                "refresh",
                "github",
                "--accept-metadata",
                &hash
            ]
        )
        .code,
        2
    );
}

// ------------------------------------------------------------------ --tenant

/// A system administrator acting on a named tenant (`--tenant`, or
/// `BRUTOR_TENANT`): every operation here that takes the tenant gets it, in
/// the query or the body as the server reads it; without the flag, none is
/// sent (the session's own tenant).
#[test]
fn tenant_reaches_models_mcp_and_audit_export_and_facets() {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info("enterprise"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ok(version_doc(
                MINE,
                "enterprise",
                brutor_api::control_plane::DOCUMENT_SHA256,
            ))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/llms"))
            .respond_with(ok(
                json!({"models": {}, "total": 0, "limit": 1000, "offset": 0}),
            )),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/mcp-servers"))
            .respond_with(ok(
                json!({"servers": {}, "total": 0, "limit": 500, "offset": 0}),
            )),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/audit-logs/export"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("{\"_meta\": {\"row_count\": 0}}\n", "application/x-ndjson"),
            ),
    );
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/audit-logs/facets"))
            .respond_with(ok(json!({"facets": {}}))),
    );
    let host = signed_in(&s);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("audit.jsonl");
    for args in [
        vec!["--json", "--tenant", "acme", "models", "list"],
        vec!["--json", "--tenant", "acme", "mcp", "list"],
        vec![
            "--json",
            "--tenant",
            "acme",
            "audit",
            "export",
            "-o",
            file.to_str().unwrap(),
        ],
        vec!["--json", "--tenant", "acme", "audit", "facets"],
    ] {
        let r = run(&host, &args);
        assert_eq!(r.code, 0, "{args:?}: {}", r.err);
    }
    let query_tenant = |p: &str| -> Vec<Option<String>> {
        s.requests_to(p)
            .iter()
            .map(|r| {
                r.url
                    .query_pairs()
                    .find(|(k, _)| k == "tenant_id")
                    .map(|(_, v)| v.into_owned())
            })
            .collect()
    };
    assert_eq!(query_tenant("/v1/admin/llms"), [Some("acme".to_owned())]);
    assert_eq!(
        query_tenant("/v1/admin/mcp-servers"),
        [Some("acme".to_owned())]
    );
    assert_eq!(
        query_tenant("/v1/admin/users/audit-logs/export"),
        [Some("acme".to_owned())]
    );
    let facets = s.requests_to("/v1/admin/users/audit-logs/facets");
    assert_eq!(body(&facets[0])["tenant_id"], "acme");

    // Without --tenant: the session's tenant, so nothing is sent.
    let r = run(&host, &["--json", "models", "list"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(query_tenant("/v1/admin/llms")[1], None);
    let r = run(&host, &["--json", "audit", "facets"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let facets = s.requests_to("/v1/admin/users/audit-logs/facets");
    assert!(body(&facets[1]).get("tenant_id").is_none_or(Value::is_null));
}
