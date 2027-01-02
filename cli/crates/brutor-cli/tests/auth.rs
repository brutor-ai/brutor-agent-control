// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Sign-in, profiles, the transport and the server checks, against a mock
//! control plane: credentials never printed (not in `--verbose`, not in an
//! error document), the pipe-only helpers, read-only profiles, the keychain
//! policy, the device flow, logout, the version checks, the edition gate,
//! retries, the client label, and external subcommands.

mod common;

use brutor_cli::credentials::CredentialKind;
use brutor_cli::registry::{
    CommandError, CommandGroup, CommandOutput, CommandRegistry, Context, Extension, RegistryError,
};
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, ResponseTemplate};

const TOKEN: &str = "opaque-Session-Secret-7f3a9c2e1b";
const OLD_TOKEN: &str = "opaque-Previous-Secret-0a1b2c3d4e";
const RUNTIME_KEY: &str = "opaque-Runtime-Key-55aa66bb77cc";
const PASSWORD: &str = "Correct-Horse-Battery-9";
const MINE: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

// ------------------------------------------------------------------ the server's own answers

/// The control plane's answers to the CLI's sign-in and decisions, recorded
/// from the real routes by `control-plane/tests/test_cli_server_answers.py`
/// (which fails when they change). Each exchange: method, path, the request
/// the CLI must send, the status and the answer, with `{{name}}` where a
/// value differs per run.
const RECORDED: &str = include_str!("fixtures/control_plane_answers.json");

const TEMP_TOKEN: &str = "opaque-Temp-Token-abcdef123";
const DEVICE_CODE: &str = "opaque-Device-Code-0123456789";
const USER_CODE: &str = "BCDF-GHJK";
const USERNAME: &str = "admin_t1";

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

/// The value of a placeholder in these tests.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn placeholder(name: &str) -> Value {
    match name {
        "access_token" => json!(TOKEN),
        "temp_token" => json!(TEMP_TOKEN),
        "device_code" => json!(DEVICE_CODE),
        "user_code" => json!(USER_CODE),
        "password" => json!(PASSWORD),
        "host_label" => json!("test-host"),
        "code" => json!("123456"),
        "expires_in" => json!(600),
        "permissions" => json!(["admin:audit:read", "agent_identity:read"]),
        "id" | "session_id" => json!("00000000-0000-4000-8000-000000000001"),
        "session_expires_at" | "expires_at" | "idle_expires_at" | "last_login" | "created_at"
        | "resolved_at" => json!("2026-12-26T00:00:00+00:00"),
        other => panic!("no value for the placeholder {other}"),
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn fill(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), fill(v))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(fill).collect()),
        Value::String(s) if s.starts_with("{{") && s.ends_with("}}") && !s[2..].contains("{{") => {
            placeholder(&s[2..s.len() - 2])
        }
        Value::String(s) if s.contains("{{user_code}}") => {
            json!(s.replace("{{user_code}}", USER_CODE))
        }
        other => other.clone(),
    }
}

/// The recorded answer of `name`, as the server sent it.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn recorded_body(name: &str) -> Value {
    fill(&exchange(name)["response"])
}

/// The recorded answer of `name`: its status and body.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn recorded(name: &str) -> ResponseTemplate {
    let e = exchange(name);
    let status = u16::try_from(e["status"].as_u64().unwrap()).unwrap();
    ResponseTemplate::new(status).set_body_json(recorded_body(name))
}

/// The request the CLI must send for `name`, as the server was sent it.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn recorded_request(name: &str) -> Value {
    fill(&exchange(name)["request"])
}

/// A mock of the exchange `name`: its method and path, matching only the
/// recorded request body, answering the recorded answer.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn mock_recorded(name: &str) -> wiremock::MockBuilder {
    let e = exchange(name);
    let mut m =
        Mock::given(method(e["method"].as_str().unwrap())).and(path(e["path"].as_str().unwrap()));
    if !e["request"].is_null() {
        m = m.and(body_json(recorded_request(name)));
    }
    m
}

/// A Community control plane of this CLI's version, a signed-in session, a
/// gateway URL on `/`, and logout.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn control_plane(edition: &str) -> Server {
    let root = ok(json!({"gateway_base_url": "http://127.0.0.1:9/"}));
    control_plane_with(edition, root)
}

/// [`control_plane`] whose `/` answers `root`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn control_plane_with(edition: &str, root: ResponseTemplate) -> Server {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info(edition))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ok(version_doc(
                MINE,
                edition,
                brutor_api::control_plane::DOCUMENT_SHA256,
            ))),
    );
    s.mount(mock_recorded("session_cli").respond_with(recorded("session_cli")));
    s.mount(Mock::given(method("GET")).and(path("/v1/admin/users/me")).respond_with(ok(json!({
        "admin_type": "tenant", "created_at": "2026-11-01T00:00:00Z", "email": "ada@example.com",
        "id": "adm-1", "installation_has_system_admin": false, "is_active": true,
        "is_installation_operator": true, "permissions": ["audit:read"], "username": "ada"
    }))));
    s.mount(Mock::given(method("GET")).and(path("/")).respond_with(root));
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/logout"))
            .respond_with(ok(json!({"message": "Successfully logged out"}))),
    );
    s
}

/// A profile `local` on `server`, signed in with `TOKEN`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn signed_in(server: &Server, extra: &str) -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{}\"\n{extra}",
        server.uri()
    ));
    host.keychain()
        .put(CredentialKind::Admin, &account(server), TOKEN);
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn account(server: &Server) -> String {
    format!("local@{}", server.uri())
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn bearer(r: &wiremock::Request) -> Option<String> {
    r.headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn body(r: &wiremock::Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

// ------------------------------------------------------------------ never printed

#[test]
fn a_token_from_stdin_is_stored_and_never_printed_even_with_verbose() {
    let s = control_plane("community");
    let host = TestHost::new().with_stdin(&[TOKEN]);
    let r = run(
        &host,
        &[
            "--profile",
            "local",
            "--verbose",
            "--json",
            "login",
            &s.uri(),
            "--with-token",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    let doc = r.json();
    assert_eq!(doc["kind"], "Login");
    assert_eq!(doc["method"], "token");
    assert_eq!(doc["storage"], "keychain");
    assert_eq!(doc["gateway"], "http://127.0.0.1:9");
    assert!(r.err.contains("> GET"), "the request log: {}", r.err);
    assert!(r.err.contains("Authorization: [redacted]"), "{}", r.err);
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &account(&s))
            .as_deref(),
        Some(TOKEN)
    );
    // The profiles file has the URLs, never the credential.
    let cfg = host.config_text();
    assert!(
        cfg.contains("control_plane") && cfg.contains("gateway"),
        "{cfg}"
    );
    assert!(!cfg.contains(TOKEN), "{cfg}");
    // It travelled in the header only.
    let req = &s.requests_to("/v1/admin/session")[0];
    assert_eq!(bearer(req), Some(format!("Bearer {TOKEN}")));
    assert!(!req.url.as_str().contains(TOKEN));
}

/// Where every tenant has an address of its own, the console is at `/`, and
/// the address says where the gateway is.
#[test]
fn the_gateway_of_a_tenants_own_address_comes_from_the_address() {
    let page = || ResponseTemplate::new(200).set_body_raw("<!doctype html>", "text/html");
    let sign_in = |s: &Server| {
        let host = TestHost::new().with_stdin(&[TOKEN]);
        let args = ["--json", "login", &s.uri(), "--with-token"];
        let r = run(&host, &args);
        assert_eq!(r.code, 0, "{}", r.err);
        r.json()["gateway"].clone()
    };
    let s = control_plane_with("enterprise", page());
    let own = "https://acme.gw.cloud.example";
    s.mount(
        Mock::given(method("GET"))
            .and(path("/.well-known/brutor-address"))
            .respond_with(ok(json!({"status": "ready", "gateway": own}))),
    );
    assert_eq!(sign_in(&s), own);
    // Asked as anybody would: the address is no secret, the session is.
    let asked = s.requests_to("/.well-known/brutor-address");
    assert_eq!((asked.len(), bearer(&asked[0])), (1, None));
    // A server that says neither leaves the profile without one.
    assert_eq!(
        sign_in(&control_plane_with("enterprise", page())),
        Value::Null
    );
    // One that says it at `/` is not asked for more.
    let s = control_plane("community");
    assert_eq!(sign_in(&s), "http://127.0.0.1:9");
    assert!(s.requests_to("/.well-known/brutor-address").is_empty());
}

#[test]
fn an_error_document_never_shows_the_token() {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info("community"))),
    );
    // A server that echoes the credential in its refusal.
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/session"))
            .respond_with(ResponseTemplate::new(401).set_body_json(
                json!({"detail": format!("the token {TOKEN} is not valid"), "token": TOKEN}),
            )),
    );
    for format in ["--json", "--output=yaml", "--output=table"] {
        let host = TestHost::new().with_stdin(&[TOKEN]);
        let r = run(
            &host,
            &["--verbose", format, "login", &s.uri(), "--with-token"],
        );
        assert_eq!(r.code, 3, "{format}: {}", r.err);
        assert!(r.out.is_empty());
        r.assert_hides(TOKEN);
        assert!(host.keychain().is_empty(), "nothing stored after a refusal");
    }
}

#[test]
fn whoami_logs_its_requests_redacted_and_says_who() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    let r = run(&host, &["--verbose", "--json", "whoami"]);
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    let doc = r.json();
    assert_eq!(doc["kind"], "Whoami");
    assert_eq!(doc["principal"], "ada");
    assert_eq!(doc["session_kind"], "cli");
    assert_eq!(doc["edition"], "community");
    assert_eq!(doc["credential_source"], "keychain");
    assert_eq!(doc["profile"], "local");
}

// ------------------------------------------------------------------ the client label

#[test]
fn the_client_label_names_the_cli_and_the_coding_agent() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    let host = TestHost {
        env: host.env.clone().with("CLAUDECODE", "1"),
        ..host
    };
    assert_eq!(run(&host, &["whoami"]).code, 0);
    let req = &s.requests_to("/v1/admin/session")[0];
    let label = req
        .headers
        .get("x-brutor-client")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(label.starts_with(&format!("brutor/{MINE} (")), "{label}");
    assert!(label.ends_with("; agent=claude-code)"), "{label}");
    assert!(brutor_cli::client_id::is_client_label(&label), "{label}");
    assert_eq!(
        req.headers.get("user-agent").unwrap().to_str().unwrap(),
        label
    );
}

// ------------------------------------------------------------------ helpers

#[test]
fn the_helpers_print_to_a_pipe_and_refuse_a_terminal() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    host.keychain()
        .put(CredentialKind::Runtime, &account(&s), RUNTIME_KEY);
    let r = run(&host, &["--verbose", "auth", "admin-token"]);
    assert_eq!(
        (r.code, r.out.as_str()),
        (0, format!("{TOKEN}\n").as_str()),
        "{}",
        r.err
    );
    assert!(
        !r.err.contains(TOKEN),
        "the log records the hand-over, not the value: {}",
        r.err
    );
    assert!(r.err.contains("credential helper"), "{}", r.err);
    let r = run(&host, &["auth", "runtime-key"]);
    assert_eq!(r.out, format!("{RUNTIME_KEY}\n"));

    let tty = TestHost {
        terminals: brutor_cli::interaction::Terminals {
            stdout: true,
            ..host.terminals
        },
        ..host
    };
    for sub in ["admin-token", "runtime-key"] {
        let r = run(&tty, &["auth", sub]);
        assert_eq!(r.code, 2, "{sub}: {}", r.err);
        assert!(r.out.is_empty());
        r.assert_hides(TOKEN);
        r.assert_hides(RUNTIME_KEY);
    }
}

#[test]
fn a_helper_has_no_document_form_and_says_when_there_is_nothing() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "auth", "admin-token"]);
    assert_eq!(r.code, 2);
    r.assert_hides(TOKEN);
    let r = run(&host, &["--json", "auth", "runtime-key"]);
    assert_eq!(r.code, 2);
    let r = run(&host, &["auth", "runtime-key"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert!(r.out.is_empty());
}

// ------------------------------------------------------------------ read-only

#[test]
fn a_read_only_profile_refuses_a_token_it_cannot_hold_to_read_only() {
    let s = control_plane("community");
    let host = TestHost::new().with_stdin(&[TOKEN]);
    host.write_config(&format!(
        "[profiles.agent]\ncontrol_plane = \"{}\"\nread_only = true\n",
        s.uri()
    ));
    let r = run(
        &host,
        &["--profile", "agent", "--json", "login", "--with-token"],
    );
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(host.keychain().is_empty());
    assert!(s.requests_to("/v1/admin/session").is_empty());
    // --read-only on a new profile, the same.
    let host = TestHost::new().with_stdin(&[TOKEN]);
    let r = run(&host, &["login", &s.uri(), "--with-token", "--read-only"]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(host.keychain().is_empty());
}

#[test]
fn brutor_token_is_refused_by_a_read_only_profile() {
    let s = control_plane("community");
    let host =
        signed_in(&s, "read_only = true\n").with_env("BRUTOR_TOKEN", "opaque-Env-Token-123456789");
    for args in [&["auth", "admin-token"][..], &["whoami"][..]] {
        let r = run(&host, args);
        assert_eq!(r.code, 4, "{args:?}: {}", r.err);
        assert!(r.out.is_empty());
    }
    // Without the variable, the profile's own read-only session.
    let host = signed_in(&s, "read_only = true\n");
    assert_eq!(
        run(&host, &["auth", "admin-token"]).out,
        format!("{TOKEN}\n")
    );
}

/// A control plane whose password sign-in answers `answer` to any request.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn password_server(answer: Value) -> Server {
    let s = control_plane("community");
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/tenant/login"))
            .respond_with(ok(answer)),
    );
    s
}

/// The recorded CLI session of a password sign-in, with `kind` and `scope`
/// (a server that misbehaves: another kind, a scope it should not grant).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn issued(kind: &str, scope: Value) -> Value {
    let mut answer = recorded_body("password_cli");
    answer["session_kind"] = json!(kind);
    answer["scope"] = scope;
    answer
}

#[test]
fn the_password_sign_in_sends_the_recorded_request_and_reads_the_recorded_answer() {
    let s = control_plane("community");
    s.mount(mock_recorded("password_cli").respond_with(recorded("password_cli")));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            USERNAME,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    r.assert_hides(PASSWORD);
    let doc = r.json();
    assert_eq!(doc["method"], "password");
    assert_eq!(doc["principal"], USERNAME);
    assert_eq!(doc["session_kind"], "cli");
    assert_eq!(doc["scope"], Value::Null);
    assert_eq!(doc["expires_at"], "2026-12-26T00:00:00+00:00");
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("default@{}", s.uri()))
            .as_deref(),
        Some(TOKEN)
    );
}

#[test]
fn a_read_only_sign_in_sends_the_recorded_request_and_keeps_the_servers_scope() {
    let s = control_plane("community");
    s.mount(
        mock_recorded("password_cli_read_only").respond_with(recorded("password_cli_read_only")),
    );
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            USERNAME,
            "--read-only",
            "--scope",
            "admin:audit:read",
            "--scope",
            "agent_identity:read",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        r.json()["scope"],
        recorded_body("password_cli_read_only")["scope"]
    );
    assert!(host.config_text().contains("read_only = true"));
}

#[test]
fn an_enrolment_owed_is_refused_with_what_to_do() {
    let s = control_plane("community");
    s.mount(
        mock_recorded("password_cli_enrollment_required")
            .respond_with(recorded("password_cli_enrollment_required")),
    );
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            USERNAME,
        ],
    );
    assert_eq!(r.code, 4, "{}", r.err);
    r.assert_hides(TEMP_TOKEN);
    assert!(host.keychain().is_empty());
}

#[test]
fn a_read_only_sign_in_answered_with_an_unnarrowed_session_is_ended_and_not_stored() {
    let s = password_server(issued("cli", Value::Null));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            "ada",
            "--read-only",
        ],
    );
    assert_eq!(r.code, 1, "{}", r.err);
    r.assert_hides(TOKEN);
    r.assert_hides(PASSWORD);
    assert!(host.keychain().is_empty());
    let sent = body(&s.requests_to("/v1/admin/users/tenant/login")[0]);
    assert_eq!(sent["client_kind"], "cli");
    assert_eq!(sent["read_only"], true);
    assert_eq!(sent["host_label"], "test-host");
    // The session it was given was ended.
    let ended = s.requests_to("/v1/admin/users/logout");
    assert_eq!(ended.len(), 1);
    assert_eq!(bearer(&ended[0]), Some(format!("Bearer {TOKEN}")));
}

#[test]
fn a_session_of_another_kind_is_ended_and_not_stored() {
    let s = password_server(issued("console", Value::Null));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &["login", &s.uri(), "--password-stdin", "--username", "ada"],
    );
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(host.keychain().is_empty());
    assert_eq!(s.requests_to("/v1/admin/users/logout").len(), 1);
}

#[test]
fn a_read_only_sign_in_is_stored_and_the_profile_becomes_read_only() {
    let s = password_server(issued("cli", json!(["audit:read"])));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--profile",
            "agent",
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            "ada",
            "--read-only",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    r.assert_hides(PASSWORD);
    assert_eq!(r.json()["scope"], json!(["audit:read"]));
    assert!(
        host.config_text().contains("read_only = true"),
        "{}",
        host.config_text()
    );
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("agent@{}", s.uri()))
            .as_deref(),
        Some(TOKEN)
    );
}

#[test]
fn a_scope_wider_than_asked_is_refused() {
    let s = password_server(issued("cli", json!(["audit:read", "ai_system:write"])));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            "ada",
            "--scope",
            "audit:read",
        ],
    );
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(host.keychain().is_empty());
    assert_eq!(
        body(&s.requests_to("/v1/admin/users/tenant/login")[0])["scope"],
        json!(["audit:read"])
    );
}

#[test]
fn making_a_read_only_profile_writable_takes_a_person_at_the_terminal() {
    let s = control_plane("community");
    let host = signed_in(&s, "read_only = true\n");
    let r = run(&host, &["profile", "set", "read_only", "false"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(host.config_text().contains("read_only = true"));
    // A person types the profile's name.
    let host = TestHost {
        terminals: TestHost::new().interactive().terminals,
        ..host
    };
    host.answers.lock().unwrap().push_back("local".into());
    let r = run(&host, &["profile", "set", "read_only", "false"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        !host.config_text().contains("read_only"),
        "{}",
        host.config_text()
    );
}

// ------------------------------------------------------------------ two factors

#[test]
fn the_password_sign_in_with_a_second_factor_from_stdin() {
    let s = control_plane("community");
    s.mount(
        mock_recorded("password_cli_2fa_challenge")
            .respond_with(recorded("password_cli_2fa_challenge")),
    );
    s.mount(mock_recorded("login_2fa_cli").respond_with(recorded("login_2fa_cli")));
    let host = TestHost::new().with_stdin(&[PASSWORD, "123456"]);
    let r = run(
        &host,
        &[
            "--verbose",
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            USERNAME,
            "--otp-stdin",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(PASSWORD);
    r.assert_hides(TOKEN);
    r.assert_hides(TEMP_TOKEN);
    assert_eq!(r.json()["session_kind"], "cli");
    assert_eq!(r.json()["principal"], USERNAME);
    // Without --otp-stdin and without a terminal: exit 2, naming the flag.
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            USERNAME,
        ],
    );
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "input_required");
}

#[test]
fn a_secret_is_never_read_from_a_terminal_on_stdin() {
    let s = control_plane("community");
    let host = TestHost::new().interactive().with_stdin(&[TOKEN]);
    let r = run(&host, &["login", &s.uri(), "--with-token"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(host.keychain().is_empty());
}

// ------------------------------------------------------------------ the keychain

#[test]
fn no_keychain_is_a_refusal_before_any_sign_in() {
    let s = control_plane("community");
    let host = TestHost {
        keychain: None,
        ..TestHost::new().with_stdin(&[TOKEN])
    };
    let r = run(&host, &["--json", "login", &s.uri(), "--with-token"]);
    assert_eq!(r.code, 2, "{}", r.err);
    let e = &r.error()["error"];
    assert_eq!(e["code"], "keychain_unavailable");
    let msg = e["message"].as_str().unwrap();
    assert!(
        msg.contains("BRUTOR_TOKEN") && msg.contains("--insecure-file-storage"),
        "{msg}"
    );
    assert!(
        s.requests_to("/v1/admin/session").is_empty(),
        "no sign-in was started"
    );
}

#[test]
fn the_insecure_file_is_asked_for_kept_private_and_warned_on_every_use() {
    let s = control_plane("community");
    let host = TestHost {
        keychain: None,
        ..TestHost::new().with_stdin(&[TOKEN])
    };
    let r = run(
        &host,
        &["login", &s.uri(), "--with-token", "--insecure-file-storage"],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    let file = host.config.path().join("brutor").join("credentials");
    assert!(file.is_file(), "{}", file.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(
        host.config_text().contains("credential_storage = \"file\""),
        "{}",
        host.config_text()
    );
    for _ in 0..2 {
        let r = run(&host, &["whoami"]);
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(
            r.err.contains("warning") && r.err.contains("--insecure-file-storage"),
            "{}",
            r.err
        );
        // Once per run, however many calls the command makes with it.
        assert_eq!(
            r.err
                .matches("a file on disk rather than the OS keychain")
                .count(),
            1,
            "{}",
            r.err
        );
        r.assert_hides(TOKEN);
    }
}

// ------------------------------------------------------------------ the device flow

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn device_server() -> Server {
    let s = control_plane("community");
    s.mount(mock_recorded("device_start").respond_with(recorded("device_start")));
    s
}

/// A device server whose token endpoint answers the recorded `answers` in turn, then the last.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn device_server_answering(answers: &[&str]) -> Server {
    let s = device_server();
    for (i, name) in answers.iter().enumerate() {
        let m = mock_recorded(name).respond_with(recorded(name));
        let m = if i + 1 < answers.len() {
            m.up_to_n_times(1)
        } else {
            m
        };
        s.mount(m.with_priority(u8::try_from(i + 1).unwrap()));
    }
    s
}

#[test]
fn the_device_flow_polls_until_approved() {
    let s = device_server_answering(&[
        "device_token_pending",
        "device_token_slow_down",
        "device_token_issued",
    ]);
    let host = TestHost::new().interactive();
    let r = run(&host, &["--verbose", "--json", "login", &s.uri()]);
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    r.assert_hides(DEVICE_CODE);
    let start = recorded_body("device_start");
    let uri = start["verification_uri"].as_str().unwrap();
    assert!(
        r.err.contains(USER_CODE) && r.err.contains(uri),
        "{}",
        r.err
    );
    assert_eq!(
        *host.opened.lock().unwrap(),
        [start["verification_uri_complete"].as_str().unwrap()]
    );
    let doc = r.json();
    assert_eq!(doc["method"], "device");
    assert_eq!(doc["principal"], USERNAME);
    assert_eq!(doc["session_kind"], "cli");
    assert_eq!(s.requests_to("/v1/admin/auth/device").len(), 1);
    assert_eq!(s.requests_to("/v1/admin/auth/device/token").len(), 3);
    // The interval: the start's, again while pending, then slow_down's longer one.
    let pending = recorded_body("device_token_pending")["detail"]["interval"]
        .as_u64()
        .unwrap();
    let slower = recorded_body("device_token_slow_down")["detail"]["interval"]
        .as_u64()
        .unwrap();
    assert!(slower > pending);
    assert_eq!(
        *host.slept.lock().unwrap(),
        [
            std::time::Duration::from_secs(start["interval"].as_u64().unwrap()),
            std::time::Duration::from_secs(pending),
            std::time::Duration::from_secs(slower),
        ]
    );
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Admin, &format!("default@{}", s.uri()))
            .as_deref(),
        Some(TOKEN)
    );
}

#[test]
fn the_device_flow_needs_a_person_and_says_what_to_pass_instead() {
    let s = device_server();
    let host = TestHost::new();
    let r = run(&host, &["--json", "login", &s.uri()]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "input_required");
    assert!(s.requests_to("/v1/admin/auth/device").is_empty());
}

#[test]
fn a_denied_device_sign_in_exits_4_and_stores_nothing() {
    let s = device_server_answering(&["device_token_denied"]);
    let host = TestHost::new().interactive();
    let r = run(&host, &["--json", "login", &s.uri(), "--no-browser"]);
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "access_denied");
    assert!(host.opened.lock().unwrap().is_empty());
    assert!(host.keychain().is_empty());
}

#[test]
fn an_expired_device_sign_in_exits_3_and_a_used_code_is_refused() {
    for (answer, exit, code) in [
        ("device_token_expired", 3, "expired_token"),
        ("device_token_used", 7, "invalid_grant"),
    ] {
        let s = device_server_answering(&[answer]);
        let host = TestHost::new().interactive();
        let r = run(&host, &["--json", "login", &s.uri(), "--no-browser"]);
        assert_eq!(r.code, exit, "{answer}: {}", r.err);
        assert_eq!(r.error()["error"]["code"], code);
        r.assert_hides(DEVICE_CODE);
        assert!(host.keychain().is_empty());
    }
}

#[test]
fn a_new_sign_in_ends_the_previous_session() {
    let s = password_server(issued("cli", Value::Null));
    let host = signed_in(&s, "");
    host.keychain()
        .put(CredentialKind::Admin, &account(&s), OLD_TOKEN);
    let host = host.with_stdin(&[PASSWORD]);
    let r = run(&host, &["login", "--password-stdin", "--username", "ada"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let ended = s.requests_to("/v1/admin/users/logout");
    assert_eq!(ended.len(), 1);
    assert_eq!(bearer(&ended[0]), Some(format!("Bearer {OLD_TOKEN}")));
}

// ------------------------------------------------------------------ logout

#[test]
fn logout_ends_the_session_on_the_server_and_removes_the_credential() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    host.keychain()
        .put(CredentialKind::Runtime, &account(&s), RUNTIME_KEY);
    let r = run(&host, &["--json", "logout"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["revoked"], true);
    assert_eq!(doc["removed"], json!(["admin"]));
    assert_eq!(
        bearer(&s.requests_to("/v1/admin/users/logout")[0]),
        Some(format!("Bearer {TOKEN}"))
    );
    assert!(
        host.keychain()
            .get(CredentialKind::Admin, &account(&s))
            .is_none()
    );
    assert!(
        host.keychain()
            .get(CredentialKind::Runtime, &account(&s))
            .is_some()
    );
    assert_eq!(run(&host, &["logout", "--runtime"]).code, 0);
    assert!(host.keychain().is_empty());
    // Signed out: a command says to sign in, exit 3.
    let r = run(&host, &["--json", "whoami"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "no_credential");
}

#[test]
fn logout_removes_the_credential_even_when_the_server_cannot_be_told() {
    let s = Server::start();
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/logout"))
            .respond_with(ResponseTemplate::new(500)),
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "logout"]);
    assert_eq!(r.code, 11, "{}", r.err);
    assert!(host.keychain().is_empty());
    assert!(r.err.contains("may still be valid"), "{}", r.err);
}

// ------------------------------------------------------------------ versions and editions

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn server_of(version: &str, edition: &str, sha: &str) -> Server {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info(edition))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ok(version_doc(version, edition, sha))),
    );
    s.mount(mock_recorded("session_cli").respond_with(recorded("session_cli")));
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/me"))
            .respond_with(ResponseTemplate::new(403)),
    );
    s
}

#[test]
fn version_compares_the_servers_and_strict_version_fails_on_a_difference() {
    let s = server_of(
        MINE,
        "community",
        brutor_api::control_plane::DOCUMENT_SHA256,
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "version"]);
    assert_eq!(r.code, 0, "{}", r.err);
    // The Community build says which it is.
    assert_eq!(r.json()["cli"]["build"], "community");
    let cp = &r.json()["control_plane"];
    assert_eq!(
        (cp["compatible"].clone(), cp["api_matches"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(run(&host, &["--strict-version", "version"]).code, 0);

    let s = server_of(
        "0.1.0",
        "community",
        brutor_api::control_plane::DOCUMENT_SHA256,
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "version"]);
    assert_eq!(r.json()["control_plane"]["compatible"], false);
    let r = run(&host, &["--strict-version", "--json", "version"]);
    assert_eq!(r.code, 12, "{}", r.err);
    assert!(r.out.is_empty());
    // Every command: a warning; with --strict-version, exit 12.
    let r = run(&host, &["whoami"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.err.contains("only the same major.minor"), "{}", r.err);
    assert_eq!(run(&host, &["--strict-version", "whoami"]).code, 12);

    let s = server_of(MINE, "community", &"0".repeat(64));
    let host = signed_in(&s, "");
    let r = run(&host, &["whoami"]);
    assert!(r.err.contains("API differs"), "{}", r.err);
    assert_eq!(run(&host, &["--strict-version", "whoami"]).code, 12);
}

#[test]
fn the_community_build_against_an_enterprise_server_says_so_once_a_day() {
    let s = server_of(MINE, "enterprise", &"e".repeat(64));
    let host = signed_in(&s, "");
    let first = run(&host, &["whoami"]);
    assert_eq!(first.code, 0, "{}", first.err);
    assert!(first.err.contains("Enterprise build"), "{}", first.err);
    assert!(!first.err.contains("API differs"), "{}", first.err);
    let second = run(&host, &["whoami"]);
    assert!(!second.err.contains("Enterprise build"), "{}", second.err);
    assert!(
        !run(&host, &["--quiet", "whoami"])
            .err
            .contains("Enterprise")
    );
}

#[test]
fn a_credential_that_may_not_read_the_version_still_runs_its_commands() {
    // Found live with the docs' GitHub Actions recipe: a service account
    // with the permissions the release gate needs (and not
    // gateway:status:read) was refused every command at the version check
    // (exit 4 from GET /version). The commands run, with a warning that the
    // versions were not compared; --strict-version keeps the refusal.
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(auth_info("community"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ResponseTemplate::new(403).set_body_json(
                json!({"detail": {"code": "permission_denied", "message": "Permission required: gateway:status:read"}}),
            )),
    );
    s.mount(mock_recorded("session_cli").respond_with(recorded("session_cli")));
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/me"))
            .respond_with(ResponseTemplate::new(403)),
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "whoami"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.err.contains("versions were not compared"), "{}", r.err);
    assert!(r.err.contains("gateway:status:read"), "{}", r.err);
    let strict = run(&host, &["--json", "--strict-version", "whoami"]);
    assert_eq!(strict.code, 4, "{}", strict.err);
}

#[test]
fn a_quiet_run_does_not_use_up_the_days_enterprise_notice() {
    // Found live: a first command of the day with --quiet marked the notice
    // as given, so the person never saw it that day.
    let s = server_of(MINE, "enterprise", &"e".repeat(64));
    let host = signed_in(&s, "");
    let quiet = run(&host, &["--quiet", "whoami"]);
    assert_eq!(quiet.code, 0, "{}", quiet.err);
    assert!(!quiet.err.contains("Enterprise build"), "{}", quiet.err);
    let next = run(&host, &["whoami"]);
    assert!(next.err.contains("Enterprise build"), "{}", next.err);
    assert!(!run(&host, &["whoami"]).err.contains("Enterprise build"));
}

#[test]
fn a_tenant_is_refused_by_a_community_server() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    let r = run(&host, &["--tenant", "acme", "--json", "whoami"]);
    assert_eq!(r.code, 2, "{}", r.err);
    let host = host.with_env("BRUTOR_TENANT", "acme");
    assert_eq!(run(&host, &["whoami"]).code, 2);
}

#[test]
fn an_operation_the_server_lacks_exits_12_not_5() {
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
            .and(path("/v1/admin/session"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"detail": "Not Found"}))),
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "whoami"]);
    assert_eq!(r.code, 12, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "not_available");
}

// ------------------------------------------------------------------ the edition gate

struct Ent;

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn portal_cmd() -> clap::Command {
    clap::Command::new("portal").subcommand(clap::Command::new("list"))
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn portal_run(_: &clap::ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    writeln!(ctx.out, "portal ran")?;
    Ok(())
}

impl Extension for Ent {
    fn name(&self) -> &'static str {
        "enterprise"
    }
    fn register(&self, r: &mut CommandRegistry) -> Result<(), RegistryError> {
        r.register(
            CommandGroup::gated("portal", "The Portal", "portal", portal_cmd, portal_run)
                .with_outputs(&[CommandOutput {
                    path: "list",
                    kind: "Error",
                    exit_codes: &[],
                }]),
        )
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn run_ent(host: &TestHost, args: &[&str]) -> Ran {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut argv = vec!["brutor"];
    argv.extend_from_slice(args);
    let code = brutor_cli::run_host(argv, &[&Ent], None, host, &mut out, &mut err);
    Ran {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

// ------------------------------------------------------------------ step-up on decisions

/// A decision command, as `brutor approvals approve` makes one: through
/// `brutor_cli::step_up::decide`.
struct Decide;

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn decide_cmd() -> clap::Command {
    clap::Command::new("decide")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn decide_run(_: &clap::ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    let body = brutor_api::control_plane::types::ToolApprovalResolveRequest {
        note: Some("checked".into()),
    };
    let done = brutor_cli::step_up::decide(ctx, |c| {
        let body = body.clone();
        async move {
            c.post_approvals_approval_id_approve("a-1", Some(&body))
                .await
        }
    })?;
    writeln!(ctx.out, "{}", done.status)?;
    Ok(())
}

impl Extension for Decide {
    fn name(&self) -> &'static str {
        "decide"
    }
    fn register(&self, r: &mut CommandRegistry) -> Result<(), RegistryError> {
        // An extension's group names an edition feature: the Enterprise
        // server of these tests offers `portal`.
        r.register(
            CommandGroup::gated("decide", "A decision", "portal", decide_cmd, decide_run)
                .with_outputs(&[CommandOutput {
                    path: "",
                    kind: "Error",
                    exit_codes: &[],
                }]),
        )
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn run_decide(host: &TestHost, args: &[&str]) -> Ran {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut argv = vec!["brutor"];
    argv.extend_from_slice(args);
    let code = brutor_cli::run_host(argv, &[&Decide], None, host, &mut out, &mut err);
    Ran {
        code,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

/// A control plane whose decision asks for a step-up, then refuses a code
/// other than `good`, then decides.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn step_up_server(good: &str) -> Server {
    let s = control_plane("enterprise");
    let name = "decision_step_up_required";
    s.mount(
        mock_recorded(name)
            .and(|r: &wiremock::Request| !r.headers.contains_key("x-brutor-step-up"))
            .respond_with(recorded(name)),
    );
    let want = format!("totp={good}");
    s.mount(
        mock_recorded("decision_with_step_up")
            .and(move |r: &wiremock::Request| {
                r.headers
                    .get("x-brutor-step-up")
                    .and_then(|v| v.to_str().ok())
                    == Some(want.as_str())
            })
            .respond_with(recorded("decision_with_step_up")),
    );
    s.mount(
        mock_recorded("decision_step_up_failed")
            .respond_with(recorded("decision_step_up_failed"))
            .with_priority(10),
    );
    s
}

#[test]
fn a_decision_asks_the_person_at_the_terminal_for_a_fresh_code_and_sends_it_once() {
    let s = step_up_server("654321");
    let host = TestHost {
        terminals: TestHost::new().interactive().terminals,
        ..signed_in(&s, "")
    };
    host.answers.lock().unwrap().push_back("654321".into());
    let r = run_decide(&host, &["--verbose", "decide"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        r.out.trim(),
        recorded_body("decision_with_step_up")["status"]
            .as_str()
            .unwrap()
    );
    r.assert_hides("654321");
    let calls = s.requests_to("/v1/admin/approvals/a-1/approve");
    assert_eq!(calls.len(), 2);
    assert!(!calls[0].headers.contains_key("x-brutor-step-up"));
    assert_eq!(calls[1].headers["x-brutor-step-up"], "totp=654321");
    assert_eq!(body(&calls[1]), recorded_request("decision_with_step_up"));
}

#[test]
fn a_wrong_code_exits_3_and_is_not_sent_again() {
    let s = step_up_server("654321");
    let host = TestHost {
        terminals: TestHost::new().interactive().terminals,
        ..signed_in(&s, "")
    };
    host.answers.lock().unwrap().push_back("111111".into());
    let r = run_decide(&host, &["--json", "decide"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "step_up_failed");
    assert_eq!(s.requests_to("/v1/admin/approvals/a-1/approve").len(), 2);
}

#[test]
fn a_decision_without_a_person_at_the_terminal_is_refused_and_never_read_from_stdin() {
    let s = step_up_server("654321");
    // A coding agent: no terminal, the code on standard input.
    let host = signed_in(&s, "").with_stdin(&["654321"]);
    let r = run_decide(&host, &["--json", "decide"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "input_required");
    assert_eq!(s.requests_to("/v1/admin/approvals/a-1/approve").len(), 1);
    // A person at the terminal who types something that is not a code.
    let host = TestHost {
        terminals: TestHost::new().interactive().terminals,
        ..signed_in(&s, "")
    };
    host.answers
        .lock()
        .unwrap()
        .push_back("ABCD-EFGH-JKLM".into());
    let r = run_decide(&host, &["--json", "decide"]);
    assert_eq!(r.code, 2, "{}", r.err);
}

#[test]
fn the_step_up_refusal_names_its_header_and_method_and_exits_3() {
    let e = exchange("decision_step_up_required");
    assert_eq!(e["status"], 428);
    assert_eq!(e["response"]["detail"]["header"], "X-Brutor-Step-Up");
    assert_eq!(e["response"]["detail"]["methods"], json!(["totp"]));
    assert_eq!(
        e["response"]["detail"]["header"],
        brutor_cli::http::STEP_UP_HEADER
    );
    let err = brutor_cli::error::CliError::from_response(brutor_cli::error::HttpRefusal {
        status: 428,
        body: serde_json::to_string(&e["response"]).unwrap().as_bytes(),
        request_id: None,
        operation: None,
    });
    assert_eq!(err.code, brutor_cli::step_up::STEP_UP_REQUIRED);
    assert_eq!(err.exit, brutor_cli::exit::Exit::NotAuthenticated);
}

#[test]
fn whoami_says_what_the_server_says_of_the_session() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "whoami"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    let session = recorded_body("session_cli");
    assert_eq!(doc["session_kind"], session["session_kind"]);
    assert_eq!(doc["channel"], session["channel"]);
    assert_eq!(
        doc["step_up_for_decisions"],
        session["step_up_for_decisions"]
    );
    assert_eq!(doc["idle_expires_at"], session["idle_expires_at"]);
    assert_eq!(doc["expires_at"], session["expires_at"]);
    assert_eq!(doc["tenant"], session["tenant_id"]);
}

#[test]
fn a_group_the_server_does_not_offer_is_hidden_and_exits_12() {
    let community = control_plane("community");
    let host = signed_in(&community, "");
    let r = run_ent(&host, &["--json", "portal", "list"]);
    assert_eq!(r.code, 12, "{}", r.err);
    assert_eq!(
        r.error()["error"]["details"]["availability"],
        "not_in_edition"
    );
    let help = run_ent(&host, &["--help"]);
    assert!(!help.out.contains("portal"), "{}", help.out);

    let enterprise = control_plane("enterprise");
    let host = signed_in(&enterprise, "");
    let r = run_ent(&host, &["portal", "list"]);
    assert_eq!((r.code, r.out.as_str()), (0, "portal ran\n"), "{}", r.err);
    let help = run_ent(&host, &["--help"]);
    assert!(help.out.contains("portal"), "{}", help.out);
    // A Community group never asks the server.
    let before = enterprise.requests().len();
    assert_eq!(run_ent(&host, &["profile", "list"]).code, 0);
    assert_eq!(enterprise.requests().len(), before);
}

// ------------------------------------------------------------------ retries

#[test]
fn a_read_is_retried_on_503_and_a_write_never_is() {
    let s = control_plane("community");
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/users/me"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .with_priority(1),
    );
    let host = signed_in(&s, "");
    let r = run(&host, &["--verbose", "whoami"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(s.requests_to("/v1/admin/users/me").len(), 3);
    assert!(r.err.contains("retrying GET"), "{}", r.err);

    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/tenant/login"))
            .respond_with(ResponseTemplate::new(503)),
    );
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &["login", &s.uri(), "--password-stdin", "--username", "ada"],
    );
    assert_eq!(r.code, 11, "{}", r.err);
    assert_eq!(s.requests_to("/v1/admin/users/tenant/login").len(), 1);
}

#[test]
fn a_server_that_cannot_be_reached_is_exit_11() {
    let host = TestHost::new();
    host.write_config("current = \"x\"\n[profiles.x]\ncontrol_plane = \"http://127.0.0.1:9\"\n");
    host.keychain()
        .put(CredentialKind::Admin, "x@http://127.0.0.1:9", TOKEN);
    // Nothing listens on port 9: every attempt is refused. A refusal is
    // immediate on Linux and macOS but takes Windows about two seconds (it
    // retries the connection), so the budget is well above it: the refusal,
    // not the budget, must decide the code.
    let r = run(&host, &["--timeout", "30s", "--json", "whoami"]);
    assert_eq!(r.code, 11, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "network");
    r.assert_hides(TOKEN);
}

// ------------------------------------------------------------------ profiles

#[test]
fn profiles_set_show_use_and_delete() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    host.keychain()
        .put(CredentialKind::Runtime, &account(&s), RUNTIME_KEY);
    assert_eq!(
        run(
            &host,
            &["profile", "set", "services.agents", "http://localhost:8300"]
        )
        .code,
        0
    );
    assert_eq!(
        run(&host, &["profile", "set", "services.Bad", "http://x"]).code,
        2
    );
    assert_eq!(run(&host, &["profile", "set", "token", "x"]).code, 2);
    let r = run(&host, &["--json", "profile", "show"]);
    assert_eq!(r.code, 0, "{}", r.err);
    r.assert_hides(TOKEN);
    r.assert_hides(RUNTIME_KEY);
    let doc = r.json();
    assert_eq!(doc["kind"], "Profile");
    assert_eq!(
        doc["kept_in"],
        json!({"admin": "keychain", "runtime": "keychain"})
    );
    assert_eq!(
        doc["services"]["agents"]["variable"],
        "BRUTOR_SERVICE_AGENTS_URL"
    );
    assert_eq!(
        run(
            &host,
            &[
                "--profile",
                "ci",
                "profile",
                "set",
                "control_plane",
                "https://cp.example"
            ]
        )
        .code,
        0
    );
    let r = run(&host, &["--json", "profile", "list"]);
    let list = r.json();
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["ci", "local"]);
    assert_eq!(run(&host, &["profile", "use", "ci"]).code, 0);
    assert_eq!(run(&host, &["profile", "use", "nope"]).code, 5);
    // Delete: a confirmation, then the session ended and both credentials gone.
    assert_eq!(run(&host, &["profile", "delete", "local"]).code, 2);
    let r = run(&host, &["--json", "profile", "delete", "local", "--yes"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["removed"], json!(["admin", "runtime"]));
    assert_eq!(r.json()["session_ended"], true);
    assert!(host.keychain().is_empty());
    assert!(!host.config_text().contains("[profiles.local]"));
}

// ------------------------------------------------------------------ doctor

#[test]
fn doctor_reports_every_check_and_fails_with_9() {
    let s = control_plane("community");
    let host = signed_in(&s, "");
    let r = run(&host, &["--json", "doctor"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let checks: Vec<(String, String)> = r.json()["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_owned(),
                c["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    for (name, status) in [
        ("profile", "ok"),
        ("credential_store", "ok"),
        ("control_plane", "ok"),
        ("sign_in", "ok"),
        ("version", "ok"),
        ("gateway", "skip"),
    ] {
        assert!(
            checks.contains(&(name.to_owned(), status.to_owned())),
            "{name}: {checks:?}"
        );
    }
    let host = TestHost {
        keychain: None,
        ..signed_in(&s, "")
    };
    let r = run(&host, &["--json", "doctor"]);
    assert_eq!(r.code, 9, "{}", r.err);
    assert!(r.out.contains("keychain_unavailable"), "{}", r.out);
}

// ------------------------------------------------------------------ external subcommands

#[cfg(test)] // helpers of the tests: a panic is how a test fails
#[cfg(unix)]
mod external {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use assert_cmd::Command;

    use super::{RUNTIME_KEY, TOKEN};

    fn script(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn brutor(path: &std::ffi::OsStr, config: &Path) -> Command {
        let mut c = Command::cargo_bin("brutor").unwrap();
        c.env_clear()
            .env("PATH", path)
            .env("XDG_CONFIG_HOME", config)
            .env("HOME", config);
        c
    }

    #[test]
    fn the_child_gets_the_context_and_never_a_credential() {
        let bin = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        let dump = cfg.path().join("env.txt");
        script(
            bin.path(),
            "brutor-probe",
            &format!(
                "env > {}; echo \"args:$*\" >> {}; exit 7",
                dump.display(),
                dump.display()
            ),
        );
        std::fs::create_dir_all(cfg.path().join("brutor")).unwrap();
        std::fs::write(
            cfg.path().join("brutor/config.toml"),
            "[profiles.local]\ncontrol_plane = \"https://cp.example\"\ngateway = \"https://gw.example\"\n[profiles.local.services]\nagents = \"https://agents.example\"\n",
        ).unwrap();
        let path =
            std::env::join_paths([bin.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
        brutor(&path, cfg.path())
            .env("BRUTOR_TOKEN", TOKEN)
            .env("BRUTOR_API_KEY", RUNTIME_KEY)
            .args(["--profile", "local", "--json", "probe", "run", "--fast"])
            .assert()
            .code(7);
        let env = std::fs::read_to_string(&dump).unwrap();
        for want in [
            "BRUTOR_PROFILE=local",
            "BRUTOR_CONTROL_PLANE_URL=https://cp.example",
            "BRUTOR_GATEWAY_URL=https://gw.example",
            "BRUTOR_SERVICE_AGENTS_URL=https://agents.example",
            "BRUTOR_OUTPUT=json",
            &format!("BRUTOR_CLI_VERSION={}", env!("CARGO_PKG_VERSION")),
            "args:run --fast",
        ] {
            assert!(env.contains(want), "{want} missing:\n{env}");
        }
        assert!(
            !env.contains(TOKEN) && !env.contains(RUNTIME_KEY),
            "a credential reached the child:\n{env}"
        );
        assert!(
            !env.contains("BRUTOR_TOKEN") && !env.contains("BRUTOR_API_KEY"),
            "{env}"
        );
    }

    // -------------------------------------------------- the credential channel

    /// A directory on PATH with `brutor` (this build) and the probe `script`,
    /// and a profile `local` whose store is a file (no keychain in CI).
    fn channel_setup(
        script_body: &str,
    ) -> (tempfile::TempDir, tempfile::TempDir, std::ffi::OsString) {
        let bin = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            assert_cmd::cargo::cargo_bin("brutor"),
            bin.path().join("brutor"),
        )
        .unwrap();
        script(bin.path(), "brutor-probe", script_body);
        std::fs::create_dir_all(cfg.path().join("brutor")).unwrap();
        std::fs::write(
            cfg.path().join("brutor/config.toml"),
            "[profiles.local]\ncontrol_plane = \"https://cp.example\"\ncredential_storage = \"file\"\n\
             [profiles.other]\ncontrol_plane = \"https://cp.example\"\ncredential_storage = \"file\"\n",
        )
        .unwrap();
        let path =
            std::env::join_paths([bin.path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap();
        (bin, cfg, path)
    }

    fn read(dir: &Path, name: &str) -> String {
        std::fs::read_to_string(dir.join(name)).unwrap_or_default()
    }

    #[test]
    fn an_environment_credential_reaches_the_childs_helpers_through_the_channel_and_nowhere_else() {
        let out = tempfile::tempdir().unwrap();
        let d = out.path().display();
        let (_bin, cfg, path) = channel_setup(&format!(
            "env > {d}/env.txt; echo \"$*\" > {d}/args.txt\n\
             brutor auth admin-token > {d}/a1.txt 2> {d}/a1.err\n\
             brutor auth admin-token > {d}/a2.txt\n\
             brutor auth runtime-key > {d}/r.txt\n\
             for i in 1 2 3 4 5 6; do brutor auth admin-token > {d}/c$i.txt & done; wait\n\
             brutor --verbose auth admin-token > /dev/null 2> {d}/verbose.err\n\
             exit 0"
        ));
        brutor(&path, cfg.path())
            .env("BRUTOR_TOKEN", TOKEN)
            .env("BRUTOR_API_KEY", RUNTIME_KEY)
            .args(["--profile", "local", "probe"])
            .assert()
            .code(0);
        let o = out.path();
        // Repeated and concurrent helper calls all get the parent's credentials.
        assert_eq!(read(o, "a1.txt").trim(), TOKEN, "{}", read(o, "a1.err"));
        assert_eq!(read(o, "a2.txt").trim(), TOKEN);
        assert_eq!(read(o, "r.txt").trim(), RUNTIME_KEY);
        for i in 1..=6 {
            assert_eq!(
                read(o, &format!("c{i}.txt")).trim(),
                TOKEN,
                "concurrent call {i}"
            );
        }
        assert!(
            read(o, "verbose.err").contains("(from parent"),
            "{}",
            read(o, "verbose.err")
        );
        // Never in the child's environment or its arguments: only the descriptor's number.
        let env = read(o, "env.txt");
        assert!(!env.contains(TOKEN) && !env.contains(RUNTIME_KEY), "{env}");
        assert!(
            !env.contains("BRUTOR_TOKEN=") && !env.contains("BRUTOR_API_KEY="),
            "{env}"
        );
        let fd = env
            .lines()
            .find_map(|l| l.strip_prefix("BRUTOR_CREDENTIAL_FD="))
            .unwrap_or_else(|| panic!("no channel: {env}"));
        assert!(fd.parse::<i32>().unwrap() > 2, "{fd}");
        assert!(!read(o, "args.txt").contains(TOKEN));
    }

    #[test]
    fn the_channel_closes_when_the_child_exits() {
        let out = tempfile::tempdir().unwrap();
        let d = out.path().display();
        // The child leaves a process behind that asks after the child has gone.
        let (_bin, cfg, path) = channel_setup(&format!(
            "( sleep 1; brutor auth admin-token > {d}/late.txt 2> {d}/late.err; echo $? > {d}/late.code ) \
             > /dev/null 2>&1 &\nexit 0"
        ));
        brutor(&path, cfg.path())
            .env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"])
            .assert()
            .code(0);
        let code = out.path().join("late.code");
        let start = std::time::Instant::now();
        while !code.exists() && start.elapsed() < std::time::Duration::from_secs(20) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let o = out.path();
        assert_ne!(read(o, "late.code").trim(), "0", "{}", read(o, "late.err"));
        assert!(read(o, "late.txt").is_empty());
        assert!(!read(o, "late.err").contains(TOKEN));
        assert!(
            read(o, "late.err").contains("closed"),
            "{}",
            read(o, "late.err")
        );
    }

    #[test]
    fn a_process_without_the_descriptor_or_with_another_one_behind_the_number_gets_nothing() {
        let out = tempfile::tempdir().unwrap();
        let d = out.path().display();
        // The number names nothing (the descriptor closed), then a file.
        let (_bin, cfg, path) = channel_setup(&format!(
            "N=$BRUTOR_CREDENTIAL_FD\n\
             ( eval \"exec $N>&-\"; brutor auth admin-token > {d}/closed.txt 2> {d}/closed.err; echo $? > {d}/closed.code )\n\
             ( eval \"exec $N>{d}/decoy\"; brutor auth admin-token > {d}/decoy.txt 2> {d}/decoy.err; echo $? > {d}/decoy.code )\n\
             exit 0"
        ));
        brutor(&path, cfg.path())
            .env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"])
            .assert()
            .code(0);
        let o = out.path();
        for case in ["closed", "decoy"] {
            assert_ne!(
                read(o, &format!("{case}.code")).trim(),
                "0",
                "{case}: {}",
                read(o, &format!("{case}.err"))
            );
            assert!(read(o, &format!("{case}.txt")).is_empty(), "{case}");
            assert!(!read(o, &format!("{case}.err")).contains(TOKEN), "{case}");
        }
        // The file behind the number was never written to.
        assert_eq!(read(o, "decoy"), "");
    }

    #[test]
    fn the_channel_serves_only_the_parents_profile_and_only_what_came_from_the_environment() {
        let out = tempfile::tempdir().unwrap();
        let d = out.path().display();
        let (_bin, cfg, path) = channel_setup(&format!(
            "brutor --profile other auth admin-token > {d}/other.txt 2> {d}/other.err; echo $? > {d}/other.code\n\
             brutor auth runtime-key > {d}/rt.txt 2> {d}/rt.err; echo $? > {d}/rt.code\n\
             env > {d}/env.txt\nexit 0"
        ));
        // Only the admin credential is in the environment.
        brutor(&path, cfg.path())
            .env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"])
            .assert()
            .code(0);
        let o = out.path();
        assert_ne!(read(o, "other.code").trim(), "0");
        assert!(read(o, "other.txt").is_empty() && !read(o, "other.err").contains(TOKEN));
        // No runtime key anywhere: the store of the profile has none.
        assert_ne!(read(o, "rt.code").trim(), "0", "{}", read(o, "rt.err"));
        assert!(read(o, "rt.txt").is_empty());
    }

    #[test]
    fn no_channel_without_an_environment_credential_or_for_a_read_only_profile() {
        let out = tempfile::tempdir().unwrap();
        let d = out.path().display();
        let (_bin, cfg, path) = channel_setup(&format!(
            "env > {d}/env.txt\nbrutor auth admin-token > {d}/a.txt 2> /dev/null\nexit 0"
        ));
        // A stored credential: the helper reads the store itself; nothing is opened.
        brutor(&path, cfg.path())
            .args(["--profile", "local", "probe"])
            .assert()
            .code(0);
        assert!(!read(out.path(), "env.txt").contains("BRUTOR_CREDENTIAL_FD"));
        // A read-only profile refuses BRUTOR_TOKEN: nothing is served.
        let ro = cfg.path().join("brutor/config.toml");
        let text = std::fs::read_to_string(&ro)
            .unwrap()
            .replace("[profiles.local]\n", "[profiles.local]\nread_only = true\n");
        std::fs::write(&ro, text).unwrap();
        brutor(&path, cfg.path())
            .env("BRUTOR_TOKEN", TOKEN)
            .args(["--profile", "local", "probe"])
            .assert()
            .code(0);
        let env = read(out.path(), "env.txt");
        assert!(
            !env.contains("BRUTOR_CREDENTIAL_FD") && !env.contains(TOKEN),
            "{env}"
        );
        assert!(read(out.path(), "a.txt").is_empty());
    }

    #[test]
    fn a_built_in_always_wins() {
        let bin = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        let marker = cfg.path().join("ran");
        for name in ["brutor-version", "brutor-profile", "brutor-commands"] {
            script(bin.path(), name, &format!("touch {}", marker.display()));
        }
        let path = bin.path().as_os_str().to_owned();
        brutor(&path, cfg.path())
            .args(["profile", "list"])
            .assert()
            .success();
        brutor(&path, cfg.path())
            .args(["commands", "--json"])
            .assert()
            .success();
        assert!(
            !marker.exists(),
            "an external subcommand shadowed a built-in"
        );
    }

    #[test]
    fn never_from_the_working_directory_or_a_relative_path_entry() {
        let cwd = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        let marker = cfg.path().join("ran");
        script(
            cwd.path(),
            "brutor-probe",
            &format!("touch {}", marker.display()),
        );
        std::fs::create_dir(cwd.path().join("rel")).unwrap();
        script(
            &cwd.path().join("rel"),
            "brutor-probe",
            &format!("touch {}", marker.display()),
        );
        for path in [".", "rel", "", cwd.path().to_str().unwrap()] {
            brutor(std::ffi::OsStr::new(path), cfg.path())
                .current_dir(cwd.path())
                .arg("probe")
                .assert()
                .code(2);
        }
        assert!(!marker.exists(), "ran a binary from the working directory");
    }

    #[test]
    fn the_name_grammar_and_the_suggestion() {
        let bin = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        let marker = cfg.path().join("ran");
        for name in ["brutor-Probe", "brutor-a_b"] {
            script(bin.path(), name, &format!("touch {}", marker.display()));
        }
        let path = bin.path().as_os_str().to_owned();
        for name in ["Probe", "a_b", "../x"] {
            brutor(&path, cfg.path()).arg(name).assert().code(2);
        }
        assert!(!marker.exists());
        let out = brutor(&path, cfg.path())
            .args(["--json", "logni"])
            .assert()
            .code(2)
            .get_output()
            .stderr
            .clone();
        let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["error"]["hint"], "did you mean `brutor login`?");
    }

    #[test]
    fn commands_lists_the_external_subcommands() {
        let bin = tempfile::tempdir().unwrap();
        let cfg = tempfile::tempdir().unwrap();
        script(bin.path(), "brutor-agent", "exit 0");
        script(bin.path(), "brutor-login", "exit 0");
        let out = brutor(bin.path().as_os_str(), cfg.path())
            .args(["commands", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let ext: Vec<&serde_json::Value> = doc["commands"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["external"] == true)
            .collect();
        assert_eq!(ext.len(), 1, "{ext:?}");
        assert_eq!(ext[0]["name"], "agent");
        assert_eq!(
            ext[0]["executable"],
            bin.path().join("brutor-agent").to_str().unwrap()
        );
    }
}

// ------------------------------------------------------------------ system administrators: device only

/// An Enterprise control plane whose `/auth/info` lists the session kinds of
/// each sign-in: the tenant password's `tenant_kinds`, the system
/// administrator's password `console` only, the device sign-in `cli`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn device_only_server(tenant_kinds: Value) -> Server {
    let s = control_plane("enterprise");
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ok(json!({
                "edition": "enterprise",
                "sign_in": [
                    {"method": "password", "admin_type": "tenant",
                     "endpoint": "/v1/admin/users/tenant/login", "client_kinds": tenant_kinds},
                    {"method": "password", "admin_type": "system",
                     "endpoint": "/v1/admin/users/system/login", "client_kinds": ["console"]},
                    {"method": "device", "admin_type": null,
                     "endpoint": "/v1/admin/auth/device", "client_kinds": ["cli"]}
                ]
            })))
            .with_priority(1),
    );
    s
}

#[test]
fn a_refused_password_names_the_device_sign_in_for_a_system_administrator_and_never_tries_the_system_route()
 {
    let s = device_only_server(json!(["console", "cli"]));
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/tenant/login"))
            .respond_with(
                ResponseTemplate::new(401).set_body_json(json!({"detail": "Invalid credentials"})),
            ),
    );
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            "sysadmin",
        ],
    );
    assert_eq!(r.code, 3, "{}", r.err);
    r.assert_hides(PASSWORD);
    let hint = r.error()["error"]["hint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(
        hint.contains("brutor login") && hint.contains("device sign-in"),
        "{hint}"
    );
    assert_eq!(s.requests_to("/v1/admin/users/tenant/login").len(), 1);
    assert!(s.requests_to("/v1/admin/users/system/login").is_empty());
    assert!(host.keychain().is_empty());
}

#[test]
fn the_servers_device_sign_in_required_exits_3_with_what_to_do() {
    let s = device_only_server(json!(["console", "cli"]));
    s.mount(
        Mock::given(method("POST"))
            .and(path("/v1/admin/users/tenant/login"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({"detail": {
                "code": "device_sign_in_required",
                "message": "This administrator's CLI session comes from the device sign-in only."
            }}))),
    );
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            "ops",
        ],
    );
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "device_sign_in_required");
    let hint = r.error()["error"]["hint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(hint.contains("brutor login"), "{hint}");
    assert!(s.requests_to("/v1/admin/users/system/login").is_empty());
    assert!(host.keychain().is_empty());
}

#[test]
fn a_password_sign_in_that_issues_no_cli_session_is_not_sent_the_password() {
    let s = device_only_server(json!(["console"]));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            "ops",
        ],
    );
    assert_eq!(r.code, 12, "{}", r.err);
    assert!(s.requests_to("/v1/admin/users/tenant/login").is_empty());
    assert!(s.requests_to("/v1/admin/users/system/login").is_empty());
}

#[test]
fn a_tenant_administrators_password_still_signs_in_against_an_enterprise_server() {
    let s = device_only_server(json!(["console", "cli"]));
    s.mount(mock_recorded("password_cli").respond_with(recorded("password_cli")));
    let host = TestHost::new().with_stdin(&[PASSWORD]);
    let r = run(
        &host,
        &[
            "--json",
            "login",
            &s.uri(),
            "--password-stdin",
            "--username",
            USERNAME,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["session_kind"], "cli");
    assert!(s.requests_to("/v1/admin/users/system/login").is_empty());
}

#[test]
fn the_help_says_a_system_administrator_signs_in_by_device() {
    let r = run(&TestHost::new(), &["login", "--help"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let flat = r.out.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("A system administrator signs in with the device sign-in only"),
        "{}",
        r.out
    );
}
