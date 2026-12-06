// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The agent session: the CLI driven as a coding agent drives it, with no
//! terminal (stdin, stdout and stderr are not terminals and stdin is empty),
//! `--json` on every command, and no person to answer.
//!
//! Every runnable command of the command tree (`brutor commands --json`, so
//! a command added later is driven with no change here) is run with its
//! required arguments, against servers that answer each way a server can
//! fail before the command's own logic: unreachable, `404` everywhere, `401`,
//! `403`, `503`, and a Community server that knows only its version (every
//! operation `404`). Each run must:
//!
//! * end within the budget (nothing waits for input that never comes);
//! * never ask the terminal (no prompt is written);
//! * end with one of the exit codes the tree documents for that command;
//! * on success, write one document of the command's output kind;
//! * on failure, write nothing on stdout (but a verdict's document), and one
//!   `Error` document on stderr whose `exit_code` is the exit code and whose
//!   `code` is one the tree lists (or the server's own refusal code).
//!
//! Then the decisions: `approvals approve|reject` and `contracts
//! approve|reject|promote` exit 2 (`input_required`) for a person's profile
//! with no terminal, 4 (`read_only_profile`) for a read-only profile, and
//! send nothing to the server either way.
//!
//! The part that needs a live control plane (the same session against the
//! real routes of a seeded tenant, every command's success path) is the
//! contract suite's: it is listed for the end-to-end job.

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

const TOKEN: &str = "opaque-Agent-Session-Secret-3d9c";
const KEY: &str = "sk_brutor_api_Agent-Session-Key-77a1";
const MINE: &str = env!("CARGO_PKG_VERSION");
/// The longest one command may take here (no server waits; sleeps are not slept).
const BUDGET: Duration = Duration::from_secs(60);
/// The exit codes after which the command has written its document.
const VERDICTS: [u8; 5] = [6, 7, 8, 9, 10];

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn tree() -> Value {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/commands.json"),
    )
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn runnable(node: &Value, out: &mut Vec<Value>) {
    if node["runnable"] == true && node["external"] == false {
        out.push(node.clone());
    }
    for s in node["subcommands"].as_array().into_iter().flatten() {
        runnable(s, out);
    }
}

/// A value of `value_type`: the first of an enum, a number, else a word;
/// anything that names a path is a path under `scratch` (nothing is
/// written beside the tests).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn value(name: &str, item: &Value, scratch: &Path) -> String {
    if let Some(first) = item["values"].as_array().and_then(|v| v.first()) {
        return first.as_str().unwrap().to_owned();
    }
    let n = name.to_ascii_lowercase();
    if ["file", "dir", "path", "filename", "paths", "keys"]
        .iter()
        .any(|w| n.contains(w))
    {
        return scratch.join(format!("{n}-x")).display().to_string();
    }
    match item["value_type"].as_str() {
        Some("integer") => "1".into(),
        Some("number") => "1".into(),
        _ => "x".into(),
    }
}

/// `brutor <path> <required args and flags> --json`, and the flags that
/// would otherwise write beside the tests pointed at `scratch`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn argv(node: &Value, scratch: &Path) -> Vec<String> {
    let mut a = vec!["--json".to_owned()];
    a.extend(node["path"].as_str().unwrap().split(' ').map(str::to_owned));
    for p in node["args"].as_array().into_iter().flatten() {
        if p["required"] == true {
            a.push(value(p["name"].as_str().unwrap(), p, scratch));
        }
    }
    for f in node["flags"].as_array().into_iter().flatten() {
        let name = f["name"].as_str().unwrap();
        let writes = ["dir", "output-dir", "output-file"].contains(&name);
        if f["required"] == true || writes {
            a.push(format!("--{name}"));
            if f["value_type"] != "boolean" {
                a.push(value(name, f, scratch));
            }
        }
    }
    a
}

/// Run on a thread of its own, failing when it outlives [`BUDGET`].
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn run_bounded(host: &Arc<TestHost>, args: Vec<String>) -> Ran {
    let (tx, rx) = std::sync::mpsc::channel();
    let h = Arc::clone(host);
    let shown = args.join(" ");
    std::thread::spawn(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let _ = tx.send(run(&h, &refs));
    });
    rx.recv_timeout(BUDGET)
        .unwrap_or_else(|_| panic!("`brutor {shown}` did not end within {BUDGET:?}"))
}

/// The host of an agent: no terminal, empty stdin, a person's profile (or a
/// read-only one) with both credentials in the keychain.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn agent_host(control_plane: &str, read_only: bool) -> Arc<TestHost> {
    Arc::new(profile_host(control_plane, read_only))
}

/// A person's profile, not yet shared with a thread.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn person_host(control_plane: &str) -> TestHost {
    profile_host(control_plane, false)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn profile_host(control_plane: &str, read_only: bool) -> TestHost {
    let host = TestHost::new().with_env("CLAUDECODE", "1");
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{control_plane}\"\ngateway = \"{control_plane}\"\n{}",
        if read_only { "read_only = true\n" } else { "" }
    ));
    let account = format!("local@{control_plane}");
    host.keychain().put(CredentialKind::Admin, &account, TOKEN);
    host.keychain().put(CredentialKind::Runtime, &account, KEY);
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn known_codes(tree: &Value) -> BTreeSet<String> {
    tree["error_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_owned())
        .collect()
}

/// Every check of one run.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn check(
    node: &Value,
    scenario: &str,
    args: &[String],
    r: &Ran,
    host: &TestHost,
    known: &BTreeSet<String>,
) {
    let what = format!("[{scenario}] brutor {}", args.join(" "));
    assert!(
        host.prompts.lock().unwrap().is_empty(),
        "{what}: asked the terminal: {:?}",
        host.prompts.lock().unwrap()
    );
    let documented: Vec<u64> = node["exit_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_u64().unwrap())
        .collect();
    assert!(
        documented.contains(&u64::from(r.code)),
        "{what}: exit {} is not one of the documented {documented:?}\nstdout: {}\nstderr: {}",
        r.code,
        r.out,
        r.err
    );
    r.assert_hides(TOKEN);
    r.assert_hides(KEY);
    let kind = node["output"].as_str();
    if r.code == 0 || VERDICTS.contains(&r.code) {
        if r.code == 0 || !r.out.trim().is_empty() {
            // One document (or, for a stream, one per line) of the command's kind.
            for line in r.out.lines().filter(|l| !l.trim().is_empty()).take(1) {
                let doc: Value = serde_json::from_str(line)
                    .or_else(|_| serde_json::from_str(&r.out))
                    .unwrap_or_else(|e| panic!("{what}: stdout is not JSON ({e}): {}", r.out));
                assert_eq!(doc["apiVersion"], "ai.brutor/cli/v1", "{what}: {doc}");
                if let Some(k) = kind {
                    assert_eq!(doc["kind"], k, "{what}: {doc}");
                }
            }
        }
        if r.code == 0 {
            return;
        }
    } else {
        assert!(
            r.out.trim().is_empty(),
            "{what}: a failure wrote on stdout: {}",
            r.out
        );
    }
    if r.code == 0 || (VERDICTS.contains(&r.code) && r.err.trim().is_empty()) {
        return;
    }
    let e = r.error();
    assert_eq!(e["kind"], "Error", "{what}: {e}");
    assert_eq!(
        e["error"]["exit_code"].as_u64(),
        Some(u64::from(r.code)),
        "{what}: {e}"
    );
    let code = e["error"]["code"].as_str().unwrap_or_default();
    assert!(
        known.contains(code) || !e["error"]["http_status"].is_null(),
        "{what}: the code {code:?} is neither the CLI's nor a server's: {e}"
    );
}

/// A server that answers every request with `status` (a JSON body).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn answering(status: u16) -> Server {
    let s = Server::start();
    s.mount(Mock::given(wiremock::matchers::any()).respond_with(
        ResponseTemplate::new(status).set_body_json(json!({"detail": "no such thing here"})),
    ));
    s
}

/// A Community server of this CLI's version: `/auth/info` and `/version`
/// answer; every other operation is `404`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn community() -> Server {
    let s = Server::start();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/admin/auth/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_info("community"))),
    );
    for p in ["/version", "/v1/version"] {
        s.mount(Mock::given(method("GET")).and(path(p)).respond_with(
            ResponseTemplate::new(200).set_body_json(version_doc(MINE, "community", "0")),
        ));
    }
    s.mount(
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"detail": "Not Found"}))),
    );
    s
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn drive_every_command(scenario: &str, control_plane: &str) -> usize {
    let t = tree();
    let known = known_codes(&t);
    let mut nodes = Vec::new();
    for c in t["commands"].as_array().unwrap() {
        runnable(c, &mut nodes);
    }
    assert!(
        nodes.len() > 100,
        "the tree has {} runnable commands",
        nodes.len()
    );
    // Eight at a time; a server failure's retries end within the 1 s budget
    // each call is given (`--timeout`: retries included).
    let workers = 8;
    let chunk = nodes.len().div_ceil(workers);
    std::thread::scope(|scope| {
        for part in nodes.chunks(chunk) {
            let known = &known;
            scope.spawn(move || {
                for node in part {
                    // A fresh host per command: one command's local writes (a
                    // profile deleted, a sign-out) never decide the next one's.
                    let host = agent_host(control_plane, false);
                    let scratch = tempfile::tempdir().unwrap();
                    let mut args = argv(node, scratch.path());
                    args.splice(0..0, ["--timeout".to_owned(), "1s".to_owned()]);
                    let r = run_bounded(&host, args.clone());
                    check(node, scenario, &args, &r, &host, known);
                }
            });
        }
    });
    nodes.len()
}

#[test]
fn every_command_ends_with_a_documented_code_against_an_unreachable_server() {
    // A port nothing listens on: every call fails to connect.
    drive_every_command("unreachable", "http://127.0.0.1:9");
}

#[test]
fn every_command_ends_with_a_documented_code_when_everything_is_404() {
    let s = answering(404);
    drive_every_command("404", &s.uri());
}

#[test]
fn every_command_ends_with_a_documented_code_when_the_session_ended() {
    let s = answering(401);
    drive_every_command("401", &s.uri());
}

#[test]
fn every_command_ends_with_a_documented_code_when_permission_is_denied() {
    let s = answering(403);
    drive_every_command("403", &s.uri());
}

#[test]
fn every_command_ends_with_a_documented_code_when_the_server_is_unavailable() {
    let s = answering(503);
    drive_every_command("503", &s.uri());
}

#[test]
fn every_command_ends_with_a_documented_code_against_a_community_server() {
    let s = community();
    drive_every_command("community", &s.uri());
}

// ------------------------------------------------------------------ decisions

const DECISIONS: [&[&str]; 5] = [
    &["approvals", "approve", "01jagentsession000000000a1"],
    &["approvals", "reject", "01jagentsession000000000a1"],
    &["contracts", "approve", "support-agent"],
    &["contracts", "reject", "support-agent"],
    &["contracts", "promote", "support-agent"],
];

/// The decision `d` (its path and first argument) with every other
/// argument and flag it requires, from the tree.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn decision_argv(d: &[&str]) -> Vec<String> {
    let mut nodes = Vec::new();
    for c in tree()["commands"].as_array().unwrap() {
        runnable(c, &mut nodes);
    }
    let path = d[..2].join(" ");
    let node = nodes
        .iter()
        .find(|n| n["path"] == path.as_str())
        .unwrap_or_else(|| panic!("no command {path}"));
    let scratch = std::env::temp_dir();
    let mut args = argv(node, &scratch);
    // The first argument is the request (or the system) itself.
    let at = 1 + d[..2].len();
    args[at] = d[2].to_owned();
    args
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn decision_writes(s: &Server) -> Vec<String> {
    s.requests()
        .into_iter()
        .filter(|r| r.method.as_str() != "GET")
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect()
}

#[test]
fn an_agent_never_decides_with_a_persons_profile_exit_2() {
    let s = community();
    for d in DECISIONS {
        // The confirmation code and a step-up code piped in, as an agent
        // that read them would: stdin is not a terminal, so they are not read.
        let host = Arc::new(person_host(&s.uri()).with_stdin(&["0000a1", "123456"]));
        let args = decision_argv(d);
        let r = run_bounded(&host, args);
        let what = d.join(" ");
        assert_eq!(r.code, 2, "{what}: {}", r.err);
        let e = r.error();
        assert_eq!(e["error"]["code"], "input_required", "{what}: {e}");
        assert_eq!(
            e["error"]["details"]["needs"], "a person at a terminal",
            "{what}: {e}"
        );
        assert!(r.out.is_empty(), "{what}");
        assert!(host.prompts.lock().unwrap().is_empty(), "{what}");
        assert_eq!(
            host.stdin.lock().unwrap().len(),
            2,
            "{what}: stdin was read"
        );
        // The person's session is left as it was.
        let account = format!("local@{}", s.uri());
        assert_eq!(
            host.keychain()
                .get(CredentialKind::Admin, &account)
                .as_deref(),
            Some(TOKEN)
        );
    }
    assert_eq!(decision_writes(&s), Vec::<String>::new());
    assert!(
        s.requests_to("/v1/admin/approvals/01jagentsession000000000a1/approve")
            .is_empty()
    );

    // The control: the same command at a terminal gets past the person check
    // and goes on to ask (no answer is given here, so it stops).
    let host = Arc::new(person_host(&s.uri()).interactive());
    let r = run_bounded(
        &host,
        vec![
            "--json".into(),
            "approvals".into(),
            "approve".into(),
            "01jagentsession000000000a1".into(),
        ],
    );
    assert_ne!(r.code, 0);
    assert_ne!(
        r.error()["error"]["details"]["needs"],
        "a person at a terminal",
        "at a terminal the person check passes: {}",
        r.err
    );
}

#[test]
fn an_agent_never_decides_with_a_read_only_profile_exit_4() {
    let s = community();
    for d in DECISIONS {
        let host = agent_host(&s.uri(), true);
        let args = decision_argv(d);
        let r = run_bounded(&host, args);
        let what = d.join(" ");
        assert_eq!(r.code, 4, "{what}: {}", r.err);
        let e = r.error();
        assert_eq!(e["error"]["code"], "permission_denied", "{what}: {e}");
        assert_eq!(
            e["error"]["details"]["reason"], "read_only_profile",
            "{what}: {e}"
        );
        assert!(host.prompts.lock().unwrap().is_empty(), "{what}");
        assert!(!host.keychain().is_empty(), "{what}");
        assert!(host.config_text().contains("read_only = true"), "{what}");
    }
    assert_eq!(decision_writes(&s), Vec::<String>::new());
}

#[test]
fn the_tree_is_discoverable_without_a_server_or_a_profile() {
    let host = Arc::new(TestHost::new());
    let r = run_bounded(&host, vec!["commands".into(), "--json".into()]);
    assert_eq!(r.code, 0, "{}", r.err);
    let doc = r.json();
    assert_eq!(doc["kind"], "CommandTree");
    assert_eq!(doc, tree(), "`brutor commands --json` is the golden tree");
}
