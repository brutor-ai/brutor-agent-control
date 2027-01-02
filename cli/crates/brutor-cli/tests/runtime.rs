// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The developer's side against a mock gateway: `models available`,
//! `mcp available`, `mcp connect`, `setup` (each tool's files: the user's
//! configuration kept, the key never written, `--undo` byte for byte,
//! idempotent, conflicts refused) and `skills available|install|update|
//! uninstall` over the MCP Skills extension, with adversarial skills.

mod common;

#[path = "runtime/agent_skill.rs"]
mod agent_skill;
#[path = "runtime/skills_check.rs"]
mod skills_check;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use brutor_cli::credentials::CredentialKind;
use common::{Ran, Server, TestHost, auth_info, run, version_doc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, Request, Respond, ResponseTemplate};

const KEY: &str = "sk_brutor_api_Runtime-Secret-7c41d09e";
const SKILLS_ID: &str = "system-agent-skill-server-default";

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schema_valid(kind: &str, doc: &Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/output");
    let text = std::fs::read_to_string(dir.join(format!("{kind}.json"))).unwrap();
    let v = jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn doc(r: &Ran, kind: &str) -> Value {
    assert!(matches!(r.code, 0 | 6), "exit {}: {}", r.code, r.err);
    let d = r.json();
    assert_eq!(d["kind"], kind, "{d:#}");
    schema_valid(kind, &d);
    r.assert_hides(KEY);
    d
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn server_entry(id: &str, name: &str, base: &str, skills: bool) -> Value {
    json!({
        "id": id, "name": name, "description": null, "kind": "mcp", "system": skills,
        "url": format!("{base}/v1/proxy/mcp/{id}"), "transport": "streamable_http",
        "auth": {"header": "Authorization", "scheme": "Bearer", "user_oauth": false, "resource_metadata": null},
        "capabilities": {"tools": 3, "resources": 0, "prompts": 0, "resource_templates": 0},
        "skills_extension": skills,
    })
}

/// A gateway with two servers (GitHub Tools, the Agent Skills server) and two models.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn gateway(skills_extension: bool) -> Server {
    let s = Server::start();
    let base = s.uri();
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/proxy/mcp"))
            .and(header("x-api-key", KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "servers": [
                    server_entry(SKILLS_ID, "Agent Skills", &base, skills_extension),
                    server_entry("mcp-gh", "GitHub Tools", &base, false),
                ],
                "total": 2, "limit": 1000, "offset": 0
            }))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/v1/proxy/llm/models"))
            .and(header("x-api-key", KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "object": "list",
                "data": [
                    {"id": "claude-haiku", "object": "model", "created": 0, "owned_by": "anthropic"},
                    {"id": "gpt-6", "object": "model", "created": 0, "owned_by": "openai"}
                ],
                "total": 2, "limit": 1000, "offset": 0
            }))),
    );
    s
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn host_for(s: &Server) -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{0}\"\ngateway = \"{0}\"\n",
        s.uri()
    ));
    host.keychain()
        .put(CredentialKind::Runtime, &format!("local@{}", s.uri()), KEY);
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn home(host: &TestHost) -> PathBuf {
    host.config.path().to_owned()
}

/// Every file under `dir` holds no `KEY`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
#[cfg(any(target_os = "macos", target_os = "linux"))] // the OSes its one test runs on
fn assert_no_key_under(dir: &Path) {
    for e in walk(dir) {
        let bytes = std::fs::read(&e).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(KEY),
            "{} holds the runtime key",
            e.display()
        );
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn write(p: &Path, text: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

// ------------------------------------------------------------------ lists

#[test]
fn mcp_and_models_available_list_what_the_key_may_use() {
    let s = gateway(true);
    let host = host_for(&s);
    let r = run(&host, &["--json", "mcp", "available"]);
    let d = doc(&r, "AvailableMcpServerList");
    assert_eq!(d["items"][1]["name"], "GitHub Tools");
    assert_eq!(d["items"][1]["capabilities"]["tools"], 3);
    assert_eq!(d["next"], Value::Null);
    let r = run(&host, &["--json", "models", "available"]);
    let d = doc(&r, "AvailableModelList");
    assert_eq!(d["items"][0]["id"], "claude-haiku");
    // Table form.
    let r = run(&host, &["mcp", "available"]);
    assert!(
        r.out.contains("GitHub Tools") && r.out.contains("URL"),
        "{}",
        r.out
    );
}

#[test]
fn without_a_runtime_key_the_exit_is_3() {
    let s = gateway(true);
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{0}\"\ngateway = \"{0}\"\n",
        s.uri()
    ));
    let r = run(&host, &["--json", "mcp", "available"]);
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "no_credential");
    assert!(s.requests().is_empty(), "nothing is sent without a key");
}

#[test]
fn the_helper_prints_mcp_headers_as_json() {
    let s = gateway(true);
    let host = host_for(&s);
    let r = run(&host, &["auth", "runtime-key", "--mcp-headers"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let v: Value = serde_json::from_str(r.out.trim()).unwrap();
    assert_eq!(v, json!({"Authorization": format!("Bearer {KEY}")}));
}

// ------------------------------------------------------------------ setup

/// VS Code's user `mcp.json` in the test home `h`, which is also the
/// test host's `XDG_CONFIG_HOME`: VS Code's user directory per platform.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
#[cfg(any(target_os = "macos", target_os = "linux"))] // the OSes its one test runs on
fn vscode_mcp_json(h: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        h.join("Library/Application Support/Code/User/mcp.json")
    } else {
        h.join("Code/User/mcp.json")
    }
}

/// The user's own configuration of each tool, before setup.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
#[cfg(any(target_os = "macos", target_os = "linux"))] // the OSes its one test runs on
fn seed_user_config(h: &Path) -> Vec<(PathBuf, String)> {
    let files = vec![
        (
            h.join(".claude/settings.json"),
            "{\n  \"theme\": \"dark\",\n  \"env\": {\n    \"MY_VAR\": \"1\"\n  },\n  \"permissions\": {\"allow\": [\"Bash(ls)\"]}\n}\n".to_owned(),
        ),
        (
            h.join(".claude.json"),
            "{\"numStartups\": 12, \"mcpServers\": {\"mine\": {\"type\": \"stdio\", \"command\": \"x\"}}, \"projects\": {}}".to_owned(),
        ),
        (
            h.join(".codex/config.toml"),
            "# my codex settings\nmodel = \"gpt-6\" # pinned\n\n[mcp_servers.local]\ncommand = \"npx\"\n".to_owned(),
        ),
        (
            h.join(".cursor/mcp.json"),
            "{\"mcpServers\": {\"local\": {\"command\": \"node\"}}}\n".to_owned(),
        ),
        (
            vscode_mcp_json(h),
            "{\"inputs\": [{\"type\": \"promptString\", \"id\": \"other\"}], \"servers\": {}}\n".to_owned(),
        ),
        (
            h.join(".gemini/settings.json"),
            "{\"ui\": {\"theme\": \"GitHub\"}}\n".to_owned(),
        ),
    ];
    for (p, t) in &files {
        write(p, t);
    }
    files
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn read_json(p: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// Windows is left out: its user directories are `%USERPROFILE%` and
/// `%APPDATA%`, which the test host does not set, and its shell lines differ.
#[test]
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn setup_merges_every_tool_keeps_the_key_out_and_undoes_byte_for_byte() {
    let s = gateway(true);
    let host = host_for(&s);
    let h = home(&host);
    let before = seed_user_config(&h);
    let gw = s.uri();

    // A dry run shows diffs and writes nothing.
    let r = run(&host, &["--json", "setup", "--tool", "all", "--dry-run"]);
    let d = doc(&r, "SetupResult");
    assert_eq!(d["dry_run"], true);
    for (p, t) in &before {
        assert_eq!(
            &std::fs::read_to_string(p).unwrap(),
            t,
            "{} untouched",
            p.display()
        );
    }
    let diff = d["tools"][0]["files"][0]["diff"].as_str().unwrap();
    assert!(diff.contains("+  \"apiKeyHelper\""), "{diff}");

    // Not at a terminal, without --yes: refused, nothing written.
    let r = run(&host, &["--json", "setup", "--tool", "all"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "input_required");

    let r = run(&host, &["--json", "setup", "--tool", "all", "--yes"]);
    let d = doc(&r, "SetupResult");
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        d["servers"],
        json!(["brutor-agent-skills", "brutor-github-tools"])
    );
    assert_no_key_under(&h);

    // Claude Code: the user's members kept, the helper set.
    let cc = read_json(&h.join(".claude/settings.json"));
    assert_eq!(cc["theme"], "dark");
    assert_eq!(cc["env"]["MY_VAR"], "1");
    assert_eq!(cc["permissions"]["allow"][0], "Bash(ls)");
    assert_eq!(cc["env"]["ANTHROPIC_BASE_URL"], gw);
    let helper = cc["apiKeyHelper"].as_str().unwrap();
    assert!(
        helper.ends_with("auth runtime-key --profile local"),
        "{helper}"
    );
    let cj = read_json(&h.join(".claude.json"));
    assert_eq!(cj["numStartups"], 12);
    assert_eq!(cj["mcpServers"]["mine"]["command"], "x");
    let gh = &cj["mcpServers"]["brutor-github-tools"];
    assert_eq!(gh["type"], "http");
    assert_eq!(gh["url"], format!("{gw}/v1/proxy/mcp/mcp-gh"));
    assert!(
        gh["headersHelper"]
            .as_str()
            .unwrap()
            .ends_with("--mcp-headers")
    );

    // Codex: TOML comments and the user's server kept.
    let codex = std::fs::read_to_string(h.join(".codex/config.toml")).unwrap();
    assert!(
        codex.starts_with("# my codex settings\nmodel = \"gpt-6\" # pinned"),
        "{codex}"
    );
    let t: toml::Table = codex.parse().unwrap();
    assert_eq!(t["model_provider"].as_str(), Some("brutor"));
    let p = &t["model_providers"]["brutor"];
    assert_eq!(
        p["base_url"].as_str().unwrap(),
        format!("{gw}/v1/proxy/llm")
    );
    assert_eq!(p["wire_api"].as_str(), Some("responses"));
    assert_eq!(p["auth"]["args"].as_array().unwrap().len(), 4);
    assert_eq!(t["mcp_servers"]["local"]["command"].as_str(), Some("npx"));
    assert_eq!(
        t["mcp_servers"]["brutor-github-tools"]["bearer_token_env_var"].as_str(),
        Some("BRUTOR_API_KEY")
    );

    // Cursor, VS Code, Gemini: references to the key, never the key.
    let cur = read_json(&h.join(".cursor/mcp.json"));
    assert_eq!(cur["mcpServers"]["local"]["command"], "node");
    assert_eq!(
        cur["mcpServers"]["brutor-github-tools"]["headers"]["Authorization"],
        "Bearer ${env:BRUTOR_API_KEY}"
    );
    let vs = read_json(&vscode_mcp_json(&h));
    assert_eq!(vs["inputs"][0]["id"], "other");
    assert_eq!(vs["inputs"][1]["id"], "brutor-runtime-key");
    assert_eq!(vs["inputs"][1]["password"], true);
    assert_eq!(
        vs["servers"]["brutor-github-tools"]["headers"]["Authorization"],
        "Bearer ${input:brutor-runtime-key}"
    );
    let gem = read_json(&h.join(".gemini/settings.json"));
    assert_eq!(gem["ui"]["theme"], "GitHub");
    assert_eq!(
        gem["mcpServers"]["brutor-github-tools"]["httpUrl"],
        format!("{gw}/v1/proxy/mcp/mcp-gh")
    );
    let gemini = d["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tool"] == "gemini")
        .unwrap();
    assert!(gemini["shell"].as_array().unwrap().iter().any(|l| {
        l.as_str()
            .unwrap()
            .starts_with("export GOOGLE_GEMINI_BASE_URL=")
    }));

    // Idempotent: a second run changes nothing and backs nothing up.
    let backups = h.join("state/brutor/setup-backups");
    let n = walk(&backups).len();
    let r = run(&host, &["--json", "setup", "--tool", "all", "--yes"]);
    let d = doc(&r, "SetupResult");
    for t in d["tools"].as_array().unwrap() {
        for f in t["files"].as_array().unwrap() {
            assert_eq!(f["action"], "unchanged", "{f}");
        }
    }
    assert_eq!(walk(&backups).len(), n);

    // Undo: every file back, byte for byte.
    let r = run(&host, &["--json", "setup", "--undo", "--yes"]);
    let d = doc(&r, "SetupResult");
    assert_eq!(d["action"], "undo");
    for (p, t) in &before {
        assert_eq!(
            &std::fs::read_to_string(p).unwrap(),
            t,
            "{} restored exactly",
            p.display()
        );
    }
    // Nothing left to undo.
    let r = run(&host, &["--json", "setup", "--undo", "--yes"]);
    assert!(
        doc(&r, "SetupResult")["tools"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_file_setup_created_is_removed_by_undo() {
    let s = gateway(true);
    let host = host_for(&s);
    let h = home(&host);
    let r = run(&host, &["--json", "setup", "--tool", "gemini", "--yes"]);
    assert_eq!(
        doc(&r, "SetupResult")["tools"][0]["files"][0]["action"],
        "created"
    );
    assert!(h.join(".gemini/settings.json").exists());
    let r = run(&host, &["--json", "setup", "--undo", "--yes"]);
    assert_eq!(
        doc(&r, "SetupResult")["tools"][0]["files"][0]["action"],
        "removed"
    );
    assert!(!h.join(".gemini/settings.json").exists());
}

#[test]
fn undo_after_the_user_edited_keeps_their_edit() {
    let s = gateway(true);
    let host = host_for(&s);
    let h = home(&host);
    let p = h.join(".cursor/mcp.json");
    write(&p, "{\"mcpServers\": {}}\n");
    assert_eq!(run(&host, &["setup", "--tool", "cursor", "--yes"]).code, 0);
    let mut v = read_json(&p);
    v["mcpServers"]["later"] = json!({"url": "https://x"});
    write(&p, &serde_json::to_string(&v).unwrap());
    let r = run(&host, &["--json", "setup", "--undo", "--yes"]);
    assert_eq!(
        doc(&r, "SetupResult")["tools"][0]["files"][0]["action"],
        "reverted"
    );
    let v = read_json(&p);
    assert_eq!(v["mcpServers"], json!({"later": {"url": "https://x"}}));
}

#[test]
fn a_member_setup_did_not_write_is_a_conflict_unless_replaced() {
    let s = gateway(true);
    let host = host_for(&s);
    let h = home(&host);
    let p = h.join(".claude/settings.json");
    let mine = "{\"apiKeyHelper\": \"~/bin/my-key.sh\"}\n";
    write(&p, mine);
    let r = run(
        &host,
        &["--json", "setup", "--tool", "claude-code", "--yes"],
    );
    assert_eq!(r.code, 6, "{}", r.err);
    let d = doc(&r, "SetupResult");
    let f = &d["tools"][0]["files"][0];
    assert_eq!(f["action"], "conflict");
    assert_eq!(f["conflicts"], json!(["apiKeyHelper"]));
    assert_eq!(std::fs::read_to_string(&p).unwrap(), mine, "left as it was");
    let r = run(
        &host,
        &[
            "--json",
            "setup",
            "--tool",
            "claude-code",
            "--yes",
            "--replace",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        read_json(&p)["apiKeyHelper"]
            .as_str()
            .unwrap()
            .contains("runtime-key")
    );
    // Undo puts the user's helper back.
    assert_eq!(run(&host, &["setup", "--undo", "--yes"]).code, 0);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), mine);
}

#[test]
fn a_file_that_is_not_plain_json_is_refused_and_left() {
    let s = gateway(true);
    let host = host_for(&s);
    let h = home(&host);
    let p = h.join(".cursor/mcp.json");
    let jsonc = "{\n  // my servers\n  \"mcpServers\": {},\n}\n";
    write(&p, jsonc);
    let r = run(&host, &["--json", "setup", "--tool", "cursor", "--yes"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "invalid_file");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), jsonc);
}

#[test]
fn mcp_connect_writes_one_server() {
    let s = gateway(true);
    let host = host_for(&s);
    let h = home(&host);
    let r = run(
        &host,
        &[
            "--json",
            "mcp",
            "connect",
            "GitHub Tools",
            "--tool",
            "gemini",
            "--yes",
        ],
    );
    let d = doc(&r, "SetupResult");
    assert_eq!(d["action"], "connect");
    let v = read_json(&h.join(".gemini/settings.json"));
    assert_eq!(v["mcpServers"].as_object().unwrap().len(), 1);
    assert!(v["mcpServers"]["brutor-github-tools"].is_object(), "{v}");
    // Model settings are setup's, not connect's.
    assert!(
        !d["tools"][0]["shell"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap().contains("GOOGLE_GEMINI_BASE_URL"))
    );
    let r = run(
        &host,
        &[
            "--json", "mcp", "connect", "nope", "--tool", "gemini", "--yes",
        ],
    );
    assert_eq!(r.code, 5, "{}", r.err);
}

// ------------------------------------------------------------------ skills

type Handler = dyn Fn(&str, &Value) -> Value + Send + Sync;

/// A JSON-RPC server: each request answered by `handler(method, params)`
/// (a `result` or an `error` object), with the request's id; the methods
/// called are recorded.
struct Rpc {
    handler: Arc<Handler>,
    calls: Arc<Mutex<Vec<String>>>,
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
impl Respond for Rpc {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let m = body["method"].as_str().unwrap_or_default().to_owned();
        assert_eq!(
            body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
            "2026-07-28"
        );
        self.calls.lock().unwrap().push(m.clone());
        let answer = (self.handler)(&m, &body["params"]);
        let mut out = json!({"jsonrpc": "2.0", "id": body["id"]});
        if answer.get("code").is_some() {
            out["error"] = answer;
        } else {
            out["result"] = answer;
        }
        // Answered as an event stream, as Streamable HTTP may.
        ResponseTemplate::new(200).set_body_raw(
            format!("event: message\ndata: {out}\n\n"),
            "text/event-stream",
        )
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn sha(b: &[u8]) -> String {
    format!(
        "sha256:{}",
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    )
}

/// A served skill: its files `(path as in the URI, bytes)` and its hash.
#[derive(Clone)]
struct Skill {
    version: String,
    hash: String,
    files: Vec<(String, Vec<u8>)>,
    /// Bytes served instead of a file's own (a tampered answer).
    tamper: Option<String>,
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn entry(s: &Skill) -> Value {
    let base = format!("skill://pdf-tools/{0}/pdf-tools/", s.version);
    json!({
        "uri": format!("{base}SKILL.md"),
        "frontmatter": {"name": "pdf-tools", "description": "PDFs"},
        "resources": s.files.iter().map(|(p, b)| json!({
            "uri": if p.starts_with("skill://") { p.clone() } else { format!("{base}{p}") },
            "digest": sha(b), "size": b.len()
        })).collect::<Vec<_>>(),
        "_meta": {"ai.brutor/skill-version": s.version, "ai.brutor/content-hash": s.hash}
    })
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn skills_gateway(
    skill: Arc<Mutex<Skill>>,
    get_refused: bool,
) -> (Server, Arc<Mutex<Vec<String>>>) {
    let s = gateway(true);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let handler = move |m: &str, p: &Value| -> Value {
        let sk = skill.lock().unwrap().clone();
        match m {
            "skills/list" => json!({"skills": [entry(&sk)]}),
            "skills/get" if get_refused => {
                json!({"code": -32602, "message": "No skill resource is served at x"})
            }
            "skills/get" => json!({"skill": entry(&sk)}),
            "resources/read" => {
                let uri = p["uri"].as_str().unwrap();
                let e = entry(&sk);
                let i = e["resources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|r| r["uri"] == uri)
                    .unwrap();
                let bytes = match (&sk.tamper, i) {
                    (Some(t), 0) => t.as_bytes().to_vec(),
                    _ => sk.files[i].1.clone(),
                };
                match String::from_utf8(bytes.clone()) {
                    Ok(t) => {
                        json!({"contents": [{"uri": uri, "mimeType": "text/markdown", "text": t}]})
                    }
                    Err(_) => {
                        json!({"contents": [{"uri": uri, "mimeType": "application/octet-stream",
                        "blob": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes)}]})
                    }
                }
            }
            _ => json!({"code": -32601, "message": "Method not found"}),
        }
    };
    s.mount(
        Mock::given(method("POST"))
            .and(path(format!("/v1/proxy/mcp/{SKILLS_ID}")))
            .and(header("x-api-key", KEY))
            .and(header("mcp-protocol-version", "2026-07-28"))
            .respond_with(Rpc {
                handler: Arc::new(handler),
                calls: calls.clone(),
            }),
    );
    (s, calls)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn good(version: &str, hash: &str) -> Skill {
    Skill {
        version: version.into(),
        hash: hash.into(),
        files: vec![
            (
                "SKILL.md".into(),
                b"---\nname: pdf-tools\ndescription: PDFs\n---\nUse it.\n".to_vec(),
            ),
            ("scripts/run%20me.py".into(), b"print('hi')\n".to_vec()),
            ("assets/logo.bin".into(), vec![0xff, 0x00, 0xfe]),
        ],
        tamper: None,
    }
}

#[test]
fn skills_install_update_and_uninstall_through_the_extension() {
    let skill = Arc::new(Mutex::new(good("1.0.0", "sha256:aaa")));
    let (s, calls) = skills_gateway(skill.clone(), false);
    let host = host_for(&s);
    let h = home(&host);

    let r = run(&host, &["--json", "skills", "available"]);
    let d = doc(&r, "AvailableSkillList");
    assert_eq!(d["items"][0]["name"], "pdf-tools");
    assert_eq!(d["items"][0]["version"], "1.0.0");
    assert_eq!(d["items"][0]["files"], 3);

    let r = run(&host, &["--json", "skills", "install", "pdf-tools"]);
    let d = doc(&r, "SkillInstall");
    assert_eq!(d["action"], "installed");
    let dir = h.join(".claude/skills/pdf-tools");
    assert!(
        std::fs::read_to_string(dir.join("SKILL.md"))
            .unwrap()
            .contains("Use it.")
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("scripts/run me.py")).unwrap(),
        "print('hi')\n"
    );
    assert_eq!(
        std::fs::read(dir.join("assets/logo.bin")).unwrap(),
        vec![0xff, 0x00, 0xfe]
    );
    assert!(calls.lock().unwrap().contains(&"skills/get".to_owned()));
    let state = read_json(&h.join("state/brutor/installed-skills.json"));
    assert_eq!(state["skills"][0]["content_hash"], "sha256:aaa");
    assert_eq!(state["skills"][0]["source"], "gateway");

    // Nothing changed on the gateway: unchanged.
    let r = run(&host, &["--json", "skills", "update"]);
    assert_eq!(doc(&r, "SkillUpdate")["skills"][0]["action"], "unchanged");

    // A new active version: installed again, whole (the old file is gone).
    let mut v2 = good("1.1.0", "sha256:bbb");
    v2.files.remove(2);
    *skill.lock().unwrap() = v2;
    let r = run(&host, &["--json", "skills", "update"]);
    let d = doc(&r, "SkillUpdate");
    assert_eq!(d["skills"][0]["action"], "updated");
    assert_eq!(d["skills"][0]["to"], "1.1.0");
    assert!(!dir.join("assets/logo.bin").exists());

    let r = run(&host, &["--json", "skills", "uninstall", "pdf-tools"]);
    doc(&r, "SkillUninstall");
    assert!(!dir.exists());
    let r = run(&host, &["--json", "skills", "uninstall", "pdf-tools"]);
    assert_eq!(r.code, 5);
}

#[test]
fn a_version_the_gateway_does_not_serve_is_exit_4() {
    let (s, _) = skills_gateway(Arc::new(Mutex::new(good("1.0.0", "h"))), true);
    let host = host_for(&s);
    let r = run(
        &host,
        &[
            "--json",
            "skills",
            "install",
            "pdf-tools",
            "--tool",
            "agents",
        ],
    );
    assert_eq!(r.code, 4, "{}", r.err);
    assert_eq!(r.error()["error"]["details"]["jsonrpc_code"], -32602);
    assert!(!home(&host).join(".agents/skills/pdf-tools").exists());
}

#[test]
fn the_extension_switched_off_is_exit_12() {
    let s = gateway(false);
    let host = host_for(&s);
    let r = run(&host, &["--json", "skills", "available"]);
    assert_eq!(r.code, 12, "{}", r.err);
}

#[test]
fn an_unknown_skill_is_exit_5_and_a_bad_name_exit_2() {
    let (s, _) = skills_gateway(Arc::new(Mutex::new(good("1.0.0", "h"))), false);
    let host = host_for(&s);
    assert_eq!(run(&host, &["skills", "install", "other"]).code, 5);
    for bad in ["../evil", "Evil", "a/b"] {
        assert_eq!(run(&host, &["skills", "install", bad]).code, 2, "{bad}");
    }
}

/// Adversarial skills: a path that climbs out, a resource outside the
/// skill's URI, a backslash, a file whose bytes are not its digest. Each is
/// refused and nothing is written.
#[test]
fn adversarial_skills_are_refused_and_nothing_is_written() {
    let cases: Vec<(&str, Skill)> = vec![
        (
            "climb",
            Skill {
                files: vec![
                    ("SKILL.md".into(), b"x".to_vec()),
                    ("%2e%2e/%2e%2e/escape.txt".into(), b"pwned".to_vec()),
                ],
                ..good("1.0.0", "h")
            },
        ),
        (
            "absolute-outside",
            Skill {
                files: vec![
                    ("SKILL.md".into(), b"x".to_vec()),
                    ("skill://other/1.0.0/other/x.md".into(), b"x".to_vec()),
                ],
                ..good("1.0.0", "h")
            },
        ),
        (
            "backslash",
            Skill {
                files: vec![
                    ("SKILL.md".into(), b"x".to_vec()),
                    ("..%5C..%5Cx.txt".into(), b"x".to_vec()),
                ],
                ..good("1.0.0", "h")
            },
        ),
        (
            "case-duplicate",
            Skill {
                files: vec![
                    ("SKILL.md".into(), b"x".to_vec()),
                    ("skill.md".into(), b"y".to_vec()),
                ],
                ..good("1.0.0", "h")
            },
        ),
        (
            "tampered",
            Skill {
                tamper: Some("not the bytes the digest names".into()),
                ..good("1.0.0", "h")
            },
        ),
        (
            "no-skill-md",
            Skill {
                files: vec![("README.md".into(), b"x".to_vec())],
                ..good("1.0.0", "h")
            },
        ),
    ];
    for (name, skill) in cases {
        let (s, _) = skills_gateway(Arc::new(Mutex::new(skill)), false);
        let host = host_for(&s);
        let h = home(&host);
        let r = run(&host, &["--json", "skills", "install", "pdf-tools"]);
        assert_eq!(r.code, 1, "{name}: {}", r.err);
        assert_eq!(r.error()["error"]["code"], "invalid_response", "{name}");
        let skills = h.join(".claude/skills");
        assert!(
            walk(&skills).is_empty(),
            "{name}: wrote {:?}",
            walk(&skills)
        );
        assert!(
            !h.join("escape.txt").exists() && !h.join(".claude/escape.txt").exists(),
            "{name}"
        );
        assert!(
            !h.join("state/brutor/installed-skills.json").exists(),
            "{name}"
        );
    }
}

#[test]
fn a_directory_brutor_did_not_install_is_left() {
    let (s, _) = skills_gateway(Arc::new(Mutex::new(good("1.0.0", "h"))), false);
    let host = host_for(&s);
    let mine = home(&host).join(".claude/skills/pdf-tools/SKILL.md");
    write(&mine, "my own");
    let r = run(&host, &["--json", "skills", "install", "pdf-tools"]);
    assert_eq!(r.code, 6, "{}", r.err);
    assert_eq!(std::fs::read_to_string(&mine).unwrap(), "my own");
}

/// The runtime commands need no administrator: they never ask the control
/// plane anything, even when one answers at the profile's URL.
#[test]
fn the_developer_side_never_asks_the_control_plane() {
    let (s, _) = skills_gateway(Arc::new(Mutex::new(good("1.0.0", "h"))), false);
    s.mount(
        Mock::given(method("GET"))
            .and(path("/auth/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(auth_info("community"))),
    );
    s.mount(
        Mock::given(method("GET"))
            .and(path("/version"))
            .respond_with(ResponseTemplate::new(200).set_body_json(version_doc(
                "0",
                "community",
                "x",
            ))),
    );
    let host = host_for(&s);
    for args in [
        &["--json", "mcp", "available"][..],
        &["--json", "models", "available"],
        &["--json", "skills", "available"],
        &["--json", "setup", "--tool", "gemini", "--dry-run"],
    ] {
        assert_eq!(run(&host, args).code, 0, "{args:?}");
    }
    assert!(s.requests_to("/auth/info").is_empty() && s.requests_to("/version").is_empty());
    assert_eq!(s.requests_to("/v1/proxy/mcp").len(), 3);
}

/// At a terminal a person is asked first; a "no" writes nothing. A key in
/// the environment that would shadow the helper is named.
#[test]
fn setup_asks_a_person_and_names_a_key_that_shadows_the_helper() {
    let s = gateway(true);
    let host = host_for(&s)
        .with_env("ANTHROPIC_API_KEY", "sk-ant-elsewhere")
        .with_stdin(&[])
        .interactive();
    let settings = home(&host).join(".claude/settings.json");
    host.answers.lock().unwrap().push_back("n".into());
    let r = run(&host, &["setup", "--tool", "claude-code"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(!settings.exists());
    host.answers.lock().unwrap().push_back("y".into());
    let r = run(&host, &["--json", "setup", "--tool", "claude-code"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let notes = r.json()["tools"][0]["notes"].to_string();
    assert!(notes.contains("ANTHROPIC_API_KEY"), "{notes}");
    assert!(settings.exists());
    // The key stays where it was, and the profile is as it was.
    assert_eq!(
        host.keychain()
            .get(CredentialKind::Runtime, &format!("local@{}", s.uri()))
            .as_deref(),
        Some(KEY)
    );
    assert!(!host.keychain().is_empty());
    assert!(host.config_text().contains("[profiles.local]"));
}
