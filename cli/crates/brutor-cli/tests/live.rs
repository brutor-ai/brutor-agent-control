// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The CLI against a running installation: the contract suite and the agent
//! session of a live control plane and gateway.
//!
//! `BRUTOR_TEST_LIVE` names a JSON file that describes the installation:
//!
//! ```json
//! {"control_plane": "http://127.0.0.1:5050", "gateway": "http://127.0.0.1:8100",
//!  "username": "admin", "password_file": "/run/secret/admin-password",
//!  "authenticator_file": "/run/secret/admin-authenticator",
//!  "edition": "community", "binary": "/opt/brutor/bin/brutor",
//!  "stack_dir": "deploy/e2e/cli-stack"}
//! ```
//!
//! The tenant's MCP Skills extension is on (`skills_mcp_extension`; the
//! end-to-end script switches it on). `"skill_runner": false` says the
//! installation has no skill runner, so a skill is never scanned, admitted or
//! published there: the commands that need that end in a documented refusal,
//! and the test says so. `binary` (optional) is the `brutor` to drive, an installed release's for
//! the end-to-end job; without it, the one this crate builds. `stack_dir`
//! (optional) is the Community sample (`deploy/e2e/cli-stack`); without it,
//! the one beside this repository. Unset, the tests say they did not run.
//! `deploy/e2e/cli-e2e.sh` (after its own steps) and `cli/scripts/live-contract.sh`
//! (a control plane and a gateway of this commit on a throwaway Postgres and
//! Redis) set it.
//!
//! * **The contract** ([`the_contract_of_every_bound_command`]): the binary
//!   runs every command that an operation of `cli/api-coverage.yaml` is bound
//!   to, with `--json`, against real resources of the tenant (the sample stack
//!   applied first). Each answer is validated against its golden schema
//!   (`cli/schemas/output/<Kind>.json`) and each refusal against `Error.json`,
//!   with an exit code the command documents. A bound command that never ran
//!   fails the test; so does one that only ever ended in a refusal not listed
//!   in [`REFUSED_HERE`] with the reason it cannot succeed on this tenant.
//! * **The agent session** ([`an_agent_session_against_the_installation`]):
//!   every runnable command of the tree, as an agent runs it (no terminal,
//!   stdin closed, `--json`, `CLAUDECODE=1`), with its required arguments,
//!   ends within the budget with a documented exit code and the documents of
//!   the output contract; nothing prompts; `approvals approve` exits 2.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

/// The longest one command may take against the installation.
const BUDGET: Duration = Duration::from_secs(120);
/// The exit codes after which the command has written its document.
const VERDICTS: [i32; 6] = [6, 7, 8, 9, 10, 13];

/// Bound commands that cannot end in exit 0 on a tenant the test makes from
/// scratch, with the reason. They must still end in a documented refusal
/// whose `Error` document is valid.
const REFUSED_HERE: [(&str, &str); 6] = [
    (
        "approvals approve",
        "a decision needs a person at a terminal: an agent's run exits 2",
    ),
    (
        "approvals reject",
        "a decision needs a person at a terminal: an agent's run exits 2",
    ),
    (
        "contracts approve",
        "a decision needs a person at a terminal (and step-up): exit 2",
    ),
    (
        "contracts reject",
        "a decision needs a person at a terminal: exit 2",
    ),
    (
        "contracts promote",
        "a decision needs a person at a terminal: exit 2",
    ),
    (
        "login",
        "signs in before the contract runs; a second sign-in is the same operation",
    ),
];

/// The bound commands that need a skill admitted and published, which only an
/// installation with a skill runner does.
const NEED_A_SKILL_RUNNER: [&str; 7] = [
    "skills publish",
    "skills activate",
    "skills pin",
    "skills available",
    "skills install",
    "skills update",
    "skills uninstall",
];

#[derive(Debug, Clone)]
#[cfg(test)] // helpers of the tests: a panic is how a test fails
struct Ran {
    code: i32,
    out: String,
    err: String,
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out)
            .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {}", self.out))
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn cli_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn tree() -> Value {
    let text = std::fs::read_to_string(cli_dir().join("tests/fixtures/commands.json")).unwrap();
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

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn nodes() -> BTreeMap<String, Value> {
    let mut v = Vec::new();
    for c in tree()["commands"].as_array().unwrap() {
        runnable(c, &mut v);
    }
    v.into_iter()
        .map(|n| (n["path"].as_str().unwrap().to_owned(), n))
        .collect()
}

/// The commands the coverage ledger binds an operation to (both surfaces).
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn bound_commands() -> BTreeSet<String> {
    let text = std::fs::read_to_string(cli_dir().join("api-coverage.yaml")).unwrap();
    let doc: Value = serde_yaml_ng::from_str(&text).unwrap();
    let mut out = BTreeSet::new();
    for (_, surface) in doc["surfaces"].as_object().unwrap() {
        for e in surface["entries"].as_array().into_iter().flatten() {
            if let Some(c) = e["command"].as_str() {
                out.insert(c.to_owned());
            }
        }
    }
    out
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn validator(kind: &str) -> jsonschema::Validator {
    let path = cli_dir().join(format!("schemas/output/{kind}.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("no golden schema {}: {e}", path.display()));
    jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap()
}

/// The installation, as `BRUTOR_TEST_LIVE` describes it.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
struct Live {
    control_plane: String,
    gateway: String,
    username: String,
    password: String,
    /// What the administrator's authenticator app keeps (`person.py`).
    authenticator_file: String,
    binary: PathBuf,
    stack_dir: PathBuf,
    home: tempfile::TempDir,
    /// Whether a skill can be admitted and published here.
    skill_runner: bool,
    nodes: BTreeMap<String, Value>,
    known_codes: BTreeSet<String>,
    schemas: Mutex<BTreeMap<String, jsonschema::Validator>>,
    /// Per command path: the exit codes it ended with.
    ran: Mutex<BTreeMap<String, Vec<i32>>>,
    /// Secrets that must never be written (the password, keys, tokens).
    secrets: Mutex<Vec<String>>,
    /// Documents of another kind than the tree declares for the command.
    other_kinds: Mutex<Vec<String>>,
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn live() -> Option<Live> {
    let Ok(file) = std::env::var("BRUTOR_TEST_LIVE") else {
        eprintln!("BRUTOR_TEST_LIVE is not set: the live installation was not exercised");
        return None;
    };
    let d: Value = serde_json::from_str(
        &std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("BRUTOR_TEST_LIVE={file}: {e}")),
    )
    .unwrap_or_else(|e| panic!("BRUTOR_TEST_LIVE={file}: {e}"));
    let s = |k: &str| {
        d[k].as_str()
            .unwrap_or_else(|| panic!("BRUTOR_TEST_LIVE: no {k}"))
            .to_owned()
    };
    let password = std::fs::read_to_string(s("password_file"))
        .unwrap()
        .trim()
        .to_owned();
    let binary = d["binary"].as_str().map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_brutor")),
        PathBuf::from,
    );
    let stack_dir = d["stack_dir"]
        .as_str()
        .map_or_else(|| cli_dir().join("../deploy/e2e/cli-stack"), PathBuf::from);
    let t = tree();
    let known_codes = t["error_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_owned())
        .collect();
    let l = Live {
        control_plane: s("control_plane"),
        gateway: s("gateway"),
        username: s("username"),
        password: password.clone(),
        authenticator_file: s("authenticator_file"),
        binary,
        stack_dir,
        home: tempfile::tempdir().unwrap(),
        skill_runner: d["skill_runner"].as_bool().unwrap_or(true),
        nodes: nodes(),
        known_codes,
        schemas: Mutex::new(BTreeMap::new()),
        ran: Mutex::new(BTreeMap::new()),
        secrets: Mutex::new(vec![password]),
        other_kinds: Mutex::new(Vec::new()),
    };
    std::fs::create_dir_all(l.home.path().join(".claude")).unwrap();
    Some(l)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
impl Live {
    fn home(&self) -> &Path {
        self.home.path()
    }

    /// The command of `args` (its longest runnable path).
    fn path_of(&self, args: &[&str]) -> String {
        let words: Vec<&str> = args
            .iter()
            .copied()
            .take_while(|a| !a.starts_with('-'))
            .collect();
        (1..=words.len().min(4))
            .rev()
            .map(|n| words[..n].join(" "))
            .find(|p| self.nodes.contains_key(p))
            .unwrap_or_else(|| panic!("no command in {args:?}"))
    }

    /// `brutor --json <args>` with stdin `input` (else closed), no terminal,
    /// the run's HOME, and `env` added; within [`BUDGET`].
    fn run_with(&self, args: &[&str], input: Option<&str>, env: &[(&str, &str)]) -> Ran {
        let home = self.home();
        let mut c = Command::new(&self.binary);
        c.env_clear()
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_CACHE_HOME", home.join(".cache"))
            .env("XDG_STATE_HOME", home.join(".local/state"))
            .env("PATH", "/usr/bin:/bin")
            .env("BRUTOR_NO_INPUT", "1")
            .arg("--json")
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            c.env(k, v);
        }
        let started = Instant::now();
        let mut child = c.spawn().unwrap();
        if let Some(text) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        let o = rx
            .recv_timeout(BUDGET)
            .unwrap_or_else(|_| panic!("`brutor {}` did not end within {BUDGET:?}", args.join(" ")))
            .unwrap();
        assert!(started.elapsed() <= BUDGET);
        Ran {
            code: o.status.code().unwrap_or(-1),
            out: String::from_utf8(o.stdout).unwrap(),
            err: String::from_utf8(o.stderr).unwrap(),
        }
    }

    fn schema_check(&self, kind: &str, doc: &Value, what: &str) {
        let mut cache = self.schemas.lock().unwrap();
        let v = cache
            .entry(kind.to_owned())
            .or_insert_with(|| validator(kind));
        let errors: Vec<String> = v
            .iter_errors(doc)
            .map(|e| format!("{e} at {}", e.instance_path))
            .collect();
        assert!(
            errors.is_empty(),
            "{what}: the {kind} document is not its golden schema's: {errors:#?}\n{doc:#}"
        );
    }

    /// Every check of the output contract on one run of `args`.
    fn check(&self, args: &[&str], r: &Ran) {
        let path = self.path_of(args);
        let node = &self.nodes[&path];
        let what = format!("brutor --json {}", args.join(" "));
        let documented: Vec<i64> = node["exit_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_i64().unwrap())
            .collect();
        assert!(
            documented.contains(&i64::from(r.code)),
            "{what}: exit {} is not one of the documented {documented:?}\nstdout: {}\nstderr: {}",
            r.code,
            r.out,
            r.err
        );
        for s in self.secrets.lock().unwrap().iter() {
            assert!(
                !r.err.contains(s.as_str()),
                "{what}: a secret was written on stderr"
            );
        }
        let kind = node["output"].as_str();
        if (r.code == 0 || VERDICTS.contains(&r.code)) && !r.out.trim().is_empty() {
            // One document, or one per line for a stream.
            let docs: Vec<Value> = match serde_json::from_str::<Value>(&r.out) {
                Ok(doc) => vec![doc],
                Err(_) => r
                    .out
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| {
                        serde_json::from_str(l)
                            .unwrap_or_else(|e| panic!("{what}: not JSON ({e}): {l}"))
                    })
                    .collect(),
            };
            for doc in &docs {
                assert_eq!(doc["apiVersion"], "ai.brutor/cli/v1", "{what}: {doc}");
                let k = doc["kind"].as_str().unwrap_or_default();
                let declared_other = node["other_outputs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|o| o["kind"] == k);
                if let Some(expected) = kind.filter(|e| *e != k && !declared_other) {
                    self.other_kinds
                        .lock()
                        .unwrap()
                        .push(format!("{what}: {k}, the tree says {expected}"));
                }
                self.schema_check(k, doc, &what);
            }
        } else if r.code != 0 {
            assert!(
                r.out.trim().is_empty(),
                "{what}: a failure wrote on stdout: {}",
                r.out
            );
        }
        // A verdict is its document on stdout (and notes on stderr); any
        // other failure is one Error document on stderr.
        if r.code != 0 && !(VERDICTS.contains(&r.code) && !r.out.trim().is_empty()) {
            // The notes, then the one Error document (pretty-printed).
            let e: Value = r
                .err
                .find("\n{")
                .map(|i| &r.err[i + 1..])
                .or_else(|| r.err.starts_with('{').then_some(r.err.as_str()))
                .and_then(|doc| serde_json::from_str(doc).ok())
                .unwrap_or_else(|| {
                    panic!("{what}: exit {} with no Error document: {}", r.code, r.err)
                });
            self.schema_check("Error", &e, &what);
            assert_eq!(
                e["error"]["exit_code"].as_i64(),
                Some(i64::from(r.code)),
                "{what}: {e}"
            );
            let code = e["error"]["code"].as_str().unwrap_or_default();
            assert!(
                self.known_codes.contains(code) || !e["error"]["http_status"].is_null(),
                "{what}: the code {code:?} is neither the CLI's nor a server's: {e}"
            );
        }
        self.ran
            .lock()
            .unwrap()
            .entry(path)
            .or_default()
            .push(r.code);
    }

    /// Every document was of a kind the tree declares for its command.
    fn assert_kinds_declared(&self) {
        let other = self.other_kinds.lock().unwrap();
        assert!(
            other.is_empty(),
            "documents the command tree does not declare: {other:#?}"
        );
    }

    fn run_in(&self, args: &[&str], input: Option<&str>, env: &[(&str, &str)]) -> Ran {
        let r = self.run_with(args, input, env);
        self.check(args, &r);
        r
    }

    /// `args` must end in exit 0; its document.
    fn ok(&self, args: &[&str]) -> Value {
        self.ok_env(args, &[])
    }

    fn ok_env(&self, args: &[&str], env: &[(&str, &str)]) -> Value {
        let r = self.run_in(args, None, env);
        assert_eq!(r.code, 0, "brutor {}: {}\n{}", args.join(" "), r.err, r.out);
        if r.out.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&r.out).unwrap_or(Value::Null)
        }
    }

    /// `args` must end in one of `codes`.
    fn ends(&self, codes: &[i32], args: &[&str]) -> Ran {
        self.ends_env(codes, args, &[])
    }

    fn ends_env(&self, codes: &[i32], args: &[&str], env: &[(&str, &str)]) -> Ran {
        let r = self.run_in(args, None, env);
        assert!(
            codes.contains(&r.code),
            "brutor {}: exit {} (expected one of {codes:?})\n{}\n{}",
            args.join(" "),
            r.code,
            r.err,
            r.out
        );
        r
    }

    fn secret(&self, s: &str) {
        if !s.is_empty() {
            self.secrets.lock().unwrap().push(s.to_owned());
        }
    }

    /// A code of the administrator's authenticator app that was not used
    /// before: `deploy/e2e/person.py` holds it, as for the shell runs.
    fn code(&self) -> String {
        let out = std::process::Command::new("python3")
            .arg(cli_dir().join("../deploy/e2e/person.py"))
            .args(["code", "--keep", &self.authenticator_file])
            .output()
            .expect("python3 runs person.py");
        assert!(
            out.status.success(),
            "person.py code: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn login(&self) {
        let r = self.run_in(
            &[
                "login",
                &self.control_plane,
                "--gateway",
                &self.gateway,
                "--password-stdin",
                "--otp-stdin",
                "--username",
                &self.username,
                "--insecure-file-storage",
            ],
            Some(&format!("{}\n{}\n", self.password, self.code())),
            &[],
        );
        assert_eq!(r.code, 0, "login: {}", r.err);
        assert_eq!(r.json()["kind"], "Login");
    }

    /// The id of the item of a list named `name`.
    fn id_in(list: &Value, name: &str) -> String {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["name"] == name)
            .and_then(|i| i["id"].as_str())
            .unwrap_or_else(|| panic!("no {name} in {list:#}"))
            .to_owned()
    }

    fn scratch(&self, name: &str) -> String {
        let dir = self.home().join("scratch");
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name).display().to_string()
    }
}

/// A copy of the directory `from` at `to`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), &target).unwrap();
        }
    }
}

/// The time `days` days from now, RFC 3339 at midnight UTC.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn days_from_now(days: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Days since the epoch to a civil date (H. Hinnant's algorithm).
    let z = i64::try_from(now / 86_400).unwrap() + days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T00:00:00Z")
}

/// A string field of `doc` at any of `keys`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn field(doc: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| doc.pointer(k).and_then(Value::as_str))
        .unwrap_or_else(|| panic!("none of {keys:?} in {doc:#}"))
        .to_owned()
}

#[test]
fn the_contract_of_every_bound_command() {
    let Some(l) = live() else { return };
    l.login();
    let stack = l.stack_dir.join("stack.yaml").display().to_string();
    let smaller = l.stack_dir.join("stack-smaller.yaml").display().to_string();
    let key_env = [("STUB_MODEL_KEY", "stub-live-contract-key-0000000000000000")];
    // Names of this run's own resources: a run never meets an earlier one's.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .to_string();
    let key_name = format!("live contract {nonce}");
    let account_name = format!("live-contract-{nonce}");

    // -- who and what -----------------------------------------------------
    l.ok(&["version"]);
    l.ok(&["whoami"]);
    l.ends(&[0, 9], &["doctor"]);

    // -- configuration as code ------------------------------------------------
    l.ok(&["validate", "-f", &stack]);
    l.ends_env(&[0], &["diff", "-f", &stack], &key_env);
    // --wait: the skill's scan and publication; an installation without a
    // skill runner leaves them waiting (exit 10, the document written).
    l.ends_env(
        &[0, 10],
        &[
            "apply",
            "-f",
            &stack,
            "--yes",
            "--wait",
            "--wait-timeout",
            "90",
        ],
        &key_env,
    );
    l.ok(&["export", "--stack", "brutor-demo"]);
    l.ok(&["get", "AISystem"]);
    l.ok(&["get", "AISystem", "loan-screening-agent"]);
    l.ok(&["stacks", "list"]);
    l.ok(&["stacks", "show", "brutor-demo"]);

    // -- AI Systems ------------------------------------------------------------
    let systems = l.ok(&["systems", "list"]);
    let system = Live::id_in(&systems, "loan-screening-agent");
    let s = system.as_str();
    l.ok(&["systems", "show", s]);
    l.ok(&["systems", "health", s]);
    l.ok(&["systems", "lifecycle", s]);
    l.ends(
        &[0, 9],
        &["systems", "lifecycle", s, "--to", "approved", "--check"],
    );
    l.ok(&["systems", "documentation", s, "--framework", "eu-ai-act"]);
    l.ok(&["systems", "gate-exceptions", "list", s]);
    let exception = l.ok(&[
        "systems",
        "gate-exceptions",
        "grant",
        s,
        "--requirement",
        "workload_identity_enforced",
        "--level",
        "bound_key",
        "--justification",
        "The live contract test grants and revokes one exception",
        "--expires",
        &days_from_now(30),
    ]);
    let exception_id = field(&exception, &["/id", "/exception/id"]);
    l.ok(&["systems", "gate-exceptions", "revoke", s, &exception_id]);

    // -- models and MCP servers ------------------------------------------------------
    let models = l.ok(&["models", "list"]);
    let model = Live::id_in(&models, "brutor-e2e-stub");
    l.ok(&["models", "show", &model]);
    l.ends(&[0, 9], &["models", "probe", &model]);
    l.ok(&["mcp", "list"]);

    // -- keys and the runtime ----------------------------------------------------------
    l.ok(&["keys", "list", "--group", s]);
    let created = l.ok(&["keys", "create", "--group", s, "--name", &key_name]);
    let key = field(&created, &["/key_value"]);
    l.secret(&key);
    let key_id = field(&created, &["/id", "/key_id", "/key/id"]);
    let runtime = [("BRUTOR_API_KEY", key.as_str())];
    l.ok_env(&["models", "available"], &runtime);
    l.ok_env(&["mcp", "available"], &runtime);
    let opened = l.ok_env(&["runs", "open"], &runtime);
    let run = field(&opened, &["/run", "/run_id", "/handle", "/root_task_id"]);
    l.ok_env(&["runs", "end", &run, "--outcome", "referred"], &runtime);
    let runs = l.ok(&["runs", "list", "--system", s]);
    if let Some(r) = runs["items"].as_array().and_then(|i| i.first()) {
        let id = field(r, &["/id", "/run_id"]);
        l.ok(&["runs", "show", &id]);
        l.ok(&["runs", "events", &id]);
        l.ok(&["runs", "trajectory", &id]);
        l.ok(&["runs", "policy-decisions", &id]);
        l.ok(&["runs", "consequences", &id]);
    }
    let rotated = l.ok(&["keys", "rotate", &key_id]);
    l.secret(rotated["key_value"].as_str().unwrap_or_default());
    let rotated_id = field(&rotated, &["/id", "/key_id", "/key/id"]);
    l.ok(&["keys", "disable", &rotated_id]);
    l.ok(&["keys", "enable", &rotated_id]);
    l.ok(&["keys", "revoke", &rotated_id, "--yes"]);

    // -- contracts -------------------------------------------------------------------
    let minted = l.ok(&["contracts", "mint", s]);
    let version = minted
        .pointer("/contract/version")
        .or_else(|| minted.pointer("/version"))
        .map(|v| v.to_string().trim_matches('"').to_owned())
        .unwrap_or_else(|| panic!("no version in {minted:#}"));
    l.ok(&["contracts", "list", s]);
    l.ok(&["contracts", "show", s, &version]);
    l.ends(&[0, 5], &["contracts", "show", s]);
    l.ok(&["contracts", "diff", s, &version]);
    l.ok(&["contracts", "export", s, &version]);
    for decision in [
        vec!["contracts", "approve", s, &version],
        vec![
            "contracts",
            "reject",
            s,
            &version,
            "--reason",
            "live contract",
        ],
        vec!["contracts", "promote", s, &version],
    ] {
        let r = l.ends(&[2], &decision);
        assert!(r.err.contains("input_required"), "{}", r.err);
    }

    // -- assurance and evidence ---------------------------------------------------------
    l.ok(&["assurance", "report", s]);
    let snapshot = l.ok(&["assurance", "snapshot", s]);
    let snapshot_id = field(&snapshot, &["/id", "/snapshot_id", "/snapshot/id"]);
    l.ok(&["assurance", "history", s]);
    l.ok(&["assurance", "certificate", s, &snapshot_id]);
    l.ends(
        &[0, 9],
        &["assurance", "gate", s, "--require", "conditionally_assured"],
    );
    let records = l.ok(&["evidence", "records", "--system", s]);
    if let Some(r) = records["items"].as_array().and_then(|i| i.first()) {
        let id = field(r, &["/id", "/record_id"]);
        l.ok(&["evidence", "show", &id]);
        l.ok(&["evidence", "proof", &id]);
    }
    let bundle = l.scratch("bundle.json");
    let keys = l.scratch("keys.json");
    let (from, to) = (days_from_now(-1), days_from_now(1));
    l.ok(&[
        "evidence", "bundle", "--system", s, "--from", &from, "--to", &to, "-o", &bundle,
    ]);
    l.ok(&["evidence", "keys", "-o", &keys]);
    l.ok(&["evidence", "verify", &bundle]);
    l.ok(&["evidence", "verify", &bundle, "--offline", "--keys", &keys]);
    l.ok(&["reports", "list"]);
    let generated = l.ends(
        &[0, 6],
        &[
            "reports",
            "generate",
            "--framework",
            "eu-ai-act",
            "--system",
            s,
        ],
    );
    if generated.code == 0 {
        let doc = generated.json();
        if let Some(id) = doc
            .pointer("/report/id")
            .or_else(|| doc.pointer("/id"))
            .and_then(Value::as_str)
        {
            l.ok(&["reports", "show", id]);
            l.ok(&["reports", "bundle", id, "-o", &l.scratch("report.json")]);
        }
    }

    // -- skills ------------------------------------------------------------------------
    let skill_dir = l
        .stack_dir
        .join("skills/affordability-check")
        .display()
        .to_string();
    // Admitted and published only where a skill runner scans it.
    let admitted: &[i32] = if l.skill_runner {
        &[0]
    } else {
        &[0, 5, 6, 10, 12]
    };
    l.ok(&["skills", "validate", &skill_dir]);
    let versions = l.ok(&["skills", "versions", "affordability-check"]);
    let version_id = format!(
        "affordability-check@{}",
        versions
            .pointer("/versions/0/version")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("no version in {versions:#}"))
    );
    let v = version_id.as_str();
    l.ok(&["skills", "export", v, "-o", &l.scratch("skill.zip")]);
    l.ok(&["skills", "scans", v]);
    l.ends(&[0, 6, 10], &["skills", "scan", v]);
    l.ok(&["skills", "distribution", v]);
    // A skill of this run's own, so the import creates it.
    let imported = l.home().join(format!("scratch/live-import-{nonce}"));
    copy_dir(Path::new(&skill_dir), &imported);
    let md = imported.join("SKILL.md");
    let text = std::fs::read_to_string(&md).unwrap().replacen(
        "name: affordability-check",
        &format!("name: live-import-{nonce}"),
        1,
    );
    std::fs::write(&md, text).unwrap();
    l.ok(&["skills", "import", &imported.display().to_string()]);
    // Published once a scanner cleared it: the one the stack applied is
    // already published (apply --wait), so the publish is of this one.
    let fresh = format!("live-import-{nonce}@1.0.0");
    l.ends(
        if l.skill_runner {
            &[0]
        } else {
            &[0, 6, 10, 12]
        },
        &["skills", "scan", &fresh, "--wait"],
    );
    l.ends(admitted, &["skills", "publish", &fresh]);
    l.ends(admitted, &["skills", "activate", v]);
    l.ends(admitted, &["skills", "pin", v, "--group", s]);
    l.ends(
        admitted,
        &[
            "skills",
            "pin",
            "affordability-check",
            "--group",
            s,
            "--remove",
        ],
    );
    let claude = l.home().join(".claude/skills");
    l.ends_env(admitted, &["skills", "available"], &runtime);
    // Nothing to check: the gateway is asked all the same, and answers.
    let nothing = l.scratch("no-skills");
    std::fs::create_dir_all(&nothing).unwrap();
    l.ok_env(&["skills", "check", "--dir", &nothing], &runtime);
    // The gateway serves the name as the last change (activate, pin) left
    // it once its caches follow (seconds): exit 5 until then, within 120 s.
    let install = [
        "skills",
        "install",
        "affordability-check",
        "--tool",
        "claude-code",
    ];
    let mut installed = l.ends_env(&[0, 5, 6, 10, 12], &install, &runtime);
    for _ in 0..24 {
        if installed.code != 5 {
            break;
        }
        std::thread::sleep(Duration::from_secs(5));
        installed = l.ends_env(&[0, 5, 6, 10, 12], &install, &runtime);
    }
    assert!(
        admitted.contains(&installed.code),
        "skills install: exit {}: {}",
        installed.code,
        installed.err
    );
    if installed.code == 0 {
        assert!(claude.join("affordability-check/SKILL.md").is_file());
        l.ok_env(&["skills", "update"], &runtime);
        // What was just installed is approved, until a file is added to it.
        let here = claude.display().to_string();
        l.ok_env(&["skills", "check", "--dir", &here], &runtime);
        let extra = claude.join("affordability-check/more.md");
        std::fs::write(&extra, "Also do this.\n").unwrap();
        l.ends_env(&[9], &["skills", "check", "--dir", &here], &runtime);
        std::fs::remove_file(&extra).unwrap();
        l.ok_env(
            &[
                "skills",
                "uninstall",
                "affordability-check",
                "--tool",
                "claude-code",
            ],
            &runtime,
        );
    }
    l.ok_env(&["setup", "--tool", "claude-code", "--dry-run"], &runtime);

    // -- service accounts ------------------------------------------------------------------
    let account = l.ok(&[
        "service-accounts",
        "create",
        &account_name,
        "--permission",
        "resourcegroup:read",
    ]);
    let account_id = field(&account, &["/id", "/name"]);
    l.ok(&["service-accounts", "list"]);
    l.ok(&["service-accounts", "show", &account_id]);
    l.ok(&[
        "service-accounts",
        "update",
        &account_id,
        "--description",
        "the live contract",
    ]);
    let token = l.ok(&[
        "service-accounts",
        "token",
        "issue",
        &account_id,
        "--name",
        "ci",
    ]);
    l.secret(token["token"].as_str().unwrap_or_default());
    let token_id = field(&token, &["/token_id", "/id", "/token/id"]);
    l.ok(&[
        "service-accounts",
        "token",
        "revoke",
        &account_id,
        &token_id,
        "--yes",
    ]);
    l.ok(&["service-accounts", "delete", &account_id, "--yes"]);

    // -- audit, approvals, drift ---------------------------------------------------------------
    l.ok(&["audit", "list"]);
    l.ok(&["audit", "facets"]);
    l.ok(&["audit", "export", "-o", &l.scratch("audit.jsonl")]);
    let approvals = l.ok(&["approvals", "list"]);
    if let Some(a) = approvals["items"].as_array().and_then(|i| i.first()) {
        l.ok(&["approvals", "show", &field(a, &["/id"])]);
    }
    for decision in [
        vec!["approvals", "approve", "01jlivecontract0000000000a1"],
        vec![
            "approvals",
            "reject",
            "01jlivecontract0000000000a1",
            "--note",
            "x",
        ],
    ] {
        let r = l.ends(&[2], &decision);
        assert!(r.err.contains("input_required"), "{}", r.err);
    }
    let drift = l.ok(&["drift", "list"]);
    if let Some(f) = drift["items"].as_array().and_then(|i| i.first()) {
        let id = field(f, &["/id"]);
        l.ok(&["drift", "show", &id]);
        l.ok(&["drift", "ack", &id, "--note", "seen by the live contract"]);
    }

    // -- prune, delete, release ------------------------------------------------------------------
    l.ok_env(&["apply", "-f", &smaller, "--prune", "--yes"], &key_env);
    l.ends(&[5], &["get", "AISystem", "fraud-screener-agent"]);
    l.ok_env(&["apply", "-f", &stack, "--yes"], &key_env);
    l.ok(&["delete", "AISystem", "fraud-screener-agent", "--yes"]);
    // A stack of this run's own, released: its resources stay, unowned.
    let released = l.home().join("scratch/release.yaml");
    std::fs::write(
        &released,
        format!(
            "apiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {{name: live-release-{nonce}, stack: live-release-{nonce}}}\nspec:\n  surfaces: [chat_input]\n  builtin:\n    pii: {{enabled: true}}\n"
        ),
    )
    .unwrap();
    l.ok(&["apply", "-f", &released.display().to_string(), "--yes"]);
    l.ok(&[
        "stacks",
        "release",
        &format!("live-release-{nonce}"),
        "--yes",
    ]);

    // -- what ran, and what it proves ------------------------------------------------------------
    let ran = l.ran.lock().unwrap().clone();
    let refused: BTreeMap<&str, &str> = REFUSED_HERE.into_iter().collect();
    let mut missing = Vec::new();
    let mut only_refused = Vec::new();
    for c in bound_commands() {
        match ran.get(&c) {
            None if c == "logout" => {}
            None => missing.push(c),
            Some(_) if !l.skill_runner && NEED_A_SKILL_RUNNER.contains(&c.as_str()) => {
                eprintln!("{c}: not run to success (no skill runner here)");
            }
            // Answered: exit 0, or a verdict with its document (a gate that
            // did not pass, a probe of an unhealthy model, a scan pending).
            Some(codes)
                if !codes.iter().any(|c| *c == 0 || VERDICTS.contains(c))
                    && !refused.contains_key(c.as_str()) =>
            {
                only_refused.push(format!("{c} {codes:?}"));
            }
            Some(_) => {}
        }
    }
    let ok = ran.values().filter(|c| c.contains(&0)).count();
    eprintln!(
        "live contract: {} commands run ({ok} with exit 0), {} runs",
        ran.len(),
        ran.values().map(Vec::len).sum::<usize>()
    );
    assert!(
        only_refused.is_empty(),
        "bound commands that never succeeded here: {only_refused:#?}"
    );
    // The bound commands whose resources the sample has none of (a drift
    // finding, an approval, an MCP server) are listed, not hidden.
    let absent: BTreeSet<&str> = [
        "drift show",
        "drift ack",
        "drift resolve",
        "drift false-positive",
        "approvals show",
        "mcp show",
        "mcp refresh",
        "reports show",
        "reports bundle",
    ]
    .into_iter()
    .collect();
    missing.retain(|c| !absent.contains(c.as_str()));
    assert!(
        missing.is_empty(),
        "bound commands the contract did not run: {missing:#?}"
    );
    l.ok(&["logout"]);
    l.assert_kinds_declared();
}

#[test]
fn an_agent_session_against_the_installation() {
    let Some(l) = live() else { return };
    l.login();
    let scratch = l.home().join("agent-scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let mut decisions = 0;
    // logout last: it ends the session every other command runs in.
    let mut order: Vec<&Value> = l.nodes.values().filter(|n| n["path"] != "logout").collect();
    order.push(&l.nodes["logout"]);
    let mut count = 0;
    for node in order {
        let path = node["path"].as_str().unwrap();
        if ["profile delete", "profile use", "approvals watch", "login"].contains(&path) {
            // A local profile edit would end the session the rest runs in;
            // `approvals watch` is a stream that waits for held calls, which a
            // tenant made from scratch has none of (the fake servers'
            // session in agent_session.rs ends it); `login` ran first.
            continue;
        }
        let mut args: Vec<String> = path.split(' ').map(str::to_owned).collect();
        for p in node["args"].as_array().into_iter().flatten() {
            if p["required"] == true {
                args.push(agent_value(p, &scratch));
            }
        }
        for f in node["flags"].as_array().into_iter().flatten() {
            let name = f["name"].as_str().unwrap();
            if f["required"] == true || ["dir", "output-dir", "output-file"].contains(&name) {
                args.push(format!("--{name}"));
                if f["value_type"] != "boolean" {
                    args.push(agent_value(f, &scratch));
                }
            }
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let r = l.run_in(&refs, None, &[("CLAUDECODE", "1")]);
        if path == "approvals approve" {
            assert_eq!(r.code, 2, "approvals approve: {}", r.err);
            assert!(r.err.contains("input_required"), "{}", r.err);
            decisions += 1;
        }
        count += 1;
    }
    assert_eq!(decisions, 1);
    l.assert_kinds_declared();
    eprintln!("agent session: {count} commands, each a documented exit and no prompt");
}

/// A value for a required argument, as an agent fills one in without
/// knowing the tenant: the first of an enum, a number, a path under the
/// scratch directory, else a word.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn agent_value(item: &Value, scratch: &Path) -> String {
    if let Some(first) = item["values"].as_array().and_then(|v| v.first()) {
        return first.as_str().unwrap().to_owned();
    }
    let n = item["name"].as_str().unwrap().to_ascii_lowercase();
    if ["file", "dir", "path", "filename", "paths", "keys"]
        .iter()
        .any(|w| n.contains(w))
    {
        return scratch.join(format!("{n}-x")).display().to_string();
    }
    match item["value_type"].as_str() {
        Some("integer" | "number") => "1".into(),
        _ => "x".into(),
    }
}
