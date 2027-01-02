// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The output and exit-code contract: the golden schemas of every document
//! kind (`cli/schemas/output/`), the golden command tree
//! (`cli/tests/fixtures/commands.json`), the error document on stderr, the
//! format selection, and redaction in every renderer.
//!
//! `BRUTOR_UPDATE_CLI_SCHEMAS=1` re-records both goldens; a change that is
//! not additive within the same `apiVersion` fails even then.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use brutor_cli::exit::Exit;
use brutor_cli::output::kinds::{Kind, KindEntry, ListItem, Owner};
use brutor_cli::output::schema::{UPDATE_VAR, check_goldens, document_schema, golden_text};
use brutor_cli::output::table::Table;
use brutor_cli::output::{Format, List, Output};
use brutor_cli::registry::{CommandRegistry, Extension, RegistryError};
use serde::Serialize;
use serde_json::{Value, json};

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn cli_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schemas_dir() -> PathBuf {
    cli_dir().join("schemas/output")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn updating() -> bool {
    std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn brutor() -> Command {
    let mut c = Command::cargo_bin("brutor").unwrap();
    c.env_clear();
    c
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schema(kind: &str) -> jsonschema::Validator {
    let text = std::fs::read_to_string(schemas_dir().join(format!("{kind}.json"))).unwrap();
    jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn assert_valid(kind: &str, doc: &Value) {
    let v = schema(kind);
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut c = brutor();
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

// ------------------------------------------------------------------ goldens

/// The kinds the Agent Runtime's `brutor agent` commands write: reserved here
/// (owned by `brutor-agent-runtime`, schema in its own repository), so no
/// other extension can take their names.
const AGENT_RUNTIME_KINDS: [&str; 12] = [
    "AgentRun",
    "AgentRunList",
    "EvalResult",
    "Promotion",
    "AgentScaffold",
    "AgentBundle",
    "AgentRelease",
    "AgentRuntime",
    "AgentRuntimeList",
    "AgentSelfTest",
    "AgentDevEvent",
    "AgentRunEvent",
];

#[test]
fn the_output_schemas_match_their_goldens() {
    let r = CommandRegistry::community().unwrap();
    let report = check_goldens(&schemas_dir(), r.kinds(), updating()).unwrap();
    assert!(report.failures.is_empty(), "{}", report.failures.join("\n"));
}

#[test]
fn the_command_tree_matches_its_golden() {
    let (code, out, err) = run(&["commands", "--json"], &[]);
    assert_eq!(code, 0, "{err}");
    let path = cli_dir().join("tests/fixtures/commands.json");
    if updating() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &out).unwrap();
    }
    let golden = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        out == golden,
        "`brutor commands --json` differs from {} ({UPDATE_VAR}=1 re-records it)",
        path.display()
    );
}

/// Every kind the CLI writes is in the tree: a command's `output`, or one of
/// its `other_outputs` with the flags that choose it. Found live: `systems
/// lifecycle --to --check` wrote a `LifecycleCheck` and `evidence keys -o` an
/// `ExportedFile` where the tree said `Lifecycle` and `EvidenceKeyList`.
#[test]
fn every_kind_the_cli_writes_is_one_the_tree_names_for_a_command() {
    let (code, out, err) = run(&["commands", "--json"], &[]);
    assert_eq!(code, 0, "{err}");
    let tree: Value = serde_json::from_str(&out).unwrap();
    let mut named = std::collections::BTreeSet::new();
    let mut variants = std::collections::BTreeMap::new();
    fn walk(
        n: &Value,
        named: &mut std::collections::BTreeSet<String>,
        variants: &mut std::collections::BTreeMap<String, Vec<(String, String)>>,
    ) {
        if let Some(k) = n["output"].as_str() {
            named.insert(k.to_owned());
        }
        for o in n["other_outputs"].as_array().into_iter().flatten() {
            let k = o["kind"].as_str().unwrap().to_owned();
            assert!(!o["when"].as_str().unwrap().is_empty(), "{n}");
            named.insert(k.clone());
            variants
                .entry(n["path"].as_str().unwrap().to_owned())
                .or_default()
                .push((k, o["when"].as_str().unwrap().to_owned()));
        }
        for s in n["subcommands"].as_array().into_iter().flatten() {
            walk(s, named, variants);
        }
    }
    for c in tree["commands"].as_array().unwrap() {
        walk(c, &mut named, &mut variants);
    }
    let unnamed: Vec<&str> = tree["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k["owner"] == "cli")
        .map(|k| k["name"].as_str().unwrap())
        .filter(|k| *k != "Error" && !named.contains(*k))
        .collect();
    assert!(
        unnamed.is_empty(),
        "kinds no command of the tree names: {unnamed:?}"
    );
    let lifecycle: Vec<&str> = variants["systems lifecycle"]
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(lifecycle, ["LifecycleTransition", "LifecycleCheck"]);
    assert_eq!(variants["evidence keys"][0].0, "ExportedFile");
    assert_eq!(
        variants["apply"][0],
        ("Plan".to_owned(), "With --dry-run".to_owned())
    );
}

#[test]
fn a_commands_own_argument_named_version_is_in_the_tree_and_clap_builtins_are_not() {
    let (_, out, _) = run(&["commands", "--json"], &[]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    fn find<'a>(nodes: &'a Value, path: &str) -> Option<&'a Value> {
        nodes.as_array()?.iter().find_map(|n| {
            if n["path"] == path {
                Some(n)
            } else {
                find(&n["subcommands"], path)
            }
        })
    }
    for path in ["contracts approve", "contracts reject", "contracts promote"] {
        let node = find(&doc["commands"], path).unwrap();
        let args: Vec<(&str, bool, &str)> = node["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["name"].as_str().unwrap(),
                    a["required"].as_bool().unwrap(),
                    a["value_type"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            args,
            [("system", true, "string"), ("version", true, "integer")],
            "{path}"
        );
    }
    fn no_builtin(nodes: &Value) {
        for n in nodes.as_array().into_iter().flatten() {
            for f in n["flags"].as_array().into_iter().flatten() {
                assert!(
                    !matches!(f["name"].as_str(), Some("help" | "version")),
                    "{}: --{}",
                    n["path"],
                    f["name"]
                );
            }
            no_builtin(&n["subcommands"]);
        }
    }
    no_builtin(&doc["commands"]);
    for f in doc["global_flags"].as_array().unwrap() {
        assert!(!matches!(f["name"].as_str(), Some("help" | "version")));
    }
}

#[test]
fn the_command_tree_is_a_valid_document() {
    let (_, out, _) = run(&["commands", "--json"], &[]);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_valid("CommandTree", &doc);
    assert_eq!(doc["apiVersion"], "ai.brutor/cli/v1");
    assert_eq!(doc["kind"], "CommandTree");
    let codes: Vec<u64> = doc["exit_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["code"].as_u64().unwrap())
        .collect();
    assert_eq!(codes, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 130]);
    let kinds: Vec<&str> = doc["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["name"].as_str().unwrap())
        .collect();
    for reserved in AGENT_RUNTIME_KINDS {
        assert!(kinds.contains(&reserved), "{reserved}");
    }
    let commands = &doc["commands"][0];
    assert_eq!(commands["name"], "commands");
    assert_eq!(commands["output"], "CommandTree");
    assert_eq!(commands["external"], false);
    let globals: Vec<&str> = doc["global_flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    for f in [
        "output",
        "json",
        "output-version",
        "no-input",
        "timeout",
        "verbose",
    ] {
        assert!(globals.contains(&f), "{f}: {globals:?}");
    }
    let output = doc["global_flags"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "output")
        .unwrap();
    assert_eq!(output["value_type"], "enum");
    assert_eq!(output["values"], json!(["table", "yaml", "json", "jsonl"]));
    assert_eq!(output["env"], "BRUTOR_OUTPUT");
}

#[test]
fn every_command_declares_its_output_kind() {
    let r = CommandRegistry::community().unwrap();
    assert_eq!(r.undeclared_outputs(), Vec::<String>::new());
    for g in r.groups() {
        for o in g.group.outputs() {
            let k = r.kinds().iter().find(|k| k.name == o.kind).unwrap();
            // A document of this CLI, or the bare value of a credential helper.
            assert!(
                matches!(k.owner, Owner::Cli | Owner::Raw),
                "{}: {}",
                g.group.name(),
                o.kind
            );
        }
    }
}

#[test]
fn the_kind_registry_is_closed_and_reserves_the_agent_runtimes_kinds() {
    let r = CommandRegistry::community().unwrap();
    for name in AGENT_RUNTIME_KINDS {
        let k = r
            .kinds()
            .iter()
            .find(|k| k.name == name)
            .unwrap_or_else(|| panic!("{name} is reserved"));
        assert_eq!(k.owner, Owner::External("brutor-agent-runtime"));
        assert!(
            k.schema.is_none(),
            "{name}: its schema is the owning product's"
        );
        assert!(!schemas_dir().join(format!("{name}.json")).exists());
    }
    struct Collides;
    impl Extension for Collides {
        fn name(&self) -> &'static str {
            "x"
        }
        fn register(&self, r: &mut CommandRegistry) -> Result<(), RegistryError> {
            r.register_kind(KindEntry::external("Tenant", "x", "ok"))?;
            r.register_kind(KindEntry::external("AgentRun", "x", "taken"))
        }
    }
    let mut r = CommandRegistry::community().unwrap();
    let before = r.kinds().len();
    assert_eq!(
        r.extend(&Collides),
        Err(RegistryError::InvalidKind("AgentRun"))
    );
    // Each of the Runtime's kinds is taken.
    for name in AGENT_RUNTIME_KINDS {
        let mut fresh = CommandRegistry::community().unwrap();
        assert_eq!(
            fresh.register_kind(KindEntry::external(name, "x", "taken")),
            Err(RegistryError::InvalidKind(name)),
            "{name}"
        );
    }
    assert_eq!(
        r.kinds().len(),
        before,
        "nothing of a failed extension is kept"
    );
    for bad in ["error", "Has Space", "", "Under_score"] {
        let leaked: &'static str = Box::leak(bad.to_owned().into_boxed_str());
        assert!(
            r.register_kind(KindEntry::external(leaked, "x", "x"))
                .is_err(),
            "{bad:?}"
        );
    }
}

// ------------------------------------------------------- the gate's plants

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn planted_dir(edit: impl FnOnce(&Path)) -> tempfile::TempDir {
    // Recorded afresh from the types, so the plants never depend on (or race
    // with a re-recording of) the committed goldens.
    let dir = tempfile::tempdir().unwrap();
    let r = CommandRegistry::community().unwrap();
    let report = check_goldens(dir.path(), r.kinds(), true).unwrap();
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    edit(dir.path());
    dir
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn edit_golden(dir: &Path, kind: &str, f: impl FnOnce(&mut Value)) {
    let path = dir.join(format!("{kind}.json"));
    let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(&path, golden_text(&v)).unwrap();
}

#[test]
fn the_gate_passes_on_the_clean_goldens() {
    let r = CommandRegistry::community().unwrap();
    let dir = planted_dir(|_| {});
    let report = check_goldens(dir.path(), r.kinds(), false).unwrap();
    assert!(report.failures.is_empty(), "{:?}", report.failures);
}

#[test]
fn the_gate_fails_on_a_planted_drift_and_rerecords_an_additive_one() {
    let r = CommandRegistry::community().unwrap();
    // The recording lacks a field the type has: the type added it (additive).
    let dir = planted_dir(|d| {
        edit_golden(d, "Error", |v| {
            v["$defs"]["ErrorBody"]["properties"]
                .as_object_mut()
                .unwrap()
                .remove("hint");
        });
    });
    let report = check_goldens(dir.path(), r.kinds(), false).unwrap();
    assert_eq!(report.failures.len(), 1, "{:?}", report.failures);
    assert!(report.failures[0].contains("differs from the recording"));
    let report = check_goldens(dir.path(), r.kinds(), true).unwrap();
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.written, ["Error.json"]);
    let report = check_goldens(dir.path(), r.kinds(), false).unwrap();
    assert!(report.failures.is_empty());
}

#[test]
fn the_gate_refuses_a_breaking_change_even_when_rerecording() {
    let r = CommandRegistry::community().unwrap();
    for (what, plant) in [
        (
            "a field the recording has and the type lost",
            Box::new(|v: &mut Value| {
                v["$defs"]["ErrorBody"]["properties"]["retired"] = json!({"type": "string"});
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "a field retyped",
            Box::new(|v: &mut Value| {
                v["$defs"]["ErrorBody"]["properties"]["message"] = json!({"type": "integer"});
            }),
        ),
        (
            "a field that became nullable",
            Box::new(|v: &mut Value| {
                v["$defs"]["ErrorBody"]["properties"]["code"]["type"] = json!("string");
                v["$defs"]["ErrorBody"]["properties"]["http_status"]["type"] = json!("integer");
            }),
        ),
        (
            "a field that became optional",
            Box::new(|v: &mut Value| {
                v["$defs"]["ErrorBody"]["required"]
                    .as_array_mut()
                    .unwrap()
                    .push("phantom".into());
            }),
        ),
    ] {
        let dir = planted_dir(|d| edit_golden(d, "Error", plant));
        for update in [false, true] {
            let report = check_goldens(dir.path(), r.kinds(), update).unwrap();
            assert!(
                report
                    .failures
                    .iter()
                    .any(|f| f.contains("not an additive change")),
                "{what} (update {update}): {:?}",
                report.failures
            );
            assert!(report.written.is_empty());
        }
    }
}

#[test]
fn the_gate_fails_on_a_missing_or_orphan_recording() {
    let r = CommandRegistry::community().unwrap();
    let dir = planted_dir(|d| std::fs::remove_file(d.join("CommandTree.json")).unwrap());
    let report = check_goldens(dir.path(), r.kinds(), false).unwrap();
    assert!(
        report.failures[0].contains("has no recorded schema"),
        "{:?}",
        report.failures
    );
    let dir = planted_dir(|d| std::fs::write(d.join("Retired.json"), "{}\n").unwrap());
    let report = check_goldens(dir.path(), r.kinds(), true).unwrap();
    assert!(
        report.failures[0].contains("Retired.json"),
        "{:?}",
        report.failures
    );
}

// ------------------------------------------------------ errors and formats

#[test]
fn a_usage_error_in_json_mode_is_one_error_document_on_stderr() {
    for args in [
        vec!["frobnicate", "--json"],
        vec!["--output", "json", "commands", "--bogus"],
        vec!["--output=jsonl", "frobnicate"],
    ] {
        let (code, out, err) = run(&args, &[]);
        assert_eq!(code, 2, "{args:?}");
        assert_eq!(out, "", "{args:?}");
        let doc: Value = serde_json::from_str(&err).unwrap();
        assert_valid("Error", &doc);
        assert_eq!(doc["error"]["code"], "usage");
        assert_eq!(doc["error"]["exit_code"], 2);
        assert!(!doc["error"]["message"].as_str().unwrap().is_empty());
    }
    let (_, _, err) = run(&["--output=jsonl", "frobnicate"], &[]);
    assert_eq!(err.lines().count(), 1, "JSON Lines: one line");
}

#[test]
fn a_missing_argument_in_json_mode_is_named_in_the_error_document() {
    // Found live: the message stopped at clap's first line ("the following
    // required arguments were not provided:"), so an agent could not tell
    // which to pass.
    let (code, out, err) = run(
        &[
            "--json",
            "evidence",
            "bundle",
            "--system",
            "s",
            "--output-file",
            "b.json",
            "--from",
        ],
        &[],
    );
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    let (code, _, err) = run(&["--json", "reports", "generate"], &[]);
    assert_eq!(code, 2, "{err}");
    let doc: Value = serde_json::from_str(&err).unwrap();
    assert_valid("Error", &doc);
    let message = doc["error"]["message"].as_str().unwrap();
    assert!(message.contains("--framework <FRAMEWORK>"), "{message}");
    assert_eq!(
        doc["error"]["details"]["reason"],
        "missing_required_argument"
    );
    assert_eq!(
        doc["error"]["details"]["arguments"],
        serde_json::json!(["--framework <FRAMEWORK>"]),
        "{doc}"
    );
}

#[test]
fn brutor_output_sets_the_default_and_a_flag_wins() {
    let (code, out, _) = run(&["commands"], &[("BRUTOR_OUTPUT", "json")]);
    assert_eq!(code, 0);
    assert!(serde_json::from_str::<Value>(&out).is_ok());
    let (_, out, _) = run(
        &["commands", "--output", "table"],
        &[("BRUTOR_OUTPUT", "json")],
    );
    assert!(out.starts_with("commands  Print the command tree"), "{out}");
    let (_, out, _) = run(&["commands", "--output", "yaml"], &[]);
    let doc: Value = serde_yaml_ng::from_str(&out).unwrap();
    assert_eq!(doc["kind"], "CommandTree");
    let (_, out, _) = run(&["commands", "--output", "jsonl"], &[]);
    assert_eq!(out.lines().count(), 1);
    let (_, json_out, _) = run(&["commands", "--json"], &[]);
    let a: Value = serde_json::from_str(&json_out).unwrap();
    let b: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(a, b, "jsonl and json carry the same document");
    assert_eq!(a, doc, "yaml and json carry the same document");
}

#[test]
fn a_bad_format_or_version_is_usage() {
    let (code, out, err) = run(&["commands"], &[("BRUTOR_OUTPUT", "xml")]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains("BRUTOR_OUTPUT"), "{err}");
    let (code, _, err) = run(&["commands", "--output", "xml"], &[]);
    assert_eq!(code, 2, "{err}");
    let (code, _, err) = run(&["commands", "--json", "--output", "yaml"], &[]);
    assert_eq!(code, 2, "{err}");
    let (code, _, err) = run(&["commands", "--json", "--output-version", "v2"], &[]);
    assert_eq!(code, 2);
    let doc: Value = serde_json::from_str(&err).unwrap();
    assert_valid("Error", &doc);
    for v in ["v1", "ai.brutor/cli/v1"] {
        let (code, out, _) = run(&["commands", "--json", "--output-version", v], &[]);
        assert_eq!(code, 0);
        assert!(out.contains("\"apiVersion\": \"ai.brutor/cli/v1\""));
    }
}

#[test]
fn documents_start_with_api_version_and_kind() {
    let (_, out, _) = run(&["commands", "--json"], &[]);
    assert!(
        out.starts_with("{\n  \"apiVersion\": \"ai.brutor/cli/v1\",\n  \"kind\": \"CommandTree\","),
        "{}",
        &out[..80.min(out.len())]
    );
}

#[test]
fn help_and_version_are_unchanged_by_json_mode() {
    let (code, out, err) = run(&["--version", "--json"], &[]);
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(out.starts_with("brutor "));
}

// ----------------------------------------------- redaction in every renderer

#[derive(Debug, Serialize, schemars::JsonSchema)]
struct Probe {
    name: String,
    client_secret: String,
    token_prefix: String,
    note: String,
}

impl Kind for Probe {
    const KIND: &'static str = "Probe";
    fn table(doc: &Value, t: &mut Table) {
        for k in ["name", "client_secret", "token_prefix", "note"] {
            t.field(k, brutor_cli::output::table::cell(&doc[k]));
        }
    }
}

impl ListItem for Probe {
    const LIST_KIND: &'static str = "ProbeList";
    const COLUMNS: &'static [(&'static str, &'static str)] = &[
        ("name", "name"),
        ("secret", "client_secret"),
        ("note", "note"),
    ];
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn probe() -> Probe {
    Probe {
        name: "prod".into(),
        client_secret: "cs-0123456789".into(),
        token_prefix: "bcs_ab12".into(),
        note: "signed in with held-credential-42 and Bearer abc123def456ghi".into(),
    }
}

#[test]
fn every_renderer_writes_the_redacted_document() {
    for format in [Format::Table, Format::Yaml, Format::Json, Format::Jsonl] {
        let o = Output {
            format,
            ..Output::default()
        };
        o.redactor.register("held-credential-42");
        let mut out = Vec::new();
        o.emit(&mut out, &probe()).unwrap();
        let list = List {
            items: vec![probe()],
            next: None,
        };
        o.emit(&mut out, &list).unwrap();
        let mut stream = o.stream::<Probe>();
        stream.item(&mut out, &probe()).unwrap();
        stream.item(&mut out, &probe()).unwrap();
        let text = String::from_utf8(out).unwrap();
        for secret in ["cs-0123456789", "held-credential-42", "abc123def456ghi"] {
            assert!(!text.contains(secret), "{format:?} shows {secret}:\n{text}");
        }
        assert!(
            text.contains("bcs_ab12"),
            "{format:?}: the prefix is not a secret"
        );
        assert!(text.contains("prod"), "{format:?}");
    }
}

#[test]
fn a_list_document_and_its_schema() {
    let o = Output {
        format: Format::Json,
        ..Output::default()
    };
    let mut out = Vec::new();
    let list = List {
        items: vec![probe()],
        next: Some("c2".into()),
    };
    o.emit(&mut out, &list).unwrap();
    let doc: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(doc["kind"], "ProbeList");
    assert_eq!(doc["next"], "c2");
    assert_eq!(doc["items"][0]["client_secret"], "[redacted]");
    let schema = document_schema::<List<Probe>>();
    let v = jsonschema::validator_for(&schema).unwrap();
    assert!(v.is_valid(&doc), "{doc:#}");
    assert_eq!(schema["properties"]["kind"]["const"], "ProbeList");
    let o = Output::default();
    let mut out = Vec::new();
    o.emit(&mut out, &list).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text.lines().next(),
        Some("NAME  SECRET      NOTE"),
        "{text}"
    );
}

#[test]
fn a_stream_is_one_document_per_line_in_json() {
    let o = Output {
        format: Format::Json,
        ..Output::default()
    };
    let mut out = Vec::new();
    let mut s = o.stream::<Probe>();
    for _ in 0..3 {
        s.item(&mut out, &probe()).unwrap();
    }
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.lines().count(), 3);
    for line in text.lines() {
        let doc: Value = serde_json::from_str(line).unwrap();
        assert_eq!(doc["kind"], "Probe");
    }
}

#[test]
fn the_exit_codes_are_stable() {
    // The contract scripts and agents branch on: a change here is a breaking change.
    let table: Vec<(u8, &str)> = Exit::ALL.iter().map(|e| (e.code(), e.name())).collect();
    assert_eq!(
        table,
        [
            (0, "ok"),
            (1, "unexpected"),
            (2, "usage"),
            (3, "not_authenticated"),
            (4, "permission_denied"),
            (5, "not_found"),
            (6, "conflict"),
            (7, "refused"),
            (8, "changes"),
            (9, "gate_failed"),
            (10, "pending"),
            (11, "unavailable"),
            (12, "not_available"),
            (13, "incomplete"),
            (130, "interrupted"),
        ]
    );
}

// ------------------------------------- a command's failure, end to end

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn conflict(
    _: &clap::ArgMatches,
    _: &mut brutor_cli::registry::Context<'_>,
) -> Result<(), brutor_cli::registry::CommandError> {
    let body =
        br#"{"detail": {"code": "stale_plan", "message": "the plan is stale", "plan_id": "p1"}}"#;
    Err(
        brutor_cli::error::CliError::from_response(brutor_cli::error::HttpRefusal {
            status: 409,
            body,
            request_id: Some("req_7"),
            operation: Some("POST /v1/admin/config/apply"),
        })
        .into(),
    )
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn prompts(
    _: &clap::ArgMatches,
    ctx: &mut brutor_cli::registry::Context<'_>,
) -> Result<(), brutor_cli::registry::CommandError> {
    ctx.interaction
        .require("the password", "--password-stdin")?;
    Ok(())
}

struct Probes;

impl Extension for Probes {
    fn name(&self) -> &'static str {
        "probes"
    }
    fn register(&self, r: &mut CommandRegistry) -> Result<(), RegistryError> {
        use brutor_cli::registry::CommandGroup;
        r.register(CommandGroup::gated(
            "conflict",
            "x",
            "multi_tenant",
            || clap::Command::new("conflict"),
            conflict,
        ))?;
        r.register(CommandGroup::gated(
            "prompts",
            "x",
            "multi_tenant",
            || clap::Command::new("prompts"),
            prompts,
        ))?;
        r.register(CommandGroup::gated(
            "gated",
            "x",
            "kb",
            || clap::Command::new("gated"),
            conflict,
        ))
    }
}

struct OnlyTenants;

impl brutor_cli::registry::FeatureGate for OnlyTenants {
    fn availability(&self, f: &str) -> brutor_cli::registry::Availability {
        if f == "multi_tenant" {
            brutor_cli::registry::Availability::Available
        } else {
            brutor_cli::registry::Availability::NotInEdition
        }
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn run_ext(args: &[&str]) -> (u8, String, Value) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let argv: Vec<&str> = std::iter::once("brutor")
        .chain(args.iter().copied())
        .collect();
    let code = brutor_cli::run_with(
        argv,
        &[&Probes],
        &OnlyTenants,
        &brutor_cli::env::MapEnv::new().with("BRUTOR_OUTPUT", "json"),
        &mut out,
        &mut err,
    );
    let doc: Value = serde_json::from_slice(&err).unwrap();
    assert_valid("Error", &doc);
    (code, String::from_utf8(out).unwrap(), doc)
}

#[test]
fn a_server_refusal_is_its_exit_code_and_one_error_document() {
    let (code, out, doc) = run_ext(&["conflict"]);
    assert_eq!((code, out.as_str()), (6, ""));
    let e = &doc["error"];
    assert_eq!(e["code"], "stale_plan");
    assert_eq!(e["http_status"], 409);
    assert_eq!(e["request_id"], "req_7");
    assert_eq!(e["operation"], "POST /v1/admin/config/apply");
    assert_eq!(e["details"], json!({"plan_id": "p1"}));
}

#[test]
fn input_needed_without_a_terminal_is_exit_2() {
    let (code, out, doc) = run_ext(&["prompts"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert_eq!(doc["error"]["code"], "input_required");
    assert_eq!(doc["error"]["details"]["pass"], "--password-stdin");
}

#[test]
fn a_feature_the_server_lacks_is_exit_12() {
    let (code, out, doc) = run_ext(&["gated"]);
    assert_eq!((code, out.as_str()), (12, ""));
    assert_eq!(doc["error"]["code"], "not_available");
    assert_eq!(doc["error"]["details"]["feature"], "kb");
    assert_eq!(doc["error"]["details"]["availability"], "not_in_edition");
}
