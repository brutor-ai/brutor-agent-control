// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor setup --agent-skill`: the `brutor-cli` Agent Skill this binary
//! ships, installed into each coding agent's documented skills directory
//! with no server and no key, and the read-only profile it tells the agent
//! to use. Adversarial: a directory of the skill's name brutor did not
//! write, a profile of the agent's name that is not read-only, no agent on
//! the machine, no profile at all, a script without `--yes`, `--tool agents`
//! outside `--agent-skill`; then `skills update` and `uninstall` of it, and
//! `--undo`. A module of the `runtime` tests (it shares their helpers).

use std::path::{Path, PathBuf};

use super::common::{Ran, TestHost, run};
use brutor_cli::agent_skill;
use brutor_cli::credentials::CredentialKind;
use serde_json::Value;

const CP: &str = "https://cp.example.test";
const GW: &str = "https://gw.example.test";

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn schema_valid(kind: &str, doc: &Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/output");
    let text = std::fs::read_to_string(dir.join(format!("{kind}.json"))).unwrap();
    let v = jsonschema::validator_for(&serde_json::from_str::<Value>(&text).unwrap()).unwrap();
    let errors: Vec<String> = v.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{kind}: {errors:?}\n{doc:#}");
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn setup_doc(r: &Ran) -> Value {
    assert!(matches!(r.code, 0 | 6), "exit {}: {}", r.code, r.err);
    let d = r.json();
    assert_eq!(d["kind"], "SetupResult", "{d:#}");
    schema_valid("SetupResult", &d);
    d
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn home(host: &TestHost) -> PathBuf {
    host.config.path().to_owned()
}

/// `rel` (`/`-separated) under `base`, joined segment by segment as the CLI
/// joins a skills directory: the path the CLI reports, `\`-separated on
/// Windows (`Path::join(".claude/skills/x")` would keep the `/`).
fn under(base: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(base.to_owned(), |p, s| p.join(s))
}

/// A person's profile `local`, and Claude Code, Codex and Gemini CLI on the machine.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn host() -> TestHost {
    let host = TestHost::new();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{CP}\"\ngateway = \"{GW}\"\ntenant = \"default\"\n"
    ));
    let h = home(&host);
    for d in [".claude", ".codex", ".gemini"] {
        std::fs::create_dir_all(h.join(d)).unwrap();
    }
    host
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn installs(d: &Value) -> Vec<(String, Vec<String>, String)> {
    d["agent_skill"]["installs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["dir"].as_str().unwrap().to_owned(),
                i["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t.as_str().unwrap().to_owned())
                    .collect(),
                i["action"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn assert_is_the_shipped_skill(dir: &Path) {
    for (p, text) in agent_skill::FILES {
        assert_eq!(
            std::fs::read_to_string(dir.join(p)).unwrap(),
            *text,
            "{}",
            dir.join(p).display()
        );
    }
    // The product's settings stay out of a laptop's copy.
    assert!(!dir.join("brutor.skill.yaml").exists());
    let mut n = 0;
    for e in walkdir(dir) {
        assert!(e.is_file(), "{}", e.display());
        n += 1;
    }
    assert_eq!(n, agent_skill::FILES.len());
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walkdir(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn installs_for_each_detected_agent_and_creates_the_read_only_profile() {
    let host = host();
    let h = home(&host);
    let claude = under(&h, ".claude/skills/brutor-cli");
    let shared = under(&h, ".agents/skills/brutor-cli");

    // A script must say yes; nothing is written before.
    let r = run(&host, &["--json", "setup", "--agent-skill"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(r.error()["error"]["code"], "input_required");
    assert!(!claude.exists() && !shared.exists());
    assert!(!host.config_text().contains("[profiles.agent]"));

    // --dry-run says what would happen and writes nothing.
    let d = setup_doc(&run(
        &host,
        &["--json", "setup", "--agent-skill", "--dry-run"],
    ));
    assert_eq!(d["dry_run"], true);
    assert_eq!(d["agent_skill"]["profile"]["action"], "created");
    assert!(installs(&d).iter().all(|i| i.2 == "installed"));
    assert!(!claude.exists() && !shared.exists());
    assert!(!host.config_text().contains("[profiles.agent]"));

    let d = setup_doc(&run(&host, &["--json", "setup", "--agent-skill", "--yes"]));
    assert_eq!(d["action"], "agent_skill");
    assert_eq!(d["agent_skill"]["name"], "brutor-cli");
    assert_eq!(d["agent_skill"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(d["agent_skill"]["digest"], agent_skill::digest());
    // Codex and Gemini CLI read the shared directory: one copy for both.
    assert_eq!(
        installs(&d),
        [
            (
                claude.display().to_string(),
                vec!["claude-code".to_owned()],
                "installed".to_owned()
            ),
            (
                shared.display().to_string(),
                vec!["codex".to_owned(), "gemini".to_owned()],
                "installed".to_owned()
            ),
        ]
    );
    assert_is_the_shipped_skill(&claude);
    assert_is_the_shipped_skill(&shared);

    // The profile: the person's, copied, read-only, not current, no credential.
    let p = &d["agent_skill"]["profile"];
    assert_eq!(p["name"], "agent");
    assert_eq!(p["action"], "created");
    assert_eq!(p["copied_from"], "local");
    assert_eq!(p["control_plane"], CP);
    assert_eq!(p["read_only"], true);
    assert_eq!(p["signed_in"], false);
    let config: toml::Value = toml::from_str(&host.config_text()).unwrap();
    assert_eq!(config["current"].as_str(), Some("local"));
    let agent = &config["profiles"]["agent"];
    assert_eq!(agent["read_only"].as_bool(), Some(true));
    assert_eq!(agent["control_plane"].as_str(), Some(CP));
    assert_eq!(agent["gateway"].as_str(), Some(GW));
    assert_eq!(agent["tenant"].as_str(), Some("default"));
    assert!(host.keychain().is_empty(), "no credential is created");
    assert_eq!(
        d["agent_skill"]["steps"][0],
        "sign the agent's profile in, read-only: `brutor login --profile agent --read-only`"
    );

    // Recorded as the CLI's own install.
    let state: Value = serde_json::from_str(
        &std::fs::read_to_string(under(&h, "state/brutor/installed-skills.json")).unwrap(),
    )
    .unwrap();
    let records = state["skills"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    for r in records {
        assert_eq!(r["source"], "cli");
        assert_eq!(r["name"], "brutor-cli");
        assert_eq!(r["content_hash"], agent_skill::digest());
    }

    // Again: nothing to do, so nothing to confirm.
    let d = setup_doc(&run(&host, &["--json", "setup", "--agent-skill"]));
    assert!(installs(&d).iter().all(|i| i.2 == "unchanged"), "{d:#}");
    assert_eq!(d["agent_skill"]["profile"]["action"], "unchanged");

    // Signed in by the person (read-only): no step is left.
    host.keychain().put(
        CredentialKind::Admin,
        &format!("agent@{CP}"),
        "opaque-Read-Only-Session-1",
    );
    let r = run(&host, &["--json", "setup", "--agent-skill"]);
    let d = setup_doc(&r);
    r.assert_hides("opaque-Read-Only-Session-1");
    assert_eq!(d["agent_skill"]["profile"]["signed_in"], true);
    assert_eq!(d["agent_skill"]["steps"], Value::Array(vec![]));
}

#[test]
fn a_named_tool_writes_its_documented_directory_only() {
    let host = host();
    let h = home(&host);
    let d = setup_doc(&run(
        &host,
        &[
            "--json",
            "setup",
            "--agent-skill",
            "--tool",
            "vscode",
            "--yes",
        ],
    ));
    let copilot = under(&h, ".copilot/skills/brutor-cli");
    assert_eq!(
        installs(&d),
        [(
            copilot.display().to_string(),
            vec!["vscode".to_owned()],
            "installed".to_owned()
        )]
    );
    assert_is_the_shipped_skill(&copilot);
    assert!(!under(&h, ".claude/skills").exists());

    // CLAUDE_CONFIG_DIR relocates Claude Code's directory.
    let elsewhere = tempfile::tempdir().unwrap();
    let host = host_with_env("CLAUDE_CONFIG_DIR", elsewhere.path());
    let d = setup_doc(&run(
        &host,
        &[
            "--json",
            "setup",
            "--agent-skill",
            "--tool",
            "claude-code",
            "--yes",
        ],
    ));
    assert_eq!(
        installs(&d)[0].0,
        under(elsewhere.path(), "skills/brutor-cli")
            .display()
            .to_string()
    );
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn host_with_env(name: &str, value: &Path) -> TestHost {
    let host = TestHost::new().with_env(name, value.to_str().unwrap());
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{CP}\"\n"
    ));
    host
}

#[test]
fn a_directory_brutor_did_not_write_is_a_conflict_and_left() {
    let host = host();
    let h = home(&host);
    let theirs = under(&h, ".claude/skills/brutor-cli");
    std::fs::create_dir_all(&theirs).unwrap();
    std::fs::write(theirs.join("SKILL.md"), "mine\n").unwrap();
    let r = run(&host, &["--json", "setup", "--agent-skill", "--yes"]);
    assert_eq!(r.code, 6, "{}", r.err);
    let d = setup_doc(&r);
    let i = installs(&d);
    assert_eq!(i[0].2, "conflict");
    assert!(
        d["agent_skill"]["installs"][0]["message"]
            .as_str()
            .unwrap()
            .contains("was not installed by brutor")
    );
    assert_eq!(
        std::fs::read_to_string(theirs.join("SKILL.md")).unwrap(),
        "mine\n"
    );
    // The other directory is still installed.
    assert_eq!(i[1].2, "installed");
    assert_is_the_shipped_skill(&under(&h, ".agents/skills/brutor-cli"));
}

#[test]
fn a_profile_of_that_name_that_is_not_read_only_is_never_turned_into_one() {
    let host = host();
    host.write_config(&format!(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"{CP}\"\n[profiles.agent]\ncontrol_plane = \"{CP}\"\n"
    ));
    let before = host.config_text();
    let r = run(&host, &["--json", "setup", "--agent-skill", "--yes"]);
    assert_eq!(r.code, 6, "{}", r.err);
    let d = setup_doc(&r);
    assert_eq!(d["agent_skill"]["profile"]["action"], "conflict");
    assert_eq!(d["agent_skill"]["profile"]["read_only"], false);
    assert!(
        d["agent_skill"]["steps"][0]
            .as_str()
            .unwrap()
            .contains("--agent-profile NAME")
    );
    assert_eq!(host.config_text(), before);

    // Another name.
    let d = setup_doc(&run(
        &host,
        &[
            "--json",
            "setup",
            "--agent-skill",
            "--agent-profile",
            "reviewer",
            "--yes",
        ],
    ));
    assert_eq!(d["agent_skill"]["profile"]["name"], "reviewer");
    assert_eq!(d["agent_skill"]["profile"]["action"], "created");
    assert!(host.config_text().contains("[profiles.reviewer]"));
    assert_eq!(
        run(
            &host,
            &[
                "--json",
                "setup",
                "--agent-skill",
                "--agent-profile",
                "-x",
                "--yes"
            ]
        )
        .code,
        2
    );
}

#[test]
fn no_agent_and_no_profile() {
    // Nothing on the machine: a usage error that names --tool.
    let host = TestHost::new();
    let r = run(&host, &["--json", "setup", "--agent-skill", "--yes"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.error()["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("--tool")
    );

    // No profile at all: the agent's is created without a control plane,
    // and the step says to give one.
    let d = setup_doc(&run(
        &host,
        &[
            "--json",
            "setup",
            "--agent-skill",
            "--tool",
            "codex",
            "--yes",
        ],
    ));
    assert_eq!(d["agent_skill"]["profile"]["control_plane"], Value::Null);
    assert_eq!(
        d["agent_skill"]["steps"][0],
        "sign the agent's profile in, read-only: `brutor login URL --profile agent --read-only`"
    );
}

#[test]
fn flags_that_do_not_go_together() {
    let host = host();
    // `agents` is a skills directory: only with --agent-skill.
    assert_eq!(run(&host, &["--json", "setup", "--tool", "agents"]).code, 2);
    assert_eq!(
        run(&host, &["--json", "setup", "--agent-profile", "x"]).code,
        2
    );
    assert_eq!(
        run(&host, &["--json", "setup", "--agent-skill", "--replace"]).code,
        2
    );
}

#[test]
fn update_brings_it_to_this_binary_and_uninstall_and_undo_remove_it() {
    let host = host();
    let h = home(&host);
    setup_doc(&run(&host, &["--json", "setup", "--agent-skill", "--yes"]));
    let shared = under(&h, ".agents/skills/brutor-cli");

    // An install of an older binary: another digest, a changed file.
    let state_path = under(&h, "state/brutor/installed-skills.json");
    let text = std::fs::read_to_string(&state_path).unwrap();
    std::fs::write(
        &state_path,
        text.replace(agent_skill::digest(), "sha256:older"),
    )
    .unwrap();
    std::fs::write(shared.join("SKILL.md"), "an older skill\n").unwrap();

    // No server and no key are needed: the profile has neither a gateway nor a key.
    let r = run(&host, &["--json", "skills", "update", "brutor-cli"]);
    assert_eq!(r.code, 0, "{}", r.err);
    let d = r.json();
    assert_eq!(d["kind"], "SkillUpdate");
    let actions: Vec<&str> = d["skills"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["updated", "updated"]);
    assert_is_the_shipped_skill(&shared);

    // `skills uninstall` removes one copy.
    let r = run(
        &host,
        &[
            "--json",
            "skills",
            "uninstall",
            "brutor-cli",
            "--tool",
            "codex",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!shared.exists());

    // --undo removes the rest, and keeps the profile.
    let r = run(&host, &["--json", "setup", "--agent-skill", "--undo"]);
    assert_eq!(r.code, 2, "a script must say yes: {}", r.err);
    let d = setup_doc(&run(
        &host,
        &["--json", "setup", "--agent-skill", "--undo", "--yes"],
    ));
    assert_eq!(d["action"], "undo");
    assert_eq!(
        installs(&d),
        [(
            under(&h, ".claude/skills/brutor-cli").display().to_string(),
            vec!["claude-code".to_owned()],
            "removed".to_owned()
        )]
    );
    assert!(!under(&h, ".claude/skills/brutor-cli").exists());
    assert!(host.config_text().contains("[profiles.agent]"));
    assert!(
        d["agent_skill"]["notes"][0]
            .as_str()
            .unwrap()
            .contains("brutor profile delete agent")
    );
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state["skills"], Value::Array(vec![]));
}

#[test]
fn a_person_at_a_terminal_is_asked_first() {
    let host = host().interactive();
    let h = home(&host);
    host.answers.lock().unwrap().push_back("n".into());
    let r = run(&host, &["--json", "setup", "--agent-skill"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(host.prompts.lock().unwrap()[0].contains("read-only profile \"agent\""));
    assert!(!under(&h, ".claude/skills/brutor-cli").exists());
    host.answers.lock().unwrap().push_back("y".into());
    setup_doc(&run(&host, &["--json", "setup", "--agent-skill"]));
    assert_is_the_shipped_skill(&under(&h, ".claude/skills/brutor-cli"));
}
