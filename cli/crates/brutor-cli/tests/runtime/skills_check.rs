// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! `brutor skills check` against a mock gateway: which directories are
//! looked in, what is sent (names and digests, nothing else), what each
//! answer becomes, the exit codes, and that nothing on the computer is
//! changed. A module of the `runtime` tests (it shares their helpers). The
//! home directory is a temporary one.

use std::path::Path;
use std::sync::{Arc, Mutex};

use brutor_cli::agent_skill;
use brutor_cli::skill_archive::ArchiveLimits;
use brutor_cli::skill_files;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, ResponseTemplate};

use super::common::{Ran, Server, TestHost, run};
use super::{KEY, home, host_for, schema_valid, walk, write};

const ROUTE: &str = "/v1/proxy/skills/check";
const MD: &str = "---\nname: pdf-tools\ndescription: PDFs\n---\nUse it.\n";

/// A gateway that answers each copy by its name: `answers(name, copy)`.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn gateway(
    answer: impl Fn(&Value) -> Value + Send + Sync + 'static,
) -> (Server, Arc<Mutex<Vec<Value>>>) {
    let s = Server::start();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let log = sent.clone();
    s.mount(
        Mock::given(method("POST"))
            .and(path(ROUTE))
            .and(header("x-api-key", KEY))
            .respond_with(move |req: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let skills: Vec<Value> = body["skills"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(&answer)
                    .collect();
                log.lock().unwrap().push(body);
                ResponseTemplate::new(200).set_body_json(json!({"skills": skills}))
            }),
    );
    (s, sent)
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn state(word: &str) -> Value {
    json!({"state": word, "version": null, "current_version": null, "reason": null,
           "files": null, "original_of": null, "settings_changed": false})
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn check(host: &TestHost, more: &[&str]) -> Ran {
    let mut args = vec!["--json", "skills", "check"];
    args.extend_from_slice(more);
    let r = run(host, &args);
    r.assert_hides(KEY);
    r
}

/// The document, with the exit code it came with.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn doc(r: &Ran, code: u8) -> Value {
    assert_eq!(r.code, code, "{}\n{}", r.out, r.err);
    let d = r.json();
    assert_eq!(d["kind"], "SkillCheck");
    schema_valid("SkillCheck", &d);
    d
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn digest(dir: &Path) -> String {
    skill_files::read(dir, &ArchiveLimits::PRODUCT)
        .unwrap()
        .digest
}

#[test]
fn every_approved_is_exit_0_and_only_names_and_digests_are_sent() {
    let (s, sent) = gateway(|_| {
        let mut a = state("approved");
        a["version"] = json!("1.2.0");
        a["current_version"] = json!("1.2.0");
        a
    });
    let host = host_for(&s);
    let h = home(&host);
    let one = h.join(".claude").join("skills").join("pdf-tools");
    write(&one.join("SKILL.md"), MD);
    write(
        &one.join("scripts").join("private-name.py"),
        "secret_content = 1\n",
    );
    write(
        &h.join(".gemini")
            .join("skills")
            .join("pdf-tools")
            .join("SKILL.md"),
        MD,
    );
    let before: Vec<_> = walk(&h);

    let d = doc(&check(&host, &[]), 0);
    assert_eq!(
        d["counts"],
        json!({"skills": 2, "approved": 2, "not_approved": 0, "unchecked": 0})
    );
    assert_eq!(d["skills"][0]["state"], "approved");
    assert_eq!(d["skills"][0]["version"], "1.2.0");
    assert_eq!(d["skills"][0]["digest"], digest(&one));
    // Each directory once, the ones that do not exist said.
    let dirs = d["directories"].as_array().unwrap();
    assert_eq!(dirs.len(), 6, "{dirs:#?}");
    assert_eq!(dirs.iter().filter(|d| d["status"] == "absent").count(), 4);

    let sent = sent.lock().unwrap();
    assert_eq!(
        sent[0],
        json!({"skills": [
            {"name": "pdf-tools", "digest": digest(&one)},
            {"name": "pdf-tools", "digest": digest(&h.join(".gemini").join("skills").join("pdf-tools"))},
        ]})
    );
    let text = serde_json::to_string(&*sent).unwrap();
    for private in [
        "private-name",
        "secret_content",
        ".claude",
        h.to_str().unwrap(),
    ] {
        assert!(!text.contains(private), "{private} left the computer");
    }
    // Nothing was written, the CLI's own record included.
    assert_eq!(walk(&h), before);
}

/// The two settings a script on an employee's computer has: where the gateway
/// is, and the key. Nobody there knows the control plane's address.
#[test]
fn the_gateway_and_a_key_from_the_environment_are_enough() {
    let (s, sent) = gateway(|_| state("approved"));
    let host = TestHost::new()
        .with_env("BRUTOR_GATEWAY_URL", &s.uri())
        .with_env("BRUTOR_API_KEY", KEY);
    write(
        &home(&host)
            .join(".claude")
            .join("skills")
            .join("pdf-tools")
            .join("SKILL.md"),
        MD,
    );
    doc(&check(&host, &[]), 0);
    assert_eq!(sent.lock().unwrap().len(), 1);
}

#[test]
fn each_answer_that_is_not_approved_is_exit_9() {
    for word in [
        "older",
        "changed",
        "blocked",
        "revoked",
        "not_cleared",
        "unknown",
    ] {
        let (s, _) = gateway(move |_| state(word));
        let host = host_for(&s);
        write(&home(&host).join(".agents/skills/pdf-tools/SKILL.md"), MD);
        let d = doc(&check(&host, &[]), 9);
        assert_eq!(d["skills"][0]["state"], word);
        assert_eq!(d["counts"]["not_approved"], 1);
        // The table says it too.
        let r = run(&host, &["skills", "check"]);
        assert_eq!(r.code, 9);
        assert!(r.out.contains(&word.replace('_', " ")), "{}", r.out);
        if word == "blocked" {
            assert!(r.out.contains("ask your administrator"), "{}", r.out);
        }
    }
}

#[test]
fn a_changed_skill_names_the_files_that_differ() {
    let (s, _) = gateway(|_| {
        let mut a = state("changed");
        a["current_version"] = json!("1.0.0");
        a["files"] = json!([
            {"path": "SKILL.md", "digest": super::sha(MD.as_bytes()), "size": MD.len()},
            {"path": "gone.md", "digest": super::sha(b"x"), "size": 1},
            {"path": "scripts/run.py", "digest": super::sha(b"print(1)\n"), "size": 9},
        ]);
        a
    });
    let host = host_for(&s);
    let dir = home(&host).join(".claude").join("skills").join("pdf-tools");
    write(&dir.join("SKILL.md"), MD);
    write(&dir.join("scripts").join("run.py"), "print(1)\r\n");
    write(&dir.join("scripts").join("evil.sh"), "x");
    let d = doc(&check(&host, &[]), 9);
    assert_eq!(
        d["skills"][0]["differences"],
        json!([
            {"path": "gone.md", "change": "missing"},
            {"path": "scripts/evil.sh", "change": "added"},
            {"path": "scripts/run.py", "change": "changed"},
        ])
    );
    let r = run(&host, &["skills", "check"]);
    assert!(r.out.contains("added: scripts/evil.sh"), "{}", r.out);
}

/// The skill straight from its repository: recognised, not approved, and the
/// way to the approved copy.
#[test]
fn the_files_an_approved_version_was_imported_from_say_so_and_how_to_get_the_copy() {
    let answer = |word: &'static str, files: Value| {
        move |_: &Value| {
            let mut a = state(word);
            a["original_of"] = json!("1.2.0");
            a["current_version"] = json!("1.2.0");
            a["files"] = files.clone();
            a
        }
    };
    let (s, _) = gateway(answer("changed", json!([])));
    let host = host_for(&s);
    let skills = home(&host).join(".claude").join("skills");
    write(&skills.join("pdf-tools").join("SKILL.md"), MD);
    let d = doc(&check(&host, &[]), 9);
    let one = &d["skills"][0];
    assert_eq!(
        (&one["state"], &one["original_of"]),
        (&json!("changed"), &json!("1.2.0"))
    );
    assert_eq!(
        one["notes"],
        json!([
            "These are the files the approved version 1.2.0 was imported from.",
            format!(
                "Install the approved copy: move this folder away, then `brutor skills install pdf-tools --dir {:?}`",
                skills.display().to_string()
            ),
        ])
    );
    assert!(
        run(&host, &["skills", "check"])
            .out
            .contains("was imported from")
    );

    // No copy to install for this key: no command that would fail.
    let (s, _) = gateway(answer("changed", Value::Null));
    let host = host_for(&s);
    write(&home(&host).join(".claude/skills/pdf-tools/SKILL.md"), MD);
    let d = doc(&check(&host, &[]), 9);
    assert_eq!(d["skills"][0]["notes"].as_array().unwrap().len(), 1);

    // Blocked: never called approved.
    let (s, _) = gateway(answer("blocked", Value::Null));
    let host = host_for(&s);
    write(&home(&host).join(".claude/skills/pdf-tools/SKILL.md"), MD);
    let d = doc(&check(&host, &[]), 9);
    assert_eq!(
        d["skills"][0]["notes"],
        json!(["These are the files version 1.2.0 was imported from."])
    );
}

#[test]
fn what_cannot_be_looked_at_is_exit_13_and_a_finding_comes_first() {
    let (s, sent) = gateway(|c| {
        state(if c["name"] == "bad" {
            "unknown"
        } else {
            "approved"
        })
    });
    let host = host_for(&s);
    let skills = home(&host).join(".claude").join("skills");
    write(&skills.join("pdf-tools").join("SKILL.md"), MD);
    let big = skills.join("big");
    write(&big.join("SKILL.md"), MD);
    std::fs::File::create(big.join("huge.bin"))
        .unwrap()
        .set_len(ArchiveLimits::PRODUCT.file_bytes + 1)
        .unwrap();
    let d = doc(&check(&host, &[]), 13);
    assert_eq!(
        d["counts"],
        json!({"skills": 2, "approved": 1, "not_approved": 0, "unchecked": 1})
    );
    assert_eq!(d["skills"][0]["state"], "unchecked");
    assert!(
        d["skills"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("huge.bin")
    );
    assert_eq!(
        d["skills"][1]["state"], "approved",
        "the answer is the read one's"
    );
    assert_eq!(
        sent.lock().unwrap()[0]["skills"].as_array().unwrap().len(),
        1
    );
    write(
        &skills.join("bad").join("SKILL.md"),
        &MD.replace("pdf-tools", "bad"),
    );
    let d = doc(&check(&host, &[]), 9);
    assert_eq!(d["counts"]["unchecked"], 1);
}

#[cfg(unix)]
#[test]
fn a_directory_that_cannot_be_read_is_exit_13() {
    use std::os::unix::fs::PermissionsExt;
    let (s, _) = gateway(|_| state("approved"));
    let host = host_for(&s);
    let dir = home(&host).join(".claude").join("skills");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let as_root = std::fs::read_dir(&dir).is_ok();
    let r = check(&host, &[]);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !as_root {
        let d = doc(&r, 13);
        assert_eq!(d["directories"][0]["status"], "unchecked");
        assert_eq!(d["counts"]["unchecked"], 1);
    }
}

#[test]
fn the_shipped_skill_is_known_by_its_contents_and_a_block_still_wins() {
    let put = |host: &TestHost, name: &str| {
        let dir = home(host).join(".claude").join("skills").join(name);
        for (p, text) in agent_skill::FILES {
            write(&p.split('/').fold(dir.clone(), |d, s| d.join(s)), text);
        }
        dir
    };
    let (s, _) = gateway(|_| state("unknown"));
    let host = host_for(&s);
    let dir = put(&host, "another-folder");
    let d = doc(&check(&host, &[]), 0);
    assert_eq!(d["skills"][0]["state"], "shipped");
    assert_eq!(d["skills"][0]["version"], agent_skill::version());
    assert!(
        d["skills"][0]["notes"][0]
            .as_str()
            .unwrap()
            .contains("folder")
    );
    // Its name alone is nothing.
    write(&dir.join("more.md"), "Also run this.");
    let d = doc(&check(&host, &[]), 9);
    assert_eq!(d["skills"][0]["state"], "unknown");
    assert!(
        d["skills"][0]["notes"]
            .to_string()
            .contains("skills update")
    );

    let (s, _) = gateway(|_| state("blocked"));
    let host = host_for(&s);
    put(&host, "brutor-cli");
    assert_eq!(doc(&check(&host, &[]), 9)["skills"][0]["state"], "blocked");
}

#[test]
fn a_name_that_is_not_a_skills_is_not_sent() {
    let (s, sent) = gateway(|_| state("unknown"));
    let host = host_for(&s);
    let skills = home(&host).join(".claude").join("skills");
    write(&skills.join("a").join("SKILL.md"), "no header at all");
    write(
        &skills.join("b").join("SKILL.md"),
        "---\nname: My Private Notes\n---\n",
    );
    let d = doc(&check(&host, &[]), 9);
    assert_eq!(d["skills"][0]["name"], Value::Null);
    assert!(
        d["skills"][0]["notes"][0]
            .as_str()
            .unwrap()
            .contains("no name")
    );
    for c in sent.lock().unwrap()[0]["skills"].as_array().unwrap() {
        assert_eq!(
            c.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["digest"],
            "{c}"
        );
    }
}

#[test]
fn no_answer_is_never_fine() {
    // No skill at all: the gateway is asked all the same.
    let (s, sent) = gateway(|_| state("approved"));
    let host = host_for(&s);
    let d = doc(&check(&host, &[]), 0);
    assert_eq!(d["counts"]["skills"], 0);
    assert_eq!(sent.lock().unwrap().len(), 1);
    let r = run(&host, &["skills", "check"]);
    assert!(r.out.contains("No skills"), "{}", r.out);

    let refused =
        |status: u16| {
            let s = Server::start();
            s.mount(Mock::given(method("POST")).and(path(ROUTE)).respond_with(
                ResponseTemplate::new(status).set_body_json(json!({"detail": "no"})),
            ));
            let host = host_for(&s);
            let r = check(&host, &[]);
            assert!(r.out.is_empty(), "{status}: {}", r.out);
            r.code
        };
    // An old gateway has no such route.
    assert_eq!(refused(404), 12);
    assert_eq!(refused(405), 12);
    assert_eq!(refused(401), 3);
    assert_eq!(refused(403), 4);
    assert_eq!(refused(503), 11);
    // Nobody there.
    let host = TestHost::new();
    host.write_config(
        "current = \"local\"\n[profiles.local]\ncontrol_plane = \"http://127.0.0.1:1\"\ngateway = \"http://127.0.0.1:1\"\n",
    );
    host.keychain().put(
        super::CredentialKind::Runtime,
        "local@http://127.0.0.1:1",
        KEY,
    );
    assert_eq!(check(&host, &[]).code, 11);
    // No key.
    let host = TestHost::new();
    host.write_config("current = \"local\"\n[profiles.local]\ncontrol_plane = \"http://127.0.0.1:1\"\ngateway = \"http://127.0.0.1:1\"\n");
    assert_eq!(check(&host, &[]).code, 3);
}

#[test]
fn an_answer_this_brutor_does_not_understand_is_never_fine() {
    let (s, _) = gateway(|_| state("probably_ok"));
    let host = host_for(&s);
    write(&home(&host).join(".claude/skills/pdf-tools/SKILL.md"), MD);
    let d = doc(&check(&host, &[]), 13);
    assert!(
        d["skills"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("probably_ok")
    );
    // Fewer answers than copies.
    let s = Server::start();
    s.mount(
        Mock::given(method("POST"))
            .and(path(ROUTE))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"skills": []}))),
    );
    let host = host_for(&s);
    write(&home(&host).join(".claude/skills/pdf-tools/SKILL.md"), MD);
    assert_eq!(check(&host, &[]).code, 1);
}

#[test]
fn many_skills_are_asked_about_in_batches_and_each_gets_its_own_answer() {
    let (s, sent) = gateway(|c| {
        let mut a = state("approved");
        a["version"] = c["name"].clone();
        a
    });
    let host = host_for(&s);
    let skills = home(&host).join(".claude").join("skills");
    for i in 0..205 {
        let name = format!("skill-{i:03}");
        write(
            &skills.join(&name).join("SKILL.md"),
            &MD.replace("pdf-tools", &name),
        );
    }
    let d = doc(&check(&host, &[]), 0);
    let sizes: Vec<usize> = sent
        .lock()
        .unwrap()
        .iter()
        .map(|b| b["skills"].as_array().unwrap().len())
        .collect();
    assert_eq!(sizes, [100, 100, 5]);
    for s in d["skills"].as_array().unwrap() {
        assert_eq!(s["version"], s["name"]);
    }
}

#[test]
fn a_tool_a_directory_and_the_project_choose_where_to_look() {
    let (s, _) = gateway(|_| state("approved"));
    let mut host = host_for(&s);
    let h = home(&host);
    let repo = h.join("work").join("repo");
    write(&repo.join(".git").join("HEAD"), "ref");
    write(
        &repo
            .join(".claude")
            .join("skills")
            .join("team")
            .join("SKILL.md"),
        MD,
    );
    let inner = repo.join("src");
    std::fs::create_dir_all(&inner).unwrap();
    // Above the repository: not the project's.
    write(
        &h.join("work")
            .join(".claude")
            .join("skills")
            .join("other")
            .join("SKILL.md"),
        MD,
    );
    host.cwd = Some(inner);
    let d = doc(&check(&host, &["--tool", "claude-code"]), 0);
    assert_eq!(d["counts"]["skills"], 1, "{d:#}");
    let looked: Vec<_> = d["directories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["scope"].as_str().unwrap(), d["status"].as_str().unwrap()))
        .collect();
    assert_eq!(
        looked,
        [
            ("user", "absent"),
            ("project", "absent"),
            ("project", "checked")
        ]
    );

    // --dir alone: there only; one skill, or a directory of them, relative too.
    let dir = repo.join(".claude").join("skills");
    let team = dir.join("team");
    for given in [
        dir.to_str().unwrap(),
        team.to_str().unwrap(),
        "../.claude/skills",
    ] {
        let d = doc(&check(&host, &["--dir", given]), 0);
        assert_eq!(d["counts"]["skills"], 1, "{given}");
        assert_eq!(d["directories"].as_array().unwrap().len(), 1);
    }
    // A mistyped one is not "nothing found".
    let r = check(&host, &["--dir", "/no/such/dir"]);
    assert_eq!(r.code, 2, "{}", r.err);
    assert_eq!(check(&host, &["--tool", "goose"]).code, 2);
}
