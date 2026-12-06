// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Agent Skill generator on a small CLI of its own: a command added to
//! the tree appears with no change to the generator; each guard is planted
//! (a hand-edited generated file, a hand-written file changed without the
//! digest, a placeholder missing or unknown, a digest written by hand, a
//! symbolic link) and must fail, and the clean fixture must pass. The last
//! test holds this repository's committed skill to what its sources produce.

// Test code only: a panic is how a test fails.
#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::{Value, json};
    use xtask::Mode;
    use xtask::skill::{SkillConfig, bundle_digest, skill};

    struct Fixture {
        _dir: tempfile::TempDir,
        config: SkillConfig,
    }

    const TEMPLATE: &str = "---\nname: \"widget-cli\"\ndescription: \"Use widget.\"\n---\n\n# Widget\n\n{{exit_codes}}\n\n## Commands\n\n{{commands}}\n";
    const SIDECAR: &str = "format: brutor.skill/1\nversion: \"1.2.3\"\n";

    fn node(path: &str, about: &str, runnable: bool, subcommands: Vec<Value>) -> Value {
        let name = path.rsplit(' ').next().unwrap_or(path);
        json!({"name": name, "path": path, "about": about, "feature": null, "origin": "community",
               "external": false, "executable": null, "availability": "available",
               "runnable": runnable, "output": if runnable { json!("Thing") } else { Value::Null },
               "exit_codes": [0, 1, 2, 130],
               "args": [{"name": "name", "help": "The thing", "value_type": "string", "values": [],
                         "required": true, "repeatable": false}],
               "flags": [{"name": "dry-run", "short": null, "help": "Write | nothing", "value_type": "boolean",
                          "value_name": null, "values": [], "default": null, "env": null,
                          "required": false, "repeatable": false}],
               "subcommands": subcommands})
    }

    fn tree(extra: Option<Value>) -> Value {
        let mut commands = vec![
            node(
                "things",
                "Things",
                false,
                vec![
                    node("things list", "List the things", true, vec![]),
                    node("things make", "Make one", true, vec![]),
                ],
            ),
            node("version", "The version", true, vec![]),
        ];
        commands.extend(extra);
        json!({
            "apiVersion": "ai.brutor/cli/v1", "kind": "CommandTree", "binary": "widget",
            "global_flags": [{"name": "json", "short": null, "help": "Same as --output json",
                              "value_type": "boolean", "value_name": null, "values": [], "default": null,
                              "env": null, "required": false, "repeatable": false}],
            "commands": commands,
            "exit_codes": [
                {"code": 0, "name": "ok", "meaning": "Success"},
                {"code": 2, "name": "usage", "meaning": "Bad | flags"}
            ],
            "error_codes": [{"code": "usage", "exit_code": 2, "meaning": "Bad flags or arguments"}],
            "kinds": []
        })
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_owned();
        let config = SkillConfig {
            tree: root.join("commands.json"),
            template: root.join("template"),
            out: root.join("widget-cli"),
        };
        fs::write(&config.tree, tree(None).to_string()).unwrap();
        fs::create_dir_all(&config.template).unwrap();
        fs::write(config.template.join("SKILL.md"), TEMPLATE).unwrap();
        fs::write(config.template.join("brutor.skill.yaml"), SIDECAR).unwrap();
        fs::create_dir_all(config.out.join("references")).unwrap();
        fs::write(
            config.out.join("references/recipes.md"),
            "# Recipes\n\nBy hand.\n",
        )
        .unwrap();
        Fixture { _dir: dir, config }
    }

    fn read(f: &Fixture, path: &str) -> String {
        fs::read_to_string(f.config.out.join(path)).unwrap()
    }

    fn check_fails(f: &Fixture, needle: &str) {
        let errors = skill(&f.config, Mode::Check).unwrap_err();
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "{needle:?} not in {errors:#?}"
        );
    }

    #[test]
    fn writes_the_generated_files_and_then_checks_clean() {
        let f = fixture();
        assert!(
            skill(&f.config, Mode::Check).is_err(),
            "nothing is written yet"
        );
        skill(&f.config, Mode::Write).unwrap();
        let summary = skill(&f.config, Mode::Check).unwrap();
        assert_eq!(summary[0], "skill brutor-cli: 3 generated, 1 hand-written");

        let md = read(&f, "SKILL.md");
        assert!(md.starts_with("---\nname: \"widget-cli\"\n"), "{md}");
        assert!(md.contains("| 2 | `usage` | Bad \\| flags |"), "{md}");
        assert!(
            md.contains("- `brutor things` (list, make): Things"),
            "{md}"
        );
        assert!(md.contains("- `brutor version`: The version"), "{md}");
        assert!(!md.contains("{{"), "{md}");

        let commands = read(&f, "references/commands.md");
        assert!(commands.contains("### brutor things make"), "{commands}");
        assert!(
            commands.contains("Usage: `brutor things make NAME [FLAGS]`"),
            "{commands}"
        );
        assert!(
            commands.contains("| `--dry-run` | Write \\| nothing |"),
            "{commands}"
        );
        assert!(commands.contains("Writes: `Thing`."), "{commands}");
        assert!(commands.contains("Exit codes: 0, 1, 2, 130."), "{commands}");

        let errors = read(&f, "references/errors.md");
        assert!(
            errors.contains("| `usage` | 2 | Bad flags or arguments |"),
            "{errors}"
        );

        // The sidecar: the template, then the digest of every other file.
        let sidecar = read(&f, "brutor.skill.yaml");
        let files: Vec<(String, Vec<u8>)> = [
            "SKILL.md",
            "references/commands.md",
            "references/errors.md",
            "references/recipes.md",
        ]
        .iter()
        .map(|p| ((*p).to_owned(), fs::read(f.config.out.join(p)).unwrap()))
        .collect();
        let digest = bundle_digest(files.iter().map(|(p, b)| (p.as_str(), b.as_slice())));
        assert_eq!(sidecar, format!("{SIDECAR}bundle_digest: \"{digest}\"\n"));
        assert_eq!(summary[1], format!("bundle digest: {digest}"));
    }

    #[test]
    fn a_command_added_to_the_tree_appears_with_no_change_here() {
        let f = fixture();
        skill(&f.config, Mode::Write).unwrap();
        fs::write(
            &f.config.tree,
            tree(Some(node("gizmo", "Gizmos", true, vec![]))).to_string(),
        )
        .unwrap();
        check_fails(&f, "cli/skill/brutor-cli/SKILL.md differs");
        check_fails(&f, "references/commands.md differs");
        check_fails(&f, "brutor.skill.yaml differs");
        skill(&f.config, Mode::Write).unwrap();
        assert!(read(&f, "SKILL.md").contains("- `brutor gizmo`: Gizmos"));
        assert!(read(&f, "references/commands.md").contains("## brutor gizmo"));
    }

    #[test]
    fn a_hand_edited_generated_file_fails() {
        let f = fixture();
        skill(&f.config, Mode::Write).unwrap();
        let p = f.config.out.join("references/errors.md");
        let text = fs::read_to_string(&p).unwrap() + "| `mine` | 3 | added by hand |\n";
        fs::write(&p, text).unwrap();
        check_fails(&f, "references/errors.md differs");
    }

    #[test]
    fn a_hand_written_file_changed_without_the_digest_fails() {
        let f = fixture();
        skill(&f.config, Mode::Write).unwrap();
        fs::write(
            f.config.out.join("references/recipes.md"),
            "# Recipes\n\nChanged.\n",
        )
        .unwrap();
        check_fails(&f, "brutor.skill.yaml differs");
        // A new hand-written file is covered too.
        skill(&f.config, Mode::Write).unwrap();
        fs::write(f.config.out.join("references/more.md"), "# More\n").unwrap();
        check_fails(&f, "brutor.skill.yaml differs");
        skill(&f.config, Mode::Write).unwrap();
        assert_eq!(
            skill(&f.config, Mode::Check).unwrap()[0],
            "skill brutor-cli: 3 generated, 2 hand-written"
        );
    }

    #[test]
    fn a_missing_or_unknown_placeholder_fails() {
        let f = fixture();
        fs::write(
            f.config.template.join("SKILL.md"),
            TEMPLATE.replace("{{commands}}", ""),
        )
        .unwrap();
        check_fails(&f, "the placeholder {{commands}} must be there once");
        fs::write(
            f.config.template.join("SKILL.md"),
            format!("{TEMPLATE}{{{{exit_codes}}}}\n"),
        )
        .unwrap();
        check_fails(&f, "the placeholder {{exit_codes}} must be there once");
        fs::write(
            f.config.template.join("SKILL.md"),
            format!("{TEMPLATE}{{{{flags}}}}\n"),
        )
        .unwrap();
        check_fails(&f, "an unknown placeholder");
    }

    #[test]
    fn a_digest_in_the_sidecar_template_is_refused() {
        let f = fixture();
        fs::write(
            f.config.template.join("brutor.skill.yaml"),
            format!("{SIDECAR}bundle_digest: \"sha256:00\"\n"),
        )
        .unwrap();
        check_fails(&f, "bundle_digest is written by `cargo xtask skill`");
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_in_the_skill_is_refused() {
        let f = fixture();
        std::os::unix::fs::symlink("/etc/hosts", f.config.out.join("references/hosts.md")).unwrap();
        check_fails(&f, "a symbolic link");
    }

    #[test]
    fn the_committed_skill_is_up_to_date() {
        let config = SkillConfig::community();
        if let Err(errors) = skill(&config, Mode::Check) {
            panic!(
                "the committed cli/skill/brutor-cli/ differs from what the CLI's sources produce: run `cargo xtask skill`\n{}",
                errors.join("\n")
            );
        }
    }
}
