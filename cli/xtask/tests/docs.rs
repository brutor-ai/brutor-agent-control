// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The docs generator on a small CLI of its own: a command, kind or
//! variable added to a source appears with no change to the generator; each
//! guard is planted (a hand-edited page, a stale page, a missing page,
//! sources that contradict each other) and must fail, and the clean fixture
//! must pass. The last test holds this repository's committed pages to what
//! its sources produce.

// Test code only: a panic is how a test fails.
#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use xtask::Mode;
    use xtask::docs::http::HttpExits;
    use xtask::docs::{DocsConfig, docs};

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        config: DocsConfig,
    }

    const ENV: &str = r#"
    pub static REGISTRY: &[EnvVar] = &[
        EnvVar {
            name: "WIDGET_PROFILE",
            definer: Definer::Brutor,
            secret: false,
            description: "The profile, \
                          instead of the file's.",
            example: "ci",
        },
        EnvVar {
            name: "NO_COLOR",
            definer: Definer::Standard,
            secret: false,
            description: "No colour.",
            example: "1",
        },
    ];
    "#;

    const LEDGER: &str = r#"surfaces:
      admin:
        document: doc.json
        editions: control_plane
        name_prefix: /v1/admin
        entries:
          - {op: "GET /v1/admin/things", command: things list}
          - {op: "POST /v1/admin/things", command: things create}
          - {prefix: "/v1/admin/other/**", excluded: "a console screen"}
    "#;

    fn flag(name: &str, help: &str) -> Value {
        json!({"name": name, "short": null, "help": help, "value_type": "boolean", "value_name": null,
               "values": [], "default": null, "env": null, "required": false, "repeatable": false})
    }

    fn node(path: &str, about: &str, output: Option<&str>, subcommands: Vec<Value>) -> Value {
        let name = path.rsplit(' ').next().unwrap_or(path);
        json!({"name": name, "path": path, "about": about, "feature": null, "origin": "community",
               "external": false, "executable": null, "availability": "available",
               "runnable": subcommands.is_empty(), "output": output, "exit_codes": [0, 1, 2, 130],
               "args": [], "flags": [], "subcommands": subcommands})
    }

    fn tree() -> Value {
        json!({
            "apiVersion": "ai.brutor/cli/v1", "kind": "CommandTree", "binary": "widget",
            "global_flags": [flag("json", "Same as --output json")],
            "commands": [
                node("things", "Things: list and create", None, vec![
                    node("things list", "List the things", Some("ThingList"), vec![]),
                    node("things create", "Create a thing from {a file} <with> | pipes", Some("Thing"), vec![]),
                ]),
                node("version", "The version", Some("Version"), vec![]),
            ],
            "exit_codes": [
                {"code": 0, "name": "ok", "meaning": "Success"},
                {"code": 1, "name": "unexpected", "meaning": "A bug"},
                {"code": 2, "name": "usage", "meaning": "Bad flags"},
                {"code": 130, "name": "interrupted", "meaning": "Ctrl-C"}
            ],
            "error_codes": [{"code": "usage", "exit_code": 2, "meaning": "Bad flags or arguments"}],
            "kinds": [
                {"name": "Thing", "owner": "cli", "about": "One thing"},
                {"name": "ThingList", "owner": "cli", "about": "A page of things"},
                {"name": "Version", "owner": "cli", "about": "The version"},
                {"name": "AgentRun", "owner": "another-product", "about": "Not ours"}
            ]
        })
    }

    fn output_schema(kind: &str) -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema", "title": kind,
            "description": format!("The {kind}."), "type": "object",
            "properties": {
                "apiVersion": {"type": "string", "const": "ai.brutor/cli/v1", "description": "The contract."},
                "kind": {"type": "string", "const": kind},
                "status": {"$ref": "#/$defs/Status", "description": "Its status."},
                "name": {"type": ["string", "null"], "description": "Its name."}
            },
            "required": ["apiVersion", "kind", "status"],
            "$defs": {"Status": {"oneOf": [
                {"type": "string", "const": "ok", "description": "Fine."},
                {"type": "string", "const": "fail", "description": "Not fine."}
            ]}}
        })
    }

    fn document() -> Value {
        json!({
            "openapi": "3.1.0", "info": {"title": "t", "version": "1"},
            "paths": {
                "/v1/admin/things": {
                    "get": {"summary": "List things", "responses": {
                        "200": {"description": "ok"},
                        "403": {"description": "`not_yours`: the thing is another's"}}},
                    "post": {"summary": "Create a thing", "responses": {
                        "200": {"description": "ok"},
                        "422": {"description": "Validation Error"}}}
                },
                "/v1/admin/other/x": {"get": {"responses": {"200": {"description": "ok"}}}}
            }
        })
    }

    /// A mapping of the fixture's own (the real one is the CLI's, run).
    fn http_exits() -> HttpExits {
        let mut statuses = BTreeMap::new();
        for s in 400..=599u16 {
            let outcome = match s {
                400 | 422 => ("invalid", 7),
                401 => ("not_authenticated", 3),
                500..=599 => ("server_error", 11),
                _ => ("invalid_response", 1),
            };
            statuses.insert(s, (outcome.0.to_owned(), outcome.1));
        }
        HttpExits {
            statuses,
            unknown: ("invalid_response".to_owned(), 1),
            refusal_codes: vec![("feature_not_licensed".to_owned(), 12)],
        }
    }

    fn write_json(path: &Path, value: &Value) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(
            path,
            serde_json::to_string_pretty(value).unwrap_or_default(),
        );
    }

    impl Fixture {
        fn new() -> Fixture {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().to_path_buf();
            let config = DocsConfig {
                documents: root.clone(),
                ledger: root.join("api-coverage.yaml"),
                tree: root.join("commands.json"),
                output_schemas: root.join("schemas/output"),
                config_schemas: root.join("schemas/config"),
                provider_schemas: root.join("schemas/provider/v1"),
                env_registry: root.join("env_vars.rs"),
                out: root.join("docs/generated"),
                http: http_exits(),
            };
            let _ = fs::write(&config.ledger, LEDGER);
            let _ = fs::write(&config.env_registry, ENV);
            write_json(&config.tree, &tree());
            write_json(&root.join("doc.json"), &document());
            for kind in ["Thing", "ThingList", "Version"] {
                write_json(
                    &config.output_schemas.join(format!("{kind}.json")),
                    &output_schema(kind),
                );
            }
            Fixture {
                _dir: dir,
                root,
                config,
            }
        }

        fn tree(&self) -> Value {
            serde_json::from_str(&fs::read_to_string(&self.config.tree).unwrap_or_default())
                .unwrap_or(Value::Null)
        }

        fn set_tree(&self, tree: &Value) {
            write_json(&self.config.tree, tree);
        }

        fn page(&self, path: &str) -> String {
            fs::read_to_string(self.config.out.join(path)).unwrap_or_default()
        }

        fn write(&self) -> Vec<String> {
            match docs(&self.config, Mode::Write) {
                Ok(summary) => summary,
                Err(errors) => panic!("{}", errors.join("\n")),
            }
        }

        fn check(&self) -> Result<Vec<String>, Vec<String>> {
            docs(&self.config, Mode::Check)
        }
    }

    const COMMANDS: &str = "src/content/docs/cli/commands";
    const KINDS: &str = "src/content/docs/cli/output-kinds";
    const CONFIG: &str = "src/content/docs/cli/configuration-reference";

    #[test]
    fn a_clean_fixture_writes_and_then_checks() {
        let f = Fixture::new();
        assert!(f.check().is_err(), "nothing is written yet");
        let summary = f.write();
        assert!(
            summary.contains(&"commands: 3 pages".to_owned()),
            "{summary:?}"
        );
        assert!(
            summary.contains(&"output kinds: 4 pages".to_owned()),
            "{summary:?}"
        );
        assert!(
            summary.contains(&"configuration reference: 0 pages".to_owned()),
            "{summary:?}"
        );
        assert!(f.check().is_ok());
    }

    #[test]
    fn the_command_page_says_what_the_sources_say() {
        let f = Fixture::new();
        f.write();
        let page = f.page(&format!("{COMMANDS}/things.mdx"));
        assert!(
            page.starts_with("---\ntitle: \"widget things\"\n"),
            "{page}"
        );
        assert!(
            page.contains("{/* Generated by `cargo xtask docs`"),
            "{page}"
        );
        assert!(page.contains("## `widget things list`"), "{page}");
        assert!(
            page.contains("[`widget things list`](#widget-things-list)"),
            "{page}"
        );
        assert!(page.contains("widget things list [OPTIONS]"), "{page}");
        assert!(
            page.contains("**Writes:** [`ThingList`](/cli/output-kinds/thing-list/)"),
            "{page}"
        );
        assert!(
            page.contains("`0` ok, `1` unexpected, `2` usage, `130` interrupted"),
            "{page}"
        );
        assert!(page.contains("| `GET /v1/admin/things` | List things | `403` `not_yours`: the thing is another's |"), "{page}");
        // The framework's generic 422 is said once, on the contract page.
        assert!(!page.contains("Validation Error"), "{page}");
        // Text from a help string cannot become JSX, an expression or a column.
        assert!(
            page.contains("Create a thing from &#123;a file&#125; &lt;with&gt; \\| pipes."),
            "{page}"
        );
        assert!(!page.contains("edition: enterprise"), "{page}");
    }

    #[test]
    fn the_partials_and_kind_pages_come_from_their_sources() {
        let f = Fixture::new();
        f.write();
        let exit = f.page("src/partials/cli-exit-codes.mdx");
        assert!(
            exit.contains("| `130` | `interrupted` | Ctrl-C |"),
            "{exit}"
        );
        let errors = f.page("src/partials/cli-error-codes.mdx");
        assert!(
            errors.contains("| `usage` | `2` | Bad flags or arguments |"),
            "{errors}"
        );
        let env = f.page("src/partials/cli-environment-variables.mdx");
        assert!(
            env.contains("| `WIDGET_PROFILE` | `ci` | The profile, instead of the file's. |"),
            "{env}"
        );
        assert!(env.contains("A convention other software shares."), "{env}");
        let flags = f.page("src/partials/cli-global-flags.mdx");
        assert!(
            flags.contains("| `--json` |   | Same as --output json. |"),
            "{flags}"
        );
        let kind = f.page(&format!("{KINDS}/thing.mdx"));
        assert!(
            kind.contains("| `status` | [`Status`](#status) | yes | Its status. |"),
            "{kind}"
        );
        assert!(kind.contains("| `fail` | Not fine. |"), "{kind}");
        assert!(
            kind.contains(
                "Written by [`widget things create`](/cli/commands/things/#widget-things-create)."
            ),
            "{kind}"
        );
        let index = f.page(&format!("{KINDS}/index.mdx"));
        assert!(
            index.contains("| `AgentRun` | `another-product` |"),
            "{index}"
        );
    }

    #[test]
    fn a_command_added_to_the_tree_gets_its_page_with_no_generator_change() {
        let f = Fixture::new();
        f.write();
        let mut tree = f.tree();
        if let Some(commands) = tree["commands"].as_array_mut() {
            commands.push(node(
                "gadgets",
                "Gadgets",
                None,
                vec![node("gadgets show", "Show one", Some("Thing"), vec![])],
            ));
        }
        f.set_tree(&tree);
        let stale = f.check().err().unwrap_or_default();
        assert!(
            stale
                .iter()
                .any(|e| e.contains("commands/gadgets.mdx differs")),
            "{stale:?}"
        );
        f.write();
        assert!(
            f.page(&format!("{COMMANDS}/gadgets.mdx"))
                .contains("## `widget gadgets show`")
        );
        assert!(
            f.page(&format!("{COMMANDS}/index.mdx"))
                .contains("[`widget gadgets`](/cli/commands/gadgets/)")
        );
        assert!(f.check().is_ok());
    }

    #[test]
    fn an_enterprise_command_is_marked() {
        let f = Fixture::new();
        let mut tree = f.tree();
        let mut group = node(
            "tenants",
            "Tenants",
            None,
            vec![node("tenants list", "List", Some("Thing"), vec![])],
        );
        group["feature"] = json!("multi_tenant");
        let mut nested = node("things purge", "Purge", Some("Thing"), vec![]);
        nested["feature"] = json!("purge");
        if let Some(commands) = tree["commands"].as_array_mut() {
            commands.push(group);
            if let Some(subs) = commands[0]["subcommands"].as_array_mut() {
                subs.push(nested);
            }
        }
        f.set_tree(&tree);
        f.write();
        let page = f.page(&format!("{COMMANDS}/tenants.mdx"));
        assert!(page.contains("edition: enterprise\n"), "{page}");
        assert!(
            page.contains("  badge:\n    text: Enterprise\n    variant: note\n"),
            "{page}"
        );
        assert!(!page.contains("<EnterpriseOnly"), "{page}");
        let things = f.page(&format!("{COMMANDS}/things.mdx"));
        assert!(
            things.contains(
                "import EnterpriseOnly from '../../../../components/EnterpriseOnly.astro';"
            ),
            "{things}"
        );
        assert!(
            things.contains("<EnterpriseOnly feature=\"the `purge` feature\">"),
            "{things}"
        );
        assert!(!things.contains("edition: enterprise"), "{things}");
        let index = f.page(&format!("{COMMANDS}/index.mdx"));
        assert!(index.contains("| Enterprise (`multi_tenant`) |"), "{index}");
    }

    #[test]
    fn a_hand_edited_stale_or_missing_page_fails_the_check() {
        let f = Fixture::new();
        f.write();
        let page = f.config.out.join(format!("{COMMANDS}/things.mdx"));
        let _ = fs::write(
            &page,
            f.page(&format!("{COMMANDS}/things.mdx")) + "\nA hand-written line.\n",
        );
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("commands/things.mdx differs")),
            "{errors:?}"
        );

        f.write();
        let extra = f.config.out.join(format!("{COMMANDS}/retired.mdx"));
        let _ = fs::write(&extra, "---\ntitle: x\n---\n");
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("commands/retired.mdx is not generated")),
            "{errors:?}"
        );
        f.write();
        assert!(!extra.exists(), "the write removes a stale page");

        let _ = fs::remove_file(f.config.out.join("src/partials/cli-exit-codes.mdx"));
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("cli-exit-codes.mdx differs")),
            "{errors:?}"
        );
    }

    #[test]
    fn sources_that_contradict_each_other_fail() {
        let f = Fixture::new();
        let mut tree = f.tree();
        tree["commands"][1]["output"] = json!("Unregistered");
        f.set_tree(&tree);
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors.iter().any(|e| e.contains("writes `Unregistered`")),
            "{errors:?}"
        );

        let f = Fixture::new();
        write_json(
            &f.config.output_schemas.join("Orphan.json"),
            &output_schema("Orphan"),
        );
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Orphan.json is the schema of a kind")),
            "{errors:?}"
        );

        let f = Fixture::new();
        let _ = fs::remove_file(f.config.output_schemas.join("Version.json"));
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors.iter().any(|e| e.contains("`Version` has no schema")),
            "{errors:?}"
        );

        let f = Fixture::new();
        let _ = fs::write(
            &f.config.ledger,
            LEDGER.replace("GET /v1/admin/things\"", "GET /v1/admin/gone\""),
        );
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("`GET /v1/admin/gone` is not in doc.json")),
            "{errors:?}"
        );

        let f = Fixture::new();
        let _ = fs::write(&f.config.env_registry, ENV.replace("example: \"ci\",", ""));
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors.iter().any(|e| e.contains("no `example`")),
            "{errors:?}"
        );
    }

    fn config_kind(kind: &str, order: u32, feature: Option<&str>, references: &[&str]) -> Value {
        json!({"kind": kind, "api_version": "ai.brutor/config/v1", "order": order,
               "description": format!("A {kind}"), "feature": feature, "natural_key": "metadata.name",
               "references": references, "applies": true,
               "permissions": {"read": "thing:read", "create": "thing:create"}})
    }

    fn config_schema(kind: &str) -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema", "title": kind, "type": "object",
            "required": ["apiVersion", "kind", "metadata", "spec"],
            "properties": {
                "apiVersion": {"const": "ai.brutor/config/v1"},
                "kind": {"const": kind},
                "metadata": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
                "spec": {"type": "object", "properties": {
                    "size": {"anyOf": [{"type": "integer", "maximum": 9}, {"type": "null"}], "default": null, "description": "How big"},
                    "ref": {"$ref": "#/$defs/NameRef"}
                }}
            },
            "$defs": {"NameRef": {"type": "object", "properties": {"name": {"type": "string"}}}},
            "examples": [{"apiVersion": "ai.brutor/config/v1", "kind": kind, "metadata": {"name": "one"}, "spec": {"size": 3}}]
        })
    }

    #[test]
    fn recorded_configuration_kinds_get_pages_in_apply_order() {
        let f = Fixture::new();
        let dir = &f.config.config_schemas;
        write_json(
            &dir.join("kinds.json"),
            &json!({"kinds": [
                config_kind("Widget", 2, None, &["MCPServer"]),
                config_kind("MCPServer", 1, None, &[]),
                config_kind("Bundle", 3, Some("policy_as_code"), &["Widget"])
            ]}),
        );
        for kind in ["Widget", "MCPServer", "Bundle"] {
            write_json(&dir.join(format!("{kind}.json")), &config_schema(kind));
        }
        write_json(&dir.join("contract.json"), &json!({"Plan": {}}));
        write_json(
            &f.config.provider_schemas.join("ExpandRequest.json"),
            &output_schema("ExpandRequest"),
        );
        let summary = f.write();
        assert!(
            summary.contains(&"configuration reference: 5 pages".to_owned()),
            "{summary:?}"
        );
        let index = f.page(&format!("{CONFIG}/index.mdx"));
        let mcp = index
            .find("[`MCPServer`](/cli/configuration-reference/mcp-server/)")
            .unwrap_or(usize::MAX);
        let widget = index
            .find("[`Widget`](/cli/configuration-reference/widget/)")
            .unwrap_or(0);
        assert!(mcp < widget, "{index}");
        assert!(
            index.contains("| Enterprise (`policy_as_code`) |"),
            "{index}"
        );
        let page = f.page(&format!("{CONFIG}/widget.mdx"));
        assert!(
            page.contains(
                "**May reference:** [`MCPServer`](/cli/configuration-reference/mcp-server/)"
            ),
            "{page}"
        );
        assert!(page.contains("| create | `thing:create` |"), "{page}");
        assert!(
            page.contains("| `spec.size` | integer or null |   | How big. At most 9. |"),
            "{page}"
        );
        assert!(
            page.contains("| `spec.ref` | [`NameRef`](#nameref) |"),
            "{page}"
        );
        assert!(page.contains("```yaml\napiVersion: ai.brutor/config/v1\nkind: Widget\nmetadata:\n  name: one\nspec:\n  size: 3\n```"), "{page}");
        let bundle = f.page(&format!("{CONFIG}/bundle.mdx"));
        assert!(bundle.contains("edition: enterprise\n"), "{bundle}");
        let contract = f.page(&format!("{CONFIG}/provider-contract.mdx"));
        assert!(contract.contains("## `ExpandRequest`"), "{contract}");
        assert!(
            contract.contains("[`ExpandRequest.Status`](#expandrequeststatus)"),
            "{contract}"
        );

        // A listed kind without its schema, and a schema nobody lists, fail.
        let _ = fs::remove_file(dir.join("Bundle.json"));
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Bundle.json, the schema of the listed kind")),
            "{errors:?}"
        );
        write_json(&dir.join("Bundle.json"), &config_schema("Bundle"));
        write_json(&dir.join("Stray.json"), &config_schema("Stray"));
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("Stray.json is the schema of a kind")),
            "{errors:?}"
        );
        assert!(f.root.exists());
    }

    #[test]
    fn each_operations_permission_is_on_its_command_page() {
        let f = Fixture::new();
        f.write();
        let page = f.page(&format!("{COMMANDS}/things.mdx"));
        assert!(
            !page.contains("Permission"),
            "no extension, no column: {page}"
        );

        let mut doc = document();
        doc["paths"]["/v1/admin/things"]["get"]["x-brutor-permission"] =
            json!({"requires": "permission", "any_of": ["thing:read"]});
        doc["paths"]["/v1/admin/things"]["post"]["x-brutor-permission"] = json!({"requires": "permission",
            "all_of": [{"any_of": ["thing:create"]}, {"any_of": ["group:read", "group:update"]}]});
        write_json(&f.root.join("doc.json"), &doc);
        let stale = f.check().err().unwrap_or_default();
        assert!(
            stale
                .iter()
                .any(|e| e.contains("commands/things.mdx differs")),
            "{stale:?}"
        );
        f.write();
        let page = f.page(&format!("{COMMANDS}/things.mdx"));
        assert!(
            page.contains("| Operation | What it is | Permission | Documented refusals |"),
            "{page}"
        );
        assert!(
            page.contains("| `GET /v1/admin/things` | List things | `thing:read` | `403`"),
            "{page}"
        );
        assert!(
            page.contains(
                "**[Permission](/administration/administrators-and-roles/):** `thing:read`"
            ),
            "{page}"
        );
        assert!(
            page.contains("`thing:create` and one of `group:read`, `group:update`"),
            "{page}"
        );

        // A form the docs cannot say fails, naming the operation.
        doc["paths"]["/v1/admin/things"]["get"]["x-brutor-permission"] =
            json!({"requires": "root"});
        write_json(&f.root.join("doc.json"), &doc);
        let errors = f.check().err().unwrap_or_default();
        assert!(
            errors.iter().any(|e| e.contains(
                "`GET /v1/admin/things`: x-brutor-permission: an unknown requirement `root`"
            )),
            "{errors:?}"
        );
    }

    #[test]
    fn the_refusal_to_exit_table_is_the_mapping() {
        let f = Fixture::new();
        f.write();
        let table = f.page("src/partials/cli-http-exit-codes.mdx");
        assert!(table.contains("| Status | Error code | Exit |"), "{table}");
        assert!(
            table.contains("| `400`, `422` | `invalid` | `7` |"),
            "{table}"
        );
        assert!(
            table.contains("| `401` | `not_authenticated` | `3` |"),
            "{table}"
        );
        assert!(
            table.contains("| `5xx` | `server_error` | `11` |"),
            "{table}"
        );
        assert!(
            table.contains("| any other | `invalid_response` | `1` unexpected |"),
            "{table}"
        );
        assert!(
            table.contains("| `feature_not_licensed` | `12` |"),
            "{table}"
        );

        // The mapping changes: the committed table is stale.
        let mut config = f.config.clone();
        config
            .http
            .statuses
            .insert(501, ("not_available".to_owned(), 12));
        let errors = docs(&config, Mode::Check).err().unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.contains("cli-http-exit-codes.mdx differs")),
            "{errors:?}"
        );
        docs(&config, Mode::Write).unwrap_or_default();
        let table = f.page("src/partials/cli-http-exit-codes.mdx");
        assert!(
            table.contains("| `5xx` but `501` | `server_error` | `11` |"),
            "{table}"
        );
        assert!(
            table.contains("| `501` | `not_available` | `12` |"),
            "{table}"
        );
    }

    #[test]
    fn the_committed_pages_are_up_to_date() {
        let config = DocsConfig::community();
        if let Err(errors) = docs(&config, Mode::Check) {
            panic!(
                "the committed cli/docs/generated/ differs from what the CLI's sources produce: run `cargo xtask docs`\n{}",
                errors.join("\n")
            );
        }
    }
}
