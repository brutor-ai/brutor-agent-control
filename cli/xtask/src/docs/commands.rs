// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The command reference (a page per top-level command, and its index with
//! the global flags) and the partials the hand-written pages import: the
//! exit codes, the CLI's error codes, the global flags and the environment
//! variables.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::tree::{Flag, Node, Positional, Tree};
use super::{COMMANDS, Operation, PARTIALS, Sources, header, kinds, mdx};

const TREE: &str = "the command tree (`brutor commands --json`, cli/tests/fixtures/commands.json)";
const EXIT_CODES: &str = "/cli/output-and-exit-codes/#exit-codes";
const PERMISSIONS: &str = "/administration/administrators-and-roles/";
const ENTERPRISE_BADGE: &str = "  badge:\n    text: Enterprise\n    variant: note\n";

pub fn render(sources: &Sources, files: &mut BTreeMap<String, String>) {
    let tree = &sources.tree;
    files.insert(format!("{COMMANDS}/index.mdx"), index(tree));
    for (i, node) in tree.commands.iter().enumerate() {
        files.insert(
            format!("{COMMANDS}/{}.mdx", node.name),
            group(sources, node, i + 1),
        );
    }
    files.insert(format!("{PARTIALS}/cli-exit-codes.mdx"), exit_codes(tree));
    files.insert(format!("{PARTIALS}/cli-error-codes.mdx"), error_codes(tree));
    files.insert(
        format!("{PARTIALS}/cli-global-flags.mdx"),
        format!("{}\n{}", header(TREE), flags_table(&tree.global_flags)),
    );
    files.insert(
        format!("{PARTIALS}/cli-environment-variables.mdx"),
        environment(sources),
    );
}

fn command_link(tree: &Tree, node: &Node) -> String {
    format!(
        "[{}](/cli/commands/{}/)",
        mdx::code_cell(&format!("{} {}", tree.binary, node.path)),
        node.name
    )
}

fn index(tree: &Tree) -> String {
    let mut out = String::new();
    out.push_str("---\ntitle: Command reference\n");
    let _ = writeln!(
        out,
        "description: {}",
        mdx::yaml_string(&format!(
            "Every {} command: its synopsis, arguments and flags, the document it writes, its exit codes and the API operations it calls, generated from the CLI itself.",
            tree.binary
        ))
    );
    out.push_str("sidebar:\n  label: All commands\n  order: 0\n---\n\n");
    out.push_str(&header(TREE));
    let _ = writeln!(
        out,
        "\nEvery command of `{0}`, written from the CLI's own command tree: `{0} commands --json` prints the same tree for a script or an agent. A page per top-level command gives each subcommand's synopsis, arguments, flags, the [document it writes](/cli/output-kinds/), its [exit codes]({EXIT_CODES}) and the API operations it calls.\n",
        tree.binary
    );
    let enterprise = tree.commands.iter().any(|n| n.feature.is_some());
    let rows: Vec<Vec<String>> = tree
        .commands
        .iter()
        .map(|n| {
            let mut row = vec![command_link(tree, n), about_cell(n)];
            if enterprise {
                row.push(edition_cell(n));
            }
            row
        })
        .collect();
    let mut head = vec!["Command", "What it does"];
    if enterprise {
        head.push("Edition");
    }
    out.push_str(&mdx::table(&head, &rows));
    out.push_str("\n## Global flags\n\nEvery command takes these flags:\n\n");
    out.push_str(&flags_table(&tree.global_flags));
    let _ = writeln!(
        out,
        "\nThe environment variables `{}` reads are in [Environment variables](/reference/environment-variables/#the-brutor-cli).",
        tree.binary
    );
    out
}

fn about_cell(node: &Node) -> String {
    node.about
        .as_deref()
        .map(|a| mdx::cell(&mdx::sentence(a)))
        .unwrap_or_default()
}

fn edition_cell(node: &Node) -> String {
    match &node.feature {
        Some(feature) => format!("Enterprise ({})", mdx::code_cell(feature)),
        None => "Community and Enterprise".to_owned(),
    }
}

fn group(sources: &Sources, node: &Node, order: usize) -> String {
    let tree = &sources.tree;
    let full = format!("{} {}", tree.binary, node.path);
    let mut out = String::new();
    let _ = writeln!(out, "---\ntitle: {}", mdx::yaml_string(&full));
    let description = node
        .about
        .clone()
        .unwrap_or_else(|| format!("The `{full}` command."));
    let _ = writeln!(
        out,
        "description: {}",
        mdx::yaml_string(&mdx::sentence(&description))
    );
    if node.feature.is_some() {
        out.push_str("edition: enterprise\n");
    }
    let _ = write!(
        out,
        "sidebar:\n  label: {}\n  order: {order}\n",
        mdx::yaml_string(&node.name)
    );
    if node.feature.is_some() {
        out.push_str(ENTERPRISE_BADGE);
    }
    out.push_str("---\n\n");
    let nested_enterprise = node.feature.is_none() && tree_has_feature(node);
    if nested_enterprise {
        out.push_str(
            "import EnterpriseOnly from '../../../../components/EnterpriseOnly.astro';\n\n",
        );
    }
    out.push_str(&header(
        "the command tree (`brutor commands --json`, cli/tests/fixtures/commands.json) and the API coverage ledger (cli/api-coverage.yaml) with the documents it names",
    ));
    out.push('\n');
    if let Some(about) = &node.about {
        let _ = writeln!(out, "{}\n", mdx::prose(&mdx::sentence(about)));
    }
    out.push_str(&subcommands(tree, node));
    out.push_str(&details(sources, node));
    for sub in &node.subcommands {
        section(sources, sub, 2, node.feature.is_some(), &mut out);
    }
    out.trim_end().to_owned() + "\n"
}

/// The table of a command's subcommands, each linked to its section.
fn subcommands(tree: &Tree, node: &Node) -> String {
    if node.subcommands.is_empty() {
        return String::new();
    }
    let rows: Vec<Vec<String>> = node
        .subcommands
        .iter()
        .map(|s| {
            let name = format!("{} {}", tree.binary, s.path);
            vec![
                format!(
                    "[{}](#{})",
                    mdx::code_cell(&name),
                    mdx::anchor(&mdx::code(&name))
                ),
                about_cell(s),
            ]
        })
        .collect();
    format!("{}\n", mdx::table(&["Command", "What it does"], &rows))
}

fn tree_has_feature(node: &Node) -> bool {
    node.subcommands
        .iter()
        .any(|s| s.feature.is_some() || tree_has_feature(s))
}

fn section(sources: &Sources, node: &Node, level: usize, page_enterprise: bool, out: &mut String) {
    let tree = &sources.tree;
    let name = format!("{} {}", tree.binary, node.path);
    let _ = writeln!(out, "{} {}\n", "#".repeat(level.min(6)), mdx::code(&name));
    if let Some(feature) = node.feature.as_deref().filter(|_| !page_enterprise) {
        let _ = writeln!(
            out,
            "<EnterpriseOnly feature={}>\n",
            mdx::yaml_string(&format!("the `{feature}` feature"))
        );
        let _ = writeln!(
            out,
            "This command needs an Enterprise server with the feature `{feature}`.\n\n</EnterpriseOnly>\n"
        );
    }
    if let Some(about) = &node.about {
        let _ = writeln!(out, "{}\n", mdx::prose(&mdx::sentence(about)));
    }
    out.push_str(&subcommands(tree, node));
    out.push_str(&details(sources, node));
    for sub in &node.subcommands {
        section(
            sources,
            sub,
            level + 1,
            page_enterprise || node.feature.is_some(),
            out,
        );
    }
}

/// A command's synopsis, arguments, flags, output, exit codes and operations.
fn details(sources: &Sources, node: &Node) -> String {
    let tree = &sources.tree;
    let mut out = String::new();
    let mut synopsis = Vec::new();
    if node.runnable {
        let mut line = format!("{} {} [OPTIONS]", tree.binary, node.path);
        for arg in &node.args {
            line.push(' ');
            line.push_str(&arg_usage(arg));
        }
        synopsis.push(line);
    }
    if !node.subcommands.is_empty() {
        synopsis.push(format!("{} {} <COMMAND>", tree.binary, node.path));
    }
    if !synopsis.is_empty() {
        let _ = writeln!(out, "```text\n{}\n```\n", synopsis.join("\n"));
    }
    if node.external {
        let _ = writeln!(
            out,
            "An external subcommand: `{}` runs `{}-{}` from `PATH`.\n",
            tree.binary, tree.binary, node.name
        );
    } else if node.origin != "community" {
        let _ = writeln!(
            out,
            "Registered by the {} extension.\n",
            mdx::code(&node.origin)
        );
    }
    if !node.args.is_empty() {
        let rows: Vec<Vec<String>> = node
            .args
            .iter()
            .map(|a| {
                let mut what = a
                    .help
                    .as_deref()
                    .map(|h| mdx::cell(&mdx::sentence(h)))
                    .unwrap_or_default();
                if a.repeatable {
                    what.push_str(" More than one may be given.");
                }
                vec![
                    mdx::code_cell(&arg_usage(a)),
                    value_cell(&a.value_type, None, &a.values),
                    if a.required {
                        "yes".to_owned()
                    } else {
                        String::new()
                    },
                    what.trim().to_owned(),
                ]
            })
            .collect();
        out.push_str(&mdx::table(
            &["Argument", "Value", "Required", "What it is"],
            &rows,
        ));
        out.push('\n');
    }
    if !node.flags.is_empty() {
        out.push_str(&flags_table(&node.flags));
        out.push('\n');
    }
    if node.runnable {
        let mut facts = Vec::new();
        if let Some(kind) = &node.output {
            facts.push(format!("**Writes:** {}", kinds::kind_reference(tree, kind)));
        }
        for o in &node.other_outputs {
            facts.push(format!(
                "**{}:** {}",
                o.when,
                kinds::kind_reference(tree, &o.kind)
            ));
        }
        if !node.exit_codes.is_empty() {
            let names: BTreeMap<u16, &str> = tree
                .exit_codes
                .iter()
                .map(|e| (e.code, e.name.as_str()))
                .collect();
            let codes: Vec<String> = node
                .exit_codes
                .iter()
                .map(|c| match names.get(c) {
                    Some(n) => format!("`{c}` {n}"),
                    None => format!("`{c}`"),
                })
                .collect();
            facts.push(format!(
                "**[Exit codes]({EXIT_CODES}):** {}",
                codes.join(", ")
            ));
        }
        if let Some(fact) = sources
            .operations
            .get(&node.path)
            .and_then(|ops| permission_fact(ops))
        {
            facts.push(fact);
        }
        if !facts.is_empty() {
            let _ = writeln!(out, "{}\n", facts.join("<br />\n"));
        }
        if let Some(ops) = sources.operations.get(&node.path) {
            out.push_str(&operations(ops));
        }
    }
    out
}

fn operations(ops: &[Operation]) -> String {
    // The column only when the document says what an operation needs.
    let permissions = ops.iter().any(|op| op.permission.is_some());
    let rows: Vec<Vec<String>> = ops
        .iter()
        .map(|op| {
            let refusals: Vec<String> = op
                .refusals
                .iter()
                .map(|(status, description)| {
                    let d = mdx::one_line(description);
                    if d.is_empty() {
                        format!("`{status}`")
                    } else {
                        format!("`{status}` {}", mdx::cell(&d))
                    }
                })
                .collect();
            let mut row = vec![
                mdx::code_cell(&format!("{} {}", op.method, op.path)),
                op.summary.as_deref().map(mdx::cell).unwrap_or_default(),
            ];
            if permissions {
                row.push(
                    op.permission
                        .as_ref()
                        .map(|p| mdx::cell(&p.text()))
                        .unwrap_or_default(),
                );
            }
            row.push(refusals.join("; "));
            row
        })
        .collect();
    let mut head = vec!["Operation", "What it is"];
    if permissions {
        head.push("Permission");
    }
    head.push("Documented refusals");
    format!("API operations it calls:\n\n{}\n", mdx::table(&head, &rows))
}

/// What running the command needs: the requirement of each operation it
/// calls, once each, in the order it calls them.
fn permission_fact(ops: &[Operation]) -> Option<String> {
    let mut texts: Vec<String> = Vec::new();
    for op in ops {
        let text = op.permission.as_ref()?.text();
        if !texts.contains(&text) {
            texts.push(text);
        }
    }
    (!texts.is_empty()).then(|| {
        format!(
            "**[Permission]({PERMISSIONS}):** {}",
            mdx::cell(&texts.join("; "))
        )
    })
}

fn arg_usage(arg: &Positional) -> String {
    let name = arg.name.to_uppercase().replace('-', "_");
    let dots = if arg.repeatable { "..." } else { "" };
    if arg.required {
        format!("<{name}>{dots}")
    } else {
        format!("[{name}]{dots}")
    }
}

fn value_cell(value_type: &str, value_name: Option<&str>, values: &[String]) -> String {
    match value_type {
        "boolean" => String::new(),
        "enum" => values
            .iter()
            .map(|v| mdx::code_cell(v))
            .collect::<Vec<_>>()
            .join(", "),
        other => {
            let placeholder = value_name.map(|n| mdx::code_cell(&format!("<{n}>")));
            match (placeholder, other) {
                (Some(p), "string") => p,
                (Some(p), t) => format!("{p} ({})", mdx::cell(t)),
                (None, t) => mdx::cell(t),
            }
        }
    }
}

/// A flags table: the flag, its value, what it does.
pub fn flags_table(flags: &[Flag]) -> String {
    let rows: Vec<Vec<String>> = flags
        .iter()
        .map(|f| {
            let mut names = Vec::new();
            if let Some(short) = &f.short {
                names.push(mdx::code_cell(&format!("-{short}")));
            }
            names.push(mdx::code_cell(&format!("--{}", f.name)));
            let mut what = f
                .help
                .as_deref()
                .map(|h| mdx::cell(&mdx::sentence(h)))
                .unwrap_or_default();
            let help = f.help.as_deref().unwrap_or_default();
            if let Some(default) = &f.default
                && !help.contains("default")
            {
                let _ = write!(what, " Default: {}.", mdx::code_cell(default));
            }
            if f.required {
                what.push_str(" Required.");
            }
            if f.repeatable {
                what.push_str(" May be given more than once.");
            }
            vec![
                names.join(", "),
                value_cell(&f.value_type, f.value_name.as_deref(), &f.values),
                what.trim().to_owned(),
            ]
        })
        .collect();
    mdx::table(&["Flag", "Value", "What it does"], &rows)
}

fn exit_codes(tree: &Tree) -> String {
    let rows: Vec<Vec<String>> = tree
        .exit_codes
        .iter()
        .map(|e| {
            vec![
                format!("`{}`", e.code),
                mdx::code_cell(&e.name),
                mdx::cell(&e.meaning),
            ]
        })
        .collect();
    format!(
        "{}\n{}",
        header(TREE),
        mdx::table(&["Code", "Name", "Meaning"], &rows)
    )
}

fn error_codes(tree: &Tree) -> String {
    let rows: Vec<Vec<String>> = tree
        .error_codes
        .iter()
        .map(|e| {
            vec![
                mdx::code_cell(&e.code),
                format!("`{}`", e.exit_code),
                mdx::cell(&e.meaning),
            ]
        })
        .collect();
    format!(
        "{}\n{}",
        header(TREE),
        mdx::table(&["Code", "Exit", "Meaning"], &rows)
    )
}

fn environment(sources: &Sources) -> String {
    let rows: Vec<Vec<String>> = sources
        .env
        .iter()
        .map(|v| {
            let mut what = mdx::cell(&mdx::sentence(&v.description));
            if v.secret {
                what.push_str(" Secret: never printed or logged.");
            }
            if v.definer != "Brutor" {
                what.push_str(" A convention other software shares.");
            }
            vec![mdx::code_cell(&v.name), mdx::code_cell(&v.example), what]
        })
        .collect();
    format!(
        "{}\n{}",
        header("the environment-variable registry (cli/crates/brutor-cli/src/env_vars.rs)"),
        mdx::table(&["Variable", "Example", "What it does"], &rows)
    )
}
