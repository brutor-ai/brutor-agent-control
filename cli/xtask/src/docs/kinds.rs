// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The output-kind reference: the index of every registered kind, and a
//! page per kind that has a schema in `cli/schemas/output/`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::schema::Schema;
use super::tree::Tree;
use super::{OUTPUT_KINDS, Sources, header, mdx};

const SOURCES: &str = "the output schemas (cli/schemas/output/) and the command tree (cli/tests/fixtures/commands.json)";

/// The page of a kind of the CLI.
pub fn kind_page(kind: &str) -> String {
    format!("/cli/output-kinds/{}/", mdx::kebab(kind))
}

/// A kind as a cell: linked to its page when the CLI owns it.
pub fn kind_reference(tree: &Tree, kind: &str) -> String {
    match tree
        .kinds
        .iter()
        .find(|k| k.name == kind)
        .map(|k| k.owner.as_str())
    {
        Some("cli") => format!("[{}]({})", mdx::code_cell(kind), kind_page(kind)),
        Some("raw") => format!("{} (a bare value, not a document)", mdx::code_cell(kind)),
        Some(owner) => format!(
            "{} (owned by {})",
            mdx::code_cell(kind),
            mdx::code_cell(owner)
        ),
        None => mdx::code_cell(kind),
    }
}

/// The commands that write each kind.
fn writers(tree: &Tree) -> BTreeMap<&str, Vec<String>> {
    let mut out: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for node in tree.all() {
        let written = node
            .output
            .iter()
            .chain(node.other_outputs.iter().map(|o| &o.kind));
        for kind in written {
            let name = format!("{} {}", tree.binary, node.path);
            let page = node.path.split(' ').next().unwrap_or_default();
            // A top-level command's section is its page.
            let fragment = if node.path.contains(' ') {
                format!("#{}", mdx::anchor(&mdx::code(&name)))
            } else {
                String::new()
            };
            out.entry(kind.as_str()).or_default().push(format!(
                "[{}](/cli/commands/{page}/{fragment})",
                mdx::code_cell(&name)
            ));
        }
    }
    out
}

pub fn render(sources: &Sources, files: &mut BTreeMap<String, String>) {
    let tree = &sources.tree;
    let writers = writers(tree);
    files.insert(
        format!("{OUTPUT_KINDS}/index.mdx"),
        index(sources, &writers),
    );
    for (order, (name, schema)) in sources.output_schemas.iter().enumerate() {
        let mut out = String::new();
        let _ = writeln!(out, "---\ntitle: {}", mdx::yaml_string(name));
        let about = tree
            .kinds
            .iter()
            .find(|k| k.name == *name)
            .map(|k| k.about.clone())
            .or_else(|| schema.str_of("description").map(str::to_owned))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "description: {}",
            mdx::yaml_string(&format!(
                "The {name} document of the Brutor CLI (ai.brutor/cli/v1): {}",
                mdx::sentence(&about)
            ))
        );
        let _ = write!(
            out,
            "sidebar:\n  label: {}\n  order: {}\n---\n\n",
            mdx::yaml_string(name),
            order + 1
        );
        out.push_str(&header(SOURCES));
        out.push('\n');
        if !about.is_empty() {
            let _ = writeln!(out, "{}\n", mdx::prose(&mdx::sentence(&about)));
        }
        match writers.get(name.as_str()) {
            Some(list) => {
                let _ = writeln!(out, "Written by {}.\n", list.join(", "));
            }
            None if name == "Error" => out.push_str(
                "Written on stderr by every command that fails ([Errors](/cli/output-and-exit-codes/#errors)).\n\n",
            ),
            None => {}
        }
        let _ = writeln!(
            out,
            "Its JSON Schema is `cli/schemas/output/{name}.json` in the CLI's source. Within `ai.brutor/cli/v1` a document only grows: read the fields you need and ignore the others.\n"
        );
        let doc = Schema::new(schema);
        out.push_str("## Fields\n\n");
        out.push_str(&doc.fields(schema));
        let defs = doc.definitions(3);
        if !defs.is_empty() {
            out.push_str("\n## Types\n\n");
            out.push_str(&defs);
        }
        files.insert(
            format!("{OUTPUT_KINDS}/{}.mdx", mdx::kebab(name)),
            out.trim_end().to_owned() + "\n",
        );
    }
}

fn index(sources: &Sources, writers: &BTreeMap<&str, Vec<String>>) -> String {
    let tree = &sources.tree;
    let mut out = String::new();
    out.push_str("---\ntitle: Output kinds\n");
    let _ = writeln!(
        out,
        "description: {}",
        mdx::yaml_string(
            "Every kind of document the Brutor CLI writes with --output json, yaml or jsonl: who owns it, which commands write it, and its fields."
        )
    );
    out.push_str("sidebar:\n  label: All kinds\n  order: 0\n---\n\n");
    out.push_str(&header(SOURCES));
    out.push_str(
        "\nWith `--output json`, `yaml` or `jsonl`, a command writes one document, which starts with `apiVersion` (`ai.brutor/cli/v1`) and `kind` ([the contract](/cli/output-and-exit-codes/#documents)). These are the registered kinds; `brutor commands --json` lists them under `kinds`.\n\n",
    );
    let mut kinds: Vec<_> = tree.kinds.iter().collect();
    kinds.sort_by(|a, b| a.name.cmp(&b.name));
    let rows: Vec<Vec<String>> = kinds
        .iter()
        .map(|k| {
            let owner = match k.owner.as_str() {
                "cli" => "the CLI".to_owned(),
                "raw" => "a bare value".to_owned(),
                other => mdx::code_cell(other),
            };
            vec![
                if k.owner == "cli" {
                    kind_reference(tree, &k.name)
                } else {
                    mdx::code_cell(&k.name)
                },
                owner,
                writers
                    .get(k.name.as_str())
                    .map(|w| w.join(", "))
                    .unwrap_or_default(),
                mdx::cell(&mdx::sentence(&k.about)),
            ]
        })
        .collect();
    out.push_str(&mdx::table(
        &["Kind", "Owner", "Written by", "What it is"],
        &rows,
    ));
    out
}
