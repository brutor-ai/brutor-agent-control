// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The configuration reference: a page per configuration kind (from the
//! control plane's recorded answers in `cli/schemas/config/`: the kinds'
//! list and each kind's JSON Schema), their index in apply order, and the
//! configuration provider contract (`cli/schemas/provider/v1/`). Nothing is
//! written for a source that is not recorded.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::json::Json;
use super::schema::Schema;
use super::{CONFIGURATION, ConfigKind, Sources, header, mdx};

const SOURCES: &str = "the control plane's configuration kinds and their JSON Schemas as recorded in cli/schemas/config/ (GET /v1/admin/config/kinds, GET /v1/admin/config/schema)";
const PROVIDER_SOURCES: &str =
    "the configuration provider contract's JSON Schemas (cli/schemas/provider/v1/)";
const ENTERPRISE_BADGE: &str = "  badge:\n    text: Enterprise\n    variant: note\n";

fn page(kind: &str) -> String {
    format!("/cli/configuration-reference/{}/", mdx::kebab(kind))
}

fn name(kind: &ConfigKind) -> &str {
    kind.info.str_of("kind").unwrap_or_default()
}

fn feature(kind: &ConfigKind) -> Option<&str> {
    kind.info.str_of("feature")
}

pub fn render(sources: &Sources, files: &mut BTreeMap<String, String>) -> Result<(), String> {
    let kinds = &sources.config_kinds;
    if !kinds.is_empty() {
        files.insert(format!("{CONFIGURATION}/index.mdx"), index(sources));
    }
    for (i, kind) in kinds.iter().enumerate() {
        files.insert(
            format!("{CONFIGURATION}/{}.mdx", mdx::kebab(name(kind))),
            kind_page(sources, kind, i + 1)?,
        );
    }
    if !sources.provider.is_empty() {
        files.insert(
            format!("{CONFIGURATION}/provider-contract.mdx"),
            provider(sources, kinds.len() + 1),
        );
    }
    Ok(())
}

fn index(sources: &Sources) -> String {
    let kinds = &sources.config_kinds;
    let mut out = String::new();
    out.push_str("---\ntitle: Configuration reference\n");
    let _ = writeln!(
        out,
        "description: {}",
        mdx::yaml_string(
            "Every configuration kind of ai.brutor/config/v1 in apply order: what it is, what it may reference, the permissions it needs, its fields and an example."
        )
    );
    out.push_str("sidebar:\n  label: All kinds\n  order: 0\n---\n\n");
    out.push_str(&header(SOURCES));
    out.push_str(
        "\nThe kinds a configuration document may have ([Configuration as code](/cli/configuration-as-code/)), in apply order: a plan creates and updates down the order and deletes up it. Each page is written from the JSON Schema the control plane serves for the kind, the one `brutor` checks documents against offline.\n\n",
    );
    let enterprise = kinds.iter().any(|k| feature(k).is_some());
    let mut head = vec!["Kind", "Order", "What it is", "References"];
    if enterprise {
        head.push("Edition");
    }
    let rows: Vec<Vec<String>> = kinds
        .iter()
        .map(|k| {
            let mut row = vec![
                format!("[{}]({})", mdx::code_cell(name(k)), page(name(k))),
                k.info.get("order").map(|o| o.to_json()).unwrap_or_default(),
                mdx::cell(&mdx::sentence(
                    k.info.str_of("description").unwrap_or_default(),
                )),
                references(sources, k),
            ];
            if enterprise {
                row.push(match feature(k) {
                    Some(f) => format!("Enterprise ({})", mdx::code_cell(f)),
                    None => "Community and Enterprise".to_owned(),
                });
            }
            row
        })
        .collect();
    out.push_str(&mdx::table(&head, &rows));
    if !sources.provider.is_empty() {
        out.push_str(
            "\nA kind of another product comes from its configuration provider: [the provider contract](/cli/configuration-reference/provider-contract/).\n",
        );
    }
    out
}

fn references(sources: &Sources, kind: &ConfigKind) -> String {
    let known: Vec<&str> = sources.config_kinds.iter().map(name).collect();
    kind.info
        .get("references")
        .and_then(Json::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(Json::as_str)
        .map(|r| {
            if known.contains(&r) {
                format!("[{}]({})", mdx::code_cell(r), page(r))
            } else {
                mdx::code_cell(r)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn kind_page(sources: &Sources, kind: &ConfigKind, order: usize) -> Result<String, String> {
    let kind_name = name(kind);
    let description = kind.info.str_of("description").unwrap_or_default();
    let mut out = String::new();
    let _ = writeln!(out, "---\ntitle: {}", mdx::yaml_string(kind_name));
    let _ = writeln!(
        out,
        "description: {}",
        mdx::yaml_string(&format!(
            "The {kind_name} kind of ai.brutor/config/v1: {}",
            mdx::sentence(description)
        ))
    );
    if feature(kind).is_some() {
        out.push_str("edition: enterprise\n");
    }
    let _ = write!(
        out,
        "sidebar:\n  label: {}\n  order: {order}\n",
        mdx::yaml_string(kind_name)
    );
    if feature(kind).is_some() {
        out.push_str(ENTERPRISE_BADGE);
    }
    out.push_str("---\n\n");
    out.push_str(&header(SOURCES));
    out.push('\n');
    let _ = writeln!(out, "{}\n", mdx::prose(&mdx::sentence(description)));

    let mut facts = vec![format!(
        "**API version:** {}",
        mdx::code(
            kind.info
                .str_of("api_version")
                .unwrap_or("ai.brutor/config/v1")
        )
    )];
    if let Some(order) = kind.info.get("order") {
        facts.push(format!(
            "**Apply order:** {} ([all kinds](/cli/configuration-reference/))",
            order.to_json()
        ));
    }
    if let Some(key) = kind.info.str_of("natural_key") {
        facts.push(format!("**Natural key:** {}", mdx::code(key)));
    }
    let refs = references(sources, kind);
    if !refs.is_empty() {
        facts.push(format!("**May reference:** {refs}"));
    }
    if let Some(feature) = feature(kind) {
        facts.push(format!(
            "**Edition:** Enterprise, feature {}",
            mdx::code(feature)
        ));
    }
    let _ = writeln!(out, "{}\n", facts.join("<br />\n"));
    if matches!(kind.info.get("applies"), Some(Json::Bool(false))) {
        out.push_str(
            "A document of this kind may be referenced by others; the server does not apply it yet.\n\n",
        );
    }
    if let Some(permissions) = kind.info.get("permissions").and_then(Json::as_object) {
        let rows: Vec<Vec<String>> = permissions
            .iter()
            .map(|(action, permission)| {
                vec![
                    mdx::cell(action),
                    match permission {
                        Json::String(p) => mdx::code_cell(p),
                        other => mdx::code_cell(&other.to_json()),
                    },
                ]
            })
            .collect();
        out.push_str("## Permissions\n\nThe permission a plan needs for each change of a document of this kind:\n\n");
        out.push_str(&mdx::table(&["Change", "Permission"], &rows));
        out.push('\n');
    }
    let schema = Schema::new(&kind.schema);
    out.push_str("## Fields\n\n");
    out.push_str(&schema.fields(&kind.schema));
    let defs = schema.definitions(3);
    if !defs.is_empty() {
        out.push_str("\n## Types\n\n");
        out.push_str(&defs);
    }
    if let Some(examples) = kind.schema.get("examples").and_then(Json::as_array)
        && !examples.is_empty()
    {
        out.push_str("\n## Example\n\n```yaml\n");
        let texts: Result<Vec<String>, String> = examples.iter().map(Json::to_yaml).collect();
        out.push_str(&texts?.join("---\n"));
        out.push_str("```\n");
    }
    let _ = writeln!(
        out,
        "\nIts JSON Schema is `cli/schemas/config/{kind_name}.json` in the CLI's source, as the control plane answers it on `GET /v1/admin/config/schema?kind={kind_name}`."
    );
    Ok(out.trim_end().to_owned() + "\n")
}

fn provider(sources: &Sources, order: usize) -> String {
    let mut out = String::new();
    out.push_str("---\ntitle: Configuration provider contract\n");
    let _ = writeln!(
        out,
        "description: {}",
        mdx::yaml_string(
            "The documents brutor exchanges with a configuration provider (ai.brutor/provider/v1): its description, the expand, plan and apply requests and the answers, field by field."
        )
    );
    let _ = write!(
        out,
        "sidebar:\n  label: Provider contract\n  order: {order}\n---\n\n"
    );
    out.push_str(&header(PROVIDER_SOURCES));
    out.push_str(
        "\nA configuration provider is another product's `brutor-<name>` executable that owns kinds of its own ([Configuration as code](/cli/configuration-as-code/)). These are the documents of its contract, from their JSON Schemas in `cli/schemas/provider/v1/`.\n\n",
    );
    for (stem, schema) in &sources.provider {
        let title = schema.str_of("title").unwrap_or(stem);
        let _ = writeln!(out, "## {}\n", mdx::code(title));
        if let Some(d) = schema.str_of("description") {
            let _ = writeln!(out, "{}\n", mdx::prose(&mdx::sentence(d)));
        }
        let mut doc = Schema::new(schema);
        doc.prefix = format!("{title}.");
        out.push_str(&doc.fields(schema));
        out.push('\n');
        if schema.get("properties").is_none() {
            out.push_str(&doc.body(schema));
        }
        out.push_str(&doc.definitions(3));
    }
    out.trim_end().to_owned() + "\n"
}
