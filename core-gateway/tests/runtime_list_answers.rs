// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The model list and the skill catalog are typed, paged lists in the API
//! document (what the CLI's generator binds). No database here: the answer
//! structs the handlers serialise are held to the document, and the document
//! to the pagination contract. The same answers from a real handler are held
//! in `tests/integration/runtime_list_answers.rs` (feature `db-tests`).

#[path = "support/openapi_declared.rs"]
mod openapi_declared;

use brutor_gateway_core::builder::GatewayBuilder;
use brutor_gateway_core::routes::llm::{ModelList, ModelObject};
use brutor_gateway_core::routes::skills::{
    SkillCatalog, SkillCatalogEntry, SkillListPrice, SkillPrice,
};
use serde_json::{Value, json};

const MODELS: &str = "/v1/proxy/llm/models";
const CATALOG: &str = "/v1/proxy/skills/catalog";

fn document() -> Value {
    GatewayBuilder::openapi_document(&[]).expect("the document")
}

fn operation<'a>(document: &'a Value, path: &str) -> &'a Value {
    document
        .pointer(&format!("/paths/{}/get", path.replace('/', "~1")))
        .unwrap_or_else(|| panic!("no GET {path}"))
}

fn full_models() -> Value {
    serde_json::to_value(ModelList {
        object: "list".into(),
        data: vec![ModelObject {
            id: "m".into(),
            object: "model".into(),
            created: 1,
            owned_by: "openai".into(),
        }],
        total: 1,
        limit: 1000,
        offset: 0,
    })
    .unwrap()
}

fn full_catalog() -> Value {
    serde_json::to_value(SkillCatalog {
        skills: vec![SkillCatalogEntry {
            id: "s".into(),
            name: "n".into(),
            description: "d".into(),
            version: "1".into(),
            status: "published".into(),
            license: Some("MIT".into()),
            tags: vec!["t".into()],
            category: Some("c".into()),
            icon_name: Some("i".into()),
            approval_required: true,
            compatibility: Some("x".into()),
            execution_count: 3,
            price: Some(SkillPrice {
                currency: "USD".into(),
                amount: "0.5".into(),
                amount_micros: 500_000,
                per: "invocation".into(),
                charge_on: "dispatch".into(),
                list: Some(SkillListPrice {
                    currency: "EUR".into(),
                    amount: "0.4".into(),
                    usd_per_unit: "1.25".into(),
                }),
            }),
        }],
        total: 1,
        limit: 1000,
        offset: 0,
        group_id: Some("g".into()),
        group_name: Some("G".into()),
    })
    .unwrap()
}

#[test]
fn both_answers_are_typed_not_free_form() {
    let doc = document();
    for (path, schema) in [(MODELS, "ModelList"), (CATALOG, "SkillCatalog")] {
        let ok =
            &operation(&doc, path)["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(
            ok["$ref"],
            json!(format!("#/components/schemas/{schema}")),
            "{path}"
        );
        let s = &doc["components"]["schemas"][schema];
        let required: Vec<&str> = s["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for member in ["total", "limit", "offset"] {
            assert!(required.contains(&member), "{path}: {member} is required");
            assert_eq!(
                s["properties"][member]["type"], "integer",
                "{path}: {member}"
            );
        }
    }
}

#[test]
fn the_declared_pagination_is_the_contract() {
    let doc = document();
    for (path, items) in [(MODELS, "data"), (CATALOG, "skills")] {
        let op = operation(&doc, path);
        assert_eq!(
            op["x-brutor-pagination"],
            json!({"style": "offset", "limit_max": 1000, "items": items}),
            "{path}"
        );
        let params = op["parameters"].as_array().unwrap();
        let find = |name: &str| {
            params
                .iter()
                .find(|p| p["name"] == name)
                .unwrap_or_else(|| panic!("{path}: no {name} parameter"))
        };
        let limit = &find("limit")["schema"];
        assert_eq!(limit["minimum"], 1, "{path}");
        assert_eq!(limit["maximum"], 1000, "{path}");
        assert_eq!(limit["default"], 1000, "{path}");
        assert_eq!(find("limit")["in"], "query");
        let offset = &find("offset")["schema"];
        assert_eq!(offset["minimum"], 0, "{path}");
        assert_eq!(find("offset")["in"], "query");
        // The items are an array of objects under the named member.
        let answer = &doc["components"]["schemas"][if path == MODELS {
            "ModelList"
        } else {
            "SkillCatalog"
        }];
        assert_eq!(answer["properties"][items]["type"], "array", "{path}");
    }
}

#[test]
fn the_catalog_also_declares_its_text_format() {
    let doc = document();
    let content = &operation(&doc, CATALOG)["responses"]["200"]["content"];
    assert!(content.get("application/json").is_some());
    assert!(content.get("text/plain").is_some());
}

#[test]
fn what_the_handlers_serialise_is_declared() {
    let doc = document();
    for (path, served) in [(MODELS, full_models()), (CATALOG, full_catalog())] {
        let schema = openapi_declared::answer_schema(&doc, path, "get", "200").expect("schema");
        let found = openapi_declared::gaps(&doc, schema, &served);
        assert!(found.is_empty(), "{path}: {found:?}");
    }
}

/// The check fails on a plant: a member the declaration lacks is found.
#[test]
fn a_member_the_schema_lacks_is_found() {
    let mut doc = document();
    doc["components"]["schemas"]["SkillCatalogEntry"]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("execution_count");
    doc["components"]["schemas"]["ModelObject"]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("owned_by");
    for (path, served, member) in [
        (CATALOG, full_catalog(), "execution_count"),
        (MODELS, full_models(), "owned_by"),
    ] {
        let schema = openapi_declared::answer_schema(&doc, path, "get", "200").unwrap();
        let found = openapi_declared::gaps(&doc, schema, &served);
        assert!(
            found.iter().any(|f| f.contains(member)),
            "{path}: the plant {member} is not found: {found:?}"
        );
    }
}

/// A served answer that omits a required member is found too.
#[test]
fn a_required_member_not_served_is_found() {
    let doc = document();
    let mut served = full_models();
    served.as_object_mut().unwrap().remove("total");
    let schema = openapi_declared::answer_schema(&doc, MODELS, "get", "200").unwrap();
    assert!(
        openapi_declared::gaps(&doc, schema, &served)
            .iter()
            .any(|f| f.contains("total"))
    );
}

// ---------------------------------------------------------------------------
// GET /v1/proxy/mcp: the MCP servers a runtime credential may use
// ---------------------------------------------------------------------------

const SERVERS: &str = "/v1/proxy/mcp";

fn full_servers() -> Value {
    use brutor_gateway_core::routes::mcp_catalog::{McpServerList, entry};
    use brutor_gateway_core::services::mcp_catalog::{AvailableServer, Counts, ServerKind};
    let server = |id: &str, kind, user_oauth| AvailableServer {
        id: id.into(),
        name: id.into(),
        description: Some("d".into()),
        kind,
        system: true,
        user_oauth,
        skills_extension: true,
        counts: Counts {
            tools: 1,
            resources: 2,
            prompts: 3,
            resource_templates: 4,
        },
    };
    serde_json::to_value(McpServerList {
        servers: vec![
            entry(server("a", ServerKind::Mcp, true), "https://gw.example"),
            entry(
                server("b", ServerKind::Virtual, false),
                "https://gw.example",
            ),
        ],
        total: 2,
        limit: 1000,
        offset: 0,
    })
    .unwrap()
}

#[test]
fn the_server_list_is_typed_and_paged() {
    let doc = document();
    let op = operation(&doc, SERVERS);
    assert_eq!(
        op["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        json!("#/components/schemas/McpServerList")
    );
    assert_eq!(
        op["x-brutor-pagination"],
        json!({"style": "offset", "limit_max": 1000, "items": "servers"})
    );
    let s = &doc["components"]["schemas"]["McpServerList"];
    for member in ["total", "limit", "offset", "servers"] {
        assert!(
            s["required"].as_array().unwrap().contains(&json!(member)),
            "{member} is required"
        );
    }
    let names: Vec<&str> = op["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(
        names.contains(&"limit") && names.contains(&"offset"),
        "{names:?}"
    );
    // The proxy routes beside it are untouched: `{server_id}` stays its own path.
    assert!(
        doc.pointer("/paths/~1v1~1proxy~1mcp~1{server_id}/post")
            .is_some()
    );
}

#[test]
fn what_the_server_list_serialises_is_declared() {
    let doc = document();
    let schema = openapi_declared::answer_schema(&doc, SERVERS, "get", "200").expect("schema");
    let found = openapi_declared::gaps(&doc, schema, &full_servers());
    assert!(found.is_empty(), "{found:?}");
}

/// The check fails on a plant: a member the declaration lacks is found.
#[test]
fn a_server_member_the_schema_lacks_is_found() {
    let mut doc = document();
    doc["components"]["schemas"]["McpAuthHint"]["properties"]
        .as_object_mut()
        .unwrap()
        .remove("user_oauth");
    let schema = openapi_declared::answer_schema(&doc, SERVERS, "get", "200").unwrap();
    let found = openapi_declared::gaps(&doc, schema, &full_servers());
    assert!(found.iter().any(|f| f.contains("user_oauth")), "{found:?}");
}
