// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The generator and its gates on a small repository of their own: each
//! guard is planted (a new operation, a stale or missing refusal, an
//! Enterprise binding, an edited generated file, ...) and must fail, and the
//! clean fixture must pass. The last test holds this repository's committed
//! client to what its documents and ledger produce.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use xtask::{Config, Mode, codegen};

// The fixture repository and its plants, test code only.
#[cfg(test)]
mod harness {
    use super::*;

    pub struct Fixture {
        _dir: tempfile::TempDir,
        pub root: PathBuf,
        pub config: Config,
    }

    pub const LEDGER: &str = r#"surfaces:
  admin:
    document: doc.json
    editions: control_plane
    name_prefix: /v1/admin
    entries:
      - {op: "GET /v1/admin/things", command: things list}
      - {op: "GET /v1/admin/things/{thing_id}", command: things show}
      - {op: "POST /v1/admin/things/{thing_id}/archive", command: things archive}
      - {op: "GET /v1/admin/raw", command: raw, refused: untyped-answer}
      - {op: "GET /v1/admin/feed", command: feed, refused: unpaginated-list}
      - {op: "GET /v1/admin/things/{thing_id}/summary", command: things summary, not_a_list: "one thing's summary"}
      - {prefix: "/v1/admin/portal/**", excluded: "Enterprise"}
      - {prefix: "/v1/admin/other/**", excluded: "a console screen"}
"#;

    pub fn thing() -> Value {
        json!({"type": "object", "properties": {"id": {"type": "string"}, "name": {"type": "string", "maxLength": 10}}, "required": ["id"]})
    }

    pub fn ok(schema: Value) -> Value {
        json!({"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}, "404": {"description": "no"}})
    }

    pub fn document() -> Value {
        json!({
            "openapi": "3.1.0",
            "info": {"title": "fixture", "version": "1"},
            "paths": {
                "/v1/admin/things": {"get": {
                    "summary": "List things",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 200}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer", "minimum": 0}}
                    ],
                    "x-brutor-pagination": {"style": "offset", "limit_max": 200, "items": "items"},
                    "responses": ok(json!({"$ref": "#/components/schemas/ThingList"}))
                }},
                "/v1/admin/things/{thing_id}": {"get": {
                    "parameters": [{"name": "thing_id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": ok(json!({"$ref": "#/components/schemas/Thing"}))
                }},
                "/v1/admin/things/{thing_id}/archive": {"post": {
                    "x-brutor-idempotent": true,
                    "parameters": [{"name": "thing_id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ArchiveRequest"}}}},
                    "responses": {"204": {"description": "archived"}, "409": {"description": "already"}}
                }},
                "/v1/admin/things/{thing_id}/summary": {"get": {
                    "parameters": [{"name": "thing_id", "in": "path", "required": true, "schema": {"type": "string"}}],
                    "responses": ok(json!({"$ref": "#/components/schemas/ThingList"}))
                }},
                "/v1/admin/raw": {"get": {"responses": ok(json!({}))}},
                "/v1/admin/feed": {"get": {"responses": ok(json!({"type": "array", "items": thing()}))}},
                "/v1/admin/portal/x": {"get": {"responses": ok(json!({"$ref": "#/components/schemas/Thing"}))}},
                "/v1/admin/other/y": {"delete": {"responses": {"204": {"description": "gone"}}}}
            },
            "components": {"schemas": {
                "Thing": thing(),
                "ThingList": {"type": "object", "properties": {"items": {"type": "array", "items": {"$ref": "#/components/schemas/Thing"}}, "total": {"type": "integer"}, "limit": {"type": "integer"}, "offset": {"type": "integer"}}, "required": ["items", "total", "limit", "offset"]},
                "ArchiveRequest": {"type": "object", "properties": {"reason": {"type": "string"}}},
                "Unused": {"type": "object", "properties": {"never": {"type": "string"}}}
            }}
        })
    }

    pub fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::write(
            root.join("editions.yaml"),
            "control_plane:\n  enterprise_route_prefixes:\n    portal: [/v1/admin/portal]\n",
        )
        .unwrap();
        fs::write(root.join("ledger.yaml"), LEDGER).unwrap();
        write_doc(&root, &document());
        let config = Config {
            repo: root.clone(),
            documents: root.clone(),
            ledger: root.join("ledger.yaml"),
            ledger_label: "ledger.yaml".to_owned(),
            generated: root.join("generated"),
            generated_label: "generated".to_owned(),
            support: "crate".to_owned(),
            header: xtask::COMMUNITY_HEADER.to_owned(),
            rustfmt: PathBuf::from("rustfmt"),
            rustfmt_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join(".."),
        };
        Fixture {
            _dir: dir,
            root,
            config,
        }
    }

    pub fn write_doc(root: &Path, doc: &Value) {
        fs::write(
            root.join("doc.json"),
            serde_json::to_string_pretty(doc).unwrap(),
        )
        .unwrap();
    }

    impl Fixture {
        pub fn edit_doc(&self, f: impl FnOnce(&mut Value)) {
            let mut doc: Value =
                serde_json::from_str(&fs::read_to_string(self.root.join("doc.json")).unwrap())
                    .unwrap();
            f(&mut doc);
            write_doc(&self.root, &doc);
        }

        pub fn edit_ledger(&self, from: &str, to: &str) {
            let text = fs::read_to_string(&self.config.ledger).unwrap();
            assert!(
                text.contains(from),
                "the plant's anchor `{from}` is in the ledger"
            );
            fs::write(&self.config.ledger, text.replacen(from, to, 1)).unwrap();
        }

        pub fn fails(&self, mode: Mode, expected: &str) {
            let errors = codegen(&self.config, mode).expect_err("the plant fails the gate");
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "expected an error containing `{expected}`, got {errors:#?}"
            );
        }

        pub fn passes(&self, mode: Mode) -> Vec<String> {
            codegen(&self.config, mode)
                .unwrap_or_else(|e| panic!("the clean fixture passes: {e:#?}"))
        }

        pub fn generated(&self) -> String {
            fs::read_to_string(self.config.generated.join("admin.rs")).unwrap()
        }
    }
}

use harness::{fixture, ok, thing};

#[test]
fn the_clean_fixture_generates_and_then_checks() {
    let f = fixture();
    let summary = f.passes(Mode::Write);
    assert_eq!(
        summary,
        vec![
            "admin: 8 operations, 6 bound (4 generated, 2 refused: 1 untyped-answer, 1 unpaginated-list), 2 excluded"
        ]
    );
    f.passes(Mode::Check);
    let src = f.generated();
    assert!(
        src.starts_with(
            "// Copyright 2026 Brutor AI Ltd.\n// SPDX-License-Identifier: Apache-2.0\n"
        )
    );
    assert!(src.contains("pub async fn get_things("));
    assert!(src.contains("Pagination::Offset"));
    assert!(src.contains("limit_max: 200"));
    assert!(src.contains(
        "Paginated by offset: `limit` (at most 200) and `offset`; the page is `items`, of `total`."
    ));
    assert!(src.contains("pub async fn post_things_thing_id_archive("));
    // The document's idempotency mark reaches the descriptor (a retrying transport reads it).
    assert_eq!(src.matches("marked_idempotent: true").count(), 1);
    assert!(src.contains("pub async fn get_things_thing_id_summary("));
    // Refused and excluded operations are not generated; unreached schemas are not either.
    assert!(!src.contains("get_raw") && !src.contains("get_feed") && !src.contains("portal"));
    assert!(!src.contains("Unused"));
    // Constraints are the server's: no length check in the client.
    assert!(!src.contains("10usize") && !src.contains("max_length"));
    let index = fs::read_to_string(f.config.generated.join("mod.rs")).unwrap();
    assert!(index.contains("pub mod admin;"));
}

#[test]
fn a_new_server_operation_fails_until_classified() {
    let f = fixture();
    f.passes(Mode::Write);
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/brand-new"] =
            json!({"post": {"responses": {"204": {"description": "done"}}}});
    });
    f.fails(Mode::Check, "POST /v1/admin/brand-new is not classified");
    f.fails(Mode::Write, "POST /v1/admin/brand-new is not classified");
    // Classified, it passes again.
    f.edit_ledger(
        "      - {prefix: \"/v1/admin/other/**\"",
        "      - {op: \"POST /v1/admin/brand-new\", excluded: \"not yet\"}\n      - {prefix: \"/v1/admin/other/**\"",
    );
    f.passes(Mode::Write);
}

#[test]
fn a_new_method_on_a_bound_path_fails_until_classified() {
    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/things/{thing_id}"]["delete"] =
            json!({"responses": {"204": {"description": "gone"}}});
    });
    f.fails(
        Mode::Write,
        "DELETE /v1/admin/things/{thing_id} is not classified",
    );
}

#[test]
fn an_entry_that_names_nothing_fails() {
    let f = fixture();
    f.edit_ledger(
        "GET /v1/admin/things/{thing_id}\"",
        "GET /v1/admin/things/{id}\"",
    );
    f.fails(Mode::Write, "names no operation of the document");

    let f = fixture();
    f.edit_ledger("/v1/admin/other/**", "/v1/admin/elsewhere/**");
    f.fails(Mode::Write, "matches no operation of the document");
}

#[test]
fn a_shadowed_prefix_fails() {
    let f = fixture();
    f.edit_ledger(
        "      - {prefix: \"/v1/admin/other/**\"",
        "      - {prefix: \"/v1/admin/other/*\", excluded: \"more specific\"}\n      - {prefix: \"/v1/admin/other/**\"",
    );
    f.fails(Mode::Write, "classifies nothing");
}

#[test]
fn a_duplicate_and_a_tie_fail() {
    let f = fixture();
    f.edit_ledger(
        "      - {prefix: \"/v1/admin/other/**\"",
        "      - {op: \"GET /v1/admin/raw\", excluded: \"twice\"}\n      - {prefix: \"/v1/admin/other/**\"",
    );
    f.fails(Mode::Write, "names the same operation as");

    let f = fixture();
    f.edit_ledger(
        "      - {prefix: \"/v1/admin/other/**\"",
        "      - {prefix: \"/v1/admin/*/y\", excluded: \"one way\"}\n      - {prefix: \"/v1/admin/other/*\", excluded: \"another\"}\n      - {prefix: \"/v1/admin/other/**\"",
    );
    f.fails(Mode::Write, "is matched equally by");
}

#[test]
fn a_prefix_cannot_bind_and_an_unknown_field_is_refused() {
    let f = fixture();
    f.edit_ledger("excluded: \"a console screen\"", "command: other");
    f.fails(Mode::Write, "a prefix cannot bind");

    let f = fixture();
    f.edit_ledger("command: raw,", "command: raw, comand: typo,");
    f.fails(Mode::Write, "unknown field `comand`");
}

#[test]
fn an_untyped_answer_is_refused_unless_recorded() {
    let f = fixture();
    f.edit_ledger("command: raw, refused: untyped-answer", "command: raw");
    f.fails(Mode::Write, "GET /v1/admin/raw is refused (untyped-answer");

    // A free-form object is untyped too, and so is a success without content.
    for schema in [
        json!({"type": "object", "additionalProperties": true}),
        json!({"type": "object"}),
    ] {
        let f = fixture();
        f.edit_doc(|d| d["paths"]["/v1/admin/things/{thing_id}"]["get"]["responses"] = ok(schema));
        f.fails(
            Mode::Write,
            "GET /v1/admin/things/{thing_id} is refused (untyped-answer",
        );
    }
    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/things/{thing_id}"]["get"]["responses"] =
            json!({"200": {"description": "ok"}});
    });
    f.fails(Mode::Write, "no content declared");
}

#[test]
fn a_refusal_that_no_longer_applies_fails() {
    let f = fixture();
    f.edit_doc(|d| d["paths"]["/v1/admin/raw"]["get"]["responses"] = ok(thing()));
    f.fails(
        Mode::Write,
        "GET /v1/admin/raw is no longer refused: remove `refused: untyped-answer`",
    );

    let f = fixture();
    f.edit_ledger("refused: untyped-answer", "refused: unpaginated-list");
    f.fails(Mode::Write, "is refused as untyped-answer");
}

#[test]
fn an_unpaginated_list_is_refused_and_a_declared_one_is_bound() {
    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/things"]["get"]
            .as_object_mut()
            .unwrap()
            .remove("x-brutor-pagination");
    });
    f.fails(
        Mode::Write,
        "GET /v1/admin/things is refused (unpaginated-list",
    );

    // A map of objects by id is a list too.
    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/feed"]["get"]["responses"] =
            ok(json!({"type": "object", "properties": {"things": {"type": "object", "additionalProperties": thing()}}}));
    });
    f.passes(Mode::Write);

    let f = fixture();
    f.edit_doc(|d| {
        let op = &mut d["paths"]["/v1/admin/feed"]["get"];
        op["x-brutor-pagination"] = json!({"style": "offset", "limit_max": 50, "items": "items"});
        op["parameters"] = json!([
            {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 50}},
            {"name": "offset", "in": "query", "schema": {"anyOf": [{"type": "integer", "minimum": 0}, {"type": "null"}]}}
        ]);
        op["responses"] = ok(json!({"$ref": "#/components/schemas/ThingList"}));
    });
    f.fails(Mode::Write, "GET /v1/admin/feed is no longer refused");
}

#[test]
fn a_malformed_pagination_is_an_error() {
    for (pagination, expected) in [
        (
            json!({"style": "pages", "limit_max": 5, "items": "items"}),
            "style must be `offset` or `cursor`",
        ),
        (
            json!({"style": "offset", "limit_max": 0, "items": "items"}),
            "limit_max must be a positive integer",
        ),
        (
            json!({"style": "offset", "limit_max": 200, "items": "items", "max": 1}),
            "unknown member `max`",
        ),
        (
            json!({"style": "offset", "limit_max": 200, "items": "items", "cursor": "c"}),
            "unknown member `cursor`",
        ),
        (
            json!({"style": "offset", "limit_max": 200}),
            "needs a member name `items`",
        ),
        (
            json!({"style": "offset", "limit_max": 100, "items": "items"}),
            "the query parameter `limit` declares minimum 1 and maximum 100",
        ),
        (
            json!({"style": "offset", "limit_max": 200, "items": "things"}),
            "the answer has no member `things`",
        ),
        (
            json!({"style": "offset", "limit_max": 200, "items": "total"}),
            "`total` is neither an array nor a map",
        ),
    ] {
        let f = fixture();
        f.edit_doc(|d| d["paths"]["/v1/admin/things"]["get"]["x-brutor-pagination"] = pagination);
        f.fails(Mode::Write, expected);
    }
    let f = fixture();
    f.edit_doc(|d| d["paths"]["/v1/admin/things"]["get"]["parameters"] = json!([]));
    f.fails(Mode::Write, "needs an integer query parameter `limit`");

    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/things"]["get"]["parameters"][1]["schema"] =
            json!({"type": "integer"})
    });
    f.fails(
        Mode::Write,
        "the query parameter `offset` declares minimum 0",
    );
}

#[test]
fn an_offset_page_answers_total_limit_and_offset() {
    for member in ["total", "limit", "offset"] {
        let f = fixture();
        f.edit_doc(|d| {
            let list = &mut d["components"]["schemas"]["ThingList"];
            list["required"] = json!(
                ["items", "total", "limit", "offset"]
                    .into_iter()
                    .filter(|m| *m != member)
                    .collect::<Vec<_>>()
            );
        });
        f.fails(
            Mode::Write,
            &format!("offset: the answer needs the required integer `{member}`"),
        );
    }
    let f = fixture();
    f.edit_doc(|d| {
        d["components"]["schemas"]["ThingList"]["properties"]["total"] = json!({"type": "string"})
    });
    f.fails(Mode::Write, "the required integer `total`");
}

fn cursor_feed(d: &mut Value) {
    let op = &mut d["paths"]["/v1/admin/feed"]["get"];
    op["x-brutor-pagination"] = json!({"style": "cursor", "limit_max": 1000, "items": "events", "cursor": "after_seq", "next": "next_after_seq"});
    op["parameters"] = json!([
        {"name": "after_seq", "in": "query", "schema": {"anyOf": [{"type": "integer"}, {"type": "null"}]}},
        {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 1000}}
    ]);
    op["responses"] = ok(json!({"type": "object", "properties": {
        "events": {"type": "array", "items": thing()},
        "next_after_seq": {"anyOf": [{"type": "integer"}, {"type": "null"}]}
    }, "required": ["events"]}));
}

#[test]
fn a_cursor_stream_is_bound_with_its_cursor() {
    let f = fixture();
    f.edit_doc(cursor_feed);
    f.edit_ledger(
        "{op: \"GET /v1/admin/feed\", command: feed, refused: unpaginated-list}",
        "{op: \"GET /v1/admin/feed\", command: feed}",
    );
    f.passes(Mode::Write);
    let src = f.generated();
    assert!(src.contains("pub async fn get_feed("));
    assert!(src.contains("Pagination::Cursor"));
    assert!(src.contains("cursor: \"after_seq\""));
    assert!(src.contains("next: \"next_after_seq\""));
    assert!(src.contains("Paginated by cursor: `limit` (at most 1000) and `after_seq`; the page is `events`, the next `after_seq` is `next_after_seq` (null: nothing more for now)."));
    // A stream has no total: none is asked of it.
    f.passes(Mode::Check);
}

/// A change to the fixture document.
type Plant = Box<dyn Fn(&mut Value)>;

#[test]
fn a_malformed_cursor_is_an_error() {
    let plants: Vec<(Plant, &str)> = vec![
        (
            Box::new(|d| {
                d["paths"]["/v1/admin/feed"]["get"]["x-brutor-pagination"]
                    .as_object_mut()
                    .unwrap()
                    .remove("next");
            }),
            "needs a member name `next`",
        ),
        (
            Box::new(|d| {
                d["paths"]["/v1/admin/feed"]["get"]["x-brutor-pagination"]["cursor"] =
                    json!("after")
            }),
            "needs the query parameter `after` (its cursor)",
        ),
        (
            Box::new(|d| {
                d["paths"]["/v1/admin/feed"]["get"]["x-brutor-pagination"]["next"] = json!("next")
            }),
            "the answer has no member `next` (the next cursor)",
        ),
        (
            Box::new(|d| {
                d["paths"]["/v1/admin/feed"]["get"]["responses"]["200"]["content"]["application/json"]
                    ["schema"]["properties"]["next_after_seq"] = json!({"type": "integer"})
            }),
            "`next_after_seq` must be nullable",
        ),
        (
            Box::new(|d| {
                d["paths"]["/v1/admin/feed"]["get"]["parameters"][1]["schema"]["maximum"] =
                    json!(10)
            }),
            "declares minimum 1 and maximum 1000",
        ),
    ];
    for (plant, expected) in plants {
        let f = fixture();
        f.edit_doc(cursor_feed);
        f.edit_doc(plant);
        f.fails(Mode::Write, expected);
    }
}

#[test]
fn pagination_on_a_write_or_a_bare_array_is_an_error() {
    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/things/{thing_id}/archive"]["post"]["x-brutor-pagination"] =
            json!({"style": "offset", "limit_max": 5, "items": "items"})
    });
    f.fails(Mode::Write, "on an operation that is not a `GET`");

    let f = fixture();
    f.edit_doc(|d| {
        let op = &mut d["paths"]["/v1/admin/feed"]["get"];
        op["x-brutor-pagination"] = json!({"style": "offset", "limit_max": 5, "items": "items"});
        op["parameters"] = json!([
            {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 5}},
            {"name": "offset", "in": "query", "schema": {"type": "integer", "minimum": 0}}
        ]);
    });
    f.fails(
        Mode::Write,
        "on an answer that is not an object with members",
    );
}

#[test]
fn the_documents_can_be_read_from_a_scratch_recording() {
    // A fresh recording of the documents in a scratch directory, the
    // committed one untouched: the generator binds what the new recording
    // types, and writes where it is told.
    let f = fixture();
    let scratch = tempfile::tempdir().unwrap();
    let mut doc: Value =
        serde_json::from_str(&fs::read_to_string(f.root.join("doc.json")).unwrap()).unwrap();
    cursor_feed(&mut doc);
    doc["paths"]["/v1/admin/raw"]["get"]["responses"] =
        ok(json!({"$ref": "#/components/schemas/Thing"}));
    fs::write(
        scratch.path().join("doc.json"),
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .unwrap();
    f.edit_ledger(
        "{op: \"GET /v1/admin/raw\", command: raw, refused: untyped-answer}",
        "{op: \"GET /v1/admin/raw\", command: raw}",
    );
    f.edit_ledger(
        "{op: \"GET /v1/admin/feed\", command: feed, refused: unpaginated-list}",
        "{op: \"GET /v1/admin/feed\", command: feed}",
    );
    // Against the committed recording, the stale refusals fail ...
    f.fails(Mode::Write, "GET /v1/admin/raw is refused (untyped-answer");
    // ... against the scratch recording, everything binds.
    let mut config = f.config.clone();
    config.documents = scratch.path().to_path_buf();
    config.generated = scratch.path().join("generated");
    let summary = codegen(&config, Mode::Write).unwrap_or_else(|e| panic!("{e:#?}"));
    assert_eq!(
        summary,
        vec!["admin: 8 operations, 6 bound (6 generated, 0 refused), 2 excluded"]
    );
    let src = fs::read_to_string(scratch.path().join("generated/admin.rs")).unwrap();
    assert!(src.contains("pub async fn get_raw(") && src.contains("pub async fn get_feed("));
    assert!(
        !f.config.generated.exists(),
        "the committed client is untouched"
    );
}

#[test]
fn a_stale_not_a_list_fails() {
    let f = fixture();
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/things/{thing_id}/summary"]["get"]["responses"] =
            ok(json!({"$ref": "#/components/schemas/Thing"}));
    });
    f.fails(
        Mode::Write,
        "`not_a_list` is recorded, but the answer is not taken for a list",
    );
}

#[test]
fn a_community_surface_never_binds_an_enterprise_operation() {
    let f = fixture();
    f.edit_ledger(
        "{prefix: \"/v1/admin/portal/**\", excluded: \"Enterprise\"}",
        "{op: \"GET /v1/admin/portal/x\", command: portal}",
    );
    f.fails(
        Mode::Write,
        "GET /v1/admin/portal/x is an Enterprise operation (`/v1/admin/portal`, feature `portal`)",
    );
}

/// An extension's surface (the Enterprise workspace's ledger): the
/// operations its document adds to the Community one, and only those.
#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn extension(f: &harness::Fixture) {
    // The Community document: the fixture's, without its Enterprise route.
    let mut community = harness::document();
    community["paths"]
        .as_object_mut()
        .unwrap()
        .remove("/v1/admin/portal/x");
    fs::write(
        f.root.join("community.json"),
        serde_json::to_string_pretty(&community).unwrap(),
    )
    .unwrap();
    fs::write(
        &f.config.ledger,
        r#"surfaces:
  admin:
    document: doc.json
    community_document: community.json
    editions: control_plane
    name_prefix: /v1/admin
    entries:
      - {op: "GET /v1/admin/portal/x", command: portal show}
"#,
    )
    .unwrap();
}

#[test]
fn an_extension_surface_classifies_and_binds_only_what_its_edition_adds() {
    let mut f = fixture();
    extension(&f);
    f.config.header = "// Copyright 2026 Brutor AI Ltd. All rights reserved.\n// SPDX-License-Identifier: LicenseRef-Brutor-Proprietary\n".to_owned();
    f.config.support = "brutor_api".to_owned();
    let summary = f.passes(Mode::Write);
    assert_eq!(
        summary,
        vec!["admin: 1 operations, 1 bound (1 generated, 0 refused), 0 excluded"]
    );
    let src = f.generated();
    // The Enterprise operation, under the extension's licence, over the Community support crate.
    assert!(src.starts_with("// Copyright 2026 Brutor AI Ltd. All rights reserved.\n// SPDX-License-Identifier: LicenseRef-Brutor-Proprietary\n"));
    assert!(src.contains("pub async fn get_portal_x("));
    assert!(src.contains("brutor_api::Operation"));
    assert!(!src.contains("get_things("));
    f.passes(Mode::Check);
}

#[test]
fn an_extension_surface_never_classifies_a_community_operation() {
    let f = fixture();
    extension(&f);
    // The Community operations are the Community ledger's: naming one here names nothing.
    f.edit_ledger(
        "      - {op: \"GET /v1/admin/portal/x\", command: portal show}",
        "      - {op: \"GET /v1/admin/portal/x\", command: portal show}\n      - {op: \"GET /v1/admin/things\", command: things list}",
    );
    f.fails(
        Mode::Write,
        "entry 2 (op \"GET /v1/admin/things\") names no operation of the document",
    );
}

#[test]
fn an_extension_surface_fails_on_an_unclassified_operation_of_its_edition() {
    let f = fixture();
    extension(&f);
    f.edit_doc(|d| {
        d["paths"]["/v1/admin/tenants"] =
            json!({"get": {"responses": ok(json!({"$ref": "#/components/schemas/Thing"}))}});
    });
    f.fails(
        Mode::Write,
        "GET /v1/admin/tenants is not classified: bind it (`op` with its `command`) or exclude it (`excluded` with the reason) in ledger.yaml",
    );
}

#[test]
fn an_extension_surface_without_its_community_document_fails() {
    let f = fixture();
    extension(&f);
    fs::remove_file(f.root.join("community.json")).unwrap();
    f.fails(Mode::Write, "admin: community.json:");
}

#[test]
fn an_edited_or_extra_generated_file_fails_the_check() {
    let f = fixture();
    f.passes(Mode::Write);
    let path = f.config.generated.join("admin.rs");
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b'\n');
    fs::write(&path, &bytes).unwrap();
    f.fails(
        Mode::Check,
        "generated/admin.rs differs from what the documents and the ledger produce",
    );
    f.passes(Mode::Write);
    f.passes(Mode::Check);

    fs::write(f.config.generated.join("stale.rs"), "").unwrap();
    f.fails(
        Mode::Check,
        "generated/stale.rs is not generated from the ledger",
    );
    f.passes(Mode::Write);
    assert!(!f.config.generated.join("stale.rs").exists());
}

#[test]
fn a_changed_schema_changes_the_generated_client() {
    let f = fixture();
    f.passes(Mode::Write);
    f.edit_doc(|d| {
        d["components"]["schemas"]["Thing"]["properties"]["colour"] = json!({"type": "string"});
    });
    f.fails(
        Mode::Check,
        "differs from what the documents and the ledger produce",
    );
}

#[test]
fn the_digest_ignores_info_version() {
    let f = fixture();
    f.passes(Mode::Write);
    let before = f.generated();
    f.edit_doc(|d| d["info"]["version"] = json!("2"));
    f.passes(Mode::Check);
    assert_eq!(before, f.generated());
}

/// This repository: the committed client is what the recorded documents and
/// cli/api-coverage.yaml produce, byte for byte.
#[test]
fn the_committed_client_is_up_to_date() {
    if let Err(errors) = codegen(&Config::community(), Mode::Check) {
        panic!("cargo xtask codegen --check fails:\n{}", errors.join("\n"));
    }
}
