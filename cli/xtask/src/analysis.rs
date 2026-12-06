// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a bound operation answers, and whether the generator may bind it.
//!
//! Two refusals, so that the product fixes its API instead of the CLI
//! papering over it:
//!
//! * **untyped-answer**: a success other than 204/205 that declares no
//!   content, a JSON answer whose schema is empty, or a free-form object (no
//!   properties, any members);
//! * **unpaginated-list**: a `GET` whose answer is a list (a JSON array, or
//!   an object with an array of objects, or a map of objects by id, on a
//!   collection path, one that does not end in a parameter) and that
//!   declares no `x-brutor-pagination` (see [`Paging`]: `offset` for a
//!   collection with a size, `cursor` for a stream that grows while read).
//!
//! A ledger entry may say an answer the second rule takes for a list is
//! none (`not_a_list:` with the reason).

use serde_json::Value;

use crate::document::{Document, In, Method, OpRef, Param};
use crate::ledger::Refusal;

/// What one success status answers.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// Nothing (204, 205).
    Empty,
    /// A JSON document of this schema.
    Json(Value),
    /// A file of this media type.
    Download(String),
}

/// The analysis of one operation.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// The success statuses, ascending.
    pub success: Vec<u16>,
    /// The refusal statuses (4xx, 5xx), ascending.
    pub refusals: Vec<u16>,
    /// The answer of every success status, when the operation is bindable.
    pub answer: Option<Answer>,
    /// Whether the answer is a list (after the ledger's `not_a_list`).
    pub list: bool,
    /// The declared pagination.
    pub pagination: Option<Paging>,
    /// Why the generator refuses it, with the detail.
    pub refused: Option<(Refusal, String)>,
}

/// Analyses `op`. `not_a_list` is the ledger's word that the answer is no
/// list. An error is a document the generator cannot read, not a refusal.
pub fn analyse(
    doc: &Document,
    op: &OpRef<'_>,
    params: &[Param<'_>],
    not_a_list: bool,
) -> Result<Analysis, String> {
    let responses = op
        .op
        .get("responses")
        .and_then(Value::as_object)
        .ok_or("the operation declares no responses")?;
    let mut success = Vec::new();
    let mut refusals = Vec::new();
    let mut answers: Vec<(u16, Result<Answer, String>)> = Vec::new();
    for (status, response) in responses {
        let code: u16 = status
            .parse()
            .map_err(|_| format!("status `{status}` is not a number: name each status"))?;
        match code {
            200..=299 => {
                success.push(code);
                answers.push((code, answer_of(doc, code, doc.resolve(response)?)?));
            }
            400..=599 => refusals.push(code),
            _ => {}
        }
    }
    success.sort_unstable();
    refusals.sort_unstable();
    let mut analysis = Analysis {
        success,
        refusals,
        answer: None,
        list: false,
        pagination: pagination(doc, op, params)?,
        refused: None,
    };
    if answers.is_empty() {
        analysis.refused = Some((
            Refusal::UntypedAnswer,
            "the operation declares no success".to_owned(),
        ));
        return Ok(analysis);
    }
    answers.sort_by_key(|(code, _)| *code);
    let mut answer: Option<Answer> = None;
    for (code, result) in answers {
        match result {
            Err(why) => {
                analysis.refused = Some((Refusal::UntypedAnswer, format!("status {code}: {why}")));
                return Ok(analysis);
            }
            Ok(a) => match &answer {
                None => answer = Some(a),
                Some(first) if *first == a => {}
                Some(_) => {
                    return Err(format!(
                        "the success statuses answer different things ({:?}): one answer per operation",
                        analysis.success
                    ));
                }
            },
        }
    }
    if let (Method::Get, Some(Answer::Json(schema))) = (op.method, &answer) {
        analysis.list = !not_a_list && is_list(doc, schema, op.path)?;
    }
    if let (Some(paging), Some(Answer::Json(schema))) = (&analysis.pagination, &answer) {
        check_paged_answer(doc, paging, schema)?;
    }
    if analysis.list && analysis.pagination.is_none() {
        analysis.refused = Some((
            Refusal::UnpaginatedList,
            "a list without `x-brutor-pagination` (offset or cursor)".to_owned(),
        ));
    }
    analysis.answer = answer;
    Ok(analysis)
}

fn answer_of(
    doc: &Document,
    code: u16,
    response: &Value,
) -> Result<Result<Answer, String>, String> {
    if code == 204 || code == 205 {
        return Ok(Ok(Answer::Empty));
    }
    let content = response.get("content").and_then(Value::as_object);
    let Some(content) = content.filter(|c| !c.is_empty()) else {
        return Ok(Err("no content declared".to_owned()));
    };
    let json = content
        .get("application/json")
        .map(|c| ("application/json", c))
        .or_else(|| {
            content
                .iter()
                .find(|(k, _)| is_json(k))
                .map(|(k, c)| (k.as_str(), c))
        });
    if let Some((media, media_object)) = json {
        let schema = media_object.get("schema").unwrap_or(&Value::Bool(true));
        if is_untyped(doc, schema)? {
            return Ok(Err(format!("the `{media}` schema is untyped")));
        }
        return Ok(Ok(Answer::Json(schema.clone())));
    }
    // A file: the first media type in order.
    let media = content.keys().next().cloned().unwrap_or_default();
    Ok(Ok(Answer::Download(media)))
}

/// `application/json` and every `+json` media type.
pub fn is_json(media: &str) -> bool {
    let essence = media.split(';').next().unwrap_or("").trim();
    essence == "application/json" || essence.ends_with("+json")
}

/// The one non-null branch of a nullable `anyOf`/`oneOf`, or `schema`.
fn non_null<'a>(doc: &'a Document, schema: &'a Value) -> Result<&'a Value, String> {
    let schema = doc.resolve(schema)?;
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            let rest: Vec<&Value> = branches
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) != Some("null"))
                .collect();
            if rest.len() == 1 && rest.len() < branches.len() {
                return non_null(doc, rest[0]);
            }
        }
    }
    Ok(schema)
}

/// Whether `schema` says nothing about the JSON it allows: `true`, `{}`
/// (or one with only annotations), or a free-form object.
pub fn is_untyped(doc: &Document, schema: &Value) -> Result<bool, String> {
    let schema = non_null(doc, schema)?;
    let Some(object) = schema.as_object() else {
        return Ok(schema == &Value::Bool(true));
    };
    const SHAPES: &[&str] = &[
        "type",
        "$ref",
        "properties",
        "items",
        "prefixItems",
        "anyOf",
        "oneOf",
        "allOf",
        "enum",
        "const",
        "not",
    ];
    if !SHAPES.iter().any(|k| object.contains_key(*k)) {
        return Ok(true);
    }
    let is_object = match object.get("type") {
        Some(Value::String(t)) => t == "object",
        Some(Value::Array(ts)) => ts.iter().all(|t| t == "object" || t == "null") && !ts.is_empty(),
        _ => false,
    };
    if !is_object {
        return Ok(false);
    }
    let structured = ["properties", "patternProperties", "anyOf", "oneOf", "allOf"]
        .iter()
        .any(|k| {
            object
                .get(*k)
                .is_some_and(|v| v.as_object().is_none_or(|m| !m.is_empty()))
        });
    if structured {
        return Ok(false);
    }
    Ok(match object.get("additionalProperties") {
        None | Some(Value::Bool(true)) => true,
        Some(Value::Object(m)) => m.is_empty(),
        Some(_) => false,
    })
}

/// Whether the answer of a `GET` on `path` is a list.
fn is_list(doc: &Document, schema: &Value, path: &str) -> Result<bool, String> {
    let schema = non_null(doc, schema)?;
    if schema.get("type").and_then(Value::as_str) == Some("array") {
        return Ok(true);
    }
    let collection = path
        .rsplit('/')
        .next()
        .is_some_and(|last| !last.starts_with('{'));
    if !collection {
        return Ok(false);
    }
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return Ok(false);
    };
    for property in properties.values() {
        let property = non_null(doc, property)?;
        // An array of objects, or a map of objects by id.
        let members = match property.get("type").and_then(Value::as_str) {
            Some("array") => property.get("items"),
            Some("object") => property
                .get("additionalProperties")
                .filter(|a| a.is_object()),
            _ => None,
        };
        let Some(members) = members else { continue };
        if is_object_schema(non_null(doc, members)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_object_schema(schema: &Value) -> bool {
    schema.get("type").and_then(Value::as_str) == Some("object")
        || schema.get("properties").is_some()
}

/// How a list declares its pages (`x-brutor-pagination`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Paging {
    /// `{style: offset, limit_max, items}`: integer query parameters `limit`
    /// (1 to `limit_max`) and `offset` (from 0); the answer carries the
    /// integers `total`, `limit` and `offset` and the page under `items`.
    Offset { limit_max: u64, items: String },
    /// `{style: cursor, limit_max, items, cursor, next}`: integer query
    /// parameter `limit` (1 to `limit_max`) and the query parameter `cursor`;
    /// the answer carries the page under `items` and, under `next`, the value
    /// of `cursor` for the next page (null: nothing more for now).
    Cursor {
        limit_max: u64,
        items: String,
        cursor: String,
        next: String,
    },
}

impl Paging {
    pub fn limit_max(&self) -> u64 {
        match self {
            Paging::Offset { limit_max, .. } | Paging::Cursor { limit_max, .. } => *limit_max,
        }
    }
}

/// The declaration, checked against the operation's parameters (the answer
/// is checked by [`check_paged_answer`]).
fn pagination(
    doc: &Document,
    op: &OpRef<'_>,
    params: &[Param<'_>],
) -> Result<Option<Paging>, String> {
    let Some(declared) = op.op.get("x-brutor-pagination") else {
        return Ok(None);
    };
    let object = declared
        .as_object()
        .ok_or("`x-brutor-pagination` is not an object")?;
    let style = object.get("style").and_then(Value::as_str);
    let members: &[&str] = match style {
        Some("offset") => &["style", "limit_max", "items"],
        Some("cursor") => &["style", "limit_max", "items", "cursor", "next"],
        _ => return Err("`x-brutor-pagination` style must be `offset` or `cursor`".to_owned()),
    };
    if let Some(key) = object.keys().find(|k| !members.contains(&k.as_str())) {
        return Err(format!(
            "`x-brutor-pagination` has an unknown member `{key}`"
        ));
    }
    if op.method != Method::Get {
        return Err("`x-brutor-pagination` on an operation that is not a `GET`".to_owned());
    }
    let limit_max = object
        .get("limit_max")
        .and_then(Value::as_u64)
        .filter(|n| *n >= 1)
        .ok_or("`x-brutor-pagination` limit_max must be a positive integer")?;
    let name = |key: &str| -> Result<String, String> {
        object
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| format!("`x-brutor-pagination` needs a member name `{key}`"))
    };
    let items = name("items")?;
    let limit = integer_query(doc, params, "limit")?;
    if limit.get("minimum").and_then(Value::as_u64) != Some(1)
        || limit.get("maximum").and_then(Value::as_u64) != Some(limit_max)
    {
        return Err(format!(
            "`x-brutor-pagination` limit_max is {limit_max}: the query parameter `limit` declares minimum 1 and maximum {limit_max}"
        ));
    }
    if style == Some("offset") {
        let offset = integer_query(doc, params, "offset")?;
        if offset.get("minimum").and_then(Value::as_u64) != Some(0) {
            return Err(
                "`x-brutor-pagination`: the query parameter `offset` declares minimum 0".to_owned(),
            );
        }
        return Ok(Some(Paging::Offset { limit_max, items }));
    }
    let cursor = name("cursor")?;
    let next = name("next")?;
    if !params
        .iter()
        .any(|p| p.location == In::Query && p.name == cursor)
    {
        return Err(format!(
            "`x-brutor-pagination` needs the query parameter `{cursor}` (its cursor)"
        ));
    }
    Ok(Some(Paging::Cursor {
        limit_max,
        items,
        cursor,
        next,
    }))
}

/// The (non-null) schema of the integer query parameter `name`.
fn integer_query<'a>(
    doc: &'a Document,
    params: &[Param<'a>],
    name: &str,
) -> Result<&'a Value, String> {
    for p in params {
        if p.location == In::Query && p.name == name {
            let schema = non_null(doc, p.schema)?;
            if schema.get("type").and_then(Value::as_str) == Some("integer") {
                return Ok(schema);
            }
        }
    }
    Err(format!(
        "`x-brutor-pagination` needs an integer query parameter `{name}`"
    ))
}

/// The answer of a paginated operation carries what its style promises.
fn check_paged_answer(doc: &Document, paging: &Paging, schema: &Value) -> Result<(), String> {
    let schema = non_null(doc, schema)?;
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("`x-brutor-pagination` on an answer that is not an object with members")?;
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let (Paging::Offset { items, .. } | Paging::Cursor { items, .. }) = paging;
    let page = properties
        .get(items)
        .map(|p| non_null(doc, p))
        .transpose()?
        .ok_or_else(|| {
            format!("`x-brutor-pagination` items: the answer has no member `{items}`")
        })?;
    let is_page = match page.get("type").and_then(Value::as_str) {
        Some("array") => true,
        Some("object") => page
            .get("additionalProperties")
            .is_some_and(Value::is_object),
        _ => false,
    };
    if !is_page {
        return Err(format!(
            "`x-brutor-pagination` items: `{items}` is neither an array nor a map"
        ));
    }
    match paging {
        Paging::Offset { .. } => {
            for member in ["total", "limit", "offset"] {
                let integer = match properties.get(member) {
                    Some(p) => {
                        non_null(doc, p)?.get("type").and_then(Value::as_str) == Some("integer")
                    }
                    None => false,
                };
                if !integer || !required.contains(&member) {
                    return Err(format!(
                        "`x-brutor-pagination` offset: the answer needs the required integer `{member}`"
                    ));
                }
            }
        }
        Paging::Cursor { next, .. } => {
            let declared = properties.get(next.as_str()).ok_or_else(|| {
                format!("`x-brutor-pagination` cursor: the answer has no member `{next}` (the next cursor)")
            })?;
            if !is_nullable(doc, declared)? {
                return Err(format!(
                    "`x-brutor-pagination` cursor: `{next}` must be nullable (null: nothing more for now)"
                ));
            }
        }
    }
    Ok(())
}

fn is_nullable(doc: &Document, schema: &Value) -> Result<bool, String> {
    let schema = doc.resolve(schema)?;
    let null = |s: &Value| match s.get("type") {
        Some(Value::String(t)) => t == "null",
        Some(Value::Array(ts)) => ts.iter().any(|t| t == "null"),
        _ => false,
    };
    if null(schema) {
        return Ok(true);
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(key).and_then(Value::as_array) {
            for b in branches {
                if null(doc.resolve(b)?) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}
