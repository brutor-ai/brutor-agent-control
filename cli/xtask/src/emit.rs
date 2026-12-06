// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The Rust source of one surface: the schemas the bound operations reach
//! (through typify), one descriptor and one typed function per operation,
//! and the client that holds the transport.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Ident, Span, TokenStream};
use quote::{format_ident, quote};
use serde_json::{Map, Value, json};
use typify_impl::{TypeId, TypeSpace, TypeSpaceSettings};

use crate::analysis::{Analysis, Answer, Paging, is_json};
use crate::document::{Document, In, OpRef, Param, template_params};
use crate::normalize::normalize;

/// One operation to generate.
#[derive(Debug)]
pub struct Bound<'a> {
    pub op: OpRef<'a>,
    pub params: Vec<Param<'a>>,
    pub analysis: Analysis,
    pub command: String,
    pub fn_name: String,
}

/// What the file says about where it came from.
#[derive(Debug)]
pub struct Provenance<'a> {
    pub surface: &'a str,
    pub document: &'a str,
    pub digest: &'a str,
    /// The path of the support crate in generated code (`crate` inside
    /// brutor-api).
    pub support: &'a str,
}

const COMPONENT_PREFIX: &str = "#/components/schemas/";

/// The function name of an operation: the method, then the path after
/// `name_prefix` with each parameter by its name.
pub fn fn_name(method: &str, path: &str, name_prefix: &str) -> String {
    let rest = path
        .strip_prefix(name_prefix)
        .filter(|r| r.is_empty() || r.starts_with('/'))
        .unwrap_or(path);
    let mut out = method.to_ascii_lowercase();
    let mut words = 0;
    for segment in rest.split('/').filter(|s| !s.is_empty()) {
        let segment = segment.trim_start_matches('{').trim_end_matches('}');
        let word = snake(segment);
        if !word.is_empty() {
            out.push('_');
            out.push_str(&word);
            words += 1;
        }
    }
    if words == 0 {
        out.push_str("_root");
    }
    out
}

fn snake(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_lower = false;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && prev_lower {
                out.push('_');
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            out.push(c.to_ascii_lowercase());
        } else {
            if !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
            prev_lower = false;
        }
    }
    out.trim_end_matches('_').to_owned()
}

fn pascal(snake: &str) -> String {
    snake
        .split('_')
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            chars
                .next()
                .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
                .unwrap_or_default()
        })
        .collect()
}

const KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "static", "struct", "super", "trait", "true", "type", "unsafe",
    "use", "where", "while", "yield", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual",
];

fn arg_ident(name: &str) -> Ident {
    let mut word = snake(name);
    if word.is_empty() || word.starts_with(|c: char| c.is_ascii_digit()) {
        word.insert(0, 'p');
    }
    if KEYWORDS.contains(&word.as_str()) || word == "body" || word == "query" || word == "headers" {
        word.push('_');
    }
    Ident::new(&word, Span::call_site())
}

/// Collects the components a schema refers to.
fn refs_of(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get("$ref")
                && let Some(name) = r.strip_prefix(COMPONENT_PREFIX)
            {
                out.insert(name.to_owned());
            }
            for child in map.values() {
                refs_of(child, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| refs_of(i, out)),
        _ => {}
    }
}

/// The body an operation takes.
enum BodyKind {
    None,
    Json { schema: Value, untyped: bool },
    Form(Value),
    Multipart,
    Upload,
}

fn body_kind(doc: &Document, op: &OpRef<'_>) -> Result<(BodyKind, bool), String> {
    let Some(raw) = op.op.get("requestBody") else {
        return Ok((BodyKind::None, false));
    };
    let body = doc.resolve(raw)?;
    let required = body
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let content = body
        .get("content")
        .and_then(Value::as_object)
        .ok_or("the request body declares no content")?;
    let schema_of = |c: &Value| c.get("schema").cloned().unwrap_or(Value::Bool(true));
    if let Some((_, c)) = content.iter().find(|(k, _)| is_json(k)) {
        let schema = schema_of(c);
        let untyped = crate::analysis::is_untyped(doc, &schema)?;
        return Ok((BodyKind::Json { schema, untyped }, required));
    }
    if let Some(c) = content.get("application/x-www-form-urlencoded") {
        return Ok((BodyKind::Form(schema_of(c)), required));
    }
    if content.contains_key("multipart/form-data") {
        return Ok((BodyKind::Multipart, required));
    }
    Ok((BodyKind::Upload, required))
}

/// The object schema of a group of parameters (query or header).
fn params_schema(params: &[&Param<'_>]) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for p in params {
        properties.insert(p.name.to_owned(), p.schema.clone());
        if p.required {
            required.push(Value::String(p.name.to_owned()));
        }
    }
    json!({"type": "object", "properties": properties, "required": required})
}

fn to_schema(value: &Value) -> Result<schemars::schema::Schema, String> {
    serde_json::from_value(value.clone()).map_err(|e| format!("typify cannot read a schema: {e}"))
}

struct OpTypes {
    path: Vec<(String, TypeId)>,
    query: Option<TypeId>,
    headers: Option<TypeId>,
    body: Option<TypeId>,
    answer: Option<TypeId>,
}

/// The source of one surface, before formatting.
pub fn surface(
    doc: &Document,
    bound: &[Bound<'_>],
    provenance: &Provenance<'_>,
) -> Result<String, String> {
    // The components the bound operations reach, transitively.
    let components = doc
        .value
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut reach = BTreeSet::new();
    for b in bound {
        refs_of(b.op.op, &mut reach);
        for p in &b.params {
            refs_of(p.schema, &mut reach);
        }
    }
    let mut queue: Vec<String> = reach.iter().cloned().collect();
    while let Some(name) = queue.pop() {
        let schema = components
            .get(&name)
            .ok_or_else(|| format!("`{COMPONENT_PREFIX}{name}` names nothing"))?;
        let mut more = BTreeSet::new();
        refs_of(schema, &mut more);
        for m in more {
            if reach.insert(m.clone()) {
                queue.push(m);
            }
        }
    }

    let mut settings = TypeSpaceSettings::default();
    settings.map_typespace_settings(|s| {
        s.with_map_type(typespace::settings::ContainerType::btree_map())
    });
    let mut space = TypeSpace::new(&settings);
    let mut defs = Vec::with_capacity(reach.len());
    for name in &reach {
        let schema = components
            .get(name)
            .ok_or_else(|| format!("`{name}` is not a component"))?;
        defs.push((name.clone(), to_schema(&normalize(schema, true))?));
    }
    space
        .add_ref_types(defs)
        .map_err(|e| format!("typify refuses the components: {e}"))?;

    let mut op_types = Vec::with_capacity(bound.len());
    for b in bound {
        let base = pascal(&b.fn_name);
        let mut add = |schema: &Value, hint: String| -> Result<TypeId, String> {
            space
                .add_type_with_name(&to_schema(&normalize(schema, false))?, Some(hint))
                .map_err(|e| format!("{}: typify refuses a schema: {e}", b.op))
        };
        let template = template_params(b.op.path)?;
        let declared: Vec<&Param<'_>> =
            b.params.iter().filter(|p| p.location == In::Path).collect();
        for d in &declared {
            if !template.contains(&d.name) {
                return Err(format!(
                    "{}: path parameter `{}` is not in the path",
                    b.op, d.name
                ));
            }
        }
        let mut path = Vec::with_capacity(template.len());
        for name in &template {
            let p = declared
                .iter()
                .find(|p| p.name == *name)
                .ok_or_else(|| format!("{}: `{{{name}}}` is not declared", b.op))?;
            path.push((
                (*name).to_owned(),
                add(p.schema, format!("{base}{}", pascal(&snake(name))))?,
            ));
        }
        if let Some(c) = b.params.iter().find(|p| p.location == In::Cookie) {
            return Err(format!(
                "{}: cookie parameter `{}`: not supported",
                b.op, c.name
            ));
        }
        let group = |location: In| -> Vec<&Param<'_>> {
            b.params.iter().filter(|p| p.location == location).collect()
        };
        let query_params = group(In::Query);
        let header_params = group(In::Header);
        let query = if query_params.is_empty() {
            None
        } else {
            Some(add(&params_schema(&query_params), format!("{base}Query"))?)
        };
        let headers = if header_params.is_empty() {
            None
        } else {
            Some(add(
                &params_schema(&header_params),
                format!("{base}Headers"),
            )?)
        };
        let body = match body_kind(doc, &b.op)?.0 {
            BodyKind::Json {
                schema,
                untyped: false,
            } => Some(add(&schema, format!("{base}Body"))?),
            BodyKind::Form(schema) => Some(add(&schema, format!("{base}Body"))?),
            _ => None,
        };
        let answer = match &b.analysis.answer {
            Some(Answer::Json(schema)) => Some(add(schema, format!("{base}Answer"))?),
            _ => None,
        };
        op_types.push(OpTypes {
            path,
            query,
            headers,
            body,
            answer,
        });
    }

    let typespace = space
        .to_typespace()
        .map_err(|e| format!("typify cannot finalize the types: {e}"))?;
    let ident = |id: &TypeId| typespace.get_type(id).ident_in("types");
    let types = space
        .to_stream()
        .map_err(|e| format!("typify cannot render the types: {e}"))?;

    let support: TokenStream = provenance
        .support
        .parse()
        .map_err(|_| "the support path is not a path".to_owned())?;
    let mut descriptors = Vec::with_capacity(bound.len());
    let mut functions = Vec::with_capacity(bound.len());
    let mut consts = Vec::with_capacity(bound.len());
    for (b, t) in bound.iter().zip(&op_types) {
        let fn_ident = format_ident!("{}", b.fn_name);
        let const_ident = format_ident!("{}", b.fn_name.to_ascii_uppercase());
        let method = format_ident!("{}", b.op.method.variant());
        let path_text = b.op.path;
        let success = &b.analysis.success;
        let refusals = &b.analysis.refusals;
        let pagination = match &b.analysis.pagination {
            Some(Paging::Offset { limit_max, items }) => quote! {
                Some(#support::Pagination::Offset { limit_max: #limit_max, items: #items })
            },
            Some(Paging::Cursor {
                limit_max,
                items,
                cursor,
                next,
            }) => quote! {
                Some(#support::Pagination::Cursor {
                    limit_max: #limit_max,
                    items: #items,
                    cursor: #cursor,
                    next: #next,
                })
            },
            None => quote! { None },
        };
        let marked = b.op.op.get("x-brutor-idempotent").and_then(Value::as_bool) == Some(true);
        let op_doc = format!(" `{} {}`.", b.op.method, b.op.path);
        descriptors.push(quote! {
            #[doc = #op_doc]
            pub const #const_ident: #support::Operation = #support::Operation {
                method: #support::Method::#method,
                path: #path_text,
                success: &[#(#success),*],
                refusals: &[#(#refusals),*],
                pagination: #pagination,
                marked_idempotent: #marked,
            };
        });
        consts.push(quote! { &operations::#const_ident });

        // Arguments and the path.
        let mut args = Vec::new();
        let mut segments = Vec::new();
        let mut format = String::new();
        let mut type_index = 0;
        for segment in b.op.path.split('/').skip(1) {
            format.push('/');
            if segment.starts_with('{') {
                let (name, id) = &t.path[type_index];
                type_index += 1;
                let arg = arg_ident(name);
                let ty = ident(id);
                if ty.to_string().replace(' ', "") == "::std::string::String" {
                    args.push(quote! { #arg: &str });
                } else {
                    args.push(quote! { #arg: &#ty });
                }
                segments.push(quote! { #support::support::path_segment(OP, #name, #arg)? });
                format.push_str("{}");
            } else {
                format.push_str(&segment.replace('{', "{{").replace('}', "}}"));
            }
        }
        let path_expr = if segments.is_empty() {
            quote! { ::std::string::String::from(#format) }
        } else {
            quote! { ::std::format!(#format, #(#segments),*) }
        };
        let mut steps = Vec::new();
        if let Some(id) = &t.query {
            let ty = ident(id);
            args.push(quote! { query: &#ty });
            steps.push(quote! { request.query = #support::support::pairs(OP, query)?; });
        }
        if let Some(id) = &t.headers {
            let ty = ident(id);
            args.push(quote! { headers: &#ty });
            steps.push(quote! { request.headers = #support::support::pairs(OP, headers)?; });
        }
        let (kind, required) = body_kind(doc, &b.op)?;
        let body_ty = match (&kind, &t.body) {
            (BodyKind::None, _) => None,
            (BodyKind::Json { untyped: true, .. }, _) => {
                Some((quote! { ::serde_json::Value }, quote! { json_body }))
            }
            (BodyKind::Json { .. }, Some(id)) => Some((ident(id), quote! { json_body })),
            (BodyKind::Form(_), Some(id)) => Some((ident(id), quote! { form_body })),
            (BodyKind::Multipart, _) => Some((quote! { #support::Multipart }, TokenStream::new())),
            (BodyKind::Upload, _) => Some((quote! { #support::Upload }, TokenStream::new())),
            _ => return Err(format!("{}: the body has no type", b.op)),
        };
        if let Some((ty, encoder)) = body_ty {
            let by_value = encoder.is_empty();
            let wrap = match &kind {
                BodyKind::Multipart => quote! { #support::Body::Multipart(body) },
                BodyKind::Upload => quote! { #support::Body::Bytes(body) },
                _ => quote! { #support::support::#encoder(OP, body)? },
            };
            match (required, by_value) {
                (true, true) => {
                    args.push(quote! { body: #ty });
                    steps.push(quote! { request.body = #wrap; });
                }
                (true, false) => {
                    args.push(quote! { body: &#ty });
                    steps.push(quote! { request.body = #wrap; });
                }
                (false, true) => {
                    args.push(quote! { body: ::std::option::Option<#ty> });
                    steps.push(quote! { if let ::std::option::Option::Some(body) = body { request.body = #wrap; } });
                }
                (false, false) => {
                    args.push(quote! { body: ::std::option::Option<&#ty> });
                    steps.push(quote! { if let ::std::option::Option::Some(body) = body { request.body = #wrap; } });
                }
            }
        }
        let (ret, accept, decode) = match (&b.analysis.answer, &t.answer) {
            (Some(Answer::Json(_)), Some(id)) => (
                ident(id),
                "application/json".to_owned(),
                quote! { decode_json },
            ),
            (Some(Answer::Empty), _) => (
                quote! { () },
                "application/json".to_owned(),
                quote! { decode_empty },
            ),
            (Some(Answer::Download(media)), _) => (
                quote! { #support::Download },
                media.clone(),
                quote! { decode_download },
            ),
            _ => return Err(format!("{}: no answer to decode", b.op)),
        };
        let summary =
            b.op.op
                .get("summary")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_end_matches('.').to_owned())
                .filter(|s| !s.is_empty());
        let mut docs = vec![match summary {
            Some(s) => format!(" `{} {}`: {s}.", b.op.method, b.op.path),
            None => format!(" `{} {}`.", b.op.method, b.op.path),
        }];
        docs.push(String::new());
        docs.push(format!(" Bound for `brutor {}`.", b.command));
        match &b.analysis.pagination {
            Some(Paging::Offset { limit_max, items }) => {
                docs.push(String::new());
                docs.push(format!(
                    " Paginated by offset: `limit` (at most {limit_max}) and `offset`; the page is `{items}`, of `total`."
                ));
            }
            Some(Paging::Cursor {
                limit_max,
                items,
                cursor,
                next,
            }) => {
                docs.push(String::new());
                docs.push(format!(
                    " Paginated by cursor: `limit` (at most {limit_max}) and `{cursor}`; the page is `{items}`, the next `{cursor}` is `{next}` (null: nothing more for now)."
                ));
            }
            None => {}
        }
        let mutable = if steps.is_empty() {
            quote! {}
        } else {
            quote! { mut }
        };
        functions.push(quote! {
            #(#[doc = #docs])*
            pub async fn #fn_ident(&self, #(#args),*) -> ::std::result::Result<#ret, #support::Error> {
                const OP: &#support::Operation = &operations::#const_ident;
                let #mutable request = #support::Request::new(OP, #path_expr, #accept);
                #(#steps)*
                let response = #support::support::send(&self.transport, request).await?;
                #support::support::#decode(OP, response)
            }
        });
    }

    let surface_doc = format!(
        " The {} client, generated from `{}` (SHA-256 of its canonical text without `info.version`: `{}`).",
        provenance.surface, provenance.document, provenance.digest
    );
    let document = provenance.document;
    let digest = provenance.digest;
    let count = bound.len();
    let tokens = quote! {
        #![doc = #surface_doc]

        /// The recorded document this module is generated from, from the repository root.
        pub const DOCUMENT: &str = #document;
        /// The digest a server reports on `/version` for the document it serves;
        /// equal when the server serves this document.
        pub const DOCUMENT_SHA256: &str = #digest;

        /// The bound operations' descriptors.
        pub mod operations {
            #(#descriptors)*
        }

        /// Every bound operation, ordered by path and method.
        pub const OPERATIONS: [&#support::Operation; #count] = [#(#consts),*];

        /// The schemas the bound operations reach.
        pub mod types {
            #types
        }

        /// The client: one function per bound operation, over a transport.
        #[derive(Debug, Clone)]
        pub struct Client<T> {
            transport: T,
        }

        impl<T> Client<T> {
            /// A client over `transport`.
            pub fn new(transport: T) -> Self {
                Client { transport }
            }

            /// The transport.
            pub fn transport(&self) -> &T {
                &self.transport
            }
        }

        impl<T: #support::Transport> Client<T> {
            #(#functions)*
        }
    };
    Ok(tokens.to_string())
}

/// `src/generated/mod.rs`: one module per surface.
pub fn module_index(surfaces: &[String]) -> String {
    let idents: Vec<Ident> = surfaces.iter().map(|s| format_ident!("{}", s)).collect();
    let docs: Vec<String> = surfaces
        .iter()
        .map(|s| format!(" The {s} client."))
        .collect();
    quote! {
        #(#[doc = #docs] pub mod #idents;)*
    }
    .to_string()
}

/// The generated functions' names must differ.
pub fn check_names(names: &BTreeMap<String, String>) -> Vec<String> {
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    let mut errors = Vec::new();
    for (op, name) in names {
        if let Some(other) = seen.insert(name, op) {
            errors.push(format!(
                "{op} and {other} would both be generated as `{name}`"
            ));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_method_and_path() {
        assert_eq!(
            fn_name(
                "POST",
                "/v1/admin/approvals/{approval_id}/approve",
                "/v1/admin"
            ),
            "post_approvals_approval_id_approve"
        );
        assert_eq!(fn_name("GET", "/auth/info", "/v1/admin"), "get_auth_info");
        assert_eq!(fn_name("GET", "/", "/v1/admin"), "get_root");
        assert_eq!(fn_name("GET", "/v1/admin", "/v1/admin"), "get_root");
        assert_eq!(fn_name("GET", "/v1/adminx", "/v1/admin"), "get_v1_adminx");
        assert_eq!(
            fn_name(
                "GET",
                "/v1/admin/skill-versions/{name}/pins/{groupId}",
                "/v1/admin"
            ),
            "get_skill_versions_name_pins_group_id"
        );
    }

    #[test]
    fn arguments_avoid_keywords() {
        assert_eq!(arg_ident("type").to_string(), "type_");
        assert_eq!(arg_ident("from").to_string(), "from");
        assert_eq!(arg_ident("body").to_string(), "body_");
        assert_eq!(arg_ident("2fa").to_string(), "p2fa");
    }
}
