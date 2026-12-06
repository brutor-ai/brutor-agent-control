// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Pages of an offset-paginated list (`--limit`, `--cursor`, `--all`), and
//! the documents a server signs or hashes, read through the bound operation
//! without a typed model in between.

use brutor_api::{Operation, Pagination, Request};
use clap::{Arg, ArgAction, ArgMatches};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::CliError;
use crate::output::kinds::{List, ListItem};
use crate::registry::Context;
use crate::session::api_error;

/// The paging flags of a list command.
pub fn args(c: clap::Command) -> clap::Command {
    c.arg(
        Arg::new("limit")
            .long("limit")
            .value_name("N")
            .value_parser(clap::value_parser!(u32).range(1..))
            .help("At most N items per page (the server's maximum when larger)"),
    )
    .arg(
        Arg::new("cursor")
            .long("cursor")
            .value_name("CURSOR")
            .conflicts_with("all")
            .help("The page after a previous document's `next`"),
    )
    .arg(
        Arg::new("all")
            .long("all")
            .action(ArgAction::SetTrue)
            .help("Every page, as one document (`next` is null)"),
    )
}

/// One page as a server answered it.
#[derive(Debug)]
pub struct Page<T> {
    /// Its items.
    pub items: Vec<T>,
    /// Its offset.
    pub offset: i64,
    /// The collection's size.
    pub total: i64,
}

/// The list the flags ask for: one page (`next`: the cursor of the page
/// after it), or with `--all` every page. `fetch(offset, limit)` asks for one.
pub fn collect<T: ListItem>(
    m: &ArgMatches,
    fetch: impl FnMut(i64, i64) -> Result<Page<T>, CliError>,
    op: &Operation,
) -> Result<List<T>, CliError> {
    let max = limit_max(op)?;
    let limit = m
        .get_one::<u32>("limit")
        .map_or(max, |n| i64::from(*n).min(max));
    let offset = match m.get_one::<String>("cursor") {
        Some(c) => c.parse::<i64>().ok().filter(|o| *o >= 0).ok_or_else(|| {
            CliError::usage(format!("--cursor {c:?} is not a cursor this list gave"))
        })?,
        None => 0,
    };
    pages(fetch, offset, limit, m.get_flag("all"))
}

/// Every item of the list, whatever the flags.
pub fn collect_all<T: ListItem>(
    fetch: impl FnMut(i64, i64) -> Result<Page<T>, CliError>,
    op: &Operation,
) -> Result<List<T>, CliError> {
    pages(fetch, 0, limit_max(op)?, true)
}

/// Every page of an offset-paginated document whose items are its member
/// `items` (a run's trajectory and its turns): the first page's other
/// members, and every item of every page, in order. The page's own window
/// (`limit`, `offset`) is not the whole document's and is left out; `total`
/// stays. `fetch(offset, limit)` asks for one page.
pub fn whole_document(
    mut fetch: impl FnMut(i64, i64) -> Result<Map<String, Value>, CliError>,
    items: &str,
    op: &Operation,
) -> Result<Map<String, Value>, CliError> {
    let limit = limit_max(op)?;
    let mut offset = 0i64;
    let mut first: Option<Map<String, Value>> = None;
    let mut all = Vec::new();
    loop {
        let mut page = fetch(offset, limit)?;
        // The typed answer leaves an empty list out (the generated types
        // skip an empty `Vec` when they serialize): absent is empty.
        let got = match page.remove(items) {
            Some(Value::Array(got)) => got,
            None => Vec::new(),
            Some(_) => {
                return Err(CliError::unexpected(format!(
                    "the server's answer to {op} has no `{items}` list"
                )));
            }
        };
        let n = i64::try_from(got.len()).unwrap_or(i64::MAX);
        let total = page.get("total").and_then(Value::as_i64).unwrap_or(0);
        all.extend(got);
        page.remove("limit");
        page.remove("offset");
        first.get_or_insert(page);
        offset = offset.saturating_add(n);
        // An empty page ends it whatever `total` says: a server that
        // miscounts never makes the CLI loop.
        if n == 0 || offset >= total {
            break;
        }
    }
    let mut doc = first.unwrap_or_default();
    doc.insert(items.to_owned(), Value::Array(all));
    Ok(doc)
}

fn limit_max(op: &Operation) -> Result<i64, CliError> {
    match op.pagination {
        Some(Pagination::Offset { limit_max, .. }) => {
            Ok(i64::try_from(limit_max).unwrap_or(i64::MAX))
        }
        _ => Err(CliError::unexpected(format!(
            "internal error: {op} is not an offset-paginated list"
        ))),
    }
}

fn pages<T: ListItem>(
    mut fetch: impl FnMut(i64, i64) -> Result<Page<T>, CliError>,
    mut offset: i64,
    limit: i64,
    all: bool,
) -> Result<List<T>, CliError> {
    let mut items = Vec::new();
    loop {
        let page = fetch(offset, limit)?;
        let got = i64::try_from(page.items.len()).unwrap_or(i64::MAX);
        items.extend(page.items);
        let after = page.offset.saturating_add(got);
        // An empty page ends the list whatever `total` says: a server that
        // miscounts never makes the CLI loop.
        if got == 0 || after >= page.total {
            return Ok(List { items, next: None });
        }
        if !all {
            return Ok(List {
                items,
                next: Some(after.to_string()),
            });
        }
        offset = after;
    }
}

/// One page of a cursor-paginated stream as a server answered it.
#[derive(Debug)]
pub struct CursorPage<T> {
    /// Its items.
    pub items: Vec<T>,
    /// The cursor of the page after it; `None`: the stream holds nothing more for now.
    pub next: Option<i64>,
}

/// The largest page `op` serves, and the cursor a `--cursor` flag names.
pub fn cursor_start(m: &ArgMatches, op: &Operation) -> Result<(i64, i64), CliError> {
    let max = match op.pagination {
        Some(Pagination::Cursor { limit_max, .. }) => i64::try_from(limit_max).unwrap_or(i64::MAX),
        _ => {
            return Err(CliError::unexpected(format!(
                "internal error: {op} is not a cursor-paginated list"
            )));
        }
    };
    let limit = m
        .get_one::<u32>("limit")
        .map_or(max, |n| i64::from(*n).min(max));
    let after = match m.get_one::<String>("cursor") {
        Some(c) => c.parse::<i64>().ok().filter(|o| *o >= 0).ok_or_else(|| {
            CliError::usage(format!("--cursor {c:?} is not a cursor this list gave"))
        })?,
        None => 0,
    };
    Ok((after, limit))
}

/// The list the flags ask for from a cursor-paginated stream: one page
/// (`next`: the cursor after it), or with `--all` every page there is now.
/// `fetch(after, limit)` asks for one.
pub fn collect_cursor<T: ListItem>(
    m: &ArgMatches,
    mut fetch: impl FnMut(i64, i64) -> Result<CursorPage<T>, CliError>,
    op: &Operation,
) -> Result<List<T>, CliError> {
    let (mut after, limit) = cursor_start(m, op)?;
    let all = m.get_flag("all");
    let mut items = Vec::new();
    loop {
        let page = fetch(after, limit)?;
        let got = page.items.len();
        items.extend(page.items);
        match page.next {
            // A cursor that does not move would loop: the stream ends there.
            Some(next) if next > after && got > 0 => {
                if !all {
                    return Ok(List {
                        items,
                        next: Some(next.to_string()),
                    });
                }
                after = next;
            }
            _ => return Ok(List { items, next: None }),
        }
    }
}

/// `value` as the path parameter `name` of `op`, escaped as the generated client escapes it.
pub fn segment(op: &'static Operation, name: &str, value: &str) -> Result<String, CliError> {
    brutor_api::support::path_segment(op, name, value).map_err(api_error)
}

/// The JSON answer of `op` at `path`, as the server wrote it: for the
/// documents a server hashes or signs (a report, a certificate, a bundle),
/// which a typed model could alter by dropping a member it does not know.
/// The operation, its statuses and its refusals are the generated client's.
pub fn document<Q: Serialize, B: Serialize>(
    ctx: &Context<'_>,
    op: &'static Operation,
    path: String,
    query: &Q,
    body: Option<&B>,
) -> Result<Value, CliError> {
    let transport = ctx.session.admin_transport()?;
    ctx.session.connect()?;
    let mut request = Request::new(op, path, "application/json");
    request.query = brutor_api::support::pairs(op, query).map_err(api_error)?;
    if let Some(b) = body {
        request.body = brutor_api::support::json_body(op, b).map_err(api_error)?;
    }
    ctx.session.run(async {
        let r = brutor_api::support::send(&transport, request).await?;
        brutor_api::support::decode_json::<Value>(op, r)
    })
}
