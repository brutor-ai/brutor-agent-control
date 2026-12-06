// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The coverage ledger, `cli/api-coverage.yaml`: per surface, the recorded
//! document it is generated from and one entry per decision. An entry names
//! one operation (`op: "METHOD /path"`) or a path pattern (`prefix:`, where
//! `*` is one segment and a final `**` any number of them) and either binds
//! it (`command:`, the CLI command that calls it; exact operations only) or
//! excludes it (`excluded:`, the reason). A bound operation the generator
//! refuses carries the refusal (`refused:`), so the list of what the API
//! still has to fix is in one place.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use crate::document::Method;

/// The whole ledger.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    pub surfaces: BTreeMap<String, RawSurface>,
}

/// One surface as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSurface {
    /// The recorded document, relative to the repository root.
    pub document: String,
    /// An extension's surface (the Enterprise workspace's ledger): the
    /// Community document its edition extends, relative to the repository
    /// root. The surface then classifies, binds and generates only the
    /// operations of `document` that this one does not have (the Community
    /// ledger's surface classifies the others), and the Enterprise route
    /// prefixes are what it may bind rather than what it never may.
    #[serde(default)]
    pub community_document: Option<String>,
    /// The section of `editions.yaml` whose `enterprise_route_prefixes`
    /// hold the Enterprise paths of this document.
    pub editions: String,
    /// The path prefix left out of the generated function names.
    pub name_prefix: String,
    pub entries: Vec<RawEntry>,
}

/// One entry as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEntry {
    pub op: Option<String>,
    pub prefix: Option<String>,
    pub command: Option<String>,
    pub excluded: Option<String>,
    pub refused: Option<Refusal>,
    pub not_a_list: Option<String>,
}

/// Why the generator does not bind an operation the ledger binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    /// The success answer is not typed: no schema, an empty schema, or a
    /// free-form object.
    UntypedAnswer,
    /// A list that declares no pagination (`x-brutor-pagination`).
    UnpaginatedList,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::UntypedAnswer => "untyped-answer",
            Refusal::UnpaginatedList => "unpaginated-list",
        })
    }
}

/// What an entry matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Op { method: Method, path: String },
    Prefix(Pattern),
}

/// What an entry decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Bound {
        command: String,
        refused: Option<Refusal>,
        not_a_list: Option<String>,
    },
    Excluded(String),
}

/// One checked entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Its position in the surface's list, from 1.
    pub index: usize,
    pub target: Target,
    pub decision: Decision,
}

impl Entry {
    /// How the entry reads in a message.
    pub fn label(&self) -> String {
        match &self.target {
            Target::Op { method, path } => format!("entry {} (op \"{method} {path}\")", self.index),
            Target::Prefix(p) => format!("entry {} (prefix \"{}\")", self.index, p.text),
        }
    }
}

/// A path pattern: literal segments, `*` (one segment) and a final `**`
/// (any number of segments, none included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    pub text: String,
    segments: Vec<Seg>,
    rest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    Any,
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Pattern, String> {
        let Some(body) = text.strip_prefix('/') else {
            return Err("a pattern starts with `/`".to_owned());
        };
        let mut parts: Vec<&str> = if body.is_empty() {
            Vec::new()
        } else {
            body.split('/').collect()
        };
        let rest = parts.last() == Some(&"**");
        if rest {
            parts.pop();
        }
        let mut segments = Vec::with_capacity(parts.len());
        for part in parts {
            match part {
                "" => return Err("a pattern has no empty segment".to_owned()),
                "**" => return Err("`**` may only end a pattern".to_owned()),
                "*" => segments.push(Seg::Any),
                lit if lit.contains('*') => {
                    return Err(format!("`*` is a whole segment, not part of `{lit}`"));
                }
                lit => segments.push(Seg::Lit(lit.to_owned())),
            }
        }
        Ok(Pattern {
            text: text.to_owned(),
            segments,
            rest,
        })
    }

    /// Whether `path` (a document path template) matches.
    pub fn matches(&self, path: &str) -> bool {
        let parts = split_path(path);
        if parts.len() < self.segments.len() || (!self.rest && parts.len() != self.segments.len()) {
            return false;
        }
        self.segments
            .iter()
            .zip(&parts)
            .all(|(seg, part)| match seg {
                Seg::Any => true,
                Seg::Lit(lit) => lit == part,
            })
    }

    /// Specificity: more literal segments first, then more segments, then a
    /// pattern without `**` before one with it.
    pub fn specificity(&self) -> (usize, usize, bool) {
        let literals = self
            .segments
            .iter()
            .filter(|s| matches!(s, Seg::Lit(_)))
            .count();
        (literals, self.segments.len(), !self.rest)
    }
}

fn split_path(path: &str) -> Vec<&str> {
    let body = path.strip_prefix('/').unwrap_or(path);
    if body.is_empty() {
        Vec::new()
    } else {
        body.split('/').collect()
    }
}

/// Parses `METHOD /path`.
pub fn parse_op(text: &str) -> Result<(Method, String), String> {
    let Some((method, path)) = text.split_once(' ') else {
        return Err("an op is `METHOD /path`".to_owned());
    };
    let method = Method::parse(method).ok_or_else(|| format!("unknown method `{method}`"))?;
    if !path.starts_with('/') || path.contains(' ') {
        return Err(format!("`{path}` is not a path"));
    }
    Ok((method, path.to_owned()))
}

/// Checks the entries of one surface; every problem is reported.
pub fn check_entries(raw: &[RawEntry]) -> (Vec<Entry>, Vec<String>) {
    let mut entries = Vec::with_capacity(raw.len());
    let mut errors = Vec::new();
    for (i, e) in raw.iter().enumerate() {
        let index = i + 1;
        let target = match (&e.op, &e.prefix) {
            (Some(op), None) => match parse_op(op) {
                Ok((method, path)) => Target::Op { method, path },
                Err(why) => {
                    errors.push(format!("entry {index}: {why}"));
                    continue;
                }
            },
            (None, Some(prefix)) => match Pattern::parse(prefix) {
                Ok(p) => Target::Prefix(p),
                Err(why) => {
                    errors.push(format!("entry {index}: {why}"));
                    continue;
                }
            },
            _ => {
                errors.push(format!(
                    "entry {index}: name exactly one of `op` and `prefix`"
                ));
                continue;
            }
        };
        let decision = match (&e.command, &e.excluded) {
            (Some(command), None) => {
                if matches!(target, Target::Prefix(_)) {
                    errors.push(format!(
                        "entry {index}: a prefix cannot bind: bind each operation by `op` with its command"
                    ));
                    continue;
                }
                if command.trim().is_empty() {
                    errors.push(format!("entry {index}: `command` is empty"));
                    continue;
                }
                if e.not_a_list.as_deref().is_some_and(|r| r.trim().is_empty()) {
                    errors.push(format!("entry {index}: `not_a_list` needs its reason"));
                    continue;
                }
                Decision::Bound {
                    command: command.clone(),
                    refused: e.refused,
                    not_a_list: e.not_a_list.clone(),
                }
            }
            (None, Some(reason)) => {
                if e.refused.is_some() || e.not_a_list.is_some() {
                    errors.push(format!(
                        "entry {index}: `refused` and `not_a_list` belong to a bound operation"
                    ));
                    continue;
                }
                if reason.trim().is_empty() {
                    errors.push(format!("entry {index}: an exclusion needs its reason"));
                    continue;
                }
                Decision::Excluded(reason.clone())
            }
            _ => {
                errors.push(format!(
                    "entry {index}: name exactly one of `command` and `excluded`"
                ));
                continue;
            }
        };
        entries.push(Entry {
            index,
            target,
            decision,
        });
    }
    (entries, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_matches_by_segment() {
        let p = Pattern::parse("/v1/admin/system/**").unwrap();
        assert!(p.matches("/v1/admin/system"));
        assert!(p.matches("/v1/admin/system/caches/{id}"));
        assert!(!p.matches("/v1/admin/systems"));
        let p = Pattern::parse("/v1/admin/ai-systems/*/envelope").unwrap();
        assert!(p.matches("/v1/admin/ai-systems/{ai_system_id}/envelope"));
        assert!(!p.matches("/v1/admin/ai-systems/{ai_system_id}/envelope/x"));
        assert!(Pattern::parse("/").unwrap().matches("/"));
    }

    #[test]
    fn a_malformed_pattern_is_refused() {
        assert!(Pattern::parse("v1").is_err());
        assert!(Pattern::parse("/v1/**/x").is_err());
        assert!(Pattern::parse("/v1/a*").is_err());
        assert!(Pattern::parse("/v1//x").is_err());
    }

    #[test]
    fn specificity_orders_literals_first() {
        let a = Pattern::parse("/v1/admin/**").unwrap();
        let b = Pattern::parse("/v1/admin/ai-systems/**").unwrap();
        let c = Pattern::parse("/v1/admin/ai-systems/*/envelope").unwrap();
        assert!(b.specificity() > a.specificity());
        assert!(c.specificity() > b.specificity());
    }

    #[test]
    fn an_op_is_method_and_path() {
        assert_eq!(
            parse_op("GET /v1/x").unwrap(),
            (Method::Get, "/v1/x".to_owned())
        );
        assert!(parse_op("get /v1/x").is_err());
        assert!(parse_op("GET v1").is_err());
    }
}
