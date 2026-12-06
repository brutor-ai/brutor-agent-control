// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every operation of a document is classified by exactly one ledger entry:
//! its own `op` entry, else the most specific `prefix` that matches it. An
//! operation no entry classifies, an entry that classifies nothing, a
//! duplicate and a tie between two patterns all fail.

use std::collections::BTreeMap;

use crate::document::OpRef;
use crate::ledger::{Decision, Entry, Target};

/// The entry that classifies each operation, by the operation's index.
#[derive(Debug)]
pub struct Classification {
    pub by_op: Vec<Option<usize>>,
}

/// Classifies `ops` with `entries` (indices into `entries`); `ledger`
/// names the ledger in messages.
pub fn classify(
    ops: &[OpRef<'_>],
    entries: &[Entry],
    ledger: &str,
) -> (Classification, Vec<String>) {
    let mut errors = Vec::new();
    let mut exact: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (i, entry) in entries.iter().enumerate() {
        if let Target::Op { method, path } = &entry.target {
            let key = (path.clone(), method.as_str().to_owned());
            if let Some(first) = exact.insert(key, i) {
                errors.push(format!(
                    "{} names the same operation as {}",
                    entry.label(),
                    entries[first].label()
                ));
            }
        }
    }
    let mut used = vec![false; entries.len()];
    let mut matched = vec![false; entries.len()];
    let mut by_op = Vec::with_capacity(ops.len());
    for op in ops {
        let key = (op.path.to_owned(), op.method.as_str().to_owned());
        let prefixes: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| matches!(&e.target, Target::Prefix(p) if p.matches(op.path)))
            .map(|(i, _)| i)
            .collect();
        for &i in &prefixes {
            matched[i] = true;
        }
        if let Some(&i) = exact.get(&key) {
            used[i] = true;
            matched[i] = true;
            by_op.push(Some(i));
            continue;
        }
        let best = prefixes
            .iter()
            .map(|&i| (specificity(&entries[i]), i))
            .max();
        let Some((top, chosen)) = best else {
            errors.push(format!(
                "{op} is not classified: bind it (`op` with its `command`) or exclude it (`excluded` with the reason) in {ledger}"
            ));
            by_op.push(None);
            continue;
        };
        let ties: Vec<usize> = prefixes
            .iter()
            .copied()
            .filter(|&i| i != chosen && specificity(&entries[i]) == top)
            .collect();
        if !ties.is_empty() {
            let mut names = vec![entries[chosen].label()];
            names.extend(ties.iter().map(|&i| entries[i].label()));
            errors.push(format!(
                "{op} is matched equally by {}: make one more specific",
                names.join(" and ")
            ));
        }
        used[chosen] = true;
        by_op.push(Some(chosen));
    }
    for (i, entry) in entries.iter().enumerate() {
        if used[i] {
            continue;
        }
        let why = match (&entry.target, matched[i]) {
            (Target::Op { .. }, _) => "names no operation of the document",
            (Target::Prefix(_), false) => "matches no operation of the document",
            (Target::Prefix(_), true) => {
                "classifies nothing: a more specific entry classifies every operation it matches"
            }
        };
        errors.push(format!("{} {why}", entry.label()));
    }
    (Classification { by_op }, errors)
}

fn specificity(entry: &Entry) -> (usize, usize, bool) {
    match &entry.target {
        Target::Prefix(p) => p.specificity(),
        Target::Op { .. } => (usize::MAX, usize::MAX, true),
    }
}

/// The Enterprise route prefix (and its feature) `path` is under, if any.
pub fn enterprise_prefix<'a>(
    path: &str,
    prefixes: &'a [(String, String)],
) -> Option<&'a (String, String)> {
    prefixes.iter().find(|(_, prefix)| {
        path == prefix
            || path
                .strip_prefix(prefix.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Whether the entry binds.
pub fn is_bound(entry: &Entry) -> bool {
    matches!(entry.decision, Decision::Bound { .. })
}
