// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Background re-encryption: move every stored value that is not under the
//! encrypting version to it.
//!
//! A pass walks a store in key order, page by page. A value already under
//! the encrypting version is left alone; any other value is opened and
//! sealed again, and written back only if the row still holds the value
//! that was read (compare and set). So a pass:
//!
//! * can run on every replica at once, and beside the writers: a row that
//!   changed in between is counted as a conflict and left to its writer;
//! * can stop anywhere (a crash, a shutdown, a store error): every row is
//!   either old or new, both decrypt, and the next pass carries on;
//! * never writes a value it could not open: such a value is reported and
//!   left as it is, and it keeps its version from being retired.

use std::collections::BTreeMap;

use crate::KeyringError;
use crate::audit::{KeyAuditSink, KeyEvent};

/// One stored value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredValue {
    /// The row's key (pages are ordered by it).
    pub id: String,
    /// The stored value.
    pub value: String,
    /// The context the value was sealed with.
    pub context: Vec<u8>,
}

/// Why a store could not be read or written.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[error("the store {store} failed: {reason}")]
pub struct StoreError {
    pub store: String,
    pub reason: String,
}

/// A column of sealed values.
#[async_trait::async_trait]
pub trait CiphertextStore: Send + Sync {
    /// The store's name in reports (`table.column`).
    fn name(&self) -> &str;

    /// Up to `limit` values with an id after `after`, in id order.
    async fn page(&self, after: Option<&str>, limit: usize)
    -> Result<Vec<StoredValue>, StoreError>;

    /// Replace the value of `id` with `next` if it still is `expected`.
    /// `Ok(false)`: it changed (or the row is gone); nothing was written.
    async fn replace(&self, id: &str, expected: &str, next: &str) -> Result<bool, StoreError>;
}

/// What knows the formats of stored values.
pub trait Rewrapper: Send + Sync {
    /// The key id `value` is under, if it is a value this rewrapper reads.
    fn key_id(&self, value: &str) -> Option<String>;

    /// Whether `value` is under the encrypting version.
    fn is_current(&self, value: &str) -> bool;

    /// `value` opened and sealed again under the encrypting version.
    fn rewrap(&self, value: &str, context: &[u8]) -> Result<String, KeyringError>;
}

/// The outcome of one pass.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PassReport {
    pub store: String,
    pub scanned: u64,
    pub rewrapped: u64,
    pub conflicts: u64,
    pub failed: u64,
    /// The values not under the encrypting version after the pass, by the
    /// key id they are under (`unknown` for a value no format reads).
    pub remaining: BTreeMap<String, u64>,
}

impl PassReport {
    /// How many values are not under the encrypting version.
    pub fn remaining_total(&self) -> u64 {
        self.remaining.values().sum()
    }

    /// How many values remain under `kid`.
    pub fn remaining_under(&self, kid: &str) -> u64 {
        self.remaining.get(kid).copied().unwrap_or(0)
    }
}

/// The most values of one pass reported one by one; the rest are counted.
const MAX_VALUE_EVENTS: u64 = 20;

/// One pass over `store`. A store error ends the pass with the error: what
/// was rewritten stays rewritten, and the next pass carries on.
pub async fn run_pass(
    store: &dyn CiphertextStore,
    rewrapper: &dyn Rewrapper,
    page_size: usize,
    sink: &dyn KeyAuditSink,
) -> Result<PassReport, StoreError> {
    let mut report = PassReport {
        store: store.name().to_owned(),
        ..PassReport::default()
    };
    let page_size = page_size.max(1);
    let mut after: Option<String> = None;
    loop {
        let page = store.page(after.as_deref(), page_size).await?;
        let Some(last) = page.last() else { break };
        after = Some(last.id.clone());
        let full = page.len() == page_size;
        for item in page {
            report.scanned += 1;
            if rewrapper.is_current(&item.value) {
                continue;
            }
            let kid = rewrapper
                .key_id(&item.value)
                .unwrap_or_else(|| "unknown".into());
            let next = match rewrapper.rewrap(&item.value, &item.context) {
                Ok(next) => next,
                Err(e) => {
                    report.failed += 1;
                    *report.remaining.entry(kid).or_default() += 1;
                    if report.failed <= MAX_VALUE_EVENTS {
                        sink.record(&KeyEvent::ReencryptionValueFailed {
                            store: report.store.clone(),
                            id: item.id.clone(),
                            reason: e.to_string(),
                        });
                    }
                    continue;
                }
            };
            if store.replace(&item.id, &item.value, &next).await? {
                report.rewrapped += 1;
            } else {
                report.conflicts += 1;
                *report.remaining.entry(kid).or_default() += 1;
            }
        }
        if !full {
            break;
        }
    }
    sink.record(&KeyEvent::ReencryptionPass {
        store: report.store.clone(),
        scanned: report.scanned,
        rewrapped: report.rewrapped,
        conflicts: report.conflicts,
        failed: report.failed,
        remaining: report.remaining_total(),
    });
    Ok(report)
}

/// The values of `store` not under the encrypting version, by key id,
/// without changing anything (what a retirement checks).
pub async fn count_remaining(
    store: &dyn CiphertextStore,
    rewrapper: &dyn Rewrapper,
    page_size: usize,
) -> Result<BTreeMap<String, u64>, StoreError> {
    let mut remaining = BTreeMap::new();
    let page_size = page_size.max(1);
    let mut after: Option<String> = None;
    loop {
        let page = store.page(after.as_deref(), page_size).await?;
        let Some(last) = page.last() else { break };
        after = Some(last.id.clone());
        let full = page.len() == page_size;
        for item in page {
            if !rewrapper.is_current(&item.value) {
                let kid = rewrapper
                    .key_id(&item.value)
                    .unwrap_or_else(|| "unknown".into());
                *remaining.entry(kid).or_default() += 1;
            }
        }
        if !full {
            break;
        }
    }
    Ok(remaining)
}
