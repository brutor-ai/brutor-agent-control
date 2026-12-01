// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The cloud providers' published IP ranges, read from the operator's
//! directory (`BRUTOR_CLOUD_IP_RANGES_DIR`), and the lookup that puts an
//! address inside one of them in class `cloud` with its provider's label.
//!
//! The directory holds up to three files, each in its provider's own
//! published format, and `PROVENANCE.json`, which names each file with where
//! it came from, when it was fetched and its SHA-256:
//!
//! | File | Format | Label |
//! |---|---|---|
//! | `aws-ip-ranges.json` | AWS `ip-ranges.json` | `aws:<region>` (`GLOBAL` is `aws:global`) |
//! | `google-cloud.json` | Google Cloud `cloud.json` | `gcp:<scope>` |
//! | `azure-service-tags.json` | Azure Service Tags (`AzureCloud` and `AzureCloud.<region>` only) | `azure:<region>` (no region is `azure:global`) |
//!
//! A file is read only when `PROVENANCE.json` lists it under its provider's
//! name with the SHA-256 of its bytes. A file that is missing, larger than
//! 64 MiB, of another hash or that does not parse is skipped, with its
//! reason in the status; the other providers still load. Nothing here ever
//! fails a request or an audit write: an address no range holds is `other`.
//!
//! Lookup: per address family, the ranges flattened into sorted,
//! non-overlapping segments, each carrying the label of the longest prefix
//! that covers it (equal prefixes: provider order `aws`, `gcp`, `azure`,
//! then the order in the file); one binary search per address. Labels are
//! interned.
//!
//! The fetch subcommand (`fetch.rs`) writes this layout and validates what
//! it downloads with the same parser, so a file it installs is a file the
//! gateway loads.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use brutor_time::{SignedDuration, UtcDateTime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::services::trusted_proxies::canonical;

/// The largest range file, and the largest `PROVENANCE.json`, read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The provenance file's name in the directory.
pub const PROVENANCE_FILE: &str = "PROVENANCE.json";

/// A provider's file is stale once it was fetched longer ago than this:
/// the status says so, and an identity policy rule that needs the ranges
/// (refused network classes naming `cloud` or `other`) fails closed.
pub const STALE_AFTER_DAYS: i64 = 30;

/// A loaded file older than this raises the range-age alert at `medium`.
pub const WARNING_AFTER_DAYS: i64 = 14;

/// A loaded file older than this raises it to `critical`: the rule above
/// fails closed in at most five days.
pub const CRITICAL_AFTER_DAYS: i64 = 25;

/// How far a fetch time may be ahead of the clock. Further ahead, the file
/// is stale: a wrong clock or a hand-written time never keeps old ranges
/// counting as fresh.
pub const FUTURE_SLACK_SECS: i64 = 24 * 3600;

/// How old a provider's file is, as the alerts and the rule read it. Each
/// threshold is "older than": a file exactly 14 days old is still fresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgeLevel {
    Fresh,
    /// Older than [`WARNING_AFTER_DAYS`].
    Warning,
    /// Older than [`CRITICAL_AFTER_DAYS`].
    Critical,
    /// Older than [`STALE_AFTER_DAYS`], or fetched more than
    /// [`FUTURE_SLACK_SECS`] ahead of the clock.
    Stale,
}

impl AgeLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            AgeLevel::Fresh => "fresh",
            AgeLevel::Warning => "warning",
            AgeLevel::Critical => "critical",
            AgeLevel::Stale => "stale",
        }
    }

    /// Whether ranges of this age can tell `cloud` from `other`.
    pub const fn usable(self) -> bool {
        !matches!(self, AgeLevel::Stale)
    }

    /// The range-age alert's severity at this age; `None`: no alert.
    pub const fn alert_severity(self) -> Option<crate::services::system_alerts::Severity> {
        use crate::services::system_alerts::Severity;
        match self {
            AgeLevel::Fresh => None,
            AgeLevel::Warning => Some(Severity::Medium),
            AgeLevel::Critical | AgeLevel::Stale => Some(Severity::Critical),
        }
    }

    /// The `brutor_cloud_ip_ranges_age_level` gauge's value.
    pub const fn gauge(self) -> f64 {
        match self {
            AgeLevel::Fresh => 0.0,
            AgeLevel::Warning => 1.0,
            AgeLevel::Critical => 2.0,
            AgeLevel::Stale => 3.0,
        }
    }
}

/// The age level of a file fetched at `fetched_at`, judged at `now`.
pub fn age_level(fetched_at: UtcDateTime, now: UtcDateTime) -> AgeLevel {
    let age = now - fetched_at;
    if age < -SignedDuration::from_secs(FUTURE_SLACK_SECS)
        || age > brutor_time::days(STALE_AFTER_DAYS)
    {
        AgeLevel::Stale
    } else if age > brutor_time::days(CRITICAL_AFTER_DAYS) {
        AgeLevel::Critical
    } else if age > brutor_time::days(WARNING_AFTER_DAYS) {
        AgeLevel::Warning
    } else {
        AgeLevel::Fresh
    }
}

/// The longest label stored.
pub const LABEL_MAX: usize = 64;

/// A cloud provider whose published ranges are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Aws,
    Gcp,
    Azure,
}

impl Provider {
    /// Every provider, in the order equal prefixes are decided by.
    pub const ALL: [Provider; 3] = [Provider::Aws, Provider::Gcp, Provider::Azure];

    pub const fn as_str(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Gcp => "gcp",
            Provider::Azure => "azure",
        }
    }

    /// The provider's file in the directory.
    pub const fn file_name(self) -> &'static str {
        match self {
            Provider::Aws => "aws-ip-ranges.json",
            Provider::Gcp => "google-cloud.json",
            Provider::Azure => "azure-service-tags.json",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }

    const fn rank(self) -> u8 {
        match self {
            Provider::Aws => 0,
            Provider::Gcp => 1,
            Provider::Azure => 2,
        }
    }
}

/// One published prefix: the first and last address (IPv4 as its 32 bits),
/// the family, its prefix length and its label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefix {
    pub v6: bool,
    pub start: u128,
    pub end: u128,
    pub len: u8,
    pub label: String,
}

/// A provider's file, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFile {
    pub provider: Provider,
    /// The provider's own serial of the publication (AWS and Google
    /// `syncToken`, Azure `changeNumber`), when the file carries one: it only
    /// grows from one publication to the next.
    pub serial: Option<u64>,
    pub prefixes: Vec<Prefix>,
}

impl ParsedFile {
    /// The number of distinct prefixes (AWS lists one prefix once per
    /// service).
    pub fn distinct_prefixes(&self) -> usize {
        let mut seen: Vec<(bool, u128, u8)> = self
            .prefixes
            .iter()
            .map(|p| (p.v6, p.start, p.len))
            .collect();
        seen.sort_unstable();
        seen.dedup();
        seen.len()
    }
}

/// Why a file does not parse. The text names the member, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(what: impl Into<String>) -> ParseError {
    ParseError(what.into())
}

/// `a.b.c.d/n` or an IPv6 `addr/n`, host bits cleared.
pub fn parse_cidr(text: &str) -> Option<(bool, u128, u128, u8)> {
    let (addr, len) = text.trim().split_once('/')?;
    let len: u8 = len.parse().ok()?;
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            if len > 32 {
                return None;
            }
            let bits = u32::from(v4);
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            let start = bits & mask;
            Some((false, u128::from(start), u128::from(start | !mask), len))
        }
        IpAddr::V6(v6) => {
            if len > 128 {
                return None;
            }
            let bits = u128::from(v6);
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            let start = bits & mask;
            Some((true, start, start | !mask, len))
        }
    }
}

/// A provider's label: `<provider>:<name>`, the name lowercased, every
/// character outside `[a-z0-9._-]` replaced by `-`, cut to 64 characters.
pub fn label(provider: Provider, name: &str) -> String {
    let name: String = name
        .chars()
        .flat_map(char::to_lowercase)
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = if name.is_empty() { "global" } else { &name };
    let mut out = format!("{}:{name}", provider.as_str());
    out.truncate(LABEL_MAX);
    out
}

fn serial(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn prefix(
    provider: Provider,
    cidr: Option<&Value>,
    name: &str,
    what: &str,
) -> Result<Prefix, ParseError> {
    let text = cidr
        .and_then(Value::as_str)
        .ok_or_else(|| err(format!("{what}: a prefix is not a string")))?;
    let (v6, start, end, len) =
        parse_cidr(text).ok_or_else(|| err(format!("{what}: a prefix is not a CIDR")))?;
    Ok(Prefix {
        v6,
        start,
        end,
        len,
        label: label(provider, name),
    })
}

fn parse_aws(doc: &Value) -> Result<ParsedFile, ParseError> {
    let mut prefixes = Vec::new();
    for (member, cidr_key) in [("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")] {
        let entries = match doc.get(member) {
            Some(Value::Array(entries)) => entries,
            None if member == "ipv6_prefixes" => continue,
            _ => return Err(err(format!("{member} is not an array"))),
        };
        for entry in entries {
            let region = entry
                .get("region")
                .and_then(Value::as_str)
                .ok_or_else(|| err(format!("{member}: an entry has no region")))?;
            let region = if region.eq_ignore_ascii_case("GLOBAL") {
                "global"
            } else {
                region
            };
            prefixes.push(prefix(Provider::Aws, entry.get(cidr_key), region, member)?);
        }
    }
    Ok(ParsedFile {
        provider: Provider::Aws,
        serial: serial(doc.get("syncToken")),
        prefixes,
    })
}

fn parse_gcp(doc: &Value) -> Result<ParsedFile, ParseError> {
    let entries = doc
        .get("prefixes")
        .and_then(Value::as_array)
        .ok_or_else(|| err("prefixes is not an array"))?;
    let mut prefixes = Vec::new();
    for entry in entries {
        let scope = entry
            .get("scope")
            .and_then(Value::as_str)
            .ok_or_else(|| err("prefixes: an entry has no scope"))?;
        let cidr = entry.get("ipv4Prefix").or_else(|| entry.get("ipv6Prefix"));
        prefixes.push(prefix(Provider::Gcp, cidr, scope, "prefixes")?);
    }
    Ok(ParsedFile {
        provider: Provider::Gcp,
        serial: serial(doc.get("syncToken")),
        prefixes,
    })
}

fn parse_azure(doc: &Value) -> Result<ParsedFile, ParseError> {
    let values = doc
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| err("values is not an array"))?;
    let mut prefixes = Vec::new();
    for value in values {
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| err("values: an entry has no name"))?;
        // Only the AzureCloud tags: the whole public cloud (`AzureCloud`)
        // and its regions (`AzureCloud.<region>`). Service tags overlap them
        // and say nothing more about where a call came from.
        if name != "AzureCloud" && !name.starts_with("AzureCloud.") {
            continue;
        }
        let properties = value
            .get("properties")
            .ok_or_else(|| err("values: an AzureCloud entry has no properties"))?;
        let region = match properties.get("region") {
            None | Some(Value::Null) => "",
            Some(Value::String(region)) => region.as_str(),
            Some(_) => return Err(err("values: a region is not a string")),
        };
        let list = properties
            .get("addressPrefixes")
            .and_then(Value::as_array)
            .ok_or_else(|| err("values: addressPrefixes is not an array"))?;
        for cidr in list {
            prefixes.push(prefix(
                Provider::Azure,
                Some(cidr),
                region,
                "addressPrefixes",
            )?);
        }
    }
    Ok(ParsedFile {
        provider: Provider::Azure,
        serial: serial(doc.get("changeNumber")),
        prefixes,
    })
}

/// Parse `bytes` as `provider`'s published file.
pub fn parse(provider: Provider, bytes: &[u8]) -> Result<ParsedFile, ParseError> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| err("not JSON"))?;
    if !doc.is_object() {
        return Err(err("not a JSON object"));
    }
    match provider {
        Provider::Aws => parse_aws(&doc),
        Provider::Gcp => parse_gcp(&doc),
        Provider::Azure => parse_azure(&doc),
    }
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ── PROVENANCE.json ────────────────────────────────────────────────────────

/// One file's provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    pub provider: Provider,
    pub file: String,
    pub source_url: String,
    pub fetched_at: UtcDateTime,
    pub sha256: String,
    /// The provider's publication serial when the file carries one (written
    /// by the fetch subcommand; an operator's own file may omit it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    /// The publication time the file states (AWS `syncToken` and
    /// `createDate`, Google `creationTime`), written by the fetch subcommand:
    /// a later fetch refuses an older publication against it even when the
    /// installed file itself is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<UtcDateTime>,
    /// The file's distinct prefixes, written by the fetch subcommand: a later
    /// fetch refuses a file with fewer than half of them (truncated or wrong)
    /// against it even when the installed file itself is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefixes: Option<usize>,
}

/// `PROVENANCE.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Provenance {
    pub files: Vec<ProvenanceEntry>,
}

impl Provenance {
    /// Parse it: one entry per provider at most, every SHA-256 64 lowercase
    /// hex digits.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let provenance: Provenance =
            serde_json::from_slice(bytes).map_err(|_| "provenance_unparsable")?;
        let mut providers: Vec<Provider> = provenance.files.iter().map(|e| e.provider).collect();
        providers.sort_unstable();
        let count = providers.len();
        providers.dedup();
        if providers.len() != count {
            return Err("provenance_invalid");
        }
        if provenance.files.iter().any(|e| {
            e.sha256.len() != 64
                || !e
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err("provenance_invalid");
        }
        Ok(provenance)
    }

    pub fn entry(&self, provider: Provider) -> Option<&ProvenanceEntry> {
        self.files.iter().find(|e| e.provider == provider)
    }
}

/// Read at most [`MAX_FILE_BYTES`] of `path`. `Err("missing")` when it does
/// not exist or cannot be read, `Err("too_large")` beyond the cap.
pub fn read_capped(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = fs::File::open(path).map_err(|_| "missing")?;
    if file.metadata().map(|m| m.len()).unwrap_or(0) > MAX_FILE_BYTES {
        return Err("too_large");
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "missing")?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("too_large");
    }
    Ok(bytes)
}

// ── the lookup table ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Segment {
    start: u128,
    end: u128,
    label: u32,
}

/// The loaded ranges: sorted, non-overlapping segments per family.
#[derive(Debug, Default)]
pub struct Table {
    v4: Vec<Segment>,
    v6: Vec<Segment>,
    labels: Vec<Arc<str>>,
}

/// A prefix to insert, with what decides between equal prefixes.
struct Candidate {
    start: u128,
    end: u128,
    len: u8,
    rank: (u8, usize),
    label: u32,
}

impl Table {
    /// No ranges: every lookup misses.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The table of `files` (each provider at most once).
    pub fn build(files: &[ParsedFile]) -> Self {
        let mut labels: Vec<Arc<str>> = Vec::new();
        let mut interned: HashMap<String, u32> = HashMap::new();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for file in files {
            for (order, p) in file.prefixes.iter().enumerate() {
                let label = *interned.entry(p.label.clone()).or_insert_with(|| {
                    labels.push(Arc::from(p.label.as_str()));
                    (labels.len() - 1) as u32
                });
                let candidate = Candidate {
                    start: p.start,
                    end: p.end,
                    len: p.len,
                    rank: (file.provider.rank(), order),
                    label,
                };
                if p.v6 {
                    v6.push(candidate)
                } else {
                    v4.push(candidate)
                }
            }
        }
        Self {
            v4: segments(v4),
            v6: segments(v6),
            labels,
        }
    }

    /// The label of the longest published prefix holding `ip`, if any.
    pub fn lookup(&self, ip: IpAddr) -> Option<&Arc<str>> {
        let (segments, x) = match canonical(ip) {
            IpAddr::V4(v4) => (&self.v4, u128::from(u32::from(v4))),
            IpAddr::V6(v6) => (&self.v6, u128::from(v6)),
        };
        let at = segments.partition_point(|s| s.start <= x);
        let segment = segments.get(at.checked_sub(1)?)?;
        (x <= segment.end).then(|| &self.labels[segment.label as usize])
    }

    /// Segments in the table (both families).
    pub fn segments(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

/// Flatten nested and disjoint prefixes (CIDR prefixes are never partially
/// overlapping) into non-overlapping segments, each labelled by the
/// innermost prefix that covers it. Equal prefixes: the lowest rank wins.
fn segments(mut candidates: Vec<Candidate>) -> Vec<Segment> {
    // Equal prefixes: keep the winner only.
    candidates.sort_by_key(|c| (c.start, c.len, c.rank));
    candidates.dedup_by(|later, kept| later.start == kept.start && later.len == kept.len);
    // Wider first at an equal start, so an enclosing prefix is opened before
    // the prefixes it holds.
    candidates.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    let mut out: Vec<Segment> = Vec::new();
    let mut emit = |start: u128, end: u128, label: u32| {
        if let Some(last) = out.last_mut()
            && last.label == label
            && last.end.checked_add(1) == Some(start)
        {
            last.end = end;
            return;
        }
        out.push(Segment { start, end, label });
    };
    // Open prefixes, innermost last, and the first address not emitted yet
    // (`None`: past the end of the address space).
    let mut open: Vec<(u128, u32)> = Vec::new();
    let mut cursor: Option<u128> = Some(0);
    let close_until = |open: &mut Vec<(u128, u32)>,
                       cursor: &mut Option<u128>,
                       emit: &mut dyn FnMut(u128, u128, u32),
                       before: Option<u128>| {
        while let Some(&(end, label)) = open.last() {
            if before.is_some_and(|b| end >= b) {
                break;
            }
            if let Some(from) = *cursor
                && from <= end
            {
                emit(from, end, label);
            }
            *cursor = end.checked_add(1);
            open.pop();
        }
    };
    for c in candidates {
        close_until(&mut open, &mut cursor, &mut emit, Some(c.start));
        if let (Some(&(_, label)), Some(from)) = (open.last(), cursor)
            && from < c.start
        {
            emit(from, c.start - 1, label);
        }
        cursor = Some(c.start);
        open.push((c.end, c.label));
    }
    close_until(&mut open, &mut cursor, &mut emit, None);
    out
}

// ── loading a directory ────────────────────────────────────────────────────

/// What happened to one provider's file in a load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderStatus {
    pub provider: Provider,
    pub fetched_at: Option<UtcDateTime>,
    pub sha256: Option<String>,
    /// Distinct prefixes read (0 when not loaded).
    pub prefixes: usize,
    pub loaded: bool,
    /// Why it was not loaded: `file_name_invalid`, `missing`, `too_large`,
    /// `sha256_mismatch`, `unparsable`.
    pub error: Option<&'static str>,
    /// Fetched longer ago than 30 days, or more than a day ahead of the
    /// clock ([`age_level`]).
    pub stale: bool,
    /// The loaded file's age level ([`age_level`]); `None` when no file is
    /// loaded. `stale` is `level == Some(Stale)`.
    pub level: Option<AgeLevel>,
}

impl ProviderStatus {
    /// Judge the loaded file's age at `now`: its level, and `stale` from
    /// it. A file that did not load has neither.
    pub fn judge_age(&mut self, now: UtcDateTime) {
        self.level = match (self.loaded, self.fetched_at) {
            (true, Some(at)) => Some(age_level(at, now)),
            _ => None,
        };
        self.stale = self.level == Some(AgeLevel::Stale);
    }
}

/// The ranges' part of the classification status.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RangesStatus {
    /// `BRUTOR_CLOUD_IP_RANGES_DIR` is set.
    pub configured: bool,
    /// One per provider `PROVENANCE.json` lists, in provider order.
    pub providers: Vec<ProviderStatus>,
    /// A loaded provider's file is stale.
    pub stale: bool,
    /// Why nothing could be read: `provenance_missing`, `too_large`,
    /// `provenance_unparsable`, `provenance_invalid`.
    pub error: Option<&'static str>,
}

impl RangesStatus {
    /// The JSON the status route answers with. Paths are never in it.
    pub fn to_json(&self) -> Value {
        json!({
            "configured": self.configured,
            "providers": self.providers.iter().map(|p| json!({
                "provider": p.provider.as_str(),
                "fetched_at": p.fetched_at.map(|t| t.to_rfc3339_opts(brutor_time::SecondsFormat::Secs, true)),
                "sha256": p.sha256,
                "prefixes": p.prefixes,
                "loaded": p.loaded,
                "error": p.error,
                "stale": p.stale,
                "level": p.level.map(AgeLevel::as_str),
            })).collect::<Vec<_>>(),
            "stale": self.stale,
            "error": self.error,
        })
    }
}

/// Load the directory: the table of every provider that loaded, and what
/// happened to each. Logs one error per file that did not load.
pub fn load(dir: &Path, now: UtcDateTime) -> (Table, RangesStatus) {
    let mut status = RangesStatus {
        configured: true,
        ..RangesStatus::default()
    };
    let provenance = match read_capped(&dir.join(PROVENANCE_FILE)) {
        Err(reason) => {
            let reason = if reason == "missing" {
                "provenance_missing"
            } else {
                reason
            };
            tracing::error!(
                reason,
                "cloud IP ranges: {PROVENANCE_FILE} cannot be read; no cloud class"
            );
            status.error = Some(reason);
            return (Table::empty(), status);
        }
        Ok(bytes) => match Provenance::parse(&bytes) {
            Ok(p) => p,
            Err(reason) => {
                tracing::error!(
                    reason,
                    "cloud IP ranges: {PROVENANCE_FILE} is refused; no cloud class"
                );
                status.error = Some(reason);
                return (Table::empty(), status);
            }
        },
    };
    let mut parsed = Vec::new();
    for provider in Provider::ALL {
        let Some(entry) = provenance.entry(provider) else {
            continue;
        };
        let mut row = ProviderStatus {
            provider,
            fetched_at: Some(entry.fetched_at),
            sha256: Some(entry.sha256.clone()),
            prefixes: 0,
            loaded: false,
            error: None,
            stale: false,
            level: None,
        };
        match load_one(dir, provider, entry) {
            Ok(file) => {
                row.prefixes = file.distinct_prefixes();
                row.loaded = true;
                row.judge_age(now);
                parsed.push(file);
            }
            Err(reason) => {
                tracing::error!(
                    provider = provider.as_str(),
                    reason,
                    "cloud IP ranges: a provider's file is skipped"
                );
                row.error = Some(reason);
            }
        }
        status.providers.push(row);
    }
    status.stale = status.providers.iter().any(|p| p.stale);
    (Table::build(&parsed), status)
}

fn load_one(
    dir: &Path,
    provider: Provider,
    entry: &ProvenanceEntry,
) -> Result<ParsedFile, &'static str> {
    // The file is the provider's own name: never a path, so a provenance
    // file can point at nothing outside the directory.
    if entry.file != provider.file_name() {
        return Err("file_name_invalid");
    }
    let bytes = read_capped(&dir.join(provider.file_name()))?;
    if sha256_hex(&bytes) != entry.sha256 {
        return Err("sha256_mismatch");
    }
    parse(provider, &bytes).map_err(|_| "unparsable")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(provider: Provider, entries: &[(&str, &str)]) -> ParsedFile {
        ParsedFile {
            provider,
            serial: None,
            prefixes: entries
                .iter()
                .map(|(cidr, name)| {
                    let (v6, start, end, len) = parse_cidr(cidr).unwrap();
                    Prefix {
                        v6,
                        start,
                        end,
                        len,
                        label: label(provider, name),
                    }
                })
                .collect(),
        }
    }

    fn at(table: &Table, ip: &str) -> Option<String> {
        table.lookup(ip.parse().unwrap()).map(|l| l.to_string())
    }

    #[test]
    fn the_longest_prefix_wins_across_providers() {
        let table = Table::build(&[
            file(Provider::Aws, &[("10.0.0.0/8", "a"), ("10.1.0.0/16", "b")]),
            file(
                Provider::Gcp,
                &[("10.1.2.0/24", "c"), ("10.1.2.128/25", "d")],
            ),
        ]);
        assert_eq!(at(&table, "10.0.0.1").as_deref(), Some("aws:a"));
        assert_eq!(at(&table, "10.1.0.1").as_deref(), Some("aws:b"));
        assert_eq!(at(&table, "10.1.2.1").as_deref(), Some("gcp:c"));
        assert_eq!(at(&table, "10.1.2.200").as_deref(), Some("gcp:d"));
        assert_eq!(at(&table, "10.1.3.0").as_deref(), Some("aws:b"));
        assert_eq!(at(&table, "10.255.255.255").as_deref(), Some("aws:a"));
        assert_eq!(at(&table, "11.0.0.0"), None);
        assert_eq!(at(&table, "9.255.255.255"), None);
    }

    #[test]
    fn equal_prefixes_go_by_provider_then_file_order() {
        let table = Table::build(&[
            file(Provider::Azure, &[("192.0.2.0/24", "z")]),
            file(Provider::Gcp, &[("192.0.2.0/24", "g")]),
            file(
                Provider::Aws,
                &[("192.0.2.0/24", "first"), ("192.0.2.0/24", "second")],
            ),
        ]);
        assert_eq!(at(&table, "192.0.2.9").as_deref(), Some("aws:first"));
    }

    #[test]
    fn the_whole_address_space_and_its_edges() {
        let table = Table::build(&[file(
            Provider::Aws,
            &[
                ("0.0.0.0/0", "all"),
                ("255.255.255.255/32", "top"),
                ("::/0", "six"),
                ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "end"),
            ],
        )]);
        assert_eq!(at(&table, "0.0.0.0").as_deref(), Some("aws:all"));
        assert_eq!(at(&table, "255.255.255.254").as_deref(), Some("aws:all"));
        assert_eq!(at(&table, "255.255.255.255").as_deref(), Some("aws:top"));
        assert_eq!(at(&table, "2001:db8::1").as_deref(), Some("aws:six"));
        assert_eq!(
            at(&table, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").as_deref(),
            Some("aws:end")
        );
        // An IPv4-mapped address is the IPv4 address.
        assert_eq!(
            at(&table, "::ffff:255.255.255.255").as_deref(),
            Some("aws:top")
        );
    }

    #[test]
    fn segments_match_a_brute_force_longest_prefix_match() {
        // Random nested and disjoint prefixes over a small IPv4 window,
        // checked address by address against the definition.
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let mut entries = Vec::new();
            for i in 0..12 {
                let len = 22 + (next() % 11) as u8;
                let addr = 0x0a00_0000u32 | ((next() as u32) & 0x0000_0fff);
                let cidr = format!("{}/{len}", std::net::Ipv4Addr::from(addr));
                entries.push((cidr, format!("l{i}")));
            }
            let provider_of = |i: usize| Provider::ALL[i % 3];
            let mut files: Vec<ParsedFile> = Provider::ALL
                .iter()
                .map(|p| ParsedFile {
                    provider: *p,
                    serial: None,
                    prefixes: vec![],
                })
                .collect();
            for (i, (cidr, name)) in entries.iter().enumerate() {
                let p = provider_of(i);
                let (v6, start, end, len) = parse_cidr(cidr).unwrap();
                files[p.rank() as usize].prefixes.push(Prefix {
                    v6,
                    start,
                    end,
                    len,
                    label: label(p, name),
                });
            }
            let table = Table::build(&files);
            for x in 0x0a00_0000u32..0x0a00_1000 {
                let want = files
                    .iter()
                    .flat_map(|f| {
                        f.prefixes
                            .iter()
                            .enumerate()
                            .map(move |(o, p)| (f.provider.rank(), o, p))
                    })
                    .filter(|(_, _, p)| (p.start..=p.end).contains(&u128::from(x)))
                    .min_by(|a, b| {
                        (std::cmp::Reverse(a.2.len), a.0, a.1).cmp(&(
                            std::cmp::Reverse(b.2.len),
                            b.0,
                            b.1,
                        ))
                    })
                    .map(|(_, _, p)| p.label.clone());
                let got = table.lookup(IpAddr::V4(x.into())).map(|l| l.to_string());
                assert_eq!(got, want, "{}", std::net::Ipv4Addr::from(x));
            }
        }
    }

    #[test]
    fn labels_are_tamed_and_cut() {
        assert_eq!(label(Provider::Aws, "GLOBAL"), "aws:global");
        assert_eq!(label(Provider::Azure, ""), "azure:global");
        assert_eq!(label(Provider::Gcp, "Europe West<1>"), "gcp:europe-west-1-");
        assert_eq!(label(Provider::Azure, &"x".repeat(100)).len(), LABEL_MAX);
    }

    #[test]
    fn cidrs_parse_strictly() {
        assert_eq!(parse_cidr("10.1.2.7/24").map(|c| c.1), Some(0x0a01_0200));
        assert!(parse_cidr("10.1.2.0").is_none());
        assert!(parse_cidr("10.1.2.0/33").is_none());
        assert!(parse_cidr("2001:db8::/129").is_none());
        assert!(parse_cidr("office/24").is_none());
    }

    #[test]
    fn a_provenance_naming_a_provider_twice_is_refused() {
        let entry = json!({"provider": "aws", "file": "aws-ip-ranges.json", "source_url": "x", "fetched_at": "2026-11-01T00:00:00Z", "sha256": "0".repeat(64)});
        let doc = json!({"files": [entry, entry]});
        assert_eq!(
            Provenance::parse(doc.to_string().as_bytes()),
            Err("provenance_invalid")
        );
        let upper = json!({"files": [{"provider": "aws", "file": "aws-ip-ranges.json", "source_url": "x", "fetched_at": "2026-11-01T00:00:00Z", "sha256": "A".repeat(64)}]});
        assert_eq!(
            Provenance::parse(upper.to_string().as_bytes()),
            Err("provenance_invalid")
        );
    }

    #[test]
    fn azure_reads_only_the_azurecloud_tags() {
        let doc = json!({"changeNumber": 7, "values": [
            {"name": "AzureCloud", "properties": {"region": "", "addressPrefixes": ["203.0.113.0/24"]}},
            {"name": "AzureCloud.westeurope", "properties": {"region": "westeurope", "addressPrefixes": ["203.0.113.64/26"]}},
            {"name": "Storage.westeurope", "properties": {"region": "westeurope", "addressPrefixes": ["192.0.2.0/24"]}}
        ]});
        let parsed = parse(Provider::Azure, doc.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.serial, Some(7));
        let labels: Vec<&str> = parsed.prefixes.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, ["azure:global", "azure:westeurope"]);
    }
}
