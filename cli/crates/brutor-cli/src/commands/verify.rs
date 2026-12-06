// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Offline verification of an evidence bundle (`brutor evidence verify
//! FILE --offline`): the Core Gateway's verifier library (`brutor-verify`),
//! linked in, against keys the auditor pins, with no network. Every check is
//! the library's; this module reads the inputs and shapes its report into
//! the CLI's document.

use brutor_verify::{BundleOptions, Report, Severity, TrustedKeys};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::{CliCode, CliError};
use crate::output::table::{Table, cell};

/// What the auditor pins and expects.
#[derive(Debug, Clone, Default)]
pub struct Pins {
    /// Keys documents (`brutor evidence keys -o`, or the deployment's
    /// `/.well-known/brutor-evidence-keys.json`), as read.
    pub key_files: Vec<(String, Value)>,
    /// Keys in hex.
    pub keys: Vec<String>,
    /// The digest the producer sealed.
    pub expected_digest: Option<String>,
    /// Witness keys (hex) whose `scitt` receipts to check.
    pub witness_keys: Vec<String>,
    /// TSA certificate pins (SHA-256 hex of the DER, or PEM text).
    pub tsa_pins: Vec<String>,
}

/// One check that ran.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct VerifyCheck {
    /// Its name.
    pub name: String,
    /// `ok`, `failed` or `skipped`: only that the named check held for these inputs.
    pub outcome: String,
    /// What it established, one line.
    pub detail: String,
}

/// One finding, with its stable code.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct VerifyFinding {
    /// Stable across releases.
    pub code: String,
    /// `error`, `warning` or `info`; any `error` fails the verification.
    pub severity: String,
    /// Prose.
    pub detail: String,
    /// The record it is about, when it is about one.
    pub record_id: Option<String>,
}

/// An evidence bundle's verification.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct EvidenceVerification {
    /// `offline` (this CLI's linked verifier, pinned keys, no network) or
    /// `server` (the server's verifier).
    pub mode: String,
    /// The file verified.
    pub file: String,
    /// No `error` finding.
    pub ok: bool,
    /// The digest computed over the bundle.
    pub bundle_digest: Option<String>,
    /// Whether the computed digest equals the expected one (`null`: none expected).
    pub digest_matches: Option<bool>,
    /// How many keys were pinned (offline).
    pub pinned_keys: usize,
    /// The checks that ran (offline).
    pub checks: Vec<VerifyCheck>,
    /// The findings.
    pub findings: Vec<VerifyFinding>,
    /// Facts about the bundle (ids, sizes, roots, kids): trust them only when `ok`.
    pub facts: Map<String, Value>,
}

impl crate::output::kinds::Kind for EvidenceVerification {
    const KIND: &'static str = "EvidenceVerification";
    fn table(doc: &Value, t: &mut Table) {
        t.field("file", cell(&doc["file"]));
        t.field("mode", cell(&doc["mode"]));
        t.field(
            "result",
            if doc["ok"] == Value::Bool(true) {
                "verified: no error finding"
            } else {
                "NOT VERIFIED"
            },
        );
        t.field("bundle digest", cell(&doc["bundle_digest"]));
        for c in doc["checks"].as_array().into_iter().flatten() {
            t.line(format!(
                "  [{}] {}: {}",
                cell(&c["outcome"]),
                cell(&c["name"]),
                cell(&c["detail"])
            ));
        }
        for f in doc["findings"].as_array().into_iter().flatten() {
            t.line(format!(
                "  {} {}: {}",
                cell(&f["severity"]),
                cell(&f["code"]),
                cell(&f["detail"])
            ));
        }
    }
}

/// The pinned key set, refusing a keys document or key that is not one.
pub fn trusted_keys(pins: &Pins) -> Result<TrustedKeys, CliError> {
    let mut keys = TrustedKeys::unpinned();
    for (path, doc) in &pins.key_files {
        let mut one = TrustedKeys::unpinned();
        match doc {
            Value::Object(_) => one.add_well_known(doc),
            Value::Array(a) => {
                let hexes: Vec<String> = a
                    .iter()
                    .map(|v| v.as_str().map(str::to_owned))
                    .collect::<Option<_>>()
                    .unwrap_or_default();
                if hexes.len() != a.len() {
                    return Err(invalid_keys(path, "a key array holds a non-string"));
                }
                one.add_hex(&hexes)
            }
            _ => return Err(invalid_keys(path, "keys must be an object or an array")),
        }
        .map_err(|e| invalid_keys(path, &e.0))?;
        if one.kids().is_empty() {
            return Err(invalid_keys(path, "it lists no key"));
        }
        keys.extend(one);
    }
    if !pins.keys.is_empty() {
        let mut one = TrustedKeys::unpinned();
        one.add_hex(&pins.keys)
            .map_err(|e| CliError::usage(format!("--key: {}", e.0)))?;
        keys.extend(one);
    }
    Ok(keys)
}

fn invalid_keys(path: &str, why: &str) -> CliError {
    CliError::new(
        CliCode::InvalidFile,
        format!("{path} is not a keys document: {why}"),
    )
    .with_detail("path", path)
    .with_hint("`brutor evidence keys -o FILE` writes one")
}

/// Verify `file` (as read) offline under `pins`.
pub fn offline(file: &str, value: &Value, pins: &Pins) -> Result<EvidenceVerification, CliError> {
    let keys = trusted_keys(pins)?;
    if !keys.is_pinned() {
        return Err(CliError::usage(
            "--offline verifies against keys you pin: pass --keys FILE or --key HEX",
        )
        .with_hint(
            "`brutor evidence keys -o keys.json` exports them; without pins a signature only proves itself",
        ));
    }
    let pinned = keys.kids().len();
    let (bundle, wrapped_digest) = brutor_verify::unwrap_bundle(value);
    if bundle.get("manifest").is_none() {
        return Err(CliError::new(
            CliCode::InvalidFile,
            format!("{file} is not an evidence bundle (ai.brutor/evidence-bundle/v1): it has no manifest"),
        )
        .with_detail("path", file));
    }
    let expected = pins
        .expected_digest
        .as_deref()
        .map(|d| d.trim().to_ascii_lowercase());
    let opts = BundleOptions {
        keys,
        expected_digest: expected.clone().or(wrapped_digest),
        witness_keys: pins.witness_keys.clone(),
        tsa_pins: pins.tsa_pins.clone(),
    };
    let report = brutor_verify::verify_bundle(bundle, &opts);
    if report.exit_code == 2 {
        return Err(CliError::new(
            CliCode::InvalidFile,
            format!("{file} cannot be read as an evidence bundle"),
        )
        .with_detail("path", file)
        .with_detail("findings", findings_value(&report)));
    }
    Ok(shape(file, &report, opts.expected_digest.is_some(), pinned))
}

fn findings_value(report: &Report) -> Value {
    Value::Array(
        report
            .findings
            .iter()
            .map(|f| Value::String(format!("{}: {}", f.code, f.detail)))
            .collect(),
    )
}

fn severity(s: Severity) -> &'static str {
    s.as_str()
}

fn shape(file: &str, r: &Report, expected: bool, pinned: usize) -> EvidenceVerification {
    let digest = r
        .facts
        .get("bundle_digest")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mismatch = r
        .findings
        .iter()
        .any(|f| f.code == "bundle_digest_mismatch");
    EvidenceVerification {
        mode: "offline".into(),
        file: file.to_owned(),
        ok: r.ok,
        bundle_digest: digest,
        digest_matches: expected.then_some(!mismatch),
        pinned_keys: pinned,
        checks: r
            .checks
            .iter()
            .map(|c| VerifyCheck {
                name: c.name.to_owned(),
                outcome: c.outcome.as_str().to_owned(),
                detail: c.detail.clone(),
            })
            .collect(),
        findings: r
            .findings
            .iter()
            .map(|f| VerifyFinding {
                code: f.code.clone(),
                severity: severity(f.severity).to_owned(),
                detail: f.detail.clone(),
                record_id: f.record_id.clone(),
            })
            .collect(),
        facts: r.facts.clone(),
    }
}
