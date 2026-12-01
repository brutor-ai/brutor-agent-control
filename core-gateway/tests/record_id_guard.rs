// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Class guard: a delegate's clear record ids and raw basis text never
//! leave the two places that may hold them.
//!
//! The audit chain seals a record id only as a keyed hash and keeps the
//! clear value in one erasable column. That promise breaks the moment any
//! other code computes its own hash, reads the clear column, serialises the
//! in-memory clear form, or logs it. Four rules, each proven against the
//! shape it forbids:
//!
//! 1. Only `services/record_id.rs` computes a MAC over a record id or the
//!    raw text: no HMAC use naming a record, the raw text or the key
//!    elsewhere, nothing else names the two MAC domains or derives the
//!    keyring's `record-id` key.
//! 2. Only `services/outcome_basis.rs` and `routes/a2a.rs` read or write
//!    `outcome_basis_clear` (the row field's declaration, the writer's
//!    INSERT, the chain's exclusion entry and the two `None` row literals
//!    aside), and no SQL string outside the writer's INSERT names it: the
//!    segments, run history, run events and the drift sweeper cannot read it.
//! 3. `NormalForm` (and the clear record inside it) implements neither
//!    `Serialize` nor a `Debug` that prints its fields.
//! 4. No `tracing` macro in `outcome_basis.rs` or `record_id.rs`, and none in
//!    the basis section of `routes/a2a.rs` formats a record, the raw text or
//!    the parsed basis.
//! 5. The test seam that replaces a state's record-id keys (`keys_for_test`,
//!    what the integration suite drives the fail-closed path with) is
//!    compiled only into a test build: it and the field that reads it are
//!    declared under `#[cfg(any(test, feature = "db-tests"))]` in
//!    `record_id.rs`, no other source file names it, and no release build
//!    turns `db-tests` on (not a default feature, not a feature the
//!    Enterprise crate takes the gateway with, not in a Dockerfile).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const RECORD_ID: &str = "src/services/record_id.rs";
const OUTCOME_BASIS: &str = "src/services/outcome_basis.rs";
const A2A: &str = "src/routes/a2a.rs";

/// Where `outcome_basis_clear` may be named besides the two owners, and why.
const CLEAR_NAMED: &[(&str, &str)] = &[
    ("src/models/db.rs", "the row field's declaration"),
    (
        "src/services/background_writer.rs",
        "the proxy_logs INSERT that writes it",
    ),
    (
        "src/services/audit_chain.rs",
        "its entry in the chain's exclusion list",
    ),
    (
        "src/services/proxy_logger.rs",
        "a row literal that sets it to None",
    ),
    (
        "src/services/compliance.rs",
        "a row literal that sets it to None",
    ),
];
/// The one file whose SQL may name the clear column.
const CLEAR_SQL_WRITER: &str = "src/services/background_writer.rs";

/// The gate of every item of the test seam.
const TEST_GATE: &str = "#[cfg(any(test, feature = \"db-tests\"))]";
/// What names the test seam outside its own module.
const SEAM_NAMES: &[&str] = &["keys_for_test"];
/// The release builds: the files that build a gateway binary.
const RELEASE_BUILDS: &[&str] = &[
    "Cargo.toml",
    "Dockerfile",
    "enterprise/Cargo.toml",
    "enterprise/Dockerfile",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Production text: before the first `#[cfg(test)]`, comment lines dropped.
fn production(src: &str) -> String {
    src.split("#[cfg(test)]")
        .next()
        .unwrap_or("")
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text with every string literal's contents removed.
fn without_strings(line: &str) -> String {
    let mut out = String::new();
    let mut in_str = false;
    let mut escaped = false;
    for c in line.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
                out.push('"');
            }
        } else {
            if c == '"' {
                in_str = true;
            }
            out.push(c);
        }
    }
    out
}

fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        let edge = |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        edge(before) && edge(after)
    })
}

/// The basis section of the outbound route: from `judge_delegate_outcome`
/// to the end of `set_outcome_headers`.
fn basis_section(src: &str) -> &str {
    let start = src
        .find("pub(crate) async fn judge_delegate_outcome")
        .unwrap_or(src.len());
    let end = src[start..]
        .find("pub(crate) fn set_outcome_headers")
        .map_or(src.len(), |i| start + i);
    &src[start..end]
}

const TRACING_MACROS: &[&str] = &[
    "tracing::trace!",
    "tracing::debug!",
    "tracing::info!",
    "tracing::warn!",
    "tracing::error!",
    "trace!(",
    "debug!(",
    "info!(",
    "warn!(",
    "error!(",
    "tracing::event!",
    "tracing::span!",
];

/// Identifiers that hold the clear basis (or a thing containing it).
const CLEAR_HOLDERS: &[&str] = &[
    "reported",
    "parsed",
    "judgement",
    "sealed",
    "basis",
    "clear",
    "raw",
    "normal",
    "records",
    "record",
    "n",
    "p",
    "j",
    "value",
    "payload",
    "token",
];

/// What an HMAC over a basis record id or raw text names.
const BASIS_HMAC_WORDS: &[&str] = &[
    "RecordIdKey",
    "record_id",
    "id_hmac",
    "raw_hmac",
    "outcome_basis",
    "basis",
    "RECORD_ID_HMAC",
    "RAW_HMAC",
];

fn violations(path: &str, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    if path.ends_with("_tests.rs") {
        return out;
    }
    let prod = production(src);
    for (i, line) in prod.lines().enumerate() {
        let at = || format!("{path}:{}: {}", i + 1, line.trim());
        // 1. One place computes the keyed hashes.
        if path != RECORD_ID {
            // An HMAC naming the basis's keyed hashes, its key or the basis.
            // (Other keyed references, such as a data scope's record
            // references, have their own purpose and module.)
            if (line.contains("Hmac<") || line.contains("Hmac::<") || line.contains("hmac::"))
                && BASIS_HMAC_WORDS.iter().any(|w| line.contains(w))
            {
                out.push(format!(
                    "an HMAC over a record id or raw text outside {RECORD_ID} — {}",
                    at()
                ));
            }
            for domain in ["brutor-record-id/1", "brutor-outcome-basis-raw/1"] {
                if line.contains(domain) {
                    out.push(format!(
                        "names a record-id MAC domain outside {RECORD_ID} — {}",
                        at()
                    ));
                }
            }
            if line.contains("Purpose::RecordId") {
                out.push(format!(
                    "derives the record-id key outside {RECORD_ID} — {}",
                    at()
                ));
            }
        }
        // 2. The clear column has two owners.
        if line.contains("outcome_basis_clear")
            && path != OUTCOME_BASIS
            && path != A2A
            && !CLEAR_NAMED.iter().any(|(p, _)| *p == path)
        {
            out.push(format!("reads or writes outcome_basis_clear — {}", at()));
        }
    }
    // 1b. A file outside the module that computes an HMAC and handles the
    // basis's keyed hashes is a second hashing site, however it is split
    // over lines.
    if path != RECORD_ID
        && (prod.contains("Hmac<") || prod.contains("Hmac::<") || prod.contains("hmac::"))
        && ["id_hmac", "raw_hmac", "RecordIdKey"]
            .iter()
            .any(|w| prod.contains(w))
    {
        out.push(format!(
            "{path}: computes an HMAC and handles a sealed record id"
        ));
    }
    // 2b. No SQL outside the writer names the clear column: a string literal
    // holding SQL and the column (a statement spans lines, so per file).
    if path != CLEAR_SQL_WRITER {
        for (i, chunk) in prod.split("r#\"").enumerate().skip(1) {
            let sql = chunk.split("\"#").next().unwrap_or("");
            let upper = sql.to_ascii_uppercase();
            if sql.contains("outcome_basis_clear")
                && ["SELECT", "INSERT", "UPDATE", "FROM", "WHERE"]
                    .iter()
                    .any(|k| upper.contains(k))
            {
                out.push(format!("{path}: SQL string #{i} names outcome_basis_clear"));
            }
        }
        for line in prod.lines() {
            let upper = line.to_ascii_uppercase();
            if line.contains("outcome_basis_clear")
                && line.contains('"')
                && ["SELECT ", "INSERT ", "UPDATE ", " FROM ", " WHERE "]
                    .iter()
                    .any(|k| upper.contains(k))
            {
                out.push(format!(
                    "{path}: SQL names outcome_basis_clear — {}",
                    line.trim()
                ));
            }
        }
    }
    // 3. The clear form serialises and prints nothing.
    if path == OUTCOME_BASIS {
        for name in ["NormalForm", "ClearRecord"] {
            let Some(decl) = prod.find(&format!("struct {name}")) else {
                out.push(format!("{OUTCOME_BASIS} lost `struct {name}`"));
                continue;
            };
            let before = &prod[..decl];
            let attrs: String = before
                .lines()
                .rev()
                .take_while(|l| {
                    let t = l.trim();
                    t.starts_with("#[") || t.is_empty() || t.starts_with("pub")
                })
                .collect::<Vec<_>>()
                .join(" ");
            if attrs.contains("Serialize") || attrs.contains("Debug") {
                out.push(format!(
                    "{name} derives Serialize or Debug — {OUTCOME_BASIS}"
                ));
            }
            if prod.contains(&format!("Serialize for {name}")) {
                out.push(format!("{name} implements Serialize — {OUTCOME_BASIS}"));
            }
        }
        if let Some(i) = prod.find("impl std::fmt::Debug for NormalForm") {
            let body = &prod[i..prod[i..].find("\n}\n").map_or(prod.len(), |e| i + e)];
            if body.contains("debug_struct")
                || body.contains(".field(")
                || body.contains("self.raw")
            {
                out.push(format!(
                    "NormalForm's Debug prints its fields — {OUTCOME_BASIS}"
                ));
            }
        }
        if prod.contains("impl std::fmt::Display for NormalForm")
            || prod.contains("Display for ClearRecord")
        {
            out.push(format!(
                "the clear form implements Display — {OUTCOME_BASIS}"
            ));
        }
    }
    // 5. The test seam is compiled only into a test build, and used only by
    // tests.
    if path == RECORD_ID {
        let lines: Vec<&str> = prod.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            let declares = t.starts_with("pub mod keys_for_test")
                || t.starts_with("mod keys_for_test")
                || t.starts_with("pub(crate) mod keys_for_test")
                || t.starts_with("installed:")
                || t.starts_with("pub installed:");
            if !declares {
                continue;
            }
            let gated = lines[..i]
                .iter()
                .rev()
                .map(|l| l.trim())
                .take_while(|l| l.starts_with("#["))
                .any(|l| l == TEST_GATE);
            if !gated {
                out.push(format!(
                    "the record-id test seam is not under {TEST_GATE} — {path}:{}: {}",
                    i + 1,
                    line.trim()
                ));
            }
        }
    } else {
        let code = prod
            .lines()
            .map(without_strings)
            .collect::<Vec<_>>()
            .join("\n");
        for w in SEAM_NAMES {
            if has_word(&code, w) {
                out.push(format!(
                    "{path}: names the record-id test seam `{w}` outside {RECORD_ID} and the tests"
                ));
            }
        }
    }
    // 4. Nothing logs the clear basis.
    let scanned: Option<&str> = match path {
        OUTCOME_BASIS | RECORD_ID => Some(&prod),
        A2A => Some(basis_section(&prod)),
        _ => None,
    };
    if let Some(text) = scanned {
        for line in text.lines() {
            if !TRACING_MACROS.iter().any(|m| line.contains(m)) {
                continue;
            }
            if path != A2A {
                out.push(format!("a tracing macro in {path} — {}", line.trim()));
                continue;
            }
            let args = without_strings(line);
            for w in CLEAR_HOLDERS {
                if has_word(&args, w) {
                    out.push(format!(
                        "a tracing macro formats `{w}` in the basis section — {path}: {}",
                        line.trim()
                    ));
                }
            }
        }
    }
    out
}

/// A release build that turns `db-tests` on, and with it the test seam.
fn release_violations(path: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') && !t.starts_with("#[") {
            continue;
        }
        let at = || format!("{path}:{}: {t}", i + 1);
        if path.ends_with("Dockerfile") {
            if t.contains("db-tests") || t.contains("--all-features") {
                out.push(format!(
                    "a release image is built with the test features — {}",
                    at()
                ));
            }
            continue;
        }
        // Cargo.toml: `db-tests` only as its own feature's name, never in
        // `default` and never on the gateway dependency.
        let defines_itself = t.starts_with("db-tests") && t.contains('=');
        if t.starts_with("default") && t.contains("db-tests") {
            out.push(format!("db-tests is a default feature — {}", at()));
        } else if t.contains("db-tests") && !defines_itself && !t.starts_with("required-features") {
            out.push(format!("a build turns db-tests on — {}", at()));
        }
    }
    out
}

#[test]
fn the_test_seam_is_never_in_a_release_build() {
    let root = roots::tree("community").expect("the Community root");
    let mut read = 0;
    let mut offenders = Vec::new();
    for rel in RELEASE_BUILDS {
        let (base, rel) = match rel.strip_prefix("enterprise/") {
            Some(r) => match roots::tree("enterprise") {
                Some(e) => (e, r),
                None => continue,
            },
            None => (root.clone(), *rel),
        };
        let text = fs::read_to_string(base.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        read += 1;
        offenders.extend(release_violations(rel, &text));
    }
    assert!(read >= 2, "the scan read no release build");
    assert!(offenders.is_empty(), "{}", offenders.join("\n"));
}

#[test]
fn the_clear_basis_stays_where_it_may_be() {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let mut offenders = Vec::new();
    for f in &files {
        let path = f.to_string_lossy().replace('\\', "/");
        let src = fs::read_to_string(f).unwrap();
        offenders.extend(violations(&path, &src));
    }
    assert!(
        offenders.is_empty(),
        "a delegate's clear record ids and raw text live only in {OUTCOME_BASIS} (in memory) and \
         the erasable column the outbound route writes; only {RECORD_ID} hashes them:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_owners_exist_and_hold_what_the_guard_protects() {
    let rid = fs::read_to_string(RECORD_ID).unwrap();
    for needle in [
        "pub fn seal_record(",
        "pub fn seal_raw(",
        "pub fn matches(",
        "Purpose::RecordId",
    ] {
        assert!(rid.contains(needle), "{RECORD_ID} lost `{needle}`");
    }
    assert!(
        rid.contains(&format!("{TEST_GATE}\npub mod keys_for_test")),
        "{RECORD_ID} lost its gated test seam"
    );
    let a2a = fs::read_to_string(A2A).unwrap();
    assert!(
        a2a.contains("record_id::keys(state)"),
        "{A2A} no longer seals under the state's keys, which the seam replaces in a test"
    );
    let ob = fs::read_to_string(OUTCOME_BASIS).unwrap();
    for needle in ["pub struct NormalForm", "fn sealed_object(", "pub fn seal("] {
        assert!(ob.contains(needle), "{OUTCOME_BASIS} lost `{needle}`");
    }
    for (p, why) in CLEAR_NAMED {
        let src = fs::read_to_string(p).unwrap();
        assert!(
            src.contains("outcome_basis_clear"),
            "{p} no longer names the clear column ({why}): drop it from the list"
        );
    }
}

/// Proven against each plant (house rule: a guard that cannot fail is not a
/// guard), and the legitimate shapes pass.
#[test]
fn the_guard_catches_each_plant() {
    let p = "src/services/somewhere.rs";
    // 1. A second HMAC site.
    for plant in [
        "let mut mac = Hmac::<Sha256>::new_from_slice(&record_id_key).unwrap(); mac.update(id.as_bytes());",
        "type RecordMac = hmac::Hmac<sha2::Sha256>; type K = RecordIdKey;",
        "let mut mac = Hmac::<Sha256>::new_from_slice(&k).unwrap();\nlet id_hmac = hex::encode(mac.finalize().into_bytes());",
        r#"let d = "brutor-record-id/1";"#,
        "let k = encryption.derive(brutor_keyring::Purpose::RecordId, tenant.as_bytes());",
    ] {
        assert!(!violations(p, plant).is_empty(), "missed: {plant}");
    }
    assert!(
        violations(
            RECORD_ID,
            "let mut mac = Hmac::<Sha256>::new_from_slice(k.key()); let id_hmac = 1;"
        )
        .is_empty()
    );
    // An HMAC unrelated to record ids passes.
    assert!(
        violations(
            p,
            "let mac = Hmac::<Sha256>::new_from_slice(&approval_key);"
        )
        .is_empty()
    );
    // 2. CALLS_SQL naming the clear column.
    let plant =
        "pub const CALLS_SQL: &str = r#\"\nSELECT id, outcome_basis_clear\n  FROM proxy_logs\n\"#;";
    assert!(!violations("src/services/run_segments.rs", plant).is_empty());
    assert!(!violations(p, "let v = row.outcome_basis_clear.clone();").is_empty());
    assert!(
        !violations("src/services/background_writer.rs", "x")
            .iter()
            .any(|v| v.contains("SQL"))
    );
    assert!(violations(A2A, "log.outcome_basis_clear = basis.clear.clone();").is_empty());
    // 3. A derive(Serialize) or a printing Debug on NormalForm.
    let ob = fs::read_to_string(OUTCOME_BASIS).unwrap();
    let planted = ob.replacen(
        "pub struct NormalForm",
        "#[derive(serde::Serialize)]\npub struct NormalForm",
        1,
    );
    assert!(
        violations(OUTCOME_BASIS, &planted)
            .iter()
            .any(|v| v.contains("NormalForm"))
    );
    let planted = ob.replacen(
        "struct ClearRecord",
        "#[derive(Debug)]\nstruct ClearRecord",
        1,
    );
    assert!(
        violations(OUTCOME_BASIS, &planted)
            .iter()
            .any(|v| v.contains("ClearRecord"))
    );
    let planted = ob.replacen(
        "write!(f, \"NormalForm({} records, ..)\", self.records.len())",
        "f.debug_struct(\"NormalForm\").field(\"raw\", &self.raw).finish()",
        1,
    );
    assert!(
        violations(OUTCOME_BASIS, &planted)
            .iter()
            .any(|v| v.contains("Debug prints"))
    );
    assert!(
        violations(OUTCOME_BASIS, &ob).is_empty(),
        "{:?}",
        violations(OUTCOME_BASIS, &ob)
    );
    // 4. A tracing macro of a record id.
    let planted = ob.replacen(
        "    let received = received_value(input);",
        "    let received = received_value(input);\n    tracing::info!(raw = ?received.as_ref().map(|v| &v.raw), \"basis\");",
        1,
    );
    assert_ne!(planted, ob, "the plant applies");
    assert!(
        violations(OUTCOME_BASIS, &planted)
            .iter()
            .any(|v| v.contains("tracing"))
    );
    let rid = fs::read_to_string(RECORD_ID).unwrap();
    assert!(
        violations(RECORD_ID, &rid).is_empty(),
        "{:?}",
        violations(RECORD_ID, &rid)
    );
    let planted = rid.replacen(
        "    let mut mac = k.mac();\n    framed(&mut mac, RECORD_ID_HMAC_DOMAIN, &[tenant, kind, id]);",
        "    let mut mac = k.mac();\n    tracing::debug!(id, \"sealing\");\n    framed(&mut mac, RECORD_ID_HMAC_DOMAIN, &[tenant, kind, id]);",
        1,
    );
    assert_ne!(planted, rid, "the plant applies");
    assert!(
        violations(RECORD_ID, &planted)
            .iter()
            .any(|v| v.contains("tracing"))
    );
    let a2a = "pub(crate) async fn judge_delegate_outcome() {\n    tracing::warn!(raw = %parsed_raw, card_id, \"x\");\n    tracing::info!(?reported, \"got\");\n}\npub(crate) fn set_outcome_headers() {}";
    let found = violations(A2A, a2a);
    assert!(found.iter().any(|v| v.contains("`reported`")), "{found:?}");
    assert!(violations(A2A, "pub(crate) async fn judge_delegate_outcome() {\n    tracing::warn!(card_id, \"the record-id key is unavailable\");\n}\npub(crate) fn set_outcome_headers() {}").is_empty());
    // 5. The test seam ungated, or used outside the tests.
    let gated = format!("{TEST_GATE}\npub mod keys_for_test");
    for (from, to) in [
        (gated.as_str(), "pub mod keys_for_test"),
        (
            gated.as_str(),
            "#[cfg(feature = \"db-tests\")]\npub mod keys_for_test",
        ),
        (
            &*format!("{TEST_GATE}\n    installed: Option"),
            "    installed: Option",
        ),
        (
            &*format!("{TEST_GATE}\n        installed: keys_for_test"),
            "        installed: keys_for_test",
        ),
    ] {
        let planted = rid.replacen(from, to, 1);
        assert_ne!(planted, rid, "the plant applies: {to}");
        assert!(
            violations(RECORD_ID, &planted)
                .iter()
                .any(|v| v.contains("test seam")),
            "missed: {to}"
        );
    }
    for plant in [
        "let keys = record_id::keys_for_test::installed(state);",
        "#[cfg(feature = \"db-tests\")]\nrecord_id::keys_for_test::install(&state, keys);",
        "use crate::services::record_id::keys_for_test;",
    ] {
        assert!(
            violations("src/routes/a2a.rs", plant)
                .iter()
                .any(|v| v.contains("test seam")),
            "missed: {plant}"
        );
    }
    // Naming it in a string or a comment is not a use.
    assert!(violations(p, "// the keys_for_test seam\nlet s = \"keys_for_test\";").is_empty());
    for (path, plant) in [
        ("Cargo.toml", "default = [\"db-tests\"]"),
        (
            "enterprise/Cargo.toml",
            "brutor-gateway-core = { path = \"..\", features = [\"db-tests\"] }",
        ),
        (
            "Dockerfile",
            "RUN cargo build --release --locked --features db-tests --bin brutor-gateway-core",
        ),
        (
            "enterprise/Dockerfile",
            "    cargo build --release --locked --all-features --bin brutor-gateway-enterprise && \\",
        ),
    ] {
        assert!(
            !release_violations(path, plant).is_empty(),
            "missed: {plant}"
        );
    }
    for (path, fine) in [
        ("Cargo.toml", "db-tests = []"),
        (
            "enterprise/Cargo.toml",
            "db-tests = [\"brutor-gateway-core/db-tests\"]",
        ),
        ("Cargo.toml", "required-features = [\"db-tests\"]"),
        (
            "Cargo.toml",
            "#   cargo nextest run --locked --workspace --lib --tests --features db-tests",
        ),
        (
            "Dockerfile",
            "RUN cargo build --release --locked --bin brutor-gateway-core",
        ),
    ] {
        assert!(release_violations(path, fine).is_empty(), "flagged: {fine}");
    }
}
