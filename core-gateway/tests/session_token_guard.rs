// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: no shared secret verifies a session, and the gateway holds no
//! secret it shares with the Control Plane.
//!
//! An administrator's and a Portal user's session token is verified with the
//! public keys of its issuer (`services::session_issuer_keys`), ES256 named
//! by its `kid`. A shared HMAC secret on that path would let anyone who holds
//! the secret (the Control Plane's configuration, a backup of it) mint a
//! session of anybody. So:
//!
//! * no file of a session-token path (`services/auth.rs`,
//!   `services/credential_verifier.rs`, `middleware/tenant.rs`,
//!   `services/session_issuer_keys.rs`, the Enterprise `routes/portal_auth.rs`)
//!   builds a key from a secret (`from_secret`) or names an HMAC algorithm
//!   (`Algorithm::HS…`);
//! * `authenticate_request` takes no secret;
//! * no source of the gateway, of the Enterprise workspace or of the crates
//!   names `JWT_SECRET` or `jwt_secret` as a word: the variable is retired,
//!   and the gateway's own tokens are keyed by the installation keyring.
//!
//! Proven against the shapes it forbids ([`the_scans_catch_every_shape`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The files of the session-token paths, relative to their tree.
const SESSION_PATHS: &[&str] = &[
    "src/services/auth.rs",
    "src/services/credential_verifier.rs",
    "src/middleware/tenant.rs",
    "src/services/session_issuer_keys.rs",
];
const ENTERPRISE_SESSION_PATHS: &[&str] = &["src/routes/portal_auth.rs"];

/// What no session-token path may contain.
const SESSION_FORBIDDEN: &[&str] = &["from_secret", "Algorithm::HS"];

/// The words no source may contain (identifier boundaries: letters, digits
/// and `_` on neither side).
const RETIRED_WORDS: &[&str] = &["JWT_SECRET", "jwt_secret"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The production part of a source file: what comes before its first
/// `#[cfg(test)]` item (the files this guard reads keep their test modules
/// at the end; a test forges a shared-secret session to prove it refused).
fn production(text: &str) -> &str {
    text.split("\n#[cfg(test)]\n").next().unwrap_or(text)
}

/// Lines of `text`'s production part holding one of `needles` (comments
/// included: a comment that shows how to do it is a plant too).
fn containing(label: &str, text: &str, needles: &[&str]) -> Vec<String> {
    production(text)
        .lines()
        .enumerate()
        .filter(|(_, line)| needles.iter().any(|n| line.contains(n)))
        .map(|(i, line)| format!("{label}:{}: {}", i + 1, line.trim()))
        .collect()
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Lines of `text` holding one of `words` as a whole identifier.
fn naming(label: &str, text: &str, words: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let bytes = line.as_bytes();
        let hit = words.iter().any(|word| {
            line.match_indices(word).any(|(at, _)| {
                let before = at.checked_sub(1).map(|j| bytes[j]);
                let after = bytes.get(at + word.len()).copied();
                !before.is_some_and(is_word_byte) && !after.is_some_and(is_word_byte)
            })
        });
        if hit {
            found.push(format!("{label}:{}: {}", i + 1, line.trim()));
        }
    }
    found
}

/// The registry's table of retired names (`env_vars::RETIRED`), the one
/// place the name may stand: to refuse a start that still sets it. Removed
/// from the text before the scan.
fn without_retired_table(text: &str) -> String {
    let Some(start) = text.find("pub const RETIRED: &[(&str, &str)] = &[") else {
        return text.to_string();
    };
    let end = text[start..].find("\n];").map_or(text.len(), |e| start + e);
    format!("{}{}", &text[..start], &text[end..])
}

/// The signature of `authenticate_request`, up to its body.
fn authenticate_signature(auth_rs: &str) -> Option<&str> {
    let at = auth_rs.find("pub async fn authenticate_request(")?;
    let rest = &auth_rs[at..];
    Some(&rest[..rest.find('{')?])
}

fn read(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn no_session_path_verifies_with_a_secret() {
    let community = roots::tree("community").expect("the Community tree");
    let mut found = Vec::new();
    for rel in SESSION_PATHS {
        found.extend(containing(rel, &read(&community, rel), SESSION_FORBIDDEN));
    }
    if let Some(enterprise) = roots::tree("enterprise") {
        for rel in ENTERPRISE_SESSION_PATHS {
            found.extend(containing(
                &format!("enterprise/{rel}"),
                &read(&enterprise, rel),
                SESSION_FORBIDDEN,
            ));
        }
    }
    assert!(
        found.is_empty(),
        "session tokens are verified with their issuer's public keys only; found:\n{}",
        found.join("\n")
    );
}

#[test]
fn authenticate_request_takes_no_secret() {
    let community = roots::tree("community").expect("the Community tree");
    let auth = read(&community, "src/services/auth.rs");
    let signature = authenticate_signature(&auth).expect("authenticate_request is declared");
    assert!(
        !signature.to_ascii_lowercase().contains("secret"),
        "authenticate_request takes no secret: {signature}"
    );
}

#[test]
fn no_source_names_the_retired_shared_secret() {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![
        (community.join("src"), "src"),
        (community.join("crates"), "crates"),
    ];
    if let Some(enterprise) = roots::tree("enterprise") {
        trees.push((enterprise.join("src"), "enterprise/src"));
    }
    let mut found = Vec::new();
    for (dir, label) in trees {
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        files.sort();
        assert!(!files.is_empty(), "{label} has sources");
        for path in files {
            let rel = path.strip_prefix(&dir).unwrap().display().to_string();
            let mut text = fs::read_to_string(&path).unwrap();
            if label == "src" && rel == "env_vars.rs" {
                text = without_retired_table(&text);
            }
            found.extend(naming(&format!("{label}/{rel}"), &text, RETIRED_WORDS));
        }
    }
    assert!(
        found.is_empty(),
        "JWT_SECRET is retired: the gateway shares no secret with the Control Plane; found:\n{}",
        found.join("\n")
    );
}

/// Each scan finds the shape it forbids, and only that.
#[test]
fn the_scans_catch_every_shape() {
    for plant in [
        "let key = DecodingKey::from_secret(secret.as_bytes());",
        "EncodingKey::from_secret(b\"x\")",
        "let v = Validation::new(Algorithm::HS256);",
    ] {
        assert_eq!(
            containing("plant.rs", plant, SESSION_FORBIDDEN).len(),
            1,
            "{plant}"
        );
    }
    assert!(
        containing(
            "ok.rs",
            "DecodingKey::from_ec_components(x, y)",
            SESSION_FORBIDDEN
        )
        .is_empty()
    );
    // Production code before a test module is scanned; the test module
    // (forging a shared-secret session to prove it refused) is not.
    let mixed = "fn f() { EncodingKey::from_secret(b\"x\"); }\n#[cfg(test)]\nmod tests {\n    EncodingKey::from_secret(b\"y\");\n}";
    assert_eq!(containing("mixed.rs", mixed, SESSION_FORBIDDEN).len(), 1);
    let test_only =
        "fn f() {}\n#[cfg(test)]\nmod tests {\n    EncodingKey::from_secret(b\"y\");\n}";
    assert!(containing("test_only.rs", test_only, SESSION_FORBIDDEN).is_empty());

    for plant in [
        "let s = config.jwt_secret.clone();",
        "env_vars::JWT_SECRET",
        "\"JWT_SECRET\"",
        "// set JWT_SECRET here",
    ] {
        assert_eq!(naming("plant.rs", plant, RETIRED_WORDS).len(), 1, "{plant}");
    }
    for fine in [
        "BRUTOR_SKILL_RUNNER_JWT_SECRET",
        "let jwt_secrets = 1;",
        "fn my_jwt_secret_helper()",
    ] {
        assert!(naming("ok.rs", fine, RETIRED_WORDS).is_empty(), "{fine}");
    }

    // The retired table is the only exception, and only inside it.
    let registry = "pub const RETIRED: &[(&str, &str)] = &[\n    (\"JWT_SECRET\", \"x\"),\n];\nlet a = JWT_SECRET;";
    assert_eq!(
        naming(
            "env_vars.rs",
            &without_retired_table(registry),
            RETIRED_WORDS
        )
        .len(),
        1
    );

    let planted = "pub async fn authenticate_request(\n    headers: &HeaderMap,\n    jwt_secret: &str,\n) -> R {";
    assert!(
        authenticate_signature(planted)
            .unwrap()
            .to_ascii_lowercase()
            .contains("secret")
    );
}
