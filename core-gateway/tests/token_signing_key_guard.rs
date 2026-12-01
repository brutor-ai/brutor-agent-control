// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a Brutor token, and an MCP access or refresh token of the OAuth
//! facade, is signed only with its tenant's own key.
//!
//! The token service (`src/services/token_service/`) signs and verifies
//! Brutor tokens with each tenant's ES256 key from `brutor_token_keys`. The
//! installation's `JWT_SECRET` signs the gateway's own session tokens; a
//! Brutor token signed or verified with it would be a token any holder of
//! that one shared secret could mint for any agent of any tenant, and an
//! HMAC key cannot be told apart from a public one by a verifier. So no file
//! of the token service may name the secret (`jwt_secret`, in any case) or
//! build a key from a shared secret (`from_secret`, which covers
//! `EncodingKey::from_secret` and `DecodingKey::from_secret`), not even in a
//! comment or a test: the scan reads every line.
//!
//! The facade's MCP tokens (`src/services/mcp_access_token.rs`) are signed
//! and verified with the same keys, and held to the same rule: an HMAC key
//! of the shared secret, or derived from it, would again make a token any
//! holder of the secret could mint, and would let an HMAC token pass where
//! only ES256 is accepted.
//!
//! Proven against the shape it forbids
//! ([`the_scan_catches_the_shared_secret`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The names no file of the token service may contain, compared without
/// regard to case.
const FORBIDDEN: &[&str] = &["jwt_secret", "from_secret"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// `(line number, forbidden name)` for every line of `src` that names one.
fn forbidden_names(src: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for name in FORBIDDEN {
            if lower.contains(name) {
                found.push((i + 1, *name));
            }
        }
    }
    found
}

#[test]
fn the_token_service_never_names_the_shared_secret() {
    let community = roots::tree("community").expect("the Community tree");
    let dir = community.join("src/services/token_service");
    let mut files = Vec::new();
    rust_files(&dir, &mut files);
    // The service's modules: a scan of an empty or moved directory proves
    // nothing.
    for module in [
        "mod.rs",
        "exchange.rs",
        "brutor_token.rs",
        "signing_keys.rs",
        "aws_sts.rs",
        "arn.rs",
    ] {
        assert!(
            files
                .iter()
                .any(|f| f.file_name().is_some_and(|n| n == module)),
            "src/services/token_service/{module} is not where the guard looks"
        );
    }
    let facade_tokens = community.join("src/services/mcp_access_token.rs");
    assert!(
        facade_tokens.is_file(),
        "src/services/mcp_access_token.rs is not where the guard looks"
    );
    files.push(facade_tokens);
    let mut found = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        for (line, name) in forbidden_names(&text) {
            found.push(format!(
                "{}:{line}: {name}",
                file.strip_prefix(&community).unwrap().display()
            ));
        }
    }
    assert!(
        found.is_empty(),
        "the token service or the facade's MCP tokens name the installation's shared secret; \
         Brutor tokens and MCP tokens are signed only with the tenant's own key \
         (brutor_token_keys):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_catches_the_shared_secret() {
    let shapes = [
        "let key = EncodingKey::from_secret(state.config.jwt_secret.as_bytes());",
        "    let key = jsonwebtoken::DecodingKey::from_secret(secret);",
        "use jsonwebtoken::EncodingKey as K; let k = K::from_secret(b\"x\");",
        "let secret = std::env::var(\"JWT_SECRET\");",
        "// signed with the JWT_SECRET for now",
        "fn sign(jwt_secret: &str) {}",
    ];
    for shape in shapes {
        assert!(!forbidden_names(shape).is_empty(), "missed: {shape}");
    }
    let clean = "let key = EncodingKey::from_ec_pem(pem.as_bytes())?;\n\
                 let key = DecodingKey::from_ec_components(x, y)?;\n";
    assert!(forbidden_names(clean).is_empty());
    assert_eq!(
        forbidden_names("a\nb\nlet s = cfg.jwt_secret;\n"),
        vec![(3, "jwt_secret")]
    );
}
