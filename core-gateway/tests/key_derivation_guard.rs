// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: keys come from the installation keyring, and from nowhere else.
//!
//! The keyring (`crates/brutor-keyring`, through
//! `services::encryption`) derives every key the gateway uses, per purpose,
//! from a versioned root that a key backend protects, and names the key
//! version in what the key makes. A key built from the master secret
//! directly has no key id, cannot be rotated, and is lost or exposed with
//! that one secret. So no source file of either edition may:
//!
//! * use the master secret's bytes as key material
//!   (`encryption_key.as_bytes()`);
//! * read the master secret from the environment (`env_vars::ENCRYPTION_KEY)`)
//!   other than where the configuration reads it once;
//! * run a password KDF (`pbkdf2`) or an HKDF of its own (`hkdf`, `Hkdf`).
//!
//! `services/encryption.rs` and `services/encryption/` are where the
//! keyring meets the gateway, and `config/mod.rs` reads the variable.
//! Nothing else.
//!
//! The derivations that predate the keyring are listed in [`KNOWN`], each
//! with the purpose the keyring already has for it and the work that moves
//! it there. An entry that no longer matches fails too, so each is removed
//! with its move; the list is empty at the release.
//!
//! The token service also decrypts its signing keys only for their purpose
//! and row (`decrypt_for` with `Purpose::TokenSigningKey`), never as an
//! ordinary stored secret.
//!
//! Proven against the shapes it forbids ([`the_scan_catches_every_shape`]).

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: &[&str] = &[
    "encryption_key.as_bytes()",
    "env_vars::ENCRYPTION_KEY)",
    "pbkdf2",
    "hkdf",
];

/// `(file, forbidden shape, the keyring purpose it moves to and who moves it)`.
const KNOWN: &[(&str, &str, &str)] = &[(
    "src/services/evidence/key.rs",
    "env_vars::ENCRYPTION_KEY)",
    "Purpose::AtRest: the evidence key loader's fallback encryption service",
)];

/// Where the shapes are allowed.
fn exempt(rel: &str) -> bool {
    rel == "src/services/encryption.rs"
        || rel.starts_with("src/services/encryption/")
        || rel == "src/config/mod.rs"
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// `(line, shape)` of every forbidden shape in `src`, compared without
/// regard to case for the KDF names.
fn shapes(src: &str) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for (i, line) in src.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        for shape in FORBIDDEN {
            let hit = if shape.chars().all(|c| c.is_ascii_lowercase()) {
                lower.contains(shape)
            } else {
                line.contains(shape)
            };
            if hit {
                found.push((i + 1, *shape));
            }
        }
    }
    found
}

/// `(relative path, shape, line)` of a forbidden shape.
type Hit = (String, &'static str, usize);

/// Every hit in the source trees of both editions.
fn hits() -> Vec<Hit> {
    let community = roots::tree("community").expect("the Community tree");
    hits_in(&community, roots::tree("enterprise").as_deref())
}

/// Every hit under `community/src` and, when given, `enterprise/src`
/// (named `enterprise/...`): the scan the guard runs on the source tree, and
/// the plant on a tree of its own.
fn hits_in(community: &Path, enterprise: Option<&Path>) -> Vec<Hit> {
    let mut trees = vec![("", community.join("src"))];
    if let Some(e) = enterprise {
        trees.push(("enterprise/", e.join("src")));
    }
    let mut out = Vec::new();
    for (prefix, dir) in trees {
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        assert!(
            files.len() > 10,
            "{} is not where the guard looks",
            dir.display()
        );
        let base = dir.parent().unwrap();
        for file in files {
            let rel = format!("{prefix}{}", file.strip_prefix(base).unwrap().display());
            if exempt(&rel) {
                continue;
            }
            for (line, shape) in shapes(&fs::read_to_string(&file).unwrap()) {
                out.push((rel.clone(), shape, line));
            }
        }
    }
    out
}

/// The hits [`KNOWN`] does not list, as `file:line: shape`: what the guard
/// refuses.
fn unknown(hits: &[Hit]) -> Vec<String> {
    hits.iter()
        .filter(|(rel, shape, _)| !KNOWN.iter().any(|(f, s, _)| f == rel && s == shape))
        .map(|(rel, shape, line)| format!("{rel}:{line}: {shape}"))
        .collect()
}

/// What the guard refuses in the trees at `community` and `enterprise`.
fn unknown_derivations(community: &Path, enterprise: Option<&Path>) -> Vec<String> {
    unknown(&hits_in(community, enterprise))
}

#[test]
fn keys_come_from_the_keyring_only() {
    let community = roots::tree("community").expect("the Community tree");
    let unknown = unknown_derivations(&community, roots::tree("enterprise").as_deref());
    assert!(
        unknown.is_empty(),
        "a key is built from the master secret or a KDF outside the keyring; derive it with \
         EncryptionService::derive for its Purpose instead:\n{}",
        unknown.join("\n")
    );
}

#[test]
fn every_known_derivation_is_still_there_until_it_moves() {
    let hits = hits();
    let enterprise_present = roots::tree("enterprise").is_some();
    for (file, shape, purpose) in KNOWN {
        if file.starts_with("enterprise/") && !enterprise_present {
            continue;
        }
        assert!(
            hits.iter().any(|(rel, s, _)| rel == file && s == shape),
            "{file} no longer has `{shape}` ({purpose}): remove its entry from KNOWN"
        );
    }
}

#[test]
fn the_token_service_opens_its_keys_for_their_purpose_and_row_only() {
    let community = roots::tree("community").expect("the Community tree");
    let text =
        fs::read_to_string(community.join("src/services/token_service/signing_keys.rs")).unwrap();
    assert!(
        text.contains("Purpose::TokenSigningKey")
            && text.contains("private_key_context(tenant_id, &kid)"),
        "the signing keys are opened for their purpose and row"
    );
    assert!(
        !bare_decrypt(&text),
        "the token service decrypts a signing key as an ordinary stored secret (`.decrypt(`)"
    );
}

fn bare_decrypt(text: &str) -> bool {
    text.contains(".decrypt(") || text.contains(".decrypt_optional(")
}

#[test]
fn the_scan_catches_every_shape() {
    for shape in [
        "let key = derive(state.config.encryption_key.as_bytes(), t);",
        "let k = env_vars::process().string(&env_vars::ENCRYPTION_KEY).unwrap();",
        "pbkdf2::pbkdf2_hmac::<Sha256>(m, SALT, 100_000, &mut out);",
        "let hk = hkdf::Hkdf::<Sha256>::new(None, ikm);",
        "use Hkdf as K;",
    ] {
        assert!(!shapes(shape).is_empty(), "missed: {shape}");
    }
    assert!(shapes("let k = encryption.derive(Purpose::FactHmac, tenant.as_bytes())?;").is_empty());
    assert_eq!(
        shapes("a\nb\nlet m = cfg.encryption_key.as_bytes();\n"),
        vec![(3, "encryption_key.as_bytes()")]
    );
    assert!(bare_decrypt(
        "let pem = encryption.decrypt(&private_key_encrypted)?;"
    ));
    assert!(!bare_decrypt(
        "encryption.decrypt_for(Purpose::TokenSigningKey, &ctx, &v)"
    ));
    assert!(exempt("src/services/encryption/fernet.rs"));
    assert!(!exempt("src/services/encryption_helpers.rs"));
}

/// A tree of its own for the plant: `community/src` and `enterprise/src`,
/// each with enough clean files to be where the guard looks, removed when
/// dropped.
struct PlantTree(PathBuf);

impl PlantTree {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "brutor-key-derivation-plant-{}-{nanos}",
            std::process::id()
        ));
        let tree = Self(root);
        for edition in ["community", "enterprise"] {
            for i in 0..12 {
                tree.write(
                    &format!("{edition}/src/clean/file_{i}.rs"),
                    "pub fn k(e: &E) -> K { e.derive(Purpose::FactHmac, b\"t\").unwrap() }\n",
                );
            }
        }
        tree
    }

    fn write(&self, rel: &str, src: &str) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, src).unwrap();
    }

    /// What the real guard's scan refuses in this tree.
    fn refused(&self) -> Vec<String> {
        unknown_derivations(&self.0.join("community"), Some(&self.0.join("enterprise")))
    }
}

impl Drop for PlantTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_planted_encryption_key_derivation_is_still_caught() {
    // Only the evidence key loader's fallback is known.
    assert_eq!(KNOWN.len(), 1);
    assert_eq!(KNOWN[0].0, "src/services/evidence/key.rs");
    let derivation = "let k = derive(state.config.encryption_key.as_bytes(), b\"asserted-id\");";
    let hkdf = "let hk = hkdf::Hkdf::<Sha256>::new(None, cfg.encryption_key.as_bytes());";
    let known = "let v = env_vars::process().string(&env_vars::ENCRYPTION_KEY).ok();";

    // A clean tree, and the known site with its own shape, are refused nothing.
    let tree = PlantTree::new();
    tree.write("community/src/services/evidence/key.rs", known);
    tree.write("community/src/services/encryption/derive.rs", hkdf);
    assert_eq!(tree.refused(), Vec::<String>::new());

    // The old run_identity.rs and a2a_delegation.rs sites, a new Community
    // file and a new Enterprise file: real files, the real scan.
    for (file, src, refused) in [
        (
            "community/src/services/run_identity.rs",
            derivation,
            vec!["src/services/run_identity.rs:1: encryption_key.as_bytes()"],
        ),
        (
            "community/src/services/a2a_delegation.rs",
            hkdf,
            vec![
                "src/services/a2a_delegation.rs:1: encryption_key.as_bytes()",
                "src/services/a2a_delegation.rs:1: hkdf",
            ],
        ),
        (
            "community/src/handlers/brand_new.rs",
            derivation,
            vec!["src/handlers/brand_new.rs:1: encryption_key.as_bytes()"],
        ),
        (
            "enterprise/src/services/brand_new.rs",
            hkdf,
            vec![
                "enterprise/src/services/brand_new.rs:1: encryption_key.as_bytes()",
                "enterprise/src/services/brand_new.rs:1: hkdf",
            ],
        ),
        // The known site with another shape.
        (
            "community/src/services/evidence/key.rs",
            &format!("{known}\n{hkdf}"),
            vec![
                "src/services/evidence/key.rs:2: encryption_key.as_bytes()",
                "src/services/evidence/key.rs:2: hkdf",
            ],
        ),
    ] {
        let tree = PlantTree::new();
        tree.write(file, src);
        assert_eq!(tree.refused(), refused, "planted: {file}: {src}");
    }
}
