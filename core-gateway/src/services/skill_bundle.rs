// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A skill version's portable bundle digest (content identity v2).
//!
//! The Control Plane's database computes it when a version leaves draft
//! (`agent_skills.bundle_digest`, the `bundle` line of the content manifest;
//! the format is in its `app/services/agent_skill_identity.py`): the SHA-256
//! of the bundle listing
//!
//! ```text
//! brutor-skill-bundle 1
//! <sha256> <length> <path>      SKILL.md and every file, raw bytes, sorted by path
//! ```
//!
//! written `sha256:<hex>`. Every copy of the version's directory gives the
//! same digest (the admin export, the Portal's local install, an MCP
//! distribution, a laptop copy), so a copy can be matched to the governed
//! version. `brutor.skill.yaml` is not in it.

use sha2::{Digest as _, Sha256};

/// The first line of the bundle listing.
pub const BUNDLE_HEADER: &str = "brutor-skill-bundle 1";

/// The bundle digest of a directory's files: (path inside the skill's
/// directory, raw bytes), SKILL.md included, in any order.
pub fn bundle_digest<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut rows: Vec<(&str, String)> = files
        .into_iter()
        .map(|(path, bytes)| {
            (
                path,
                format!("{} {}", hex::encode(Sha256::digest(bytes)), bytes.len()),
            )
        })
        .collect();
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut listing = String::from(BUNDLE_HEADER);
    listing.push('\n');
    for (path, digest) in rows {
        listing.push_str(&digest);
        listing.push(' ');
        listing.push_str(path);
        listing.push('\n');
    }
    format!("sha256:{}", hex::encode(Sha256::digest(listing.as_bytes())))
}

/// The path of a skill's SKILL.md inside its directory.
pub const SKILL_MD_PATH: &str = "SKILL.md";

/// The first line of a content manifest (format 2).
pub const MANIFEST_HEADER: &str = "brutor-skill-manifest 2";

/// The kind of a file of a skill version, as its manifest line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// The canonical SKILL.md (`agent_skills.skill_md`).
    SkillMd,
    /// `agent_skill_scripts`.
    Script,
    /// `agent_skill_resources`.
    Resource,
    /// `agent_skill_assets` (raw bytes: a `base64` one decoded).
    Asset,
}

/// One file of a skill version, as its content manifest fixes it: the path
/// inside the skill's directory and the SHA-256 and length of its raw bytes
/// (the MCP Skills extension's `digest` and `size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFile {
    pub kind: FileKind,
    pub path: String,
    /// Lowercase hex SHA-256 of the raw bytes.
    pub sha256: String,
    pub length: u64,
    /// An asset's stored encoding (`utf-8` or `base64`); `None` otherwise.
    pub encoding: Option<String>,
}

impl BundleFile {
    /// `sha256:<hex>`: the extension's spelling of the digest.
    pub fn digest(&self) -> String {
        format!("sha256:{}", self.sha256)
    }

    /// Whether `bytes` are this file's.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.length && hex::encode(Sha256::digest(bytes)) == self.sha256
    }
}

/// The files of a version (SKILL.md first, then every file sorted by path),
/// read from its content manifest and checked: the manifest is format 2, its
/// SHA-256 is the version's content hash, and its `bundle` line is the
/// bundle digest of these files (and the version's stored bundle digest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleManifest {
    pub files: Vec<BundleFile>,
    pub bundle_digest: String,
}

impl BundleManifest {
    /// The file at `path`, if the version has one.
    pub fn file(&self, path: &str) -> Option<&BundleFile> {
        self.files.iter().find(|f| f.path == path)
    }

    /// The sum of the files' lengths.
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.length).sum()
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_length(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 16 || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// A stored path in normal form: relative, `/`-separated, no empty, `.` or
/// `..` segment, no backslash and no control character.
pub fn is_normal_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && !path.chars().any(char::is_control)
}

/// Read and check the files of a version from its content manifest
/// (`agent_skills.content_manifest`, format 2: `app/services/
/// agent_skill_identity.py` in the control plane), against the version's
/// `content_hash` and `bundle_digest`. `Err` with the reason when anything
/// does not hold: such a version is never distributed.
pub fn read_manifest(
    manifest: &str,
    content_hash: &str,
    stored_bundle_digest: &str,
) -> Result<BundleManifest, String> {
    if hex::encode(Sha256::digest(manifest.as_bytes())) != content_hash {
        return Err("the manifest is not the version's content hash".into());
    }
    let mut lines = manifest.split_terminator('\n');
    if lines.next() != Some(MANIFEST_HEADER) || !manifest.ends_with('\n') {
        return Err("not a format 2 manifest".into());
    }
    let mut files: Vec<BundleFile> = Vec::new();
    let mut bundle: Option<String> = None;
    for line in lines {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let (kind, words) = match word {
            "skill_md" => (FileKind::SkillMd, 2),
            "script" => (FileKind::Script, 5),
            "resource" => (FileKind::Resource, 3),
            "asset" => (FileKind::Asset, 4),
            "bundle" => {
                if bundle.is_some() {
                    return Err("two bundle lines".into());
                }
                bundle = Some(rest.to_string());
                continue;
            }
            _ => continue,
        };
        if bundle.is_some() {
            return Err("a file line after the bundle line".into());
        }
        if kind == FileKind::SkillMd {
            let parts: Vec<&str> = rest.split(' ').collect();
            if parts == ["absent"] {
                return Err("the version has no canonical SKILL.md".into());
            }
            let [sha, len] = parts.as_slice() else {
                return Err("a skill_md line is malformed".into());
            };
            let length = parse_length(len).filter(|_| is_hex64(sha));
            let Some(length) = length else {
                return Err("a skill_md line is malformed".into());
            };
            files.push(BundleFile {
                kind,
                path: SKILL_MD_PATH.into(),
                sha256: (*sha).to_string(),
                length,
                encoding: None,
            });
            continue;
        }
        let parts: Vec<&str> = rest.splitn(words + 1, ' ').collect();
        if parts.len() != words + 1 {
            return Err(format!("a {word} line is incomplete"));
        }
        let (sha, len, path) = (parts[0], parts[1], parts[words]);
        let Some(length) = parse_length(len).filter(|_| is_hex64(sha)) else {
            return Err(format!("a {word} line has a malformed digest"));
        };
        if !is_hex64(parts[words - 1]) {
            return Err(format!("a {word} line has malformed attributes"));
        }
        if !is_normal_path(path) || path == SKILL_MD_PATH {
            return Err(format!("a {word} line's path is not in normal form"));
        }
        let encoding = match kind {
            FileKind::Asset if matches!(parts[2], "utf-8" | "base64") => Some(parts[2].to_string()),
            FileKind::Asset => return Err("an asset line has an unknown encoding".into()),
            _ => None,
        };
        files.push(BundleFile {
            kind,
            path: path.to_string(),
            sha256: sha.to_string(),
            length,
            encoding,
        });
    }
    if files.first().map(|f| f.kind) != Some(FileKind::SkillMd) {
        return Err("the manifest has no skill_md line".into());
    }
    let Some(bundle) = bundle else {
        return Err("the manifest has no bundle line".into());
    };
    let mut seen = std::collections::HashSet::new();
    if !files.iter().all(|f| seen.insert(f.path.as_str())) {
        return Err("a path is twice in the manifest".into());
    }
    let listed = listing_digest(
        files
            .iter()
            .map(|f| (f.path.as_str(), f.sha256.as_str(), f.length)),
    );
    if listed != bundle || bundle != stored_bundle_digest {
        return Err("the bundle digest does not match the manifest's files".into());
    }
    files[1..].sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    Ok(BundleManifest {
        files,
        bundle_digest: bundle,
    })
}

/// The bundle digest of (path, sha256 hex, length) rows.
fn listing_digest<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str, u64)>) -> String {
    let mut rows: Vec<(&str, &str, u64)> = rows.into_iter().collect();
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut listing = String::from(BUNDLE_HEADER);
    listing.push('\n');
    for (path, sha, len) in rows {
        listing.push_str(&format!("{sha} {len} {path}\n"));
    }
    format!("sha256:{}", hex::encode(Sha256::digest(listing.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    /// A format 2 manifest of the golden version's files (the field lines
    /// are what the control plane writes; this reader passes over them).
    fn golden_manifest() -> (String, String, String) {
        let skill_md = b"---\nname: \"golden-skill\"\ndescription: \"Says hello.\"\n---\n# Hello\n";
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let attrs = "a".repeat(64);
        let bundle = "sha256:510e5687803edaf45aa9bf221296b16d316c0ee2e915de111481206d54272494";
        let m = format!(
            "{MANIFEST_HEADER}\nfield name {} 12\nrisk_classes undeclared\nskill_md {} {}\nsidecar absent\n\
             script {} 9 PYTHON SANDBOX {attrs} scripts/run.py\nasset {} {} base64 {attrs} assets/logo.png\n\
             bundle {bundle}\n",
            sha(b"golden-skill"),
            sha(skill_md),
            skill_md.len(),
            sha(b"print(1)\n"),
            sha(png),
            png.len(),
        );
        let hash = sha(m.as_bytes());
        (m, hash, bundle.to_string())
    }

    #[test]
    fn the_golden_versions_files_are_read_with_their_digests() {
        let (m, hash, bundle) = golden_manifest();
        let read = read_manifest(&m, &hash, &bundle).expect("reads");
        let paths: Vec<&str> = read.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["SKILL.md", "assets/logo.png", "scripts/run.py"]);
        let run = read.file("scripts/run.py").unwrap();
        assert_eq!(run.digest(), format!("sha256:{}", sha(b"print(1)\n")));
        assert!(run.matches(b"print(1)\n"));
        assert!(!run.matches(b"print(2)\n"));
        assert_eq!(
            read.file("assets/logo.png").unwrap().encoding.as_deref(),
            Some("base64")
        );
    }

    #[test]
    fn a_manifest_that_does_not_hold_is_refused() {
        let (m, hash, bundle) = golden_manifest();
        // Not the content hash.
        assert!(read_manifest(&m, &"0".repeat(64), &bundle).is_err());
        // Not the stored bundle digest.
        assert!(read_manifest(&m, &hash, &format!("sha256:{}", "0".repeat(64))).is_err());
        // A file's digest changed: the bundle line no longer agrees.
        let edited = m.replacen(" 9 PYTHON", " 10 PYTHON", 1);
        assert!(read_manifest(&edited, &sha(edited.as_bytes()), &bundle).is_err());
        // A path out of normal form.
        let bad = m.replace("scripts/run.py", "../run.py");
        assert!(read_manifest(&bad, &sha(bad.as_bytes()), &bundle).is_err());
        // No canonical SKILL.md.
        let absent = format!("{MANIFEST_HEADER}\nskill_md absent\nbundle {bundle}\n");
        assert!(read_manifest(&absent, &sha(absent.as_bytes()), &bundle).is_err());
    }

    /// The Control Plane's golden version (`tests/test_skill_identity_v2.py`,
    /// the skill runner's `manifest.rs`): the same three files give its digest.
    #[test]
    fn the_control_planes_golden_bundle() {
        let skill_md = b"---\nname: \"golden-skill\"\ndescription: \"Says hello.\"\n---\n# Hello\n";
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let files: [(&str, &[u8]); 3] = [
            ("scripts/run.py", b"print(1)\n"),
            ("SKILL.md", skill_md),
            ("assets/logo.png", png),
        ];
        assert_eq!(
            bundle_digest(files),
            "sha256:510e5687803edaf45aa9bf221296b16d316c0ee2e915de111481206d54272494"
        );
        let mut flipped = png.to_vec();
        flipped[0] ^= 1;
        let files: [(&str, &[u8]); 3] = [
            ("scripts/run.py", b"print(1)\n"),
            ("SKILL.md", skill_md),
            ("assets/logo.png", &flipped),
        ];
        assert_ne!(
            bundle_digest(files),
            "sha256:510e5687803edaf45aa9bf221296b16d316c0ee2e915de111481206d54272494"
        );
    }

    /// The vectors the control plane and the CLI are held to as well.
    #[test]
    fn the_shared_vectors() {
        use base64::Engine as _;
        let text = include_str!("../../tests/fixtures/skill_bundle_vectors.json");
        let doc: serde_json::Value = serde_json::from_str(text).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 5);
        for v in vectors {
            let files: Vec<(&str, Vec<u8>)> = v["files"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(path, b64)| {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64.as_str().unwrap())
                        .unwrap();
                    (path.as_str(), bytes)
                })
                .collect();
            let digest = bundle_digest(files.iter().map(|(p, b)| (*p, b.as_slice())));
            assert_eq!(digest, v["digest"], "{}", v["what"]);
        }
    }
}
