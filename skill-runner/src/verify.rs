// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The runner's check of a request's content, before anything is written or
//! run.
//!
//! 1. The SHA-256 of the request's `content_manifest` must be the hash signed
//!    into the token (`sha`): `content_hash_mismatch` otherwise.
//! 2. The manifest must parse as format 2 (`manifest.rs`; format 1 and any
//!    other is refused): `content_manifest_invalid`, with the line.
//! 3. The version the request names must be the one the manifest is of: its
//!    name, version, description and (`execute`) SKILL.md body, each the
//!    bytes and length of its `field` line: `content_file_mismatch`.
//! 4. Every path the request names must be in normal form and no two may
//!    collide (`paths.rs`): `content_path_refused`.
//! 5. Every file sent must be in the manifest, of the same kind, with the
//!    length and the digest it states over its **raw bytes** (a script's or a
//!    resource's UTF-8 text; an asset's bytes, decoded from canonical base64
//!    when the manifest says `base64`, with the encoding the manifest states),
//!    and for a script the language and execution mode; and every manifest
//!    file the call needs must have been sent (`execute`: every file;
//!    `run_script`: the script and every resource and asset):
//!    `content_file_mismatch`, with the reason (`length`, `digest`,
//!    `encoding`, `language`, `execution_mode`, `missing`, `not_in_manifest`).
//!
//! The verified manifest is also where the run's network allow-list comes
//! from, and the verified raw bytes are what is written to the workspace.
//! Never logged: a file's content. Logged: the codes and the hash.

use std::collections::HashMap;

use base64::Engine as _;
use serde_json::{Map, Value, json};

use crate::manifest::{self, Digest, FileKind, Manifest, sha256_hex};
use crate::paths;
use crate::types::{AssetInput, ExecuteRequest, ResourceInput, RunScriptRequest, ScriptInput};

/// A refusal of the request's content: the HTTP status, the `error` code, a
/// sentence and the code's own fields.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Map<String, Value>,
}

fn refusal(status: u16, code: &'static str, message: impl Into<String>, details: Value) -> Refusal {
    Refusal {
        status,
        code,
        message: message.into(),
        details: details.as_object().cloned().unwrap_or_default(),
    }
}

/// A content that verified: its hash, its manifest, and every asset's raw
/// bytes by path (what the workspace receives).
#[derive(Debug, Clone)]
pub struct Verified {
    pub content_hash: String,
    pub manifest: Manifest,
    pub asset_bytes: HashMap<String, Vec<u8>>,
}

impl Verified {
    /// The raw bytes of the asset at `path` (verified), else its text.
    pub fn asset<'a>(&'a self, asset: &'a AssetInput) -> &'a [u8] {
        self.asset_bytes
            .get(&asset.filename)
            .map(Vec::as_slice)
            .unwrap_or(asset.content.as_bytes())
    }
}

/// What a sent file is, for the comparison with the manifest.
struct Sent<'a> {
    kind: FileKind,
    path: &'a str,
    content: &'a str,
    /// Assets only.
    encoding: Option<&'a str>,
    script: Option<&'a ScriptInput>,
}

fn sent_scripts(scripts: &[ScriptInput]) -> impl Iterator<Item = Sent<'_>> {
    scripts.iter().map(|s| Sent {
        kind: FileKind::Script,
        path: &s.filename,
        content: &s.script_content,
        encoding: None,
        script: Some(s),
    })
}

fn sent_files<'a>(
    resources: &'a [ResourceInput],
    assets: &'a [AssetInput],
) -> impl Iterator<Item = Sent<'a>> {
    resources
        .iter()
        .map(|r| Sent {
            kind: FileKind::Resource,
            path: &r.filename,
            content: &r.content,
            encoding: None,
            script: None,
        })
        .chain(assets.iter().map(|a| Sent {
            kind: FileKind::Asset,
            path: &a.filename,
            content: &a.content,
            encoding: Some(a.encoding.as_str()),
            script: None,
        }))
}

fn mismatch(path: &str, kind: &str, reason: &'static str) -> Refusal {
    refusal(
        422,
        "content_file_mismatch",
        match reason {
            "not_in_manifest" => format!("the {kind} {path:?} is not part of the verified version"),
            "missing" => format!("the {kind} {path:?} of the verified version was not sent"),
            _ => format!("the {kind} {path:?} differs from the verified version ({reason})"),
        },
        json!({"path": path, "kind": kind, "reason": reason}),
    )
}

/// Whether `bytes` are what `digest` is of; the reason when not (a length
/// is compared before the digest).
fn compare(digest: &Digest, bytes: &[u8]) -> Result<(), &'static str> {
    if digest.length != bytes.len() as u64 {
        return Err("length");
    }
    if digest.sha256 != sha256_hex(bytes) {
        return Err("digest");
    }
    Ok(())
}

/// The raw bytes of canonical base64 (RFC 4648, padded, no line breaks, no
/// stray bits): the one spelling the Control Plane stores.
fn canonical_base64(text: &str) -> Option<Vec<u8>> {
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine.decode(text.as_bytes()).ok()?;
    (engine.encode(&bytes) == text).then_some(bytes)
}

/// Steps 1 and 2.
fn verify_manifest(text: &str, signed_hash: &str) -> Result<(String, Manifest), Refusal> {
    let computed = sha256_hex(text.as_bytes());
    if computed != signed_hash {
        return Err(refusal(
            422,
            "content_hash_mismatch",
            "the content manifest does not have the content hash the token was signed for",
            json!({"expected": signed_hash, "computed": computed}),
        ));
    }
    let manifest = manifest::parse(text).map_err(|e| {
        refusal(
            422,
            "content_manifest_invalid",
            format!("the content manifest does not parse: {}", e.message),
            json!({"line": e.line}),
        )
    })?;
    Ok((computed, manifest))
}

/// Step 3: each (field, the request's value).
fn verify_fields(m: &Manifest, fields: &[(&str, &str)]) -> Result<(), Refusal> {
    for (name, value) in fields {
        let reason = match m.field(name) {
            None => "absent",
            Some(d) => match compare(d, value.as_bytes()) {
                Ok(()) => continue,
                Err(reason) => reason,
            },
        };
        return Err(mismatch(name, "field", reason));
    }
    Ok(())
}

/// Steps 4 and 5 over the sent files; `needed` says which manifest files must
/// have been sent. Returns every asset's raw bytes.
fn verify_files<'a>(
    m: &Manifest,
    sent: impl Iterator<Item = Sent<'a>>,
    needed: impl Fn(FileKind, &str) -> bool,
) -> Result<HashMap<String, Vec<u8>>, Refusal> {
    let sent: Vec<Sent<'a>> = sent.collect();
    for f in &sent {
        if let Err(r) = paths::check(f.path) {
            return Err(refusal(
                422,
                "content_path_refused",
                format!("the path {:?} is not in normal form: {}", f.path, r.message),
                json!({"path": f.path, "reason": r.reason}),
            ));
        }
    }
    let all: Vec<&str> = sent.iter().map(|f| f.path).collect();
    if let Some((path, r)) = paths::first_collision(&all) {
        return Err(refusal(
            422,
            "content_path_refused",
            format!("the path {path:?} collides with another: {}", r.message),
            json!({"path": path, "reason": r.reason}),
        ));
    }
    let mut assets = HashMap::new();
    for f in &sent {
        let kind = f.kind.as_str();
        let Some(entry) = m.file(f.kind, f.path) else {
            return Err(mismatch(f.path, kind, "not_in_manifest"));
        };
        let decoded;
        let bytes: &[u8] = match f.encoding {
            None => f.content.as_bytes(),
            Some(encoding) => {
                if entry.encoding.as_deref() != Some(encoding) {
                    return Err(mismatch(f.path, kind, "encoding"));
                }
                if encoding == "base64" {
                    decoded = canonical_base64(f.content)
                        .ok_or_else(|| mismatch(f.path, kind, "encoding"))?;
                    &decoded
                } else {
                    f.content.as_bytes()
                }
            }
        };
        compare(&entry.digest, bytes).map_err(|reason| mismatch(f.path, kind, reason))?;
        if let Some(s) = f.script {
            if entry.language.as_deref() != Some(s.language.as_str()) {
                return Err(mismatch(f.path, kind, "language"));
            }
            if entry.execution_mode.as_deref() != Some(s.execution_mode.as_str()) {
                return Err(mismatch(f.path, kind, "execution_mode"));
            }
        }
        if f.kind == FileKind::Asset {
            assets.insert(f.path.to_string(), bytes.to_vec());
        }
    }
    for entry in &m.files {
        if needed(entry.kind, &entry.path)
            && !sent
                .iter()
                .any(|f| f.kind == entry.kind && f.path == entry.path)
        {
            return Err(mismatch(&entry.path, entry.kind.as_str(), "missing"));
        }
    }
    Ok(assets)
}

/// Verify an `execute` request: the version it names, every file of it, and
/// its SKILL.md body.
pub fn verify_execute(req: &ExecuteRequest, signed_hash: &str) -> Result<Verified, Refusal> {
    let (content_hash, manifest) = verify_manifest(&req.content_manifest, signed_hash)?;
    verify_fields(
        &manifest,
        &[
            ("name", &req.skill_name),
            ("version", &req.skill_version),
            ("description", &req.skill_description),
            ("skill_md_content", &req.skill_md_content),
        ],
    )?;
    let asset_bytes = verify_files(
        &manifest,
        sent_scripts(&req.scripts).chain(sent_files(&req.resources, &req.assets)),
        |_, _| true,
    )?;
    Ok(Verified {
        content_hash,
        manifest,
        asset_bytes,
    })
}

/// Verify a `scan` request: the canonical SKILL.md (the manifest's
/// `skill_md`, which the scanner reads), every field the manifest covers that
/// the request carries (name, version, description, body) and every file of
/// the version, as for `execute` (the scanner reads all of it). The scan reads each asset's verified raw
/// bytes ([`Verified::asset`]), the bytes the manifest's bundle hashes.
pub fn verify_scan(req: &crate::scan::ScanRequest, signed_hash: &str) -> Result<Verified, Refusal> {
    let (content_hash, manifest) = verify_manifest(&req.content_manifest, signed_hash)?;
    // The SKILL.md the scanner reads is the bundle's: the manifest's line.
    match &manifest.skill_md {
        None => return Err(mismatch("SKILL.md", "skill_md", "not_in_manifest")),
        Some(d) => {
            compare(d, req.skill_md.as_bytes())
                .map_err(|reason| mismatch("SKILL.md", "skill_md", reason))?;
        }
    }
    verify_fields(
        &manifest,
        &[
            ("name", &req.skill_name),
            ("version", &req.skill_version),
            ("description", &req.skill_description),
            ("skill_md_content", &req.skill_md_content),
        ],
    )?;
    let asset_bytes = verify_files(
        &manifest,
        sent_scripts(&req.scripts).chain(sent_files(&req.resources, &req.assets)),
        |_, _| true,
    )?;
    Ok(Verified {
        content_hash,
        manifest,
        asset_bytes,
    })
}

/// Verify a `run_script` request: the version it names, the one script and
/// every resource and asset of the version.
pub fn verify_run_script(req: &RunScriptRequest, signed_hash: &str) -> Result<Verified, Refusal> {
    let (content_hash, manifest) = verify_manifest(&req.content_manifest, signed_hash)?;
    verify_fields(
        &manifest,
        &[("name", &req.skill_name), ("version", &req.skill_version)],
    )?;
    let script = &req.script;
    let asset_bytes = verify_files(
        &manifest,
        sent_scripts(std::slice::from_ref(script)).chain(sent_files(&req.resources, &req.assets)),
        |kind, path| match kind {
            FileKind::Script => path == script.filename,
            FileKind::Resource | FileKind::Asset => true,
        },
    )?;
    Ok(Verified {
        content_hash,
        manifest,
        asset_bytes,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::manifest::Builder;

    pub fn sha(s: &str) -> String {
        sha256_hex(s.as_bytes())
    }

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// A version: a script, a resource, a text asset and a binary asset in
    /// folders, egress to one host, and its manifest (format 2).
    pub fn manifest_builder() -> Builder {
        let mut b = Builder::new("n", "1.0.0", "d", "# md")
            .script("scripts/run.py", "print(1)", "PYTHON", "SANDBOX")
            .resource("references/policy.md", "alpha")
            .asset("assets/logo.txt", b"alpha", "utf-8")
            .asset("assets/logo.png", PNG, "base64");
        b.skill_md = Some(b"---\nname: \"n\"\ndescription: \"d\"\n---\n# md".to_vec());
        b.sidecar = Some(b"format: brutor.skill/1\nversion: \"1.0.0\"\n".to_vec());
        b.egress_lines = vec!["egress host api.example.com 443".into()];
        b
    }

    pub fn version() -> (ExecuteRequest, String) {
        let manifest = manifest_builder().text();
        let req = ExecuteRequest {
            skill_id: "s".into(),
            skill_name: "n".into(),
            skill_version: "1.0.0".into(),
            skill_description: "d".into(),
            execution_id: "e".into(),
            tenant_id: "t".into(),
            skill_md_content: "# md".into(),
            content_manifest: manifest.clone(),
            input_params: None,
            scripts: vec![ScriptInput {
                filename: "scripts/run.py".into(),
                language: "PYTHON".into(),
                execution_mode: "SANDBOX".into(),
                script_content: "print(1)".into(),
            }],
            assets: vec![
                AssetInput {
                    filename: "assets/logo.png".into(),
                    content: b64(PNG),
                    encoding: "base64".into(),
                },
                AssetInput {
                    filename: "assets/logo.txt".into(),
                    content: "alpha".into(),
                    encoding: "utf-8".into(),
                },
            ],
            resources: vec![ResourceInput {
                filename: "references/policy.md".into(),
                content: "alpha".into(),
            }],
        };
        let hash = sha(&manifest);
        (req, hash)
    }

    fn code(r: Result<Verified, Refusal>) -> (&'static str, Map<String, Value>) {
        let r = r.expect_err("refused");
        (r.code, r.details)
    }

    #[test]
    fn the_version_as_sent_verifies_and_an_asset_is_its_raw_bytes() {
        let (req, hash) = version();
        let v = verify_execute(&req, &hash).unwrap();
        assert_eq!(v.content_hash, hash);
        assert_eq!(v.manifest.egress.len(), 1);
        assert_eq!(v.asset_bytes["assets/logo.png"], PNG);
        assert_eq!(v.asset(&req.assets[0]), PNG);
        assert_eq!(v.asset(&req.assets[1]), b"alpha");
    }

    #[test]
    fn a_manifest_with_another_hash_is_refused_with_both_hashes() {
        let (req, _) = version();
        let (c, d) = code(verify_execute(&req, &"0".repeat(64)));
        assert_eq!(c, "content_hash_mismatch");
        assert_eq!(d["expected"], "0".repeat(64));
        assert_eq!(d["computed"], sha(&req.content_manifest));
    }

    #[test]
    fn a_format_1_manifest_is_refused_even_when_its_hash_is_signed() {
        let (mut req, _) = version();
        req.content_manifest = format!(
            "brutor-skill-manifest 1\nskill_md {}\ndescription {}\nrisk_classes undeclared\n\
egress host api.example.com 443\nscript PYTHON SANDBOX {} scripts/run.py\n",
            sha("# md"),
            sha("d"),
            sha("print(1)")
        );
        let hash = sha(&req.content_manifest);
        let (c, d) = code(verify_execute(&req, &hash));
        assert_eq!(c, "content_manifest_invalid");
        assert_eq!(d["line"], 1);
    }

    #[test]
    fn a_manifest_that_does_not_parse_is_refused_with_its_line() {
        let (mut req, _) = version();
        req.content_manifest = req.content_manifest.replace("egress host", "egress hots");
        let hash = sha(&req.content_manifest);
        let (c, d) = code(verify_execute(&req, &hash));
        assert_eq!(c, "content_manifest_invalid");
        // The egress line: an unknown egress kind.
        assert_eq!(d["line"], 13);
    }

    #[test]
    fn every_difference_from_the_manifest_is_refused() {
        let flipped = {
            let mut p = PNG.to_vec();
            p[3] ^= 1;
            b64(&p)
        };
        let longer = b64(&[PNG, b"\x00"].concat());
        type Change = Box<dyn Fn(&mut ExecuteRequest)>;
        let cases: Vec<(Change, &str, &str, &str)> = vec![
            (
                Box::new(|r| r.scripts[0].script_content = "print(2)".into()),
                "scripts/run.py",
                "script",
                "digest",
            ),
            (
                Box::new(|r| r.scripts[0].script_content = "print(1) ".into()),
                "scripts/run.py",
                "script",
                "length",
            ),
            (
                Box::new(|r| r.scripts[0].language = "BASH".into()),
                "scripts/run.py",
                "script",
                "language",
            ),
            (
                Box::new(|r| r.scripts[0].execution_mode = "TRUSTED".into()),
                "scripts/run.py",
                "script",
                "execution_mode",
            ),
            (
                // One flipped byte of a binary asset.
                Box::new(move |r| r.assets[0].content = flipped.clone()),
                "assets/logo.png",
                "asset",
                "digest",
            ),
            (
                Box::new(move |r| r.assets[0].content = longer.clone()),
                "assets/logo.png",
                "asset",
                "length",
            ),
            (
                // The base64 text sent as if it were the file.
                Box::new(|r| r.assets[0].encoding = "utf-8".into()),
                "assets/logo.png",
                "asset",
                "encoding",
            ),
            (
                // The same bytes in a spelling that is not canonical.
                Box::new(|r| r.assets[0].content = format!("{}\n", r.assets[0].content)),
                "assets/logo.png",
                "asset",
                "encoding",
            ),
            (
                Box::new(|r| r.resources[0].content = "beta!".into()),
                "references/policy.md",
                "resource",
                "digest",
            ),
            (
                Box::new(|r| {
                    r.scripts.clear();
                }),
                "scripts/run.py",
                "script",
                "missing",
            ),
            (
                Box::new(|r| {
                    r.assets.clear();
                }),
                "assets/logo.png",
                "asset",
                "missing",
            ),
            (
                Box::new(|r| {
                    r.resources.push(ResourceInput {
                        filename: "extra.md".into(),
                        content: "x".into(),
                    })
                }),
                "extra.md",
                "resource",
                "not_in_manifest",
            ),
            (
                // The right content, filed as the wrong kind.
                Box::new(|r| {
                    let a = r.assets.remove(1);
                    r.resources.push(ResourceInput {
                        filename: a.filename,
                        content: a.content,
                    });
                }),
                "assets/logo.txt",
                "resource",
                "not_in_manifest",
            ),
            (
                Box::new(|r| r.skill_md_content = "# mx".into()),
                "skill_md_content",
                "field",
                "digest",
            ),
            (
                Box::new(|r| r.skill_description = "other".into()),
                "description",
                "field",
                "length",
            ),
            (
                Box::new(|r| r.skill_version = "1.0.1".into()),
                "version",
                "field",
                "digest",
            ),
            (
                Box::new(|r| r.skill_name = "m".into()),
                "name",
                "field",
                "digest",
            ),
        ];
        for (change, path, kind, reason) in cases {
            let (mut req, hash) = version();
            change(&mut req);
            let (c, d) = code(verify_execute(&req, &hash));
            assert_eq!(c, "content_file_mismatch", "{path} {reason}");
            assert_eq!(
                (d["path"].as_str(), d["kind"].as_str(), d["reason"].as_str()),
                (Some(path), Some(kind), Some(reason))
            );
        }
    }

    #[test]
    fn a_path_out_of_normal_form_or_colliding_is_refused_before_the_manifest_is_consulted() {
        for (path, reason) in [
            ("../escape.py", "parent_segment"),
            ("/abs.py", "absolute"),
            ("a//b.py", "empty_segment"),
            ("e\u{301}.py", "not_nfc"),
            ("SKILL.md", "reserved"),
        ] {
            let (mut req, hash) = version();
            req.scripts[0].filename = path.into();
            let (c, d) = code(verify_execute(&req, &hash));
            assert_eq!(c, "content_path_refused", "{path}");
            assert_eq!(d["reason"], reason, "{path}");
        }
        let (mut req, hash) = version();
        req.resources.push(ResourceInput {
            filename: "SCRIPTS/other.py".into(),
            content: "x".into(),
        });
        let (c, d) = code(verify_execute(&req, &hash));
        assert_eq!(
            (c, d["reason"].as_str()),
            ("content_path_refused", Some("folder_spelling"))
        );
    }

    #[test]
    fn run_script_needs_its_script_and_every_resource_and_asset() {
        let (full, hash) = version();
        let mk = |full: &ExecuteRequest| RunScriptRequest {
            skill_id: "s".into(),
            skill_name: "n".into(),
            skill_version: "1.0.0".into(),
            execution_id: "e".into(),
            tenant_id: "t".into(),
            session_id: "c".into(),
            content_manifest: full.content_manifest.clone(),
            script: ScriptInput {
                filename: full.scripts[0].filename.clone(),
                language: full.scripts[0].language.clone(),
                execution_mode: full.scripts[0].execution_mode.clone(),
                script_content: full.scripts[0].script_content.clone(),
            },
            args: None,
            assets: full
                .assets
                .iter()
                .map(|a| AssetInput {
                    filename: a.filename.clone(),
                    content: a.content.clone(),
                    encoding: a.encoding.clone(),
                })
                .collect(),
            resources: vec![ResourceInput {
                filename: "references/policy.md".into(),
                content: "alpha".into(),
            }],
        };
        let v = verify_run_script(&mk(&full), &hash).unwrap();
        assert_eq!(v.asset_bytes["assets/logo.png"], PNG);
        let mut r = mk(&full);
        r.assets.clear();
        let (c, d) = code(verify_run_script(&r, &hash));
        assert_eq!(
            (c, d["reason"].as_str()),
            ("content_file_mismatch", Some("missing"))
        );
        let mut r = mk(&full);
        r.script.script_content = "import os".into();
        let (c, d) = code(verify_run_script(&r, &hash));
        assert_eq!(
            (c, d["reason"].as_str()),
            ("content_file_mismatch", Some("length"))
        );
        let mut r = mk(&full);
        r.script.filename = "scripts/other.py".into();
        let (c, d) = code(verify_run_script(&r, &hash));
        assert_eq!(
            (c, d["reason"].as_str()),
            ("content_file_mismatch", Some("not_in_manifest"))
        );
        let mut r = mk(&full);
        r.skill_version = "2.0.0".into();
        let (c, d) = code(verify_run_script(&r, &hash));
        assert_eq!(
            (c, d["path"].as_str(), d["reason"].as_str()),
            ("content_file_mismatch", Some("version"), Some("digest"))
        );
    }
}
