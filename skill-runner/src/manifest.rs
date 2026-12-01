// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A skill version's content manifest, format version 2, parsed byte-exactly.
//!
//! The Control Plane's database computes the manifest when a version leaves
//! draft (`brutor_skill_manifest`, defined in its
//! `app/services/agent_skill_identity.py`), and its SHA-256 is the version's
//! content hash. The Core Gateway signs that hash into the execution token
//! (claim `sha`) and sends the manifest with the files; the runner checks the
//! hash of the manifest, then every file against it, and takes the network
//! allow-list from it. No other format is accepted. The format (every line
//! ends with a line feed, the last one too):
//!
//! ```text
//! brutor-skill-manifest 2
//! field <column> <sha256> <length> | field <column> absent   one per FIELDS, in order
//! risk_classes undeclared | none | <class>[,<class>...]       sorted, no duplicates
//! egress cidr|host <destination> <port>[,<port>...]           zero or more, sorted bytewise
//! skill_md <sha256> <length> | skill_md absent                the canonical SKILL.md
//! sidecar <sha256> <length> | sidecar absent                  brutor.skill.yaml as exported
//! script <sha256> <length> <LANGUAGE> <EXECUTION_MODE> <attributes> <path>
//! resource <sha256> <length> <attributes> <path>
//! asset <sha256> <length> <ENCODING> <attributes> <path>
//! bundle sha256:<hex>
//! ```
//!
//! A digest is lowercase hex SHA-256 over the **exact bytes**, and a length
//! their number (decimal, no leading zeros): a script's or a resource's UTF-8
//! text, an asset's raw bytes (a `base64` one decoded). Files are sorted by
//! path within their kind. `bundle` is the SHA-256 of the bundle listing
//! (`brutor-skill-bundle 1`, then `<sha256> <length> <path>` for SKILL.md
//! and every file, sorted by path), which the parser recomputes from the
//! manifest's own lines and refuses when it differs. The parser refuses
//! anything else: format 1 or any other first line, a field out of order or
//! missing, an unknown kind, a malformed digest or length, a line out of
//! order, a duplicate path (case folded) or egress destination, a path not in
//! normal form, and data after the last line feed.

use std::net::IpAddr;

use crate::egress::{Destination, EgressRule};
use crate::paths;

/// The first line.
pub const HEADER: &str = "brutor-skill-manifest 2";
/// The first line of the bundle listing.
pub const BUNDLE_HEADER: &str = "brutor-skill-bundle 1";
/// The field columns, in the manifest's order (bytewise).
pub const FIELDS: [&str; 10] = [
    "allowed_tools",
    "compatibility",
    "description",
    "disclosure_mode",
    "gateway_config",
    "license",
    "metadata",
    "name",
    "skill_md_content",
    "version",
];
/// The fields a version always has.
const REQUIRED_FIELDS: [&str; 6] = [
    "description",
    "disclosure_mode",
    "gateway_config",
    "name",
    "skill_md_content",
    "version",
];
/// The path of SKILL.md in the bundle listing.
pub const SKILL_MD_PATH: &str = "SKILL.md";

/// The SHA-256 (lowercase hex) and the length of some bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    pub sha256: String,
    pub length: u64,
}

impl Digest {
    pub fn of(bytes: &[u8]) -> Self {
        Digest {
            sha256: sha256_hex(bytes),
            length: bytes.len() as u64,
        }
    }

    /// Whether `bytes` are the bytes this digest is of (length first).
    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.length == bytes.len() as u64 && self.sha256 == sha256_hex(bytes)
    }

    fn text(&self) -> String {
        format!("{} {}", self.sha256, self.length)
    }
}

/// One file of the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestFile {
    pub kind: FileKind,
    pub path: String,
    pub digest: Digest,
    /// The SHA-256 of the file's attributes (opaque to the runner).
    pub attributes: String,
    /// Scripts only.
    pub language: Option<String>,
    /// Scripts only.
    pub execution_mode: Option<String>,
    /// Assets only: `utf-8` or `base64`.
    pub encoding: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Script,
    Resource,
    Asset,
}

impl FileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Script => "script",
            FileKind::Resource => "resource",
            FileKind::Asset => "asset",
        }
    }
}

/// A parsed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Every field of `FIELDS`, in order; `None` is absent.
    pub fields: Vec<(&'static str, Option<Digest>)>,
    /// The declared tool-risk classes: `None` not declared, `Some([])`
    /// declared none.
    pub risk_classes: Option<Vec<String>>,
    pub egress: Vec<EgressRule>,
    /// The egress lines as written (for `render`).
    pub egress_lines: Vec<String>,
    pub skill_md: Option<Digest>,
    pub sidecar: Option<Digest>,
    pub files: Vec<ManifestFile>,
    /// `sha256:<hex>`.
    pub bundle: String,
}

impl Manifest {
    pub fn file(&self, kind: FileKind, path: &str) -> Option<&ManifestFile> {
        self.files.iter().find(|f| f.kind == kind && f.path == path)
    }

    /// The digest of a field (`None`: absent or not a field).
    pub fn field(&self, name: &str) -> Option<&Digest> {
        self.fields
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, d)| d.as_ref())
    }

    /// The (path, digest) of SKILL.md and every file: what the bundle lists.
    pub fn bundle_files(&self) -> Vec<(String, Digest)> {
        let mut out: Vec<(String, Digest)> = self
            .files
            .iter()
            .map(|f| (f.path.clone(), f.digest.clone()))
            .collect();
        if let Some(d) = &self.skill_md {
            out.push((SKILL_MD_PATH.to_string(), d.clone()));
        }
        out
    }

    /// The manifest's text: `parse(&m.render()) == Ok(m)`.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(HEADER);
        out.push('\n');
        for (name, digest) in &self.fields {
            out.push_str(&opt_line(&format!("field {name}"), digest.as_ref()));
        }
        out.push_str("risk_classes ");
        match &self.risk_classes {
            None => out.push_str("undeclared"),
            Some(c) if c.is_empty() => out.push_str("none"),
            Some(c) => out.push_str(&c.join(",")),
        }
        out.push('\n');
        for line in &self.egress_lines {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(&opt_line("skill_md", self.skill_md.as_ref()));
        out.push_str(&opt_line("sidecar", self.sidecar.as_ref()));
        for f in &self.files {
            let middle = match f.kind {
                FileKind::Script => format!(
                    "{} {} ",
                    f.language.as_deref().unwrap_or(""),
                    f.execution_mode.as_deref().unwrap_or("")
                ),
                FileKind::Resource => String::new(),
                FileKind::Asset => format!("{} ", f.encoding.as_deref().unwrap_or("")),
            };
            out.push_str(&format!(
                "{} {} {middle}{} {}\n",
                f.kind.as_str(),
                f.digest.text(),
                f.attributes,
                f.path
            ));
        }
        out.push_str(&format!("bundle {}\n", self.bundle));
        out
    }
}

fn opt_line(prefix: &str, digest: Option<&Digest>) -> String {
    match digest {
        Some(d) => format!("{prefix} {}\n", d.text()),
        None => format!("{prefix} absent\n"),
    }
}

/// The bundle digest (`sha256:<hex>`) of (path, digest): SKILL.md and every
/// file, in any order.
pub fn bundle_digest(files: &[(String, Digest)]) -> String {
    let mut rows: Vec<&(String, Digest)> = files.iter().collect();
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut listing = String::from(BUNDLE_HEADER);
    listing.push('\n');
    for (path, d) in rows {
        listing.push_str(&format!("{} {path}\n", d.text()));
    }
    format!("sha256:{}", sha256_hex(listing.as_bytes()))
}

/// Why a manifest does not parse: the 1-based line and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError {
    pub line: usize,
    pub message: String,
}

fn err(line: usize, message: impl Into<String>) -> ManifestError {
    ManifestError {
        line,
        message: message.into(),
    }
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_length(s: &str) -> Option<u64> {
    let canonical = !s.is_empty()
        && s.len() <= 16
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if canonical { s.parse().ok() } else { None }
}

fn parse_digest(sha: &str, length: &str) -> Result<Digest, String> {
    if !is_digest(sha) {
        return Err("not a lowercase hex SHA-256 digest".into());
    }
    let length =
        parse_length(length).ok_or("not a length (decimal, no leading zeros)".to_string())?;
    Ok(Digest {
        sha256: sha.to_string(),
        length,
    })
}

fn parse_optional(rest: &str, what: &str) -> Result<Option<Digest>, String> {
    if rest == "absent" {
        return Ok(None);
    }
    match rest.split(' ').collect::<Vec<_>>()[..] {
        [sha, length] => parse_digest(sha, length).map(Some),
        _ => Err(format!(
            "expected '{what} <sha256> <length>' or '{what} absent'"
        )),
    }
}

/// The tool-risk classes a version may declare.
pub const RISK_CLASSES: [&str; 4] = ["destructive", "idempotent", "open_world", "read_only"];

fn parse_risk(value: &str) -> Result<Option<Vec<String>>, String> {
    match value {
        "undeclared" => Ok(None),
        "none" => Ok(Some(Vec::new())),
        list => {
            let mut out: Vec<String> = Vec::new();
            for class in list.split(',') {
                if !RISK_CLASSES.contains(&class) {
                    return Err(format!("an unknown risk class {class:?}"));
                }
                if out.last().is_some_and(|last| last.as_str() >= class) {
                    return Err("risk classes are not sorted without duplicates".into());
                }
                out.push(class.to_string());
            }
            Ok(Some(out))
        }
    }
}

const LANGUAGES: [&str; 4] = ["PYTHON", "JAVASCRIPT", "TYPESCRIPT", "BASH"];
const MODES: [&str; 3] = ["SANDBOX", "TRUSTED", "DISABLED"];
/// How an asset is stored and sent.
pub const ENCODINGS: [&str; 2] = ["utf-8", "base64"];

/// Parse `text` (format version 2).
pub fn parse(text: &str) -> Result<Manifest, ManifestError> {
    let Some(body) = text.strip_suffix('\n') else {
        let line = text.split('\n').count();
        return Err(err(line, "the manifest does not end with a line feed"));
    };
    let lines: Vec<&str> = body.split('\n').collect();
    let at = |n: usize| -> Result<&str, ManifestError> {
        lines
            .get(n - 1)
            .copied()
            .ok_or_else(|| err(n, "the manifest ends early"))
    };

    if lines[0] != HEADER {
        return Err(err(
            1,
            if lines[0].starts_with("brutor-skill-manifest ") {
                "an unknown manifest format version"
            } else {
                "not a skill content manifest"
            },
        ));
    }
    let mut n = 1;
    let mut fields: Vec<(&'static str, Option<Digest>)> = Vec::with_capacity(FIELDS.len());
    for name in FIELDS {
        n += 1;
        let prefix = format!("field {name} ");
        let rest = at(n)?
            .strip_prefix(prefix.as_str())
            .ok_or_else(|| err(n, format!("expected the line 'field {name} ...'")))?;
        let digest = parse_optional(rest, &format!("field {name}")).map_err(|m| err(n, m))?;
        if digest.is_none() && REQUIRED_FIELDS.contains(&name) {
            return Err(err(n, format!("the field {name} is never absent")));
        }
        fields.push((name, digest));
    }

    n += 1;
    let value = at(n)?
        .strip_prefix("risk_classes ")
        .ok_or_else(|| err(n, "expected 'risk_classes undeclared|none|<classes>'"))?;
    let risk_classes = parse_risk(value).map_err(|m| err(n, m))?;

    let mut egress: Vec<EgressRule> = Vec::new();
    let mut egress_lines: Vec<String> = Vec::new();
    n += 1;
    while let Some(rest) = at(n)?.strip_prefix("egress ") {
        let line = at(n)?;
        if egress_lines
            .last()
            .is_some_and(|p| p.as_bytes() >= line.as_bytes())
        {
            return Err(err(n, "egress lines out of order"));
        }
        let rule = parse_egress(rest).map_err(|m| err(n, m))?;
        if egress.iter().any(|r| r.destination == rule.destination) {
            return Err(err(n, "a duplicate egress destination"));
        }
        egress.push(rule);
        egress_lines.push(line.to_string());
        n += 1;
    }

    let skill_md = parse_optional(
        at(n)?.strip_prefix("skill_md ").ok_or_else(|| {
            err(
                n,
                "expected 'skill_md <sha256> <length>' or 'skill_md absent'",
            )
        })?,
        "skill_md",
    )
    .map_err(|m| err(n, m))?;
    n += 1;
    let sidecar = parse_optional(
        at(n)?.strip_prefix("sidecar ").ok_or_else(|| {
            err(
                n,
                "expected 'sidecar <sha256> <length>' or 'sidecar absent'",
            )
        })?,
        "sidecar",
    )
    .map_err(|m| err(n, m))?;

    let mut files: Vec<ManifestFile> = Vec::new();
    let mut folded_paths: Vec<String> = Vec::new();
    let mut kind = FileKind::Script;
    let mut previous: Option<String> = None;
    n += 1;
    loop {
        let line = at(n)?;
        if line.starts_with("bundle ") {
            break;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let this = match word {
            "script" => FileKind::Script,
            "resource" => FileKind::Resource,
            "asset" => FileKind::Asset,
            _ => return Err(err(n, format!("an unknown kind {word:?}"))),
        };
        if this < kind {
            return Err(err(n, "a line out of order (kinds come in a fixed order)"));
        }
        if this != kind {
            kind = this;
            previous = None;
        }
        let file = parse_file(this, rest).map_err(|m| err(n, m))?;
        if previous
            .as_deref()
            .is_some_and(|p| p.as_bytes() >= file.path.as_bytes())
        {
            return Err(err(
                n,
                format!("{} lines out of order by path", this.as_str()),
            ));
        }
        let folded = paths::casefold(&file.path);
        if folded_paths.contains(&folded) {
            return Err(err(n, "a duplicate path (case folded)"));
        }
        folded_paths.push(folded);
        previous = Some(file.path.clone());
        files.push(file);
        n += 1;
    }

    let line = at(n)?;
    let bundle = line
        .strip_prefix("bundle sha256:")
        .filter(|hex| is_digest(hex))
        .ok_or_else(|| err(n, "expected 'bundle sha256:<hex>'"))?;
    if n != lines.len() {
        return Err(err(n + 1, "data after the bundle line"));
    }
    let m = Manifest {
        fields,
        risk_classes,
        egress,
        egress_lines,
        skill_md,
        sidecar,
        files,
        bundle: format!("sha256:{bundle}"),
    };
    if bundle_digest(&m.bundle_files()) != m.bundle {
        return Err(err(
            n,
            "the bundle digest is not the digest of the manifest's files",
        ));
    }
    Ok(m)
}

fn parse_file(kind: FileKind, rest: &str) -> Result<ManifestFile, String> {
    let words = match kind {
        FileKind::Script => 5,
        FileKind::Resource => 3,
        FileKind::Asset => 4,
    };
    let parts: Vec<&str> = rest.splitn(words + 1, ' ').collect();
    if parts.len() != words + 1 || parts[words].is_empty() {
        return Err(format!("a {} line is incomplete", kind.as_str()));
    }
    let digest = parse_digest(parts[0], parts[1])?;
    let (mut language, mut execution_mode, mut encoding) = (None, None, None);
    match kind {
        FileKind::Script => {
            if !LANGUAGES.contains(&parts[2]) {
                return Err(format!("an unknown script language {:?}", parts[2]));
            }
            if !MODES.contains(&parts[3]) {
                return Err(format!("an unknown execution mode {:?}", parts[3]));
            }
            language = Some(parts[2].to_string());
            execution_mode = Some(parts[3].to_string());
        }
        FileKind::Asset => {
            if !ENCODINGS.contains(&parts[2]) {
                return Err(format!("an unknown asset encoding {:?}", parts[2]));
            }
            encoding = Some(parts[2].to_string());
        }
        FileKind::Resource => {}
    }
    let attributes = parts[words - 1];
    if !is_digest(attributes) {
        return Err("the attributes are not a lowercase hex SHA-256 digest".to_string());
    }
    let path = parts[words];
    paths::check(path).map_err(|r| format!("the path is not in normal form: {}", r.message))?;
    Ok(ManifestFile {
        kind,
        path: path.to_string(),
        digest,
        attributes: attributes.to_string(),
        language,
        execution_mode,
        encoding,
    })
}

fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    let mut ports: Vec<u16> = Vec::new();
    for p in s.split(',') {
        let valid = !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && !p.starts_with('0')
            && p.len() <= 5;
        let port: u32 = if valid { p.parse().unwrap_or(0) } else { 0 };
        if port == 0 || port > 65535 {
            return Err(format!("{p:?} is not a port (1-65535, decimal)"));
        }
        let port = port as u16;
        if ports.last().is_some_and(|last| *last >= port) {
            return Err("ports are not in ascending order".to_string());
        }
        ports.push(port);
    }
    Ok(ports)
}

fn parse_egress(rest: &str) -> Result<EgressRule, String> {
    let mut parts = rest.split(' ');
    let (Some(kind), Some(target), Some(ports), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("expected 'egress host|cidr <destination> <ports>'".to_string());
    };
    let ports = parse_ports(ports)?;
    let destination = match kind {
        "host" => Destination::parse_host(target)?,
        "cidr" => Destination::parse_cidr(target)?,
        _ => return Err(format!("an unknown egress kind {kind:?}")),
    };
    Ok(EgressRule { destination, ports })
}

/// Whether `ip` is a literal the manifest's host rules may never name.
pub fn is_ip_literal(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

/// Builds a manifest the way the Control Plane's database does, from the
/// version's values: for the runner's tests and its callers' fixtures.
#[derive(Debug, Clone, Default)]
pub struct Builder {
    /// (field, its text); a field not given is absent.
    pub fields: Vec<(&'static str, String)>,
    pub risk_classes: Option<Vec<String>>,
    /// `egress ...` lines.
    pub egress_lines: Vec<String>,
    pub skill_md: Option<Vec<u8>>,
    /// The stored `brutor.skill.yaml` (without its `bundle_digest` line).
    pub sidecar: Option<Vec<u8>>,
    /// (kind, path, bytes, attributes digest, language/mode or encoding).
    pub files: Vec<BuilderFile>,
}

#[derive(Debug, Clone)]
pub struct BuilderFile {
    pub kind: FileKind,
    pub path: String,
    pub bytes: Vec<u8>,
    pub attributes: String,
    pub language: Option<String>,
    pub execution_mode: Option<String>,
    pub encoding: Option<String>,
}

impl Builder {
    /// A version with the required fields.
    pub fn new(name: &str, version: &str, description: &str, body: &str) -> Self {
        Builder {
            fields: vec![
                ("description", description.to_string()),
                ("disclosure_mode", "PROGRESSIVE".to_string()),
                ("gateway_config", "{}".to_string()),
                ("name", name.to_string()),
                ("skill_md_content", body.to_string()),
                ("version", version.to_string()),
            ],
            ..Default::default()
        }
    }

    pub fn script(mut self, path: &str, content: &str, language: &str, mode: &str) -> Self {
        self.files.push(BuilderFile {
            kind: FileKind::Script,
            path: path.into(),
            bytes: content.as_bytes().to_vec(),
            attributes: sha256_hex(b"{\"args_schema\": null, \"description\": null}"),
            language: Some(language.into()),
            execution_mode: Some(mode.into()),
            encoding: None,
        });
        self
    }

    pub fn resource(mut self, path: &str, content: &str) -> Self {
        self.files.push(BuilderFile {
            kind: FileKind::Resource,
            path: path.into(),
            bytes: content.as_bytes().to_vec(),
            attributes: sha256_hex(b"{\"mime_type\": null, \"resource_type\": \"REFERENCE\"}"),
            language: None,
            execution_mode: None,
            encoding: None,
        });
        self
    }

    pub fn asset(mut self, path: &str, bytes: &[u8], encoding: &str) -> Self {
        self.files.push(BuilderFile {
            kind: FileKind::Asset,
            path: path.into(),
            bytes: bytes.to_vec(),
            attributes: sha256_hex(
                b"{\"mime_type\": null, \"asset_type\": \"DATA\", \"description\": null, \"vars_schema\": null}",
            ),
            language: None,
            execution_mode: None,
            encoding: Some(encoding.into()),
        });
        self
    }

    pub fn build(&self) -> Manifest {
        let fields = FIELDS
            .iter()
            .map(|name| {
                let value = self.fields.iter().find(|(n, _)| n == name);
                (*name, value.map(|(_, v)| Digest::of(v.as_bytes())))
            })
            .collect();
        let mut files: Vec<ManifestFile> = self
            .files
            .iter()
            .map(|f| ManifestFile {
                kind: f.kind,
                path: f.path.clone(),
                digest: Digest::of(&f.bytes),
                attributes: f.attributes.clone(),
                language: f.language.clone(),
                execution_mode: f.execution_mode.clone(),
                encoding: f.encoding.clone(),
            })
            .collect();
        files.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.path.as_bytes().cmp(b.path.as_bytes()))
        });
        let mut egress_lines = self.egress_lines.clone();
        egress_lines.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut m = Manifest {
            fields,
            risk_classes: self.risk_classes.clone(),
            egress: Vec::new(),
            egress_lines,
            skill_md: self.skill_md.as_deref().map(Digest::of),
            sidecar: None,
            files,
            bundle: String::new(),
        };
        m.bundle = bundle_digest(&m.bundle_files());
        m.sidecar = self.sidecar.as_ref().map(|stored| {
            let mut exported = stored.clone();
            exported.extend_from_slice(format!("bundle_digest: \"{}\"\n", m.bundle).as_bytes());
            Digest::of(&exported)
        });
        // Parse the rendering so the egress rules are the parser's.
        parse(&m.render()).expect("the builder makes a valid manifest")
    }

    /// The manifest's text.
    pub fn text(&self) -> String {
        self.build().render()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The Control Plane's golden version (`tests/test_skill_identity_v2.py`,
    /// computed there by Postgres): SKILL.md and brutor.skill.yaml as its one
    /// renderer writes them, a script and a binary asset.
    pub const GOLDEN_SKILL_MD: &str =
        "---\nname: \"golden-skill\"\ndescription: \"Says hello.\"\n---\n# Hello\n";
    pub const GOLDEN_SIDECAR: &str =
        "format: brutor.skill/1\nversion: \"1.2.3\"\ndisclosure_mode: progressive\n";
    pub const GOLDEN_PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    pub const GOLDEN_MANIFEST: &str = "brutor-skill-manifest 2\n\
field allowed_tools absent\n\
field compatibility absent\n\
field description 2ac4c777b14feca59a8f815388b1ea012e9c71ce1c789bd9281b50ef5b618600 11\n\
field disclosure_mode 6296b289899c5978a456612722e33b3c60af4c1fe616628331bf536b2eb8a291 11\n\
field gateway_config 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a 2\n\
field license absent\n\
field metadata absent\n\
field name ec4c2a4c4bf69cd0148d177a8bfce9945eda2bcabcc71dc885eb3fd4217d6b00 12\n\
field skill_md_content 90f8ec5669cd34183b9b0fdf8b94f5efb4c3672876330f4aa76088c2b4ad17be 8\n\
field version c47f5b18b8a430e698b9fe15e51f6119984e78334bcf3f45e210d30c37ef2f9e 5\n\
risk_classes undeclared\n\
skill_md 792b272e74f55fe4b6c555f411c902673ad1adf5508ec5cbdbce5bbc3a2c6f6f 64\n\
sidecar 93715f35e7b26b55ca5c0660e8934e6266a5677ac4bec12b978b428fcc89d328 158\n\
script cc42155088fca5730758db72b2a5bca33112a941dfaa2d43098ec422ce4ea213 9 PYTHON SANDBOX e1c2d0c962bd88291b1c039b008fbcb312594ebc3fd4bf5e43bd64dcd7325ed2 scripts/run.py\n\
asset 02a3e298f1533f62558c58e4c70edcab9af5a50d62d925fd5390942020fb0fb8 16 base64 1872bf2a0eb83c7207d769a67fb12e505bb0671ae88aa180f48c5fc8fc5912ba assets/logo.png\n\
bundle sha256:510e5687803edaf45aa9bf221296b16d316c0ee2e915de111481206d54272494\n";
    pub const GOLDEN_HASH: &str =
        "b4865a0afab93e95d31b91391addd7e67499394c8863512df49db55e8395dade";

    fn golden_builder() -> Builder {
        let mut b = Builder::new("golden-skill", "1.2.3", "Says hello.", "# Hello\n");
        b.skill_md = Some(GOLDEN_SKILL_MD.as_bytes().to_vec());
        b.sidecar = Some(GOLDEN_SIDECAR.as_bytes().to_vec());
        b.files.push(BuilderFile {
            kind: FileKind::Script,
            path: "scripts/run.py".into(),
            bytes: b"print(1)\n".to_vec(),
            attributes: sha256_hex(b"{\"args_schema\": null, \"description\": null}"),
            language: Some("PYTHON".into()),
            execution_mode: Some("SANDBOX".into()),
            encoding: None,
        });
        b.files.push(BuilderFile {
            kind: FileKind::Asset,
            path: "assets/logo.png".into(),
            bytes: GOLDEN_PNG.to_vec(),
            attributes: sha256_hex(
                b"{\"mime_type\": \"image/png\", \"asset_type\": \"IMAGE\", \"description\": null, \"vars_schema\": null}",
            ),
            language: None,
            execution_mode: None,
            encoding: Some("base64".into()),
        });
        b
    }

    /// Python (the Control Plane's reader and Postgres) and Rust agree on the
    /// bytes: the same inputs give the golden manifest and its hash.
    #[test]
    fn the_control_planes_golden_manifest_is_what_the_runner_computes() {
        assert_eq!(sha256_hex(GOLDEN_MANIFEST.as_bytes()), GOLDEN_HASH);
        assert_eq!(golden_builder().text(), GOLDEN_MANIFEST);
        let m = parse(GOLDEN_MANIFEST).unwrap();
        assert_eq!(m.render(), GOLDEN_MANIFEST);
        assert_eq!(
            m.field("name"),
            Some(&Digest::of(b"golden-skill")),
            "name is a field"
        );
        assert_eq!(m.field("license"), None);
        let asset = m.file(FileKind::Asset, "assets/logo.png").unwrap();
        assert!(asset.digest.matches(GOLDEN_PNG));
        assert_eq!(asset.encoding.as_deref(), Some("base64"));
        assert_eq!(
            m.bundle,
            "sha256:510e5687803edaf45aa9bf221296b16d316c0ee2e915de111481206d54272494"
        );
    }

    /// A renderer that differs from the Control Plane's by one byte (here,
    /// SKILL.md without its final line feed) gives another manifest and
    /// another hash: the runner never verifies it as the golden version.
    #[test]
    fn a_renderer_that_differs_by_one_byte_gives_another_hash() {
        let mut b = golden_builder();
        b.skill_md = Some(GOLDEN_SKILL_MD.trim_end().as_bytes().to_vec());
        assert_ne!(sha256_hex(b.text().as_bytes()), GOLDEN_HASH);
        let mut b = golden_builder();
        b.sidecar = Some(GOLDEN_SIDECAR.replace("1.2.3", "1.2.4").into_bytes());
        assert_ne!(sha256_hex(b.text().as_bytes()), GOLDEN_HASH);
    }

    /// The shape of a full version: egress, every kind of file, risk classes.
    pub fn full_manifest() -> String {
        let mut b = Builder::new("n", "1.0.0", "d", "# md")
            .script("scripts/run.py", "print(1)", "PYTHON", "SANDBOX")
            .resource("references/policy.md", "alpha")
            .asset("assets/logo.txt", b"alpha", "utf-8");
        b.skill_md = Some(b"---\nname: \"n\"\ndescription: \"d\"\n---\n# md".to_vec());
        b.sidecar = Some(b"format: brutor.skill/1\nversion: \"1.0.0\"\n".to_vec());
        b.risk_classes = Some(vec!["idempotent".into(), "read_only".into()]);
        b.egress_lines = vec![
            "egress cidr 203.0.113.0/24 443".into(),
            "egress host *.example.org 443".into(),
            "egress host api.example.com 443,8443".into(),
        ];
        b.text()
    }

    #[test]
    fn a_full_manifest_parses() {
        let m = parse(&full_manifest()).unwrap();
        assert_eq!(
            m.risk_classes,
            Some(vec!["idempotent".to_string(), "read_only".to_string()])
        );
        assert_eq!(m.egress.len(), 3);
        assert_eq!(m.egress[2].ports, vec![443, 8443]);
        assert_eq!(
            m.files.iter().map(|f| f.kind).collect::<Vec<_>>(),
            vec![FileKind::Script, FileKind::Resource, FileKind::Asset]
        );
        assert!(m.file(FileKind::Asset, "assets/logo.txt").is_some());
    }

    #[test]
    fn format_1_is_refused() {
        let v1 = format!(
            "brutor-skill-manifest 1\nskill_md {}\ndescription {}\nrisk_classes undeclared\n",
            sha256_hex(b"# md"),
            sha256_hex(b"d")
        );
        let e = parse(&v1).unwrap_err();
        assert_eq!(e.line, 1);
        assert_eq!(e.message, "an unknown manifest format version");
    }

    /// Every malformation is refused, on the line it is on.
    #[test]
    fn every_malformation_is_refused_with_its_line() {
        let base = full_manifest();
        let lines: Vec<&str> = base.lines().collect();
        let find = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix)).unwrap() + 1;
        let with = |n: usize, line: &str| -> String {
            let mut l = lines.clone();
            l[n - 1] = line;
            l.join("\n") + "\n"
        };
        let swap = |a: usize, b: usize| -> String {
            let mut l = lines.clone();
            l.swap(a - 1, b - 1);
            l.join("\n") + "\n"
        };
        let h = sha256_hex(b"x");
        let risk = find("risk_classes");
        let egress = find("egress");
        let script = find("script");
        let asset = find("asset");
        let bundle = lines.len();
        let a: Vec<&str> = lines[asset - 1].split(' ').collect();
        let with_asset = |i: usize, v: &str| {
            let mut a = a.clone();
            a[i] = v;
            with(asset, &a.join(" "))
        };
        let cases: Vec<(String, usize)> = vec![
            (with(1, "brutor-skill-manifest 3"), 1),
            (with(1, "manifest 2"), 1),
            (with(2, "field compatibility absent"), 2),
            (with(4, &format!("field description {h}")), 4),
            (with(4, "field description absent"), 4),
            (
                with(4, &format!("field description {} 1", h.to_uppercase())),
                4,
            ),
            (with(9, "field name absent"), 9),
            (swap(2, 3), 2),
            (with(risk, "risk_classes read_only,idempotent"), risk),
            (with(risk, "risk_classes harmless"), risk),
            (with(egress, "egress cidr 203.0.113.0/24 0"), egress),
            (with(egress, "egress cidr 0.0.0.0/0 443"), egress),
            (
                with(egress + 1, "egress host *.EXAMPLE.org 443"),
                egress + 1,
            ),
            (swap(egress + 1, egress + 2), egress + 2),
            (
                with(
                    script,
                    &format!("script {h} 1 RUBY SANDBOX {h} scripts/run.py"),
                ),
                script,
            ),
            (
                with(
                    script,
                    &format!("script {h} 1 PYTHON SANDBOX {h} ../run.py"),
                ),
                script,
            ),
            (
                with(script, &format!("script {h} 1 PYTHON SANDBOX {h} SKILL.md")),
                script,
            ),
            (
                with(script, &format!("script {h} 1 PYTHON SANDBOX {h}")),
                script,
            ),
            (with_asset(2, "016"), asset),
            (with_asset(2, "-1"), asset),
            (with_asset(2, ""), asset),
            (with_asset(3, "binary"), asset),
            (with_asset(4, "XYZ"), asset),
            // A length that differs from what the bundle line was made of.
            (with_asset(2, "6"), bundle),
            (with(bundle, &format!("bundle sha256:{h}")), bundle),
            (with(bundle, &format!("bundle {h}")), bundle),
            (swap(script, asset), script + 1),
        ];
        for (text, line) in cases {
            let got = parse(&text).expect_err(&text);
            assert_eq!(got.line, line, "{text}\n-> {}", got.message);
        }
        assert!(parse(base.trim_end_matches('\n')).is_err());
        assert!(parse(&(base.clone() + "trailing")).is_err());
        assert!(parse(&(base.clone() + "\n")).is_err());
        assert!(parse(&base.replace('\n', "\r\n")).is_err());
        assert!(parse("").is_err());
    }
}
