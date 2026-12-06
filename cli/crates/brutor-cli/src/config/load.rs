// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Reading configuration files: `-f PATH...` (files, directories, `-`).
//!
//! A directory is read recursively, in name order: every `.yaml`, `.yml`
//! and `.json` file, skipping hidden entries and skill directories (a
//! directory holding a `SKILL.md`: a `Skill` document's `spec.source`,
//! packed, not read). Of an agent directory (one holding `agent.yaml`),
//! only `agent.yaml` and the `.yaml`/`.yml` files of its `evals/` and
//! `runtime/` folders are read; the rest is packed with its Agent document. A symbolic link inside a directory is refused, never
//! followed. When a `Stack` document read this way has `spec.include`, the
//! directory's documents are the files its patterns match (relative to the
//! Stack document's directory), plus the files named on the command line.
//!
//! Each document is checked for its envelope here: `apiVersion`, `kind`,
//! `metadata.name`, nothing beside `apiVersion`, `kind`, `metadata` and
//! `spec`, labels; each document once (by its identity: a per-system kind's
//! name is unique within its AI System).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use super::{
    API_VERSION, MAX_DOCUMENTS, Problem, STACK_KIND, labels, problems_error, valid_stack_name, yaml,
};
use crate::error::{CliCode, CliError};
use crate::output::kinds::valid_kind_name;

/// The largest configuration file read.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Where a document was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The file as given or found (`-`: standard input).
    pub file: String,
    /// The document's index in the file (0-based).
    pub index: usize,
    /// The file's directory: relative references resolve against it.
    pub dir: PathBuf,
    /// The directory the files of this argument may refer into (a
    /// directory argument itself, a file argument's directory).
    pub root: PathBuf,
}

impl Source {
    /// `file#index`.
    pub fn at(&self) -> String {
        format!("{}#{}", self.file, self.index)
    }
}

/// A document and where it was read.
#[derive(Debug, Clone, PartialEq)]
pub struct Doc {
    /// The document.
    pub value: Value,
    /// Where it was read.
    pub source: Source,
}

impl Doc {
    /// Its kind.
    pub fn kind(&self) -> &str {
        self.value["kind"].as_str().unwrap_or_default()
    }
    /// Its name.
    pub fn name(&self) -> &str {
        self.value["metadata"]["name"].as_str().unwrap_or_default()
    }
    /// `Kind/name`.
    pub fn id(&self) -> String {
        format!("{}/{}", self.kind(), self.name())
    }
    /// Its identity: what the configuration API keys it by.
    pub fn identity(&self) -> super::identity::Identity {
        super::identity::Identity::of(&self.value)
    }
    /// Its `metadata.stack`.
    pub fn stack(&self) -> Option<&str> {
        self.value["metadata"]["stack"].as_str()
    }
}

/// The documents of the command line.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// Every document but the `Stack` one, in the order read.
    pub docs: Vec<Doc>,
    /// The `Stack` document, if one was read.
    pub stack: Option<Doc>,
}

/// Read `paths`; `stdin` is standard input's text (for `-`).
pub fn load(
    paths: &[String],
    stdin: &mut dyn FnMut() -> Result<String, CliError>,
) -> Result<Loaded, CliError> {
    let mut problems = Vec::new();
    // (path, root, explicit)
    let mut files: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut read_stdin = None;
    for p in paths {
        if p == "-" {
            if read_stdin.is_some() {
                return Err(CliError::usage("`-f -` reads standard input once"));
            }
            read_stdin = Some(stdin()?);
            continue;
        }
        let path = PathBuf::from(p);
        let meta = std::fs::metadata(&path).map_err(|e| {
            CliError::new(CliCode::InvalidFile, format!("cannot read {p}: {e}"))
                .with_detail("path", p.as_str())
        })?;
        if meta.is_dir() {
            walk(&path, &path, &mut files, &mut problems);
        } else {
            let root = path.parent().map(Path::to_path_buf).unwrap_or_default();
            files.push((path, root, true));
        }
    }
    let mut parsed: Vec<(PathBuf, PathBuf, bool, Vec<Value>)> = Vec::new();
    for (path, root, explicit) in files {
        let shown = path.display().to_string();
        match read_file(&path) {
            Ok(docs) => parsed.push((path, root, explicit, docs)),
            Err(p) => problems.push(Problem::new("", shown, "", "yaml", p)),
        }
    }
    if let Some(text) = read_stdin {
        match parse_text("-", &text) {
            Ok(docs) => parsed.push((PathBuf::from("-"), PathBuf::from("."), true, docs)),
            Err(p) => problems.push(Problem::new("", "-", "", "yaml", p)),
        }
    }
    if !problems.is_empty() {
        return Err(problems_error(
            CliCode::InvalidFile,
            "the files cannot be read",
            problems,
        ));
    }
    // A Stack document's `include` narrows what directories brought in.
    let includes: Vec<(PathBuf, Vec<String>)> = parsed
        .iter()
        .flat_map(|(path, _, _, docs)| {
            docs.iter()
                .filter(|d| d["kind"] == STACK_KIND)
                .filter_map(|d| d["spec"]["include"].as_array().cloned())
                .map(|inc| {
                    (
                        path.parent().map(Path::to_path_buf).unwrap_or_default(),
                        inc.iter()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some((dir, patterns)) = includes.first() {
        for pat in patterns {
            if pat.starts_with('/')
                || Path::new(pat)
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(CliError::new(
                    CliCode::InvalidFile,
                    format!(
                        "Stack spec.include {pat:?}: a pattern is relative to the Stack document's directory and stays in it"
                    ),
                ));
            }
        }
        let mut wanted: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
        walk(dir, dir, &mut wanted, &mut problems);
        let matched: BTreeSet<PathBuf> = wanted
            .into_iter()
            .map(|(p, _, _)| p)
            .filter(|p| {
                let rel = p.strip_prefix(dir).unwrap_or(p);
                let rel = rel.to_string_lossy().replace('\\', "/");
                patterns.iter().any(|pat| glob_match(pat, &rel))
            })
            .collect();
        let have: BTreeSet<PathBuf> = parsed.iter().map(|(p, ..)| p.clone()).collect();
        parsed.retain(|(p, _, explicit, docs)| {
            *explicit || matched.contains(p) || docs.iter().any(|d| d["kind"] == STACK_KIND)
        });
        for p in matched.difference(&have) {
            match read_file(p) {
                Ok(docs) => parsed.push((p.clone(), dir.clone(), false, docs)),
                Err(m) => problems.push(Problem::new("", p.display().to_string(), "", "yaml", m)),
            }
        }
    }
    let mut out = Loaded::default();
    let mut seen = BTreeSet::new();
    for (path, root, _, docs) in parsed {
        let file = path.display().to_string();
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        for (index, value) in docs.into_iter().enumerate() {
            let source = Source {
                file: file.clone(),
                index,
                dir: if file == "-" {
                    PathBuf::from(".")
                } else {
                    dir.clone()
                },
                root: root.clone(),
            };
            let before = problems.len();
            envelope(&value, &source, &mut problems);
            if problems.len() > before {
                continue;
            }
            let doc = Doc { value, source };
            if doc.kind() == STACK_KIND {
                if let Some(first) = &out.stack {
                    problems.push(Problem::new(
                        doc.id(),
                        doc.source.at(),
                        "",
                        "stack",
                        format!(
                            "at most one Stack document (another is {})",
                            first.source.at()
                        ),
                    ));
                } else {
                    out.stack = Some(doc);
                }
                continue;
            }
            let identity = doc.identity();
            if !seen.insert(identity.clone()) {
                let message = match &identity.scope {
                    Some(s) => format!("named twice in {} in these documents", s.words()),
                    None => "named twice in these documents".to_owned(),
                };
                problems.push(Problem::new(
                    doc.id(),
                    doc.source.at(),
                    "metadata.name",
                    "duplicate",
                    message,
                ));
                continue;
            }
            out.docs.push(doc);
        }
    }
    if out.docs.len() > MAX_DOCUMENTS {
        problems.push(Problem::new(
            "",
            "",
            "",
            "too_many",
            format!("at most {MAX_DOCUMENTS} documents, not {}", out.docs.len()),
        ));
    }
    if !problems.is_empty() {
        return Err(problems_error(
            CliCode::InvalidFile,
            "the documents are not valid",
            problems,
        ));
    }
    Ok(out)
}

fn walk(
    dir: &Path,
    root: &Path,
    out: &mut Vec<(PathBuf, PathBuf, bool)>,
    problems: &mut Vec<Problem>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        problems.push(Problem::new(
            "",
            dir.display().to_string(),
            "",
            "io",
            "cannot read the directory",
        ));
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    if entries
        .iter()
        .any(|e| e.file_name() == crate::skill_archive::SKILL_MD)
        && dir != root
    {
        // A skill directory: packed by its Skill document, not read.
        return;
    }
    if entries
        .iter()
        .any(|e| e.file_name() == super::bundles::AGENT_FILE)
    {
        agent_directory(dir, root, out, problems);
        return;
    }
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = e.path();
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_symlink() {
            if is_config_file(&name) || path.is_dir() {
                problems.push(Problem::new(
                    "",
                    path.display().to_string(),
                    "",
                    "symlink",
                    "a symbolic link in a configuration directory is not followed: name the file itself with -f",
                ));
            }
            continue;
        }
        if kind.is_dir() {
            walk(&path, root, out, problems);
        } else if kind.is_file() && is_config_file(&name) {
            out.push((path, root.to_path_buf(), false));
        }
    }
}

/// An agent directory (one holding `agent.yaml`): its `agent.yaml` and the
/// documents of its `evals/` and `runtime/` folders (`.yaml`, `.yml`) are
/// read, as the Runtime reads them; the rest is the agent's, packed with
/// its Agent document, not read.
fn agent_directory(
    dir: &Path,
    root: &Path,
    out: &mut Vec<(PathBuf, PathBuf, bool)>,
    problems: &mut Vec<Problem>,
) {
    let mut link = |path: &Path| {
        problems.push(Problem::new(
            "",
            path.display().to_string(),
            "",
            "symlink",
            "a symbolic link in an agent directory is not followed: the agent's files are regular files",
        ));
    };
    let agent = dir.join(super::bundles::AGENT_FILE);
    match std::fs::symlink_metadata(&agent) {
        Ok(m) if m.file_type().is_symlink() => link(&agent),
        Ok(m) if m.is_file() => out.push((agent, root.to_path_buf(), false)),
        _ => {}
    }
    for sub in ["evals", "runtime"] {
        let folder = dir.join(sub);
        match std::fs::symlink_metadata(&folder) {
            Ok(m) if m.file_type().is_symlink() => {
                link(&folder);
                continue;
            }
            Ok(m) if m.is_dir() => {}
            _ => continue,
        }
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !(name.ends_with(".yaml") || name.ends_with(".yml")) {
                continue;
            }
            match e.file_type() {
                Ok(t) if t.is_symlink() => link(&e.path()),
                Ok(t) if t.is_file() => out.push((e.path(), root.to_path_buf(), false)),
                _ => {}
            }
        }
    }
}

fn is_config_file(name: &str) -> bool {
    [".yaml", ".yml", ".json"].iter().any(|x| name.ends_with(x))
}

fn read_file(path: &Path) -> Result<Vec<Value>, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "{} bytes, more than the {MAX_FILE_BYTES} a configuration file may be",
            meta.len()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = String::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
    parse_text(&path.display().to_string(), &text)
}

/// The documents of a file's text: JSON (one document, or an array of
/// them) when it starts with `{` or `[`, else YAML.
pub fn parse_text(file: &str, text: &str) -> Result<Vec<Value>, String> {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if file.ends_with(".json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        let v: Value = serde_json::from_str(trimmed).map_err(|e| e.to_string())?;
        return Ok(match v {
            Value::Array(items) => items,
            other => vec![other],
        });
    }
    yaml::documents(text).map_err(|e| e.to_string())
}

/// The envelope rules.
pub fn envelope(doc: &Value, source: &Source, problems: &mut Vec<Problem>) {
    let at = source.at();
    let Some(map) = doc.as_object() else {
        problems.push(Problem::new(
            "",
            at,
            "",
            "envelope",
            "a document is a mapping",
        ));
        return;
    };
    let kind = map.get("kind").and_then(Value::as_str).unwrap_or_default();
    let name = doc["metadata"]["name"].as_str();
    let id = format!("{kind}/{}", name.unwrap_or("?"));
    let mut bad = |path: &str, msg: String| {
        problems.push(Problem::new(id.clone(), at.clone(), path, "envelope", msg))
    };
    if map.get("apiVersion").and_then(Value::as_str) != Some(API_VERSION) {
        bad("apiVersion", format!("must be {API_VERSION}"));
    }
    if !valid_kind_name(kind) {
        bad(
            "kind",
            "is a kind's name (UpperCamelCase letters and digits)".into(),
        );
    }
    let extra: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "apiVersion" | "kind" | "metadata" | "spec"))
        .collect();
    if !extra.is_empty() {
        bad("", format!("unknown members: {}", extra.join(", ")));
    }
    match map.get("metadata") {
        Some(Value::Object(meta)) => {
            match name {
                Some(n)
                    if !n.is_empty()
                        && n.len() <= 255
                        && !n.chars().any(char::is_control)
                        && n.trim() == n => {}
                _ => bad(
                    "metadata.name",
                    "is the resource's name: 1 to 255 printable characters".into(),
                ),
            }
            if let Some(stack) = meta.get("stack")
                && !stack.as_str().is_some_and(valid_stack_name)
            {
                bad(
                    "metadata.stack",
                    "is a stack's name: lower-case letters, digits and '-'".into(),
                );
            }
        }
        _ => bad("metadata", "is a mapping with the resource's name".into()),
    }
    if let Some(spec) = map.get("spec")
        && !spec.is_object()
        && !spec.is_null()
    {
        bad("spec", "is a mapping".into());
    }
    if kind == STACK_KIND {
        if !name.is_some_and(valid_stack_name) {
            bad(
                "metadata.name",
                "a stack's name is lower-case letters, digits and '-'".into(),
            );
        }
        if let Some(stack) = doc["metadata"]["stack"].as_str()
            && Some(stack) != name
        {
            bad(
                "metadata.stack",
                "a Stack document is in the stack it names".into(),
            );
        }
        let spec = &doc["spec"];
        if let Some(s) = spec.as_object() {
            if s.keys().any(|k| k != "include" && k != "prune") {
                bad("spec", "a Stack's spec has `include` and `prune`".into());
            }
            if s.get("prune").is_some_and(|p| !p.is_boolean()) {
                bad("spec.prune", "is true or false".into());
            }
            if s.get("include")
                .is_some_and(|i| !i.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
            {
                bad("spec.include", "is a list of path patterns".into());
            }
        }
    }
    // A Stack document's labels are its own too (a generated stack's
    // generator among them).
    for (path, message) in labels::check(doc) {
        problems.push(Problem::new(
            id.clone(),
            at.clone(),
            path,
            "reserved_label",
            message,
        ));
    }
}

/// The stack the hand-written documents belong to, and its prune: the
/// documents' `metadata.stack`, else `--stack`, else the `Stack` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackChoice {
    /// Its name.
    pub name: String,
    /// The Stack document's `spec.prune`.
    pub prune: Option<bool>,
}

/// Resolve the stack of `docs`. More than one is refused; none is `None`.
pub fn resolve_stack(
    docs: &[Doc],
    stack_doc: Option<&Doc>,
    flag: Option<&str>,
) -> Result<Option<StackChoice>, CliError> {
    let mut names: BTreeSet<String> = docs
        .iter()
        .filter_map(|d| d.stack().map(str::to_owned))
        .collect();
    let defaulted = docs.iter().any(|d| d.stack().is_none()) || docs.is_empty();
    if defaulted {
        if let Some(f) = flag {
            if !valid_stack_name(f) {
                return Err(CliError::usage(format!(
                    "--stack {f:?}: a stack's name is lower-case letters, digits and '-'"
                )));
            }
            names.insert(f.to_owned());
        } else if let Some(s) = stack_doc {
            names.insert(s.name().to_owned());
        }
    }
    if let (Some(s), Some(f)) = (stack_doc, flag)
        && s.name() != f
    {
        return Err(CliError::usage(format!(
            "--stack {f} and the Stack document {} ({}) name two stacks",
            s.name(),
            s.source.at()
        )));
    }
    if names.len() > 1 {
        return Err(CliError::new(
            CliCode::InvalidFile,
            format!(
                "the documents name more than one stack: {} (one stack per invocation)",
                names.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        )
        .with_detail("stacks", names.into_iter().collect::<Vec<_>>()));
    }
    let prune = stack_doc.and_then(|s| s.value["spec"]["prune"].as_bool());
    Ok(names
        .into_iter()
        .next()
        .map(|name| StackChoice { name, prune }))
}

/// Whether `path` (`/`-separated, relative) matches `pattern`: `**` any
/// number of segments, `*` any characters of one segment, `?` one.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let s: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    segments(&p, &s)
}

fn segments(p: &[&str], s: &[&str]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((&"**", rest)) => (0..=s.len()).any(|i| segments(rest, &s[i..])),
        Some((first, rest)) => s.split_first().is_some_and(|(head, tail)| {
            segment(first.as_bytes(), head.as_bytes()) && segments(rest, tail)
        }),
    }
}

fn segment(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| segment(rest, &s[i..])),
        Some((b'?', rest)) => !s.is_empty() && segment(rest, &s[1..]),
        Some((c, rest)) => s.first() == Some(c) && segment(rest, &s[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn no_stdin() -> Result<String, CliError> {
        Ok(String::new())
    }

    fn write(dir: &Path, rel: &str, text: &str) -> PathBuf {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    const G: &str = "apiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {name: g1}\nspec: {enabled: true}\n";

    #[test]
    fn globs() {
        assert!(glob_match("config/**/*.yaml", "config/a/b/x.yaml"));
        assert!(glob_match("config/**/*.yaml", "config/x.yaml"));
        assert!(!glob_match("config/*.yaml", "config/a/x.yaml"));
        assert!(glob_match("**", "a/b"));
        assert!(glob_match("a?.yml", "ab.yml"));
        assert!(!glob_match("a?.yml", "a.yml"));
    }

    #[test]
    fn a_directory_is_read_in_order_skipping_hidden_files_and_skill_directories() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "b.yaml", G);
        write(d.path(), "a.yml", &G.replace("g1", "g0"));
        write(d.path(), ".hidden.yaml", "not: [valid");
        write(d.path(), "README.md", "# not read");
        write(d.path(), "skills/pdf/SKILL.md", "---\nname: pdf\n---\n");
        write(d.path(), "skills/pdf/brutor.skill.yaml", "version: 1.0.0\n");
        let l = load(&[d.path().display().to_string()], &mut no_stdin).unwrap();
        let names: Vec<String> = l.docs.iter().map(Doc::id).collect();
        assert_eq!(names, ["Guardrail/g0", "Guardrail/g1"]);
        assert_eq!(l.docs[0].source.index, 0);
    }

    #[test]
    fn a_stack_documents_include_narrows_the_directory() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "stack.yaml",
            "apiVersion: ai.brutor/config/v1\nkind: Stack\nmetadata: {name: lending}\nspec: {include: [\"config/**/*.yaml\"], prune: true}\n",
        );
        write(d.path(), "config/x/g.yaml", G);
        write(d.path(), "other/h.yaml", &G.replace("g1", "h"));
        let l = load(&[d.path().display().to_string()], &mut no_stdin).unwrap();
        assert_eq!(
            l.docs.iter().map(Doc::id).collect::<Vec<_>>(),
            ["Guardrail/g1"]
        );
        let s = resolve_stack(&l.docs, l.stack.as_ref(), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            s,
            StackChoice {
                name: "lending".into(),
                prune: Some(true)
            }
        );
        let bad = write(
            d.path(),
            "esc/stack.yaml",
            "apiVersion: ai.brutor/config/v1\nkind: Stack\nmetadata: {name: s}\nspec: {include: [\"../**\"]}\n",
        );
        assert!(load(&[bad.display().to_string()], &mut no_stdin).is_err());
    }

    #[test]
    fn a_stack_documents_labels_and_stack_are_checked() {
        let d = tempfile::tempdir().unwrap();
        let f = write(
            d.path(),
            "stack.yaml",
            "apiVersion: ai.brutor/config/v1\nkind: Stack\nmetadata: {name: lending, stack: other, labels: {ai.brutor/owner: x}}\nspec: {}\n",
        );
        let e = load(&[f.display().to_string()], &mut no_stdin).unwrap_err();
        let problems = e.details["problems"].as_array().unwrap();
        let paths: Vec<&str> = problems
            .iter()
            .map(|p| p["path"].as_str().unwrap())
            .collect();
        assert!(
            paths.contains(&"metadata.stack")
                && paths.iter().any(|p| p.starts_with("metadata.labels")),
            "{paths:?}"
        );
        // A generator's label and a description are a Stack document's own.
        write(
            d.path(),
            "stack.yaml",
            "apiVersion: ai.brutor/config/v1\nkind: Stack\nmetadata: {name: lending, description: Lending, labels: {ai.brutor/generated-by: Agent/x, team: l}}\nspec: {prune: true}\n",
        );
        let l = load(&[f.display().to_string()], &mut no_stdin).unwrap();
        assert_eq!(l.stack.unwrap().name(), "lending");
    }

    #[test]
    fn envelope_problems_are_all_reported_with_their_source() {
        let d = tempfile::tempdir().unwrap();
        let f = write(
            d.path(),
            "bad.yaml",
            "apiVersion: v0\nkind: guardrail\nmetadata: {name: a}\n---\napiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {name: b, labels: {ai.brutor/owner: x}}\nextra: 1\n---\napiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {name: b}\n---\napiVersion: ai.brutor/config/v1\nkind: Guardrail\nmetadata: {name: b}\n",
        );
        let e = load(&[f.display().to_string()], &mut no_stdin).unwrap_err();
        assert_eq!(e.exit.code(), 2);
        let problems = e.details["problems"].as_array().unwrap();
        let codes: Vec<&str> = problems
            .iter()
            .map(|p| p["code"].as_str().unwrap())
            .collect();
        assert!(
            codes.contains(&"envelope")
                && codes.contains(&"reserved_label")
                && codes.contains(&"duplicate"),
            "{codes:?}"
        );
        assert!(
            problems[0]["source"]
                .as_str()
                .unwrap()
                .ends_with("bad.yaml#0")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_in_a_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = write(outside.path(), "id_rsa.yaml", G);
        std::os::unix::fs::symlink(&target, d.path().join("evil.yaml")).unwrap();
        let e = load(&[d.path().display().to_string()], &mut no_stdin).unwrap_err();
        assert!(e.message.contains("symbolic link"), "{e}");
    }

    #[test]
    fn stdin_and_json_files() {
        let d = tempfile::tempdir().unwrap();
        let f = write(
            d.path(),
            "x.json",
            &json!([{"apiVersion": API_VERSION, "kind": "Model", "metadata": {"name": "m"}}])
                .to_string(),
        );
        let mut stdin = || Ok(G.to_owned());
        let l = load(&[f.display().to_string(), "-".into()], &mut stdin).unwrap();
        assert_eq!(l.docs.len(), 2);
        assert_eq!(l.docs[1].source.file, "-");
    }

    #[test]
    fn one_stack_per_invocation() {
        let doc = |stack: Option<&str>| Doc {
            value: json!({"kind": "Guardrail", "metadata": {"name": "x", "stack": stack}}),
            source: Source {
                file: "f".into(),
                index: 0,
                dir: PathBuf::new(),
                root: PathBuf::new(),
            },
        };
        assert_eq!(
            resolve_stack(&[doc(None)], None, Some("a"))
                .unwrap()
                .unwrap()
                .name,
            "a"
        );
        assert!(resolve_stack(&[doc(Some("a")), doc(Some("b"))], None, None).is_err());
        assert!(resolve_stack(&[doc(Some("a")), doc(None)], None, Some("b")).is_err());
        assert_eq!(
            resolve_stack(&[doc(Some("a"))], None, Some("b"))
                .unwrap()
                .unwrap()
                .name,
            "a"
        );
        assert!(resolve_stack(&[doc(None)], None, None).unwrap().is_none());
    }

    #[test]
    fn one_name_in_two_ai_systems_is_two_documents_and_twice_in_one_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let rp = |system: &str| {
            format!(
                "apiVersion: ai.brutor/config/v1\nkind: RunPolicy\nmetadata: {{name: limits}}\nspec: {{systemRef: {{name: {system}}}, rule: {{}}}}\n"
            )
        };
        write(d.path(), "a.yaml", &rp("refund-agent-staging"));
        write(d.path(), "b.yaml", &rp("refund-agent-prod"));
        let l = load(&[d.path().display().to_string()], &mut no_stdin).unwrap();
        assert_eq!(l.docs.len(), 2);
        write(d.path(), "c.yaml", &rp("refund-agent-prod"));
        let e = load(&[d.path().display().to_string()], &mut no_stdin).unwrap_err();
        assert!(
            e.message
                .contains("named twice in the AI System refund-agent-prod"),
            "{e}"
        );
    }

    #[test]
    fn an_agent_directory_is_read_as_the_runtime_reads_it() {
        let d = tempfile::tempdir().unwrap();
        let a =
            "apiVersion: ai.brutor/config/v1\nkind: Agent\nmetadata: {name: screener}\nspec: {}\n";
        let s =
            "apiVersion: ai.brutor/config/v1\nkind: EvalSuite\nmetadata: {name: smoke}\nspec: {}\n";
        write(d.path(), "screener/agent.yaml", a);
        write(d.path(), "screener/evals/smoke.yaml", s);
        write(d.path(), "screener/evals/.hidden.yaml", "not: [valid");
        // Not documents: fixtures, schemas, a skill's sidecar, a nested folder.
        write(d.path(), "screener/evals/fixtures/app.json", "{\"id\": 1}");
        write(
            d.path(),
            "screener/schemas/input.json",
            "{\"type\": \"object\"}",
        );
        write(
            d.path(),
            "screener/code/x/brutor.skill.yaml",
            "version: 1\n",
        );
        write(d.path(), "screener/prompts/a.yaml", "not a document");
        write(d.path(), "guardrail.yaml", G);
        let l = load(&[d.path().display().to_string()], &mut no_stdin).unwrap();
        let names: Vec<String> = l.docs.iter().map(Doc::id).collect();
        assert_eq!(names, ["Guardrail/g1", "Agent/screener", "EvalSuite/smoke"]);
        // By components: the file as this platform names it (`\` on Windows).
        let file = Path::new(&l.docs[1].source.file);
        assert!(
            file.ends_with(Path::new("screener").join("agent.yaml")),
            "{}",
            file.display()
        );
        // The agent directory itself given.
        let l = load(
            &[d.path().join("screener").display().to_string()],
            &mut no_stdin,
        )
        .unwrap();
        assert_eq!(l.docs.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_among_an_agent_directorys_documents_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "screener/agent.yaml",
            "apiVersion: ai.brutor/config/v1\nkind: Agent\nmetadata: {name: s}\nspec: {}\n",
        );
        std::fs::create_dir_all(d.path().join("screener/evals")).unwrap();
        let target = write(outside.path(), "x.yaml", G);
        std::os::unix::fs::symlink(&target, d.path().join("screener/evals/x.yaml")).unwrap();
        let e = load(&[d.path().display().to_string()], &mut no_stdin).unwrap_err();
        assert!(e.message.contains("symbolic link"), "{e}");
    }
}
