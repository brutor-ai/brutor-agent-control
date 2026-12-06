// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Secrets: `{secretRef: {env: NAME}}` and `{secretRef: {file: PATH}}`,
//! resolved by the CLI at plan and apply time and sent beside the
//! documents (`secrets`, keyed `env:NAME` or `file:PATH` as written).
//!
//! No other source exists: a configuration repository must not run
//! programs on the machine that applies it, so there is no command, no
//! script and no URL. A file is read as data: a regular file (a symbolic
//! link is resolved, and a relative reference must stay under the
//! directory of the files given on the command line, so a link in a
//! repository cannot send a key from elsewhere on the machine), at most
//! 64 KiB of UTF-8, one final line break removed. An absolute path is the
//! operator's own choice (`/run/secrets/...`).
//!
//! A value never reaches a plan file, an output or a log: the redactor
//! learns each one, and the server answers fingerprints.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use zeroize::Zeroizing;

use super::Problem;
use super::load::Source;
use super::schemas::secret_refs;
use crate::env::Env;

/// The largest secret file read.
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// A reference, as a document writes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecretRef {
    /// An environment variable of this process.
    Env(String),
    /// A file, as written (relative to the document's directory).
    File(String),
}

impl SecretRef {
    /// The key the server takes it under: `env:NAME`, `file:PATH`.
    pub fn key(&self) -> String {
        match self {
            SecretRef::Env(n) => format!("env:{n}"),
            SecretRef::File(p) => format!("file:{p}"),
        }
    }
}

fn valid_env_name(n: &str) -> bool {
    let b = n.as_bytes();
    (1..=128).contains(&b.len())
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// The references of `doc`, each checked: exactly one of `env` and `file`.
pub fn references(
    doc: &Value,
    id: &str,
    at: &str,
    problems: &mut Vec<Problem>,
) -> Vec<(String, SecretRef)> {
    let mut out = Vec::new();
    for (path, r) in secret_refs(doc) {
        let p = if path.is_empty() {
            "secretRef".to_owned()
        } else {
            format!("{path}.secretRef")
        };
        let mut bad = |m: String| problems.push(Problem::new(id, at, p.clone(), "secret_ref", m));
        if r.len() != 1 {
            bad("a secretRef names one source: `env` or `file`".into());
            continue;
        }
        match r.iter().next() {
            Some((k, Value::String(v))) if k == "env" => {
                if valid_env_name(v) {
                    out.push((path, SecretRef::Env(v.clone())));
                } else {
                    bad(format!("{v:?} is not an environment variable's name"));
                }
            }
            Some((k, Value::String(v))) if k == "file" => {
                if v.is_empty() || v.len() > 4096 || v.contains('\0') {
                    bad("is a file's path".into());
                } else {
                    out.push((path, SecretRef::File(v.clone())));
                }
            }
            Some((k, _)) => bad(format!(
                "`{k}` is not a secret source: only `env` and `file` are (a configuration file never runs a program)"
            )),
            None => bad("a secretRef names one source: `env` or `file`".into()),
        }
    }
    out
}

/// Resolve every reference of `docs` (with their sources). `problems`
/// gets each one that cannot be resolved; the values are learned by `learn`
/// (the redactor) before they are returned.
pub fn resolve(
    docs: &[(&Value, &Source)],
    env: &dyn Env,
    learn: &dyn Fn(&str),
    problems: &mut Vec<Problem>,
) -> BTreeMap<String, Zeroizing<String>> {
    let mut out: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for (doc, source) in docs {
        let id = super::doc_id(doc);
        let at = source.at();
        for (path, r) in references(doc, &id, &at, problems) {
            let value = match &r {
                SecretRef::Env(name) => match env.var_os(name).map(|v| v.into_string()) {
                    Some(Ok(v)) if !v.is_empty() => Ok(Zeroizing::new(v)),
                    Some(Ok(_)) => Err(format!("the environment variable {name} is empty")),
                    Some(Err(_)) => Err(format!("the environment variable {name} is not UTF-8")),
                    None => Err(format!("the environment variable {name} is not set")),
                },
                SecretRef::File(p) => read_file(p, source),
            };
            match value {
                Ok(v) => {
                    learn(&v);
                    let key = r.key();
                    if let Some(prev) = out.get(&key) {
                        if prev.as_str() != v.as_str() {
                            problems.push(Problem::new(
                                id.clone(),
                                at.clone(),
                                path,
                                "secret_conflict",
                                format!("{key} names two different values from two directories: name the file by a path that is the same for both"),
                            ));
                        }
                        continue;
                    }
                    out.insert(key, v);
                }
                Err(m) => problems.push(Problem::new(
                    id.clone(),
                    at.clone(),
                    path,
                    "secret_unresolved",
                    m,
                )),
            }
        }
    }
    out
}

/// The path `p` (relative to `source.dir`), lexically normal.
fn joined(p: &str, source: &Source) -> PathBuf {
    let path = Path::new(p);
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        source.dir.join(path)
    };
    let mut out = PathBuf::new();
    for c in full.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn read_file(p: &str, source: &Source) -> Result<Zeroizing<String>, String> {
    let relative = !Path::new(p).is_absolute();
    let path = joined(p, source);
    let real = std::fs::canonicalize(&path)
        .map_err(|e| format!("the secret file {p} cannot be read: {e}"))?;
    if relative {
        let root = std::fs::canonicalize(if source.root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &source.root
        })
        .map_err(|e| format!("the directory of {} cannot be read: {e}", source.file))?;
        if !real.starts_with(&root) {
            return Err(format!(
                "the secret file {p} is outside {} (after links are resolved): a relative reference stays in the files' directory",
                root.display()
            ));
        }
    }
    let meta = std::fs::metadata(&real).map_err(|e| format!("the secret file {p}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("the secret file {p} is not a regular file"));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "the secret file {p} is larger than {MAX_SECRET_FILE_BYTES} bytes"
        ));
    }
    let bytes =
        Zeroizing::new(std::fs::read(&real).map_err(|e| format!("the secret file {p}: {e}"))?);
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("the secret file {p} is not UTF-8"))?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.is_empty() {
        return Err(format!("the secret file {p} is empty"));
    }
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MapEnv;
    use serde_json::json;
    use std::cell::RefCell;

    fn src(dir: &Path, root: &Path) -> Source {
        Source {
            file: dir.join("x.yaml").display().to_string(),
            index: 0,
            dir: dir.to_path_buf(),
            root: root.to_path_buf(),
        }
    }

    fn doc(r: Value) -> Value {
        json!({"kind": "Guardrail", "metadata": {"name": "g"}, "spec": {"apiKey": {"secretRef": r}}})
    }

    #[test]
    fn env_and_file_are_resolved_and_learned() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("key"), "file-secret-value\n").unwrap();
        let env = MapEnv::new().with("API_KEY", "env-secret-value");
        let learned = RefCell::new(Vec::new());
        let learn = |s: &str| learned.borrow_mut().push(s.to_owned());
        let (a, b) = (
            doc(json!({"env": "API_KEY"})),
            doc(json!({"file": "./key"})),
        );
        let s = src(d.path(), d.path());
        let mut p = Vec::new();
        let got = resolve(&[(&a, &s), (&b, &s)], &env, &learn, &mut p);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(got["env:API_KEY"].as_str(), "env-secret-value");
        assert_eq!(got["file:./key"].as_str(), "file-secret-value");
        assert_eq!(learned.borrow().len(), 2);
    }

    #[test]
    fn no_other_source_and_no_empty_value() {
        let d = tempfile::tempdir().unwrap();
        let s = src(d.path(), d.path());
        let mut p = Vec::new();
        for r in [
            json!({"command": "cat ~/.aws/credentials"}),
            json!({"exec": ["sh"]}),
            json!({"env": "A", "file": "b"}),
            json!({"env": "1BAD"}),
            json!({"url": "https://x"}),
        ] {
            let d = doc(r);
            resolve(&[(&d, &s)], &MapEnv::new(), &|_| {}, &mut p);
        }
        assert_eq!(p.len(), 5, "{p:?}");
        assert!(p.iter().all(|x| x.code == "secret_ref"));
        let mut p = Vec::new();
        let e = doc(json!({"env": "UNSET"}));
        let empty = doc(json!({"env": "EMPTY"}));
        resolve(
            &[(&e, &s), (&empty, &s)],
            &MapEnv::new().with("EMPTY", ""),
            &|_| {},
            &mut p,
        );
        assert_eq!(
            p.iter().map(|x| x.code.as_str()).collect::<Vec<_>>(),
            ["secret_unresolved", "secret_unresolved"]
        );
    }

    #[test]
    fn a_relative_file_stays_in_the_directory() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("id_rsa"), "private-key-material").unwrap();
        let sub = root.path().join("config");
        std::fs::create_dir_all(&sub).unwrap();
        let s = src(&sub, root.path());
        let rel = pathdiff(outside.path(), &sub);
        let mut p = Vec::new();
        let d = doc(json!({"file": format!("{rel}/id_rsa")}));
        let got = resolve(&[(&d, &s)], &MapEnv::new(), &|_| {}, &mut p);
        assert!(got.is_empty());
        assert!(p[0].message.contains("outside"), "{p:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_out_of_the_directory_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("id_rsa"), "private-key-material").unwrap();
        std::os::unix::fs::symlink(outside.path().join("id_rsa"), root.path().join("key")).unwrap();
        std::os::unix::fs::symlink(root.path().join("real"), root.path().join("inside")).unwrap();
        std::fs::write(root.path().join("real"), "inside-secret-value").unwrap();
        let s = src(root.path(), root.path());
        let mut p = Vec::new();
        let (a, b) = (doc(json!({"file": "key"})), doc(json!({"file": "inside"})));
        let got = resolve(&[(&a, &s), (&b, &s)], &MapEnv::new(), &|_| {}, &mut p);
        assert_eq!(p.len(), 1);
        assert!(p[0].message.contains("outside"));
        assert_eq!(got["file:inside"].as_str(), "inside-secret-value");
        // A directory, a device: not a regular file.
        let dir = doc(json!({"file": "/"}));
        let mut p = Vec::new();
        resolve(&[(&dir, &s)], &MapEnv::new(), &|_| {}, &mut p);
        assert!(p[0].message.contains("regular file"));
    }

    #[test]
    fn a_large_or_binary_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("big"), vec![b'a'; 70 * 1024]).unwrap();
        std::fs::write(d.path().join("bin"), [0xff, 0xfe, 0x00]).unwrap();
        let s = src(d.path(), d.path());
        let mut p = Vec::new();
        let (a, b) = (doc(json!({"file": "big"})), doc(json!({"file": "bin"})));
        resolve(&[(&a, &s), (&b, &s)], &MapEnv::new(), &|_| {}, &mut p);
        assert!(
            p[0].message.contains("larger") && p[1].message.contains("UTF-8"),
            "{p:?}"
        );
    }

    fn pathdiff(target: &Path, from: &Path) -> String {
        let up = from.components().count();
        format!(
            "{}{}",
            "../".repeat(up),
            target.display().to_string().trim_start_matches('/')
        )
    }
}
