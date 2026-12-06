// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Editing a local AI tool's configuration file: merge, never overwrite.
//!
//! A tool's file is read whole, the CLI sets the members it owns (each
//! named by its key path) and leaves every other member as it was, in its
//! place. A JSON file keeps its member order; a TOML file (Codex) is edited
//! through `toml_edit`, so its comments and layout stay. A file the CLI
//! cannot read as its format (a JSON file with comments, a TOML syntax
//! error, a member that is not a table where one is needed) is refused
//! with what to change by hand: never rewritten.
//!
//! Every change records the value before it, so `brutor setup --undo` can
//! put back exactly that member when the file changed again after setup
//! (and the whole file, byte for byte, when it did not).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{CliCode, CliError};

/// A configuration file's format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// JSON (`settings.json`, `mcp.json`, `~/.claude.json`).
    Json,
    /// TOML (`~/.codex/config.toml`).
    Toml,
}

/// One member the CLI sets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Change {
    /// Its key path from the document's root.
    pub path: Vec<String>,
    /// Its value before (absent: the member did not exist).
    pub before: Option<Value>,
    /// The value set.
    pub after: Value,
}

/// A file as read: absent, or its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    /// The file.
    pub path: PathBuf,
    /// Its bytes (`None`: it does not exist).
    pub bytes: Option<Vec<u8>>,
}

impl Original {
    /// Read `path` (a missing file is an absent one).
    pub fn read(path: &Path) -> Result<Self, CliError> {
        match std::fs::read(path) {
            Ok(b) => Ok(Self {
                path: path.to_owned(),
                bytes: Some(b),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path: path.to_owned(),
                bytes: None,
            }),
            Err(e) => Err(file_error(path, format!("cannot read it: {e}"))),
        }
    }

    /// Its text ("" when absent).
    fn text(&self) -> Result<&str, CliError> {
        match &self.bytes {
            None => Ok(""),
            Some(b) => std::str::from_utf8(b)
                .map_err(|_| file_error(&self.path, "it is not UTF-8 text".into())),
        }
    }
}

/// A refusal to edit `path`.
pub fn file_error(path: &Path, why: String) -> CliError {
    CliError::new(
        CliCode::InvalidFile,
        format!("{}: {why}; it was left unchanged", path.display()),
    )
    .with_detail("path", path.display().to_string())
}

/// The members to set in one file: `(key path, value)`, in order.
pub type Wanted = Vec<(Vec<String>, Value)>;

/// The file's new text and the changes made (none: it already holds every
/// wanted member, and the text is the original's).
pub fn merge(
    original: &Original,
    format: Format,
    wanted: &Wanted,
) -> Result<(String, Vec<Change>), CliError> {
    match format {
        Format::Json => merge_json(original, wanted),
        Format::Toml => merge_toml(original, wanted),
    }
}

// ------------------------------------------------------------------ JSON

/// Parse a JSON configuration file: an object, or nothing at all.
pub fn parse_json(original: &Original) -> Result<Map<String, Value>, CliError> {
    let text = original.text()?;
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(file_error(&original.path, "it is not a JSON object".into())),
        Err(e) => Err(file_error(
            &original.path,
            format!(
                "it is not plain JSON ({e}); comments and trailing commas are kept only by an edit by hand: \
                 add the members `brutor setup --dry-run --json` shows"
            ),
        )),
    }
}

fn get<'a>(root: &'a Map<String, Value>, path: &[String]) -> Option<&'a Value> {
    let (last, parents) = path.split_last()?;
    let mut at = root;
    for p in parents {
        at = at.get(p)?.as_object()?;
    }
    at.get(last)
}

/// Set `value` at `path`, creating the objects on the way. Refused when a
/// member on the way is not an object (it is the user's, and not ours to replace).
fn set(
    root: &mut Map<String, Value>,
    path: &[String],
    value: Value,
    file: &Path,
) -> Result<(), CliError> {
    let Some((last, parents)) = path.split_last() else {
        return Err(CliError::unexpected("an empty key path"));
    };
    let mut at = root;
    for (i, p) in parents.iter().enumerate() {
        let entry = at
            .entry(p.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        at = entry.as_object_mut().ok_or_else(|| {
            file_error(
                file,
                format!(
                    "`{}` is not an object, so `{}` cannot be set in it",
                    parents[..=i].join("."),
                    path.join(".")
                ),
            )
        })?;
    }
    at.insert(last.clone(), value);
    Ok(())
}

/// Remove the member at `path` (and nothing else; an object it leaves empty stays).
fn remove(root: &mut Map<String, Value>, path: &[String]) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut at = root;
    for p in parents {
        match at.get_mut(p).and_then(Value::as_object_mut) {
            Some(next) => at = next,
            None => return,
        }
    }
    at.remove(last);
}

/// The text of a JSON document as the CLI writes it: two-space indent and a
/// final newline (the tools' own style).
pub fn json_text(root: &Map<String, Value>) -> String {
    let mut s = serde_json::to_string_pretty(&Value::Object(root.clone()))
        .unwrap_or_else(|_| "{}".to_owned());
    s.push('\n');
    s
}

fn merge_json(original: &Original, wanted: &Wanted) -> Result<(String, Vec<Change>), CliError> {
    let mut root = parse_json(original)?;
    let mut changes = Vec::new();
    for (path, value) in wanted {
        let before = get(&root, path).cloned();
        if before.as_ref() == Some(value) {
            continue;
        }
        set(&mut root, path, value.clone(), &original.path)?;
        changes.push(Change {
            path: path.clone(),
            before,
            after: value.clone(),
        });
    }
    if changes.is_empty() {
        return Ok((original.text()?.to_owned(), changes));
    }
    Ok((json_text(&root), changes))
}

/// Undo `changes` in a JSON file that changed after they were made: each
/// member that still holds the value set gets its value before back (or is
/// removed); one that was changed since is left, and named in the answer.
pub fn revert_json(
    original: &Original,
    changes: &[Change],
) -> Result<(String, Vec<Vec<String>>), CliError> {
    let mut root = parse_json(original)?;
    let mut kept = Vec::new();
    for c in changes.iter().rev() {
        if get(&root, &c.path) != Some(&c.after) {
            kept.push(c.path.clone());
            continue;
        }
        match &c.before {
            Some(v) => set(&mut root, &c.path, v.clone(), &original.path)?,
            None => remove(&mut root, &c.path),
        }
    }
    Ok((json_text(&root), kept))
}

// ------------------------------------------------------------------ TOML

fn parse_toml(original: &Original) -> Result<toml_edit::DocumentMut, CliError> {
    original
        .text()?
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| {
            file_error(
                &original.path,
                format!("it is not valid TOML: {}", e.to_string().trim()),
            )
        })
}

fn toml_item(value: &Value) -> Result<toml_edit::Item, CliError> {
    Ok(toml_edit::Item::Value(toml_value(value)?))
}

fn toml_value(value: &Value) -> Result<toml_edit::Value, CliError> {
    Ok(match value {
        Value::String(s) => s.as_str().into(),
        Value::Bool(b) => (*b).into(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.into(),
            None => n.as_f64().unwrap_or_default().into(),
        },
        Value::Array(a) => {
            let mut arr = toml_edit::Array::new();
            for v in a {
                arr.push(toml_value(v)?);
            }
            toml_edit::Value::Array(arr)
        }
        Value::Object(m) => {
            let mut t = toml_edit::InlineTable::new();
            for (k, v) in m {
                t.insert(k, toml_value(v)?);
            }
            toml_edit::Value::InlineTable(t)
        }
        Value::Null => return Err(CliError::unexpected("TOML has no null")),
    })
}

fn json_of(item: &toml_edit::Item) -> Option<Value> {
    fn of_value(v: &toml_edit::Value) -> Value {
        match v {
            toml_edit::Value::String(s) => Value::String(s.value().clone()),
            toml_edit::Value::Integer(i) => Value::from(*i.value()),
            toml_edit::Value::Float(f) => Value::from(*f.value()),
            toml_edit::Value::Boolean(b) => Value::Bool(*b.value()),
            toml_edit::Value::Datetime(d) => Value::String(d.value().to_string()),
            toml_edit::Value::Array(a) => Value::Array(a.iter().map(of_value).collect()),
            toml_edit::Value::InlineTable(t) => {
                Value::Object(t.iter().map(|(k, v)| (k.to_owned(), of_value(v))).collect())
            }
        }
    }
    match item {
        toml_edit::Item::Value(v) => Some(of_value(v)),
        toml_edit::Item::Table(t) => Some(Value::Object(
            t.iter()
                .filter_map(|(k, v)| json_of(v).map(|v| (k.to_owned(), v)))
                .collect(),
        )),
        _ => None,
    }
}

/// The table at `parents`, creating standard tables on the way (an inline
/// table or a value there is the user's: refused).
fn toml_table<'d>(
    doc: &'d mut toml_edit::DocumentMut,
    parents: &[String],
    file: &Path,
    whole: &[String],
) -> Result<&'d mut toml_edit::Table, CliError> {
    let mut at = doc.as_table_mut();
    for (i, p) in parents.iter().enumerate() {
        if !at.contains_key(p) {
            let mut t = toml_edit::Table::new();
            // `[a.b]` without an empty `[a]` above it.
            t.set_implicit(i + 1 < parents.len());
            at.insert(p, toml_edit::Item::Table(t));
        }
        at = at
            .get_mut(p)
            .and_then(toml_edit::Item::as_table_mut)
            .ok_or_else(|| {
                file_error(
                    file,
                    format!(
                        "`{}` is not a table, so `{}` cannot be set in it",
                        parents[..=i].join("."),
                        whole.join(".")
                    ),
                )
            })?;
    }
    Ok(at)
}

fn toml_get<'d>(doc: &'d toml_edit::DocumentMut, path: &[String]) -> Option<&'d toml_edit::Item> {
    let mut at: &toml_edit::Item = doc.as_item();
    for p in path {
        at = at.as_table_like()?.get(p)?;
    }
    Some(at)
}

fn merge_toml(original: &Original, wanted: &Wanted) -> Result<(String, Vec<Change>), CliError> {
    let mut doc = parse_toml(original)?;
    let mut changes = Vec::new();
    for (path, value) in wanted {
        let before = toml_get(&doc, path).and_then(json_of);
        if before.as_ref() == Some(value) {
            continue;
        }
        let Some((last, parents)) = path.split_last() else {
            return Err(CliError::unexpected("an empty key path"));
        };
        let table = toml_table(&mut doc, parents, &original.path, path)?;
        table.insert(last, toml_item(value)?);
        changes.push(Change {
            path: path.clone(),
            before,
            after: value.clone(),
        });
    }
    if changes.is_empty() {
        return Ok((original.text()?.to_owned(), changes));
    }
    Ok((doc.to_string(), changes))
}

/// [`revert_json`] for a TOML file.
pub fn revert_toml(
    original: &Original,
    changes: &[Change],
) -> Result<(String, Vec<Vec<String>>), CliError> {
    let mut doc = parse_toml(original)?;
    let mut kept = Vec::new();
    for c in changes.iter().rev() {
        if toml_get(&doc, &c.path).and_then(json_of).as_ref() != Some(&c.after) {
            kept.push(c.path.clone());
            continue;
        }
        let Some((last, parents)) = c.path.split_last() else {
            continue;
        };
        let table = toml_table(&mut doc, parents, &original.path, &c.path)?;
        match &c.before {
            Some(v) => {
                table.insert(last, toml_item(v)?);
            }
            None => {
                table.remove(last);
            }
        }
    }
    Ok((doc.to_string(), kept))
}

/// Revert `changes` in a file of `format`.
pub fn revert(
    original: &Original,
    format: Format,
    changes: &[Change],
) -> Result<(String, Vec<Vec<String>>), CliError> {
    match format {
        Format::Json => revert_json(original, changes),
        Format::Toml => revert_toml(original, changes),
    }
}

// ------------------------------------------------------------------ writing

/// Write `bytes` to `path` through a temporary file beside it, keeping the
/// file's permissions (a new file: 0600, as it may name a credential helper).
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write as _;
    let fail = |e: std::io::Error| {
        CliError::new(
            CliCode::OutputFailed,
            format!("cannot write {}: {e}", path.display()),
        )
        .with_detail("path", path.display().to_string())
    };
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(dir).map_err(fail)?;
    let permissions = std::fs::metadata(path).ok().map(|m| m.permissions());
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(fail)?;
    tmp.write_all(bytes).map_err(fail)?;
    tmp.as_file().sync_all().map_err(fail)?;
    if let Some(p) = permissions {
        std::fs::set_permissions(tmp.path(), p).map_err(fail)?;
    }
    tmp.persist(path).map_err(|e| fail(e.error))?;
    Ok(())
}

// ------------------------------------------------------------------ diff

/// A unified diff of `before` and `after` (whole-file context is not
/// needed: three lines around each change), labelled with `path`.
pub fn unified_diff(path: &str, before: &str, after: &str) -> String {
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    if a == b {
        return String::new();
    }
    let ops = diff_ops(&a, &b);
    let mut out = format!("--- {path}\n+++ {path}\n");
    // Group the operations into hunks with three lines of context.
    const CONTEXT: usize = 3;
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, o)| !matches!(o, Op::Same(..)))
        .map(|(i, _)| i)
        .collect();
    let mut i = 0;
    while i < changed.len() {
        let start = changed[i].saturating_sub(CONTEXT);
        let mut end = changed[i];
        while i + 1 < changed.len() && changed[i + 1] <= end + 2 * CONTEXT + 1 {
            i += 1;
            end = changed[i];
        }
        let end = (end + CONTEXT + 1).min(ops.len());
        let (mut a_start, mut b_start) = (0, 0);
        for o in &ops[..start] {
            match o {
                Op::Same(..) => {
                    a_start += 1;
                    b_start += 1;
                }
                Op::Del(_) => a_start += 1,
                Op::Add(_) => b_start += 1,
            }
        }
        let a_len = ops[start..end]
            .iter()
            .filter(|o| !matches!(o, Op::Add(_)))
            .count();
        let b_len = ops[start..end]
            .iter()
            .filter(|o| !matches!(o, Op::Del(_)))
            .count();
        out.push_str(&format!(
            "@@ -{},{a_len} +{},{b_len} @@\n",
            if a_len == 0 { a_start } else { a_start + 1 },
            if b_len == 0 { b_start } else { b_start + 1 }
        ));
        for o in &ops[start..end] {
            match o {
                Op::Same(l) => out.push_str(&format!(" {l}\n")),
                Op::Del(l) => out.push_str(&format!("-{l}\n")),
                Op::Add(l) => out.push_str(&format!("+{l}\n")),
            }
        }
        i += 1;
    }
    out
}

#[derive(Debug)]
enum Op<'a> {
    Same(&'a str),
    Del(&'a str),
    Add(&'a str),
}

/// The edit script of `a` into `b` by longest common subsequence. The
/// files are small; past a size where the table would be large, the whole
/// of `a` is deleted and the whole of `b` added (still a correct diff).
fn diff_ops<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<Op<'a>> {
    // Trim the common head and tail first.
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    let mut ops: Vec<Op<'a>> = a[..head].iter().map(|l| Op::Same(l)).collect();
    if am.len().saturating_mul(bm.len()) > 4_000_000 {
        ops.extend(am.iter().map(|l| Op::Del(l)));
        ops.extend(bm.iter().map(|l| Op::Add(l)));
    } else {
        let (n, m) = (am.len(), bm.len());
        let mut lcs = vec![vec![0u32; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                lcs[i][j] = if am[i] == bm[j] {
                    lcs[i + 1][j + 1] + 1
                } else {
                    lcs[i + 1][j].max(lcs[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n || j < m {
            if i < n && j < m && am[i] == bm[j] {
                ops.push(Op::Same(am[i]));
                i += 1;
                j += 1;
            } else if i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1]) {
                ops.push(Op::Del(am[i]));
                i += 1;
            } else {
                ops.push(Op::Add(bm[j]));
                j += 1;
            }
        }
    }
    ops.extend(a[a.len() - tail..].iter().map(|l| Op::Same(l)));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn orig(text: Option<&str>) -> Original {
        Original {
            path: PathBuf::from("/x/settings.json"),
            bytes: text.map(|t| t.as_bytes().to_vec()),
        }
    }

    fn p(path: &str) -> Vec<String> {
        path.split('.').map(str::to_owned).collect()
    }

    #[test]
    fn json_members_are_merged_in_place() {
        let o = orig(Some(
            "{\n  \"theme\": \"dark\",\n  \"env\": {\"FOO\": \"1\"}\n}\n",
        ));
        let wanted = vec![
            (p("env.ANTHROPIC_BASE_URL"), json!("https://gw")),
            (p("apiKeyHelper"), json!("brutor auth runtime-key")),
        ];
        let (text, changes) = merge(&o, Format::Json, &wanted).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["env"]["FOO"], "1");
        assert_eq!(v["env"]["ANTHROPIC_BASE_URL"], "https://gw");
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].before, None);
        // The user's member order is kept: theme first.
        assert!(text.find("theme").unwrap() < text.find("apiKeyHelper").unwrap());
        // Again: nothing to change, the text is the file's own.
        let again = orig(Some(&text));
        let (same, none) = merge(&again, Format::Json, &wanted).unwrap();
        assert!(none.is_empty());
        assert_eq!(same, text);
    }

    #[test]
    fn json_with_comments_or_a_non_object_on_the_way_is_refused() {
        let o = orig(Some("{ // mine\n \"a\": 1 }"));
        let e = merge(&o, Format::Json, &vec![(p("b"), json!(1))]).unwrap_err();
        assert_eq!(e.code, "invalid_file");
        let o = orig(Some("{\"env\": \"not an object\"}"));
        let e = merge(&o, Format::Json, &vec![(p("env.X"), json!(1))]).unwrap_err();
        assert!(
            e.message.contains("`env` is not an object"),
            "{}",
            e.message
        );
        let o = orig(Some("[1]"));
        assert!(merge(&o, Format::Json, &vec![(p("b"), json!(1))]).is_err());
    }

    #[test]
    fn json_revert_restores_only_what_still_holds_the_value_set() {
        let o = orig(Some("{\"a\": 1, \"b\": {\"c\": 2}}"));
        let wanted = vec![(p("a"), json!(9)), (p("b.d"), json!(3)), (p("e"), json!(4))];
        let (text, changes) = merge(&o, Format::Json, &wanted).unwrap();
        // The user then changes `e` and adds `f`.
        let mut v: Map<String, Value> = serde_json::from_str(&text).unwrap();
        v.insert("e".into(), json!("mine"));
        v.insert("f".into(), json!(true));
        let edited = orig(Some(&json_text(&v)));
        let (back, kept) = revert(&edited, Format::Json, &changes).unwrap();
        let back: Value = serde_json::from_str(&back).unwrap();
        assert_eq!(back, json!({"a": 1, "b": {"c": 2}, "e": "mine", "f": true}));
        assert_eq!(kept, vec![p("e")]);
    }

    #[test]
    fn toml_keeps_comments_and_layout() {
        let src = "# my codex\nmodel = \"gpt-6\" # pinned\n\n[profiles.work]\nmodel = \"o9\"\n";
        let o = Original {
            path: PathBuf::from("/x/config.toml"),
            bytes: Some(src.as_bytes().to_vec()),
        };
        let wanted = vec![
            (p("model_provider"), json!("brutor")),
            (
                p("model_providers.brutor.base_url"),
                json!("https://gw/v1/proxy/llm"),
            ),
            (
                p("model_providers.brutor.auth.args"),
                json!(["auth", "runtime-key", "--profile", "default"]),
            ),
        ];
        let (text, changes) = merge(&o, Format::Toml, &wanted).unwrap();
        assert!(text.starts_with("# my codex\n"), "{text}");
        assert!(text.contains("model = \"gpt-6\" # pinned"), "{text}");
        assert!(text.contains("[model_providers.brutor]"), "{text}");
        assert!(
            !text.contains("[model_providers]\n"),
            "no empty parent table: {text}"
        );
        assert_eq!(changes.len(), 3);
        let doc: toml::Table = text.parse().unwrap();
        assert_eq!(doc["model_provider"].as_str(), Some("brutor"));
        // Idempotent.
        let again = Original {
            path: o.path.clone(),
            bytes: Some(text.clone().into_bytes()),
        };
        let (same, none) = merge(&again, Format::Toml, &wanted).unwrap();
        assert!(none.is_empty());
        assert_eq!(same, text);
        // Reverted member by member, the user's text stays.
        let (back, kept) = revert(&again, Format::Toml, &changes).unwrap();
        assert!(kept.is_empty());
        let back: toml::Table = back.parse().unwrap();
        assert!(back.get("model_provider").is_none());
        assert_eq!(back["model"].as_str(), Some("gpt-6"));
    }

    #[test]
    fn broken_toml_is_refused() {
        let o = Original {
            path: PathBuf::from("/x/config.toml"),
            bytes: Some(b"model = \n".to_vec()),
        };
        assert!(merge(&o, Format::Toml, &vec![(p("a"), json!(1))]).is_err());
        let o = Original {
            path: PathBuf::from("/x/config.toml"),
            bytes: Some(b"model_providers = 3\n".to_vec()),
        };
        let e = merge(
            &o,
            Format::Toml,
            &vec![(p("model_providers.b.x"), json!(1))],
        )
        .unwrap_err();
        assert!(e.message.contains("not a table"), "{}", e.message);
    }

    #[test]
    fn a_diff_shows_the_changed_lines_with_context() {
        let before = "a\nb\nc\nd\ne\nf\ng\nh\n";
        let after = "a\nb\nc\nD\ne\nf\ng\nh\ni\n";
        let d = unified_diff("f", before, after);
        assert!(d.starts_with("--- f\n+++ f\n@@ "), "{d}");
        assert!(d.contains("-d\n+D\n"), "{d}");
        assert!(d.contains("+i\n"), "{d}");
        assert_eq!(unified_diff("f", before, before), "");
        let new = unified_diff("f", "", "x\n");
        assert!(new.contains("@@ -0,0 +1,1 @@\n+x\n"), "{new}");
    }
}
