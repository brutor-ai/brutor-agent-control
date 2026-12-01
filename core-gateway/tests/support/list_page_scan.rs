// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The scan behind the list-page guards (the Community crate's
//! `tests/list_page_guard.rs` and the Enterprise workspace's): nothing is
//! silently truncated. A route's query that takes a size (`limit`,
//! `page_size`, `per_page`, `max_results`) also takes a position (`offset`
//! or `page`) so a caller can reach every row, or is listed as an exception
//! with its reason (a cursor stream that answers its next cursor, a
//! verification walk that says when it stopped). The same holds for a
//! handler that reads `limit` out of a query map.
//!
//! Included by path (`#[path = ".../support/list_page_scan.rs"] mod scan;`).

use std::fs;
use std::path::Path;

/// Query fields that bound how many rows a list answers.
pub const SIZE: [&str; 4] = ["limit", "page_size", "per_page", "max_results"];
/// Query fields that place a page in the whole list.
pub const POSITION: [&str; 2] = ["offset", "page"];

/// `(name, field names)` of each `struct` of `src` with named fields.
pub fn structs(src: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in src.lines() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if let Some((_, fields)) = current.as_mut() {
            if t.starts_with('}') {
                out.push(current.take().expect("open struct"));
                continue;
            }
            let t = t.strip_prefix("pub ").unwrap_or(t);
            if let Some((name, _)) = t.split_once(':')
                && !name.is_empty()
                && name.chars().all(|c| c.is_alphanumeric() || c == '_')
            {
                fields.push(name.to_string());
            }
            continue;
        }
        let decl = t.strip_prefix("pub ").unwrap_or(t);
        let decl = decl.strip_prefix("pub(crate) ").unwrap_or(decl);
        if let Some(rest) = decl.strip_prefix("struct ")
            && t.ends_with('{')
        {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            current = Some((name, Vec::new()));
        }
    }
    out
}

/// The query structs and query-map readers of `src` that take a size and no
/// position, as `file::Name`, leaving out the `exempt` ones (`(file, name,
/// reason)`).
pub fn violations(file: &str, src: &str, exempt: &[(&str, &str, &str)]) -> Vec<String> {
    let is_exempt = |name: &str| exempt.iter().any(|(f, n, _)| *f == file && *n == name);
    let mut out: Vec<String> = structs(src)
        .into_iter()
        .filter(|(_, fields)| fields.iter().any(|f| SIZE.contains(&f.as_str())))
        .filter(|(_, fields)| !fields.iter().any(|f| POSITION.contains(&f.as_str())))
        .filter(|(name, _)| !is_exempt(name))
        .map(|(name, _)| format!("{file}::{name}"))
        .collect();
    out.extend(
        super_fns(src)
            .into_iter()
            .filter(|(_, body)| SIZE.iter().any(|s| body.contains(&format!("get(\"{s}\")"))))
            .filter(|(_, body)| {
                !POSITION
                    .iter()
                    .any(|p| body.contains(&format!("get(\"{p}\")")))
            })
            .filter(|(name, _)| !is_exempt(name))
            .map(|(name, _)| format!("{file}::{name}")),
    );
    out
}

#[path = "fn_scan.rs"]
mod fn_scan;

fn super_fns(src: &str) -> Vec<(String, String)> {
    fn_scan::functions(src)
}

/// Every `.rs` file under `dir` (relative to `root`, `/`-separated).
pub fn rust_files(root: &Path, dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.join(dir)];
    while let Some(at) = stack.pop() {
        let Ok(entries) = fs::read_dir(&at) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path.strip_prefix(root).expect("under root");
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

/// The violations of every file under each of `dirs`.
pub fn scan(root: &Path, dirs: &[&str], exempt: &[(&str, &str, &str)]) -> Vec<String> {
    dirs.iter()
        .flat_map(|dir| rust_files(root, dir))
        .flat_map(|file| {
            let src = fs::read_to_string(root.join(&file)).expect("read source");
            violations(&file, &src, exempt)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Silent caps: a literal SQL `LIMIT`, a clamped window, a literal `.take(n)`
// ---------------------------------------------------------------------------

/// The source with every comment and the inside of every string, byte string
/// and char literal blanked to spaces (newlines kept), so a scan of the code
/// never reads text, and every offset still points where it did; with the
/// string literals, each as `(offset of its opening quote, its text)`.
pub fn split_code(src: &str) -> (String, Vec<(usize, String)>) {
    let b = src.as_bytes();
    let mut code = b.to_vec();
    let mut literals = Vec::new();
    let blank = |code: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut code[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let end = src[i..].find('\n').map_or(b.len(), |n| i + n);
            blank(&mut code, i, end);
            i = end;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let (mut depth, mut j) = (1, i + 2);
            while j < b.len() && depth > 0 {
                if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                    depth += 1;
                    j += 2;
                } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                    depth -= 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            blank(&mut code, i, j);
            i = j;
        } else if c == b'r'
            && (i == 0 || !ident(b[i - 1]) || (b[i - 1] == b'b' && (i < 2 || !ident(b[i - 2]))))
            && matches!(b.get(i + 1), Some(b'#') | Some(b'"'))
        {
            let hashes = b[i + 1..].iter().take_while(|&&h| h == b'#').count();
            if b.get(i + 1 + hashes) != Some(&b'"') {
                i += 1;
                continue;
            }
            let open = i + 1 + hashes;
            let close: String = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            let end = src[open + 1..]
                .find(&close)
                .map_or(b.len(), |n| open + 1 + n);
            literals.push((open, src[open + 1..end].to_string()));
            blank(&mut code, open + 1, end);
            i = (end + close.len()).min(b.len());
        } else if c == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let end = j.min(b.len());
            literals.push((i, src[i + 1..end].to_string()));
            blank(&mut code, i + 1, end);
            i = end + 1;
        } else if c == b'\'' {
            // A char literal (`'x'`, `'\n'`, `'"'`), else a lifetime.
            if b.get(i + 1) == Some(&b'\\') {
                let end = src[i + 2..].find('\'').map_or(b.len(), |n| i + 2 + n);
                blank(&mut code, i + 1, end);
                i = end + 1;
            } else if let Some(ch) = src[i + 1..].chars().next()
                && b.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
            {
                blank(&mut code, i + 1, i + 1 + ch.len_utf8());
                i += 2 + ch.len_utf8();
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    (
        String::from_utf8(code).expect("blanking keeps UTF-8 (whole characters become spaces)"),
        literals,
    )
}

/// Where the code under test ends: the first `#[cfg(test)]` module.
fn production_end(code: &str) -> usize {
    let mut at = 0;
    for line in code.split_inclusive('\n') {
        if line.starts_with("#[cfg(test)]") {
            let rest = code[at + line.len()..].trim_start();
            if rest.starts_with("mod ") || rest.starts_with("pub mod ") {
                return at;
            }
        }
        at += line.len();
    }
    code.len()
}

/// The name of the innermost function declared before `offset` of `code`
/// (comments and literals blanked): the function a statement belongs to.
pub fn enclosing_fn(code: &str, offset: usize) -> String {
    let b = code.as_bytes();
    let mut name = String::from("<top level>");
    let mut from = 0;
    while let Some(n) = code[from..offset].find("fn ") {
        let at = from + n;
        from = at + 3;
        if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
            continue;
        }
        let id: String = code[at + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !id.is_empty() {
            name = id;
        }
    }
    name
}

/// What a literal `LIMIT` of `sql` caps at: `LIMIT <n>` with `n` 3 or more,
/// or `LIMIT {CONST}` (a constant formatted in). `LIMIT 1` (a one-row probe)
/// and `LIMIT 2` (a uniqueness check: one row, or more than one) are fine by
/// rule; `LIMIT $n` is a bound value, the route's own window.
pub fn sql_caps(sql: &str) -> Vec<String> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(n) = sql[from..].find("LIMIT") {
        let at = from + n;
        from = at + 5;
        if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
            continue;
        }
        let rest = sql[at + 5..].trim_start_matches(|c: char| c.is_whitespace() || c == '\\');
        if rest.len() == sql.len() - at - 5 {
            continue; // `LIMITS`, `LIMIT_…`: not the keyword
        }
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(n) = digits.parse::<u64>() {
            if n >= 3 {
                out.push(format!("LIMIT {n}"));
            }
        } else if let Some(inner) = rest.strip_prefix('{') {
            let name: String = inner
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !name.is_empty() && inner[name.len()..].starts_with('}') {
                out.push(format!("LIMIT {{{name}}}"));
            }
        }
    }
    out
}

fn is_exempt(exempt: &[(&str, &str, &str)], file: &str, function: &str) -> bool {
    exempt.iter().any(|(f, n, _)| *f == file && *n == function)
}

/// The literal SQL caps of `src` (production code), as
/// `file::function: LIMIT …`, leaving out the `exempt` functions.
pub fn sql_limit_violations(file: &str, src: &str, exempt: &[(&str, &str, &str)]) -> Vec<String> {
    let (code, literals) = split_code(src);
    let end = production_end(&code);
    literals
        .into_iter()
        .filter(|(at, _)| *at < end)
        .flat_map(|(at, text)| {
            let function = enclosing_fn(&code, at);
            sql_caps(&text)
                .into_iter()
                .map(move |cap| (function.clone(), cap))
        })
        .filter(|(function, _)| !is_exempt(exempt, file, function))
        .map(|(function, cap)| format!("{file}::{function}: {cap}"))
        .collect()
}

/// The names a window is held in.
pub const WINDOW: [&str; 6] = [
    "limit",
    "page_size",
    "per_page",
    "max_results",
    "offset",
    "page",
];

/// The `let` statements of `code` (blanked) from `let` to the `;` that ends
/// them (outside brackets), each as `(offset, its pattern, its text)`.
fn let_statements(code: &str) -> Vec<(usize, String, String)> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(n) = code[from..].find("let ") {
        let at = from + n;
        from = at + 4;
        if at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_') {
            continue;
        }
        let Some(eq) = code[at..].find('=').map(|n| at + n) else {
            continue;
        };
        let pattern = code[at + 4..eq].to_string();
        let mut depth = 0i32;
        let mut stop = code.len();
        for (j, c) in code[eq..].char_indices() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                ';' if depth <= 0 => {
                    stop = eq + j;
                    break;
                }
                _ => {}
            }
            if depth < 0 {
                stop = eq + j;
                break;
            }
        }
        out.push((at, pattern, code[eq..stop].to_string()));
    }
    out
}

/// The names a `let` pattern binds (`limit`, `mut page`, `(limit, offset)`,
/// `page_size: i64`).
fn bound_names(pattern: &str) -> Vec<String> {
    let pattern = pattern.split(':').next().unwrap_or_default();
    pattern
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty() && *w != "mut")
        .map(String::from)
        .collect()
}

/// The windows of `src` (production code) a statement clamps instead of
/// refusing: a `let` that binds a window name ([`WINDOW`]) and calls
/// `.clamp(`, `.min(` or `.max(`, as `file::function: let <pattern>`,
/// leaving out the `exempt` functions.
pub fn clamp_violations(file: &str, src: &str, exempt: &[(&str, &str, &str)]) -> Vec<String> {
    let (code, _) = split_code(src);
    let end = production_end(&code);
    let_statements(&code[..end])
        .into_iter()
        .filter(|(_, pattern, _)| {
            bound_names(pattern)
                .iter()
                .any(|n| WINDOW.contains(&n.as_str()))
        })
        .filter(|(_, _, text)| {
            [".clamp(", ".min(", ".max("]
                .iter()
                .any(|m| text.contains(m))
        })
        .map(|(at, pattern, _)| (enclosing_fn(&code, at), pattern))
        .filter(|(function, _)| !is_exempt(exempt, file, function))
        .map(|(function, pattern)| format!("{file}::{function}: let {}", pattern.trim()))
        .collect()
}

/// The literal `.take(<n>)` calls of `src` (production code), which cut an
/// iterator at a fixed count and say nothing, as `file::function: .take(n)`,
/// leaving out `.chars().take(n)` (text cut for a log line) and the `exempt`
/// functions.
pub fn take_violations(file: &str, src: &str, exempt: &[(&str, &str, &str)]) -> Vec<String> {
    let (code, _) = split_code(src);
    let end = production_end(&code);
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(n) = code[from..end].find(".take(") {
        let at = from + n;
        from = at + 6;
        let digits: String = code[at + 6..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .collect();
        if digits.is_empty() || !code[at + 6 + digits.len()..].starts_with(')') {
            continue;
        }
        if code[..at].trim_end().ends_with(".chars()") {
            continue;
        }
        let function = enclosing_fn(&code, at);
        if !is_exempt(exempt, file, &function) {
            out.push(format!("{file}::{function}: .take({digits})"));
        }
    }
    out
}

/// `(file, function, reason)`: the exemptions of a scan.
pub type Exempt<'a> = [(&'a str, &'a str, &'a str)];

/// A per-file check: `(file, source, exemptions)` to the violations named.
pub type Check = fn(&str, &str, &Exempt<'_>) -> Vec<String>;

/// `check` over every file under each of `dirs`.
pub fn scan_with(
    root: &Path,
    dirs: &[&str],
    exempt: &[(&str, &str, &str)],
    check: Check,
) -> Vec<String> {
    dirs.iter()
        .flat_map(|dir| rust_files(root, dir))
        .flat_map(|file| {
            let src = fs::read_to_string(root.join(&file)).expect("read source");
            check(&file, &src, exempt)
        })
        .collect()
}

/// Every exemption names a function of its file and says why.
pub fn check_exemptions(root: &Path, exempt: &[(&str, &str, &str)]) {
    for (file, name, reason) in exempt {
        assert!(!reason.trim().is_empty(), "{file}::{name} has no reason");
        let src = fs::read_to_string(root.join(file))
            .unwrap_or_else(|e| panic!("{file}::{name} is exempt but {file} is not there ({e})"));
        assert!(
            src.contains(&format!("fn {name}(")) || src.contains(&format!("fn {name}<")),
            "{file}::{name} is exempt but is not there"
        );
    }
}
