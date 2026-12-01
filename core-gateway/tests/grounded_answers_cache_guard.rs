// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A grounded answer never enters the response cache, and the response cache
//! never answers a grounded request.
//!
//! An answer grounded in a knowledge base was written from the documents the
//! asker may see. The response cache is keyed on the request, not on the
//! asker's document permissions, and it is not told when a document or a
//! permission changes: an answer it kept would be served to another asker of
//! the group, and after a revocation. So every request path that grounds
//! (the chat route, which the User Portal's chat also calls, streamed and
//! not) asks the context enricher whether the group is grounded and, when it
//! is, neither looks the request up nor plans a store; it uses no dispatch
//! cache either. Retrieval has a cache of its own, keyed on the asker's
//! principals and the knowledge base's change log.
//!
//! The rule, held for every function of `src/` and of the Enterprise
//! workspace's `src/` that grounds (calls `.grounded()` or
//! `context_enrichment::enrich_chat(`):
//!
//! * each response-cache lookup (`cache_session….lookup(`) is the `else` of
//!   `if kb_grounded { None }`;
//! * each store plan (`.plan_store(`) is in the condition chain or the block
//!   of an `if` whose condition has `!kb_grounded`;
//! * each dispatch cache it forwards with (`.dispatch_cache(`) is the
//!   `else` of `if kb_grounded { None }` too.
//!
//! The behaviour is pinned in `enterprise/tests/integration/context_enricher_surfaces.rs`;
//! this scan keeps the shape from being lost on a path the behaviour tests
//! do not drive. Proven against the shapes it forbids.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// A call that makes the function a grounding one.
const GROUNDING: [&str; 2] = [".grounded()", "context_enrichment::enrich_chat("];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// `src` with `//` comments blanked (same length, so offsets hold).
fn without_comments(src: &str) -> String {
    src.lines()
        .map(|line| match line.find("//") {
            Some(at) if !line[..at].contains('"') => {
                format!("{}{}", &line[..at], " ".repeat(line.len() - at))
            }
            _ => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The top-level functions of a file (and of its `impl` blocks): each from
/// its `fn` line to the next one.
fn functions(code: &str) -> Vec<(String, &str)> {
    let starts: Vec<(usize, String)> = code
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .chain(std::iter::once(0))
        .filter_map(|at| {
            let line = &code[at..code[at..].find('\n').map_or(code.len(), |e| at + e)];
            let t = line.trim_start();
            let indent = line.len() - t.len();
            let t = t
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ")
                .trim_start_matches("async ");
            (indent <= 4 && t.starts_with("fn ")).then(|| {
                let name = t[3..].split(['(', '<']).next().unwrap_or("").to_string();
                (at, name)
            })
        })
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_iter()
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(i, (at, name))| {
            let end = starts.get(i + 1).map_or(code.len(), |(next, _)| *next);
            (name.clone(), &code[*at..end])
        })
        .collect()
}

/// The offset just past the `}` that closes the `{` at `open`.
fn block_end(code: &str, open: usize) -> usize {
    let mut depth = 0usize;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return open + i + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// The `{` that opens the block of the condition starting at `from`: the
/// first one outside parentheses.
fn block_open(code: &str, from: usize) -> Option<usize> {
    let mut parens = 0i32;
    for (i, c) in code[from..].char_indices() {
        match c {
            '(' => parens += 1,
            ')' => parens -= 1,
            '{' if parens == 0 => return Some(from + i),
            ';' if parens == 0 => return None,
            _ => {}
        }
    }
    None
}

/// Whether `at` is in the condition chain or the block of an `if` whose
/// condition (from its `if` to its block) has `!kb_grounded`.
fn under_not_grounded(code: &str, at: usize) -> bool {
    code[..at].match_indices("!kb_grounded").any(|(guard, _)| {
        let Some(open) = block_open(code, guard) else {
            return false;
        };
        let opened_by_an_if = code[..guard]
            .rfind("if ")
            .is_some_and(|i| !code[i..guard].contains(['{', '}', ';']));
        opened_by_an_if && (at < open || at < block_end(code, open))
    })
}

/// Whether `at` is in the `else` block of `if kb_grounded { None }`.
fn in_else_of_grounded_none(code: &str, at: usize) -> bool {
    code[..at]
        .match_indices("if kb_grounded {")
        .any(|(i, needle)| {
            let open = i + needle.len() - 1;
            let close = block_end(code, open);
            if code[open + 1..close - 1].trim() != "None" {
                return false;
            }
            let Some(after_else) = code[close..].trim_start().strip_prefix("else") else {
                return false;
            };
            let after_else = after_else.trim_start();
            if !after_else.starts_with('{') {
                return false;
            }
            // A suffix of `code`: its offset is what is left.
            let else_open = code.len() - after_else.len();
            else_open < at && at < block_end(code, else_open)
        })
}

fn is_lookup(code: &str, at: usize) -> bool {
    // `cache_session.lookup(`, `cache_session_bg.lookup(`, …
    let before = &code[..at];
    let receiver: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    receiver.starts_with("cache_session")
}

fn violations(file: &str, src: &str) -> Vec<String> {
    let code = without_comments(src);
    let mut found = Vec::new();
    for (name, body) in functions(&code) {
        if !GROUNDING.iter().any(|g| body.contains(g)) {
            continue;
        }
        for (at, _) in body.match_indices(".lookup(") {
            if is_lookup(body, at) && !in_else_of_grounded_none(body, at) {
                found.push(format!(
                    "{file}: {name}: a response-cache lookup that a grounded request reaches"
                ));
            }
        }
        for (at, _) in body.match_indices(".plan_store(") {
            if !under_not_grounded(body, at) {
                found.push(format!(
                    "{file}: {name}: a response-cache store a grounded answer reaches"
                ));
            }
        }
        for (at, _) in body.match_indices(".dispatch_cache(") {
            if !in_else_of_grounded_none(body, at) {
                found.push(format!(
                    "{file}: {name}: a dispatch cache a grounded request reaches"
                ));
            }
        }
    }
    found
}

fn sources() -> Vec<(String, String)> {
    let mut files = Vec::new();
    rust_files(Path::new("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    files
        .into_iter()
        .map(|path| {
            let name = path.to_string_lossy().replace('\\', "/");
            let src = fs::read_to_string(&path).unwrap();
            (name, src)
        })
        .collect()
}

#[test]
fn a_grounded_answer_never_enters_the_response_cache() {
    let sources = sources();
    let grounding: Vec<&str> = sources
        .iter()
        .filter(|(_, src)| {
            let code = without_comments(src);
            functions(&code)
                .iter()
                .any(|(_, body)| GROUNDING.iter().any(|g| body.contains(g)))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        grounding.iter().any(|f| f.ends_with("src/routes/llm.rs")),
        "the scan found the chat route's grounding: {grounding:?}"
    );
    // The chat route's two stores (streamed, not streamed) and its lookup
    // are the ones held.
    let chat = fs::read_to_string("src/routes/llm.rs").unwrap();
    let code = without_comments(&chat);
    let (_, handler) = functions(&code)
        .into_iter()
        .find(|(_, body)| body.contains("let kb_grounded = enrichment.grounded();"))
        .expect("the grounding chat handler");
    assert_eq!(handler.matches(".plan_store(").count(), 2);
    assert_eq!(handler.matches("cache_session.lookup(").count(), 1);
    assert_eq!(handler.matches(".dispatch_cache(").count(), 1);

    let found: Vec<String> = sources
        .iter()
        .flat_map(|(name, src)| violations(name, src))
        .collect();
    assert!(
        found.is_empty(),
        "grounded answers and the response cache:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_guard_catches_what_it_guards() {
    const HELD: &str = r#"
async fn chat(state: S) -> R {
    let kb_grounded = enrichment.grounded();
    let cached = if kb_grounded {
        None
    } else {
        cache_session.lookup(&cache_key).await
    };
    tokio::spawn(async move {
        if !guardrail_blocked
            && !kb_grounded
            && let Some(plan) = cache_session_bg.plan_store(&cache_key, StoreFacts { a: 1 })
        {
            plan.commit(serde_json::json!({"x": {"y": 1}}));
        }
    });
    if success && !kb_grounded {
        let x = 1;
        cache_store_plan = cache_session.plan_store(&key, StoreFacts { b: 2 });
    }
}
"#;
    assert_eq!(violations("src/x.rs", HELD), Vec::<String>::new());

    // The lookup on both branches.
    let plant = HELD.replace(
        "let cached = if kb_grounded {\n        None\n    } else {\n        cache_session.lookup(&cache_key).await\n    };",
        "let cached = cache_session.lookup(&cache_key).await;",
    );
    assert_eq!(violations("src/x.rs", &plant).len(), 1, "{plant}");
    // The `if` answering something other than "nothing".
    let plant = HELD.replace(
        "        None\n    } else {",
        "        cached_elsewhere()\n    } else {",
    );
    assert_eq!(violations("src/x.rs", &plant).len(), 1);
    // A store without the guard.
    let plant = HELD.replace("if success && !kb_grounded {", "if success {");
    assert_eq!(violations("src/x.rs", &plant).len(), 1);
    // A guard in a block that closed before the store.
    let plant = HELD.replace(
        "    if success && !kb_grounded {\n        let x = 1;\n        cache_store_plan",
        "    if success && !kb_grounded {\n        let x = 1;\n    }\n    {\n        cache_store_plan",
    );
    assert_eq!(violations("src/x.rs", &plant).len(), 1, "{plant}");
    // The streamed store's guard dropped.
    let plant = HELD.replace("            && !kb_grounded\n", "");
    assert_eq!(violations("src/x.rs", &plant).len(), 1);
    // A dispatch cache on the grounding path.
    let plant = HELD.replace(
        "let x = 1;",
        "let x = state.response_cache.dispatch_cache(&h, &a);",
    );
    assert_eq!(violations("src/x.rs", &plant).len(), 1);
    // A guard in a comment does not count.
    let plant = HELD.replace(
        "if success && !kb_grounded {",
        "if success { // && !kb_grounded",
    );
    assert_eq!(violations("src/x.rs", &plant).len(), 1);
    // A function that does not ground is not this rule's.
    let plant = HELD
        .replace(
            "let kb_grounded = enrichment.grounded();",
            "let kb_grounded = false;",
        )
        .replace("if success && !kb_grounded {", "if success {");
    assert!(violations("src/x.rs", &plant).is_empty());
    // Grounding through the helper makes it one.
    let plant = HELD
        .replace(
            "let kb_grounded = enrichment.grounded();",
            "context_enrichment::enrich_chat(&mut r).await;",
        )
        .replace("if success && !kb_grounded {", "if success {");
    assert_eq!(violations("src/x.rs", &plant).len(), 1);
}
