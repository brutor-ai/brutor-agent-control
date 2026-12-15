// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The scan of `tests/upstream_send_guard.rs` (the Community crate) and of
//! `enterprise/tests/upstream_send_guard.rs` (the Enterprise workspace): one
//! scanner, each workspace with its own lists.
//!
//! Every request sent with a model's credential goes through ONE function,
//! `services::upstream_send::send`: the only place that attaches the
//! provider's authentication, the model's filtered extra headers and the
//! call-chain headers, and reports the response to the run. The scan:
//!
//! 1. lists every call of `upstream_send::send(` by file and function and
//!    compares it with the workspace's enumerated list: a call site that
//!    appears, or one that disappears, without the list being updated fails;
//! 2. refuses any other `.send()` in a provider file, except the ones named
//!    with the reason (a public fetch with no credential);
//! 3. refuses `.bearer_auth(` and `.basic_auth(` everywhere but the files
//!    named with the reason (none of them sends with a model's credential);
//! 4. refuses the adapter's authentication headers outside the final send
//!    (`providers::auth_headers(` only in `upstream_send.rs`,
//!    `.auth_headers_for_endpoint(` only in `providers.rs`);
//! 5. refuses `.token_client()` outside the token callers named, and the
//!    provider client's test constructors in production code;
//! 6. refuses a request built with no model row (`Row::None`) outside the
//!    sites named with the reason: a send with a model's credential names
//!    the model's row, so that its filtered extra headers go on every such
//!    send (a cloud row's take none: they are signed or carry a Google
//!    token, which the final send decides from the row).
//!
//! Production code only: every `#[cfg(test)]` item is removed before the
//! scan.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// One workspace's lists.
pub struct Rules<'a> {
    /// `(file, function, calls)`: every caller of the final send.
    pub callers: &'a [(&'a str, &'a str, usize)],
    /// Files that send with a model's credential.
    pub provider_files: &'a [&'a str],
    /// `(file, function, sends, reason)`: a `.send()` in a provider file
    /// that is not a send to the provider with the model's credential.
    pub other_sends: &'a [(&'a str, &'a str, usize, &'a str)],
    /// `(file, reason)`: files that may call `.bearer_auth(` /
    /// `.basic_auth(`; none sends with a model's credential.
    pub bearer_allowed: &'a [(&'a str, &'a str)],
    /// `(file, function)`: the callers of `ProviderClient::token_client`.
    pub token_client_callers: &'a [(&'a str, &'a str)],
    /// `(file, function, reason)`: the sites that build a request with no
    /// model row (`Row::None`), none with a model's credential.
    pub no_row: &'a [(&'a str, &'a str, &'a str)],
    /// `(file, reason)`: files under `src/` compiled for tests only (their
    /// module is behind `#[cfg(any(test, feature = "db-tests"))]`): not
    /// production code, not scanned.
    pub test_support: &'a [(&'a str, &'a str)],
}

/// The production part of `src`: every `#[cfg(test)]` item removed.
pub fn production(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "#[cfg(test)]" {
            // Skip the item: to the end of its first brace block, or its `;`.
            let mut depth = 0i64;
            let mut opened = false;
            let mut j = i + 1;
            while j < lines.len() {
                let code = strip(lines[j]);
                for c in code.chars() {
                    match c {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                if (opened && depth <= 0) || (!opened && code.trim_end().ends_with(';')) {
                    break;
                }
                j += 1;
            }
            // The item's lines stay, empty, so that line numbers hold.
            out.extend(std::iter::repeat_n("", j.min(lines.len() - 1) + 1 - i));
            i = j + 1;
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

/// `line` without its comment and the contents of its string and char
/// literals (each kept as an empty `""`), so that braces and calls in them
/// are not code.
pub fn strip(line: &str) -> String {
    let b: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == '/' && b.get(i + 1) == Some(&'/') {
            break;
        }
        if c == '"' {
            out.push_str("\"\"");
            i += 1;
            while i < b.len() && b[i] != '"' {
                if b[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if c == '\''
            && i + 2 < b.len()
            && (b[i + 2] == '\'' || (b[i + 1] == '\\' && b.get(i + 3) == Some(&'\'')))
        {
            out.push_str("' '");
            i += if b[i + 1] == '\\' { 4 } else { 3 };
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// For each line of `src` (production text), the innermost function whose
/// body holds it (`""` outside every function). A multi-line string's
/// continuation lines are read as code; no production string of the
/// scanned files holds an unbalanced brace.
pub fn enclosing_functions(src: &str) -> Vec<String> {
    let mut stack: Vec<(String, i64)> = Vec::new();
    let mut pending: Option<String> = None;
    let mut depth = 0i64;
    let mut out = Vec::new();
    for line in src.lines() {
        let code = strip(line);
        out.push(stack.last().map(|(n, _)| n.clone()).unwrap_or_default());
        if let Some(name) = fn_name(&code) {
            pending = Some(name);
        }
        for c in code.chars() {
            match c {
                '{' => {
                    if let Some(name) = pending.take() {
                        stack.push((name, depth));
                    }
                    depth += 1;
                }
                '}' => {
                    depth -= 1;
                    if stack.last().is_some_and(|(_, d)| *d == depth) {
                        stack.pop();
                    }
                }
                ';' => {
                    // A declaration without a body (a trait method).
                    if pending.is_some() && !code.contains('{') {
                        pending = None;
                    }
                }
                _ => {}
            }
        }
        // The line a function's body opens on is the function's own.
        if let (Some(last), Some((name, _))) = (out.last_mut(), stack.last())
            && last.is_empty()
        {
            *last = name.clone();
        }
    }
    out
}

fn fn_name(code: &str) -> Option<String> {
    let at = code.find("fn ")?;
    if at > 0 {
        let before = code.as_bytes()[at - 1];
        if before.is_ascii_alphanumeric() || before == b'_' {
            return None;
        }
    }
    let rest = &code[at + 3..];
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// `(function, count)` of every occurrence of `needle` in the code of
/// `src` (production text), comments and strings excluded.
pub fn occurrences(src: &str, needle: &str) -> BTreeMap<String, usize> {
    let functions = enclosing_functions(src);
    let mut found = BTreeMap::new();
    for (line, function) in src.lines().zip(functions) {
        let n = strip(line).matches(needle).count();
        if n > 0 {
            *found.entry(function).or_insert(0) += n;
        }
    }
    found
}

/// The calls of the final send in `src`: `upstream_send::send(`, not its
/// definition.
pub fn final_send_calls(src: &str) -> BTreeMap<String, usize> {
    occurrences(src, "upstream_send::send(")
}

/// The `.send()` calls of `src` by function.
pub fn sends(src: &str) -> BTreeMap<String, usize> {
    occurrences(src, ".send()")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Every production source file under `root/src`, by its path relative to
/// `root`, and its production text.
pub fn sources(root: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut out: Vec<(String, String)> = files
        .into_iter()
        .filter(|p| !p.to_string_lossy().contains("/src/bin/"))
        .map(|p| {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&p).unwrap();
            (rel, production(&text))
        })
        .collect();
    out.sort();
    out
}

/// Every failure of `rules` over `files` (`(path, production text)`).
pub fn check(files: &[(String, String)], rules: &Rules<'_>) -> Vec<String> {
    let mut failures = Vec::new();
    for (f, _) in rules.test_support {
        if !files.iter().any(|(p, _)| p == f) {
            failures.push(format!(
                "{f}: listed as test support, but it is gone: take it off the list"
            ));
        }
    }
    let files: Vec<(String, String)> = files
        .iter()
        .filter(|(p, _)| !rules.test_support.iter().any(|(f, _)| f == p))
        .cloned()
        .collect();
    let files = &files[..];

    // 1. The callers of the final send, as enumerated.
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (path, src) in files {
        for (function, n) in final_send_calls(src) {
            found.insert((path.clone(), function), n);
        }
    }
    let listed: BTreeMap<(String, String), usize> = rules
        .callers
        .iter()
        .map(|(f, func, n)| (((*f).to_string(), (*func).to_string()), *n))
        .collect();
    for (key, n) in &found {
        match listed.get(key) {
            None => failures.push(format!(
                "{}::{}: {n} call(s) of upstream_send::send that the list of call sites does not \
                 name: add it to the list",
                key.0, key.1
            )),
            Some(m) if m != n => failures.push(format!(
                "{}::{}: {n} call(s) of upstream_send::send, the list says {m}",
                key.0, key.1
            )),
            _ => {}
        }
    }
    for key in listed.keys() {
        if !found.contains_key(key) {
            failures.push(format!(
                "{}::{}: listed as a call site of upstream_send::send, but it calls it no more \
                 (or is gone): take it off the list",
                key.0, key.1
            ));
        }
    }

    // 2. No other send in a provider file.
    let provider: Vec<String> = rules
        .provider_files
        .iter()
        .map(|s| s.to_string())
        .chain(rules.callers.iter().map(|(f, _, _)| f.to_string()))
        .collect();
    for (path, src) in files {
        if !provider.contains(path) {
            continue;
        }
        for (function, n) in sends(src) {
            let allowed = rules
                .other_sends
                .iter()
                .find(|(f, func, _, _)| *f == path && *func == function)
                .map(|(_, _, m, _)| *m);
            if allowed != Some(n) {
                failures.push(format!(
                    "{path}::{function}: {n} `.send()` in a provider file{}: a request with a \
                     model's credential is sent by upstream_send::send alone",
                    allowed
                        .map(|m| format!(" (the list of other sends says {m})"))
                        .unwrap_or_default()
                ));
            }
        }
    }
    for (f, func, _, _) in rules.other_sends {
        if !files
            .iter()
            .any(|(p, src)| p == f && sends(src).contains_key(*func))
        {
            failures.push(format!(
                "{f}::{func}: listed as another send, but it sends nothing (or is gone): take it \
                 off the list"
            ));
        }
    }

    // 3. No credential scheme of reqwest's outside the named files.
    for (path, src) in files {
        let allowed = rules.bearer_allowed.iter().any(|(f, _)| f == path);
        for needle in [".bearer_auth(", ".basic_auth("] {
            for (function, n) in occurrences(src, needle) {
                if !allowed {
                    failures.push(format!(
                        "{path}::{function}: {n} `{needle}`: a provider's authentication is \
                         attached by upstream_send::send alone (ProviderAuth)"
                    ));
                }
            }
        }
    }

    // 4. The adapter's authentication headers are the final send's.
    for (path, src) in files {
        for (needle, home) in [
            ("providers::auth_headers(", "src/services/upstream_send.rs"),
            (".auth_headers_for_endpoint(", "src/services/providers.rs"),
            ("build_headers(", ""),
        ] {
            if path == home {
                continue;
            }
            for (function, n) in occurrences(src, needle) {
                failures.push(format!(
                    "{path}::{function}: {n} `{needle}`: the provider's authentication headers \
                     are made and attached by upstream_send::send alone"
                ));
            }
        }
    }

    // 5. The token client and the test constructors.
    for (path, src) in files {
        for (function, n) in occurrences(src, ".token_client()") {
            if !rules
                .token_client_callers
                .iter()
                .any(|(f, func)| *f == path && *func == function)
            {
                failures.push(format!(
                    "{path}::{function}: {n} `.token_client()`: the provider client's inner \
                     client is for a token endpoint named in the list, never a send"
                ));
            }
        }
        if path == "src/services/upstream_send.rs" {
            continue;
        }
        for needle in [
            "ProviderClient::for_local_upstreams(",
            "ProviderClient::from_policy_builder(",
        ] {
            for (function, n) in occurrences(src, needle) {
                failures.push(format!(
                    "{path}::{function}: {n} `{needle}` in production code: the gateway's \
                     provider client is `ProviderClient::under_process_policy`"
                ));
            }
        }
    }

    // 6. A request of no model row only where named.
    for (path, src) in files {
        if path == "src/services/upstream_send.rs" {
            continue;
        }
        for (function, n) in occurrences(src, "Row::None") {
            if !rules
                .no_row
                .iter()
                .any(|(f, func, _)| *f == path && *func == function)
            {
                failures.push(format!(
                    "{path}::{function}: {n} `Row::None`: a send with a model's credential names \
                     the model's row, whose filtered extra headers go with it"
                ));
            }
        }
    }
    for (f, func, _) in rules.no_row {
        if !files
            .iter()
            .any(|(p, src)| p == f && occurrences(src, "Row::None").contains_key(*func))
        {
            failures.push(format!(
                "{f}::{func}: listed as a send of no model row, but it builds none (or is gone): \
                 take it off the list"
            ));
        }
    }
    failures
}

/// The scan proven against each shape it forbids: every rule fails on a
/// planted file, and the planted file in its allowed form passes.
pub fn check_the_scanner() {
    let empty = Rules {
        callers: &[],
        provider_files: &[],
        other_sends: &[],
        bearer_allowed: &[],
        token_client_callers: &[],
        no_row: &[],
        test_support: &[],
    };
    let file = |path: &str, src: &str| vec![(path.to_string(), production(src))];

    // The enclosing function is the innermost one with a body, not the
    // nearest `fn` above (an inner helper declared earlier in the body).
    let nested = "async fn outer() {\n    fn inner(s: u16) -> bool {\n        s == 1\n    }\n    let r = upstream_send::send(c, req).await;\n}\n";
    assert_eq!(
        final_send_calls(nested).into_iter().collect::<Vec<_>>(),
        vec![("outer".to_string(), 1)]
    );
    // A comment, a string and a test item are not code.
    let quiet = "fn a() {\n    // upstream_send::send(c, r)\n    let s = \"upstream_send::send(\";\n}\n#[cfg(test)]\nmod tests {\n    fn t() { upstream_send::send(c, r); }\n}\n";
    assert!(final_send_calls(&production(quiet)).is_empty());
    // A production item after a test item is read.
    let after = "#[cfg(test)]\nfn helper() {}\n\nfn later() {\n    x.bearer_auth(k);\n}\n";
    assert_eq!(check(&file("src/x.rs", after), &empty).len(), 1);

    // 1. A new call site, a vanished one, a changed count.
    let src = "async fn route() {\n    upstream_send::send(&c, r).await;\n}\n";
    let failures = check(&file("src/routes/new.rs", src), &empty);
    assert!(failures[0].contains("does not name"), "{failures:?}");
    let listed = Rules {
        callers: &[("src/routes/new.rs", "route", 1)],
        ..empty
    };
    assert!(check(&file("src/routes/new.rs", src), &listed).is_empty());
    let gone = check(&file("src/routes/new.rs", "async fn route() {}\n"), &listed);
    assert!(gone[0].contains("calls it no more"), "{gone:?}");
    let twice = Rules {
        callers: &[("src/routes/new.rs", "route", 2)],
        ..empty
    };
    assert!(check(&file("src/routes/new.rs", src), &twice)[0].contains("the list says 2"));

    // 2. A provider file that sends another way: the shape every site had.
    let shipped = "async fn call_openai_images(state: &S) {\n    let resp = state\n        .http_client\n        .post(&url)\n        .bearer_auth(api_key)\n        .json(body)\n        .send()\n        .await;\n}\n";
    let provider = Rules {
        provider_files: &["src/routes/images.rs"],
        ..empty
    };
    let failures = check(&file("src/routes/images.rs", shipped), &provider);
    assert!(
        failures
            .iter()
            .any(|f| f.contains("`.send()` in a provider file")),
        "{failures:?}"
    );
    assert!(
        failures.iter().any(|f| f.contains("`.bearer_auth(`")),
        "{failures:?}"
    );
    let header =
        "async fn submit(c: &C) {\n    c.post(&u).header(\"x-api-key\", key).send().await;\n}\n";
    assert!(!check(&file("src/routes/images.rs", header), &provider).is_empty());
    let public = "async fn fetch_image_bytes(url: &str) {\n    public_fetch_client().get(url).send().await;\n}\n";
    let named = Rules {
        provider_files: &["src/routes/images.rs"],
        other_sends: &[(
            "src/routes/images.rs",
            "fetch_image_bytes",
            1,
            "public fetch",
        )],
        ..empty
    };
    assert!(check(&file("src/routes/images.rs", public), &named).is_empty());
    assert!(
        check(&file("src/routes/images.rs", "fn x() {}\n"), &named)[0].contains("sends nothing")
    );

    // 3. `.basic_auth(` anywhere.
    let basic = "fn f() {\n    req.basic_auth(u, Some(p));\n}\n";
    assert_eq!(check(&file("src/services/any.rs", basic), &empty).len(), 1);
    let allowed = Rules {
        bearer_allowed: &[("src/services/any.rs", "a first-party service")],
        ..empty
    };
    assert!(check(&file("src/services/any.rs", basic), &allowed).is_empty());

    // 4. The adapter's headers taken outside the final send.
    for shape in [
        "let h = providers::auth_headers(&m, \"\");",
        "let h = providers::build_headers(&m);",
        "let h = adapter.auth_headers_for_endpoint(&m, e);",
    ] {
        let src = format!("fn site() {{\n    {shape}\n}}\n");
        assert_eq!(
            check(&file("src/routes/llm.rs", &src), &empty).len(),
            1,
            "{shape}"
        );
    }

    // 5. The token client and the test constructors.
    let token =
        "async fn site(c: &ProviderClient) {\n    c.token_client().post(u).send().await;\n}\n";
    assert_eq!(check(&file("src/routes/llm.rs", token), &empty).len(), 1);
    let ctor = "fn build() {\n    let c = ProviderClient::for_local_upstreams();\n}\n";
    assert_eq!(check(&file("src/builder.rs", ctor), &empty).len(), 1);

    // 6. A send with a model's credential that names no model row: its
    // extra headers would not go.
    let rowless = "async fn call_speech(m: &LlmModel) {\n    let r = UpstreamRequest::post(u, Row::None, ProviderAuth::Bearer(k));\n}\n";
    let failures = check(&file("src/routes/audio_speech.rs", rowless), &empty);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("`Row::None`"), "{failures:?}");
    let named = Rules {
        no_row: &[("src/routes/audio_speech.rs", "call_speech", "no model")],
        ..empty
    };
    assert!(check(&file("src/routes/audio_speech.rs", rowless), &named).is_empty());
    assert!(
        check(
            &file("src/routes/audio_speech.rs", "fn call_speech() {}\n"),
            &named
        )[0]
        .contains("builds none")
    );
}
