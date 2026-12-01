// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: where a credential is used from is a detection aid, never an
//! enforcement input.
//!
//! A client address's network, its class (`private`, `cloud`, …) and a
//! client's label are recorded so the control plane can raise the network
//! findings (a credential on a new network, on two networks at once, used by
//! a new client). They are coarse and easy to be wrong about: a NAT gateway,
//! a cloud egress range or a user agent string says little about who called.
//! If authentication, a policy judgement, a limit or routing ever read them,
//! a detection heuristic would silently become an access control.
//!
//! The scan allows exactly the files that compute and record them: the
//! modules (`source_network/` whole, the sightings writer and its record of
//! lost windows), the audit writer that stamps them on each row (one
//! snapshot per batch; no build site on the request path names them) and
//! hands landed rows to the sightings, the audit row's declaration of the
//! stamp, the audit chain that keeps the
//! columns outside the row hash, the run ledger that counts a run's
//! networks, the
//! batched key-usage writer that records a key's last network, the state
//! that holds the loaded classification, the internal route that reports
//! what is loaded, the configuration that reads where its files are, the
//! builder that loads them before serving, the background task that reloads
//! them, and the binaries that run the
//! operator's range fetch. Any other
//! production file (Community `src/`, and the Enterprise `src/` where this
//! checkout carries it) that names `source_network` or `network_sightings`
//! fails, with its line. Network binding of keys (`allowed_cidrs`) is the
//! enforcement path, and it reads the address itself, never these.
//!
//! **The one exception** is the identity policy's own rule on network
//! classes (`key_refused_network_classes`: an administrator names classes
//! an API key may not be used from). It is decided in exactly one place:
//! the module `source_network/key_refusal.rs`, whose only public function
//! is `judge` and whose verdict type keeps its fields private, called once,
//! from `identity_policy::judge_call`. So:
//!
//! * `identity_policy.rs` may name the member itself and hold that one call
//!   expression, inside `judge_call`; any other name there fails;
//! * no other file names `key_refusal`, except the module's declaration
//!   and the re-export of its opaque verdict (`services/mod.rs`), the type
//!   a judged context stores;
//! * the module has one public function, and its types no public field.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

/// The files that may name them, each with its reason.
const ALLOWED: &[(&str, &str)] = &[
    ("src/services/mod.rs", "declares the modules"),
    (
        "src/services/network_sightings.rs",
        "aggregates and writes the sightings",
    ),
    (
        "src/services/sighting_gaps.rs",
        "records the windows of sightings that could not be written",
    ),
    (
        "src/services/background_writer.rs",
        "stamps the network facts and hands landed rows to the sightings",
    ),
    (
        "src/models/db.rs",
        "declares the audit row's network stamp, which the writer fills",
    ),
    (
        "src/services/audit_chain.rs",
        "keeps the network columns outside the audit chain",
    ),
    (
        "src/services/run_ledger.rs",
        "counts the distinct networks of a run's steps",
    ),
    (
        "src/services/api_key_usage.rs",
        "records a key's last network with its usage counts",
    ),
    (
        "src/routes/identity_internal.rs",
        "reports to the control plane what the classification has loaded",
    ),
    (
        "src/main.rs",
        "runs the operator's range fetch instead of the gateway",
    ),
    (
        "src/config/mod.rs",
        "reads where the classification's files are",
    ),
    (
        "src/builder.rs",
        "loads the classification's files before the gateway serves",
    ),
    ("src/tasks.rs", "runs the classification's reload loop"),
    (
        "enterprise/src/main.rs",
        "runs the operator's range fetch instead of the gateway",
    ),
];

/// The module and writer names, the columns and state they fill, and the
/// audit row's stamp that carries them (its types and its readers), so a
/// read of the stamp is found however it is spelled.
const NAMES: &[&str] = &[
    "source_network",
    "network_sightings",
    "network_class",
    "network_label",
    "NetworkStamp",
    "NetworkFacts",
    ".network.facts(",
    ".network.columns(",
];

/// The module's own directory: every file in it computes them.
const MODULE_DIR: &str = "src/services/source_network/";

/// The identity policy: it carries the member and makes the one call.
const POLICY_FILE: &str = "src/services/identity_policy.rs";

/// The policy member's name, which `POLICY_FILE` may hold.
const MEMBER: &str = "key_refused_network_classes";

/// The rule's module, its one public function, and the call of it.
const RULE_MODULE: &str = "key_refusal";
const RULE_FILE: &str = "src/services/source_network/key_refusal.rs";
const RULE_FUNCTION: &str = "judge";
const RULE_CALL: &str = "source_network::key_refusal::judge(";

/// The function the one call is made from.
const CALLER: &str = "pub async fn judge_call(";

/// The files that may name the rule's module besides `POLICY_FILE`.
const RULE_NAMED_BY: &[(&str, &str)] = &[
    ("src/services/source_network/mod.rs", "declares the module"),
    (
        "src/services/mod.rs",
        "re-exports the opaque verdict a judged context stores",
    ),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every production source file, as (label, text without its test module).
fn sources() -> Vec<(String, String)> {
    let community = roots::tree("community").expect("the Community tree");
    let mut trees = vec![(community.clone(), "")];
    if let Some(enterprise) = roots::tree("enterprise") {
        trees.push((enterprise, "enterprise/"));
    }
    let mut out = Vec::new();
    for (root, prefix) in trees {
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        files.sort();
        for path in files {
            let rel = path.strip_prefix(&root).expect("under its root").display();
            let text = fs::read_to_string(&path).expect("read");
            out.push((format!("{prefix}{rel}"), without_test_modules(&text)));
        }
    }
    out
}

/// `text` without its `#[cfg(test)] mod … { … }` blocks, and nothing
/// else: code after a test module is production code and is scanned. A
/// line keeps its number (a removed block leaves its newlines). The block
/// ends at the brace that closes it as Rust reads it: braces inside string,
/// raw string and character literals and inside comments do not count, so
/// a test module that holds `"{"` does not hide the code after it.
fn without_test_modules(text: &str) -> String {
    const MARK: &str = "#[cfg(test)]\nmod ";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(MARK) {
        out.push_str(&rest[..at]);
        let block = &rest[at..];
        // The module's body: from its first `{` to the brace that closes it.
        let Some(open) = block.find('{') else {
            rest = "";
            break;
        };
        let end = block_end(block, open).unwrap_or(block.len());
        out.extend(block[..end].chars().filter(|c| *c == '\n'));
        rest = &block[end..];
    }
    out.push_str(rest);
    out
}

/// The byte after the brace that closes the one at `open`, skipping
/// literals and comments; `None` when it never closes.
fn block_end(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i = text[i..].find('\n').map_or(bytes.len(), |n| i + n);
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = text[i + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |n| i + 2 + n + 2);
                continue;
            }
            b'r' if raw_string_hashes(&bytes[i..]).is_some() && starts_token(bytes, i) => {
                let hashes = raw_string_hashes(&bytes[i..]).unwrap_or(0);
                let close = format!("\"{}", "#".repeat(hashes));
                let body = i + 2 + hashes;
                i = text[body..]
                    .find(&close)
                    .map_or(bytes.len(), |n| body + n + close.len());
                continue;
            }
            b'"' => {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j] != b'"' {
                    j += if bytes[j] == b'\\' { 2 } else { 1 };
                }
                i = j + 1;
                continue;
            }
            b'\'' => {
                // A character literal (`'{'`, `'\''`, `'\u{7b}'`), not a
                // lifetime (`'a`).
                if bytes.get(i + 1) == Some(&b'\\') {
                    i = text[i + 2..]
                        .find('\'')
                        .map_or(bytes.len(), |n| i + 2 + n + 1);
                    continue;
                }
                let ch_len = text[i + 1..].chars().next().map_or(0, char::len_utf8);
                if bytes.get(i + 1 + ch_len) == Some(&b'\'') {
                    i += ch_len + 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Whether the `r` at `at` opens a raw string (`r"…"`, `br"…"`), not the
/// end of an identifier.
fn starts_token(bytes: &[u8], at: usize) -> bool {
    let ident = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    match at.checked_sub(1).map(|p| bytes[p]) {
        None => true,
        Some(b'b') => !at
            .checked_sub(2)
            .map(|p| bytes[p])
            .is_some_and(|c| ident(&c)),
        Some(c) => !ident(&c),
    }
}

/// The number of `#` of a raw string starting at `text` (`r"`, `r#"`, …).
fn raw_string_hashes(text: &[u8]) -> Option<usize> {
    let hashes = text[1..].iter().take_while(|c| **c == b'#').count();
    (text.first() == Some(&b'r') && text.get(1 + hashes) == Some(&b'"')).then_some(hashes)
}

/// The end (exclusive) of the parenthesised expression opening at `open`.
fn closing(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// The body of the function whose signature starts with `signature`: from
/// its first `{` to the brace that closes it, as a byte range.
fn function_body(text: &str, signature: &str) -> Option<(usize, usize)> {
    let at = text.find(signature)?;
    let open = at + text[at..].find('{')?;
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, open + i + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// The identity policy's text with what it may hold removed: the member's
/// name everywhere, and the one call expression when it is the only one and
/// sits in `judge_call` (a newline-preserving blank). Problems are pushed to
/// `out`.
fn policy_text_without_the_rule(label: &str, text: &str, out: &mut Vec<String>) -> String {
    let line_of = |at: usize| text[..at].matches('\n').count() + 1;
    let calls: Vec<usize> = text.match_indices(RULE_CALL).map(|(at, _)| at).collect();
    let mut text = text.to_string();
    match calls.as_slice() {
        [] => {}
        [at] => {
            let at = *at;
            let inside =
                function_body(&text, CALLER).is_some_and(|(start, end)| start < at && at < end);
            if !inside {
                out.push(format!(
                    "{label}:{}: the network-class rule is called outside {CALLER}…)",
                    line_of(at)
                ));
            }
            // The expression from the start of its path to its closing parenthesis.
            let start = text[..at]
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
                .map_or(0, |i| i + 1);
            let open = at + RULE_CALL.len() - 1;
            if let Some(end) = closing(&text, open) {
                let blank: String = text[start..end]
                    .chars()
                    .map(|c| if c == '\n' { '\n' } else { ' ' })
                    .collect();
                text.replace_range(start..end, &blank);
            }
        }
        many => {
            for at in &many[1..] {
                out.push(format!(
                    "{label}:{}: a second call of the network-class rule (exactly one is allowed)",
                    line_of(*at)
                ));
            }
        }
    }
    text.replace(MEMBER, &" ".repeat(MEMBER.len()))
}

/// The rule's own module: one public function, `judge`, and no public
/// field (its verdict is opaque outside it).
fn rule_module_problems(label: &str, text: &str, out: &mut Vec<String>) {
    let mut public = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let item = line
            .strip_prefix("pub fn ")
            .or_else(|| line.strip_prefix("pub(crate) fn "))
            .or_else(|| line.strip_prefix("pub async fn "));
        if let Some(rest) = item {
            public.push((
                n + 1,
                rest.split(['(', '<']).next().unwrap_or("").to_string(),
            ));
        }
        let trimmed = line.trim_start();
        let indented = line.len() != trimmed.len();
        if indented
            && (trimmed.starts_with("pub ") || trimmed.starts_with("pub(crate) "))
            && !trimmed.contains(" fn ")
            && !trimmed.starts_with("pub const ")
            && !trimmed.starts_with("pub(crate) const ")
            && trimmed.contains(':')
        {
            out.push(format!(
                "{label}:{}: a public field; the rule's verdict keeps its facts private: {trimmed}",
                n + 1
            ));
        }
    }
    match public.as_slice() {
        [(_, name)] if name == RULE_FUNCTION => {}
        [] => out.push(format!(
            "{label}: the rule's function `{RULE_FUNCTION}` is missing"
        )),
        _ => {
            if !public.iter().any(|(_, name)| name == RULE_FUNCTION) {
                out.push(format!(
                    "{label}: the rule's function `{RULE_FUNCTION}` is missing"
                ));
            }
            for (n, name) in &public {
                if name != RULE_FUNCTION {
                    out.push(format!(
                        "{label}:{n}: public function `{name}`: the rule's module has exactly one, `{RULE_FUNCTION}`"
                    ));
                }
            }
        }
    }
}

/// Whether `line` names `word` as a whole identifier (`unbound_key_refusal`
/// does not name `key_refusal`).
fn names_word(line: &str, word: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(word).any(|(at, _)| {
        !line[..at].chars().next_back().is_some_and(ident)
            && !line[at + word.len()..].chars().next().is_some_and(ident)
    })
}

/// The lines of `sources` that name a network fact outside the allowed files.
fn violations(sources: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (label, text) in sources {
        if label == RULE_FILE {
            rule_module_problems(label, text, &mut out);
        }
        // Only the policy and the module's own declaration and re-export may
        // name the rule's module.
        if label != POLICY_FILE
            && label != RULE_FILE
            && !RULE_NAMED_BY.iter().any(|(f, _)| f == label)
        {
            for (n, line) in text.lines().enumerate() {
                if names_word(line, RULE_MODULE) {
                    out.push(format!(
                        "{label}:{}: names the network-class rule's module: {}",
                        n + 1,
                        line.trim()
                    ));
                }
            }
        }
        if ALLOWED.iter().any(|(file, _)| file == label)
            || label.starts_with(MODULE_DIR)
            || label.starts_with(&format!("enterprise/{MODULE_DIR}"))
        {
            continue;
        }
        let text = if label == POLICY_FILE {
            policy_text_without_the_rule(label, text, &mut out)
        } else {
            text.clone()
        };
        for (n, line) in text.lines().enumerate() {
            if NAMES.iter().any(|name| line.contains(name)) {
                out.push(format!("{label}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    out
}

#[test]
fn network_facts_are_never_an_enforcement_input() {
    let sources = sources();
    assert!(
        sources.len() > 100,
        "read {} files: the tree was not found",
        sources.len()
    );
    let found = violations(&sources);
    assert!(
        found.is_empty(),
        "these files read where a credential is used from; it is a detection aid, never an \
         enforcement input (see this guard's header):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_rule_is_called_once_from_judge_call() {
    let sources = sources();
    let policy = &sources
        .iter()
        .find(|(label, _)| label == POLICY_FILE)
        .expect("the identity policy")
        .1;
    assert_eq!(
        policy.matches(RULE_CALL).count(),
        1,
        "{POLICY_FILE} calls the network-class rule exactly once"
    );
    let (start, end) = function_body(policy, CALLER).expect("judge_call");
    let at = policy.find(RULE_CALL).unwrap();
    assert!(start < at && at < end, "the call is in judge_call");
    assert!(
        sources.iter().any(|(label, _)| label == RULE_FILE),
        "{RULE_FILE} exists"
    );
}

#[test]
fn every_allowed_file_exists_and_names_them() {
    let sources = sources();
    // The files of `enterprise/` are expected only where that tree is.
    let enterprise = roots::tree("enterprise").is_some();
    for (file, why) in ALLOWED {
        if file.starts_with("enterprise/") && !enterprise {
            continue;
        }
        let text = sources
            .iter()
            .find(|(label, _)| label == file)
            .map(|(_, t)| t)
            .unwrap_or_else(|| panic!("{file} ({why}) is allowed but missing"));
        assert!(
            NAMES.iter().any(|name| text.contains(name)),
            "{file} is allowed ({why}) but names neither; remove it from the list"
        );
    }
}

#[test]
fn code_after_a_test_module_is_scanned() {
    let text = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() { let network_class = 1; }\n}\nfn b() { source_network::classify(ip); }\n";
    let stripped = without_test_modules(text);
    assert!(
        !stripped.contains("let network_class"),
        "the test module is left out"
    );
    let planted = vec![("src/services/limits.rs".to_string(), stripped)];
    let found = violations(&planted);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("src/services/limits.rs:6:"),
        "{found:?}"
    );
}

/// A test module whose strings, raw strings, characters or comments hold
/// braces ends where Rust ends it: the code after it is scanned.
#[test]
fn braces_in_a_test_modules_literals_do_not_hide_the_code_after_it() {
    for body in [
        "    const A: &str = \"{\";\n",
        "    const A: &str = r#\"{\"a\":{\"#;\n",
        "    const A: char = '{';\n",
        "    // a { in a comment\n",
        "    /* { */\n",
        "    fn t<'a>(x: &'a str) -> &'a str { x }\n",
        "    const A: &str = \"\\\"{\";\n",
        "    const A: &[u8] = br\"{\\\";\n",
    ] {
        let text = format!(
            "fn a() {{}}\n#[cfg(test)]\nmod tests {{\n{body}}}\nfn b() {{ source_network::classify(ip); }}\n"
        );
        let stripped = without_test_modules(&text);
        let planted = vec![("src/services/limits.rs".to_string(), stripped)];
        assert_eq!(violations(&planted).len(), 1, "{body}");
    }
}

/// The audit row carries the facts in its stamp: a read of the stamp on a
/// request path is found whichever way it is spelled.
#[test]
fn the_scan_catches_a_read_of_the_rows_stamp() {
    for plant in [
        "fn f(l: &L) -> bool { l.network.columns().1 == Some(\"cloud\") }\n",
        "fn f(l: &L) -> bool { l.network.facts().is_some() }\n",
        "fn f(l: &L) -> bool { matches!(l.network, NetworkStamp::Facts(_)) }\n",
        "fn f(f: &NetworkFacts) -> bool { true }\n",
    ] {
        let planted = vec![(
            "src/services/proxy_logger.rs".to_string(),
            plant.to_string(),
        )];
        assert_eq!(violations(&planted).len(), 1, "{plant}");
    }
    // The build site leaves the stamp to the writer without naming it.
    let build = "fn b() -> L { L { network: Default::default() } }\n";
    let planted = vec![(
        "src/services/proxy_logger.rs".to_string(),
        build.to_string(),
    )];
    assert!(violations(&planted).is_empty());
}

#[test]
fn the_scan_catches_a_read_on_an_enforcement_path() {
    let planted = vec![(
        "src/services/identity_policy.rs".to_string(),
        "let class = crate::services::source_network::classify(ip);".to_string(),
    )];
    assert_eq!(violations(&planted).len(), 1);
}

// ---------------------------------------------------------------------------
// The one exception, against plants
// ---------------------------------------------------------------------------

/// A policy file as it stands: the member and the one call in judge_call.
const POLICY_OK: &str = "pub struct P { pub key_refused_network_classes: R }\n\
pub async fn judge_call(state: &S, auth: &mut A) -> R {\n\
    let call = policy_for_call(state, auth).await?;\n\
    let network = crate::services::source_network::key_refusal::judge(\n\
        auth,\n\
        &call,\n\
        &state.network_classification.snapshot(),\n\
        brutor_time::UtcDateTime::now(),\n\
    );\n\
    finish(network)\n\
}\n";

const RULE_OK: &str = "pub const CODE_REFUSED: &str = \"X\";\n\
pub struct KeyNetworkVerdict {\n    enforced: bool,\n    presented: Option<NetworkClass>,\n}\n\
impl KeyNetworkVerdict {\n    pub fn enforced(&self) -> bool { self.enforced }\n}\n\
pub fn judge(auth: &A, call: &C, snapshot: &S, now: T) -> Option<KeyNetworkVerdict> { None }\n";

fn planted(files: &[(&str, &str)]) -> Vec<String> {
    violations(
        &files
            .iter()
            .map(|(label, text)| ((*label).to_string(), (*text).to_string()))
            .collect::<Vec<_>>(),
    )
}

#[test]
fn the_rule_as_it_stands_passes() {
    assert_eq!(
        planted(&[(POLICY_FILE, POLICY_OK), (RULE_FILE, RULE_OK)]),
        Vec::<String>::new()
    );
}

#[test]
fn a_second_call_in_the_policy_fails() {
    let text = format!(
        "{POLICY_OK}fn other() {{ crate::services::source_network::key_refusal::judge(a, b, c, d); }}\n"
    );
    let found = planted(&[(POLICY_FILE, &text), (RULE_FILE, RULE_OK)]);
    assert!(
        found.iter().any(|f| f.contains("a second call")),
        "{found:?}"
    );
}

#[test]
fn the_call_outside_judge_call_fails() {
    let text = POLICY_OK.replace("pub async fn judge_call(", "pub async fn judge_other(");
    let found = planted(&[(POLICY_FILE, &text), (RULE_FILE, RULE_OK)]);
    assert!(found.iter().any(|f| f.contains("outside")), "{found:?}");
}

#[test]
fn another_read_in_the_policy_still_fails() {
    for plant in [
        "fn x(log: &L) -> bool { log.network_class.is_some() }\n",
        "fn y(ip: I) { crate::services::source_network::classify(ip); }\n",
        "fn z(s: &S) { let _ = &s.network_classification; }\n",
    ] {
        let text = format!("{POLICY_OK}{plant}");
        let found = planted(&[(POLICY_FILE, &text), (RULE_FILE, RULE_OK)]);
        assert_eq!(found.len(), 1, "{plant}: {found:?}");
        assert!(
            found[0].starts_with(&format!("{POLICY_FILE}:12:")),
            "{found:?}"
        );
    }
}

#[test]
fn the_rule_named_from_another_file_fails_even_an_allowed_one() {
    for file in [
        "src/services/background_writer.rs",
        "src/services/limits.rs",
        "src/routes/llm.rs",
    ] {
        let found = planted(&[
            (POLICY_FILE, POLICY_OK),
            (RULE_FILE, RULE_OK),
            (file, "use crate::services::source_network::key_refusal;\n"),
        ]);
        assert!(
            found
                .iter()
                .any(|f| f.starts_with(&format!("{file}:1: names the network-class rule"))),
            "{file}: {found:?}"
        );
    }
    // Its declaration and the re-export of its verdict are allowed.
    let found = planted(&[
        (POLICY_FILE, POLICY_OK),
        (RULE_FILE, RULE_OK),
        (
            "src/services/source_network/mod.rs",
            "pub mod key_refusal;\n",
        ),
        (
            "src/services/mod.rs",
            "pub use source_network::key_refusal::KeyNetworkVerdict;\n",
        ),
    ]);
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn a_longer_identifier_is_not_the_rule() {
    assert!(!names_word("unbound_key_refusal(&key)?;", RULE_MODULE));
    assert!(names_word("use source_network::key_refusal;", RULE_MODULE));
    assert!(names_word("key_refusal::judge(a)", RULE_MODULE));
}

#[test]
fn a_second_public_function_or_a_public_field_in_the_rule_fails() {
    let two = format!("{RULE_OK}pub fn class_of(ip: I) -> NetworkClass {{ todo!() }}\n");
    let found = planted(&[(POLICY_FILE, POLICY_OK), (RULE_FILE, &two)]);
    assert!(found.iter().any(|f| f.contains("`class_of`")), "{found:?}");

    let field = RULE_OK.replace("    presented: Option", "    pub presented: Option");
    let found = planted(&[(POLICY_FILE, POLICY_OK), (RULE_FILE, &field)]);
    assert!(
        found.iter().any(|f| f.contains("a public field")),
        "{found:?}"
    );

    let none = RULE_OK.replace("pub fn judge(", "fn judge(");
    let found = planted(&[(POLICY_FILE, POLICY_OK), (RULE_FILE, &none)]);
    assert!(found.iter().any(|f| f.contains("missing")), "{found:?}");
}
