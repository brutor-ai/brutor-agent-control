// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Guard: a backtest and a proposal read and write nothing they must not.
//!
//! A backtest is evidence about a candidate rule; it must never change what
//! the gateway decides or remembers. So, in the production sources of the
//! backtest (`services/run_policy/backtest.rs` and `backtest/`), the
//! proposer (`services/run_policy/propose.rs`) and their routes
//! (`routes/run_policy_assurance.rs`):
//!
//! 1. no SQL writes: no `INSERT`, `UPDATE`, `DELETE`, `UPSERT`, `MERGE`,
//!    `TRUNCATE`, `ALTER`, `CREATE` or `DROP` in a string (nothing is
//!    persisted in Postgres; a job lives in Redis until its TTL);
//! 2. no use of the live hot copy: no `HistoryStore`, no `RunRef`, and no
//!    key of the run history's keyspace (`brutor:runhist:`) at all: a job
//!    keeps its own (`brutor:rpbacktest:`); a run is rebuilt in memory only;
//! 3. every Redis write a job script makes is to a key the script also
//!    gives a TTL (`EXPIRE`), or to the job's hash, which is created with
//!    one: no `SET` without `EX`, no `PERSIST`.
//!
//! Each rule is proven against the shape it forbids
//! ([`the_scan_catches_every_planted_shape`]).

use std::fs;
use std::path::{Path, PathBuf};

const FILES: &[&str] = &[
    "src/services/run_policy/backtest.rs",
    "src/services/run_policy/backtest/jobs.rs",
    "src/services/run_policy/propose.rs",
    "src/routes/run_policy_assurance.rs",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The source without its `#[cfg(test)]` modules and line comments.
fn production(src: &str) -> String {
    let src = src.split("#[cfg(test)]").next().unwrap_or_default();
    src.lines()
        .map(|l| match l.find("//") {
            // A `//` inside a string (a URL) is kept: only comment lines go.
            Some(i) if l[..i].trim().is_empty() => "",
            _ => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The string literals of `src` (normal and raw), uppercased.
fn literals(src: &str) -> Vec<String> {
    // `(?s)`: a `\` line continuation escapes the newline.
    let re = regex_lite::Regex::new(r##"(?s)r#"(.*?)"#|"((?:[^"\\]|\\.)*)""##).unwrap();
    re.captures_iter(src)
        .map(|c| {
            c.get(1)
                .or_else(|| c.get(2))
                .map(|m| m.as_str().to_uppercase())
                .unwrap_or_default()
        })
        .collect()
}

fn problems(name: &str, src: &str) -> Vec<String> {
    let code = production(src);
    let mut out = Vec::new();
    let write = regex_lite::Regex::new(
        r"\b(INSERT\s+INTO|UPDATE\s+[A-Z_]+\s+SET|DELETE\s+FROM|UPSERT|MERGE\s+INTO|TRUNCATE|ALTER\s+TABLE|CREATE\s+(TABLE|INDEX)|DROP\s+(TABLE|INDEX))\b",
    )
    .unwrap();
    for lit in literals(&code) {
        if write.is_match(&lit) {
            out.push(format!("{name}: a SQL write: {}", lit.trim()));
        }
        if lit.contains("BRUTOR:RUNHIST:") {
            out.push(format!(
                "{name}: a key of the live run history: {}",
                lit.trim()
            ));
        }
        if lit.contains("'PERSIST'") {
            out.push(format!("{name}: a key made to live forever"));
        }
        let set_without_ex = regex_lite::Regex::new(r"'SET',[^)]*\)").unwrap();
        for m in set_without_ex.find_iter(&lit) {
            if !m.as_str().contains("'EX'") && !m.as_str().contains("'PX'") {
                out.push(format!("{name}: a SET without a TTL: {}", m.as_str()));
            }
        }
        // A list, set or step hash a script writes is given a TTL in the
        // same script (the job's own hash, KEYS[1], is created with one).
        for (verb, key) in [
            ("'RPUSH'", "KEYS[3]"),
            ("'ZADD'", "KEYS[2]"),
            ("'HSET', KEYS[3]", "KEYS[3]"),
        ] {
            if lit.contains(verb) && !lit.contains(&format!("'EXPIRE', {key}")) {
                out.push(format!("{name}: {verb} without its EXPIRE"));
            }
        }
    }
    for ident in ["HistoryStore", "RunRef", "load_rebuilt", "rebuild_locked"] {
        if regex_lite::Regex::new(&format!(r"\b{ident}\b"))
            .unwrap()
            .is_match(&code)
        {
            out.push(format!("{name}: uses the live hot copy ({ident})"));
        }
    }
    out
}

#[test]
fn a_backtest_writes_nothing_it_must_not() {
    let mut all = Vec::new();
    for f in FILES {
        let path = root().join(f);
        let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        all.extend(problems(f, &src));
    }
    assert!(all.is_empty(), "{}", all.join("\n"));
    assert!(Path::new(&root().join(FILES[1])).exists());
}

#[test]
fn the_scan_catches_every_planted_shape() {
    let plants = [
        (
            "sqlx::query(\"INSERT INTO backtest_results (id) VALUES ($1)\")",
            "SQL write",
        ),
        (
            "sqlx::query(\"UPDATE ai_system_runs SET x = 1\")",
            "SQL write",
        ),
        ("sqlx::query(\"DELETE FROM proxy_logs\")", "SQL write"),
        (
            "let k = format!(\"brutor:runhist:{{{t}:{r}}}:meta\");",
            "live run history",
        ),
        (
            "let p = format!(\"brutor:runhist:backtest:{{{t}}}:\");",
            "live run history",
        ),
        ("let s = HistoryStore::new(conn);", "live hot copy"),
        ("let r = RunRef::new(t, root);", "live hot copy"),
        (
            "const S: &str = r#\"redis.call('SET', KEYS[1], ARGV[1])\"#;",
            "SET without a TTL",
        ),
        (
            "const S: &str = r#\"redis.call('PERSIST', KEYS[1])\"#;",
            "live forever",
        ),
        (
            "const S: &str = r#\"redis.call('RPUSH', KEYS[3], ARGV[1])\"#;",
            "RPUSH",
        ),
        (
            "const S: &str = r#\"redis.call('HSET', KEYS[3], unpack(fields))\"#;",
            "'HSET', KEYS[3] without its EXPIRE",
        ),
    ];
    for (code, what) in plants {
        let got = problems("plant.rs", code);
        assert!(
            got.iter().any(|p| p.contains(what)),
            "the plant `{code}` is not caught as {what}: {got:?}"
        );
    }
    // Clean shapes stay clean: a read, the backtest's own keyspace, a SET
    // with a TTL, a list given its TTL.
    for clean in [
        "sqlx::query(\"SELECT id FROM proxy_logs WHERE tenant_id = $1\")",
        "let p = format!(\"brutor:rpbacktest:{{{t}}}:\");",
        "const S: &str = r#\"redis.call('SET', KEYS[1], ARGV[1], 'EX', 60)\"#;",
        "const S: &str = r#\"redis.call('HSET', KEYS[3], '0', ARGV[1]) redis.call('EXPIRE', KEYS[3], 9)\"#;",
        "// INSERT INTO a comment is not code",
    ] {
        assert!(problems("clean.rs", clean).is_empty(), "{clean}");
    }
}
