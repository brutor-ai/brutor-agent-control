// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Every histogram family is given buckets of its own range.
//!
//! The Prometheus exporter renders a histogram it has no buckets for as a
//! summary, whose quantiles cannot be added up across replicas: every
//! latency the gateway recorded was a summary until the exporter was given
//! buckets. It now has a default, so nothing is a summary any more; this
//! guard holds that each family is in `telemetry::HISTOGRAM_BUCKETS`, so a
//! new one is given buckets that fit what it measures (a pool checkout is
//! well under a millisecond, a streamed answer minutes) instead of the
//! default by omission. The failure is an absence, so the source is scanned.

#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

use brutor_gateway_core::services::telemetry::HISTOGRAM_BUCKETS;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// The family name of each `histogram!(` in `src`: the first string literal
/// after it. A call whose name is not a literal is answered as `None`, which
/// the guard refuses too (a name it cannot read is a name it cannot check).
fn histogram_names(src: &str) -> Vec<(usize, Option<String>)> {
    let mut out = Vec::new();
    for (i, _) in src.match_indices("histogram!(") {
        let line = src[..i].matches('\n').count() + 1;
        let start = src[..i].rfind('\n').map_or(0, |n| n + 1);
        if src[start..i].trim_start().starts_with("//") {
            continue;
        }
        let rest = src[i + "histogram!(".len()..].trim_start();
        let name = rest
            .strip_prefix('"')
            .and_then(|r| r.split_once('"'))
            .map(|(n, _)| n.to_string());
        out.push((line, name));
    }
    out
}

/// Each `histogram!` in `src` whose family has no entry, as `line: name`.
fn without_buckets(src: &str) -> Vec<String> {
    histogram_names(src)
        .into_iter()
        .filter(|(_, n)| {
            !n.as_ref()
                .is_some_and(|n| HISTOGRAM_BUCKETS.iter().any(|(f, _)| f == n))
        })
        .map(|(l, n)| format!("{l}: {}", n.unwrap_or_else(|| "<not a literal>".into())))
        .collect()
}

#[test]
fn every_histogram_family_has_buckets_of_its_own() {
    let mut files = Vec::new();
    let community = roots::tree("community").expect("the community tree");
    rust_files(&community.join("src"), &mut files);
    rust_files(&community.join("crates"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let mut seen = 0;
    let mut missing = Vec::new();
    for f in &files {
        let src = fs::read_to_string(f).unwrap();
        if f.ends_with("services/telemetry.rs") {
            // Its own tests record families made up for the test.
            continue;
        }
        seen += histogram_names(&src).len();
        for m in without_buckets(&src) {
            missing.push(format!("{}:{m}", f.display()));
        }
    }
    assert!(seen >= 4, "the scan found the known families ({seen})");
    assert!(
        missing.is_empty(),
        "histograms without an entry in telemetry::HISTOGRAM_BUCKETS:\n{}",
        missing.join("\n")
    );
}

#[test]
fn every_entry_is_recorded_somewhere() {
    // An entry no `histogram!` records is a stale one.
    let mut files = Vec::new();
    let community = roots::tree("community").expect("the community tree");
    rust_files(&community.join("src"), &mut files);
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut files);
    }
    let all: Vec<String> = files
        .iter()
        .filter(|f| !f.ends_with("services/telemetry.rs"))
        .flat_map(|f| histogram_names(&fs::read_to_string(f).unwrap()))
        .filter_map(|(_, n)| n)
        .collect();
    for (family, _) in HISTOGRAM_BUCKETS {
        assert!(
            all.iter().any(|n| n == family),
            "{family} is recorded nowhere"
        );
    }
}

#[test]
fn the_guard_refuses_the_shapes_it_forbids() {
    // A family with no entry, and a name that is not a literal.
    let planted = r#"
        fn f(name: &str) {
            metrics::histogram!("brutor_new_family_seconds").record(1.0);
            histogram!(
                "proxy_request_duration_seconds",
                "proxy_type" => "llm",
            )
            .record(0.1);
            histogram!(name).record(0.1);
            // histogram!("commented_out_seconds")
        }
    "#;
    assert_eq!(
        without_buckets(planted),
        vec![
            "3: brutor_new_family_seconds".to_string(),
            "9: <not a literal>".to_string()
        ]
    );
}
