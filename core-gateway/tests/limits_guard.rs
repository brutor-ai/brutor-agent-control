// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Limits guard: the bug classes that let a configured limit be exceeded.
//!
//! Every usage limit is admitted atomically on the shared counters
//! (`usage_state::admission`). Each rule below forbids a shape that broke
//! that, and each is proven against the shape that shipped before it:
//!
//! 1. **No per-pod fallback.** A limiter that answers from an in-memory
//!    counter when Redis errors multiplies every limit by the replica count.
//!    The one way from a store error to the replica's own store is the
//!    installation's opt-in degraded mode, and only through
//!    `store_failed` (true only under `divide_by_replicas`, and only for an
//!    unreachable store), whose admissions divide every limit.
//! 2. **No read-then-decide.** A limit judged by reading a counter and
//!    comparing passes every request that arrives before the first commits.
//! 3. **No swallowed limit or governance configuration.** A limit or a
//!    governance policy whose row cannot be read must refuse, not read as
//!    "no limit" / "no policy".
//! 4. **Every LLM send reports its response.** An unreported 2xx makes a
//!    hung-up stream look unbilled, and its reservation is handed back. The
//!    final send (`upstream_send::send`) reports every response; no call
//!    site reports one itself.
//! 5. **The proxy refuses to start without Redis.**
//! 6. **No hold is named from a correlation id.** The caller chooses the
//!    correlation id and may repeat it, across requests and across tenants;
//!    a hold named from it is one record every such request admits into,
//!    gives back and settles.
//! 7. **An MCP upstream answer is read under its payload limit.** A whole
//!    read buffers an answer of any size, and read "or default" turns a
//!    broken one into an empty success.
//! 8. **An MCP call's concurrency slots live as long as the call.** They
//!    ride the call's one `mcp-rate` admission and end only through
//!    `McpInFlight`: committed at dispatch, a slot is free while the call
//!    still runs.
//! 9. **One merge of inherited limits.** Limit documents are merged up a
//!    group's chain by `usage::restrictive_merge` alone, which never lets a
//!    level's `null` or unreadable value remove another level's limit. A
//!    second merge (the A2A cache had one) drifts: it let a child's `null`
//!    erase the parent's limit and turned integer limits into floats the
//!    readers could not read.
#[path = "support/roots.rs"]
mod roots;

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn src_files() -> Vec<PathBuf> {
    let mut v = Vec::new();
    rust_files(Path::new("src"), &mut v);
    // The Enterprise workspace's sources too, where this repository carries
    // them (the source-scan guards are root-aware).
    if let Some(enterprise) = roots::tree("enterprise") {
        rust_files(&enterprise.join("src"), &mut v);
    }
    v
}

/// Production code only: everything before the file's test module.
fn production(src: &str) -> &str {
    src.split("#[cfg(test)]\nmod tests").next().unwrap_or(src)
}

// ---------------------------------------------------------------------------
// 1. No per-pod fallback
// ---------------------------------------------------------------------------

/// Lines that fall back to a local counter when the shared one errors.
fn per_pod_fallbacks(src: &str) -> Vec<usize> {
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            let l = l.to_ascii_lowercase();
            l.contains("in-memory fallback") && !l.trim_start().starts_with("//")
        })
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn no_limiter_falls_back_to_a_per_pod_counter() {
    let src = fs::read_to_string("src/services/cache/usage_state.rs").unwrap();
    let hits = per_pod_fallbacks(&src);
    assert!(
        hits.is_empty(),
        "usage_state.rs falls back to an in-memory counter on a Redis error at lines {hits:?}: \
         refuse instead (fail closed) — a per-pod counter multiplies the limit by the replica count"
    );
}

#[test]
fn the_fallback_rule_catches_the_shape_that_shipped() {
    let before = r#"
        Err(e) => {
            tracing::warn!(key, error = %e, "Redis token bucket failed — using in-memory fallback");
        }
    "#;
    assert_eq!(per_pod_fallbacks(before).len(), 1);
}

/// Lines of a store-error arm that reach this replica's own store (`self.mem`,
/// `admit_degraded`) other than through `store_failed`: on the arm's line or
/// in the three that follow it.
fn ungated_store_error_fallbacks(src: &str) -> Vec<usize> {
    let lines: Vec<&str> = production(src).lines().collect();
    let mut hits = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim_start();
        if t.starts_with("//") || !t.starts_with("Err(") || !t.contains("=>") {
            continue;
        }
        if t.contains("self.store_failed(") {
            continue;
        }
        // A one-line arm is its line; a block arm, the lines that open it.
        let end = if t.ends_with(',') {
            i + 1
        } else {
            (i + 4).min(lines.len())
        };
        let arm = lines[i..end].join("\n");
        if arm.contains("self.mem") || arm.contains("admit_degraded(") {
            hits.push(i + 1);
        }
    }
    hits
}

#[test]
fn only_the_opt_in_degraded_mode_reaches_the_replicas_own_store_on_a_store_error() {
    let mut files = vec![PathBuf::from("src/services/cache/usage_state.rs")];
    rust_files(Path::new("src/services/cache/usage_state"), &mut files);
    for f in files {
        let src = fs::read_to_string(&f).unwrap();
        let hits = ungated_store_error_fallbacks(&src);
        assert!(
            hits.is_empty(),
            "{} answers a store error from this replica's own store at lines {hits:?} without \
             `store_failed`: refuse instead, or go through the opt-in degraded mode",
            f.display()
        );
    }
    // The degraded admission is reached from one place, and it divides.
    let degraded = fs::read_to_string("src/services/cache/usage_state/degraded.rs").unwrap();
    assert!(degraded.contains("share(") && degraded.contains("self.store.replicas()"));
    let admission = fs::read_to_string("src/services/cache/usage_state/admission.rs").unwrap();
    assert_eq!(production(&admission).matches("admit_degraded(").count(), 1);
}

#[test]
fn the_degraded_rule_catches_an_ungated_fallback() {
    let plant = r#"
            match answer {
                Ok(v) => v,
                Err(e) => {
                    let mut tx = self.mem.lock(now);
                    mem_admit(&mut tx, adm)
                }
            }
            Err(_) => self.admit_degraded(adm, now)?,
            Err(e) if self.store_failed(&e) => self.admit_degraded(adm, now)?,
    "#;
    assert_eq!(ungated_store_error_fallbacks(plant), vec![4, 9]);
}

// ---------------------------------------------------------------------------
// 2. No read-then-decide
// ---------------------------------------------------------------------------

/// Calls that read a limit counter. Outside the files allowed below, a read
/// next to a comparison is a check-then-act limit.
const COUNTER_READS: [&str; 7] = [
    ".read_usage(",
    ".peek_counters(",
    ".try_read_usage(",
    ".check_rpm(",
    ".check_tpm(",
    ".get_tool_calls_hour(",
    ".get_tool_calls_day(",
];

/// Where a counter read is legitimate, and why.
const READ_ALLOWED: [(&str, &str); 5] = [
    // `limits::would_admit`: what an admission would answer, charging
    // nothing, for an evaluation of a call that enforces nothing (its one
    // caller is pinned below).
    (
        "src/services/limits.rs",
        "would_admit: an evaluation, never a check before an admission",
    ),
    // The quota SNAPSHOT: a read-only verdict and the usage-warning headers;
    // the admission that follows it is what enforces.
    (
        "src/services/usage.rs",
        "snapshot verdict, admission enforces",
    ),
    // The routing SELECTION heuristic steers away from a member this replica
    // saw saturated; the call's admission enforces the member's caps.
    (
        "src/services/llm_router.rs",
        "selection heuristic, admission enforces",
    ),
    // RouterState's own definitions of the readers.
    ("src/services/router_state.rs", "definitions"),
    // UsageState's own definitions of the readers.
    ("src/services/cache/usage_state.rs", "definitions"),
];

fn counter_reads(src: &str) -> Vec<usize> {
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| COUNTER_READS.iter().any(|c| l.contains(c)))
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn no_limit_is_read_then_decided_outside_the_allowed_readers() {
    let mut offenders = Vec::new();
    for f in src_files() {
        let path = f.to_string_lossy().replace('\\', "/");
        if READ_ALLOWED.iter().any(|(p, _)| path.ends_with(p)) {
            continue;
        }
        let src = fs::read_to_string(&f).unwrap();
        for line in counter_reads(&src) {
            offenders.push(format!("{path}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "limit counters read on an enforcement path (check-then-act): {offenders:?}. \
         Admit the limit as a dimension (`limits::admit`) so the check and the charge are one step."
    );
}

/// `(file, calls)`: where `limits::would_admit` is called. Its one caller is
/// the grant decision of an evaluation (`Counters::Peek`); anywhere else it
/// would be a check before an admission.
const WOULD_ADMIT_CALLERS: [(&str, usize); 1] = [("src/services/agent_authz.rs", 1)];

fn would_admit_calls(src: &str) -> usize {
    production(src)
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| l.contains("would_admit(") && !l.contains("fn would_admit("))
        .count()
}

#[test]
fn only_an_evaluation_asks_what_an_admission_would_answer() {
    let mut found = Vec::new();
    for f in src_files() {
        let path = f.to_string_lossy().replace('\\', "/");
        let n = would_admit_calls(&fs::read_to_string(&f).unwrap());
        let expected = WOULD_ADMIT_CALLERS
            .iter()
            .find(|(p, _)| path.ends_with(p))
            .map_or(0, |(_, n)| *n);
        if n != expected {
            found.push(format!(
                "{path}: {n} call(s) of would_admit, {expected} allowed"
            ));
        }
    }
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn the_would_admit_rule_counts_a_call_not_its_definition() {
    let src = r#"
pub async fn would_admit(us: &UsageState) {}
        let x = limits::would_admit(us, &dims).await;
    "#;
    assert_eq!(would_admit_calls(src), 1);
}

#[test]
fn the_read_rule_catches_the_shape_that_shipped() {
    // The (since retired) control-attachment limit check, before admission dims.
    let before = r#"
            let current = usage_state.read_usage(&key, window).await;
            if current >= limit_units {
    "#;
    assert_eq!(counter_reads(before).len(), 1);
}

/// Calls of the quota snapshot's verdict (`usage::enforce_llm_quota`, a
/// read of the counters compared in Rust) outside `usage.rs`, which keeps it
/// for the admin previews, its test seam and the warning headers
/// (`usage::llm_quota_warnings`, which never refuses).
fn snapshot_verdict_calls(src: &str) -> Vec<usize> {
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| l.contains("enforce_llm_quota(") && !l.contains("fn enforce_llm_quota("))
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn no_request_path_refuses_on_the_quota_snapshot() {
    let mut offenders = Vec::new();
    for f in src_files() {
        let path = f.to_string_lossy().replace('\\', "/");
        if path.ends_with("src/services/usage.rs") {
            continue;
        }
        for line in snapshot_verdict_calls(&fs::read_to_string(&f).unwrap()) {
            offenders.push(format!("{path}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "a request path decides a quota on the snapshot (a read compared before the \
         reservation): {offenders:?}. The call's admission decides; take the warning headers \
         from `usage::llm_quota_warnings`."
    );
}

#[test]
fn the_snapshot_rule_catches_the_shape_that_shipped() {
    // The model call's step 4a before the daily budget was admitted only.
    let before = r#"
        enforcement = usage::enforce_llm_quota(
            &state.db,
            tenant_id,
        )
        .await;
        if enforcement.blocked {
    "#;
    assert_eq!(snapshot_verdict_calls(before), vec![2]);
    let after = "        enforcement = usage::llm_quota_warnings(&state.db, tenant_id, group);";
    assert!(snapshot_verdict_calls(after).is_empty());
}

// ---------------------------------------------------------------------------
// 3. No swallowed limit or governance configuration
// ---------------------------------------------------------------------------

/// SQL that reads a limit or governance configuration, then swallows its
/// error within a few lines — the error read as "no limits" / "no policy".
fn swallowed_limit_reads(src: &str) -> Vec<usize> {
    let lines: Vec<&str> = production(src).lines().collect();
    let mut out = Vec::new();
    let mut in_heal = false;
    for (i, l) in lines.iter().enumerate() {
        // The reconcile / backfill passes are background heals, not a
        // decision: a failed read skips one round and the next retries.
        if let Some(name) = l
            .strip_prefix("pub async fn ")
            .or_else(|| l.strip_prefix("async fn "))
            .or_else(|| l.strip_prefix("pub fn "))
            .or_else(|| l.strip_prefix("fn "))
        {
            in_heal = name.starts_with("reconcile") || name.starts_with("backfill");
        }
        if in_heal {
            continue;
        }
        let reads_limits = l.contains("SELECT")
            && (l.contains("limits")
                || l.contains("max_parallel_requests")
                || l.contains("governance"))
            && !l.trim_start().starts_with("//");
        if !reads_limits {
            continue;
        }
        let end = (i + 10).min(lines.len());
        if lines[i..end].iter().any(|w| {
            w.contains(".unwrap_or(None)")
                || w.contains(".unwrap_or_default()")
                || w.trim() == ".ok()"
                || w.contains(".await.ok()")
        }) {
            out.push(i + 1);
        }
    }
    out
}

#[test]
fn no_limit_or_governance_read_swallows_its_error() {
    // Every production file: a governance read can live anywhere a surface
    // resolves its policy (usage.rs and the skill
    // orchestrator have them).
    let mut offenders = Vec::new();
    for f in src_files() {
        let src = fs::read_to_string(&f).unwrap();
        for line in swallowed_limit_reads(&src) {
            offenders.push(format!("{}:{line}", f.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "a limit / governance configuration read turns its error into 'no limit' / \
         'no policy': {offenders:?} (fail closed)"
    );
}

#[test]
fn the_config_rule_catches_the_shape_that_shipped() {
    let before = r#"
    let model_tl: Option<(Option<serde_json::Value>,)> =
        sqlx::query_as("SELECT tenant_limits FROM llm_model WHERE id = $1")
            .bind(model_id)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    "#;
    assert_eq!(swallowed_limit_reads(before).len(), 1);
}

#[test]
fn the_config_rule_catches_the_governance_shapes_that_shipped() {
    // `collect_effective_llm_governance` / media governance.
    let unwrapped = r#"
    let self_gov: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
        "SELECT governance FROM resource_group_llm_governance \
         WHERE resource_group_id = $1 AND llm_model_id = $2",
    )
    .bind(&group.id)
    .bind(model_id)
    .fetch_optional(db)
    .await
    .unwrap_or(None);
    "#;
    assert_eq!(swallowed_limit_reads(unwrapped).len(), 1);
    // The execution mode on a skill's assignment.
    let okayed = r#"
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT governance->>'execution_mode' \
         FROM resource_group_agent_skills \
         WHERE resource_group_id = $1 AND agent_skill_id = $2",
    )
    .bind(group_id)
    .bind(skill_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    "#;
    assert_eq!(swallowed_limit_reads(okayed).len(), 1);
}

// ---------------------------------------------------------------------------
// 4. Every LLM send reports its response: through the final send
// ---------------------------------------------------------------------------

/// The one function that reports a provider's answer to the run, and the
/// function that defines it.
const REPORTERS: [&str; 2] = ["src/services/upstream_send.rs", "src/middleware/run_end.rs"];

/// `line` of each call of `record_upstream_response` in `src` (production
/// text), comments excluded.
fn report_calls(src: &str) -> Vec<usize> {
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            let code = l.split("//").next().unwrap_or("");
            code.contains("record_upstream_response(")
                && !code.contains("fn record_upstream_response(")
        })
        .map(|(i, _)| i + 1)
        .collect()
}

/// The body of the final send, `upstream_send::send`.
fn final_send_body(src: &str) -> Option<&str> {
    let start = src.find("pub async fn send(")?;
    let body = &src[start..];
    Some(&body[..body.find("\n}\n")?])
}

/// Every send with a model's credential is `upstream_send::send`
/// (`tests/upstream_send_guard.rs` enumerates them), and it reports every
/// response it gets to the run. No call site reports on its own: a second
/// report of one answer is noise, and a site that reports instead of
/// sending through the final send is a send that bypasses it.
#[test]
fn every_llm_send_site_reports_the_providers_answer() {
    let send = fs::read_to_string("src/services/upstream_send.rs").unwrap();
    let body = final_send_body(production(&send)).expect("upstream_send::send is there");
    assert!(
        body.contains("crate::middleware::run_end::record_upstream_response("),
        "the final send no longer reports the provider's answer. Without it a 2xx is \
         invisible to the call's hold, and a client that hangs up mid-stream gets its \
         reservation handed back — spend that was never counted."
    );
    let mut offenders = Vec::new();
    for f in src_files() {
        let path = f.to_string_lossy().replace('\\', "/");
        if REPORTERS.iter().any(|r| path.ends_with(r)) {
            continue;
        }
        let src = fs::read_to_string(&f).unwrap();
        for line in report_calls(&src) {
            offenders.push(format!("{path}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "a send site reports the provider's answer itself: {offenders:?}. A request with a \
         model's credential is sent by `upstream_send::send`, which reports every response."
    );
}

#[test]
fn the_send_rule_catches_the_shape_that_shipped() {
    // A site that sent and reported on its own.
    let before = r#"
    match req.json(&body).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            crate::middleware::run_end::record_upstream_response(status, resp.headers());
        }
    }
    "#;
    assert_eq!(report_calls(before), vec![5]);
    // A final send that stopped reporting.
    let silent = "pub async fn send(\n    client: &ProviderClient,\n) {\n    let r = builder.send().await;\n    Ok(r)\n}\n";
    let body = final_send_body(silent).unwrap();
    assert!(!body.contains("record_upstream_response("));
    // The definition is not a call.
    assert!(report_calls("pub fn record_upstream_response(status: u16) {}\n").is_empty());
}

// ---------------------------------------------------------------------------
// 5. Redis is required
// ---------------------------------------------------------------------------

#[test]
fn the_proxy_refuses_to_start_without_redis() {
    // The connection is made by the builder (`src/builder.rs`).
    let main = fs::read_to_string("src/builder.rs").unwrap();
    let connect = main
        .split("let redis_pool = connect_redis(")
        .nth(1)
        .expect("the builder connects to Redis");
    let next = &connect[..connect.len().min(800)];
    assert!(
        next.contains("anyhow::bail!(\"Redis is required"),
        "the builder must refuse to start when Redis is unreachable or disabled — every usage limit \
         is enforced on it"
    );
}

// ---------------------------------------------------------------------------
// 6. No hold is named from a correlation id
// ---------------------------------------------------------------------------

/// The names a request's correlation id travels under.
const CORRELATION_NAMES: [&str; 3] = ["correlation_id", "corr_id", "request_id"];

/// Calls that name a hold: the argument list of each must not mention a
/// correlation id.
const HOLD_NAMING_CALLS: [&str; 9] = [
    "admit(",
    "HoldId::new(",
    ".adopt_hold(",
    ".set_hold_meta(",
    ".hold_meta(",
    ".forget_live_hold(",
    ".mark_hold_billable(",
    ".finish_hold(",
    ".finish_hold_with(",
];

/// The text between a call's opening parenthesis (at `open`) and its match.
fn call_arguments(src: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (i, c) in src[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    &src[open + 1..]
}

fn names_a_correlation_id(text: &str) -> bool {
    CORRELATION_NAMES.iter().any(|n| text.contains(n))
}

/// Lines where a hold is named from a correlation id: a hold-naming call
/// whose arguments mention one, a hold id formatted from one, or a hold made
/// by the test-only constructor.
fn holds_named_from_a_correlation_id(src: &str) -> Vec<usize> {
    let src = production(src);
    let line_of = |at: usize| src[..at].matches('\n').count() + 1;
    let mut out = Vec::new();
    for call in HOLD_NAMING_CALLS {
        for (at, _) in src.match_indices(call) {
            let line_start = src[..at].rfind('\n').map_or(0, |n| n + 1);
            let before = src[line_start..at].trim_start();
            if before.starts_with("//") || before.ends_with("fn ") {
                continue;
            }
            if names_a_correlation_id(call_arguments(src, at + call.len() - 1)) {
                out.push(line_of(at));
            }
        }
    }
    for (i, l) in src.lines().enumerate() {
        let t = l.trim_start();
        if t.starts_with("//") {
            continue;
        }
        let formatted = l.contains("format!(")
            && l.to_ascii_lowercase().contains("hold")
            && names_a_correlation_id(l);
        if formatted || l.contains("HoldId::for_test(") {
            out.push(i + 1);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[test]
fn no_hold_is_named_from_a_correlation_id() {
    let mut offenders = Vec::new();
    for f in src_files() {
        let src = fs::read_to_string(&f).unwrap();
        for line in holds_named_from_a_correlation_id(&src) {
            offenders.push(format!("{}:{line}", f.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "a hold is named from a correlation id (or by the test-only constructor): {offenders:?}. \
         The caller chooses that id and may send it on several requests; name the hold with \
         `limits::HoldId::new(tenant, surface)` and carry THAT to where the hold ends."
    );
}

#[test]
fn a_hold_can_only_be_named_by_its_constructor() {
    // `limits::admit` takes a `HoldId` and nothing else, and a `HoldId` has
    // one constructor outside tests: the type system does the rest.
    let limits = fs::read_to_string("src/services/limits.rs").unwrap();
    let limits = production(&limits);
    assert!(
        limits.contains("pub struct HoldId(String);"),
        "the hold id's field must stay private: a public one is a second constructor"
    );
    let admit = limits
        .split("pub async fn admit(")
        .nth(1)
        .expect("limits::admit");
    assert!(
        admit[..admit.find(')').unwrap()].contains("hold_id: Option<&HoldId>"),
        "limits::admit must take the hold as a HoldId, not as text"
    );
    let own = limits
        .split("impl HoldId {")
        .nth(1)
        .and_then(|rest| rest.split("\nimpl ").next())
        .expect("impl HoldId");
    let constructors = own.matches("-> Self {").count();
    assert_eq!(
        constructors, 2,
        "HoldId::new and the test-only HoldId::for_test are the only constructors"
    );
    // Nothing above `limits` builds the admission itself.
    for f in src_files() {
        let path = f.to_string_lossy().replace('\\', "/");
        if path.ends_with("src/services/limits.rs")
            || path.ends_with("src/services/cache/usage_state/admission.rs")
        {
            continue;
        }
        let src = fs::read_to_string(&f).unwrap();
        let hits: Vec<usize> = production(&src)
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
            .filter(|(_, l)| l.contains(" Admission {") && !l.contains("struct "))
            .map(|(i, _)| i + 1)
            .collect();
        assert!(
            hits.is_empty(),
            "{path} builds an `Admission` itself at lines {hits:?}: admit through `limits::admit`, \
             which takes the hold as a `HoldId`"
        );
    }
}

#[test]
fn the_hold_rule_catches_the_shapes_that_shipped() {
    // The LLM hold: the bare correlation id.
    let llm = r#"
        match crate::services::limits::admit(&state.usage_state, Some(correlation_id), dims, shape)
            .await
        {
            Ok(Ok(out)) => {
                state.usage_state.set_hold_meta(correlation_id, &model.id);
                hold = Some(state.usage_state.adopt_hold(correlation_id));
            }
        }
    "#;
    assert_eq!(holds_named_from_a_correlation_id(llm), vec![2, 6, 7]);
    // The MCP and skill holds: the correlation id and a fixed suffix.
    let mcp = r#"
    let quota_hold_id = format!("{correlation_id}:mcpq");
    let rate_hold_id = format!("{correlation_id}:mcpr");
    let quota_hold_id = format!("{correlation_id}:skx");
    "#;
    assert_eq!(holds_named_from_a_correlation_id(mcp), vec![2, 3, 4]);
    // The settle that found the hold again by the caller's id.
    let settle = r#"
    let redirect = match (usage_state.hold_meta(request_id), group_id) {
        _ => Redirect::default(),
    };
    usage_state.forget_live_hold(request_id);
    "#;
    assert_eq!(holds_named_from_a_correlation_id(settle), vec![2, 5]);
    // A call spread over several lines, and the correlation id used as the
    // tenant part of a new id.
    let spread = r#"
        let admitted = limits::admit(
            us,
            Some(&HoldId::new(correlation_id, "llm")),
            dims,
            shape,
        );
    "#;
    assert_eq!(holds_named_from_a_correlation_id(spread), vec![2, 4]);
    // What replaced them passes.
    let after = r#"
        let hold_id = crate::services::limits::HoldId::new(tenant_id, "llm");
        match crate::services::limits::admit(&state.usage_state, Some(&hold_id), dims, shape)
            .await
        {
            Ok(Ok(out)) => {
                hold = Some(state.usage_state.adopt_hold(hold_id.as_str()));
            }
        }
    "#;
    assert!(holds_named_from_a_correlation_id(after).is_empty());
}

// ---------------------------------------------------------------------------
// A guard is adopted from an admission, and from nothing else
// ---------------------------------------------------------------------------

/// The lines that adopt a guard from something other than the proof an
/// admission returned (`limits::Held`): a hold id, a string, or the
/// test-only proof.
fn adoptions_without_an_admission(src: &str) -> Vec<usize> {
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| {
            l.split(".adopt_hold(").skip(1).any(|arguments| {
                arguments.contains(".as_str()")
                    || arguments.contains("Held::for_test(")
                    || arguments.trim_start().starts_with('"')
                    || arguments.trim_start().starts_with('&')
            })
        })
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn a_guard_is_adopted_only_from_what_an_admission_returned() {
    // `UsageState::adopt_hold` takes `limits::Held`, which `limits::admit`
    // makes when it admitted under a hold. A request that was refused has
    // none, so it cannot end a hold it never had.
    let admission =
        fs::read_to_string("src/services/cache/usage_state/admission.rs").expect("admission.rs");
    assert!(
        production(&admission)
            .contains("pub fn adopt_hold(self: &Arc<Self>, held: crate::services::limits::Held)"),
        "adopt_hold must take the proof of an admission, not a hold id"
    );
    let limits = fs::read_to_string("src/services/limits.rs").expect("limits.rs");
    let limits = production(&limits);
    assert!(
        limits.contains("pub struct Held(String);"),
        "the proof's field must stay private: a public one is a second way to make it"
    );
    assert_eq!(
        limits.matches("Held(h.as_str().to_string())").count(),
        1,
        "limits::admit is the one place that makes the proof"
    );
    assert_eq!(
        limits.matches("Self(hold_id.to_string())").count(),
        1,
        "beside the test-only constructor"
    );
    let mut offenders = Vec::new();
    for f in src_files() {
        let src = fs::read_to_string(&f).unwrap();
        for line in adoptions_without_an_admission(&src) {
            offenders.push(format!("{}:{line}", f.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "a guard is adopted from a hold id instead of from the admission that reserved it: \
         {offenders:?}"
    );
}

#[test]
fn the_adoption_rule_catches_the_shapes_that_adopted_a_refused_hold() {
    for bad in [
        "mcp_holds.push(state.usage_state.adopt_hold(rate_hold_id.as_str()));",
        "let g = us.adopt_hold(\"c-1\");",
        "let g = us.adopt_hold(&id);",
        "let g = us.adopt_hold(limits::Held::for_test(id));",
    ] {
        assert_eq!(adoptions_without_an_admission(bad).len(), 1, "{bad}");
    }
    for good in [
        "hold = admitted.hold.map(|h| state.usage_state.adopt_hold(h));",
        "mcp_holds.extend(rate_hold.held().map(|h| state.usage_state.adopt_hold(h)));",
        "// us.adopt_hold(id.as_str())",
    ] {
        assert!(adoptions_without_an_admission(good).is_empty(), "{good}");
    }
}

// ---------------------------------------------------------------------------
// 7. An MCP upstream answer is read under its limit
// ---------------------------------------------------------------------------

/// Lines that read a whole upstream answer with no ceiling and no error
/// (`.bytes().await` / `.text().await`): an answer of any size is buffered,
/// and with `unwrap_or_default` a broken one becomes an empty 200.
fn unbounded_answer_reads(src: &str) -> Vec<usize> {
    src.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| l.contains(".bytes().await") || l.contains(".text().await"))
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn an_mcp_answer_is_read_under_its_payload_limit() {
    // `mcp_limits::read_capped` is the one reader: a chunk loop that stops
    // at the limit, honours the deadline and turns a broken answer into an
    // error. Behaviour: `tests/integration/mcp_execution_limits.rs`.
    for file in ["src/routes/mcp.rs", "src/services/mcp_limits.rs"] {
        let src = fs::read_to_string(file).unwrap();
        let hits = unbounded_answer_reads(&src);
        assert!(
            hits.is_empty(),
            "{file} reads an upstream answer whole at lines {hits:?}: use mcp_limits::read_capped"
        );
    }
}

#[test]
fn the_answer_rule_catches_the_shape_that_shipped() {
    let before = "            let mut resp_body = upstream_resp.bytes().await.unwrap_or_default();";
    assert_eq!(unbounded_answer_reads(before), vec![1]);
    let read_then_check = "    let all = resp.bytes().await.map_err(|e| BodyReadError::Upstream(e.to_string()))?;\n    if all.len() > limit { return Err(BodyReadError::TooLarge(limit)); }";
    assert_eq!(unbounded_answer_reads(read_then_check), vec![1]);
    assert!(unbounded_answer_reads("            match resp.chunk().await {").is_empty());
}

// ---------------------------------------------------------------------------
// 8. An MCP call's concurrency slots live as long as the call
// ---------------------------------------------------------------------------

/// What breaks the rule that the `mcp-rate` hold carrying concurrency slots
/// is admitted with the frequency limits in one step and ended only through
/// `McpInFlight` (finished at the end of the call, abandoned on a drop).
fn slot_hold_violations(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let code: Vec<(usize, &str)> = src
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .map(|(i, l)| (i + 1, l))
        .collect();
    for (n, l) in &code {
        // Committed at dispatch with the other holds: the slot is freed
        // while the call is still running.
        if l.contains("mcp_holds.extend(rate_hold") || l.contains("mcp_holds.push(rate_hold") {
            out.push(format!(
                "line {n}: the rate hold joins the holds committed at dispatch"
            ));
        }
        // The slot-carrying hold is only declared, set from the admission,
        // and handed to McpInFlight.
        if l.contains("slot_hold")
            && !l.contains("let mut slot_hold: Option<")
            && !l.contains("slot_hold = held;")
            && !l.contains("McpInFlight::new(")
        {
            out.push(format!(
                "line {n}: the slot hold is used outside McpInFlight: {}",
                l.trim()
            ));
        }
        // The server's allowance on this instance alone: a per-pod counter
        // (the shape that shipped: a `tokio::sync::Semaphore` per server,
        // taken after the action gate had recorded the call).
        if l.contains("Semaphore") || l.contains("try_acquire_owned") {
            out.push(format!(
                "line {n}: a per-instance permit; the server's allowance is an admitted slot"
            ));
        }
        // A second admission for the slots: two round trips, not atomic
        // with the frequency limits.
        if l.contains("limits::admit(") {
            out.push(format!(
                "line {n}: an admission outside usage::admit_mcp_rate_limits"
            ));
        }
    }
    let count = |needle: &str| code.iter().filter(|(_, l)| l.contains(needle)).count();
    let sites = count("\"mcp-rate\")");
    // The server's own allowance, admitted alone where no rate admission
    // carries it (`"mcp-slot"`): its hold is a slot hold too.
    let slot_sites = count("\"mcp-slot\")");
    for (what, n, want) in [
        ("slot_dims(", count("slot_dims("), sites),
        (
            "slot_hold = held;",
            count("slot_hold = held;"),
            sites + slot_sites,
        ),
        (
            "McpInFlight::new(.., slot_hold)",
            count("slot_hold);"),
            sites,
        ),
    ] {
        if n != want {
            out.push(format!("{want} slot admissions but {n} `{what}`"));
        }
    }
    // The server's allowance rides the proxy's rate admission, or is
    // admitted alone; it is never left out.
    if count("server_slot_dim(") > 0
        && (count("slots.extend(server_slot.take());") != 1
            || count("usage::admit_mcp_slots(") != slot_sites
            || slot_sites != 1)
    {
        out.push("the server's slot is not admitted with the call's other slots".to_string());
    }
    // Every rate admission is given the slots.
    let flat: String = code
        .iter()
        .map(|(_, l)| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    for call in flat.split("usage::admit_mcp_rate_limits(").skip(1) {
        let args = call.split(".await").next().unwrap_or_default();
        if !args.contains(" slots,") {
            out.push(format!("an mcp-rate admission without its slots: {args}"));
        }
    }
    out
}

#[test]
fn an_mcp_calls_slots_live_as_long_as_the_call() {
    let src = fs::read_to_string("src/routes/mcp.rs").unwrap();
    let bad = slot_hold_violations(&src);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let limits = fs::read_to_string("src/services/mcp_limits.rs").unwrap();
    assert!(
        limits.contains("hold.mark_dispatched();") && limits.contains("hold.commit().await;"),
        "McpInFlight must mark its hold dispatched (a drop abandons it) and commit it at the end"
    );
}

#[test]
fn the_slot_rule_catches_the_shapes_it_forbids() {
    let site = |end: &str| {
        format!(
            "let mut slot_hold: Option<HoldGuard> = None;\n\
             let mut rate_hold = PendingHold::of(HoldId::new(&tenant_id, \"mcp-rate\"));\n\
             let slots = exec_limits.slot_dims(&t, &g, s, &p);\n\
             let block = usage::admit_mcp_rate_limits(\n    &state.usage_state,\n    group,\n    slots,\n    Some(&mut rate_hold),\n)\n.await;\n\
             let held = rate_hold.held().map(|h| state.usage_state.adopt_hold(h));\n\
             {end}"
        )
    };
    let good = site("slot_hold = held;\nlet in_flight = McpInFlight::new(gauge, &key, slot_hold);");
    assert!(
        slot_hold_violations(&good).is_empty(),
        "{:?}",
        slot_hold_violations(&good)
    );
    // The shape before: the rate hold committed at dispatch.
    let before = site(
        "mcp_holds.extend(rate_hold.held().map(|h| state.usage_state.adopt_hold(h)));\nlet in_flight = McpInFlight::new(gauge, &key, None);",
    );
    assert!(!slot_hold_violations(&before).is_empty());
    // The slot hold committed at dispatch.
    let committed = site(
        "slot_hold = held;\nif let Some(h) = slot_hold.take() { h.commit().await; }\nlet in_flight = McpInFlight::new(gauge, &key, slot_hold);",
    );
    assert!(!slot_hold_violations(&committed).is_empty());
    // The slots admitted on their own.
    let second = good.replace("    slots,\n", "    Vec::new(),\n")
        + "\nlet s = limits::admit(&state.usage_state, Some(&id), slots, Shape::count()).await;";
    assert!(slot_hold_violations(&second).len() >= 2);
    // The shape that shipped: the server's allowance a per-instance
    // semaphore taken after the gate.
    let per_pod = good.clone()
        + "\nlet semaphore = mcp_limits::server_permits(&state.mcp_concurrency, &key, max);\n\
           match semaphore.try_acquire_owned() { Ok(p) => Some(p), Err(_) => return refuse() }";
    assert!(
        slot_hold_violations(&per_pod)
            .iter()
            .any(|v| v.contains("per-instance permit")),
        "{:?}",
        slot_hold_violations(&per_pod)
    );
    // The server's slot built and left out of every admission.
    let dropped = good.clone() + "\nlet server_slot = mcp_limits::server_slot_dim(&t, s, max);";
    assert!(
        slot_hold_violations(&dropped)
            .iter()
            .any(|v| v.contains("server's slot is not admitted")),
        "{:?}",
        slot_hold_violations(&dropped)
    );
}

// ---------------------------------------------------------------------------
// 9. One merge of inherited limits
// ---------------------------------------------------------------------------

/// Definitions of a restrictive merge of limit documents outside
/// `services/usage.rs` (`path` relative to the repository).
fn second_limit_merges(path: &str, src: &str) -> Vec<String> {
    if path.replace('\\', "/").ends_with("src/services/usage.rs") {
        return Vec::new();
    }
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| {
            let t = l.trim_start();
            !t.starts_with("//")
                && t.split("fn ").skip(1).any(|rest| {
                    rest.split(['(', '<'])
                        .next()
                        .is_some_and(|name| name.contains("restrictive_merge"))
                })
        })
        .map(|(i, l)| format!("{path}:{}: {}", i + 1, l.trim()))
        .collect()
}

#[test]
fn inherited_limits_have_one_merge() {
    let mut bad = Vec::new();
    for f in src_files() {
        let src = fs::read_to_string(&f).unwrap();
        bad.extend(second_limit_merges(&f.to_string_lossy(), &src));
    }
    assert!(
        bad.is_empty(),
        "merge limit documents with usage::restrictive_merge, not a second merge:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_merge_rule_catches_the_shape_that_shipped() {
    let shipped = "fn merge_a2a_settings_along_chain() {}\n\
                   fn restrictive_merge_json(base: &mut serde_json::Value, overlay: &serde_json::Value) {\n\
                       // Strings etc.: child value wins.\n\
                   }\n";
    assert_eq!(
        second_limit_merges("src/services/cache/group_cache.rs", shipped).len(),
        1
    );
    assert_eq!(
        second_limit_merges(
            "src/routes/a2a.rs",
            "pub(crate) fn a2a_restrictive_merge<'a>(x: &'a Value) {}"
        )
        .len(),
        1
    );
    // The one merge, and calls of it, pass.
    assert!(second_limit_merges(
        "src/services/usage.rs",
        "pub(crate) fn restrictive_merge(base: &mut Value, overlay: &Value, family: LimitFamily) {}"
    )
    .is_empty());
    assert!(second_limit_merges(
        "src/routes/a2a.rs",
        "Some(ref mut base) => crate::services::usage::restrictive_merge(base, tl, LimitFamily::A2a),"
    )
    .is_empty());
}

// ---------------------------------------------------------------------------
// The run history is written only by its scripts
// ---------------------------------------------------------------------------

/// What writes a run's hot history: its key prefix and the script functions
/// the admission runs. Only the history module and the admission script may
/// name them; every other write goes through `HistoryStore` (whose `append`
/// checks the history the judgement read) or the admission's `History`
/// dimension, so "judge, then append" stays one decision.
const HISTORY_WRITES: [&str; 2] = ["brutor:runhist:", "HISTORY_LUA_FUNCTIONS"];
const HISTORY_WRITERS: [&str; 2] = [
    "src/services/run_history.rs",
    "src/services/cache/usage_state/admission.rs",
];

fn history_writes(path: &str, src: &str) -> Vec<usize> {
    if HISTORY_WRITERS.iter().any(|w| path.ends_with(w)) {
        return Vec::new();
    }
    production(src)
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .filter(|(_, l)| HISTORY_WRITES.iter().any(|n| l.contains(n)))
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn the_run_history_is_written_only_by_its_scripts() {
    let mut offenders = Vec::new();
    for f in src_files() {
        let src = fs::read_to_string(&f).unwrap();
        let path = f.to_string_lossy().replace('\\', "/");
        for line in history_writes(&path, &src) {
            offenders.push(format!("{path}:{line}"));
        }
    }
    assert!(
        offenders.is_empty(),
        "a run-history write outside its scripts: {offenders:?}"
    );
}

#[test]
fn the_history_write_rule_catches_a_route_writing_a_key() {
    let planted =
        "async fn f(r: &mut C) { redis::cmd(\"RPUSH\").arg(\"brutor:runhist:{t:r}:a:x\"); }";
    assert_eq!(history_writes("src/routes/mcp.rs", planted), vec![1]);
    assert!(history_writes("src/services/run_history.rs", planted).is_empty());
}

// ---------------------------------------------------------------------------
// An LLM model's own concurrency allowance is an admitted slot
// ---------------------------------------------------------------------------

/// What breaks the rule that `llm_model.max_concurrent_requests` is a slot
/// on the shared counters, admitted with the call's other concurrency slots
/// at both layers (the route, the dispatch gate), never a per-instance
/// permit. `files` are (name, source) of the dispatch gate, the route-level
/// acquisition, the shared state and the admission.
fn llm_model_slot_violations(files: &[(&str, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, src) in files {
        for (i, l) in production(src).lines().enumerate() {
            if l.trim_start().starts_with("//") {
                continue;
            }
            // The shape that shipped: a `tokio::sync::Semaphore` per model in
            // the shared state, sized from the model's column.
            if l.contains("Semaphore") || l.contains("acquire_owned") {
                out.push(format!(
                    "{name}:{}: a per-instance permit; the model's allowance is an admitted slot",
                    i + 1
                ));
            }
        }
    }
    let src_of = |want: &str| {
        files
            .iter()
            .find(|(n, _)| n.ends_with(want))
            .map(|(_, s)| production(s).to_string())
            .unwrap_or_default()
    };
    for layer in ["llm_resilience.rs", "llm_refusal.rs"] {
        let flat = src_of(layer)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let calls: Vec<&str> = flat.split("acquire_llm_concurrency(").skip(1).collect();
        if calls.is_empty() {
            out.push(format!(
                "{layer}: the call's concurrency slots are not admitted"
            ));
        }
        for c in calls {
            let args = c.split(".await").next().unwrap_or_default();
            if !args.contains("LlmSlotTarget::of(model)") {
                out.push(format!(
                    "{layer}: an acquisition without the model's own allowance: {args}"
                ));
            }
        }
    }
    let usage = src_of("usage.rs");
    if !usage.contains("dims.extend(model_slot_dim(") {
        out.push("usage.rs: the model's slot is not one of the admission's dimensions".into());
    }
    out
}

fn llm_slot_files() -> Vec<(String, String)> {
    [
        "src/services/llm_resilience.rs",
        "src/services/llm_refusal.rs",
        "src/services/mod.rs",
        "src/services/usage.rs",
    ]
    .iter()
    .map(|p| (p.to_string(), fs::read_to_string(p).unwrap()))
    .collect()
}

#[test]
fn an_llm_models_concurrency_allowance_is_an_admitted_slot() {
    let files = llm_slot_files();
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(n, s)| (n.as_str(), s.as_str()))
        .collect();
    let bad = llm_model_slot_violations(&refs);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn the_llm_slot_rule_catches_the_shape_that_shipped() {
    let files = llm_slot_files();
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(n, s)| (n.as_str(), s.as_str()))
        .collect();
    // The per-pod semaphore, as it shipped in the dispatch gate.
    let shipped = "let sem = state\n    .llm_concurrency\n    .entry(model.id.clone())\n    \
                   .or_insert_with(|| Arc::new(Semaphore::new(cap as usize)))\n    .value()\n    .clone();\n";
    let mut planted: Vec<(&str, String)> = refs.iter().map(|(n, s)| (*n, s.to_string())).collect();
    planted[0].1 = format!("{shipped}{}", planted[0].1);
    let p: Vec<(&str, &str)> = planted.iter().map(|(n, s)| (*n, s.as_str())).collect();
    assert!(
        llm_model_slot_violations(&p)
            .iter()
            .any(|v| v.contains("per-instance permit")),
        "{:?}",
        llm_model_slot_violations(&p)
    );
    // The dispatch gate acquiring the group's slots without the model's.
    let mut planted: Vec<(&str, String)> = refs.iter().map(|(n, s)| (*n, s.to_string())).collect();
    planted[0].1 = planted[0].1.replace(
        "LlmSlotTarget::of(model)",
        "LlmSlotTarget { max_concurrent_requests: None, ..t }",
    );
    let p: Vec<(&str, &str)> = planted.iter().map(|(n, s)| (*n, s.as_str())).collect();
    assert!(
        llm_model_slot_violations(&p)
            .iter()
            .any(|v| v.contains("without the model's own allowance")),
        "{:?}",
        llm_model_slot_violations(&p)
    );
    // The admission built without the model's slot.
    let mut planted: Vec<(&str, String)> = refs.iter().map(|(n, s)| (*n, s.to_string())).collect();
    planted[3].1 = planted[3]
        .1
        .replace("dims.extend(model_slot_dim(", "drop(model_slot_dim(");
    let p: Vec<(&str, &str)> = planted.iter().map(|(n, s)| (*n, s.as_str())).collect();
    assert!(
        llm_model_slot_violations(&p)
            .iter()
            .any(|v| v.contains("not one of the admission's dimensions")),
        "{:?}",
        llm_model_slot_violations(&p)
    );
}
