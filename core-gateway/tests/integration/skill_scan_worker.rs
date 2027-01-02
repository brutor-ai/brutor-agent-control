// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The scan worker runs the scans the Control Plane queues
//! (`services::skill_scan_worker`), against a real database and a stand-in
//! skill runner that checks the scan token as the runner does
//! (`skill-runner/src/auth.rs`, `api.rs::scan_handler`): the core's runner
//! credential, the scan audience, the runner instance in `ins` (a first
//! call is refused `421` naming the instance, and is sent again), the body
//! hash, the scan, tenant and version, and the content hash the manifest
//! hashes to.
//!
//! Adversarial: a lapsed lease is claimed again and its old holder writes
//! nothing; two workers never claim one request; an unavailable runner is
//! retried and then `error`, never clean; content that changed while
//! queued is not scanned and its result binds to the queued hash; a
//! request past its deadline is `timeout`; each tenant's request is scanned
//! as that tenant's.

use std::sync::{Arc, Mutex};

use brutor_gateway_core::services::skill_scan_worker::{
    self as w, MAX_ATTEMPTS, Processed, SCAN_AUDIENCE, SCHEDULED, SCHEDULED_WAITS_SECS, ScanRunner,
    ScanStatus, ScanWorker, tenants_with_due,
};
use brutor_gateway_core::services::tenant_gate::NoTenantGate;
use serde_json::{Value, json};
use sha2::Digest as _;
use sqlx::PgPool;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use crate::common;

const SECRET: &str = "scan-worker-test-runner-secret-0123456789";
const INSTANCE: &str = "ri-0123456789abcdef0123456789abcdef";
const T: &str = "t-scan-a";
const T2: &str = "t-scan-b";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Clean,
    /// `503 runner_busy`.
    Busy,
    /// Answers for another content hash.
    WrongHash,
    /// An answer longer than the worker reads.
    Huge,
}

/// The stand-in runner. It records every request it accepted.
#[derive(Clone)]
struct FakeRunner {
    mode: Mode,
    seen: Arc<Mutex<Vec<Value>>>,
}

#[derive(serde::Deserialize)]
struct Claims {
    exec: String,
    tnt: String,
    skl: String,
    sha: String,
    bdy: String,
    aud: String,
    #[serde(default)]
    ins: Option<String>,
}

impl Respond for FakeRunner {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let refuse = |code: u16, error: &str| {
            ResponseTemplate::new(code).set_body_json(json!({"error": error, "message": "refused"}))
        };
        let Some(token) = request
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return refuse(401, "unauthorized");
        };
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
        v.validate_aud = false;
        v.set_required_spec_claims(&["exp"]);
        let Ok(c) = jsonwebtoken::decode::<Claims>(
            token,
            &jsonwebtoken::DecodingKey::from_secret(SECRET.as_bytes()),
            &v,
        ) else {
            return refuse(401, "unauthorized");
        };
        let c = c.claims;
        if c.aud != SCAN_AUDIENCE {
            return refuse(401, "unauthorized");
        }
        if c.ins.as_deref() != Some(INSTANCE) {
            return ResponseTemplate::new(421).set_body_json(json!({
                "error": "token_wrong_instance", "message": "another instance", "instance": INSTANCE}));
        }
        if c.bdy != hex::encode(sha2::Sha256::digest(&request.body)) {
            return refuse(401, "unauthorized");
        }
        let body: Value = serde_json::from_slice(&request.body).expect("a JSON scan request");
        let manifest = body["content_manifest"].as_str().unwrap_or_default();
        assert_eq!(
            hex::encode(sha2::Sha256::digest(manifest.as_bytes())),
            c.sha,
            "the manifest sent is the one the signed content hash names"
        );
        assert_eq!(body["scan_id"], c.exec);
        assert_eq!(body["tenant_id"], c.tnt);
        assert_eq!(body["skill_id"], c.skl);
        self.seen.lock().unwrap().push(body.clone());
        match self.mode {
            Mode::Busy => refuse(503, "runner_busy"),
            Mode::Huge => {
                ResponseTemplate::new(200).set_body_string("x".repeat(w::MAX_RESPONSE_BYTES + 10))
            }
            Mode::Clean | Mode::WrongHash => {
                let hash = if self.mode == Mode::WrongHash {
                    "c".repeat(64)
                } else {
                    c.sha
                };
                let (id, version) = match body["scanner"].as_str() {
                    Some("skillspector") => ("skillspector", "2.13.7"),
                    _ => ("cisco-skill-scanner", "2.3.2"),
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "scan_id": body["scan_id"], "content_hash": hash,
                    "scanner": {"id": id, "version": version, "rules_digest": "e".repeat(64)},
                    "status": "clean", "error": null, "max_severity": null, "findings_count": 0,
                    "findings": [], "findings_truncated": false, "analyzers": ["static_analyzer"],
                    "policy_fingerprint": null, "incomplete_reasons": [], "duration_ms": 12}))
            }
        }
    }
}

async fn runner(mode: Mode) -> (MockServer, FakeRunner) {
    let server = MockServer::start().await;
    let fake = FakeRunner {
        mode,
        seen: Arc::default(),
    };
    Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/v1/runner/scan"))
        .respond_with(fake.clone())
        .mount(&server)
        .await;
    (server, fake)
}

fn worker(pool: &PgPool, url: &str) -> ScanWorker {
    ScanWorker::new(
        pool.clone(),
        ScanRunner {
            url: url.to_string(),
            secret: SECRET.to_string(),
        },
    )
}

/// A published version of `tenant` with a script, a resource and a binary
/// asset; its content hash (the database's).
async fn published_skill(pool: &PgPool, tenant: &str, id: &str) -> String {
    seeded_skill(pool, tenant, id, "PUBLISHED").await
}

/// [`published_skill`], left validated.
async fn validated_skill(pool: &PgPool, tenant: &str, id: &str) -> String {
    seeded_skill(pool, tenant, id, "VALIDATED").await
}

async fn seeded_skill(pool: &PgPool, tenant: &str, id: &str, status: &str) -> String {
    common::seed_tenant(pool, tenant).await;
    common::seed_agent_skill_draft(
        pool,
        id,
        tenant,
        &format!("scan-{id}"),
        "# Scan\nDo it.",
        "scans",
    )
    .await;
    for sql in [
        "INSERT INTO agent_skill_scripts (id, tenant_id, skill_id, filename, script_content, script_hash, \
         language, execution_mode) VALUES ($1 || '-s', $2, $1, 'scripts/run.py', 'print(1)', 'h', 'PYTHON', \
         'SANDBOX'::scriptexecutionmode)",
        "INSERT INTO agent_skill_resources (id, tenant_id, skill_id, resource_type, filename, content, \
         content_hash) VALUES ($1 || '-r', $2, $1, 'REFERENCE', 'references/r.md', 'ref', 'h')",
        "INSERT INTO agent_skill_assets (id, tenant_id, skill_id, asset_type, filename, content, content_hash, \
         encoding) VALUES ($1 || '-a', $2, $1, 'IMAGE', 'assets/logo.png', 'iVBORw0KGgo=', 'h', 'base64')",
    ] {
        sqlx::query(sql)
            .bind(id)
            .bind(tenant)
            .execute(pool)
            .await
            .expect(sql);
    }
    sqlx::query("UPDATE agent_skills SET status = $2::skillstatus WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .expect("the version leaves draft");
    sqlx::query_scalar("SELECT content_hash FROM agent_skills WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("a published version has a content hash")
}

/// Queue a scan as the Control Plane does (`scan_queue.enqueue`).
async fn queue(
    pool: &PgPool,
    tenant: &str,
    skill: &str,
    hash: &str,
    scanner: &str,
    deadline_secs: i64,
) -> String {
    let id = format!("sq-{}", ulid::Ulid::new());
    let version = if scanner == "skillspector" {
        "2.13.7"
    } else {
        "2.3.2"
    };
    sqlx::query(
        "INSERT INTO agent_skill_scan_requests (id, tenant_id, skill_id, content_hash, scanner_id, \
         scanner_version, status, trigger, requested_by, attempts, next_attempt_at, deadline_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'queued', 'manual', 'admin', 0, now(), \
                 now() + make_interval(secs => $7), now() - interval '1 second')",
    )
    .bind(&id)
    .bind(tenant)
    .bind(skill)
    .bind(hash)
    .bind(scanner)
    .bind(version)
    .bind(deadline_secs as f64)
    .execute(pool)
    .await
    .expect("queue a scan");
    id
}

/// Queue a scan as the Control Plane's rescan sweep does, `waited_secs` ago.
async fn queue_scheduled(
    pool: &PgPool,
    tenant: &str,
    skill: &str,
    hash: &str,
    waited_secs: i64,
) -> String {
    let id = format!("sq-{}", ulid::Ulid::new());
    sqlx::query(
        "INSERT INTO agent_skill_scan_requests (id, tenant_id, skill_id, content_hash, scanner_id, \
         scanner_version, status, trigger, requested_by, attempts, next_attempt_at, deadline_at, created_at) \
         VALUES ($1, $2, $3, $4, 'cisco-skill-scanner', '2.3.2', 'queued', 'scheduled', 'system:skill-rescan', 0, \
                 now() - make_interval(secs => $5), now() + interval '2 hours', \
                 now() - make_interval(secs => $5))",
    )
    .bind(&id)
    .bind(tenant)
    .bind(skill)
    .bind(hash)
    .bind(waited_secs as f64)
    .execute(pool)
    .await
    .expect("queue a scheduled scan");
    id
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    status: String,
    attempts: i32,
    error_code: Option<String>,
}

async fn request(pool: &PgPool, id: &str) -> Row {
    sqlx::query_as(
        "SELECT status, attempts, error_code FROM agent_skill_scan_requests WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[derive(Debug, sqlx::FromRow, PartialEq)]
struct Evidence {
    tenant_id: String,
    content_hash: String,
    status: String,
    error_code: Option<String>,
    rules_digest: Option<String>,
}

async fn evidence(pool: &PgPool, request_id: &str) -> Vec<Evidence> {
    sqlx::query_as(
        "SELECT tenant_id, content_hash, status, error_code, rules_digest FROM agent_skill_scan_evidence \
         WHERE scan_request_id = $1",
    )
    .bind(request_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn settled(status: ScanStatus, code: Option<&str>) -> Processed {
    Processed::Settled {
        request_status: status.request_status(),
        status,
        error_code: code.map(str::to_string),
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_queued_scan_is_run_with_the_scan_token_and_settled_with_its_evidence(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-1").await;
    let rq = queue(&pool, T, "skl-scan-1", &hash, "cisco-skill-scanner", 900).await;
    let (server, fake) = runner(Mode::Clean).await;
    let results = worker(&pool, &server.uri()).run_once().await.unwrap();
    assert_eq!(results, [settled(ScanStatus::Clean, None)]);
    let r = request(&pool, &rq).await;
    assert_eq!((r.status.as_str(), r.attempts), ("done", 1));
    assert_eq!(
        evidence(&pool, &rq).await,
        [Evidence {
            tenant_id: T.into(),
            content_hash: hash.clone(),
            status: "clean".into(),
            error_code: None,
            rules_digest: Some("e".repeat(64)),
        }]
    );
    // The bundle is the version's, as an execution's is, with the canonical
    // SKILL.md the scanner reads, each asset in its encoding.
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        1,
        "one accepted call (after the 421 that named the instance)"
    );
    let body = &seen[0];
    let skill_md: String =
        sqlx::query_scalar("SELECT skill_md FROM agent_skills WHERE id = 'skl-scan-1'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(body["skill_md"], skill_md);
    assert_eq!(body["scanner"], "cisco-skill-scanner");
    assert_eq!(body["scripts"][0]["filename"], "scripts/run.py");
    assert_eq!(body["resources"][0]["filename"], "references/r.md");
    assert_eq!(
        (
            body["assets"][0]["filename"].as_str(),
            body["assets"][0]["encoding"].as_str()
        ),
        (Some("assets/logo.png"), Some("base64"))
    );
    assert!(
        body["content_manifest"]
            .as_str()
            .unwrap()
            .starts_with("brutor-skill-manifest 2\n")
    );
    // Nothing more is due.
    assert!(
        worker(&pool, &server.uri())
            .run_once()
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unavailable_runner_is_retried_and_then_an_error_never_clean(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-2").await;
    let rq = queue(&pool, T, "skl-scan-2", &hash, "cisco-skill-scanner", 900).await;
    // Nothing listens there.
    let gone = worker(&pool, "http://127.0.0.1:9");
    for attempt in 1..MAX_ATTEMPTS {
        assert_eq!(
            gone.run_once().await.unwrap(),
            [Processed::Requeued("runner_unavailable".into())]
        );
        let r = request(&pool, &rq).await;
        assert_eq!((r.status.as_str(), r.attempts), ("queued", attempt));
        assert_eq!(r.error_code.as_deref(), Some("runner_unavailable"));
        // Not before its backoff.
        assert!(gone.run_once().await.unwrap().is_empty());
        sqlx::query("UPDATE agent_skill_scan_requests SET next_attempt_at = now() WHERE id = $1")
            .bind(&rq)
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(
        gone.run_once().await.unwrap(),
        [settled(ScanStatus::Error, Some("runner_unavailable"))]
    );
    assert_eq!(request(&pool, &rq).await.status, "failed");
    let ev = evidence(&pool, &rq).await;
    assert_eq!(ev.len(), 1);
    assert_eq!(
        (ev[0].status.as_str(), ev[0].rules_digest.as_ref()),
        ("error", None)
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_busy_runner_is_retried_not_settled(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-3").await;
    let rq = queue(&pool, T, "skl-scan-3", &hash, "cisco-skill-scanner", 900).await;
    let (server, _) = runner(Mode::Busy).await;
    assert_eq!(
        worker(&pool, &server.uri()).run_once().await.unwrap(),
        [Processed::Requeued("runner_busy".into())]
    );
    assert_eq!(request(&pool, &rq).await.status, "queued");
    assert!(evidence(&pool, &rq).await.is_empty());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_lapsed_lease_is_claimed_again_and_its_old_holder_writes_nothing(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-4").await;
    let rq = queue(&pool, T, "skl-scan-4", &hash, "cisco-skill-scanner", 900).await;
    // Worker A claims with a lease that is over at once (a worker that
    // stopped mid-scan).
    let a = w::claim(&pool, &NoTenantGate, "sw-a", 10, 0).await.unwrap();
    assert_eq!(a.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let (server, _) = runner(Mode::Clean).await;
    let b = worker(&pool, &server.uri());
    let claimed = b.claim(10).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].attempts, 2, "the reclaim is another attempt");
    // A's late settlement finds the request no longer its own.
    let late = w::settle(
        &pool,
        "sw-a",
        &a[0],
        "scan-late",
        crate::common::db_now(),
        &w::ScanOutcome::failure(ScanStatus::Error, "late"),
    )
    .await;
    assert!(matches!(late, Err(w::SettleError::LeaseLost)), "{late:?}");
    assert!(evidence(&pool, &rq).await.is_empty());
    assert_eq!(
        b.process(&claimed[0]).await.unwrap(),
        settled(ScanStatus::Clean, None)
    );
    assert_eq!(evidence(&pool, &rq).await.len(), 1);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn two_workers_never_claim_one_request(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-5").await;
    let mut ids = Vec::new();
    for scanner in ["cisco-skill-scanner", "skillspector"] {
        ids.push(queue(&pool, T, "skl-scan-5", &hash, scanner, 900).await);
    }
    let (x, y) = tokio::join!(
        w::claim(&pool, &NoTenantGate, "sw-x", 2, 300),
        w::claim(&pool, &NoTenantGate, "sw-y", 2, 300)
    );
    let mut all: Vec<String> = x
        .unwrap()
        .into_iter()
        .chain(y.unwrap())
        .map(|c| c.id)
        .collect();
    all.sort();
    ids.sort();
    assert_eq!(all, ids, "each request claimed exactly once");
    // While the leases hold, nothing is claimed again.
    assert!(
        w::claim(&pool, &NoTenantGate, "sw-z", 10, 300)
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn content_changed_while_queued_is_not_scanned_and_binds_to_the_queued_hash(pool: PgPool) {
    // A validated version (its content may still change; a published one's
    // never does).
    let hash = validated_skill(&pool, T, "skl-scan-6").await;
    let rq = queue(&pool, T, "skl-scan-6", &hash, "cisco-skill-scanner", 900).await;
    // An edit: back to draft, other content, validated again.
    for sql in [
        "UPDATE agent_skills SET status = 'DRAFT'::skillstatus WHERE id = 'skl-scan-6'",
        "UPDATE agent_skill_scripts SET script_content = 'print(2)' WHERE skill_id = 'skl-scan-6'",
        "UPDATE agent_skills SET status = 'VALIDATED'::skillstatus WHERE id = 'skl-scan-6'",
    ] {
        sqlx::query(sql).execute(&pool).await.expect(sql);
    }
    let now: String =
        sqlx::query_scalar("SELECT content_hash FROM agent_skills WHERE id = 'skl-scan-6'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_ne!(now, hash);
    let (server, fake) = runner(Mode::Clean).await;
    assert_eq!(
        worker(&pool, &server.uri()).run_once().await.unwrap(),
        [settled(ScanStatus::Error, Some("content_changed"))]
    );
    assert!(fake.seen.lock().unwrap().is_empty(), "nothing is sent");
    let ev = evidence(&pool, &rq).await;
    assert_eq!(
        (ev[0].content_hash.as_str(), ev[0].status.as_str()),
        (hash.as_str(), "error")
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_request_past_its_deadline_is_timeout_without_a_call(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-7").await;
    let rq = queue(&pool, T, "skl-scan-7", &hash, "cisco-skill-scanner", 0).await;
    let (server, fake) = runner(Mode::Clean).await;
    assert_eq!(
        worker(&pool, &server.uri()).run_once().await.unwrap(),
        [settled(ScanStatus::Timeout, Some("scan_request_deadline"))]
    );
    assert!(fake.seen.lock().unwrap().is_empty());
    assert_eq!(request(&pool, &rq).await.status, "timeout");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_answer_for_other_content_or_too_long_is_an_error(pool: PgPool) {
    for (mode, id, code) in [
        (Mode::WrongHash, "skl-scan-8", "runner_response_mismatch"),
        (Mode::Huge, "skl-scan-9", "runner_response_invalid"),
    ] {
        let hash = published_skill(&pool, T, id).await;
        let rq = queue(&pool, T, id, &hash, "cisco-skill-scanner", 900).await;
        let (server, _) = runner(mode).await;
        assert_eq!(
            worker(&pool, &server.uri()).run_once().await.unwrap(),
            [settled(ScanStatus::Error, Some(code))]
        );
        assert_eq!(request(&pool, &rq).await.status, "failed");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn without_a_runner_credential_a_scan_is_not_run(pool: PgPool) {
    let hash = published_skill(&pool, T, "skl-scan-10").await;
    let rq = queue(&pool, T, "skl-scan-10", &hash, "cisco-skill-scanner", 900).await;
    let unconfigured = ScanWorker::new(
        pool.clone(),
        ScanRunner {
            url: "http://127.0.0.1:9".into(),
            secret: String::new(),
        },
    );
    assert_eq!(
        unconfigured.run_once().await.unwrap(),
        [settled(ScanStatus::NotRun, Some("scanning_not_configured"))]
    );
    assert_eq!(request(&pool, &rq).await.status, "failed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn each_tenants_scan_is_that_tenants(pool: PgPool) {
    let ha = published_skill(&pool, T, "skl-scan-a").await;
    let hb = published_skill(&pool, T2, "skl-scan-b").await;
    let ra = queue(&pool, T, "skl-scan-a", &ha, "cisco-skill-scanner", 900).await;
    let rb = queue(&pool, T2, "skl-scan-b", &hb, "cisco-skill-scanner", 900).await;
    // A request of one tenant naming another tenant's version is refused by
    // the database (the Control Plane's guard), so the worker never sees one.
    let crossed = sqlx::query(
        "INSERT INTO agent_skill_scan_requests (id, tenant_id, skill_id, content_hash, scanner_id, \
         scanner_version, status, trigger, attempts, next_attempt_at, deadline_at, created_at) \
         VALUES ('sq-crossed', $1, 'skl-scan-b', $2, 'cisco-skill-scanner', '2.3.2', 'queued', 'manual', 0, \
                 now(), now() + interval '15 minutes', now())",
    )
    .bind(T)
    .bind(&hb)
    .execute(&pool)
    .await;
    assert!(
        crossed.is_err(),
        "a request names a version of its own tenant"
    );
    let (server, fake) = runner(Mode::Clean).await;
    let done = worker(&pool, &server.uri()).run_once().await.unwrap();
    assert_eq!(done.len(), 2);
    assert_eq!(evidence(&pool, &ra).await[0].tenant_id, T);
    assert_eq!(evidence(&pool, &rb).await[0].tenant_id, T2);
    for body in fake.seen.lock().unwrap().iter() {
        let tenant = if body["skill_id"] == "skl-scan-a" {
            T
        } else {
            T2
        };
        assert_eq!(body["tenant_id"], tenant);
    }
}

/// A suspended (deactivated, paused) tenant's scans wait in the queue, and
/// other tenants' scans go on.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_queued_scan_waits_while_its_tenant_may_not_work(pool: PgPool) {
    let mut queued = Vec::new();
    for (tenant, skill) in [(T, "skl-held"), (T2, "skl-going")] {
        let hash = published_skill(&pool, tenant, skill).await;
        queued.push(queue(&pool, tenant, skill, &hash, "cisco-skill-scanner", 900).await);
    }
    let (server, _) = runner(Mode::Clean).await;
    let w = worker(&pool, &server.uri());
    let set = async |change: &str| {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE tenants SET {change} WHERE id = $1"
        )))
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    };
    for (n, (hold, release)) in [
        ("suspended = true", "suspended = false"),
        ("is_active = false", "is_active = true"),
        ("maintenance_mode = 'paused'", "maintenance_mode = 'off'"),
    ]
    .into_iter()
    .enumerate()
    {
        set(hold).await;
        let done = w.run_once().await.unwrap();
        assert_eq!(done.len(), usize::from(n == 0), "{hold}: the other's only");
        let r = request(&pool, &queued[0]).await;
        assert_eq!((r.status.as_str(), r.attempts), ("queued", 0), "{hold}");
        set(release).await;
    }
    assert_eq!(
        w.run_once().await.unwrap(),
        [settled(ScanStatus::Clean, None)]
    );
}

/// A scan that somebody asked for goes before a scheduled one, of its own
/// tenant and of another, however long the scheduled one was due; the
/// scheduled one runs when nobody waits, and its evidence says what it was.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_scan_somebody_asked_for_goes_before_a_scheduled_one(pool: PgPool) {
    let mut scheduled = Vec::new();
    for (tenant, skill) in [(T, "skl-old"), (T2, "skl-old-2")] {
        let hash = published_skill(&pool, tenant, skill).await;
        scheduled.push(queue_scheduled(&pool, tenant, skill, &hash, 600).await);
    }
    let hash = published_skill(&pool, T, "skl-asked").await;
    let asked = queue(&pool, T, "skl-asked", &hash, "cisco-skill-scanner", 900).await;
    let (server, _) = runner(Mode::Clean).await;
    let w = worker(&pool, &server.uri());

    assert_eq!(
        tenants_with_due(&pool, &NoTenantGate).await.unwrap(),
        [T],
        "the other tenant has only a scheduled scan"
    );
    let first = w.claim(5).await.unwrap();
    assert_eq!(first.iter().map(|c| &c.id).collect::<Vec<_>>(), [&asked]);
    for c in &first {
        w.process(c).await.unwrap();
    }
    assert_eq!(w.run_once().await.unwrap().len(), 2);
    for id in &scheduled {
        assert_eq!(request(&pool, id).await.status, "done");
    }
    let trigger: String = sqlx::query_scalar(
        "SELECT trigger FROM agent_skill_scan_evidence WHERE scan_request_id = $1",
    )
    .bind(&scheduled[0])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(trigger, SCHEDULED);
}

/// A tenant that keeps asking delays the scheduled scans and never prevents
/// them, and a scan that may not run (its tenant is suspended) delays nothing.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_scheduled_scan_waits_only_so_long_and_for_no_held_tenant(pool: PgPool) {
    let hash = published_skill(&pool, T2, "skl-old").await;
    let long = SCHEDULED_WAITS_SECS + 60;
    let waited = queue_scheduled(&pool, T2, "skl-old", &hash, long).await;
    let hash = published_skill(&pool, T, "skl-asked").await;
    queue(&pool, T, "skl-asked", &hash, "cisco-skill-scanner", 900).await;
    let w = worker(&pool, "http://127.0.0.1:1");
    let both = w.claim(5).await.unwrap();
    assert_eq!(both.len(), 2);
    assert!(both.iter().any(|c| c.id == waited));

    let hash = published_skill(&pool, T2, "skl-new").await;
    let new = queue_scheduled(&pool, T2, "skl-new", &hash, 0).await;
    let hash = published_skill(&pool, T, "skl-held").await;
    queue(&pool, T, "skl-held", &hash, "cisco-skill-scanner", 900).await;
    assert!(
        w.claim(5).await.unwrap().iter().all(|c| c.id != new),
        "somebody's scan is due"
    );
    let hash = published_skill(&pool, T, "skl-held-2").await;
    queue(&pool, T, "skl-held-2", &hash, "cisco-skill-scanner", 900).await;
    sqlx::query("UPDATE tenants SET suspended = true WHERE id = $1")
        .bind(T)
        .execute(&pool)
        .await
        .unwrap();
    let going = w.claim(5).await.unwrap();
    assert_eq!(going.iter().map(|c| &c.id).collect::<Vec<_>>(), [&new]);
}
