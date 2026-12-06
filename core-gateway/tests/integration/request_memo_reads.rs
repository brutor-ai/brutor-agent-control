// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # One request reads its model's configuration once
//!
//! A chat completion resolves its model's governance three times (the bound
//! of what the gateway injects into the prompt, the request's governance, the
//! response's governance) and its limits from several readers (quota, rate,
//! concurrency). Every read of the same layer within one request is a round
//! trip that buys nothing: nothing between them can change the answer, and
//! the request memo (`middleware::request_memo`) pins one request to one
//! snapshot. Measured on the LLM hot path: 18 sequential statements per
//! call, five of them repeats of a layer already read.
//!
//! The statements are counted from sqlx's own statement events on the test's
//! thread (`sqlx::test` runs a current-thread runtime).

use std::sync::{Arc, Mutex};

use serde_json::json;
use sqlx::PgPool;
use tracing_subscriber::layer::SubscriberExt;

use brutor_gateway_core::services::usage::{self, LLM_LIMITS_MEMO, LlmLimitsMemo};

use crate::common;

const T: &str = "memo-reads";

/// Every statement sqlx runs while it is the thread's default subscriber.
/// Public with the helpers below: the Enterprise suite's two-tenant case
/// (`request_memo_tenants.rs`) counts with the same instrument.
#[derive(Clone, Default)]
pub struct Statements(Arc<Mutex<Vec<String>>>);

struct StatementField<'a>(&'a mut Option<String>);

impl tracing::field::Visit for StatementField<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "db.statement" {
            *self.0 = Some(value.to_string());
        }
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "db.statement" {
            *self.0 = Some(format!("{value:?}"));
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Statements {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "sqlx::query" {
            return;
        }
        let mut statement = None;
        event.record(&mut StatementField(&mut statement));
        if let Some(s) = statement {
            self.0.lock().unwrap().push(s);
        }
    }
}

impl Statements {
    /// Record every statement on this thread until the guard drops.
    pub fn install(&self) -> tracing::subscriber::DefaultGuard {
        tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
    }
    pub fn count(&self, needle: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.contains(needle))
            .count()
    }
    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

pub const GOVERNANCE_ROW: &str = "FROM resource_group_llm_governance";
pub const MODEL_GOVERNANCE: &str = "SELECT tenant_governance FROM llm_model";
pub const MODEL_LIMITS: &str = "SELECT tenant_limits FROM llm_model";

async fn seed(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, "g1", T).await;
    common::seed_llm_provider(pool, "p1", T, "openai").await;
    common::seed_llm_model(pool, "m1", T, "p1", "gpt").await;
    common::bind_llm_model_to_rg(pool, "m1", "g1").await;
    common::set_rg_model_governance(
        pool,
        T,
        "g1",
        "m1",
        json!({"temperature": {"max": 0.8, "enforce": "clamp"}}),
    )
    .await;
    common::set_llm_tenant_governance(
        pool,
        "m1",
        json!({"temperature": {"max": 0.5, "enforce": "clamp"}}),
    )
    .await;
    common::set_llm_tenant_limits(pool, "m1", json!({"rate_limits": {"rpm": 100}})).await;
}

/// One request's scope, as `middleware::request_memo` installs it.
pub fn in_request<F: std::future::Future>(f: F) -> impl std::future::Future<Output = F::Output> {
    LLM_LIMITS_MEMO.scope(Arc::new(LlmLimitsMemo::default()), f)
}

/// The three governance resolutions and the limit readers of one call read
/// each layer once; outside a request every resolution reads afresh.
#[sqlx::test(migrations = "./tests/migrations")]
async fn one_request_reads_each_layer_of_its_model_once(pool: PgPool) {
    seed(&pool).await;
    let g1 = common::load_resource_group(&pool, "g1").await;
    let statements = Statements::default();
    let _default =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(statements.clone()));

    in_request(async {
        for _ in 0..3 {
            let gov = usage::collect_effective_llm_governance(&pool, &g1, "m1")
                .await
                .expect("governance readable")
                .expect("governance present");
            assert_eq!(
                gov.temperature.as_ref().and_then(|t| t.max),
                Some(0.5),
                "the strictest layer, every time"
            );
        }
        usage::llm_quota_dims(&pool, T, &g1, Some("m1"))
            .await
            .expect("quota dims");
        usage::llm_rate_dims(&pool, &g1, "m1")
            .await
            .expect("rate dims");
    })
    .await;
    assert_eq!(
        statements.count(GOVERNANCE_ROW),
        1,
        "the group's per-model governance row"
    );
    assert_eq!(
        statements.count(MODEL_GOVERNANCE),
        1,
        "the model's tenant-wide governance"
    );
    assert_eq!(
        statements.count(MODEL_LIMITS),
        1,
        "the model's tenant-wide limits"
    );

    // Outside a request (a background task, a streamed body that outlives
    // the handler) nothing is memoized: every resolution reads.
    statements.clear();
    for _ in 0..3 {
        usage::collect_effective_llm_governance(&pool, &g1, "m1")
            .await
            .expect("governance readable");
    }
    assert_eq!(statements.count(GOVERNANCE_ROW), 3);
    assert_eq!(statements.count(MODEL_GOVERNANCE), 3);
}

/// One request judges one snapshot: an edit that lands between its
/// resolutions governs the next request, not the rest of this one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_request_keeps_the_governance_it_first_read(pool: PgPool) {
    seed(&pool).await;
    let g1 = common::load_resource_group(&pool, "g1").await;
    let max = |g: Option<brutor_gateway_core::models::governance::LlmGovernance>| {
        g.and_then(|g| g.temperature).and_then(|t| t.max)
    };
    in_request(async {
        let first = usage::collect_effective_llm_governance(&pool, &g1, "m1")
            .await
            .unwrap();
        common::set_llm_tenant_governance(
            &pool,
            "m1",
            json!({"temperature": {"max": 0.1, "enforce": "clamp"}}),
        )
        .await;
        let second = usage::collect_effective_llm_governance(&pool, &g1, "m1")
            .await
            .unwrap();
        assert_eq!(max(first), Some(0.5));
        assert_eq!(
            max(second),
            Some(0.5),
            "the same snapshot within the request"
        );
    })
    .await;
    let next = usage::collect_effective_llm_governance(&pool, &g1, "m1")
        .await
        .unwrap();
    assert_eq!(max(next), Some(0.1), "the next request reads the edit");
}

/// A layer that does not parse refuses every resolution of the request (fail
/// closed), the memoized ones too: the memo never turns an unreadable policy
/// into an absent one.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unreadable_governance_layer_refuses_every_resolution(pool: PgPool) {
    seed(&pool).await;
    common::set_llm_tenant_governance(&pool, "m1", json!({"temperature": "not a policy"})).await;
    let g1 = common::load_resource_group(&pool, "g1").await;
    in_request(async {
        for _ in 0..3 {
            assert!(
                usage::collect_effective_llm_governance(&pool, &g1, "m1")
                    .await
                    .is_err(),
                "an unparseable layer is an error, every time"
            );
        }
    })
    .await;
}

fn temperature_max(
    g: Option<brutor_gateway_core::models::governance::LlmGovernance>,
) -> Option<f64> {
    g.and_then(|g| g.temperature).and_then(|t| t.max)
}

/// Two groups and two models, each pair with governance of its own: the
/// group's per-model row (0.8, 0.7, 0.6) and the model's tenant-wide default
/// (0.9 for m1, 0.4 for m2), merged most-restrictive.
async fn seed_two_groups_two_models(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, "g1", T).await;
    common::seed_resource_group(pool, "g2", T).await;
    common::seed_llm_provider(pool, "p1", T, "openai").await;
    common::seed_llm_model(pool, "m1", T, "p1", "gpt").await;
    common::seed_llm_model(pool, "m2", T, "p1", "gpt-2").await;
    common::bind_llm_model_to_rg(pool, "m1", "g1").await;
    common::bind_llm_model_to_rg(pool, "m1", "g2").await;
    common::bind_llm_model_to_rg(pool, "m2", "g1").await;
    for (group, model, max) in [("g1", "m1", 0.8), ("g2", "m1", 0.7), ("g1", "m2", 0.6)] {
        common::set_rg_model_governance(
            pool,
            T,
            group,
            model,
            json!({"temperature": {"max": max, "enforce": "clamp"}}),
        )
        .await;
    }
    common::set_llm_tenant_governance(
        pool,
        "m1",
        json!({"temperature": {"max": 0.9, "enforce": "clamp"}}),
    )
    .await;
    common::set_llm_tenant_governance(
        pool,
        "m2",
        json!({"temperature": {"max": 0.4, "enforce": "clamp"}}),
    )
    .await;
}

/// One request that resolves the governance of (g1,m1), (g2,m1) and (g1,m2)
/// gets each pair's own answer, and every repeat is served from the memo: the
/// memo is keyed by group AND model, never by one of them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn each_group_and_model_of_one_request_keeps_its_own_governance(pool: PgPool) {
    seed_two_groups_two_models(&pool).await;
    let g1 = common::load_resource_group(&pool, "g1").await;
    let g2 = common::load_resource_group(&pool, "g2").await;
    // Its own row for (g1,m1) and (g2,m1) (stricter than m1's 0.9); m2's
    // tenant-wide 0.4 for (g1,m2) (stricter than its row's 0.6).
    let pairs = [(&g1, "m1", 0.8), (&g2, "m1", 0.7), (&g1, "m2", 0.4)];
    let statements = Statements::default();
    let _default = statements.install();

    in_request(async {
        for (group, model, max) in pairs {
            let gov = usage::collect_effective_llm_governance(&pool, group, model)
                .await
                .expect("governance readable");
            assert_eq!(
                temperature_max(gov),
                Some(max),
                "({}, {model}) resolves its own governance",
                group.id
            );
        }
        assert_eq!(statements.count(GOVERNANCE_ROW), 3, "one row read per pair");
        assert_eq!(
            statements.count(MODEL_GOVERNANCE),
            3,
            "one tenant-wide read per pair"
        );

        // Repeated in the reverse order, interleaved: each answer is still
        // its own, and none reads again.
        for _ in 0..2 {
            for (group, model, max) in pairs.iter().rev() {
                let gov = usage::collect_effective_llm_governance(&pool, group, model)
                    .await
                    .expect("governance readable");
                assert_eq!(
                    temperature_max(gov),
                    Some(*max),
                    "({}, {model}) served its own answer from the memo",
                    group.id
                );
            }
        }
        assert_eq!(statements.count(GOVERNANCE_ROW), 3, "repeats read nothing");
        assert_eq!(
            statements.count(MODEL_GOVERNANCE),
            3,
            "repeats read nothing"
        );
    })
    .await;
}

/// The tenant bucket a model's rate dims carry: its key and capacity.
fn tenant_bucket(dims: &[brutor_gateway_core::services::limits::LimitDim]) -> (String, f64) {
    use brutor_gateway_core::services::cache::usage_state::DimKind;
    let buckets: Vec<(String, f64)> = dims
        .iter()
        .filter_map(|d| match &d.dim.kind {
            DimKind::Bucket { key, capacity, .. } if key.starts_with("llm:t:") => {
                Some((key.clone(), *capacity))
            }
            _ => None,
        })
        .collect();
    assert_eq!(buckets.len(), 1, "one tenant-scope bucket: {buckets:?}");
    buckets.into_iter().next().unwrap()
}

/// Two models' tenant-wide limits within one request: each reader gets its
/// model's own blob, the tenant-wide memo is keyed by the model (one read
/// per model, whichever group asks), and the effective limits stay keyed by
/// group and model (g2's own cap narrows its walk, not g1's).
#[sqlx::test(migrations = "./tests/migrations")]
async fn two_models_of_one_request_keep_their_own_tenant_limits(pool: PgPool) {
    seed_two_groups_two_models(&pool).await;
    common::set_llm_tenant_limits(
        &pool,
        "m1",
        json!({"throughput": {"max_requests_per_minute": 100}}),
    )
    .await;
    common::set_llm_tenant_limits(
        &pool,
        "m2",
        json!({"throughput": {"max_requests_per_minute": 40}}),
    )
    .await;
    sqlx::query("UPDATE resource_groups SET llm_global_limits = $1::jsonb WHERE id = 'g2'")
        .bind(json!({"throughput": {"max_requests_per_minute": 10}}).to_string())
        .execute(&pool)
        .await
        .expect("g2's own limits");
    let g1 = common::load_resource_group(&pool, "g1").await;
    let g2 = common::load_resource_group(&pool, "g2").await;
    let per_minute = |v: Option<serde_json::Value>| {
        v.and_then(|v| v["throughput"]["max_requests_per_minute"].as_i64())
    };
    let statements = Statements::default();
    let _default = statements.install();

    in_request(async {
        for _ in 0..2 {
            for (group, model, tenant_cap, effective_cap) in [
                (&g1, "m1", 100.0, 100),
                (&g1, "m2", 40.0, 40),
                (&g2, "m1", 100.0, 10),
            ] {
                let dims = usage::llm_rate_dims(&pool, group, model)
                    .await
                    .expect("rate dims");
                assert_eq!(
                    tenant_bucket(&dims),
                    (format!("llm:t:{T}:m:{model}:rpm"), tenant_cap),
                    "({}, {model}) carries its model's own tenant-wide cap",
                    group.id
                );
                let effective = usage::collect_effective_llm_limits(&pool, group, model)
                    .await
                    .expect("effective limits");
                assert_eq!(
                    per_minute(effective),
                    Some(effective_cap),
                    "({}, {model}) folds its own group's and model's caps",
                    group.id
                );
            }
        }
    })
    .await;
    assert_eq!(
        statements.count(MODEL_LIMITS),
        2,
        "one tenant-wide limits read per model, across groups and repeats"
    );
}

/// Rename `table.column` (an unreadable layer: the read errors) and back.
async fn rename_column(pool: &PgPool, table: &str, from: &str, to: &str) {
    // Built from the test's own literals only.
    let sql = format!("ALTER TABLE {table} RENAME COLUMN {from} TO {to}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(&*sql))
        .execute(pool)
        .await
        .expect("rename column");
}

/// A governance read that fails is not memoized: the next resolution in the
/// same request reads the database again and refuses again (fail closed, not
/// "no governance"); once the layer reads, it is memoized as usual.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failing_governance_read_is_not_memoized(pool: PgPool) {
    seed(&pool).await;
    let g1 = common::load_resource_group(&pool, "g1").await;
    let statements = Statements::default();
    let _default = statements.install();

    in_request(async {
        rename_column(
            &pool,
            "llm_model",
            "tenant_governance",
            "tenant_governance_gone",
        )
        .await;
        for attempt in 1..=2 {
            assert!(
                usage::collect_effective_llm_governance(&pool, &g1, "m1")
                    .await
                    .is_err(),
                "attempt {attempt}: an unreadable layer refuses"
            );
            assert_eq!(
                statements.count(MODEL_GOVERNANCE),
                attempt,
                "attempt {attempt} read the database again"
            );
        }
        rename_column(
            &pool,
            "llm_model",
            "tenant_governance_gone",
            "tenant_governance",
        )
        .await;
        for _ in 0..2 {
            let gov = usage::collect_effective_llm_governance(&pool, &g1, "m1")
                .await
                .expect("readable again");
            assert_eq!(temperature_max(gov), Some(0.5));
        }
        assert_eq!(
            statements.count(MODEL_GOVERNANCE),
            3,
            "the first good read is memoized"
        );
    })
    .await;
}

/// The same for the tenant-wide limits: a failed read is retried by the next
/// reader of the request, each failure refuses, and a good read is memoized.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_failing_tenant_limits_read_is_not_memoized(pool: PgPool) {
    seed(&pool).await;
    common::set_llm_tenant_limits(
        &pool,
        "m1",
        json!({"throughput": {"max_requests_per_minute": 7}}),
    )
    .await;
    let g1 = common::load_resource_group(&pool, "g1").await;
    let statements = Statements::default();
    let _default = statements.install();

    in_request(async {
        rename_column(&pool, "llm_model", "tenant_limits", "tenant_limits_gone").await;
        for attempt in 1..=2 {
            assert!(
                usage::llm_rate_dims(&pool, &g1, "m1").await.is_err(),
                "attempt {attempt}: unreadable limits refuse"
            );
            assert_eq!(
                statements.count(MODEL_LIMITS),
                attempt,
                "attempt {attempt} read the database again"
            );
        }
        assert!(
            usage::collect_effective_llm_limits(&pool, &g1, "m1")
                .await
                .is_err(),
            "the effective walk refuses too: no failure was memoized for it"
        );
        assert_eq!(statements.count(MODEL_LIMITS), 3);
        rename_column(&pool, "llm_model", "tenant_limits_gone", "tenant_limits").await;
        for _ in 0..2 {
            let dims = usage::llm_rate_dims(&pool, &g1, "m1")
                .await
                .expect("readable again");
            assert_eq!(tenant_bucket(&dims), (format!("llm:t:{T}:m:m1:rpm"), 7.0));
        }
        assert_eq!(
            statements.count(MODEL_LIMITS),
            4,
            "the first good read is memoized"
        );
    })
    .await;
}
