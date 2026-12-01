// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The implementation fingerprint does not depend on a run's shape: it
//! covers what the implementation presents, never which kinds of calls one
//! run happened to make.
//!
//! The same agent release makes LLM-only runs and tool runs. The v1
//! fingerprint hashed the run's first User-Agent, MCP `clientInfo` and
//! instructions TOGETHER, so an LLM-only run (no `clientInfo`) hashed
//! differently from a tool run: a false `agent.undeclared_change`, and the
//! drift response then demoted the system's autonomy. Here:
//!
//! 1. runs of one implementation in different shapes are no change;
//! 2. a genuine change of what the implementation presents (instructions,
//!    MCP SDK, User-Agent) is still the undeclared change;
//! 3. varying the run's shape does not hide a real change.

use brutor_time::{SignedDuration, UtcDateTime};
use serde_json::Value;
use sqlx::PgPool;

use brutor_gateway_core::services::drift::cause;
use brutor_gateway_core::services::run_ledger::{finalize_run, finalized_by};

use super::common;

const AGENT: &str = "screening-agent";
const VERSION: &str = "1.4.2";
/// The model SDK's HTTP client and the MCP SDK's: one agent, two clients.
const LLM_UA: &str = "OpenAI/Python 1.54.0";
const MCP_UA: &str = "python-httpx/0.28.1";
const INSTRUCTIONS: &str = "fp-classifier-instructions";

/// One call of a run.
#[derive(Clone, Copy)]
enum Call<'a> {
    /// An LLM call: the model SDK's User-Agent and the instructions.
    Llm { ua: &'a str, instructions: &'a str },
    /// An MCP call: the MCP SDK's User-Agent; its `clientInfo` names the
    /// agent's release, as the Demo System's agent sends it.
    Mcp { ua: &'a str },
}

const LLM: Call<'static> = Call::Llm {
    ua: LLM_UA,
    instructions: INSTRUCTIONS,
};
const MCP: Call<'static> = Call::Mcp { ua: MCP_UA };

struct Fixture<'a> {
    pool: &'a PgPool,
    tenant: &'a str,
    system: &'a str,
    agent: &'a str,
    n: usize,
}

impl<'a> Fixture<'a> {
    async fn new(pool: &'a PgPool, tenant: &'a str, system: &'a str, agent: &'a str) -> Self {
        common::seed_tenant(pool, tenant).await;
        sqlx::query(
            "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, \
             name, is_active, is_system, group_type, system_kind) \
             VALUES ($1, $2, 0, true, $1, true, false, 'AI_SYSTEM', 'agent')",
        )
        .bind(system)
        .bind(tenant)
        .execute(pool)
        .await
        .expect("seed system");
        sqlx::query(
            "INSERT INTO agent_identities (id, tenant_id, name, source, enabled, status, default_deny) \
             VALUES ($1, $2, $1, 'manual', true, 'active', false)",
        )
        .bind(agent)
        .bind(tenant)
        .execute(pool)
        .await
        .expect("seed agent");
        Fixture {
            pool,
            tenant,
            system,
            agent,
            n: 0,
        }
    }

    /// One finalised run of the release, `minutes_ago`, making `calls` in
    /// order. Every call declares the release in its headers; an MCP call's
    /// `clientInfo` (the higher-precedence carrier, the same release) wins
    /// its row, as on the wire.
    async fn run(&mut self, minutes_ago: i64, calls: &[Call<'_>]) -> String {
        self.n += 1;
        let root = format!("root-{}-{}", self.system, self.n);
        let t0 = common::db_now() - SignedDuration::from_mins(minutes_ago);
        for (i, call) in calls.iter().enumerate() {
            let at = t0 + SignedDuration::from_millis(i as i64);
            self.insert(&root, at, *call).await;
        }
        finalize_run(
            self.pool,
            self.tenant,
            &root,
            finalized_by::EXPLICIT,
            None,
            None,
        )
        .await
        .expect("finalize")
        .expect("run");
        root
    }

    async fn insert(&self, root: &str, at: UtcDateTime, call: Call<'_>) {
        let (proxy_type, ua, source, prompt_fp) = match call {
            Call::Llm { ua, instructions } => ("llm", ua, "header", Some(instructions)),
            Call::Mcp { ua } => ("mcp", ua, "mcp_client_info", None),
        };
        let (name, version) = (AGENT, VERSION);
        sqlx::query(
            "INSERT INTO proxy_logs (
                id, tenant_id, timestamp, proxy_type, end_user_session_id, http_method, endpoint,
                success, root_task_id, delegation_depth, resource_group_id, actor_agent_id,
                guardrail_blocked, argument_policy_denied, pii_detected, is_auth_event,
                trace_continuity, agent_impl_name, agent_impl_version, agent_impl_source,
                user_agent, prompt_fingerprint
             ) VALUES (
                $1, $2, $3, $4, 'sess', 'POST', '/x', true, $5, 0, $6, $7,
                false, false, false, false, 'minted', $8, $9, $10, $11, $12
             )",
        )
        .bind(format!("pl-{}", ulid::Ulid::new()))
        .bind(self.tenant)
        .bind(at)
        .bind(proxy_type)
        .bind(root)
        .bind(self.system)
        .bind(self.agent)
        .bind(name)
        .bind(version)
        .bind(source)
        .bind(ua)
        .bind(prompt_fp)
        .execute(self.pool)
        .await
        .expect("insert step");
    }

    /// The run basis's undeclared change near `minutes_ago`, if any.
    async fn change_near(&self, minutes_ago: i64) -> Option<cause::ReleaseChange> {
        let cp = common::db_now() - SignedDuration::from_mins(minutes_ago);
        cause::find_release_change(self.pool, self.tenant, self.system, cp, false)
            .await
            .expect("release change query")
    }

    /// `implementation_fingerprints` of one run.
    async fn fingerprints(&self, root: &str) -> Value {
        let (v,): (Option<Value>,) = sqlx::query_as(
            "SELECT implementation_fingerprints FROM ai_system_runs \
              WHERE tenant_id = $1 AND root_task_id = $2",
        )
        .bind(self.tenant)
        .bind(root)
        .fetch_one(self.pool)
        .await
        .expect("run row");
        v.unwrap_or(Value::Null)
    }

    /// The release row's collected fingerprints.
    async fn release_fingerprints(&self) -> Vec<String> {
        let (v,): (Value,) = sqlx::query_as(
            "SELECT fingerprints FROM agent_implementation_releases \
              WHERE tenant_id = $1 AND agent_id = $2 AND version = $3",
        )
        .bind(self.tenant)
        .bind(self.agent)
        .bind(VERSION)
        .fetch_one(self.pool)
        .await
        .expect("release row");
        serde_json::from_value(v).expect("a string array")
    }
}

// ---------------------------------------------------------------------------
// 1. The run's shape is not a change
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_llm_only_run_after_tool_runs_is_no_change(pool: PgPool) {
    let mut f = Fixture::new(&pool, "t-fp-shape", "sys-fp-shape", "agent-fp-shape").await;
    for i in 0..20 {
        f.run(300 - i, &[LLM, MCP, LLM]).await;
    }
    f.run(30, &[LLM]).await;
    assert_eq!(
        f.change_near(30).await,
        None,
        "an LLM-only run of the same implementation is not an undeclared change"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tool_run_after_llm_only_runs_is_no_change(pool: PgPool) {
    // The MCP SDK appears for the first time: a surface this release had
    // never presented, not a changed one.
    let mut f = Fixture::new(&pool, "t-fp-shape2", "sys-fp-shape2", "agent-fp-shape2").await;
    for i in 0..20 {
        f.run(300 - i, &[LLM]).await;
    }
    // Its first action is the tool call: the "first User-Agent" of the run
    // is the MCP SDK's.
    f.run(30, &[MCP, LLM]).await;
    assert_eq!(f.change_near(30).await, None);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_shape_of_one_implementation_presents_the_same_components(pool: PgPool) {
    let mut f = Fixture::new(&pool, "t-fp-same", "sys-fp-same", "agent-fp-same").await;
    let tool = f.run(60, &[MCP, LLM, MCP]).await;
    let llm_only = f.run(50, &[LLM, LLM]).await;
    let mcp_only = f.run(40, &[MCP]).await;
    let (tool, llm_only, mcp_only) = (
        f.fingerprints(&tool).await,
        f.fingerprints(&llm_only).await,
        f.fingerprints(&mcp_only).await,
    );
    for component in ["instructions", "user_agent.llm"] {
        assert_eq!(tool[component], llm_only[component], "{component}");
        assert!(tool[component].is_array(), "{component} recorded");
    }
    for component in ["mcp_client", "user_agent.mcp"] {
        assert_eq!(tool[component], mcp_only[component], "{component}");
        assert!(llm_only.get(component).is_none(), "not presented: absent");
    }
    // The release collected each component once, not one value per shape.
    assert_eq!(f.release_fingerprints().await.len(), 4);
    assert_eq!(f.change_near(40).await, None);
}

// ---------------------------------------------------------------------------
// 2. A genuine change is still the undeclared change
// ---------------------------------------------------------------------------

async fn established(f: &mut Fixture<'_>) {
    // Mixed shapes from the start, as a real agent runs.
    for i in 0..21 {
        let calls: &[Call<'_>] = if i % 3 == 0 { &[LLM] } else { &[LLM, MCP] };
        f.run(300 - i, calls).await;
    }
}

async fn assert_undeclared(f: &Fixture<'_>, minutes_ago: i64, component: &str) {
    let rc = f
        .change_near(minutes_ago)
        .await
        .unwrap_or_else(|| panic!("a changed {component} is the undeclared change"));
    assert!(!rc.version_changed, "no version change");
    assert_eq!(rc.to.version.as_deref(), Some(VERSION));
    assert_eq!(rc.component.as_deref(), Some(component));
    assert!(rc.from_fingerprint.is_some() && rc.to_fingerprint.is_some());
    assert_ne!(rc.from_fingerprint, rc.to_fingerprint);
    let a = cause::attribute(
        &cause::CauseFacts {
            release_change: Some(rc),
            ..Default::default()
        },
        None,
    );
    assert_eq!(a.cause, cause::kind::AGENT_RELEASE);
    assert!(a.summary.starts_with("No version change"), "{}", a.summary);
    assert_eq!(a.evidence["component"], component);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn changed_instructions_are_the_undeclared_change(pool: PgPool) {
    let mut f = Fixture::new(&pool, "t-fp-instr", "sys-fp-instr", "agent-fp-instr").await;
    established(&mut f).await;
    let changed = Call::Llm {
        ua: LLM_UA,
        instructions: "fp-rewritten-instructions",
    };
    f.run(30, &[changed, MCP]).await;
    assert_undeclared(&f, 30, "instructions").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_changed_mcp_client_is_the_undeclared_change(pool: PgPool) {
    // The MCP SDK's HTTP client changed under an unchanged release.
    let mut f = Fixture::new(&pool, "t-fp-sdk", "sys-fp-sdk", "agent-fp-sdk").await;
    established(&mut f).await;
    let changed = Call::Mcp {
        ua: "python-httpx/0.29.0",
    };
    f.run(30, &[LLM, changed]).await;
    assert_undeclared(&f, 30, "user_agent.mcp").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_changed_user_agent_is_the_undeclared_change(pool: PgPool) {
    let mut f = Fixture::new(&pool, "t-fp-ua", "sys-fp-ua", "agent-fp-ua").await;
    established(&mut f).await;
    let changed = Call::Llm {
        ua: "OpenAI/Python 2.0.0",
        instructions: INSTRUCTIONS,
    };
    // In an LLM-only run: the shape the release ran less often.
    f.run(30, &[changed]).await;
    assert_undeclared(&f, 30, "user_agent.llm").await;
}

// ---------------------------------------------------------------------------
// 3. Varying the shape does not hide a change
// ---------------------------------------------------------------------------

#[sqlx::test(migrations = "./tests/migrations")]
async fn switching_shape_with_the_change_does_not_hide_it(pool: PgPool) {
    // LLM-only for twenty runs, then new instructions arrive together with
    // the first tool calls: the new shape has no history of its own, but
    // the instructions do.
    let mut f = Fixture::new(&pool, "t-fp-switch", "sys-fp-switch", "agent-fp-switch").await;
    for i in 0..20 {
        f.run(300 - i, &[LLM]).await;
    }
    let changed = Call::Llm {
        ua: LLM_UA,
        instructions: "fp-rewritten-instructions",
    };
    f.run(30, &[MCP, changed]).await;
    assert_undeclared(&f, 30, "instructions").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_change_after_the_first_call_of_a_run_is_not_hidden(pool: PgPool) {
    // v1 read only the run's FIRST value of each input: an agent that opens
    // every run with the old client and then switches looked unchanged.
    let mut f = Fixture::new(&pool, "t-fp-later", "sys-fp-later", "agent-fp-later").await;
    established(&mut f).await;
    let changed = Call::Mcp {
        ua: "python-httpx/0.29.0",
    };
    f.run(30, &[LLM, MCP, changed]).await;
    assert_undeclared(&f, 30, "user_agent.mcp").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn flooding_a_component_does_not_push_the_change_out(pool: PgPool) {
    // An agent that presents more distinct values per run than a run
    // records for one component, in EVERY run, so the flood itself is
    // established; then the real instructions change behind the flood. A
    // run past the cap records the overflow marker over ALL its values: it
    // moves with any change, so the change still shows.
    use brutor_gateway_core::services::agent_impl::MAX_VALUES_PER_COMPONENT;
    let mut f = Fixture::new(&pool, "t-fp-flood", "sys-fp-flood", "agent-fp-flood").await;
    let junk: Vec<String> = (0..MAX_VALUES_PER_COMPONENT)
        .map(|i| format!("fp-junk-{i:03}"))
        .collect();
    let flooded = |real: &'static str| {
        let mut calls: Vec<Call<'_>> = junk
            .iter()
            .map(|j| Call::Llm {
                ua: LLM_UA,
                instructions: j,
            })
            .collect();
        calls.push(Call::Llm {
            ua: LLM_UA,
            instructions: real,
        });
        calls.push(MCP);
        calls
    };
    let mut last = String::new();
    for i in 0..21 {
        last = f.run(300 - i, &flooded(INSTRUCTIONS)).await;
    }
    let recorded = f.fingerprints(&last).await["instructions"]
        .as_array()
        .expect("instructions recorded")
        .len();
    assert_eq!(
        recorded,
        MAX_VALUES_PER_COMPONENT + 1,
        "the cap, plus the overflow marker"
    );
    assert_eq!(f.change_near(200).await, None, "the flood is established");
    f.run(30, &flooded("fp-rewritten-instructions")).await;
    assert_undeclared(&f, 30, "instructions").await;
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_steady_release_in_mixed_shapes_explains_nothing(pool: PgPool) {
    let mut f = Fixture::new(&pool, "t-fp-steady", "sys-fp-steady", "agent-fp-steady").await;
    established(&mut f).await;
    for (i, calls) in [&[LLM][..], &[MCP, LLM], &[LLM, MCP, MCP], &[MCP]]
        .iter()
        .enumerate()
    {
        f.run(40 - i as i64, calls).await;
    }
    assert_eq!(f.change_near(38).await, None);
}
