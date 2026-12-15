// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the gateway gives an extension that governs steps of its own (a
//! host's tool calls, reported to an extension's route): on a fresh database
//! and a real Redis,
//!
//! 1. an extension's step is booked on its run as every surface's is: the
//!    run's total, `actions.<extension>` and the action's own count, in the
//!    one admission; an evaluation of it books nothing;
//! 2. a step the host reports is completed in a later request by its place
//!    in the run, and only a host-reported event of the same action can be
//!    completed that way;
//! 3. a hot-only read of the run's history never rebuilds it;
//! 4. a run handle the extension receives in its own body resolves as the
//!    run header does, and the extension answers with a refreshed handle,
//!    never reading or writing the header itself.

use std::collections::BTreeMap;

use sqlx::PgPool;

use brutor_gateway_core::models::auth::{
    AuthContext, AuthType, CredentialAssurance, CredentialKind,
};
use brutor_gateway_core::services::SharedState;
use brutor_gateway_core::services::action_gate::{
    self, Access, GateEffect, GateInput, GateOutcome, GateSurface, HoldSpec, Judged, Pass, WouldBe,
};
use brutor_gateway_core::services::agent_approval::RequestApprovals;
use brutor_gateway_core::services::autonomy::CallKind;
use brutor_gateway_core::services::cache::usage_state::UsageState;
use brutor_gateway_core::services::identity_policy::{IdentityVerdict, Outcome};
use brutor_gateway_core::services::run_continuity::CallerClass;
use brutor_gateway_core::services::run_controls::{RunScope, StepKind};
use brutor_gateway_core::services::run_history::{
    self, AppendPlan, Appended, CompleteOutcome, Decision, FactsState, HistoryStore, Phase,
    Provenance, ReadMode, ReadOutcome, ReadPlan, ReadRequest, RunEvent, RunRef, State,
};
use brutor_gateway_core::services::run_identity::{self, Continuity, PresentedHandle};

use crate::common;

const T: &str = "t-gate-ext";
/// This suite's Redis databases, one per test.
const DB_BOOKING: u32 = 7;
const DB_HISTORY: u32 = 8;

fn redis_url(db: u32) -> String {
    let base = common::test_redis_url();
    let root = match base.rsplit_once('/') {
        Some((root, d)) if d.chars().all(|c| c.is_ascii_digit()) => root.to_owned(),
        _ => base,
    };
    format!("{root}/{db}")
}

async fn redis(db: u32) -> redis::aio::ConnectionManager {
    let url = redis_url(db);
    let client = redis::Client::open(url.as_str()).expect("redis url");
    let mut conn = redis::aio::ConnectionManager::new(client)
        .await
        .unwrap_or_else(|e| panic!("connect to the test Redis at {url} (set TEST_REDIS_URL): {e}"));
    let _: () = redis::cmd("SELECT")
        .arg(db)
        .query_async(&mut conn)
        .await
        .expect("SELECT");
    conn
}

async fn state(pool: &PgPool, db: u32) -> SharedState {
    std::sync::Arc::new(brutor_gateway_core::services::AppState::new(
        brutor_gateway_core::config::AppConfig::for_test(
            "postgresql://placeholder/replaced".to_string(),
        ),
        pool.clone(),
        Some(redis(db).await),
        reqwest::Client::new(),
        brutor_gateway_core::services::upstream_send::ProviderClient::for_local_upstreams()
            .expect("a provider client"),
        brutor_gateway_core::services::telemetry::TelemetryState {
            prometheus_handle: None,
        },
    ))
}

fn caller(key: &str) -> AuthContext {
    AuthContext {
        credential_kind: CredentialKind::ApiKey,
        credential_assurance: Some(CredentialAssurance::Key),
        credential_ref: None,
        credential_detail: Default::default(),
        identity_verdict: Some(IdentityVerdict {
            outcome: Outcome::Met,
            reason: None,
            required: CredentialAssurance::Key,
            network: None,
        }),
        auth_type: AuthType::ApiKey,
        tenant_id: T.to_string(),
        gateway_user_id: None,
        gateway_username: None,
        gateway_tenant_id: None,
        idp_user_id: None,
        idp_username: None,
        idp_email: None,
        api_key_id: Some(key.to_string()),
        api_key_name: None,
        api_key_scope: None,
        api_key_group_id: None,
        api_key_is_platform: false,
        api_key_user_id: None,
        allowed_skill_ids: None,
        session_key: None,
        client_ip: None,
        resolved_group_id: None,
        actor_agent_id: None,
        session_token_type: None,
        agent_impl: Default::default(),
        admission_hold: None,
        fallback_admission: None,
    }
}

async fn host_step(
    state: &SharedState,
    run: &RunScope,
    effect: GateEffect,
    provenance: Provenance,
) -> GateOutcome {
    let auth = caller("key-host");
    let approvals = RequestApprovals::none();
    action_gate::decide(GateInput {
        state,
        auth: Judged::of(&auth).expect("judged"),
        run: Some(run),
        step: Some(StepKind::Action),
        tenant_id: T,
        group_id: None,
        surface: GateSurface::Extension("runtime_hooks"),
        action: "host:send_email",
        action_name: "host:send_email",
        price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
        policy_args: None,
        data_scope_name: None,
        delegates: false,
        call_kind: CallKind::SideEffecting,
        grant: None,
        access: Access::None,
        attachment: None,
        argument: None,
        scope: None,
        approvals: &approvals,
        hold: HoldSpec {
            scope_ref: "sys",
            capability_type: "host_tool",
            capability_name: "send_email",
            groups: &[],
            call_arguments: None,
            binding: None,
            subject: None,
            run: run.clone(),
            downstream: None,
        },
        extension_hold: None,
        extension_refusal: None,
        pass: Pass::Execute,
        correlation_id: "corr-gate-ext",
        provenance,
        effect,
        activation: &brutor_gateway_core::services::skill_activation::NOT_PRESENTED,
    })
    .await
}

async fn counter(state: &SharedState, root: &str, field: &str) -> i64 {
    let key = UsageState::run_counter_key(T, root, field);
    state
        .usage_state
        .counter_value(&key)
        .await
        .expect("counter")
}

#[sqlx::test]
async fn an_extension_step_is_booked_under_its_name(pool: PgPool) {
    let mut conn = redis(DB_BOOKING).await;
    let _: () = redis::cmd("FLUSHDB")
        .query_async(&mut conn)
        .await
        .expect("FLUSHDB");
    common::seed_tenant(&pool, T).await;
    let state = state(&pool, DB_BOOKING).await;
    let run = RunScope {
        depth_source: brutor_gateway_core::services::run_identity::DepthSource::Root,
        run_id: "root-gate-ext".into(),
        parent_task_id: None,
        root_kind: Some("api".into()),
        depth: 0,
        principal_ref: Some("api_key:key-host".into()),
        starts_run: true,
        continuity: Continuity::Asserted,
        handle_ai_system_id: None,
        caller: CallerClass::Principal,
        opened_by: "hooks".into(),
        depth_binding: None,
    };
    let fields = [
        "actions",
        "actions.runtime_hooks",
        "actions.a:host:send_email",
    ];
    let GateOutcome::Evaluated(e) =
        host_step(&state, &run, GateEffect::Evaluate, Provenance::HostReported).await
    else {
        panic!("an evaluation");
    };
    assert!(matches!(e.would, WouldBe::Proceed), "{:?}", e.would);
    for f in fields {
        assert_eq!(
            counter(&state, &run.run_id, f).await,
            0,
            "an evaluation booked {f}"
        );
    }
    let GateOutcome::Proceed(p) =
        host_step(&state, &run, GateEffect::Enforce, Provenance::HostReported).await
    else {
        panic!("the host's step proceeds");
    };
    p.admitted.commit().await;
    for f in fields {
        assert_eq!(counter(&state, &run.run_id, f).await, 1, "{f}");
    }
    // An extension surface with no surface name is refused, and books
    // nothing.
    let auth = caller("key-host");
    let approvals = RequestApprovals::none();
    let refused = action_gate::decide(GateInput {
        state: &state,
        auth: Judged::of(&auth).expect("judged"),
        run: Some(&run),
        step: Some(StepKind::Action),
        tenant_id: T,
        group_id: None,
        surface: GateSurface::Extension("mcp"),
        action: "host:send_email",
        action_name: "host:send_email",
        price: brutor_gateway_core::services::tool_pricing::StepPrice::NotPriceable,
        policy_args: None,
        data_scope_name: None,
        delegates: false,
        call_kind: CallKind::SideEffecting,
        grant: None,
        access: Access::None,
        attachment: None,
        argument: None,
        scope: None,
        approvals: &approvals,
        hold: HoldSpec {
            scope_ref: "sys",
            capability_type: "host_tool",
            capability_name: "send_email",
            groups: &[],
            call_arguments: None,
            binding: None,
            subject: None,
            run: run.clone(),
            downstream: None,
        },
        extension_hold: None,
        extension_refusal: None,
        pass: Pass::Execute,
        correlation_id: "corr-gate-ext",
        provenance: Provenance::HostReported,
        effect: GateEffect::Enforce,
        activation: &brutor_gateway_core::services::skill_activation::NOT_PRESENTED,
    })
    .await;
    assert!(matches!(refused, GateOutcome::Refused { .. }));
    assert_eq!(counter(&state, &run.run_id, "actions").await, 1);
}

fn event(action: &str, provenance: Provenance, state: State, phase: Phase) -> RunEvent {
    RunEvent {
        seq: 0,
        action: action.into(),
        ai_system_id: "sys-ext".into(),
        decision: Decision::Allowed,
        phase,
        state,
        provenance,
        requested_at_ms: 1_794_996_600_000,
        completed_at_ms: None,
        inputs: BTreeMap::new(),
        facts: BTreeMap::new(),
        facts_state: FactsState::None,
        inputs_hmac_kid: None,
        facts_hmac_kid: None,
        final_reason: None,
        proxy_log_id: "log-ext".into(),
        activation_ids: Vec::new(),
    }
}

async fn append(store: &HistoryStore, run: &RunRef, ev: RunEvent) -> u32 {
    let plan = AppendPlan {
        events: vec![ev],
        read_set: BTreeMap::new(),
        epoch: None,
        policy_applies: false,
    };
    match store
        .append(
            run,
            &brutor_gateway_core::services::run_policy::epoch_key(T, "sys-ext"),
            &plan,
        )
        .await
        .expect("append")
    {
        Appended::Stored { first_seq, .. } => first_seq,
        other => panic!("not stored: {other:?}"),
    }
}

async fn hot(store: &HistoryStore, run: &RunRef, action: &str) -> Vec<RunEvent> {
    let plan = ReadPlan {
        actions: vec![action.to_owned()],
        clauses: Vec::new(),
    };
    match store
        .read(
            run,
            &brutor_gateway_core::services::run_policy::epoch_key(T, "sys-ext"),
            &plan,
        )
        .await
        .expect("read")
    {
        ReadOutcome::Ready(h) => h.hot,
        other => panic!("not ready: {other:?}"),
    }
}

#[sqlx::test]
async fn a_reported_step_is_completed_by_its_place_in_the_run(pool: PgPool) {
    let mut conn = redis(DB_HISTORY).await;
    let _: () = redis::cmd("FLUSHDB")
        .query_async(&mut conn)
        .await
        .expect("FLUSHDB");
    let store = HistoryStore::new(
        brutor_gateway_core::services::cache::usage_state::store::StoreConn::standalone(
            redis(DB_HISTORY).await,
        ),
    );
    let run = RunRef::new(T, "root-reported");
    let action = "host:send_email";
    let seq = append(
        &store,
        &run,
        event(
            action,
            Provenance::HostReported,
            State::Pending,
            Phase::Request,
        ),
    )
    .await;
    let observed = append(
        &store,
        &run,
        event(
            action,
            Provenance::GatewayObserved,
            State::Pending,
            Phase::Request,
        ),
    )
    .await;
    let finished = |seq, provenance, action: &str| {
        let mut e = event(action, provenance, State::Final, Phase::Response);
        e.seq = seq;
        e.completed_at_ms = Some(1_794_996_601_000);
        e
    };
    // A gateway-observed event is never completed by its place: its own
    // request completes it.
    assert!(
        store
            .complete_reported(&run, &finished(observed, Provenance::HostReported, action))
            .await
            .is_err()
    );
    // An outcome of another action at that place, or one that is not a
    // host's report, writes nothing.
    assert!(
        store
            .complete_reported(&run, &finished(seq, Provenance::HostReported, "host:other"))
            .await
            .is_err()
    );
    assert!(
        store
            .complete_reported(&run, &finished(seq, Provenance::GatewayObserved, action))
            .await
            .is_err()
    );
    let before = hot(&store, &run, action).await;
    assert!(
        before.iter().all(|e| e.state == State::Pending),
        "{before:?}"
    );
    // The host's own outcome completes it, once.
    assert_eq!(
        store
            .complete_reported(&run, &finished(seq, Provenance::HostReported, action))
            .await
            .expect("completed"),
        CompleteOutcome::Completed
    );
    assert_eq!(
        store
            .complete_reported(&run, &finished(seq, Provenance::HostReported, action))
            .await
            .expect("answered"),
        CompleteOutcome::AlreadyFinal
    );
    let after = hot(&store, &run, action).await;
    let done = after.iter().find(|e| e.seq == seq).expect("the event");
    assert_eq!((done.state, done.phase), (State::Final, Phase::Response));
    let other = after.iter().find(|e| e.seq == observed).expect("the event");
    assert_eq!(
        other.state,
        State::Pending,
        "the observed event is untouched"
    );

    // A hot-only read of a run the hot copy does not hold repairs nothing.
    let missing = RunRef::new(T, "root-not-hot");
    let size = |c: &mut redis::aio::ConnectionManager| {
        let mut c = c.clone();
        async move {
            redis::cmd("DBSIZE")
                .query_async::<i64>(&mut c)
                .await
                .expect("DBSIZE")
        }
    };
    let keys_before = size(&mut conn).await;
    let plan = ReadPlan {
        actions: vec![action.to_owned()],
        clauses: Vec::new(),
    };
    let read = run_history::read(
        &store,
        ReadRequest {
            run: &missing,
            epoch_key: &brutor_gateway_core::services::run_policy::epoch_key(T, "sys-ext"),
            plan: &plan,
            pool: &pool,
            clauses: &[],
            named: &[],
            now_ms: 1_794_996_602_000,
            starts_run: false,
        },
        ReadMode::HotOnly,
    )
    .await;
    assert!(read.is_err(), "{read:?}");
    assert_eq!(size(&mut conn).await, keys_before, "a hot-only read wrote");
    // A step that starts the run judges on the empty history, and still
    // repairs and writes nothing.
    let empty = run_history::read(
        &store,
        ReadRequest {
            run: &missing,
            epoch_key: &brutor_gateway_core::services::run_policy::epoch_key(T, "sys-ext"),
            plan: &plan,
            pool: &pool,
            clauses: &[],
            named: &[],
            now_ms: 1_794_996_602_000,
            starts_run: true,
        },
        ReadMode::HotOnly,
    )
    .await
    .expect("the empty history of a starting run");
    assert!(empty.hot.is_empty());
    assert_eq!(size(&mut conn).await, keys_before, "a hot-only read wrote");
    // The run it holds answers.
    let read = run_history::read(
        &store,
        ReadRequest {
            run: &run,
            epoch_key: &brutor_gateway_core::services::run_policy::epoch_key(T, "sys-ext"),
            plan: &plan,
            pool: &pool,
            clauses: &[],
            named: &[],
            now_ms: 1_794_996_602_000,
            starts_run: false,
        },
        ReadMode::HotOnly,
    )
    .await
    .expect("ready");
    assert_eq!(read.hot.len(), 2);
}

#[sqlx::test]
async fn an_extension_resolves_and_refreshes_a_handle_without_the_header(pool: PgPool) {
    common::seed_tenant(&pool, T).await;
    let state = common::build_test_state(pool.clone());
    common::install_issuing_keyring(&state).await;
    let mine = caller("key-mine");
    let minted = run_identity::resolve(&state, &mine, &axum::http::HeaderMap::new(), T)
        .await
        .expect("a new run");
    let handle = run_identity::refreshed_handle(&state, &minted, None)
        .await
        .expect("a handle");
    assert!(handle.starts_with(run_identity::HANDLE_PREFIX), "{handle}");

    match run_identity::resolve_handle(&state, &mine, &handle, T).await {
        PresentedHandle::Valid(run) => {
            assert_eq!(run.root_task_id(), minted.root_task_id());
            assert_eq!(run.continuity(), Continuity::Handle);
            let again = run_identity::refreshed_handle(&state, &run, None)
                .await
                .expect("refreshed");
            assert!(matches!(
                run_identity::resolve_handle(&state, &mine, &again, T).await,
                PresentedHandle::Valid(_)
            ));
        }
        other => panic!("valid: {other:?}"),
    }
    // Another caller's handle is refused as the header's is.
    let theirs = caller("key-theirs");
    assert!(matches!(
        run_identity::resolve_handle(&state, &theirs, &handle, T).await,
        PresentedHandle::OtherPrincipal(_)
    ));
    // A tampered handle, a handle of another tenant, and anything that is
    // not a handle are invalid; none is a new run.
    let mut tampered = handle.clone();
    let last = tampered.pop().expect("a character");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    for bad in [tampered.as_str(), "run-asserted-1", "", "brr_"] {
        assert!(
            matches!(
                run_identity::resolve_handle(&state, &mine, bad, T).await,
                PresentedHandle::Invalid
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        run_identity::resolve_handle(&state, &mine, &handle, "another-tenant").await,
        PresentedHandle::Invalid | PresentedHandle::Expired
    ));
    // An expired handle is expired, not a new run.
    let now = run_identity::now_secs();
    let run_identity::Stamp::Handle(mut claims) = run_identity::stamp_of(&minted, None, now) else {
        panic!("a principal's run is stamped with a handle");
    };
    claims.iat = now - 2 * run_identity::RUN_TTL_SECS;
    claims.exp = now - run_identity::RUN_TTL_SECS;
    let expired =
        run_identity::issue_claims(&run_identity::handle_keys(&state), T, &claims, claims.iat)
            .expect("issued in the past");
    assert!(matches!(
        run_identity::resolve_handle(&state, &mine, &expired, T).await,
        PresentedHandle::Expired
    ));
}
