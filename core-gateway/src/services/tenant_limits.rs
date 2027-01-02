// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # What one tenant may take of what all tenants share
//!
//! In an installation whose tenants are strangers to each other nobody may
//! use up what all share, and nobody's settings may lead into the
//! installation's own network. An extension that knows what each tenant may
//! have installs [`TenantLimits`] (`AppState::tenant_limits`); it answers for
//! a tenant with an [`Allowance`]: its shares, and the outbound policy its
//! work runs under. The default, [`NoTenantLimits`], gives everybody
//! everything, and nothing here acts.
//!
//! ## A share
//!
//! A [`Share`] counts what a tenant has going on at this moment, over all
//! replicas: each piece of work holds a leased slot in the limits store
//! (`usage_state::admission`) while it goes on ([`take`]). A replica that dies
//! stops renewing, so its slots lapse by themselves. A request over the share
//! is refused with 429 ([`Over::answer`]); a worker leaves the job where it is
//! and comes back ([`take_for_work`]). Neither is felt by another tenant.
//!
//! ## What is only this process's
//!
//! What is finite in one process alone (its database connections, its policy
//! workers) is shared out in the process: [`Places`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::middleware::tenant::TenantContext;
use crate::services::cache::usage_state::{Dim, HoldGuard, Measure, Shape, UsageState};
use crate::services::err_response::ErrResponse;
use crate::services::limits::{self, DimRefusal, HoldId, LimitDim, RateRetry};
use crate::services::outbound_policy::{self, OutboundPolicy};
use crate::services::tenant_gate::{TenantBlock, TenantGateUnavailable};
use crate::services::{AppState, SharedState, public_route_tenant};

/// Something all tenants share, of which each has a part. An extension whose
/// work has a share of its own makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Share {
    name: &'static str,
    /// What is counted, one and several of them.
    counted: (&'static str, &'static str),
}

impl Share {
    /// Governed calls admitted and not finished, open streams included.
    pub const OPEN_CALLS: Self = Self::new("max_open_calls", "open call", "open calls");
    /// Skill scripts running.
    pub const SKILL_RUNS: Self = Self::new("max_skill_runs_at_once", "skill run", "skill runs");
    /// Skill scans claimed.
    pub const SKILL_SCANS: Self = Self::new("max_skill_scans_at_once", "skill scan", "skill scans");
    /// Video jobs claimed.
    pub const VIDEO_JOBS: Self = Self::new("max_video_jobs_at_once", "video job", "video jobs");
    /// Assurance and run-policy backtests running.
    pub const BACKTESTS: Self = Self::new("max_backtests_at_once", "backtest", "backtests");

    /// The shares of what the gateway does itself.
    pub const ALL: [Share; 5] = [
        Share::OPEN_CALLS,
        Share::SKILL_RUNS,
        Share::SKILL_SCANS,
        Share::VIDEO_JOBS,
        Share::BACKTESTS,
    ];

    pub const fn new(name: &'static str, one: &'static str, several: &'static str) -> Self {
        Self {
            name,
            counted: (one, several),
        }
    }

    /// The name of the limit.
    pub fn name(self) -> &'static str {
        self.name
    }

    /// The key of the tenant's slots.
    pub fn key(self, tenant_id: &str) -> String {
        format!("brutor:share:{}:t:{tenant_id}", self.name())
    }
}

/// The limit on the skill scripts a tenant starts in a day (UTC).
pub const SKILL_RUNS_PER_DAY: &str = "max_skill_runs_per_day";

/// What one tenant may have.
#[derive(Debug, Clone, Default)]
pub struct Allowance {
    /// The shares, by [`Share::name`] and [`SKILL_RUNS_PER_DAY`]; `None`: the
    /// tenant has everything (the installation's own).
    pub shares: Option<HashMap<&'static str, u32>>,
    /// What the tenant's settings may lead to; `None`: the process-wide
    /// policy.
    pub outbound: Option<Arc<OutboundPolicy>>,
}

impl Allowance {
    /// How much of `name` the tenant may have; `None`: as much as there is.
    /// A share the tenant's numbers leave out is 0: nothing is guessed.
    pub fn of(&self, name: &str) -> Option<u32> {
        self.shares
            .as_ref()
            .map(|shares| shares.get(name).copied().unwrap_or(0))
    }
}

/// What each tenant may have.
#[async_trait]
pub trait TenantLimits: Send + Sync {
    /// Whether any tenant is limited. `false` lets the callers skip the
    /// question on every request.
    fn on(&self) -> bool {
        true
    }

    /// Whether tenants' settings may lead to different places now, so that work
    /// runs under the policy of its tenant. Where tenants have shares they do.
    fn outbound_differs(&self) -> bool {
        self.on()
    }

    async fn allowance(
        &self,
        db: &PgPool,
        tenant_id: &str,
    ) -> Result<Arc<Allowance>, TenantGateUnavailable>;

    /// The outbound policy of a tenant whose list cannot be read: public
    /// destinations, and never the installation's own networks.
    fn outbound_unread(&self) -> Arc<OutboundPolicy> {
        Arc::new(OutboundPolicy::of_tenant::<&str>(&[], &[]))
    }
}

/// No limits: the Community default.
pub struct NoTenantLimits;

#[async_trait]
impl TenantLimits for NoTenantLimits {
    fn on(&self) -> bool {
        false
    }

    async fn allowance(
        &self,
        _db: &PgPool,
        _tenant_id: &str,
    ) -> Result<Arc<Allowance>, TenantGateUnavailable> {
        Ok(Arc::default())
    }
}

/// The outbound policy that is `tenant_id`'s; `None`: the process-wide one.
/// While it cannot be read, one that allows nothing private.
async fn outbound_of(
    limits: &dyn TenantLimits,
    db: &PgPool,
    tenant_id: &str,
) -> Option<Arc<OutboundPolicy>> {
    if !limits.outbound_differs() {
        return None;
    }
    match limits.allowance(db, tenant_id).await {
        Ok(allowance) => allowance.outbound.clone(),
        Err(TenantGateUnavailable) => Some(limits.outbound_unread()),
    }
}

/// [`outbound_of`] for a request.
pub async fn policy_of(state: &AppState, tenant_id: &str) -> Option<Arc<OutboundPolicy>> {
    outbound_of(state.tenant_limits.as_ref(), &state.db, tenant_id).await
}

/// Serve a request of `tenant_id` under the outbound policy that is the
/// tenant's, its answer too, which may go on calling out as it is made. As it
/// is where a policy holds already (the tenant's address has said whose the
/// request is) and where all tenants have the same one.
pub async fn serve_as_tenant(
    state: &AppState,
    tenant_id: Option<&str>,
    served: impl Future<Output = Response>,
) -> Response {
    let of = tenant_id.filter(|_| {
        state.tenant_limits.outbound_differs() && outbound_policy::of_this_work().is_none()
    });
    let policy = match of {
        Some(tenant_id) => policy_of(state, tenant_id).await,
        None => None,
    };
    match policy {
        None => served.await,
        Some(policy) => {
            let response = outbound_policy::under(Some(policy.clone()), served).await;
            outbound_policy::body_under(Some(policy), response)
        }
    }
}

/// The layer inside the tenant layer: [`serve_as_tenant`] for the tenant that
/// was resolved, or, on a path that resolves none, for the one whose settings
/// the calls go by (`public_route_tenant::whose_settings`). Where all tenants
/// have the same policy it asks one flag.
pub async fn serve_as_its_tenant(
    State(state): State<SharedState>,
    request: Request,
    next: Next,
) -> Response {
    if !state.tenant_limits.outbound_differs() || outbound_policy::of_this_work().is_some() {
        return next.run(request).await;
    }
    let resolved = request
        .extensions()
        .get::<TenantContext>()
        .map(|resolved| resolved.tenant_id.clone());
    let of = match resolved {
        Some(tenant_id) => Some(tenant_id),
        None => {
            let named = request
                .headers()
                .get(crate::constants::headers::X_TENANT_ID);
            let named = named.and_then(|v| v.to_str().ok()).map(str::to_string);
            let path = request.uri().path();
            public_route_tenant::whose_settings(&state, path, named).await
        }
    };
    serve_as_tenant(&state, of.as_deref(), next.run(request)).await
}

/// Run `work` of `tenant_id` under the outbound policy that is the tenant's:
/// every job of a worker that calls out for a tenant.
pub async fn as_tenant<F: Future>(
    limits: &dyn TenantLimits,
    db: &PgPool,
    tenant_id: &str,
    work: F,
) -> F::Output {
    let work = Box::pin(work);
    let policy = outbound_of(limits, db, tenant_id).await;
    outbound_policy::under(policy, work).await
}

/// Why something of a tenant's was not begun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotNow {
    Over(Over),
    /// The share, or how much of it is in use, cannot be read.
    Unavailable,
}

/// A tenant has its whole share of something in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Over {
    pub code: &'static str,
    pub message: String,
    pub retry_after_secs: u64,
}

/// The code of [`Over`], for what is counted at one moment.
pub const IN_USE: &str = "plan_capacity_in_use";
/// The code of [`Over`], for what is counted over a time.
pub const EXHAUSTED: &str = "plan_calls_exhausted";
/// When to ask again for a share that is in use.
const RETRY_AFTER_SECS: u64 = 5;

fn over(share: Share, most: u32) -> Over {
    let (one, several) = share.counted;
    let message = match most {
        0 => format!("Your plan has no {several}. Choose a plan that has them."),
        1 => format!(
            "Your plan allows 1 {one} at a time, and it is in use. Try again when it has \
             ended, or choose a larger plan."
        ),
        n => format!(
            "Your plan allows {n} {several} at a time, and all are in use. Try again when one \
             has ended, or choose a larger plan."
        ),
    };
    Over {
        code: IN_USE,
        message,
        retry_after_secs: RETRY_AFTER_SECS,
    }
}

impl Over {
    /// More of one tenant's requests are on their way than this process takes.
    pub(crate) fn arriving() -> Self {
        Self {
            code: IN_USE,
            message: "Too many requests to this address are arriving at the same time. Try again \
                      in a moment."
                .to_string(),
            retry_after_secs: RETRY_AFTER_SECS,
        }
    }

    /// The refusal as the tenant's plan and standing give theirs.
    pub fn block(&self) -> TenantBlock {
        TenantBlock {
            code: self.code,
            message: self.message.clone(),
            to_strangers: false,
            retry_after_secs: Some(self.retry_after_secs),
        }
    }

    /// The answer to a request, in the shape of the surface `path` is on.
    pub fn answer(&self, path: &str, rpc_id: Value) -> Response {
        self.block().answer(path, rpc_id)
    }
}

/// A piece of a tenant's share, given back when it is dropped. Empty where
/// the tenant has no share to keep.
#[derive(Default)]
pub struct Taken(Option<HoldGuard>);

impl Taken {
    /// Give it back now: when this returns, the next one can be taken. A
    /// drop gives it back too, a moment later.
    pub async fn give_back(self) {
        if let Some(slot) = self.0 {
            slot.release().await;
        }
    }
}

/// Take one of `tenant_id`'s `share`, while the result lives.
pub async fn take(
    limits: &dyn TenantLimits,
    db: &PgPool,
    usage_state: &Arc<UsageState>,
    tenant_id: &str,
    share: Share,
) -> Result<Taken, NotNow> {
    if !limits.on() {
        return Ok(Taken::default());
    }
    let allowance = limits
        .allowance(db, tenant_id)
        .await
        .map_err(|_| NotNow::Unavailable)?;
    let Some(most) = allowance.of(share.name()) else {
        return Ok(Taken::default());
    };
    let refused = || {
        metrics::counter!("brutor_tenant_share_refused_total", "share" => share.name())
            .increment(1);
        tracing::info!(%tenant_id, share = share.name(), most, "a tenant has its whole share in use");
        NotNow::Over(over(share, most))
    };
    if most == 0 {
        return Err(refused());
    }
    let dim = LimitDim {
        dim: Dim::slot(share.key(tenant_id), i64::from(most)),
        refusal: DimRefusal::Rate {
            scope: "tenant",
            limit_type: "concurrency",
            what: share.name().to_string(),
            retry: RateRetry::Bucket {
                cooldown_secs: None,
            },
        },
    };
    let hold = HoldId::new(tenant_id, "share");
    match limits::admit(usage_state, Some(&hold), vec![dim], Shape::count()).await {
        Ok(Ok(admitted)) => Ok(Taken(admitted.hold.map(|held| {
            let guard = usage_state.adopt_hold(held);
            // A slot is all it has: ended either way, it is freed.
            guard.mark_dispatched();
            guard
        }))),
        Ok(Err(_)) => Err(refused()),
        Err(error) => {
            tracing::warn!(%error, %tenant_id, share = share.name(), "a tenant's share cannot be read");
            Err(NotNow::Unavailable)
        }
    }
}

/// What a worker asks for the shares of the tenants it works for.
#[derive(Clone)]
pub struct Shares {
    pub limits: Arc<dyn TenantLimits>,
    pub usage_state: Arc<UsageState>,
}

impl Shares {
    /// For a caller without a state: nobody is limited.
    pub fn unlimited() -> Self {
        Self {
            limits: Arc::new(NoTenantLimits),
            usage_state: Arc::new(UsageState::new(None)),
        }
    }

    pub fn of(state: &AppState) -> Self {
        Self {
            limits: state.tenant_limits.clone(),
            usage_state: state.usage_state.clone(),
        }
    }

    /// [`take_for_work`].
    pub async fn take(&self, db: &PgPool, tenant_id: &str, share: Share) -> Option<Taken> {
        take_for_work(
            self.limits.as_ref(),
            db,
            &self.usage_state,
            tenant_id,
            share,
        )
        .await
    }

    /// [`lanes_of`].
    pub async fn lanes(&self, db: &PgPool, tenant_id: &str, share: Share, most: usize) -> usize {
        lanes_of(self.limits.as_ref(), db, tenant_id, share, most).await
    }

    /// [`as_tenant`].
    pub async fn run<F: Future>(&self, db: &PgPool, tenant_id: &str, work: F) -> F::Output {
        as_tenant(self.limits.as_ref(), db, tenant_id, work).await
    }
}

/// [`take`] for a worker: `None` leaves the job for a later look.
pub async fn take_for_work(
    limits: &dyn TenantLimits,
    db: &PgPool,
    usage_state: &Arc<UsageState>,
    tenant_id: &str,
    share: Share,
) -> Option<Taken> {
    take(limits, db, usage_state, tenant_id, share).await.ok()
}

/// Wait for one of `tenant_id`'s `share`: for a job that was accepted and
/// has its own way to be stopped. Asked again every `every`.
pub async fn wait_for(
    shares: &Shares,
    db: &PgPool,
    tenant_id: &str,
    share: Share,
    every: Duration,
) -> Taken {
    loop {
        if let Some(taken) = shares.take(db, tenant_id, share).await {
            return taken;
        }
        tokio::time::sleep(every).await;
    }
}

/// How many lanes a worker gives the tenant (`services::lanes`): its share,
/// at most `most`. One where the tenant has no share, as ever; none while it
/// cannot be read.
pub async fn lanes_of(
    limits: &dyn TenantLimits,
    db: &PgPool,
    tenant_id: &str,
    share: Share,
    most: usize,
) -> usize {
    if !limits.on() {
        return 1;
    }
    match limits.allowance(db, tenant_id).await {
        Ok(allowance) => allowance
            .of(share.name())
            .map_or(1, |n| most.min(n as usize)),
        Err(TenantGateUnavailable) => 0,
    }
}

/// Count one skill script against what the tenant may start in a day.
pub async fn start_of_the_day(
    limits: &dyn TenantLimits,
    db: &PgPool,
    usage_state: &Arc<UsageState>,
    tenant_id: &str,
) -> Result<(), NotNow> {
    if !limits.on() {
        return Ok(());
    }
    let allowance = limits
        .allowance(db, tenant_id)
        .await
        .map_err(|_| NotNow::Unavailable)?;
    let Some(most) = allowance.of(SKILL_RUNS_PER_DAY) else {
        return Ok(());
    };
    let now = brutor_time::UtcDateTime::now().unix_seconds();
    let (day, left) = (now.div_euclid(86_400), 86_400 - now.rem_euclid(86_400));
    let dim = LimitDim {
        dim: Dim::counter(
            format!("brutor:share:{SKILL_RUNS_PER_DAY}:t:{tenant_id}:d:{day}"),
            Some(i64::from(most)),
            2 * 86_400,
            Measure::One,
        ),
        refusal: DimRefusal::Accounting,
    };
    match limits::admit(usage_state, None, vec![dim], Shape::count()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) => Err(NotNow::Over(Over {
            code: EXHAUSTED,
            message: format!(
                "Your plan allows {most} skill runs a day, and today's are used up. The next \
                 day begins at midnight UTC. A larger plan has more."
            ),
            retry_after_secs: left.max(1).unsigned_abs(),
        })),
        Err(_) => Err(NotNow::Unavailable),
    }
}

/// The share a backtest runs in, or the answer to who asked for it.
pub async fn backtest_share(state: &AppState, tenant_id: &str) -> Result<Taken, ErrResponse> {
    let shares = Shares::of(state);
    let taken = take(
        shares.limits.as_ref(),
        &state.db,
        &shares.usage_state,
        tenant_id,
        Share::BACKTESTS,
    );
    taken.await.map_err(|why| match why {
        NotNow::Over(over) => over.answer("", Value::Null).into(),
        NotNow::Unavailable => crate::services::tenant_gate::unavailable().into(),
    })
}

/// Places of this process of which each tenant has at most so many: for what
/// is finite in one process alone. In order of arrival within the tenant.
pub struct Places {
    each: usize,
    tenants: Mutex<HashMap<String, Arc<Semaphore>>>,
}

/// One of a tenant's [`Places`], until it is dropped.
pub struct Place {
    _held: OwnedSemaphorePermit,
}

impl Places {
    pub fn new(each: usize) -> Self {
        Self {
            each: each.max(1),
            tenants: Mutex::default(),
        }
    }

    /// A place of `tenant_id`, waiting for one up to `wait`.
    pub async fn enter(&self, tenant_id: &str, wait: Duration) -> Option<Place> {
        let places = {
            let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
            // Whoever is in or waits holds a reference besides the map's.
            if tenants.len() > 1_000 {
                tenants.retain(|_, places| {
                    Arc::strong_count(places) > 1 || places.available_permits() < self.each
                });
            }
            tenants
                .entry(tenant_id.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.each)))
                .clone()
        };
        let place = tokio::time::timeout(wait, places.acquire_owned()).await;
        Some(Place {
            _held: place.ok()?.ok()?,
        })
    }
}
