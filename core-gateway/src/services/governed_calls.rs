// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The calls a tenant's plan counts
//!
//! An installation may give each tenant a number of governed calls a month
//! and a number of requests a second. The piece that owns the plans installs a
//! [`CallMeter`] (`AppState::call_meter`); the default, [`NoCallMeter`],
//! counts nothing, and nothing here acts.
//!
//! ## One governed call
//!
//! A governed call is one request that was accepted from a caller and passed
//! on, or answered from a cache: a model call, an MCP request that uses a
//! tool, a resource or a prompt, a skill run, an agent-to-agent message, each
//! request of a batch job. It is counted **once**, however many models are
//! tried or skills are run for it, and in these steps:
//!
//! 1. **Asked for** ([`admit`]), by the action gate, which every surface asks
//!    before such a call and for nothing else. The meter reserves it in one
//!    step with its limits: two calls never both take the last one. Over the
//!    month it is refused here, before anything was done for it.
//! 2. **Passed on** ([`passed_on`]), where it leaves for its upstream or the
//!    router answers it from memory. Now it
//!    is counted, whatever comes of it, also when this process dies. Only one
//!    that turns out never to have left (its circuit was open) is taken back
//!    ([`never_left`]).
//! 3. **Marked** ([`mark`]): the audit row of the call says that it was
//!    counted, as what and when. A row that says a cache answered is a call
//!    that is counted here.
//!
//! A call that a later gate refuses is never passed on, and its reservation
//! goes back when the request ends. A request this gateway sends to itself (an
//! embedding, a judge's) is part of the one it serves, and the platform's own
//! key is nobody's. A call to a virtual server is counted where its one member
//! is asked, which is where its gate and its audit row are; the virtual
//! server itself has neither, so it is counted once.
//!
//! What is known of the call belongs to the request
//! (`audit_admission::AuditSlot`), and goes with it into the tasks it spawns.

use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use brutor_time::UtcDateTime;

use crate::models::auth::AuthContext;
use crate::models::db::ProxyLogInsert;
use crate::services::action_gate::GateSurface;
use crate::services::cache::usage_state::HoldGuard;
use crate::services::tenant_gate::{Asked, TenantBlock, TenantGateUnavailable};
use crate::services::{AppState, address, audit_admission, tenant_gate};

/// Calls the meter reserved.
pub struct Reserved {
    pub calls: u32,
    /// Whether they are test calls: of no AI System in production.
    pub test: bool,
    /// The moment that says which day and month they belong to.
    pub at: UtcDateTime,
    /// The reservation; given back when it is dropped. `None`: counted by the
    /// audit row alone, while the counters cannot be reached.
    pub hold: Option<HoldGuard>,
}

/// Counts what a tenant's plan limits.
#[async_trait]
pub trait CallMeter: Send + Sync {
    /// Whether anything is counted. `false` lets the callers skip the
    /// question on every request.
    fn on(&self) -> bool {
        true
    }

    /// One more request at one of the tenant's gateway addresses: why it is
    /// refused, or `None`.
    async fn request(
        &self,
        state: &AppState,
        tenant_id: &str,
    ) -> Result<Option<TenantBlock>, TenantGateUnavailable>;

    /// Reserve `calls` governed calls that act in `group`, or say why not.
    /// `before`: what the same request has reserved already, of which a
    /// refusal says nothing: it goes back.
    /// `None`: this tenant's are not counted. It never fails: calls that
    /// cannot be counted are admitted.
    async fn reserve(
        &self,
        state: &AppState,
        tenant_id: &str,
        group: Option<&str>,
        calls: u32,
        before: u32,
    ) -> Result<Option<Reserved>, TenantBlock>;

    /// A request was refused with `code`, a reason of the tenant's plan or
    /// standing.
    fn refused(&self, tenant_id: &str, asked: Asked<'_>, code: &'static str);
}

/// Counts nothing: the Community default.
pub struct NoCallMeter;

#[async_trait]
impl CallMeter for NoCallMeter {
    fn on(&self) -> bool {
        false
    }

    async fn request(
        &self,
        _state: &AppState,
        _tenant_id: &str,
    ) -> Result<Option<TenantBlock>, TenantGateUnavailable> {
        Ok(None)
    }

    async fn reserve(
        &self,
        _state: &AppState,
        _tenant_id: &str,
        _group: Option<&str>,
        _calls: u32,
        _before: u32,
    ) -> Result<Option<Reserved>, TenantBlock> {
        Ok(None)
    }

    fn refused(&self, _tenant_id: &str, _asked: Asked<'_>, _code: &'static str) {}
}

/// What an audit row says of the calls it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mark {
    calls: u32,
    test: bool,
    at: UtcDateTime,
}

#[derive(Default)]
enum Step {
    /// No governed call, or none yet.
    #[default]
    None,
    Reserved(Vec<Reserved>),
    /// Passed on, and no row says so yet.
    PassedOn(Mark, Vec<HoldGuard>),
    /// Its row says so.
    Marked,
}

/// The governed call a request is, as far as it has come. Dropped with the
/// request: what was reserved and not passed on goes back.
#[derive(Default)]
pub struct CallOfRequest(Mutex<Step>);

impl CallOfRequest {
    fn with<T>(&self, act: impl FnOnce(&mut Step) -> T) -> T {
        act(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// How many of `calls` are not reserved yet; none once it was passed on.
    fn missing(&self, calls: u32) -> u32 {
        self.with(|step| match step {
            Step::None => calls,
            Step::Reserved(all) => calls.saturating_sub(all.iter().map(|r| r.calls).sum()),
            Step::PassedOn(..) | Step::Marked => 0,
        })
    }

    /// Keep what was reserved for a request that is `calls` calls. Where
    /// another part of the request was faster, this one goes back.
    fn keep(&self, reserved: Reserved, calls: u32) {
        self.with(|step| match step {
            Step::None => *step = Step::Reserved(vec![reserved]),
            Step::Reserved(all)
                if all.iter().map(|r| r.calls).sum::<u32>() + reserved.calls <= calls =>
            {
                all.push(reserved);
            }
            _ => {}
        });
    }

    fn passed_on(&self) {
        self.with(|step| {
            let Step::Reserved(all) = step else {
                return;
            };
            let Some(first) = all.first() else {
                return;
            };
            let mark = Mark {
                calls: all.iter().map(|r| r.calls).sum(),
                test: first.test,
                at: first.at,
            };
            let holds: Vec<_> = all.drain(..).filter_map(|r| r.hold).collect();
            // From here the count stays, also when nobody is left to say so.
            holds.iter().for_each(HoldGuard::mark_dispatched);
            *step = Step::PassedOn(mark, holds);
        });
    }

    fn never_left(&self) -> Vec<HoldGuard> {
        self.with(|step| match std::mem::take(step) {
            Step::PassedOn(_, holds) => holds,
            other => {
                *step = other;
                Vec::new()
            }
        })
    }

    fn mark(&self, row: &mut ProxyLogInsert) {
        if !is_of_a_call(&row.proxy_type) {
            return;
        }
        if row.llm_cache_hit == Some(true) {
            self.passed_on();
        }
        let passed = self.with(|step| match std::mem::take(step) {
            Step::PassedOn(mark, holds) => {
                *step = Step::Marked;
                Some((mark, holds))
            }
            other => {
                *step = other;
                None
            }
        });
        if let Some((Mark { calls, test, at }, holds)) = passed {
            keep(holds);
            let calls = i32::try_from(calls).unwrap_or(i32::MAX);
            row.plan_count = Some(if test { -calls } else { calls });
            row.plan_counted_at = Some(at);
        }
    }
}

/// The counts stay: nothing is left to give back.
fn keep(holds: Vec<HoldGuard>) {
    // Without a runtime (a test) the guards' own drop keeps them.
    if tokio::runtime::Handle::try_current().is_ok() {
        for hold in holds {
            tokio::spawn(hold.commit());
        }
    }
}

impl Drop for CallOfRequest {
    fn drop(&mut self) {
        let step = self.0.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Step::PassedOn(_, holds) = step {
            keep(std::mem::take(holds));
        }
    }
}

/// Whether rows of this type are of governed calls. A call may write others
/// on its way: the grant for a server's token, the opening of its run.
fn is_of_a_call(proxy_type: &str) -> bool {
    use crate::constants::proxy;
    [
        proxy::LLM,
        proxy::MCP,
        proxy::VIRTUAL_MCP,
        proxy::SKILL,
        proxy::A2A,
        proxy::BATCH,
    ]
    .contains(&proxy_type)
}

/// The request being served is about to be a governed call of `auth` in
/// `group` on `surface`: count it, or say why it is refused. Asked again for
/// the same request, it is counted already.
pub async fn admit(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    group: Option<&str>,
    surface: GateSurface,
) -> Result<(), TenantBlock> {
    // Only a virtual server asks this gateway for a member's tool.
    let of_a_virtual_server = matches!(surface, GateSurface::Mcp | GateSurface::System);
    if !address::is_a_callers() && !of_a_virtual_server {
        return Ok(());
    }
    admit_several(state, auth, tenant_id, group, 1).await
}

/// [`admit`] for a request that is `calls` of them: a batch job, whose
/// submission the gate has asked for already.
pub async fn admit_several(
    state: &AppState,
    auth: &AuthContext,
    tenant_id: &str,
    group: Option<&str>,
    calls: u32,
) -> Result<(), TenantBlock> {
    if !state.call_meter.on() || auth.api_key_is_platform {
        return Ok(());
    }
    let Some(request) = audit_admission::current_call() else {
        return Ok(());
    };
    let missing = request.call().missing(calls);
    if missing == 0 {
        return Ok(());
    }
    match state
        .call_meter
        .reserve(state, tenant_id, group, missing, calls - missing)
        .await
    {
        Ok(None) => Ok(()),
        Ok(Some(reserved)) => {
            request.call().keep(reserved, calls);
            Ok(())
        }
        Err(block) => {
            tracing::info!(%tenant_id, code = block.code, calls, "Refusing the call — its tenant's month");
            tenant_gate::refuse(block.clone());
            Err(block)
        }
    }
}

/// The request's call leaves for its upstream, or is answered in its place:
/// it is counted. Nothing for a request that is no governed call.
pub fn passed_on() {
    if let Some(request) = audit_admission::current_call() {
        request.call().passed_on();
    }
}

/// The request's call did not leave after all: nothing was sent.
pub async fn never_left() {
    let holds = audit_admission::current_call().map(|request| request.call().never_left());
    for hold in holds.into_iter().flatten() {
        hold.release().await;
    }
}

/// Say on the first row of the request's call that it was counted.
pub fn mark(row: &mut ProxyLogInsert) {
    if let Some(request) = audit_admission::current_call() {
        request.call().mark(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::auth::{AuthType, make_auth_context};
    use crate::services::proxy_logger::build_proxy_log;

    fn row(proxy_type: &str) -> ProxyLogInsert {
        let auth = make_auth_context(AuthType::ApiKey, "t");
        build_proxy_log(
            proxy_type, &auth, "POST", "/x", None, None, 200, 1.0, true, None, "c",
        )
    }

    fn reserved(calls: u32, test: bool) -> Reserved {
        Reserved {
            calls,
            test,
            at: UtcDateTime::now(),
            hold: None,
        }
    }

    fn marks(call: &CallOfRequest, proxy_type: &str) -> Option<i32> {
        let mut row = row(proxy_type);
        call.mark(&mut row);
        assert_eq!(row.plan_count.is_some(), row.plan_counted_at.is_some());
        row.plan_count
    }

    #[test]
    fn a_call_is_marked_once_and_only_when_it_was_passed_on() {
        let call = CallOfRequest::default();
        call.passed_on();
        assert_eq!(marks(&call, "llm"), None, "no governed call");
        call.keep(reserved(1, true), 1);
        call.keep(reserved(1, false), 1);
        assert_eq!(marks(&call, "llm"), None, "refused before it went");
        call.passed_on();
        assert_eq!(marks(&call, "oauth"), None, "the row of a grant");
        assert_eq!(marks(&call, "llm"), Some(-1));
        assert_eq!(marks(&call, "llm"), None, "a second row");
        call.passed_on();
        assert_eq!(marks(&call, "llm"), None, "a second model that is tried");
        let unsent = CallOfRequest::default();
        unsent.keep(reserved(1, false), 1);
        unsent.passed_on();
        assert!(unsent.never_left().is_empty());
        assert_eq!(marks(&unsent, "mcp"), None, "its circuit was open");
        let cached = CallOfRequest::default();
        cached.keep(reserved(1, false), 1);
        let mut hit = row("llm");
        hit.llm_cache_hit = Some(true);
        cached.mark(&mut hit);
        assert_eq!(hit.plan_count, Some(1), "a cache answered");
        let batch = CallOfRequest::default();
        batch.keep(reserved(1, false), 1);
        assert_eq!(batch.missing(40), 39);
        batch.keep(reserved(39, false), 40);
        assert_eq!(batch.missing(40), 0);
        batch.passed_on();
        assert_eq!(batch.missing(41), 0, "counted once");
        assert_eq!(marks(&batch, "batch"), Some(40));
    }
}
