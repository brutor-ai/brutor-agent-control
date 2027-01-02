// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # What a tenant has open, and its end
//!
//! A request is judged when it arrives. A stream that began before the tenant
//! was stopped, or a connection on the mutual TLS listener, meets no judge
//! again. Where the installation's tenant gate speaks for every request
//! (`tenant_gate::TenantGate::everywhere`), each of them holds a [`Hold`] on
//! its tenant while it is open, and [`watch`] asks the gate about the tenants
//! that have some, every [`WATCH_EVERY`]. When the gate says that their work
//! has to end, every hold of the tenant hears it ([`Hold::stopped`]).
//!
//! Two that hear it for one stream:
//!
//! * **Who produces it** (a model stream, an MCP relay, an agent-to-agent
//!   stream) ends it as it ends any stream it cuts: with the protocol's last
//!   event, the upstream dropped and the audit row complete.
//! * **The response's body** (`middleware::tenant`), for whatever did not end
//!   by itself within [`CUT_AFTER`]: a last event of its own on an event
//!   stream, an error on anything else.
//!
//! Without such a gate nothing is tracked: [`OpenWork::hold`] is a hold that
//! never hears anything.

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use futures::Stream;
use tokio_util::sync::CancellationToken;

use crate::services::SharedState;
use crate::services::tenant_gate::TenantBlock;

/// How often the gate is asked about the tenants with something open.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
/// How long who produces a stream has to end it, before its body is cut.
pub const CUT_AFTER: Duration = Duration::from_secs(5);

/// One generation of a tenant's open work: what was opened until it was
/// stopped. What is opened after that is of the next one.
#[derive(Debug, Default)]
struct Generation {
    stop: CancellationToken,
    why: OnceLock<TenantBlock>,
}

#[derive(Debug, Default)]
struct Tenant {
    open: AtomicUsize,
    now: Mutex<Arc<Generation>>,
}

/// What every tenant has open in this process.
#[derive(Debug, Default)]
pub struct OpenWork {
    tenants: DashMap<String, Arc<Tenant>>,
}

/// One thing a tenant has open; dropped when it is closed.
#[derive(Debug, Default)]
pub struct Hold {
    of: Option<(Arc<Tenant>, Arc<Generation>)>,
}

impl OpenWork {
    /// Something of `tenant_id` is open from now on. `tracks`: the gate's
    /// `everywhere`.
    pub fn hold(&self, tracks: bool, tenant_id: &str) -> Hold {
        if !tracks {
            return Hold::default();
        }
        // The entry's lock is held until the count is up, so that `forget`
        // cannot drop the tenant in between.
        let tenant = self.tenants.entry(tenant_id.to_string()).or_default();
        tenant.open.fetch_add(1, Ordering::AcqRel);
        let generation = tenant
            .now
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Hold {
            of: Some((tenant.clone(), generation)),
        }
    }

    /// How many things the tenant has open.
    pub fn open(&self, tenant_id: &str) -> usize {
        self.tenants
            .get(tenant_id)
            .map_or(0, |tenant| tenant.open.load(Ordering::Acquire))
    }

    /// The tenants with something open. Forgets the others.
    pub fn tenants(&self) -> Vec<String> {
        self.tenants
            .retain(|_, tenant| tenant.open.load(Ordering::Acquire) > 0);
        self.tenants.iter().map(|t| t.key().clone()).collect()
    }

    /// End what the tenant has open now.
    pub fn stop(&self, tenant_id: &str, why: TenantBlock) {
        let Some(tenant) = self.tenants.get(tenant_id).map(|t| t.clone()) else {
            return;
        };
        let ending =
            std::mem::take(&mut *tenant.now.lock().unwrap_or_else(PoisonError::into_inner));
        let _ = ending.why.set(why);
        ending.stop.cancel();
    }
}

impl Hold {
    /// Resolves when the tenant's open work has to end, with why. Never,
    /// where nothing is tracked.
    pub async fn stopped(&self) -> TenantBlock {
        match &self.of {
            None => std::future::pending().await,
            Some((_, generation)) => {
                generation.stop.cancelled().await;
                self.why().unwrap_or_else(unreachable_block)
            }
        }
    }

    /// Why the tenant's open work has to end; `None` while it may go on.
    pub fn why(&self) -> Option<TenantBlock> {
        self.of
            .as_ref()
            .and_then(|(_, generation)| generation.why.get().cloned())
    }

    /// Another hold on the same thing, for a second one that has to hear.
    pub fn again(&self) -> Hold {
        if let Some((tenant, _)) = &self.of {
            tenant.open.fetch_add(1, Ordering::AcqRel);
        }
        Hold {
            of: self.of.clone(),
        }
    }
}

/// `stop` sets why before it cancels, so a cancelled generation has one.
fn unreachable_block() -> TenantBlock {
    TenantBlock {
        code: "tenant_suspended",
        message: "This account is suspended.".to_string(),
        to_strangers: false,
        retry_after_secs: None,
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some((tenant, _)) = &self.of {
            tenant.open.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// `upstream` until the tenant is stopped: then one empty chunk, so that a
/// loop that waits for the next one wakes and sees [`Hold::why`], and the end.
pub fn until_stopped<S, E>(upstream: S, hold: Hold) -> impl Stream<Item = Result<Bytes, E>> + Send
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    use futures::StreamExt;
    futures::stream::unfold(Some((Box::pin(upstream), hold)), |running| async move {
        let (mut upstream, hold) = running?;
        let next = tokio::select! {
            biased;
            _ = hold.stopped() => return Some((Ok(Bytes::new()), None)),
            next = upstream.next() => next,
        };
        next.map(|chunk| (chunk, Some((upstream, hold))))
    })
}

/// A response's body, held for as long as it is sent.
pub struct HeldBody {
    body: Option<Pin<Box<dyn Stream<Item = Result<Bytes, axum::Error>> + Send>>>,
    /// Resolves [`CUT_AFTER`] after the stop.
    cut: Pin<Box<dyn Future<Output = TenantBlock> + Send>>,
    /// The path, when the body is an event stream.
    events_of: Option<String>,
    /// Cut also what is ready to be sent.
    at_once: bool,
}

impl HeldBody {
    pub fn new(body: axum::body::Body, hold: Hold, events_of: Option<String>) -> Self {
        Self {
            body: Some(Box::pin(body.into_data_stream())),
            cut: Box::pin(async move {
                let why = hold.stopped().await;
                tokio::time::sleep(CUT_AFTER).await;
                why
            }),
            events_of,
            at_once: false,
        }
    }

    /// As [`Self::new`], cut the moment it is stopped: nobody who produces it
    /// hears of the stop before.
    pub fn cut_at_once(body: axum::body::Body, hold: Hold, events_of: Option<String>) -> Self {
        Self {
            body: Some(Box::pin(body.into_data_stream())),
            cut: Box::pin(async move { hold.stopped().await }),
            events_of,
            at_once: true,
        }
    }

    /// The last of a body that is cut.
    fn end(&mut self, why: TenantBlock) -> Poll<Option<Result<Bytes, axum::Error>>> {
        // Dropped: who produces it sees its client gone.
        self.body = None;
        tracing::info!(code = why.code, "Cutting an open response");
        Poll::Ready(Some(match &self.events_of {
            Some(path) => Ok(Bytes::from(why.last_event(path))),
            None => Err(axum::Error::new(std::io::Error::other(why.message))),
        }))
    }
}

impl Stream for HeldBody {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.at_once
            && self.body.is_some()
            && let Poll::Ready(why) = self.cut.as_mut().poll(cx)
        {
            return self.end(why);
        }
        let Some(body) = self.body.as_mut() else {
            return Poll::Ready(None);
        };
        // What is ready to be sent goes first: a stream that is ending by
        // itself is let end.
        if let Poll::Ready(next) = body.as_mut().poll_next(cx) {
            if next.is_none() {
                self.body = None;
            }
            return Poll::Ready(next);
        }
        // Asked above already, and not to be asked again once it has answered.
        if self.at_once {
            return Poll::Pending;
        }
        match self.cut.as_mut().poll(cx) {
            Poll::Ready(why) => self.end(why),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Ask the gate about every tenant that has something open, until shutdown.
/// A standing that cannot be read ends nothing: requests are refused
/// meanwhile, and cutting every tenant's streams because the database is away
/// would be the outage.
pub async fn watch(state: SharedState, shutdown: CancellationToken) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            _ = every.tick() => {}
        }
        for tenant_id in state.open_work.tenants() {
            match state
                .tenant_gate
                .ends_open_work(&state.db, &tenant_id)
                .await
            {
                Ok(None) => {}
                Ok(Some(why)) => {
                    tracing::info!(
                        %tenant_id, code = why.code, open = state.open_work.open(&tenant_id),
                        "Ending the open streams and connections of a tenant"
                    );
                    state.open_work.stop(&tenant_id, why);
                }
                Err(_) => {
                    tracing::warn!(%tenant_id, "a tenant's standing could not be read; its open streams go on");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    fn why() -> TenantBlock {
        TenantBlock {
            code: "tenant_closing",
            message: "closing".into(),
            to_strangers: false,
            retry_after_secs: None,
        }
    }

    #[tokio::test]
    async fn a_stop_reaches_what_is_open_and_not_what_comes_after() {
        let work = OpenWork::default();
        let (a, b) = (work.hold(true, "t1"), work.hold(true, "t2"));
        let second = a.again();
        assert_eq!((work.open("t1"), work.open("t2")), (2, 1));
        assert_eq!(a.why(), None);
        work.stop("t1", why());
        assert_eq!(a.stopped().await, why());
        assert_eq!(second.why(), Some(why()));
        assert_eq!(b.why(), None);
        let later = work.hold(true, "t1");
        assert_eq!(later.why(), None);
        drop((a, second, later));
        assert_eq!(work.open("t1"), 0);
        assert_eq!(work.tenants(), vec!["t2".to_string()]);
        // Nothing is tracked without a gate that ends open work.
        let untracked = work.hold(false, "t3");
        assert_eq!((work.open("t3"), untracked.why()), (0, None));
    }

    #[tokio::test]
    async fn a_silent_upstream_wakes_its_reader_and_ends() {
        let work = OpenWork::default();
        let hold = work.hold(true, "t1");
        let upstream = futures::stream::once(async { Ok::<_, std::io::Error>(Bytes::from("a")) })
            .chain(futures::stream::pending());
        let mut read = Box::pin(until_stopped(upstream, hold.again()));
        assert_eq!(read.next().await.unwrap().unwrap(), "a");
        work.stop("t1", why());
        let woken = tokio::time::timeout(Duration::from_secs(1), read.next()).await;
        assert_eq!(woken.expect("woken").unwrap().unwrap(), "");
        assert_eq!(hold.why(), Some(why()));
        assert!(read.next().await.is_none());
        drop(hold);
        assert_eq!(work.open("t1"), 0, "the upstream's hold went with it");
    }

    #[tokio::test]
    async fn a_body_that_never_pauses_is_cut_at_once_where_it_has_to_be() {
        let work = OpenWork::default();
        let endless = axum::body::Body::from_stream(futures::stream::repeat_with(|| {
            Ok::<_, axum::Error>("x")
        }));
        let hold = work.hold(true, "g1");
        let mut body = HeldBody::cut_at_once(endless, hold, Some("/v1/messages".into()));
        for _ in 0..3 {
            assert_eq!(body.next().await.unwrap().unwrap(), "x");
        }
        work.stop("g1", why());
        let last = body.next().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&last).contains("tenant_closing"));
        assert!(body.next().await.is_none());
    }

    #[tokio::test]
    async fn a_body_nobody_ended_is_cut_with_a_last_event() {
        let work = OpenWork::default();
        let silent = || {
            axum::body::Body::from_stream(futures::stream::pending::<Result<Bytes, axum::Error>>())
        };
        let events = HeldBody::new(silent(), work.hold(true, "t1"), Some("/v1/messages".into()));
        let mcp = HeldBody::new(
            silent(),
            work.hold(true, "t1"),
            Some("/v1/proxy/mcp/s".into()),
        );
        let file = HeldBody::new(silent(), work.hold(true, "t1"), None);
        work.stop("t1", why());
        let events: Vec<_> = events.collect().await;
        assert_eq!(events.len(), 1);
        let last = String::from_utf8(events[0].as_ref().unwrap().to_vec()).unwrap();
        assert!(
            last.contains("event: error") && last.contains("tenant_closing"),
            "{last}"
        );
        let mcp: Vec<_> = mcp.collect().await;
        let last = String::from_utf8(mcp[0].as_ref().unwrap().to_vec()).unwrap();
        assert!(last.contains("\"jsonrpc\":\"2.0\""), "{last}");
        assert!(file.collect::<Vec<_>>().await[0].is_err());
        assert_eq!(work.open("t1"), 0);
    }
}
