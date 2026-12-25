// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! How the gateway stops, and how long that takes at most.
//!
//! On the stop signal the listeners take no new connection and the calls in
//! progress go on. Then the rows still in memory are written. Whoever sent
//! the signal kills the process when it has waited long enough
//! (`stop_grace_period`, `terminationGracePeriodSeconds`), and rows in
//! memory at that moment are lost. So the whole stop has one budget,
//! `BRUTOR_GATEWAY_STOP_GRACE_SECS`, the packages give the container the same
//! one, and the calls get all of it but [`WRITE_SECS`]: one long call never
//! costs the rows of the others.

use std::future::Future;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// How long the background writer may take to write what it holds.
pub const DRAIN_SECS: u64 = 15;

/// What the end of a stop is given: the writer's drain ([`DRAIN_SECS`]), the
/// leaving of the run barrier (5 s), and the rest (the last refused
/// credentials, the instance lease, telemetry).
pub const WRITE_SECS: u64 = 30;

/// How long the calls in progress may go on after the stop signal, of a stop
/// of `grace_secs`.
pub fn calls_budget(grace_secs: u64) -> Duration {
    Duration::from_secs(grace_secs.saturating_sub(WRITE_SECS))
}

/// Serve until `served` ends (its listeners closed and every call finished),
/// but at most `budget` from the moment `stopping` fires. `None`: the budget
/// ran out with calls still open. They are cut when the process ends, and the
/// next one records them as interrupted (`services::audit_wal`).
pub async fn serve_within<T>(
    served: impl Future<Output = T>,
    stopping: &CancellationToken,
    budget: Duration,
) -> Option<T> {
    let out_of_time = async {
        stopping.cancelled().await;
        tokio::time::sleep(budget).await;
    };
    tokio::select! {
        biased;
        end = served => Some(end),
        () = out_of_time => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: Duration = Duration::from_millis(200);

    #[test]
    fn the_calls_get_all_but_what_the_writer_needs() {
        assert_eq!(calls_budget(120), Duration::from_secs(90));
        assert_eq!(calls_budget(40), Duration::from_secs(10));
        const { assert!(WRITE_SECS > DRAIN_SECS + 5) };
    }

    #[tokio::test]
    async fn a_call_that_ends_in_time_is_waited_for() {
        let stopping = CancellationToken::new();
        stopping.cancel();
        let call = tokio::time::sleep(BUDGET / 4);
        assert_eq!(serve_within(call, &stopping, BUDGET).await, Some(()));
    }

    #[tokio::test]
    async fn a_call_that_does_not_end_is_given_up_after_the_budget() {
        let stopping = CancellationToken::new();
        stopping.cancel();
        let began = std::time::Instant::now();
        let never = std::future::pending::<()>();
        assert_eq!(serve_within(never, &stopping, BUDGET).await, None);
        assert!(began.elapsed() >= BUDGET);
    }

    #[tokio::test]
    async fn nothing_is_given_up_while_the_gateway_is_not_stopping() {
        let stopping = CancellationToken::new();
        let longer = tokio::time::sleep(BUDGET * 3);
        assert_eq!(serve_within(longer, &stopping, BUDGET).await, Some(()));
    }
}
