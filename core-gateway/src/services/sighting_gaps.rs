// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The windows of audit rows whose sightings were not recorded, written
//! durably so that losing a sighting never loses a finding.
//!
//! The sightings writer is a detection aid behind a bounded hand-off, and the
//! audit writer must never wait on it. Under a burst (exactly when a copied
//! key would be used) the hand-off can be full, and the writer's pending set
//! can reach its bound while the database refuses its flushes. Whatever is
//! dropped is noted here per tenant and reason (`channel_full`,
//! `pending_full`) as a window of row times with a count, and written to
//! `sighting_gaps` at once: by the audit writer right after the rows landed,
//! by the sightings writer on its next tick. The control plane's identity
//! detector rescans the audit log for every gap before it decides.
//!
//! A gap row is widened while it is open, for at most [`GAP_SPAN`]; after that
//! the next loss opens a new row, so each row settles and is rescanned while
//! a burst goes on. A gap that cannot be written stays here, dirty, and is
//! retried with the next write: one entry per tenant and reason, so memory is
//! bounded by the tenants, never by the losses.
//!
//! A sighting still waiting in the writer when the process dies is covered by
//! the writer's marker (`writer`, no tenant): see `network_sightings`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use brutor_time::UtcDateTime;
use sqlx::PgPool;

/// How long one gap row may be widened before the next loss opens another.
pub const GAP_SPAN: Duration = Duration::from_secs(60);

/// Why sightings were lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The hand-off from the audit writer to the sightings writer was full.
    ChannelFull,
    /// The sightings writer's pending set was full (its flushes failing).
    PendingFull,
}

impl Reason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::ChannelFull => "channel_full",
            Reason::PendingFull => "pending_full",
        }
    }
}

#[derive(Debug, Clone)]
struct Gap {
    id: String,
    from: UtcDateTime,
    to: UtcDateTime,
    dropped: i64,
    opened: Instant,
    /// Changed since it was last written.
    dirty: bool,
}

/// One gap as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapRow {
    pub id: String,
    pub tenant_id: String,
    pub reason: Reason,
    pub from: UtcDateTime,
    pub to: UtcDateTime,
    pub dropped: i64,
}

/// The open gaps of a process, per tenant and reason.
#[derive(Debug, Default)]
pub struct GapBook {
    gaps: Mutex<HashMap<(String, Reason), Gap>>,
}

fn new_id() -> String {
    format!("gap-{}", ulid::Ulid::new())
}

impl GapBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Note `n` sightings of `tenant_id` lost for `reason`, of rows between
    /// `from` and `to`.
    pub fn note(
        &self,
        tenant_id: &str,
        reason: Reason,
        from: UtcDateTime,
        to: UtcDateTime,
        n: i64,
    ) {
        let mut gaps = self.gaps.lock().unwrap_or_else(|p| p.into_inner());
        let key = (tenant_id.to_string(), reason);
        // A written gap past its span is closed: the next loss opens a new
        // row. One still unwritten is widened instead, so nothing noted is
        // ever let go before it is durable.
        if gaps
            .get(&key)
            .is_some_and(|g| !g.dirty && g.opened.elapsed() >= GAP_SPAN)
        {
            gaps.remove(&key);
        }
        let gap = gaps.entry(key).or_insert_with(|| Gap {
            id: new_id(),
            from,
            to,
            dropped: 0,
            opened: Instant::now(),
            dirty: true,
        });
        gap.from = gap.from.min(from);
        gap.to = gap.to.max(to);
        gap.dropped += n;
        gap.dirty = true;
    }

    /// Whether a noted loss is not yet written.
    pub fn has_unwritten(&self) -> bool {
        self.gaps
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .any(|g| g.dirty)
    }

    /// The gaps not yet written.
    pub fn unwritten(&self) -> Vec<GapRow> {
        self.gaps
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, g)| g.dirty)
            .map(|((tenant_id, reason), g)| GapRow {
                id: g.id.clone(),
                tenant_id: tenant_id.clone(),
                reason: *reason,
                from: g.from,
                to: g.to,
                dropped: g.dropped,
            })
            .collect()
    }

    /// Write every unwritten gap. On failure they stay unwritten and the
    /// error is returned; the next write retries them. Returns the rows written.
    pub async fn write(&self, db: &PgPool) -> Result<usize, sqlx::Error> {
        let rows = self.unwritten();
        if rows.is_empty() {
            return Ok(0);
        }
        upsert(db, &rows).await?;
        let mut gaps = self.gaps.lock().unwrap_or_else(|p| p.into_inner());
        for row in &rows {
            if let Some(g) = gaps.get_mut(&(row.tenant_id.clone(), row.reason))
                && g.id == row.id
                && g.from == row.from
                && g.to == row.to
                && g.dropped == row.dropped
            {
                // Unchanged since the snapshot: durable as it stands.
                g.dirty = false;
            }
        }
        Ok(rows.len())
    }

    /// Write, logging a failure (the gaps stay noted for the next write).
    pub async fn write_logged(&self, db: &PgPool) {
        if let Err(e) = self.write(db).await {
            tracing::error!(error = %e, "sighting gaps could not be written; will retry");
        }
    }
}

/// Insert or widen gap rows. `dropped` is the process's running total for
/// the row, so writing it again is harmless. A gap of a tenant that no longer
/// exists is skipped and does not hold back the others.
async fn upsert(db: &PgPool, rows: &[GapRow]) -> Result<(), sqlx::Error> {
    let (mut ids, mut tenants, mut reasons) = (vec![], vec![], vec![]);
    let (mut from, mut to, mut dropped) = (vec![], vec![], vec![]);
    for row in rows {
        ids.push(row.id.as_str());
        tenants.push(row.tenant_id.as_str());
        reasons.push(row.reason.as_str());
        from.push(row.from);
        to.push(row.to);
        dropped.push(row.dropped);
    }
    sqlx::query(
        "INSERT INTO sighting_gaps AS g (id, tenant_id, reason, window_from, window_to, dropped) \
         SELECT v.id, v.t, v.r, v.f, v.l, v.d \
           FROM UNNEST($1::text[], $2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[], \
                       $6::bigint[]) AS v(id, t, r, f, l, d) \
          WHERE EXISTS (SELECT 1 FROM tenants WHERE id = v.t) \
         ON CONFLICT (id) DO UPDATE SET \
           window_from = LEAST(g.window_from, EXCLUDED.window_from), \
           window_to = GREATEST(g.window_to, EXCLUDED.window_to), \
           dropped = GREATEST(g.dropped, EXCLUDED.dropped), \
           updated_at = now()",
    )
    .bind(&ids)
    .bind(&tenants)
    .bind(&reasons)
    .bind(&from)
    .bind(&to)
    .bind(&dropped)
    .execute(db)
    .await
    .map(|_| ())
}

/// A sightings writer's marker: the window of row times it holds unwritten
/// (or the time of its last renewal when it holds nothing), renewed every
/// short tick. A marker the detector finds no longer renewed belongs to a
/// writer that died with sightings unwritten.
pub async fn renew_marker(
    db: &PgPool,
    id: &str,
    from: UtcDateTime,
    to: UtcDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sighting_gaps (id, tenant_id, reason, window_from, window_to, dropped) \
         VALUES ($1, NULL, 'writer', $2, $3, 0) \
         ON CONFLICT (id) DO UPDATE SET window_from = EXCLUDED.window_from, \
           window_to = EXCLUDED.window_to, updated_at = now(), rescanned_at = NULL",
    )
    .bind(id)
    .bind(from)
    .bind(to.max(from))
    .execute(db)
    .await
    .map(|_| ())
}

/// Remove a writer's marker: it stopped with nothing unwritten.
pub async fn remove_marker(db: &PgPool, id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sighting_gaps WHERE id = $1 AND reason = 'writer'")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// A new marker id for a sightings writer.
pub fn marker_id() -> String {
    format!("writer-{}", ulid::Ulid::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64) -> UtcDateTime {
        UtcDateTime::from_unix(1_800_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn losses_of_one_tenant_and_reason_widen_one_gap() {
        let book = GapBook::new();
        book.note("a", Reason::ChannelFull, t(5), t(9), 3);
        book.note("a", Reason::ChannelFull, t(2), t(4), 2);
        book.note("a", Reason::PendingFull, t(7), t(7), 1);
        book.note("b", Reason::ChannelFull, t(1), t(1), 1);
        let mut rows = book.unwritten();
        rows.sort_by(|x, y| {
            (&x.tenant_id, x.reason.as_str()).cmp(&(&y.tenant_id, y.reason.as_str()))
        });
        assert_eq!(rows.len(), 3);
        let a = &rows[0];
        assert_eq!(
            (a.reason, a.from, a.to, a.dropped),
            (Reason::ChannelFull, t(2), t(9), 5)
        );
        assert_eq!(rows[1].reason, Reason::PendingFull);
        assert_eq!(rows[2].tenant_id, "b");
    }

    #[test]
    fn an_unwritten_gap_is_never_let_go() {
        let book = GapBook::new();
        book.note("a", Reason::ChannelFull, t(1), t(1), 1);
        let id = book.unwritten()[0].id.clone();
        // Past its span but never written: widened, same row.
        book.gaps
            .lock()
            .unwrap()
            .values_mut()
            .for_each(|g| g.opened = Instant::now() - GAP_SPAN * 2);
        book.note("a", Reason::ChannelFull, t(100), t(100), 1);
        let rows = book.unwritten();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].id.clone(), rows[0].dropped, rows[0].to),
            (id, 2, t(100))
        );
    }

    #[test]
    fn a_written_gap_past_its_span_closes_and_the_next_loss_opens_another() {
        let book = GapBook::new();
        book.note("a", Reason::ChannelFull, t(1), t(1), 1);
        let first = book.unwritten()[0].id.clone();
        book.gaps.lock().unwrap().values_mut().for_each(|g| {
            g.dirty = false;
            g.opened = Instant::now() - GAP_SPAN * 2;
        });
        assert!(!book.has_unwritten());
        book.note("a", Reason::ChannelFull, t(200), t(200), 1);
        let rows = book.unwritten();
        assert_eq!(rows.len(), 1);
        assert_ne!(rows[0].id, first);
        assert_eq!((rows[0].from, rows[0].dropped), (t(200), 1));
    }

    #[test]
    fn a_written_gap_within_its_span_is_widened_again() {
        let book = GapBook::new();
        book.note("a", Reason::ChannelFull, t(1), t(1), 1);
        let id = book.unwritten()[0].id.clone();
        book.gaps
            .lock()
            .unwrap()
            .values_mut()
            .for_each(|g| g.dirty = false);
        book.note("a", Reason::ChannelFull, t(3), t(3), 1);
        let rows = book.unwritten();
        assert_eq!((rows[0].id.clone(), rows[0].dropped), (id, 2));
    }
}
