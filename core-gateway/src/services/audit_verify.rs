// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Verification of the audit hash chain.
//!
//! [`crate::services::audit_chain`] *produces* tamper-evident records. This
//! module is what makes them tamper-**evident** rather than merely
//! tamper-resistant: without something that checks, the property exists but
//! nobody can demonstrate it, which is the half that closes an audit.
//!
//! Verification lives here, in Rust, and not in the control plane. It has to
//! recompute [`crate::services::audit_chain::canonical_row_bytes`], and a
//! second implementation of that format in Python would eventually drift from
//! this one — at which point honest rows would start failing verification and
//! a real tamper would be indistinguishable from the drift. The control plane
//! *requests* verification the same way it requests a replay run.
//!
//! The control plane now also carries a *reference* implementation
//! (`app/services/audit_chain_canonical.py`) for evidence that has left the
//! database: exported rows, and third parties re-implementing the format
//! from the docs. The drift risk above is closed by construction rather than
//! by having one copy: both repos pin the same fixed rows to the same hashes
//! for every format, and the control plane parses this crate's field and
//! exclusion lists — a divergence fails CI in both, never an honest row.
//!
//! ## What each verdict claims
//!
//! Deliberately five outcomes, not a boolean, because "not verified" covers
//! four materially different situations an operator would act on differently:
//!
//! - [`ChainVerdict::Verified`] — every hash links **and** a valid signed
//!   checkpoint covers the range. The only verdict that asserts integrity.
//! - [`ChainVerdict::Unattested`] — hashes link, but nothing signed them. The
//!   rows are internally consistent and could still have been rewritten
//!   wholesale. This is what a deployment with no signing key gets.
//! - [`ChainVerdict::Gap`] — sequence numbers are missing and no retention
//!   or erasure policy accounts for them: rows were deleted, or the writer
//!   declared it could not write them (`unwritten_gaps`). Every missing
//!   number counts: before the first row read (from the sequence the scan
//!   starts at), between rows, and after the last row up to the chain's
//!   known extent (its latest checkpoint or declaration).
//! - [`ChainVerdict::Broken`] — a hash does not match. Something changed.
//! - [`ChainVerdict::Unchained`] — no chain columns at all (rows written
//!   before the chain existed). **Not** a failure, and explicitly not a pass.
//!
//! `Unchained` and `Unattested` exist so that absence of evidence is never
//! reported as evidence of integrity — the same discipline the assurance
//! report applies to its `not_covered` section.

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::services::audit_chain::{
    self, COVERED_SELECT, ChainRange, CoveredFields, SignedCheckpoint,
};
use brutor_verify::audit::{self, DeclaredRun, GapClass, PruneRecord, PruneSeal, SealStatus};

/// Rows examined per call unless the caller says otherwise. Bounded because
/// this walks `proxy_logs`, and an unbounded verify would be a table scan
/// dressed up as an API call.
pub const DEFAULT_SCAN_LIMIT: i64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainVerdict {
    /// Hashes link and a valid checkpoint covers them.
    Verified,
    /// Hashes link; nothing signed them.
    Unattested,
    /// Sequence numbers are missing, and every missing one was declared in
    /// `audit_chain_prunes` (retention or erasure), with the surviving rows
    /// still linking to the declared tail hashes. Not a statement that the
    /// records are intact — some are gone — but a statement that nothing
    /// went missing without a record of who removed it and why.
    Pruned,
    /// Sequence numbers are missing and at least one is not accounted for
    /// by a retention or erasure policy: either nobody declared it (rows
    /// were deleted by something other than a policy), or the writer
    /// declared that it could not write it (evidence that was never
    /// recorded).
    Gap,
    /// A hash does not match its contents or its predecessor.
    Broken,
    /// No chain columns. Predates the chain.
    Unchained,
    /// A checkpoint's signature verifies, but against a key this deployment
    /// never trusted. Ranked worst of all: an unsigned chain is a gap in
    /// evidence, whereas this is evidence that someone produced an
    /// attestation we did not authorise.
    Forged,
}

impl ChainVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unattested => "unattested",
            Self::Pruned => "pruned",
            Self::Gap => "gap",
            Self::Broken => "broken",
            Self::Unchained => "unchained",
            Self::Forged => "forged",
        }
    }

    /// Whether this verdict asserts the records are intact. Only one does.
    pub fn is_intact(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainReport {
    pub chain_id: String,
    pub verdict: ChainVerdict,
    pub rows_checked: i64,
    pub seq_start: Option<i64>,
    pub seq_end: Option<i64>,
    /// First sequence whose hash failed, when the verdict is `Broken`.
    pub first_bad_seq: Option<i64>,
    /// `(after, before)` pairs bracketing each missing run of sequences.
    pub gaps: Vec<(i64, i64)>,
    /// Missing sequences that a prune record accounts for.
    pub pruned_rows: i64,
    /// `(after, before)` pairs for runs containing at least one sequence no
    /// prune record declared. Empty when every gap is a declared prune.
    pub undeclared_gaps: Vec<(i64, i64)>,
    /// `(after, before)` pairs for runs the audit writer declared it could
    /// not write (the database refused the rows, kept on a dead list; or
    /// they were lost). Declared, so not a deletion; missing evidence all
    /// the same, so the verdict is `Gap`.
    pub unwritten_gaps: Vec<(i64, i64)>,
    /// Missing sequences the writer's declarations account for.
    pub unwritten_rows: i64,
    /// Rows, among those read, that record a call the gateway was handling
    /// when its process stopped (`error_type` `interrupted`): the call was
    /// admitted, its outcome is not known. Not a gap and not a verdict: the
    /// chain holds a row for the call.
    pub interrupted_rows: i64,
    pub checkpoints_checked: i64,
    pub checkpoints_valid: i64,
    /// Checkpoints whose signature verifies against a key this deployment does
    /// not trust. Counted separately because it is not a weaker form of valid
    /// — it is the signature of a forged attestation.
    pub checkpoints_untrusted: i64,
    /// Prune records over the gaps whose seal fails, whose key is not
    /// trusted or whose fields contradict themselves: their ids. Any makes
    /// the verdict `Forged`, and none of them declares anything.
    pub forged_prunes: Vec<String>,
    /// Prune records over the gaps that carry no seal (stored while no audit
    /// key was configured): they declare nothing, so their gaps are
    /// undeclared.
    pub unsealed_prunes: i64,
    /// How many of the scanned rows a valid signature
    /// actually covers, counted from `seq_start`. `Verified` requires this to
    /// span the whole scan; anything less reports `Unattested` and this number
    /// says how far the attestation reaches, so partial evidence is described
    /// as partial rather than rounded up.
    pub attested_rows: i64,
    /// True when the scan stopped at the limit rather than at the end of the
    /// chain — so a caller never reads a partial pass as a whole-chain pass.
    pub truncated: bool,
}

/// Verify one chain, starting at `from_seq`.
///
/// Reads at most `limit` rows. The report says whether it was truncated, and
/// callers must not treat a truncated `Verified` as a statement about the
/// whole chain — it is a statement about the range examined.
pub async fn verify_chain(
    pool: &PgPool,
    chain_id: &str,
    from_seq: i64,
    limit: i64,
) -> Result<ChainReport, sqlx::Error> {
    let limit = limit.clamp(1, DEFAULT_SCAN_LIMIT);

    let sql = format!(
        "SELECT {COVERED_SELECT}, chain_seq, prev_hash, row_hash, chain_version \
         FROM proxy_logs \
         WHERE chain_id = $1 AND chain_seq >= $2 \
         ORDER BY chain_seq \
         LIMIT $3"
    );

    // The text is built from constants only; every value is bound.
    let rows: Vec<ScannedRow> = sqlx::query_as::<_, ChainRow>(sqlx::AssertSqlSafe(&*sql))
        .bind(chain_id)
        .bind(from_seq)
        .bind(limit + 1) // one extra to detect truncation
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|r| {
            (
                r.fields,
                r.chain_seq,
                r.prev_hash,
                r.row_hash,
                r.chain_version,
            )
        })
        .collect();

    let truncated = rows.len() as i64 > limit;
    let rows = &rows[..rows.len().min(limit as usize)];

    let mut report = ChainReport {
        chain_id: chain_id.to_string(),
        verdict: ChainVerdict::Unchained,
        rows_checked: rows.len() as i64,
        seq_start: rows.first().map(|r| r.1),
        seq_end: rows.last().map(|r| r.1),
        first_bad_seq: None,
        gaps: Vec::new(),
        pruned_rows: 0,
        undeclared_gaps: Vec::new(),
        unwritten_gaps: Vec::new(),
        unwritten_rows: 0,
        interrupted_rows: 0,
        checkpoints_checked: 0,
        checkpoints_valid: 0,
        checkpoints_untrusted: 0,
        forged_prunes: Vec::new(),
        unsealed_prunes: 0,
        attested_rows: 0,
        truncated,
    };

    if rows.is_empty() {
        return Ok(report);
    }

    // --- walk the chain ---------------------------------------------------
    let mut prev_row_hash: Option<&str> = None;
    // The scan starts at `from_seq`: a first row after it means the rows
    // before it are missing, and that is a gap like any other. (A chain
    // starts at 0; a scan of a whole chain starts there.)
    let mut prev_seq: Option<i64> = Some(from_seq.max(0) - 1);
    // For each gap, the prev_hash the first survivor carries: a declared
    // prune must end in exactly that hash for the survivors to be trusted.
    let mut survivor_prev: Vec<Option<String>> = Vec::new();

    for (fields, seq, prev_hash, row_hash, chain_version) in rows {
        // Gaps first: a missing row is a different fact from a bad hash, and
        // reporting it as a hash failure would send an operator hunting for a
        // tamper that did not happen.
        let mut follows_a_gap = false;
        if let Some(p) = prev_seq
            && *seq != p + 1
        {
            report.gaps.push((p, *seq));
            survivor_prev.push(prev_hash.clone());
            follows_a_gap = true;
        }
        prev_seq = Some(*seq);

        let (Some(stored_prev), Some(stored_hash)) = (prev_hash.as_deref(), row_hash.as_deref())
        else {
            // A row inside a chain with no hash is not "unchained" — the chain
            // claims to cover it. Treat it as broken.
            report.verdict = ChainVerdict::Broken;
            report.first_bad_seq.get_or_insert(*seq);
            continue;
        };

        // The row's own contents must produce its stored hash under the
        // row format, which `chain_version` must name. See
        // `audit_chain::row_matches`.
        let contents_match =
            audit_chain::row_matches(fields, chain_version.as_deref(), stored_prev, stored_hash);
        if !contents_match {
            report.verdict = ChainVerdict::Broken;
            report.first_bad_seq.get_or_insert(*seq);
            continue;
        }
        // ...and its stored predecessor must be the row before it. Checked
        // separately: matching contents with a rewritten prev_hash would mean
        // rows were re-linked rather than edited.
        //
        // Skipped immediately after a gap. This row's predecessor was deleted,
        // so its prev_hash necessarily fails to match the row we *did* read —
        // and that failure is explained by the gap we already recorded, not
        // independent evidence of an edit. Reporting it as `Broken` would bury
        // the fact an operator actually needs ("rows were deleted") under one
        // that is merely its consequence.
        if let Some(expected) = prev_row_hash
            && !follows_a_gap
            && stored_prev != expected
        {
            report.verdict = ChainVerdict::Broken;
            report.first_bad_seq.get_or_insert(*seq);
        }
        prev_row_hash = Some(stored_hash);
    }

    // Calls recorded as interrupted, among the rows read.
    if let (Some(a), Some(b)) = (report.seq_start, report.seq_end) {
        report.interrupted_rows = sqlx::query_scalar(
            "SELECT count(*) FROM proxy_logs \
             WHERE chain_id = $1 AND chain_seq BETWEEN $2 AND $3 AND error_type = $4",
        )
        .bind(chain_id)
        .bind(a)
        .bind(b)
        .bind(crate::services::background_writer::INTERRUPTED)
        .fetch_one(pool)
        .await?;
    }

    // --- checkpoints ------------------------------------------------------
    let checkpoints = load_checkpoints(
        pool,
        chain_id,
        report.seq_start.unwrap_or(0),
        report.seq_end.unwrap_or(0),
    )
    .await?;
    report.checkpoints_checked = checkpoints.len() as i64;
    // Ranges of the checkpoints that verified, for the coverage test below.
    let mut attested: Vec<(i64, i64)> = Vec::new();
    for cp in &checkpoints {
        match audit_chain::verify_checkpoint_trust(cp) {
            audit_chain::CheckpointTrust::Trusted => {}
            audit_chain::CheckpointTrust::UntrustedKey => {
                report.checkpoints_untrusted += 1;
                continue;
            }
            audit_chain::CheckpointTrust::BadSignature => continue,
        }
        // A valid signature over a head hash we did not observe attests to
        // some other set of rows, so it says nothing about these.
        let observed = rows
            .iter()
            .find(|(_, seq, _, _, _)| *seq == cp.range.seq_end)
            .and_then(|(_, _, _, h, _)| h.as_deref());
        if observed == Some(cp.range.head_hash.as_str()) {
            report.checkpoints_valid += 1;
            // Remember WHICH rows this checkpoint attests
            // to, not merely that one verified.
            attested.push((cp.range.seq_start, cp.range.seq_end));
        }
    }

    // `Verified` requires the signatures to cover the rows
    // we actually read.
    //
    // The ladder below used to promote on `checkpoints_valid > 0`: a single
    // valid checkpoint anywhere in the range marked the whole scan verified.
    // A ten-thousand-row scan whose only signed checkpoint attests to the
    // first five hundred reported `Verified` for all of them — which is the
    // one thing this module says it never does, because the verdict is what
    // an auditor reads as "these rows are attested". Unattested rows are now
    // counted, and a partially covered scan reports `Unattested` rather than
    // borrowing another range's signature.
    attested.sort_unstable();
    let mut covered_to: Option<i64> = None;
    let mut fully_covered = true;
    if let (Some(start), Some(end)) = (report.seq_start, report.seq_end) {
        let mut cursor = start;
        for (a, b) in &attested {
            if *a > cursor {
                fully_covered = false;
                break;
            }
            if *b >= cursor {
                cursor = *b + 1;
            }
        }
        if cursor <= end {
            fully_covered = false;
        }
        covered_to = Some(cursor.min(end + 1));
    }
    report.attested_rows = match (report.seq_start, covered_to) {
        (Some(start), Some(c)) => (c - start).max(0),
        _ => 0,
    };

    // --- verdict (worst-of) -----------------------------------------------
    // Broken already latched above and outranks everything: a chain with both
    // a bad hash and a gap is broken, not merely gappy.
    // A checkpoint signed by a key we never trusted outranks everything,
    // including a hash break: broken hashes can be corruption, but an
    // unauthorised signature is deliberate.
    // Rows missing after the last one read: the chain's known extent is
    // the furthest sequence a checkpoint or a declaration names. Only for a
    // scan that read to the end (a truncated one stopped short on purpose).
    let last_read = report.seq_end.unwrap_or(from_seq - 1);
    let mut trailing: Option<(i64, i64)> = None;
    if !truncated
        && let Some(extent) = chain_extent(pool, chain_id).await?
        && extent > last_read
    {
        trailing = Some((last_read, extent + 1));
        report.gaps.push((last_read, extent + 1));
    }

    // Reconcile gaps against declarations: a retention or erasure prune
    // accounts for a gap (`pruned`); the writer's own declaration says the
    // rows were never written (`unwritten`, still a gap); anything else is
    // undeclared.
    if !report.gaps.is_empty() {
        let lo = report.gaps.iter().map(|(a, _)| *a + 1).min().unwrap_or(0);
        let hi = report.gaps.iter().map(|(_, b)| *b - 1).max().unwrap_or(0);
        let mut declared: Vec<DeclaredRun> = Vec::new();
        for (record, seal) in load_prunes(pool, chain_id, lo, hi).await? {
            match audit::verify_prune(&record, seal.as_ref(), &|k| audit_chain::is_trusted_key(k)) {
                SealStatus::Trusted => declared.extend(audit::declared_runs(&record)),
                SealStatus::Unsealed => report.unsealed_prunes += 1,
                _ => report.forged_prunes.push(record.id),
            }
        }
        for (i, (after, before)) in report.gaps.iter().enumerate() {
            let is_trailing = trailing == Some((*after, *before));
            // The survivor after a hole must link to the declared tail. A
            // hole at the end of the chain has no survivor to check.
            let gap = audit::ChainGap {
                after: *after,
                before: *before,
                survivor_prev: if is_trailing {
                    None
                } else {
                    survivor_prev.get(i).cloned().flatten()
                },
                trailing: is_trailing,
            };
            let missing = before - after - 1;
            match audit::classify_gap(&gap, &declared) {
                GapClass::Pruned => report.pruned_rows += missing,
                GapClass::Unwritten => {
                    report.unwritten_gaps.push((*after, *before));
                    report.unwritten_rows += missing;
                }
                GapClass::Undeclared => report.undeclared_gaps.push((*after, *before)),
            }
        }
    }

    if report.checkpoints_untrusted > 0 || !report.forged_prunes.is_empty() {
        report.verdict = ChainVerdict::Forged;
    } else if report.verdict != ChainVerdict::Broken {
        report.verdict = if !report.undeclared_gaps.is_empty() || !report.unwritten_gaps.is_empty()
        {
            ChainVerdict::Gap
        } else if !report.gaps.is_empty() {
            ChainVerdict::Pruned
        } else if report.checkpoints_valid > 0 && fully_covered {
            ChainVerdict::Verified
        } else {
            // Valid signatures that do not span the scan are reported as
            // `Unattested` with `attested_rows` saying how far they reach:
            // partial evidence, described as partial.
            ChainVerdict::Unattested
        };
    }

    Ok(report)
}

/// The most chains one page of `GET /v1/audit/chains` holds.
pub const CHAIN_PAGE_MAX: i64 = 1000;
/// The page size when the caller names none.
pub const CHAIN_PAGE_DEFAULT: i64 = 100;

/// One page of the chains present in `proxy_logs`, with the count of all.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChainPage {
    pub chains: Vec<String>,
    /// Every chain present, not only this page's.
    pub total: i64,
}

/// The chains present in `proxy_logs`, most recent first, `limit` of them
/// from `offset`. The caller has checked both against their range
/// (`1..=CHAIN_PAGE_MAX`, `>= 0`); nothing here narrows them.
pub async fn list_chains(pool: &PgPool, limit: i64, offset: i64) -> Result<ChainPage, sqlx::Error> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT chain_id FROM proxy_logs \
         WHERE chain_id IS NOT NULL ORDER BY chain_id DESC LIMIT $1 OFFSET $2",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let (total,): (i64,) = sqlx::query_as(
        "SELECT COUNT(DISTINCT chain_id) FROM proxy_logs WHERE chain_id IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    Ok(ChainPage {
        chains: rows.into_iter().map(|(c,)| c).collect(),
        total,
    })
}

/// The actor the audit writer declares its unwritten rows as.
pub const WRITER_ACTOR: &str = audit::WRITER_ACTOR;

/// The furthest sequence of a chain that a checkpoint or a declaration
/// names: rows up to it existed. `None` when nothing names one.
async fn chain_extent(pool: &PgPool, chain_id: &str) -> Result<Option<i64>, sqlx::Error> {
    let (extent,): (Option<i64>,) = sqlx::query_as(
        "SELECT GREATEST(             (SELECT max(seq_end) FROM audit_chain_checkpoints WHERE chain_id = $1),             (SELECT max(seq_max) FROM audit_chain_prunes WHERE chain_id = $1))",
    )
    .bind(chain_id)
    .fetch_one(pool)
    .await?;
    Ok(extent)
}

/// Prune records overlapping `[seq_start, seq_end]`, each with its seal.
pub async fn load_prunes(
    pool: &PgPool,
    chain_id: &str,
    seq_start: i64,
    seq_end: i64,
) -> Result<Vec<(PruneRecord, Option<PruneSeal>)>, sqlx::Error> {
    type Row = (
        String,
        String,
        Option<String>,
        i64,
        i64,
        i32,
        serde_json::Value,
        String,
        Option<String>,
        brutor_time::UtcDateTime,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, chain_id, tenant_id, seq_min, seq_max, row_count, runs, reason, actor, \
                pruned_at, signature, public_key \
         FROM audit_chain_prunes \
         WHERE chain_id = $1 AND seq_max >= $2 AND seq_min <= $3 \
         ORDER BY seq_min, id",
    )
    .bind(chain_id)
    .bind(seq_start)
    .bind(seq_end)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                chain_id,
                tenant_id,
                seq_min,
                seq_max,
                row_count,
                runs,
                reason,
                actor,
                at,
                sig,
                pk,
            )| {
                // Runs that do not parse are kept as no runs: the record is
                // then malformed, and a sealed malformed record is forged.
                let runs = serde_json::from_value(runs).unwrap_or_default();
                let record = PruneRecord {
                    id,
                    chain_id,
                    tenant_id,
                    seq_min,
                    seq_max,
                    row_count: i64::from(row_count),
                    runs,
                    reason,
                    actor: actor.unwrap_or_default(),
                    pruned_at: audit_chain::seal_time(at),
                };
                let seal = match (sig, pk) {
                    (Some(signature), Some(public_key)) => Some(PruneSeal {
                        signature,
                        public_key,
                    }),
                    _ => None,
                };
                (record, seal)
            },
        )
        .collect())
}

/// Whether every row a prune record declares still exists on its chain
/// (and, for a tenant prune, is the tenant's), with each run's tail hash
/// the stored `row_hash` of its last row. `None` when they all do; else
/// what does not match. The gateway seals only a record this accepts.
pub async fn declared_rows_exist(
    pool: &PgPool,
    record: &PruneRecord,
) -> Result<Option<String>, sqlx::Error> {
    let froms: Vec<i64> = record.runs.iter().map(|r| r.from).collect();
    let tos: Vec<i64> = record.runs.iter().map(|r| r.to).collect();
    let rows: Vec<(i64, i64, i64, i64, Option<String>)> = sqlx::query_as(
        "SELECT r.f, r.t, COUNT(p.chain_seq), \
                COUNT(p.chain_seq) FILTER (WHERE $4::text IS NULL OR p.tenant_id = $4), \
                (SELECT row_hash FROM proxy_logs WHERE chain_id = $1 AND chain_seq = r.t) \
         FROM unnest($2::bigint[], $3::bigint[]) AS r(f, t) \
         LEFT JOIN proxy_logs p ON p.chain_id = $1 AND p.chain_seq BETWEEN r.f AND r.t \
         GROUP BY r.f, r.t ORDER BY r.f",
    )
    .bind(&record.chain_id)
    .bind(&froms)
    .bind(&tos)
    .bind(&record.tenant_id)
    .fetch_all(pool)
    .await?;
    for (run, (from, to, present, owned, tail)) in record.runs.iter().zip(rows) {
        let want = to - from + 1;
        if present != want {
            return Ok(Some(format!(
                "{from}..{to}: {present} of {want} rows exist"
            )));
        }
        if owned != want {
            return Ok(Some(format!("{from}..{to}: rows of another tenant")));
        }
        if tail.as_deref() != Some(run.tail_hash.as_str()) {
            return Ok(Some(format!(
                "{from}..{to}: the tail hash is not the row hash of {to}"
            )));
        }
    }
    Ok(None)
}

/// One chain as the offline verifier reads it
/// ([`brutor_verify::audit::verify_audit_chain`]): the rows' sequences and
/// hashes from `from_seq` (at most `limit`), the checkpoints and prune
/// records over them, and the chain's known end. No row contents.
pub async fn export_chain(
    pool: &PgPool,
    chain_id: &str,
    from_seq: i64,
    limit: i64,
) -> Result<serde_json::Value, sqlx::Error> {
    let limit = limit.clamp(1, DEFAULT_SCAN_LIMIT);
    let rows: Vec<(i64, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT chain_seq, prev_hash, row_hash FROM proxy_logs \
         WHERE chain_id = $1 AND chain_seq >= $2 ORDER BY chain_seq LIMIT $3",
    )
    .bind(chain_id)
    .bind(from_seq)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let (lo, hi) = (
        rows.first().map(|r| r.0).unwrap_or(from_seq),
        rows.last().map(|r| r.0).unwrap_or(from_seq),
    );
    let extent = chain_extent(pool, chain_id).await?;
    let end = if rows.len() as i64 >= limit {
        hi
    } else {
        extent.unwrap_or(hi).max(hi)
    };
    let checkpoints = load_checkpoints(pool, chain_id, lo, end).await?;
    let prunes = load_prunes(pool, chain_id, lo, end).await?;
    Ok(serde_json::json!({
        "chain_id": chain_id,
        "rows": rows.iter().map(|(seq, prev, hash)| serde_json::json!({
            "seq": seq,
            "prev_hash": prev.clone().unwrap_or_default(),
            "row_hash": hash.clone().unwrap_or_default(),
        })).collect::<Vec<_>>(),
        "checkpoints": checkpoints.iter().map(|c| serde_json::json!({
            "seq_start": c.range.seq_start,
            "seq_end": c.range.seq_end,
            "head_hash": c.range.head_hash,
            "signature": c.signature,
            "public_key": c.public_key,
        })).collect::<Vec<_>>(),
        "prunes": prunes.iter().map(|(record, seal)| {
            let mut v = serde_json::to_value(record).unwrap_or_default();
            if let Some(seal) = seal {
                v["signature"] = seal.signature.clone().into();
                v["public_key"] = seal.public_key.clone().into();
            }
            v
        }).collect::<Vec<_>>(),
        "extent": if (rows.len() as i64) < limit { extent } else { None },
    }))
}

async fn load_checkpoints(
    pool: &PgPool,
    chain_id: &str,
    seq_start: i64,
    seq_end: i64,
) -> Result<Vec<SignedCheckpoint>, sqlx::Error> {
    let rows: Vec<(String, i64, i64, String, String, String)> = sqlx::query_as(
        "SELECT chain_id, seq_start, seq_end, head_hash, signature, public_key \
         FROM audit_chain_checkpoints \
         WHERE chain_id = $1 AND seq_end >= $2 AND seq_end <= $3 \
         ORDER BY seq_end",
    )
    .bind(chain_id)
    .bind(seq_start)
    .bind(seq_end)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(chain_id, seq_start, seq_end, head_hash, signature, public_key)| SignedCheckpoint {
                range: ChainRange {
                    chain_id,
                    seq_start,
                    seq_end,
                    head_hash,
                },
                signature,
                public_key,
            },
        )
        .collect())
}

/// `(fields, chain_seq, prev_hash, row_hash, chain_version)`.
type ScannedRow = (
    CoveredFields,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Row shape for the verification scan.
#[derive(sqlx::FromRow)]
struct ChainRow {
    #[sqlx(flatten)]
    fields: CoveredFields,
    chain_seq: i64,
    prev_hash: Option<String>,
    row_hash: Option<String>,
    /// The format the row says it was sealed under.
    chain_version: Option<String>,
}
