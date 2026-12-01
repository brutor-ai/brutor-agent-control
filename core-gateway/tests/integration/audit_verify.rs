// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Chain verification against a real Postgres.
//!
//! The unit tests prove the hashing rules over fixtures. What only a database
//! can prove is that the verifier detects real tampering *as an auditor would
//! encounter it*: rows already written, then altered by someone with SQL
//! access and no knowledge of the chain.
//!
//! Each case therefore writes a genuine chain through the writer, then mutates
//! Postgres directly — not the in-memory structs.

use brutor_time::UtcDateTime;
use std::time::Duration;

use sqlx::PgPool;
use ulid::Ulid;

use brutor_gateway_core::services::audit_verify::{ChainVerdict, verify_chain};
use brutor_gateway_core::services::background_writer::BackgroundWriter;
use brutor_gateway_core::services::proxy_logger;

use super::background_writer_chain::test_auth;
use super::common;

/// Write `n` rows through the writer and return the chain id they landed on.
async fn seed_chain(pool: &PgPool, tenant: &str, n: usize) -> String {
    let writer = BackgroundWriter::new();
    for _ in 0..n {
        let auth = test_auth(tenant);
        let log = proxy_logger::build_proxy_log(
            "llm",
            &auth,
            "POST",
            "/v1/chat/completions",
            None,
            None,
            200,
            3.0,
            true,
            None,
            &format!("corr-{}", Ulid::new()),
        );
        writer.write_proxy_log(pool.clone(), log);
    }

    for _ in 0..40 {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT chain_id, COUNT(*) FROM proxy_logs \
             WHERE tenant_id = $1 AND chain_id IS NOT NULL \
             GROUP BY chain_id LIMIT 1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .expect("query");
        if let Some((chain, count)) = row
            && count as usize >= n
        {
            return chain;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("chain never reached {n} rows");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_untouched_chain_verifies(pool: PgPool) {
    let t = "t-av-clean";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");

    assert_eq!(r.rows_checked, 4);
    assert!(r.gaps.is_empty());
    assert_eq!(r.first_bad_seq, None);
    // No signing key is configured in tests, so the honest verdict is
    // "hashes link, nothing signed them" — NOT "verified".
    assert_eq!(
        r.verdict,
        ChainVerdict::Unattested,
        "an unsigned chain must not claim to be verified",
    );
    assert!(!r.verdict.is_intact());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn editing_a_row_is_detected(pool: PgPool) {
    // The whole point. Someone with SQL access flips a denied call to
    // successful, which is exactly the edit an audit would care about.
    let t = "t-av-tamper";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;

    let victim: (i64,) = sqlx::query_as(
        "SELECT chain_seq FROM proxy_logs WHERE chain_id = $1 ORDER BY chain_seq OFFSET 1 LIMIT 1",
    )
    .bind(&chain)
    .fetch_one(&pool)
    .await
    .expect("pick a victim row");

    sqlx::query("UPDATE proxy_logs SET success = false WHERE chain_id = $1 AND chain_seq = $2")
        .bind(&chain)
        .bind(victim.0)
        .execute(&pool)
        .await
        .expect("tamper");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");

    assert_eq!(r.verdict, ChainVerdict::Broken);
    assert_eq!(
        r.first_bad_seq,
        Some(victim.0),
        "the report must name the row that changed, not just that something did",
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_governance_decision_cannot_be_quietly_rewritten(pool: PgPool) {
    // The edit with the strongest motive: turning a deny into an allow.
    let t = "t-av-decision";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 3).await;

    sqlx::query(
        "UPDATE proxy_logs SET agent_authz_decision = 'allow', autonomy_level = 'autonomous' \
         WHERE chain_id = $1 AND chain_seq = (SELECT MIN(chain_seq) FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("tamper");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn deleting_a_row_is_reported_as_a_gap_not_a_tamper(pool: PgPool) {
    // A deletion and an edit are different facts and lead an operator to
    // different places, so they must not collapse into one verdict.
    let t = "t-av-gap";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;

    sqlx::query(
        "DELETE FROM proxy_logs WHERE chain_id = $1 AND chain_seq = \
         (SELECT MIN(chain_seq) + 1 FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("delete");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");

    assert_eq!(r.verdict, ChainVerdict::Gap);
    assert_eq!(r.gaps.len(), 1, "one missing row is one gap: {:?}", r.gaps);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tamper_outranks_a_gap(pool: PgPool) {
    // Worst-of, like every other aggregate in the platform. A chain that is
    // both edited and missing rows must not report as merely gappy.
    let t = "t-av-both";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 5).await;

    sqlx::query(
        "DELETE FROM proxy_logs WHERE chain_id = $1 AND chain_seq = \
         (SELECT MIN(chain_seq) + 1 FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("delete");
    sqlx::query(
        "UPDATE proxy_logs SET success = false WHERE chain_id = $1 AND chain_seq = \
         (SELECT MAX(chain_seq) FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("tamper");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn relinking_a_row_is_detected_even_with_untouched_contents(pool: PgPool) {
    // Contents unchanged, prev_hash rewritten — an attempt to splice rows into
    // a different order. Checking contents alone would miss it.
    let t = "t-av-relink";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 3).await;

    sqlx::query(
        "UPDATE proxy_logs SET prev_hash = $2 WHERE chain_id = $1 AND chain_seq = \
         (SELECT MAX(chain_seq) FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .bind("f".repeat(64))
    .execute(&pool)
    .await
    .expect("relink");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_chain_with_no_rows_is_unchained_not_verified(pool: PgPool) {
    // Absence of evidence must never read as evidence of integrity.
    common::seed_tenant(&pool, "t-av-empty").await;

    let r = verify_chain(&pool, "no-such-chain", 0, 100)
        .await
        .expect("verify");

    assert_eq!(r.verdict, ChainVerdict::Unchained);
    assert_eq!(r.rows_checked, 0);
    assert!(!r.verdict.is_intact());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_truncated_scan_says_so(pool: PgPool) {
    // A caller must not read a partial pass as a whole-chain pass.
    let t = "t-av-trunc";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 5).await;

    let r = verify_chain(&pool, &chain, 0, 2).await.expect("verify");
    assert_eq!(r.rows_checked, 2);
    assert!(r.truncated, "a limited scan must report truncation");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_checkpoint_signed_by_an_untrusted_key_is_reported_as_forged(pool: PgPool) {
    // The full attack, end to end: someone with SQL access rewrites a row,
    // recomputes the chain so every hash links, generates their own keypair,
    // and writes a checkpoint attesting to the result. Without a trust anchor
    // this verifies perfectly. With one, the key gives it away.
    //
    // Ranked above `broken` on purpose: a hash mismatch can be corruption,
    // but an attestation signed by a key we never issued is deliberate.
    let t = "t-av-forged";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 3).await;

    let head: (i64, String) = sqlx::query_as(
        "SELECT chain_seq, row_hash FROM proxy_logs \
         WHERE chain_id = $1 ORDER BY chain_seq DESC LIMIT 1",
    )
    .bind(&chain)
    .fetch_one(&pool)
    .await
    .expect("head row");

    // A key this deployment has never heard of, with a genuine signature over
    // the real head hash — so nothing about the maths is wrong.
    let attacker = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    let range = brutor_gateway_core::services::audit_chain::ChainRange {
        chain_id: chain.clone(),
        seq_start: 0,
        seq_end: head.0,
        head_hash: head.1.clone(),
    };
    let bytes = brutor_gateway_core::services::audit_chain::canonical_checkpoint_bytes(&range);
    let sig = ed25519_dalek::Signer::sign(&attacker, &bytes);

    sqlx::query(
        "INSERT INTO audit_chain_checkpoints \
         (id, chain_id, seq_start, seq_end, head_hash, signature, public_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(format!("ckpt-forged-{}", Ulid::new()))
    .bind(&chain)
    .bind(0i64)
    .bind(head.0)
    .bind(&head.1)
    .bind(hex::encode(sig.to_bytes()))
    .bind(hex::encode(attacker.verifying_key().to_bytes()))
    .execute(&pool)
    .await
    .expect("insert forged checkpoint");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");

    assert_eq!(
        r.verdict,
        ChainVerdict::Forged,
        "a valid signature from an untrusted key must outrank every other verdict",
    );
    assert!(
        r.checkpoints_untrusted >= 1,
        "the forged checkpoint must be counted, not silently ignored",
    );
    assert_eq!(
        r.checkpoints_valid, 0,
        "an untrusted checkpoint is not a weaker form of valid",
    );
}

// ---------------------------------------------------------------------------
// Declared prunes
// ---------------------------------------------------------------------------

/// The audit key the prune tests seal with: installed as the process signer,
/// so it is trusted like a deployment's own key.
pub(crate) fn audit_key() {
    use brutor_gateway_core::services::audit_chain::{AuditSigner, install_signer};
    let _ = install_signer(AuditSigner::Local(Box::new(
        ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]),
    )));
}

/// How a test declares a deletion.
#[derive(Clone, Copy, PartialEq)]
enum Declare {
    No,
    /// Sealed by the gateway, as the control plane's prunes are.
    Sealed,
    /// Stored without a seal.
    Unsealed,
    /// Sealed by a key the deployment never trusted.
    RogueKey,
}

/// Delete `seq` and declare it as `declare` says. Returns the prune id.
async fn prune_row(
    pool: &PgPool,
    chain: &str,
    seq: i64,
    declare: Declare,
    tail_hash: Option<&str>,
) -> Option<String> {
    use brutor_gateway_core::services::audit_chain;
    use brutor_gateway_core::services::audit_chain::{
        PruneRecord, PrunedRun, canonical_prune_bytes,
    };
    audit_key();
    let hash: (Option<String>,) =
        sqlx::query_as("SELECT row_hash FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2")
            .bind(chain)
            .bind(seq)
            .fetch_one(pool)
            .await
            .expect("row hash");
    sqlx::query("DELETE FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2")
        .bind(chain)
        .bind(seq)
        .execute(pool)
        .await
        .expect("delete");
    if declare == Declare::No {
        return None;
    }
    let tail = tail_hash.map(String::from).or(hash.0).unwrap_or_default();
    let record = PruneRecord {
        id: format!("prune-{}", Ulid::new()),
        chain_id: chain.to_string(),
        tenant_id: None,
        seq_min: seq,
        seq_max: seq,
        row_count: 1,
        runs: vec![PrunedRun {
            from: seq,
            to: seq,
            tail_hash: tail,
        }],
        reason: "retention".into(),
        actor: "retention-sweeper".into(),
        pruned_at: audit_chain::seal_time(crate::common::db_now()),
    };
    let seal = match declare {
        Declare::Sealed => Some(audit_chain::seal_prune(&record).await.expect("seal")),
        Declare::RogueKey => {
            let rogue = ed25519_dalek::SigningKey::from_bytes(&[43u8; 32]);
            Some((
                hex::encode(
                    ed25519_dalek::Signer::sign(&rogue, &canonical_prune_bytes(&record)).to_bytes(),
                ),
                hex::encode(rogue.verifying_key().to_bytes()),
            ))
        }
        _ => None,
    };
    audit_chain::insert_prune(pool, &record, seal.as_ref())
        .await
        .expect("declare");
    Some(record.id)
}

async fn second_seq(pool: &PgPool, chain: &str) -> i64 {
    let r: (i64,) = sqlx::query_as("SELECT MIN(chain_seq) + 1 FROM proxy_logs WHERE chain_id = $1")
        .bind(chain)
        .fetch_one(pool)
        .await
        .expect("seq");
    r.0
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_declared_deletion_is_pruned_not_a_gap(pool: PgPool) {
    // The retention sweeper removes a row and says so. The verifier must
    // distinguish that from a deletion nobody owned up to, or retention
    // policies would degrade the evidence grade of everything that remains.
    let t = "t-av-pruned";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let seq = second_seq(&pool, &chain).await;

    prune_row(&pool, &chain, seq, Declare::Sealed, None).await;

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Pruned, "{r:?}");
    assert_eq!(r.gaps.len(), 1);
    assert!(r.undeclared_gaps.is_empty());
    assert_eq!(r.pruned_rows, 1);
    assert!(
        !r.verdict.is_intact(),
        "pruned is not a claim that the records are intact"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_undeclared_deletion_is_still_a_gap(pool: PgPool) {
    let t = "t-av-undeclared";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let seq = second_seq(&pool, &chain).await;

    prune_row(&pool, &chain, seq, Declare::No, None).await;

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Gap);
    assert_eq!(r.undeclared_gaps, r.gaps);
    assert_eq!(r.pruned_rows, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_prune_whose_tail_the_survivor_does_not_link_to_is_a_gap(pool: PgPool) {
    // A prune record is only trusted if the row after the hole still carries
    // the declared tail hash as its prev_hash. Otherwise a deleter could
    // declare a prune for a run it also tampered with.
    let t = "t-av-badtail";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let seq = second_seq(&pool, &chain).await;

    prune_row(&pool, &chain, seq, Declare::Sealed, Some(&"ab".repeat(32))).await;

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Gap, "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_edited_prune_record_is_forged_and_declares_nothing(pool: PgPool) {
    // Someone with SQL access deletes a row nobody declared, then edits a
    // sealed prune record to cover it (or relabels a writer's loss as
    // retention). The seal covers every field: the record is forged, the
    // verdict says so, and the gap stays undeclared.
    let t = "t-av-prune-forged";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let seq = second_seq(&pool, &chain).await;
    let id = prune_row(&pool, &chain, seq, Declare::Sealed, None)
        .await
        .expect("declared");
    let original: (String, String, UtcDateTime, serde_json::Value) = sqlx::query_as(
        "SELECT actor, reason, pruned_at, runs FROM audit_chain_prunes WHERE id = $1",
    )
    .bind(&id)
    .fetch_one(&pool)
    .await
    .expect("record");
    for edit in [
        "UPDATE audit_chain_prunes SET actor = 'someone-else' WHERE id = $1",
        "UPDATE audit_chain_prunes SET reason = 'manual' WHERE id = $1",
        "UPDATE audit_chain_prunes SET pruned_at = pruned_at - interval '1 day' WHERE id = $1",
        "UPDATE audit_chain_prunes SET runs = jsonb_set(runs, '{0,tail_hash}', to_jsonb(repeat('cd', 32))) WHERE id = $1",
    ] {
        sqlx::query(edit)
            .bind(&id)
            .execute(&pool)
            .await
            .expect("edit");
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(r.verdict, ChainVerdict::Forged, "{edit}: {r:?}");
        assert_eq!(r.forged_prunes, vec![id.clone()], "{edit}");
        assert_eq!(r.pruned_rows, 0, "{edit}: a forged record declares nothing");
        assert_eq!(r.undeclared_gaps, r.gaps, "{edit}");
        sqlx::query(
            "UPDATE audit_chain_prunes SET actor = $2, reason = $3, pruned_at = $4, runs = $5 \
             WHERE id = $1",
        )
        .bind(&id)
        .bind(&original.0)
        .bind(&original.1)
        .bind(original.2)
        .bind(&original.3)
        .execute(&pool)
        .await
        .expect("restore");
    }
    // Untouched, the same record is a declared prune.
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Pruned, "{r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_prune_sealed_by_an_untrusted_key_is_forged(pool: PgPool) {
    let t = "t-av-prune-rogue";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let seq = second_seq(&pool, &chain).await;
    let id = prune_row(&pool, &chain, seq, Declare::RogueKey, None)
        .await
        .expect("declared");
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Forged, "{r:?}");
    assert_eq!(r.forged_prunes, vec![id]);
    assert_eq!(r.pruned_rows, 0);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unsealed_prune_declares_nothing(pool: PgPool) {
    let t = "t-av-prune-unsealed";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let seq = second_seq(&pool, &chain).await;
    prune_row(&pool, &chain, seq, Declare::Unsealed, None).await;
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Gap, "{r:?}");
    assert_eq!(r.unsealed_prunes, 1);
    assert_eq!(r.undeclared_gaps, r.gaps);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_tamper_still_outranks_a_declared_prune(pool: PgPool) {
    let t = "t-av-prune-tamper";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 5).await;
    let seq = second_seq(&pool, &chain).await;
    prune_row(&pool, &chain, seq, Declare::Sealed, None).await;
    sqlx::query(
        "UPDATE proxy_logs SET success = false WHERE chain_id = $1 AND chain_seq = \
         (SELECT MAX(chain_seq) FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("tamper");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken);
}

// ---------------------------------------------------------------------------
// The row format: one, named by every row.
// ---------------------------------------------------------------------------

use brutor_gateway_core::services::audit_chain::{
    self, COVERED_SELECT, CoveredFields, GENESIS_HASH,
};

#[derive(sqlx::FromRow)]
struct ScanRow {
    #[sqlx(flatten)]
    fields: CoveredFields,
    chain_seq: i64,
}

/// The verifier computes one row format. A chain whose rows were hashed any
/// other way (here: a hash of other bytes, under no label), re-linked so
/// that every link holds, is broken at its first row: a row is never
/// verified under a format the verifier has to guess. An older label cannot
/// even be stored: the database admits only the format the verifier
/// computes (`ck_proxy_logs_chain_version`).
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_chain_sealed_under_another_format_does_not_verify(pool: PgPool) {
    let t = "t-av-other-format";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let sql = format!(
        "SELECT {COVERED_SELECT}, chain_seq FROM proxy_logs WHERE chain_id = $1 ORDER BY chain_seq"
    );
    // The test's own SQL text.
    let rows: Vec<ScanRow> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(&chain)
        .fetch_all(&pool)
        .await
        .expect("rows");
    for label in ["v1", "v2", "v3", "v4", "v5", "v7"] {
        let refused = sqlx::query(
            "UPDATE proxy_logs SET chain_version = $2 WHERE chain_id = $1 AND chain_seq = $3",
        )
        .bind(&chain)
        .bind(label)
        .bind(rows[0].chain_seq)
        .execute(&pool)
        .await
        .expect_err("an older format label is refused by the database");
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("23514"),
            "label {label}: {refused}"
        );
    }
    {
        let label: Option<&str> = None;
        let mut prev = GENESIS_HASH.to_string();
        for r in &rows {
            // The row format's own hash, under a label that is not its
            // own: the strongest case for a verifier that would guess.
            let h = audit_chain::hash_fields(&r.fields, &prev);
            sqlx::query(
                "UPDATE proxy_logs SET prev_hash = $3, row_hash = $4, chain_version = $5 \
                 WHERE chain_id = $1 AND chain_seq = $2",
            )
            .bind(&chain)
            .bind(r.chain_seq)
            .bind(&prev)
            .bind(&h)
            .bind(label)
            .execute(&pool)
            .await
            .expect("relabel");
            prev = h;
        }
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(r.verdict, ChainVerdict::Broken, "label {label:?}: {r:?}");
        assert_eq!(r.first_bad_seq, Some(rows[0].chain_seq), "label {label:?}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_content_digest_outlives_its_body_and_cannot_be_rewritten(pool: PgPool) {
    let t = "t-av-digest";
    common::seed_tenant(&pool, t).await;

    let writer = BackgroundWriter::new();
    for i in 0..3 {
        let auth = test_auth(t);
        let mut log = proxy_logger::build_proxy_log(
            "mcp",
            &auth,
            "POST",
            "mcp-proxy",
            None,
            None,
            200,
            2.0,
            true,
            None,
            &format!("corr-{}", Ulid::new()),
        );
        log.request_body_preview = Some(format!(
            "{{\"method\":\"tools/call\",\"params\":{{\"name\":\"refund\",\"arguments\":{{\"n\":{i}}}}}}}"
        ));
        log.response_body_preview = Some("{\"result\":{\"content\":[]}}".to_string());
        writer.write_proxy_log(pool.clone(), log);
    }
    let mut chain = None;
    for _ in 0..40 {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT chain_id, COUNT(*) FROM proxy_logs WHERE tenant_id = $1 AND chain_id IS NOT NULL GROUP BY chain_id LIMIT 1",
        )
        .bind(t)
        .fetch_optional(&pool)
        .await
        .expect("query");
        if let Some((c, n)) = row.filter(|(_, n)| *n >= 3) {
            let _ = n;
            chain = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let chain = chain.expect("rows never landed");

    let (seq, digest): (i64, Option<String>) = sqlx::query_as(
        "SELECT chain_seq, request_content_hash FROM proxy_logs WHERE chain_id = $1 ORDER BY chain_seq OFFSET 1 LIMIT 1",
    )
    .bind(&chain)
    .fetch_one(&pool)
    .await
    .expect("row");
    assert_eq!(
        digest.as_deref().map(str::len),
        Some(64),
        "digest sealed at write"
    );

    // Retention removes the bodies, as the sweeper does. The digest — and
    // the chain — must not notice.
    sqlx::query(
        "UPDATE proxy_logs SET request_body_preview = NULL, response_body_preview = NULL, bodies_pruned_at = now() WHERE chain_id = $1",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("prune");
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_ne!(
        r.verdict,
        ChainVerdict::Broken,
        "pruning a body is not a tamper"
    );

    // Rewriting what the content *was*, after the content is gone, is.
    sqlx::query("UPDATE proxy_logs SET request_content_hash = repeat('0', 64) WHERE chain_id = $1 AND chain_seq = $2")
        .bind(&chain)
        .bind(seq)
        .execute(&pool)
        .await
        .expect("tamper");
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken);
    assert_eq!(r.first_bad_seq, Some(seq));
}

// ---------------------------------------------------------------------------
// A row that never landed must not read as a deletion
// ---------------------------------------------------------------------------
//
// This interaction is pinned here. Sequence numbers
// are reserved and the chain head advanced BEFORE the insert — that ordering
// is what makes the chain tamper-evident, because a shed row cannot renumber
// the ones after it. The cost is that a failed insert leaves a hole, and a
// hole is indistinguishable from a deletion unless somebody declares it.
//
// The stakes are why this deserves a test of its own: `Gap` means "rows were
// removed by something other than a policy", which is the one verdict an
// auditor is meant to escalate on. A transient database blip must not be able
// to manufacture that accusation.

/// Force one row of a batch to be rejected by Postgres.
///
/// `proxy_subtype` is `varchar(50)`, so an oversized value fails the insert
/// on that row and only that row. Chosen deliberately over an unreachable
/// database: this reproduces the *partial* failure, where the batch insert
/// fails, the per-row fallback lands the good rows, and exactly one sequence
/// is burned without a row — which is the case the declaration exists for.
fn oversized_subtype() -> String {
    "x".repeat(200)
}

/// A row the database refused is declared by the writer: never an
/// undeclared deletion, and never a retention prune either. It is evidence
/// the chain does not hold, so the verdict is `gap`, with the hole listed
/// under `unwritten_gaps`.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_row_the_database_rejected_is_declared_as_unwritten_not_as_a_deletion(pool: PgPool) {
    // The writer seals its declaration with the audit key; unsealed it
    // would declare nothing (`an_unsealed_prune_declares_nothing`).
    audit_key();
    let t = "t-av-writefail";
    common::seed_tenant(&pool, t).await;

    let writer = BackgroundWriter::new();
    // Four rows in one batch, the third of which cannot be inserted.
    for i in 0..4 {
        let auth = test_auth(t);
        let mut log = proxy_logger::build_proxy_log(
            "llm",
            &auth,
            "POST",
            "/v1/chat/completions",
            None,
            None,
            200,
            3.0,
            true,
            None,
            &format!("corr-{}", Ulid::new()),
        );
        if i == 2 {
            log.proxy_subtype = Some(oversized_subtype());
        }
        writer.write_proxy_log(pool.clone(), log);
    }

    // Wait for the three writable rows to land AND for the declaration of the
    // fourth. Polling both, because the declaration is written after the
    // per-row fallback finishes.
    let mut chain = None;
    for _ in 0..60 {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT chain_id, COUNT(*) FROM proxy_logs \
             WHERE tenant_id = $1 AND chain_id IS NOT NULL \
             GROUP BY chain_id LIMIT 1",
        )
        .bind(t)
        .fetch_optional(&pool)
        .await
        .expect("query");
        let declared: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM audit_chain_prunes \
             WHERE tenant_id = $1 AND reason = 'write_failed'",
        )
        .bind(t)
        .fetch_one(&pool)
        .await
        .expect("query");
        if let Some((c, count)) = row
            && count >= 3
            && declared.0 >= 1
        {
            chain = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let chain = chain.expect("three rows landed and the failed one was declared");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");

    assert!(
        r.undeclared_gaps.is_empty(),
        "an infrastructure failure must never read as an undeclared deletion; got {:?}",
        r.undeclared_gaps
    );
    assert_eq!(
        r.verdict,
        ChainVerdict::Gap,
        "a write that never happened is missing evidence: `gap`, not `pruned`: {r:?}"
    );
    assert_ne!(
        r.verdict,
        ChainVerdict::Broken,
        "the surviving rows must still link through the declared tail hash"
    );
    assert_eq!(r.unwritten_gaps.len(), 1, "{r:?}");
    assert!(
        r.unwritten_rows >= 1,
        "the burned sequence is accounted for as unwritten, not merely absent: {r:?}"
    );
    assert_eq!(r.pruned_rows, 0, "no policy removed it: {r:?}");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_undeclared_deletion_still_reads_as_a_gap(pool: PgPool) {
    // The control for the test above: the declaration must be doing the work,
    // not the verifier having gone soft on holes generally.
    let t = "t-av-realgap";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;

    sqlx::query(
        "DELETE FROM proxy_logs WHERE chain_id = $1 AND chain_seq = \
         (SELECT MIN(chain_seq) + 1 FROM proxy_logs WHERE chain_id = $1)",
    )
    .bind(&chain)
    .execute(&pool)
    .await
    .expect("delete");

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(
        r.verdict,
        ChainVerdict::Gap,
        "a row removed with no prune record is exactly what `gap` is for"
    );
    assert!(!r.undeclared_gaps.is_empty());
}

// ---------------------------------------------------------------------------
// The release fields, the deciding model and the fixed-width timestamp.
// ---------------------------------------------------------------------------

/// Write `n` rows carrying every release field and a deciding model, and
/// return the chain they landed on.
async fn seed_release_chain(pool: &PgPool, tenant: &str, n: usize) -> String {
    let writer = BackgroundWriter::new();
    for i in 0..n {
        let auth = test_auth(tenant);
        let mut log = proxy_logger::build_proxy_log(
            "mcp",
            &auth,
            "POST",
            "mcp-proxy",
            None,
            None,
            200,
            2.0,
            true,
            None,
            &format!("corr-{}", Ulid::new()),
        );
        log.agent_impl_name = Some("support-copilot".into());
        log.agent_impl_version = Some(format!("1.4.{i}"));
        log.agent_impl_build = Some("sha256-abc".into());
        log.agent_impl_source = Some("header".into());
        log.client_label = Some("python-httpx".into());
        log.deciding_model = Some("gpt-5.2".into());
        set_json_records(&mut log, i);
        writer.write_proxy_log(pool.clone(), log);
    }
    for _ in 0..60 {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT chain_id, COUNT(*) FROM proxy_logs \
             WHERE tenant_id = $1 AND chain_id IS NOT NULL \
             GROUP BY chain_id LIMIT 1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .expect("query");
        if let Some((chain, count)) = row
            && count as usize >= n
        {
            return chain;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the chain never reached {n} rows");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_release_field_and_the_deciding_model_is_tamper_evident(pool: PgPool) {
    // These six columns are inside the chain: outside it, an
    // edit to the recorded release, its carrier, the client label or the
    // model that decided was undetectable. Each edit — including NULLing the
    // value — must now break exactly the row it touched.
    let t = "t-av-v3-fields";
    common::seed_tenant(&pool, t).await;
    let chain = seed_release_chain(&pool, t, 3).await;

    let (seq, version): (i64, Option<String>) = sqlx::query_as(
        "SELECT chain_seq, chain_version FROM proxy_logs \
         WHERE chain_id = $1 ORDER BY chain_seq OFFSET 1 LIMIT 1",
    )
    .bind(&chain)
    .fetch_one(&pool)
    .await
    .expect("victim");
    assert_eq!(
        version.as_deref(),
        Some(audit_chain::CANONICAL_VERSION),
        "the writer records the format it sealed under"
    );

    let clean = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(clean.verdict, ChainVerdict::Unattested, "{clean:?}");

    for (column, edit) in [
        ("agent_impl_name", "'forged-agent'"),
        ("agent_impl_version", "'9.9.9'"),
        ("agent_impl_build", "'sha256-forged'"),
        ("agent_impl_source", "'token'"),
        ("client_label", "'browser'"),
        ("deciding_model", "'other-model'"),
        ("agent_impl_version", "NULL"),
        ("deciding_model", "NULL"),
    ] {
        // The test's own SQL text.
        let original: (Option<String>,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {column} FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2"
        )))
        .bind(&chain)
        .bind(seq)
        .fetch_one(&pool)
        .await
        .expect("read");
        // The test's own SQL text.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE proxy_logs SET {column} = {edit} WHERE chain_id = $1 AND chain_seq = $2"
        )))
        .bind(&chain)
        .bind(seq)
        .execute(&pool)
        .await
        .expect("tamper");

        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(
            r.verdict,
            ChainVerdict::Broken,
            "{column} = {edit} went undetected"
        );
        assert_eq!(r.first_bad_seq, Some(seq), "{column}: wrong row named");

        // The test's own SQL text.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE proxy_logs SET {column} = $3 WHERE chain_id = $1 AND chain_seq = $2"
        )))
        .bind(&chain)
        .bind(seq)
        .bind(original.0)
        .execute(&pool)
        .await
        .expect("restore");
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(
            r.verdict,
            ChainVerdict::Unattested,
            "{column}: restore did not heal"
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn changing_a_rows_format_label_is_detected(pool: PgPool) {
    // chain_version is a label, not a lever: a row that names no format
    // does not verify, and one that names another cannot be stored.
    let t = "t-av-v3-label";
    common::seed_tenant(&pool, t).await;
    let chain = seed_release_chain(&pool, t, 3).await;
    for edit in ["'v5'", "'v4'", "'v3'", "'v2'", "'v1'", "'v7'"] {
        // The test's own SQL text.
        let refused = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE proxy_logs SET chain_version = {edit} WHERE chain_id = $1 AND chain_seq = \
             (SELECT MAX(chain_seq) FROM proxy_logs WHERE chain_id = $1)"
        )))
        .bind(&chain)
        .execute(&pool)
        .await
        .expect_err("an older format label is refused by the database");
        assert_eq!(
            refused
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("23514"),
            "chain_version = {edit}: {refused}"
        );
    }
    {
        let edit = "NULL";
        // The test's own SQL text.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE proxy_logs SET chain_version = {edit} WHERE chain_id = $1 AND chain_seq = \
             (SELECT MAX(chain_seq) FROM proxy_logs WHERE chain_id = $1)"
        )))
        .bind(&chain)
        .execute(&pool)
        .await
        .expect("relabel");
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(
            r.verdict,
            ChainVerdict::Broken,
            "chain_version = {edit} passed"
        );
    }
}

// ---------------------------------------------------------------------------
// Canonical format v4: the JSON decision records, through a real
// jsonb / json round trip.
// ---------------------------------------------------------------------------

/// Every v4 JSON column set, with keys out of order, nested objects, floats
/// and non-ASCII text: `jsonb` re-orders keys and re-spells numbers on the
/// way in, so an untouched chain verifying is itself the round-trip proof.
fn set_json_records(log: &mut brutor_gateway_core::models::db::ProxyLogInsert, i: usize) {
    log.compliance_tags = Some(serde_json::json!(["soc2.cc6.6", "eu_ai_act.high"]));
    log.guardrails_skipped = Some(serde_json::json!([
        {"reason": "detector_timeout", "config": "gr-2", "check": "toxic_content"}
    ]));
    log.guardrails_degraded = Some(serde_json::json!([
        {"tier": "fallback", "config": "gr-1", "check": "pii"}
    ]));
    log.pre_action_state = Some(serde_json::json!({
        "scope": "tenant", "kind": "llm_quota", "used_tokens": 1200 + i,
        "spend_usd": 41.5, "ratio": 0.1234, "big": 1e21, "tiny": 1e-7,
        "flags": {"z": true, "a": null}
    }));
    log.custom_metadata = Some(serde_json::json!({
        "otel": {"span_name": "tool \u{20ac}", "service_name": "crm"},
        "conversation_handle": "01K6V4HANDLE0000000000000",
        "\u{1f600}": 1, "\u{fb33}": 2
    }));
    log.tags = Some(serde_json::json!({"refusal": "quota", "limits": [1, 2.5]}));
}

/// `(column, SQL type)` for every JSON column v4 covers.
const V4_JSON_COLUMNS: [(&str, &str); 6] = [
    ("compliance_tags", "jsonb"),
    ("guardrails_skipped", "jsonb"),
    ("guardrails_degraded", "jsonb"),
    ("pre_action_state", "jsonb"),
    ("custom_metadata", "json"),
    ("tags", "json"),
];

/// The same JSON data laid out differently: keys reversed, whitespace
/// added, numbers re-spelt in exponent form.
fn relaid(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.reverse();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{} :  {}",
                        serde_json::to_string(k).unwrap(),
                        relaid(&m[*k])
                    )
                })
                .collect();
            format!("{{ {} }}", parts.join(" ,\n "))
        }
        serde_json::Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(relaid).collect();
            format!("[ {} ]", parts.join(" , "))
        }
        serde_json::Value::Number(n) => format!("{:E}", n.as_f64().unwrap()),
        other => other.to_string(),
    }
}

async fn set_json_column(
    pool: &PgPool,
    chain: &str,
    seq: i64,
    column: &str,
    ty: &str,
    value: &str,
) {
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE proxy_logs SET {column} = $3::text::{ty} WHERE chain_id = $1 AND chain_seq = $2"
    )))
    .bind(chain)
    .bind(seq)
    .bind(value)
    .execute(pool)
    .await
    .expect("update");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn every_json_record_is_tamper_evident_and_survives_the_database_round_trip(pool: PgPool) {
    // What format v4 covers: the JSON decision records (checks skipped or
    // degraded, the state a quota decision was taken against, the
    // compliance tags) sat outside the chain, so rewriting "this call was
    // never checked" into "checked and clean" left the chain verifying.
    let t = "t-av-v4-json";
    common::seed_tenant(&pool, t).await;
    let chain = seed_release_chain(&pool, t, 3).await;

    // The schema really is what this test assumes: jsonb re-orders, json
    // keeps the text — both must verify.
    for (column, ty) in V4_JSON_COLUMNS {
        let (actual,): (String,) = sqlx::query_as(
            "SELECT data_type FROM information_schema.columns \
             WHERE table_name = 'proxy_logs' AND column_name = $1",
        )
        .bind(column)
        .fetch_one(&pool)
        .await
        .expect("column type");
        assert_eq!(actual, ty, "{column}");
    }

    let clean = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(
        clean.verdict,
        ChainVerdict::Unattested,
        "an honest v4 row read back through jsonb/json must verify: {clean:?}"
    );

    let (seq,): (i64,) = sqlx::query_as(
        "SELECT chain_seq FROM proxy_logs WHERE chain_id = $1 ORDER BY chain_seq OFFSET 1 LIMIT 1",
    )
    .bind(&chain)
    .fetch_one(&pool)
    .await
    .expect("victim");

    for (column, ty) in V4_JSON_COLUMNS {
        // The test's own SQL text.
        let (original,): (Option<String>,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {column}::text FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2"
        )))
        .bind(&chain)
        .bind(seq)
        .fetch_one(&pool)
        .await
        .expect("read");
        let original = original.expect("seeded");

        // The same data, re-ordered and re-spelt: not a tamper.
        let parsed: serde_json::Value = serde_json::from_str(&original).unwrap();
        set_json_column(&pool, &chain, seq, column, ty, &relaid(&parsed)).await;
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(
            r.verdict,
            ChainVerdict::Unattested,
            "{column}: re-laid JSON read as a tamper: {r:?}"
        );

        // A value change is a tamper, on exactly this row.
        for forged in [r#"{"forged":true}"#, "[]"] {
            set_json_column(&pool, &chain, seq, column, ty, forged).await;
            let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
            assert_eq!(
                r.verdict,
                ChainVerdict::Broken,
                "{column} = {forged} went undetected"
            );
            assert_eq!(r.first_bad_seq, Some(seq), "{column}: wrong row named");
        }
        // Removing the document — SQL NULL or a JSON null — is one too.
        for removed in ["NULL", "'null'"] {
            // The test's own SQL text.
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE proxy_logs SET {column} = {removed} WHERE chain_id = $1 AND chain_seq = $2"
            )))
            .bind(&chain)
            .bind(seq)
            .execute(&pool)
            .await
            .expect("remove");
            let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
            assert_eq!(
                r.verdict,
                ChainVerdict::Broken,
                "{column} = {removed} went undetected"
            );
        }

        set_json_column(&pool, &chain, seq, column, ty, &original).await;
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(
            r.verdict,
            ChainVerdict::Unattested,
            "{column}: restore did not heal"
        );
    }

    // A small edit inside a document — one number — is caught too.
    sqlx::query(
        "UPDATE proxy_logs \
            SET pre_action_state = jsonb_set(pre_action_state, '{spend_usd}', '41.51') \
          WHERE chain_id = $1 AND chain_seq = $2",
    )
    .bind(&chain)
    .bind(seq)
    .execute(&pool)
    .await
    .expect("nudge");
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken);
    assert_eq!(r.first_bad_seq, Some(seq));
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_nanosecond_clock_read_still_verifies_after_the_database_round_trip(pool: PgPool) {
    // The Linux CI failure (every untouched chain read `broken`): the writer
    // hashed `crate::common::db_now()` with nanoseconds, Postgres stored microseconds,
    // and the verifier recomputed from what was stored. macOS clocks tick in
    // microseconds, which is why it only ever failed on Linux. Pinned here
    // with an explicit nanosecond timestamp so it fails on every platform.
    let t = "t-av-nanos";

    common::seed_tenant(&pool, t).await;
    let writer = BackgroundWriter::new();
    for _ in 0..3 {
        let auth = test_auth(t);
        let mut log = proxy_logger::build_proxy_log(
            "llm",
            &auth,
            "POST",
            "/v1/chat/completions",
            None,
            None,
            200,
            3.0,
            true,
            None,
            &format!("corr-{}", Ulid::new()),
        );
        log.timestamp = log.timestamp
            - brutor_time::SignedDuration::from_nanos(i64::from(log.timestamp.subsec_nanos()))
            + brutor_time::SignedDuration::from_nanos(123_456_789);
        writer.write_proxy_log(pool.clone(), log);
    }
    let mut chain = None;
    for _ in 0..60 {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT chain_id, COUNT(*) FROM proxy_logs \
             WHERE tenant_id = $1 AND chain_id IS NOT NULL GROUP BY chain_id LIMIT 1",
        )
        .bind(t)
        .fetch_optional(&pool)
        .await
        .expect("query");
        if let Some((c, n)) = row
            && n >= 3
        {
            chain = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let chain = chain.expect("rows landed");
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(
        r.first_bad_seq, None,
        "an honest row read back from Postgres must verify"
    );
    assert_eq!(r.verdict, ChainVerdict::Unattested);
}

/// The row hash covers `custom_metadata` as RFC 8785
/// text, which prints a number as the double it denotes: 2^53+1 and 2^53 are
/// the same text. A row that carried such an integer could be edited by one
/// and still verify. The writer stores it as its exact digits (a string), so
/// what the database holds is what the hash covers, the row is not lost, and
/// the edit is a broken chain.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_integer_beyond_2_pow_53_in_a_sealed_column_cannot_be_nudged(pool: PgPool) {
    let t = "t-av-f1218";
    common::seed_tenant(&pool, t).await;
    let writer = BackgroundWriter::new();
    let mut log = proxy_logger::build_proxy_log(
        "llm",
        &test_auth(t),
        "POST",
        "/v1/chat/completions",
        None,
        None,
        200,
        3.0,
        true,
        None,
        &format!("corr-{}", Ulid::new()),
    );
    log.custom_metadata = Some(serde_json::json!({
        "amount_minor": 9_007_199_254_740_993_u64,
        "safe": 9_007_199_254_740_991_u64,
        "ratio": 0.25,
    }));
    let id = log.id.clone();
    writer.write_proxy_log(pool.clone(), log);

    let mut stored: Option<(String, serde_json::Value)> = None;
    for _ in 0..40 {
        stored = sqlx::query_as(
            "SELECT chain_id, custom_metadata::jsonb FROM proxy_logs \
             WHERE id = $1 AND chain_id IS NOT NULL",
        )
        .bind(&id)
        .fetch_optional(&pool)
        .await
        .expect("query");
        if stored.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (chain, meta) = stored.expect("the row is written, not lost");
    assert_eq!(
        meta,
        serde_json::json!({
            "amount_minor": "9007199254740993",
            "safe": 9_007_199_254_740_991_u64,
            "ratio": 0.25,
        }),
        "the unsafe integer is stored as its digits; everything else as written"
    );

    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.first_bad_seq, None, "the stored row verifies");
    assert_eq!(r.verdict, ChainVerdict::Unattested);

    // The edit the finding describes: one less, the same double.
    sqlx::query(
        "UPDATE proxy_logs SET custom_metadata = \
         replace(custom_metadata::text, '9007199254740993', '9007199254740992')::json \
         WHERE id = $1",
    )
    .bind(&id)
    .execute(&pool)
    .await
    .expect("tamper");
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(r.verdict, ChainVerdict::Broken, "the edit went undetected");
}

// ---------------------------------------------------------------------------
// Canonical format v6: what a delegate reported, and the run-policy
// decisions, through the database.
// ---------------------------------------------------------------------------

/// A delegate's basis in its sealed form: the record id and the raw text
/// only as keyed hashes.
const SEALED_BASIS: &str = r#"{"carrier":"header","received_at":"2026-11-18T10:02:12.000000Z","raw_hmac":"rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb91e","records":[{"kind":"application","id_hmac":"rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f","version":"14"}],"as_of":"2026-11-18T10:02:11.000000Z","ruleset":"fc-rules@2026.11.3","expires_effective":"2026-11-18T10:17:11.000000Z"}"#;
const ID_HMAC: &str =
    "rid1:kr-000000000001:d9f22b621a734e223eaaccbd19c2a4530084e13991cfba78587f0a0eb38d260f";

/// Write `n` outbound delegate rows with a sealed basis, its clear values,
/// a run-policy decision, a declared price and a client network.
async fn seed_v6_chain(pool: &PgPool, tenant: &str, n: usize) -> String {
    let writer = BackgroundWriter::new();
    for i in 0..n {
        let auth = test_auth(tenant);
        let mut log = proxy_logger::build_proxy_log(
            "a2a",
            &auth,
            "POST",
            "/v1/a2a/outbound",
            None,
            None,
            200,
            2.0,
            true,
            None,
            &format!("corr-{}", Ulid::new()),
        );
        log.outcome_id = Some("screening_completed.clear".into());
        log.outcome_basis = Some(serde_json::from_str(SEALED_BASIS).unwrap());
        log.outcome_basis_conformance = Some("ok".into());
        log.outcome_basis_clear = Some(serde_json::json!({
            "raw": "record=application:APP-20261118-0001@14; as_of=2026-11-18T10:02:11Z; ruleset=fc-rules@2026.11.3",
            "records": [{"kind": "application", "id": "APP-20261118-0001", "version": "14"}]
        }));
        log.run_policy_decisions = Some(serde_json::json!([{
            "seq": i + 1, "policy_id": "kyc-before-credit", "policy_version": 3,
            "ai_system_id": "sys-loans", "kind": "requires", "mode": "enforce", "verdict": "pass",
            "relied_on_seqs": [], "decided_at": "2026-11-20T10:00:00.000000Z"
        }]));
        log.tool_cost_usd = Some(0.25);
        log.priced_kind = Some("a2a_task".into());
        log.tool_list_currency = Some("EUR".into());
        log.tool_list_price = Some("0.23".into());
        log.tool_fx_rate = Some("1.0823".into());
        log.client_ip = Some("203.0.113.40".into());
        log.network = brutor_gateway_core::services::source_network::NetworkStamp::Facts(
            brutor_gateway_core::services::source_network::NetworkFacts {
                source_network: "203.0.113.0/24".into(),
                network_class: brutor_gateway_core::services::source_network::NetworkClass::Other,
                network_label: Some(std::sync::Arc::from("as64500:DE")),
            },
        );
        writer.write_proxy_log(pool.clone(), log);
    }
    for _ in 0..60 {
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT chain_id, COUNT(*) FROM proxy_logs \
             WHERE tenant_id = $1 AND chain_id IS NOT NULL \
             GROUP BY chain_id LIMIT 1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await
        .expect("query");
        if let Some((chain, count)) = row
            && count as usize >= n
        {
            return chain;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the chain never reached {n} rows");
}

async fn second_row(pool: &PgPool, chain: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT chain_seq FROM proxy_logs WHERE chain_id = $1 ORDER BY chain_seq OFFSET 1 LIMIT 1",
    )
    .bind(chain)
    .fetch_one(pool)
    .await
    .expect("victim")
}

async fn edit_row(pool: &PgPool, chain: &str, seq: i64, set: &str) {
    // The test's own SQL text.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE proxy_logs SET {set} WHERE chain_id = $1 AND chain_seq = $2"
    )))
    .bind(chain)
    .bind(seq)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("SET {set}: {e}"));
}

/// Each sealed v6 value is tamper-evident on the stored row: the outcome,
/// one hex digit of a record's keyed hash, its key version, the raw digest,
/// the conformance, a run-policy verdict; and NULLing any of them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn every_v6_field_is_tamper_evident_on_the_stored_row(pool: PgPool) {
    let t = "t-av-v6";
    common::seed_tenant(&pool, t).await;
    let chain = seed_v6_chain(&pool, t, 3).await;
    let clean = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(
        clean.verdict,
        ChainVerdict::Unattested,
        "an honest v6 row read back through jsonb must verify: {clean:?}"
    );
    // No clear record id is in a sealed column.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_logs WHERE chain_id = $1 \
           AND (position('APP-20261118-0001' in outcome_basis::text) > 0 \
             OR position('APP-20261118-0001' in run_policy_decisions::text) > 0)",
    )
    .bind(&chain)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0);

    let seq = second_row(&pool, &chain).await;
    // Dropping the outcome a basis qualifies cannot even be stored.
    let refused = sqlx::query(
        "UPDATE proxy_logs SET outcome_id = NULL WHERE chain_id = $1 AND chain_seq = $2",
    )
    .bind(&chain)
    .bind(seq)
    .execute(&pool)
    .await
    .expect_err("a basis without its outcome is refused");
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("23514")
    );
    let flipped = format!("{}0", &ID_HMAC[..ID_HMAC.len() - 1]);
    let k2 = ID_HMAC.replacen("rid1:kr-000000000001:", "rid1:kr-000000000002:", 1);
    for set in [
        "outcome_id = 'screening_completed.hit'".to_string(),
        format!("outcome_basis = jsonb_set(outcome_basis, '{{records,0,id_hmac}}', '\"{flipped}\"')"),
        format!("outcome_basis = jsonb_set(outcome_basis, '{{records,0,id_hmac}}', '\"{k2}\"')"),
        "outcome_basis = jsonb_set(outcome_basis, '{raw_hmac}', '\"rraw1:kr-000000000001:582a71ab5cc9a80144b9735dffe7660dba7ab413f4af53749bb5485b8a9fb910\"')".to_string(),
        "outcome_basis = jsonb_set(outcome_basis, '{records,0,version}', '\"15\"')".to_string(),
        "outcome_basis_conformance = 'capped'".to_string(),
        "outcome_basis_conformance = NULL".to_string(),
        "run_policy_decisions = jsonb_set(run_policy_decisions, '{0,verdict}', '\"deny\"')".to_string(),
        "run_policy_decisions = jsonb_set(run_policy_decisions, '{0,mode}', '\"audit\"')".to_string(),
        "run_policy_decisions = NULL".to_string(),
    ] {
        let (before_basis, before_decisions, before_outcome, before_conf): (
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT outcome_basis, run_policy_decisions, outcome_id, outcome_basis_conformance \
               FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2",
        )
        .bind(&chain)
        .bind(seq)
        .fetch_one(&pool)
        .await
        .unwrap();
        edit_row(&pool, &chain, seq, &set).await;
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(r.verdict, ChainVerdict::Broken, "{set} went undetected");
        assert_eq!(r.first_bad_seq, Some(seq), "{set}: wrong row named");
        sqlx::query(
            "UPDATE proxy_logs SET outcome_basis = $3, run_policy_decisions = $4, outcome_id = $5, \
                    outcome_basis_conformance = $6 WHERE chain_id = $1 AND chain_seq = $2",
        )
        .bind(&chain)
        .bind(seq)
        .bind(before_basis)
        .bind(before_decisions)
        .bind(before_outcome)
        .bind(before_conf)
        .execute(&pool)
        .await
        .unwrap();
        let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
        assert_eq!(r.verdict, ChainVerdict::Unattested, "{set}: restore did not heal");
    }
}

/// An erasure of the clear basis, of the client's network and of the bodies
/// (what erasure by person and by record do to a row) leaves the chain
/// verifying, with the sealed keyed hash unchanged; so do edits of the
/// metering columns outside the chain.
#[sqlx::test(migrations = "./tests/migrations")]
async fn erasing_the_clear_basis_leaves_the_chain_verifying(pool: PgPool) {
    let t = "t-av-v6-erasure";
    common::seed_tenant(&pool, t).await;
    let chain = seed_v6_chain(&pool, t, 3).await;
    let seq = second_row(&pool, &chain).await;
    edit_row(
        &pool,
        &chain,
        seq,
        "outcome_basis_clear = NULL, source_network = NULL, network_label = NULL, client_ip = NULL, \
         request_body_preview = NULL, response_body_preview = NULL, request_headers = NULL, \
         response_headers = NULL, erased_at = now()",
    )
    .await;
    // Erasure by record finds the row through the sealed keyed hash.
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_logs WHERE outcome_basis IS NOT NULL AND outcome_basis @> $1",
    )
    .bind(serde_json::json!({"records": [{"kind": "application", "id_hmac": ID_HMAC}]}))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(found, 3, "the sealed keyed hash stays after the erasure");
    for set in [
        "tool_cost_usd = 99",
        "priced_kind = NULL, tool_cost_usd = NULL, tool_list_currency = NULL, \
         tool_list_price = NULL, tool_fx_rate = NULL",
        "network_class = 'cloud'",
    ] {
        edit_row(&pool, &chain, seq, set).await;
    }
    let r = verify_chain(&pool, &chain, 0, 100).await.expect("verify");
    assert_eq!(
        r.verdict,
        ChainVerdict::Unattested,
        "an erasure of excluded columns broke the chain: {r:?}"
    );
    let (clear, basis): (Option<serde_json::Value>, serde_json::Value) = sqlx::query_as(
        "SELECT outcome_basis_clear, outcome_basis FROM proxy_logs WHERE chain_id = $1 AND chain_seq = $2",
    )
    .bind(&chain)
    .bind(seq)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(clear.is_none());
    assert_eq!(basis["records"][0]["id_hmac"], ID_HMAC);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_gateway_seals_only_a_prune_of_rows_that_exist_with_the_declared_tail(pool: PgPool) {
    // `POST /v1/audit/prunes/seal` is not a signing oracle: before it seals,
    // every declared row must exist on the chain, be the tenant's, and each
    // run must end in its stored row hash.
    use brutor_gateway_core::services::audit_chain::{PruneRecord, PrunedRun};
    use brutor_gateway_core::services::audit_verify::declared_rows_exist;
    let t = "t-av-seal-check";
    common::seed_tenant(&pool, t).await;
    let chain = seed_chain(&pool, t, 4).await;
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT chain_seq, row_hash FROM proxy_logs WHERE chain_id = $1 ORDER BY chain_seq",
    )
    .bind(&chain)
    .fetch_all(&pool)
    .await
    .expect("rows");
    let (first, last) = (rows[0].0, rows[1].0);
    let record = |tenant: Option<&str>, to: i64, tail: &str| PruneRecord {
        id: "prune-check".into(),
        chain_id: chain.clone(),
        tenant_id: tenant.map(String::from),
        seq_min: first,
        seq_max: to,
        row_count: to - first + 1,
        runs: vec![PrunedRun {
            from: first,
            to,
            tail_hash: tail.into(),
        }],
        reason: "manual".into(),
        actor: "admin-1".into(),
        pruned_at: "2026-11-23T19:10:00.000000Z".into(),
    };
    assert_eq!(
        declared_rows_exist(&pool, &record(Some(t), last, &rows[1].1))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        declared_rows_exist(&pool, &record(None, last, &rows[1].1))
            .await
            .unwrap(),
        None
    );
    // The wrong tail, another tenant, rows that are not there.
    assert!(
        declared_rows_exist(&pool, &record(Some(t), last, &rows[0].1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        declared_rows_exist(&pool, &record(Some("t-other"), last, &rows[1].1))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        declared_rows_exist(&pool, &record(Some(t), last + 1000, &rows[1].1))
            .await
            .unwrap()
            .is_some()
    );
}
