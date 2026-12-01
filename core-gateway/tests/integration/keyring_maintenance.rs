// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

// The installation keyring against a real Postgres: the key table read at
// startup, a rotation picked up while running, the background
// re-encryption of the columns the gateway writes (and the faults on the
// way), and the tenants' token keys as a JWK Set.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use brutor_gateway_core::services::encryption::keyring::{
    self, KeyringDocument, LocalBackend, MemorySink, RootProtection, VersionState, rotation,
};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::services::encryption::maintenance;
use brutor_gateway_core::services::encryption::{EncryptionService, Row};
use brutor_gateway_core::services::token_service::{jwks, signing_keys};

use super::brutor_token_use::seed_token_key;
use super::common;

const MASTER: &str = "keyring-maintenance-master-secret-of-32-bytes";

/// The row of a platform evidence seed (no tenant).
fn seed_row(kid: &str) -> Row<'_> {
    Row::new("evidence_signing_keys", "encrypted_seed", kid, None)
}

/// The row of a bridge client's secret (tenant `default`).
fn cimd_row(id: &str) -> Row<'_> {
    Row::new(
        "oauth_cimd_clients",
        "idp_client_secret_encrypted",
        id,
        Some("default"),
    )
}

/// A row for values these tests seal and never store.
const LOOSE: Row<'static> = Row {
    table: "mcp_servers",
    column: "auth_token",
    key: "ms-loose",
    tenant: Some("default"),
    path: None,
};

/// Make the key table hold exactly `doc`, as the Control Plane writes it:
/// one row per version.
pub(crate) async fn write_table(pool: &PgPool, doc: &KeyringDocument) {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM keyring_versions")
        .execute(&mut *tx)
        .await
        .unwrap();
    for v in &doc.versions {
        let (origin, backend, key_ref, blob) = match &v.root {
            RootProtection::Wrapped { wrapped } => (
                "wrapped",
                Some(wrapped.backend.clone()),
                wrapped.key_ref.clone(),
                Some(wrapped.blob.clone()),
            ),
            RootProtection::Bootstrap { key_ref } => ("bootstrap", None, key_ref.clone(), None),
            RootProtection::Destroyed { key_ref } => ("destroyed", None, key_ref.clone(), None),
        };
        let deactivated = matches!(v.state, VersionState::DecryptOnly | VersionState::Retired)
            .then_some(v.created_at);
        sqlx::query(
            "INSERT INTO keyring_versions (kid, state, origin, backend, key_ref, wrapped_root, salt, \
             check_value, created_at, activate_at, deactivated_at, retired_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&v.kid)
        .bind(v.state.as_str())
        .bind(origin)
        .bind(backend)
        .bind(key_ref)
        .bind(blob)
        .bind(&v.salt)
        .bind(&v.check)
        .bind(v.created_at)
        .bind(v.activate_at)
        .bind(deactivated)
        .bind(v.retired_at)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
}

/// A document that keeps `master`'s bootstrap version and has a second
/// version already active.
pub(crate) async fn rotated_document(master: &str) -> (KeyringDocument, String, String) {
    let local = LocalBackend::new(master.as_bytes()).unwrap();
    let sink = MemorySink::new();
    let now = keyring::now();
    let mut doc = rotation::init_from_bootstrap(&local, &local, local.key_ref(), now, 0, &sink)
        .await
        .unwrap();
    let boot = doc.versions[0].kid.clone();
    let next = rotation::activate(&mut doc, now, &sink).unwrap().unwrap();
    (doc, boot, next)
}

async fn seed_seed(pool: &PgPool, kid: &str, value: &str) {
    sqlx::query("INSERT INTO evidence_signing_keys (kid, tenant_id, encrypted_seed, status) VALUES ($1, NULL, $2, 'active')")
        .bind(kid)
        .bind(value)
        .execute(pool)
        .await
        .unwrap();
}

async fn seed_cimd(pool: &PgPool, id: &str, value: Option<&str>) {
    sqlx::query(
        "INSERT INTO oauth_cimd_clients (id, tenant_id, idp_id, cimd_url, idp_client_id, idp_client_secret_encrypted) \
         VALUES ($1, 'default', 'idp', $2, 'client', $3)",
    )
    .bind(id)
    .bind(format!("https://client.example/{id}"))
    .bind(value)
    .execute(pool)
    .await
    .unwrap();
}

async fn column(pool: &PgPool, sql: &str) -> Vec<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_rotation_reaches_a_running_gateway_and_the_background_pass_moves_every_value(
    pool: PgPool,
) {
    let encryption = EncryptionService::new(MASTER);
    // An empty key table: the bootstrap version.
    maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap();
    let boot_kid = encryption
        .keyring()
        .current()
        .encrypting_kid(keyring::now())
        .to_owned();
    assert!(boot_kid.starts_with("boot-"));

    // Values written before the rotation: under the bootstrap version.
    for i in 0..30 {
        let kid = format!("ev-{i:02}");
        let sealed = encryption
            .encrypt_row(seed_row(&kid), &format!("seed-{i:02}"))
            .unwrap();
        seed_seed(&pool, &kid, &sealed).await;
    }
    seed_cimd(
        &pool,
        "cimd-1",
        Some(
            &encryption
                .encrypt_row(cimd_row("cimd-1"), "cimd-secret")
                .unwrap(),
        ),
    )
    .await;
    seed_cimd(&pool, "cimd-2", None).await;

    // The rotation, as the Control Plane writes it, read while running.
    let (mut doc, boot, next) = rotated_document(MASTER).await;
    assert_eq!(boot, boot_kid);
    write_table(&pool, &doc).await;
    let mut last = None;
    maintenance::reload_if_changed(&encryption, MASTER, &pool, &mut last)
        .await
        .unwrap();
    let ring = encryption.keyring().current();
    assert_eq!(ring.encrypting_kid(keyring::now()), next);

    // Both versions decrypt during the overlap; new values are under the new one.
    let fresh = encryption.encrypt_row(LOOSE, "fresh").unwrap();
    assert_eq!(
        EncryptionService::key_id(&fresh).as_deref(),
        Some(next.as_str())
    );
    for (i, v) in column(
        &pool,
        "SELECT encrypted_seed FROM evidence_signing_keys ORDER BY kid",
    )
    .await
    .iter()
    .enumerate()
    {
        let kid = format!("ev-{i:02}");
        assert_eq!(
            encryption.decrypt_row(seed_row(&kid), v).unwrap(),
            format!("seed-{i:02}")
        );
    }

    // The background pass.
    let stores = maintenance::community_columns(&pool);
    let reports = maintenance::reencrypt_locked(&pool, &encryption, &stores)
        .await
        .unwrap()
        .expect("the lock is free");
    let reports: Vec<_> = reports.into_iter().map(Result::unwrap).collect();
    assert_eq!(reports[0].store, "evidence_signing_keys.encrypted_seed");
    assert_eq!(
        (
            reports[0].scanned,
            reports[0].rewrapped,
            reports[0].remaining_total()
        ),
        (30, 30, 0)
    );
    assert_eq!(
        (
            reports[1].scanned,
            reports[1].rewrapped,
            reports[1].remaining_total()
        ),
        (1, 1, 0)
    );
    for (i, v) in column(
        &pool,
        "SELECT encrypted_seed FROM evidence_signing_keys ORDER BY kid",
    )
    .await
    .iter()
    .enumerate()
    {
        assert_eq!(EncryptionService::key_id(v).as_deref(), Some(next.as_str()));
        // Re-encrypted in the bound form: it opens for its own row only.
        let kid = format!("ev-{i:02}");
        assert_eq!(
            encryption.decrypt_row(seed_row(&kid), v).unwrap(),
            format!("seed-{i:02}")
        );
        assert!(encryption.decrypt_row(seed_row("ev-another"), v).is_err());
        assert!(
            encryption
                .decrypt_row(
                    Row {
                        tenant: Some("default"),
                        ..seed_row(&kid)
                    },
                    v
                )
                .is_err()
        );
    }
    let cimd = column(
        &pool,
        "SELECT idp_client_secret_encrypted FROM oauth_cimd_clients WHERE id = 'cimd-1'",
    )
    .await;
    assert_eq!(
        EncryptionService::key_id(&cimd[0]).as_deref(),
        Some(next.as_str())
    );
    assert_eq!(
        encryption
            .decrypt_row(cimd_row("cimd-1"), &cimd[0])
            .unwrap(),
        "cimd-secret"
    );
    assert!(
        encryption
            .decrypt_row(cimd_row("cimd-2"), &cimd[0])
            .is_err()
    );

    // Nothing left under the bootstrap version: it is retired, and a value
    // still under it would now be refused by name.
    let left = maintenance::reencrypt_once(&encryption, &stores).await;
    assert!(
        left.iter()
            .all(|r| r.as_ref().unwrap().remaining_total() == 0)
    );
    let sink = MemorySink::new();
    let now = keyring::now();
    rotation::retire(
        &mut doc,
        &boot,
        rotation::RetirementCheck {
            decrypt_only_since: now - rotation::retirement_wait_secs(),
            remaining: 0,
            citations: 0,
            // The first version keys the asserted ids: its retirement is a split.
            split_asserted_ids: true,
        },
        now,
        &sink,
    )
    .unwrap();
    write_table(&pool, &doc).await;
    maintenance::reload_if_changed(&encryption, MASTER, &pool, &mut last)
        .await
        .unwrap();
    assert!(matches!(
        encryption.keyring().current().decrypting(&boot),
        Err(keyring::KeyringError::RetiredKid(_))
    ));
    assert_eq!(encryption.decrypt_row(LOOSE, &fresh).unwrap(), "fresh");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_pass_runs_on_one_replica_at_a_time(pool: PgPool) {
    let encryption = EncryptionService::new(MASTER);
    let stores = maintenance::community_columns(&pool);
    let mut held = pool.begin().await.unwrap();
    let (taken,): (bool,) =
        sqlx::query_as("SELECT pg_try_advisory_xact_lock(hashtext('brutor.keyring.reencrypt'))")
            .fetch_one(&mut *held)
            .await
            .unwrap();
    assert!(taken);
    assert!(
        maintenance::reencrypt_locked(&pool, &encryption, &stores)
            .await
            .unwrap()
            .is_none()
    );
    held.rollback().await.unwrap();
    assert!(
        maintenance::reencrypt_locked(&pool, &encryption, &stores)
            .await
            .unwrap()
            .is_some()
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_value_that_does_not_open_is_reported_and_left_and_keeps_its_version_from_retiring(
    pool: PgPool,
) {
    let encryption = EncryptionService::new(MASTER);
    let other = EncryptionService::new("another-installations-master-secret-0123");
    seed_seed(
        &pool,
        "ev-good",
        &encryption.encrypt_row(seed_row("ev-good"), "good").unwrap(),
    )
    .await;
    let foreign = other
        .encrypt_row(seed_row("ev-foreign"), "foreign")
        .unwrap();
    seed_seed(&pool, "ev-foreign", &foreign).await;
    let (doc, _, _) = rotated_document(MASTER).await;
    write_table(&pool, &doc).await;
    maintenance::reload(&encryption, MASTER, &pool)
        .await
        .unwrap();
    let reports =
        maintenance::reencrypt_once(&encryption, &maintenance::community_columns(&pool)).await;
    let r = reports[0].as_ref().unwrap();
    assert_eq!((r.rewrapped, r.failed), (1, 1));
    let foreign_kid = EncryptionService::key_id(&foreign).unwrap();
    assert_eq!(r.remaining_under(&foreign_kid), 1);
    let stored = column(
        &pool,
        "SELECT encrypted_seed FROM evidence_signing_keys WHERE kid = 'ev-foreign'",
    )
    .await;
    assert_eq!(
        stored[0], foreign,
        "a value that does not open is never overwritten"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_key_table_that_does_not_load_stops_the_start(pool: PgPool) {
    let encryption = EncryptionService::new(MASTER);

    // Wrapped under another master secret (the backend refuses the root).
    let (doc, _, _) = rotated_document("another-installations-master-secret-0123").await;
    write_table(&pool, &doc).await;
    let err = maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("another master secret") || err.to_string().contains("bootstrap"),
        "{err}"
    );
    // Rows that break a rule of the keyring: no active version.
    let (mut doc, _, _) = rotated_document(MASTER).await;
    write_table(&pool, &doc).await;
    sqlx::query("UPDATE keyring_versions SET state = 'decrypt_only', deactivated_at = 1 WHERE state = 'active'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        maintenance::install_configured(&encryption, MASTER, &pool)
            .await
            .is_err()
    );
    // A table that cannot be read.
    sqlx::query("ALTER TABLE keyring_versions RENAME TO keyring_versions_gone")
        .execute(&pool)
        .await
        .unwrap();
    let err = maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("the key table does not read"),
        "{err}"
    );
    sqlx::query("ALTER TABLE keyring_versions_gone RENAME TO keyring_versions")
        .execute(&pool)
        .await
        .unwrap();
    // None of it changed the keyring.
    assert_eq!(encryption.keyring().current().source(), "bootstrap");

    // A good one, before anything was sealed: installed as it is, even
    // without the bootstrap version (nothing was sealed under it).
    let local = LocalBackend::new(MASTER.as_bytes()).unwrap();
    doc = rotation::init(&local, local.key_ref(), keyring::now(), &MemorySink::new())
        .await
        .unwrap();
    write_table(&pool, &doc).await;
    maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap();
    assert_eq!(
        encryption
            .keyring()
            .current()
            .encrypting_kid(keyring::now()),
        doc.active().unwrap().kid
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_reload_that_would_drop_a_key_in_use_is_refused_and_the_running_keyring_stays(
    pool: PgPool,
) {
    let encryption = EncryptionService::new(MASTER);
    maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap();
    let before = encryption.encrypt_row(LOOSE, "before").unwrap();
    // Another keyring altogether, after values were sealed: it lacks the
    // bootstrap version they are under.
    let local = LocalBackend::new(MASTER.as_bytes()).unwrap();
    let other = rotation::init(&local, local.key_ref(), keyring::now(), &MemorySink::new())
        .await
        .unwrap();
    write_table(&pool, &other).await;
    let err = maintenance::reload(&encryption, MASTER, &pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("drops the version"), "{err}");
    assert_eq!(encryption.decrypt_row(LOOSE, &before).unwrap(), "before");
    assert_eq!(encryption.keyring().current().source(), "bootstrap");
    // Emptying the table would drop the version too.
    let (doc, _, _) = rotated_document(MASTER).await;
    write_table(&pool, &doc).await;
    maintenance::reload(&encryption, MASTER, &pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM keyring_versions")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        maintenance::reload(&encryption, MASTER, &pool)
            .await
            .is_err()
    );
    assert_eq!(encryption.keyring().current().source(), maintenance::SOURCE);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_staged_version_decrypts_at_once_and_seals_only_from_its_activation_time(pool: PgPool) {
    let encryption = EncryptionService::new(MASTER);
    maintenance::install_configured(&encryption, MASTER, &pool)
        .await
        .unwrap();
    let local = LocalBackend::new(MASTER.as_bytes()).unwrap();
    let sink = MemorySink::new();
    let doc =
        rotation::init_from_bootstrap(&local, &local, local.key_ref(), keyring::now(), 3600, &sink)
            .await
            .unwrap();
    let staged = doc.staged().unwrap().kid.clone();
    write_table(&pool, &doc).await;
    maintenance::reload(&encryption, MASTER, &pool)
        .await
        .unwrap();
    let sealed = encryption
        .encrypt_row(LOOSE, "still the old version")
        .unwrap();
    assert_ne!(
        EncryptionService::key_id(&sealed).as_deref(),
        Some(staged.as_str())
    );
    // A value another component sealed under it already opens here.
    let ring = encryption.keyring().current();
    let early = keyring::envelope::seal(
        &ring,
        keyring::Purpose::AtRest,
        &LOOSE.context(),
        b"sealed elsewhere",
        doc.staged().unwrap().activate_at.unwrap(),
    )
    .unwrap();
    assert_eq!(
        EncryptionService::key_id(&early).as_deref(),
        Some(staged.as_str())
    );
    assert_eq!(
        encryption.decrypt_row(LOOSE, &early).unwrap(),
        "sealed elsewhere"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_jwk_set_publishes_the_keys_that_verify_and_nothing_else(pool: PgPool) {
    signing_keys::clear_cache();
    common::seed_tenant(&pool, "t1").await;
    common::seed_tenant(&pool, "t2").await;
    let state = common::new_state(pool.clone());
    seed_token_key(&pool, &state, "t1", 0, "active", None).await;
    seed_token_key(&pool, &state, "t1", 1, "retiring", Some(600)).await;
    seed_token_key(&pool, &state, "t1", 2, "retiring", Some(-5)).await;
    let app = jwks::router().with_state(Arc::new(state));

    let get = |tenant: &str| {
        Request::builder()
            .uri(format!("/.well-known/brutor-token-keys/{tenant}"))
            .body(Body::empty())
            .unwrap()
    };
    let response = app.clone().oneshot(get("t1")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/jwk-set+json"
    );
    assert_eq!(response.headers()["cache-control"], "public, max-age=60");
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    let set: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let kids: Vec<&str> = set["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    let (_, _, _, kid0) = super::brutor_token_use::TEST_EC_KEYS[0];
    let (_, _, _, kid1) = super::brutor_token_use::TEST_EC_KEYS[1];
    assert_eq!(kids.len(), 2, "{set}");
    assert!(kids.contains(&kid0) && kids.contains(&kid1));
    for key in set["keys"].as_array().unwrap() {
        assert_eq!(key["alg"], "ES256");
        assert_eq!(key["use"], "sig");
        assert!(key.get("d").is_none());
    }

    // Another tenant: its own keys only, here none.
    assert_eq!(
        app.clone().oneshot(get("t2")).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

    // A store that cannot be read is a 503, never an empty set.
    signing_keys::clear_cache();
    sqlx::query("ALTER TABLE brutor_token_keys RENAME TO brutor_token_keys_gone")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        app.oneshot(get("t1")).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}
