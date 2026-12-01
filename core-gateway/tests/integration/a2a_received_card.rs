// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! An imported partner card that carries the partner's own signatures is
//! published byte for byte as it was received (`agent_cards.received_card`),
//! never through the discovery translator: whitespace, member order, string
//! escapes and number spellings are the partner's, the Brutor delegation
//! extension is not added, and the partner's JWS still verifies against what
//! a verifier is served. The gateway's own record of the card (`card_json`,
//! its settings) stays beside it.
//!
//! * A card without `received_card` is published as before: translated to
//!   A2A v1.0 with the delegation extension.
//! * Signatures the gateway cannot publish over the bytes they cover (a card
//!   body that carries signatures but no received bytes, e.g. a partner card
//!   an administrator edited) are never served: what the translator
//!   publishes carries none.
//! * Received bytes that are not exactly one strict A2A v1.0 AgentCard (not
//!   UTF-8, not JSON, trailing data, an unknown member) are not published.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use brutor_gateway_core::routes;
use brutor_gateway_core::services::a2a_v1::{
    AgentCardSignature, BRUTOR_DELEGATION_EXTENSION_URI, jws,
};

use crate::common;

const CARD: &str = "card-received";
const CARD_NAME: &str = "received-agent";

/// The partner's card exactly as its server sent it: leading and trailing
/// whitespace (CR LF, tab), members out of any canonical order, spaces
/// around `:`, `\uXXXX` escapes (BMP and a surrogate pair), an escaped
/// solidus, raw UTF-8, and number spellings JSON parsers normalise (`1.0`,
/// `1e2`, `-0`, `0.1000`, a 20-digit integer). `__SIGS__` is the place of
/// its `signatures` array.
const PARTNER_TEMPLATE: &str = "\r\n \t{\"version\" : \"2.0.0\",\t\"name\":\"partner-agent\",\n   \
\"description\":\"Caf\\u00e9 \\u2014 caf\u{e9} \\/ \\ud83d\\ude00 \\\"q\\\"\",\n   \
\"supportedInterfaces\":[{\"protocolVersion\":\"1.0\",\"url\":\"https://partner.test/a2a\",\"protocolBinding\":\"JSONRPC\"}],\n   \
\"capabilities\":{\"extensions\":[{\"uri\":\"https://partner.test/ext\",\"params\":{\"n\":1.0,\"e\":1e2,\"neg\":-0,\"f\":0.1000,\"big\":12345678901234567890}}]},\n   \
\"defaultOutputModes\":[\"text/plain\"],\"defaultInputModes\":[\"text/plain\"],\n   \
\"skills\":[{\"tags\":[\"t\"],\"id\":\"s1\",\"name\":\"S\",\"description\":\"d\"}],\n   \
\"signatures\":__SIGS__}\r\n";

fn partner_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn partner_jwks() -> Vec<Value> {
    vec![json!({
        "kty": "OKP", "crv": "Ed25519", "kid": "partner-1",
        "x": B64URL.encode(partner_key().verifying_key().as_bytes()),
    })]
}

/// The partner's signed card bytes: an EdDSA JWS over the RFC 8785 form of
/// the card without `signatures`, as the A2A specification signs a card.
fn partner_bytes() -> String {
    let unsigned: Value =
        serde_json::from_str(&PARTNER_TEMPLATE.replace("__SIGS__", "[]")).expect("template");
    let protected = B64URL.encode(br#"{"alg":"EdDSA","kid":"partner-1","typ":"JOSE"}"#);
    let payload = jws::document_payload(&unsigned).expect("payload");
    let input = format!("{protected}.{}", B64URL.encode(payload));
    let sig = B64URL.encode(partner_key().sign(input.as_bytes()).to_bytes());
    PARTNER_TEMPLATE.replace(
        "__SIGS__",
        &format!("[ {{\"signature\":\"{sig}\", \"protected\":\"{protected}\"}} ]"),
    )
}

/// The administrator's record of the card: what the control plane parsed,
/// beside the bytes.
fn parsed(raw: &str) -> Value {
    serde_json::from_str(raw).expect("parsed")
}

async fn seed(pool: &PgPool, t: &str, card_json: &Value, received: Option<&[u8]>) {
    common::seed_tenant(pool, t).await;
    common::seed_agent_card(pool, CARD, t, CARD_NAME).await;
    sqlx::query(
        "UPDATE agent_cards SET card_json = $2, received_card = $3, trust_tier = $4 WHERE id = $1",
    )
    .bind(CARD)
    .bind(card_json)
    .bind(received)
    .bind(if received.is_some() {
        "partner_signed"
    } else {
        "unsigned"
    })
    .execute(pool)
    .await
    .expect("card");
}

async fn set_received(pool: &PgPool, received: &[u8]) {
    sqlx::query("UPDATE agent_cards SET received_card = $2 WHERE id = $1")
        .bind(CARD)
        .bind(received)
        .execute(pool)
        .await
        .expect("received");
}

/// The raw discovery response.
async fn discover_raw(pool: &PgPool, t: &str) -> (StatusCode, Vec<u8>) {
    let state = common::build_test_state(pool.clone());
    let app = axum::Router::new().merge(routes::a2a::discovery_router().with_state(state));
    let req = Request::get(format!("/.well-known/agent-card/{t}/{CARD_NAME}"))
        .body(Body::empty())
        .expect("request");
    let resp = app.oneshot(req).await.expect("router");
    let status = resp.status();
    if status == StatusCode::OK {
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json"),
        );
    }
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body");
    (status, bytes.to_vec())
}

fn has_delegation_extension(card: &Value) -> bool {
    card["capabilities"]["extensions"]
        .as_array()
        .is_some_and(|e| {
            e.iter()
                .any(|x| x["uri"] == BRUTOR_DELEGATION_EXTENSION_URI)
        })
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_signed_partner_card_is_served_byte_for_byte_as_received(pool: PgPool) {
    let t = "t-rcv-bytes";
    let raw = partner_bytes();
    seed(&pool, t, &parsed(&raw), Some(raw.as_bytes())).await;

    for round in ["first (database)", "second (cache)"] {
        let (status, body) = discover_raw(&pool, t).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{round}: {}",
            String::from_utf8_lossy(&body)
        );
        let text = String::from_utf8(body.clone()).expect("UTF-8");
        // The card member's value is the received bytes, every one of them.
        let tail = format!("\"card\":{raw}}}");
        assert!(
            text.ends_with(&tail),
            "{round}: the card is not the bytes received:\n{text}"
        );
        assert_eq!(
            text.matches(raw.as_str()).count(),
            1,
            "{round}: received bytes appear once"
        );
        // The wrapper is still one JSON document with the registry identity.
        let doc: Value = serde_json::from_slice(&body).expect("one JSON document");
        assert_eq!(doc["id"], CARD);
        assert_eq!(doc["name"], CARD_NAME);
        assert_eq!(doc["trust_tier"], "partner_signed");
        assert_eq!(doc["a2a_version"], "1.0");
        assert_eq!(doc["card"], parsed(&raw));
        // Nothing of Brutor's is written into the partner's card.
        assert!(!has_delegation_extension(&doc["card"]), "{round}");
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_partners_signature_verifies_over_what_is_served(pool: PgPool) {
    let t = "t-rcv-jws";
    let raw = partner_bytes();
    // The administrator's record may differ from the received card (the
    // record is Brutor's); the served card is the partner's bytes.
    let mut record = parsed(&raw);
    record["description"] = json!("Brutor's own note");
    seed(&pool, t, &record, Some(raw.as_bytes())).await;
    let (status, body) = discover_raw(&pool, t).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).expect("json");
    let served = &doc["card"];
    let sigs: Vec<AgentCardSignature> =
        serde_json::from_value(served["signatures"].clone()).expect("signatures");
    assert_eq!(sigs.len(), 1);
    assert_eq!(
        jws::verify_document(served, &sigs[0], &partner_jwks()).expect("the partner's JWS"),
        "partner-1"
    );

    // Control: the same card as the translator would publish it (with the
    // delegation extension) no longer verifies, which is why it is not.
    let translated =
        brutor_gateway_core::services::a2a_v1::translator::translate_v03_to_v1(&parsed(&raw))
            .expect("translate");
    assert!(has_delegation_extension(&translated));
    assert!(jws::verify_document(&translated, &sigs[0], &partner_jwks()).is_err());
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_unsigned_imported_card_is_translated_as_before(pool: PgPool) {
    let t = "t-rcv-unsigned";
    let card = parsed(&PARTNER_TEMPLATE.replace("__SIGS__", "[]"));
    seed(&pool, t, &card, None).await;
    let (status, body) = discover_raw(&pool, t).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).expect("json");
    assert!(
        has_delegation_extension(&doc["card"]),
        "translated: {}",
        doc["card"]
    );
    assert_eq!(doc["card"]["name"], "partner-agent");
    assert_eq!(doc["trust_tier"], "unsigned");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn signatures_without_their_bytes_are_never_served(pool: PgPool) {
    // A partner card an administrator edited: the record still holds the
    // partner's signatures, but no received bytes; they no longer cover the
    // card, so the translated card carries none.
    let t = "t-rcv-stale";
    let mut card = parsed(&partner_bytes());
    card["description"] = json!("edited");
    seed(&pool, t, &card, None).await;
    let (status, body) = discover_raw(&pool, t).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).expect("json");
    assert!(has_delegation_extension(&doc["card"]));
    assert!(
        doc["card"]
            .get("signatures")
            .is_none_or(|s| s.as_array().is_some_and(|a| a.is_empty())),
        "stale signatures served: {}",
        doc["card"]
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn received_bytes_that_are_not_one_strict_card_are_not_published(pool: PgPool) {
    let t = "t-rcv-bad";
    let raw = partner_bytes();
    seed(&pool, t, &parsed(&raw), Some(raw.as_bytes())).await;
    let mut unknown = parsed(&raw);
    unknown["region"] = json!("eu-west-1");
    let bad: Vec<(&str, Vec<u8>)> = vec![
        ("not UTF-8", {
            let mut b = raw.as_bytes().to_vec();
            b.insert(5, 0xff);
            b
        }),
        ("a UTF-8 byte order mark", {
            let mut b = vec![0xef, 0xbb, 0xbf];
            b.extend_from_slice(raw.trim_start().as_bytes());
            b
        }),
        ("not JSON", b"{\"name\":".to_vec()),
        // A member named twice: serde_json would keep the last, a first-wins
        // verifier the first, so no two readers agree on the card.
        (
            "a member named twice at the top",
            raw.replacen("{\"version\" :", "{\"name\":\"other\",\"version\" :", 1)
                .into_bytes(),
        ),
        (
            "a member named twice in a nested object",
            raw.replacen("\"n\":1.0,", "\"n\":1.0,\"n\":2,", 1)
                .into_bytes(),
        ),
        (
            "a member named twice in an array's object",
            raw.replacen("\"id\":\"s1\",", "\"id\":\"s1\",\"id\":\"s2\",", 1)
                .into_bytes(),
        ),
        (
            "a number out of range",
            raw.replacen("\"n\":1.0,", "\"n\":1e400,", 1).into_bytes(),
        ),
        ("trailing data", format!("{raw} {{}}").into_bytes()),
        ("two documents", format!("{raw}{raw}").into_bytes()),
        ("a JSON array", format!("[{raw}]").into_bytes()),
        ("an unknown member", unknown.to_string().into_bytes()),
        ("empty", Vec::new()),
        ("whitespace only", b" \n".to_vec()),
    ];
    for (what, bytes) in bad {
        set_received(&pool, &bytes).await;
        let (status, body) = discover_raw(&pool, t).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{what}: {}",
            String::from_utf8_lossy(&body)
        );
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_disabled_or_revoked_received_card_is_not_published(pool: PgPool) {
    let t = "t-rcv-gate";
    let raw = partner_bytes();
    seed(&pool, t, &parsed(&raw), Some(raw.as_bytes())).await;
    sqlx::query("UPDATE agent_cards SET enabled = false WHERE id = $1")
        .bind(CARD)
        .execute(&pool)
        .await
        .expect("disable");
    assert_eq!(discover_raw(&pool, t).await.0, StatusCode::NOT_FOUND);
    sqlx::query(
        "UPDATE agent_cards SET enabled = true, trust_tier = 'revoked', revoked_at = now() WHERE id = $1",
    )
    .bind(CARD)
    .execute(&pool)
    .await
    .expect("revoke");
    assert_eq!(discover_raw(&pool, t).await.0, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_card_holds_received_bytes_or_its_tenants_signature_never_both(pool: PgPool) {
    let t = "t-rcv-both";
    let raw = partner_bytes();
    seed(&pool, t, &parsed(&raw), Some(raw.as_bytes())).await;
    let err = sqlx::query("UPDATE agent_cards SET signed_card_json = $2 WHERE id = $1")
        .bind(CARD)
        .bind(parsed(&raw))
        .execute(&pool)
        .await
        .expect_err("both kinds of signed document");
    assert!(
        err.to_string()
            .contains("ck_agent_cards_one_signed_document"),
        "{err}"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn members_that_differ_only_in_case_are_two_members(pool: PgPool) {
    // The control plane compares member names exactly; so does the gateway
    // here, or a card it admitted would never be published.
    let t = "t-rcv-case";
    let raw = partner_bytes().replacen("\"n\":1.0,", "\"n\":1.0,\"N\":2,", 1);
    seed(&pool, t, &parsed(&raw), Some(raw.as_bytes())).await;
    let (status, body) = discover_raw(&pool, t).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(
        String::from_utf8(body)
            .expect("UTF-8")
            .ends_with(&format!("\"card\":{raw}}}"))
    );
}

/// A row that says `partner_signed` without the bytes the partner signed:
/// what the control plane refuses to write, written around it.
async fn seed_partner_signed_without_bytes(pool: &PgPool, t: &str, require_signed: bool) {
    seed(pool, t, &parsed(&partner_bytes()), None).await;
    sqlx::query(
        "UPDATE agent_cards SET trust_tier = 'partner_signed', require_signed_cards = $2 WHERE id = $1",
    )
    .bind(CARD)
    .bind(require_signed)
    .execute(pool)
    .await
    .expect("partner_signed");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_partner_signature_is_never_claimed_for_a_card_served_translated(pool: PgPool) {
    let t = "t-rcv-claim";
    seed_partner_signed_without_bytes(&pool, t, false).await;
    let (status, body) = discover_raw(&pool, t).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let doc: Value = serde_json::from_slice(&body).expect("json");
    // Served translated, so nothing a partner signed is served, and the
    // wrapper does not say it was.
    assert!(has_delegation_extension(&doc["card"]));
    assert!(doc["card"].get("signatures").is_none(), "{}", doc["card"]);
    assert_eq!(doc["trust_tier"], "unsigned");
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_card_served_translated_never_satisfies_a_required_signature(pool: PgPool) {
    let t = "t-rcv-require";
    seed_partner_signed_without_bytes(&pool, t, true).await;
    let (status, body) = discover_raw(&pool, t).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "{}",
        String::from_utf8_lossy(&body)
    );
    // Every A2A surface reads the card's trust from the cache: none of them
    // takes the claim without the bytes.
    let state = common::build_test_state(pool.clone());
    let cached = state
        .agent_card_cache
        .get_by_name(t, CARD_NAME)
        .await
        .expect("cache")
        .expect("card");
    assert_eq!(cached.trust_tier, "unsigned");

    // Control: with the bytes, the same rule is satisfied.
    set_received(&pool, partner_bytes().as_bytes()).await;
    assert_eq!(discover_raw(&pool, t).await.0, StatusCode::OK);
}
