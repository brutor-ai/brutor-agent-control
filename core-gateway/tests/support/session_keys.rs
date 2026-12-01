// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Session tokens for the tests: one ES256 key of each issuer (the control
//! plane's administrators' sessions, the Portal's), generated once per test
//! process (no private key is committed), installed in a test state's
//! session issuer keys ([`install`]) and used to mint sessions ([`mint`]).

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use brutor_gateway_core::services::session_issuer_keys::{
    CORE_GATEWAY_AUDIENCE, IssuerKey, KeyAlgorithm, KeyRow, KeyStatus, SessionIssuer,
    SessionIssuerKeys, thumbprint,
};
use serde_json::{Value, json};

/// One test key of an issuer.
pub struct TestKey {
    pub public: IssuerKey,
    pub encoding: jsonwebtoken::EncodingKey,
    /// The PKCS#8 DER of the private key (to seal it into a key row).
    pub pkcs8: Vec<u8>,
}

/// A fresh P-256 key, generated at test time with rcgen (a dev-dependency of
/// both workspaces, on the aws-lc-rs provider): its PKCS#8 DER, its public
/// JWK, and a signer of ES256 JWS signatures.
pub struct EcKey {
    pub pkcs8: Vec<u8>,
    pub jwk: Value,
    pub encoding: jsonwebtoken::EncodingKey,
}

impl EcKey {
    pub fn generate() -> Self {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let pkcs8 = pair.serialize_der();
        // The uncompressed point: 0x04 ‖ x ‖ y.
        let point = pair.public_key_raw();
        assert_eq!(
            (point.len(), point[0]),
            (65, 0x04),
            "an uncompressed P-256 point"
        );
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
        });
        Self {
            encoding: jsonwebtoken::EncodingKey::from_ec_der(&pkcs8),
            pkcs8,
            jwk,
        }
    }

    /// The base64url ES256 signature (r ‖ s) of `input`.
    pub fn sign(&self, input: &str) -> String {
        jsonwebtoken::crypto::sign(
            input.as_bytes(),
            &self.encoding,
            jsonwebtoken::Algorithm::ES256,
        )
        .expect("an ES256 signature")
    }
}

/// A fresh ES256 key of `issuer` in `status`.
pub fn generate(issuer: SessionIssuer, status: KeyStatus, retire_after: Option<i64>) -> TestKey {
    let ec = EcKey::generate();
    let jwk = ec.jwk.clone();
    let kid = thumbprint(jwk.as_object().unwrap()).unwrap();
    let id = format!("tik-{}", &kid[..12]);
    let public = IssuerKey::from_row(KeyRow {
        id: &id,
        issuer,
        kid: &kid,
        algorithm: KeyAlgorithm::Es256,
        status,
        public_jwk: &jwk,
        activate_at: None,
        retire_after,
    })
    .unwrap();
    TestKey {
        public,
        encoding: ec.encoding,
        pkcs8: ec.pkcs8,
    }
}

/// The process's two test keys: `(admin, portal)`.
pub fn keys() -> &'static (TestKey, TestKey) {
    static KEYS: OnceLock<(TestKey, TestKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        (
            generate(SessionIssuer::ControlPlane, KeyStatus::Active, None),
            generate(SessionIssuer::Portal, KeyStatus::Active, None),
        )
    })
}

/// The test keys, as a gateway holds them.
pub fn session_keys() -> SessionIssuerKeys {
    SessionIssuerKeys::from_keys(vec![keys().0.public.clone(), keys().1.public.clone()])
}

/// Make `keys` (a state's) verify with the test keys.
pub fn install(keys: &SessionIssuerKeys) {
    keys.install(vec![
        self::keys().0.public.clone(),
        self::keys().1.public.clone(),
    ]);
}

/// A session token of `claims`, signed with the key `key`, its issuer's
/// header type and `kid`, with `iss`, `aud` and, when the claims have none,
/// `iat` (a `jti` only when the claims carry one: a session without one is a
/// case of its own).
pub fn mint_with(key: &TestKey, claims: Value) -> String {
    let issuer = key.public.issuer;
    let mut body = claims;
    let object = body.as_object_mut().expect("claims are an object");
    // An absent claim, as a serialised `None` is.
    object.retain(|_, v| !v.is_null());
    object
        .entry("iss")
        .or_insert_with(|| Value::from(issuer.iss()));
    object
        .entry("aud")
        .or_insert_with(|| json!([CORE_GATEWAY_AUDIENCE]));
    object
        .entry("iat")
        .or_insert_with(|| Value::from(brutor_time::UtcDateTime::now().unix_seconds()));
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(key.public.kid.clone());
    header.typ = Some(issuer.header_typ().to_owned());
    jsonwebtoken::encode(&header, &body, &key.encoding).expect("a test session token")
}

/// A session token of `claims`, signed with the test key of the issuer its
/// `typ` names (the control plane's for any other).
pub fn mint(claims: impl serde::Serialize) -> String {
    let claims = serde_json::to_value(claims).expect("claims");
    let key = match claims.get("typ").and_then(Value::as_str) {
        Some("portal") => &keys().1,
        _ => &keys().0,
    };
    mint_with(key, claims)
}

/// Store `key` as its issuer's `issuer_signing_keys` row, `active`, with its
/// private key sealed under `encryption` for the row (as the Control Plane
/// writes one): what a gateway that signs the issuer's sessions (the
/// Enterprise Portal's sign-in) reads.
pub async fn seed_signing_key(
    pool: &sqlx::PgPool,
    encryption: &brutor_gateway_core::services::encryption::EncryptionService,
    key: &TestKey,
) {
    use base64::engine::general_purpose::STANDARD;
    use brutor_gateway_core::services::session_issuer_keys::private_key_context;
    let issuer = key.public.issuer;
    let body = STANDARD.encode(&key.pkcs8);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    let sealed = encryption
        .encrypt_for(
            brutor_gateway_core::services::encryption::Purpose::IssuerSigningKey,
            &private_key_context(issuer, &key.public.kid),
            &pem,
        )
        .expect("the test key sealed for its row");
    sqlx::query(
        "INSERT INTO issuer_signing_keys (id, issuer, jose_typ, session_typ, max_token_lifetime_secs, \
           kid, algorithm, public_jwk, private_key_encrypted, status, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, 'ES256', $7, $8, 'active', 'test') \
         ON CONFLICT DO NOTHING",
    )
    .bind(&key.public.id)
    .bind(issuer.name())
    .bind(issuer.header_typ())
    .bind(issuer.token_type())
    .bind(i32::try_from(issuer.max_token_lifetime_secs()).unwrap())
    .bind(&key.public.kid)
    .bind(Value::Object(key.public.public_jwk.clone()))
    .bind(sealed)
    .execute(pool)
    .await
    .expect("an issuer signing key row");
}
