// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The REST backends against the providers' APIs as recorded in
//! `vectors/api-contract-v1.json` (the Control Plane's contract tests read
//! the same file): a server answers as Cloud KMS, Google's token services
//! and Entra ID answer, and refuses every request whose method, path,
//! authorization, fields or checksums are not what the API takes.
//!
//! Cloud KMS has no emulator: this is its contract test, beside the live
//! scenario. Entra ID's token flows (client secret, certificate assertion,
//! federated token) run against Lowkey Vault for the vault itself, so they
//! need its fixture (see `providers_emulated.rs`).

#![cfg(all(feature = "gcp-kms", feature = "azure-key-vault"))]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use brutor_keyring::keyring::root_aad;
use brutor_keyring::providers::crc32c::crc32c;
use brutor_keyring::providers::{self, Connect, gcp_kms::GcpKms};
use brutor_keyring::{BackendError, KeyBackend, Protection};
use serde_json::{Value, json};

fn contract() -> Value {
    serde_json::from_str(include_str!("../vectors/api-contract-v1.json")).unwrap()
}

#[derive(Default)]
struct Mock {
    kek: Vec<u8>,
    rsa_public: Vec<u8>,
    token: String,
    /// Answer every KMS call with this status and body.
    fail: Option<(u16, Value)>,
    /// Answer encrypt with a ciphertext checksum that does not match.
    tamper: bool,
    calls: Vec<String>,
}

type Shared = Arc<Mutex<Mock>>;

fn err(status: u16, why: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        Json(json!({"error": {"code": status, "message": why, "status": "INVALID_ARGUMENT"}})),
    )
        .into_response()
}

fn aead(kek: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, kek).unwrap())
}

fn verify_rs256(public: &[u8], jwt: &str) -> Option<Value> {
    let (input, sig) = jwt.rsplit_once('.')?;
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
        .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).ok()?)
        .ok()?;
    let claims = input.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()
}

/// A body field's CRC32C the request gave matches the field.
fn crc_ok(body: &Value, crc_field: &str, data_field: &str) -> bool {
    let data = body[data_field]
        .as_str()
        .and_then(|d| STANDARD.decode(d).ok());
    let crc = body[crc_field].as_str().and_then(|c| c.parse::<u32>().ok());
    matches!((data, crc), (Some(d), Some(c)) if crc32c(&d) == c)
}

async fn kms(
    State(m): State<Shared>,
    Path(rest): Path<String>,
    headers: HeaderMap,
    body: Option<Json<Value>>,
) -> Response {
    let c = contract();
    let gcp = &c["gcp_kms"];
    let key = gcp["key"].as_str().unwrap();
    let mut m = m.lock().unwrap();
    m.calls.push(rest.clone());
    if headers.get("authorization").and_then(|v| v.to_str().ok())
        != Some(&format!("Bearer {}", m.token))
    {
        return err(401, "Request had invalid authentication credentials.");
    }
    if let Some((status, body)) = &m.fail {
        return (StatusCode::from_u16(*status).unwrap(), Json(body.clone())).into_response();
    }
    let (name, verb) = match rest.split_once(':') {
        Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
        None => (rest.clone(), None),
    };
    if name != key {
        return err(404, "CryptoKey not found.");
    }
    let Some(verb) = verb else {
        return Json(gcp["responses"]["get"].clone()).into_response();
    };
    let Some(Json(body)) = body else {
        return err(400, "no body");
    };
    let spec = &gcp["requests"][verb.as_str()];
    for field in spec["required"].as_array().unwrap() {
        if body.get(field.as_str().unwrap()).is_none() {
            return err(400, &format!("missing {field}"));
        }
    }
    for (crc_field, data_field) in spec["crc"].as_object().unwrap() {
        if !crc_ok(&body, crc_field, data_field.as_str().unwrap()) {
            return err(
                400,
                &format!(
                    "The checksum in field {crc_field} did not match the data in field {data_field}."
                ),
            );
        }
    }
    let aad = STANDARD
        .decode(body["additionalAuthenticatedData"].as_str().unwrap())
        .unwrap();
    let k = aead(&m.kek);
    match verb.as_str() {
        "encrypt" => {
            let mut data = STANDARD
                .decode(body["plaintext"].as_str().unwrap())
                .unwrap();
            let nonce = [7u8; NONCE_LEN];
            k.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut data,
            )
            .unwrap();
            let mut ct = nonce.to_vec();
            ct.extend(data);
            let mut r = gcp["responses"]["encrypt"].clone();
            r["ciphertext"] = json!(STANDARD.encode(&ct));
            r["ciphertextCrc32c"] = json!((crc32c(&ct) ^ u32::from(m.tamper)).to_string());
            Json(r).into_response()
        }
        "decrypt" => {
            let ct = STANDARD
                .decode(body["ciphertext"].as_str().unwrap())
                .unwrap();
            if ct.len() < NONCE_LEN + 16 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(gcp["responses"]["decrypt_failed"].clone()),
                )
                    .into_response();
            }
            let mut data = ct[NONCE_LEN..].to_vec();
            let nonce = Nonce::try_assume_unique_for_key(&ct[..NONCE_LEN]).unwrap();
            match k.open_in_place(nonce, Aad::from(&aad), &mut data) {
                Ok(plain) => {
                    let plain = plain.to_vec();
                    let mut r = gcp["responses"]["decrypt"].clone();
                    r["plaintext"] = json!(STANDARD.encode(&plain));
                    r["plaintextCrc32c"] = json!(crc32c(&plain).to_string());
                    Json(r).into_response()
                }
                Err(_) => (
                    StatusCode::BAD_REQUEST,
                    Json(gcp["responses"]["decrypt_failed"].clone()),
                )
                    .into_response(),
            }
        }
        _ => err(400, "unknown method"),
    }
}

async fn google_token(
    State(m): State<Shared>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let c = contract();
    let spec = &c["google_oauth"]["jwt_bearer"];
    let m = m.lock().unwrap();
    let grant = form.get("grant_type").map(String::as_str);
    let ok = match grant {
        Some("urn:ietf:params:oauth:grant-type:jwt-bearer") => form
            .get("assertion")
            .and_then(|a| verify_rs256(&m.rsa_public, a))
            .is_some_and(|claims| {
                spec["assertion_claims"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|k| claims.get(k.as_str().unwrap()).is_some())
                    && claims["scope"] == spec["scope"]
                    && claims["iss"] == "brl-keyring@brl-contract.iam.gserviceaccount.com"
            }),
        Some("refresh_token") => {
            form.get("refresh_token").map(String::as_str) == Some("contract-refresh-token")
        }
        _ => false,
    };
    if !ok {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "error_description": "Invalid JWT Signature."})),
        )
            .into_response();
    }
    let mut r = spec["response"].clone();
    r["access_token"] = json!(m.token);
    Json(r).into_response()
}

async fn sts(State(m): State<Shared>, Form(form): Form<HashMap<String, String>>) -> Response {
    let c = contract();
    let spec = &c["google_oauth"]["sts"];
    for (k, v) in spec["form"].as_object().unwrap() {
        if form.get(k).map(String::as_str) != v.as_str() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid_request", "error_description": format!("bad {k}")})),
            )
                .into_response();
        }
    }
    if form.get("subject_token").map(String::as_str) != Some("github-oidc-token")
        || !form.contains_key("audience")
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant", "error_description": "The subject token is invalid."}))).into_response();
    }
    let mut r = spec["response"].clone();
    r["access_token"] = json!("federated-token");
    let _ = m;
    Json(r).into_response()
}

async fn impersonate(
    State(m): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer federated-token")
        || body["scope"] != json!(["https://www.googleapis.com/auth/cloudkms"])
    {
        return err(403, "The caller does not have permission");
    }
    let c = contract();
    let mut r = c["google_oauth"]["generate_access_token"]["response"].clone();
    r["accessToken"] = json!(m.lock().unwrap().token);
    Json(r).into_response()
}

async fn subject(headers: HeaderMap) -> Response {
    if headers.get("authorization").and_then(|v| v.to_str().ok())
        != Some("Bearer runner-request-token")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"count": 1, "value": "github-oidc-token"})).into_response()
}

async fn serve(state: Shared) -> String {
    let app = Router::new()
        .route("/kms/v1/{*rest}", get(kms).post(kms))
        .route("/token", post(google_token))
        .route("/v1/token", post(sts))
        .route("/iam/v1/projects/-/serviceAccounts/{sa}", post(impersonate))
        .route("/subject", get(subject))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

struct Fixture {
    base: String,
    state: Shared,
    dir: std::path::PathBuf,
    rsa_pem: String,
}

async fn fixture() -> Fixture {
    let rsa = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let pkcs8 = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&rsa).unwrap();
    let state = Arc::new(Mutex::new(Mock {
        kek: vec![9u8; 32],
        rsa_public: rsa.public_key().as_ref().to_vec(),
        token: "contract-access-token".into(),
        ..Default::default()
    }));
    let base = serve(state.clone()).await;
    let dir = std::env::temp_dir().join(format!(
        "k2-contract-{}",
        brutor_keyring::secret::random_bytes(4)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    Fixture {
        base,
        state,
        dir,
        rsa_pem: pem("PRIVATE KEY", pkcs8.as_ref()),
    }
}

fn settings(f: &Fixture, credentials: Option<Value>) -> providers::GcpKmsSettings {
    let file = credentials.map(|c| {
        let path = f.dir.join("credentials.json");
        std::fs::write(&path, c.to_string()).unwrap();
        path
    });
    providers::GcpKmsSettings {
        key: contract()["gcp_kms"]["key"].as_str().unwrap().to_owned(),
        endpoint: format!("{}/kms", f.base),
        credentials_file: file,
        previous: vec![],
    }
}

async fn round_trip(backend: &GcpKms) {
    let key = backend.default_key_ref().unwrap();
    let aad = root_aad("kr-contract001");
    let w = backend.wrap(&key, &[5u8; 32], &aad).await.unwrap();
    assert_eq!(w.key_ref, key);
    assert_eq!(
        backend.unwrap(&w, &aad).await.unwrap().as_slice(),
        &[5u8; 32]
    );
    let other = backend
        .unwrap(&w, &root_aad("kr-contract002"))
        .await
        .unwrap_err();
    assert!(
        matches!(&other, BackendError::Refused { reason, .. } if reason.contains("Decryption failed")),
        "{other}"
    );
}

#[tokio::test]
async fn cloud_kms_with_a_service_account_key() {
    let f = fixture().await;
    let creds = json!({
        "type": "service_account", "project_id": "brl-contract", "private_key_id": "0",
        "private_key": f.rsa_pem, "client_email": "brl-keyring@brl-contract.iam.gserviceaccount.com",
        "token_uri": format!("{}/token", f.base),
    });
    let backend = GcpKms::connect(settings(&f, Some(creds)), &Connect::default()).unwrap();
    round_trip(&backend).await;
    let h = backend.health().await;
    assert!(h.healthy, "{h:?}");
    assert_eq!(h.protection, Protection::Hsm);
    assert!(
        h.detail.contains("primary version 3") && h.detail.contains("service account"),
        "{h:?}"
    );
    std::fs::remove_dir_all(&f.dir).ok();
}

#[tokio::test]
async fn cloud_kms_with_an_authorized_user() {
    let f = fixture().await;
    let creds = json!({"type": "authorized_user", "client_id": "c", "client_secret": "s",
                       "refresh_token": "contract-refresh-token", "token_uri": format!("{}/token", f.base)});
    let backend = GcpKms::connect(settings(&f, Some(creds)), &Connect::default()).unwrap();
    round_trip(&backend).await;
    std::fs::remove_dir_all(&f.dir).ok();
}

#[tokio::test]
async fn cloud_kms_by_workload_identity_federation() {
    let f = fixture().await;
    let creds = json!({
        "type": "external_account",
        "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/brl-live/providers/github",
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": format!("{}/v1/token", f.base),
        "service_account_impersonation_url": format!("{}/iam/v1/projects/-/serviceAccounts/brl-keyring@brl-contract.iam.gserviceaccount.com:generateAccessToken", f.base),
        "credential_source": {"url": format!("{}/subject", f.base), "headers": {"Authorization": "Bearer runner-request-token"},
                              "format": {"type": "json", "subject_token_field_name": "value"}},
    });
    let backend = GcpKms::connect(settings(&f, Some(creds)), &Connect::default()).unwrap();
    round_trip(&backend).await;
    assert!(
        backend
            .health()
            .await
            .detail
            .contains("workload identity federation")
    );
    std::fs::remove_dir_all(&f.dir).ok();
}

#[tokio::test]
async fn cloud_kms_answers_are_checked() {
    let f = fixture().await;
    let backend = GcpKms::with_fixed_token(
        settings(&f, None),
        &Connect::default(),
        "contract-access-token",
    )
    .unwrap();
    let key = backend.default_key_ref().unwrap();
    // A ciphertext whose checksum does not match: altered on the way.
    f.state.lock().unwrap().tamper = true;
    let e = backend.wrap(&key, &[1u8; 32], b"a").await.unwrap_err();
    assert!(e.to_string().contains("checksum"), "{e}");
    f.state.lock().unwrap().tamper = false;
    // A refusal is refused; quota is unavailable (a retry may help).
    let c = contract();
    f.state.lock().unwrap().fail =
        Some((403, c["gcp_kms"]["responses"]["permission_denied"].clone()));
    let e = backend.wrap(&key, &[1u8; 32], b"a").await.unwrap_err();
    assert!(
        matches!(&e, BackendError::Refused { reason, .. } if reason.contains("cloudkms.cryptoKeyVersions.useToEncrypt")),
        "{e}"
    );
    f.state.lock().unwrap().fail = Some((429, c["gcp_kms"]["responses"]["quota"].clone()));
    assert!(matches!(
        backend.wrap(&key, &[1u8; 32], b"a").await,
        Err(BackendError::Unavailable { .. })
    ));
    let h = backend.health().await;
    assert!(!h.healthy && h.protection == Protection::Unknown, "{h:?}");
    f.state.lock().unwrap().fail = None;
    // An untrusted key is refused before any call.
    let calls = f.state.lock().unwrap().calls.len();
    let untrusted = brutor_keyring::WrappedKey {
        backend: "gcp-kms".into(),
        key_ref: "projects/x/locations/y/keyRings/z/cryptoKeys/attacker".into(),
        blob: vec![1; 40],
    };
    assert!(
        backend
            .unwrap(&untrusted, b"a")
            .await
            .unwrap_err()
            .to_string()
            .contains("neither the configured")
    );
    assert_eq!(f.state.lock().unwrap().calls.len(), calls);
    std::fs::remove_dir_all(&f.dir).ok();
}

#[tokio::test]
async fn a_wrong_token_is_refused_by_the_api() {
    let f = fixture().await;
    let backend =
        GcpKms::with_fixed_token(settings(&f, None), &Connect::default(), "another-token").unwrap();
    let e = backend
        .wrap(&backend.default_key_ref().unwrap(), &[1u8; 32], b"a")
        .await
        .unwrap_err();
    assert!(
        matches!(&e, BackendError::Refused { reason, .. } if reason.contains("401") || reason.contains("refused twice")),
        "{e}"
    );
}

// ── Entra ID token flows (the vault: Lowkey Vault) ──────────────────────

#[derive(Default)]
struct Authority {
    rsa_public: Vec<u8>,
    cert_der: Vec<u8>,
    grants: Vec<String>,
}

async fn entra_token(
    State(a): State<Arc<Mutex<Authority>>>,
    Path(tenant): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let c = contract();
    let mut a = a.lock().unwrap();
    let scope_ok = form.get("scope").is_some_and(|s| s.ends_with("/.default"));
    let ok = tenant == "contract-tenant"
        && scope_ok
        && form.get("client_id").map(String::as_str) == Some("contract-client")
        && match (
            form.get("client_secret"),
            form.get("client_assertion_type"),
            form.get("client_assertion"),
        ) {
            (Some(secret), None, None) => {
                a.grants.push("secret".into());
                secret == "contract-secret"
            }
            (None, Some(t), Some(assertion))
                if t == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" =>
            {
                if assertion == "federated-assertion-from-file" {
                    a.grants.push("federated".into());
                    true
                } else {
                    a.grants.push("certificate".into());
                    let header: Value = assertion
                        .split('.')
                        .next()
                        .and_then(|h| URL_SAFE_NO_PAD.decode(h).ok())
                        .and_then(|h| serde_json::from_slice(&h).ok())
                        .unwrap_or_default();
                    let thumb = aws_lc_rs::digest::digest(
                        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
                        &a.cert_der,
                    );
                    header["x5t"] == json!(URL_SAFE_NO_PAD.encode(thumb.as_ref()))
                        && verify_rs256(&a.rsa_public, assertion).is_some_and(|claims| {
                            c["entra"]["assertion_claims"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .all(|k| claims.get(k.as_str().unwrap()).is_some())
                                && claims["iss"] == "contract-client"
                                && claims["sub"] == "contract-client"
                                && claims["aud"].as_str().is_some_and(|aud| {
                                    aud.ends_with("/contract-tenant/oauth2/v2.0/token")
                                })
                        })
                }
            }
            _ => false,
        };
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(c["entra"]["invalid_client"].clone()),
        )
            .into_response();
    }
    let mut r = c["entra"]["response"].clone();
    r["access_token"] = json!("entra-access-token");
    Json(r).into_response()
}

#[tokio::test]
async fn key_vault_with_entra_client_credentials() {
    let (Ok(vault), Ok(ca)) = (
        std::env::var("BRUTOR_TEST_KEYRING_AZURE_VAULT"),
        std::env::var("BRUTOR_TEST_KEYRING_AZURE_CA"),
    ) else {
        if std::env::var("BRUTOR_TEST_KEYRING_BACKENDS").as_deref() == Ok("required") {
            panic!("BRUTOR_TEST_KEYRING_BACKENDS=required and Lowkey Vault is not set up");
        }
        eprintln!("SKIPPED: Lowkey Vault is not set up (BRUTOR_TEST_KEYRING_AZURE_VAULT, _CA)");
        return;
    };
    let pem_ca = std::fs::read(&ca).unwrap();
    let rsa = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let pkcs8 = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&rsa).unwrap();
    // The certificate is matched by its thumbprint; its DER is opaque here.
    let cert_der = b"contract client certificate (DER)".to_vec();
    let authority = Arc::new(Mutex::new(Authority {
        rsa_public: rsa.public_key().as_ref().to_vec(),
        cert_der: cert_der.clone(),
        ..Default::default()
    }));
    let app = Router::new()
        .route("/{tenant}/oauth2/v2.0/token", post(entra_token))
        .with_state(authority.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let admin = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&pem_ca).unwrap())
        .build()
        .unwrap();
    let name = format!(
        "entra-{}",
        brutor_keyring::secret::random_bytes(4)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let r = admin
        .post(format!("{vault}/keys/{name}/create?api-version=7.4"))
        .bearer_auth("emulator")
        .json(&json!({"kty": "RSA", "key_size": 2048, "key_ops": ["wrapKey", "unwrapKey", "encrypt", "decrypt"]}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let dir = std::env::temp_dir().join(format!("k2-entra-{name}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_file = dir.join("client.pem");
    std::fs::write(
        &cert_file,
        format!(
            "{}{}",
            pem("CERTIFICATE", &cert_der),
            pem("PRIVATE KEY", pkcs8.as_ref())
        ),
    )
    .unwrap();
    let token_file = dir.join("federated-token");
    std::fs::write(&token_file, "federated-assertion-from-file\n").unwrap();
    let connect = Connect {
        extra_roots_pem: Some(pem_ca),
    };
    let t = || "contract-tenant".to_owned();
    let cid = || "contract-client".to_owned();
    for credential in [
        providers::AzureCredential::ClientSecret {
            tenant_id: t(),
            client_id: cid(),
            secret: "contract-secret".into(),
        },
        providers::AzureCredential::ClientCertificate {
            tenant_id: t(),
            client_id: cid(),
            file: cert_file.clone(),
        },
        providers::AzureCredential::FederatedToken {
            tenant_id: t(),
            client_id: cid(),
            file: token_file.clone(),
        },
    ] {
        let kind = credential.kind();
        let backend = providers::azure_kv::AzureKeyVault::connect(
            providers::AzureKeyVaultSettings {
                key_id: format!("{vault}/keys/{name}"),
                authority_host: base.clone(),
                credential,
                previous: vec![],
            },
            &connect,
        )
        .unwrap();
        let w = backend
            .wrap(&backend.default_key_ref().unwrap(), &[3u8; 32], b"aad")
            .await
            .unwrap();
        assert_eq!(
            backend.unwrap(&w, b"aad").await.unwrap().as_slice(),
            &[3u8; 32],
            "{kind}"
        );
        assert!(backend.health().await.detail.contains(kind));
    }
    assert_eq!(
        authority.lock().unwrap().grants,
        vec!["secret", "certificate", "federated"]
    );
    let wrong = providers::azure_kv::AzureKeyVault::connect(
        providers::AzureKeyVaultSettings {
            key_id: format!("{vault}/keys/{name}"),
            authority_host: base.clone(),
            credential: providers::AzureCredential::ClientSecret {
                tenant_id: t(),
                client_id: cid(),
                secret: "wrong".into(),
            },
            previous: vec![],
        },
        &connect,
    )
    .unwrap();
    let e = wrong
        .wrap(&format!("{vault}/keys/{name}"), &[3u8; 32], b"aad")
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("AADSTS7000215") && !e.to_string().contains("wrong"),
        "{e}"
    );
    std::fs::remove_dir_all(&dir).ok();
}
