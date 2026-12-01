// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Google Cloud KMS: a symmetric `ENCRYPT_DECRYPT` CryptoKey wraps the roots
//! (`cryptoKeys.encrypt`) with the root AAD as additional authenticated
//! data, and unwraps them (`cryptoKeys.decrypt`), over the REST API. Every
//! call carries the CRC32C checksums Cloud KMS verifies, and every answer's
//! checksums are verified here, so a value altered on the way is refused
//! end to end. A key with protection level `HSM` never leaves Cloud HSM.
//!
//! Credentials: the file in `BRUTOR_KEYRING_GCP_CREDENTIALS_FILE`, one of a
//! service account key (the JWT bearer grant), an authorized user (refresh
//! token) or an external account (workload identity federation: a subject
//! token from a file or a URL, exchanged at Google's STS, optionally for a
//! service account's token); without a file, the metadata server (GCE,
//! GKE workload identity, Cloud Run).

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::crc32c::crc32c;
use super::http::{Http, Token, TokenCache, expires_in, field};
use super::{Connect, GCP_KMS, GcpKmsSettings, jwt};
use crate::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey, probe_round_trip,
};
use crate::secret::SecretBytes;
use crate::signing::{self, KeyCreator, KeySigner, NewSigningKey, PublicKey, SigningAlgorithm};

const KMS_SCOPE: &str = "https://www.googleapis.com/auth/cloudkms";
const PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

/// Where an external account's subject token comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SubjectSource {
    File {
        path: PathBuf,
        json_field: Option<String>,
    },
    Url {
        url: String,
        headers: Vec<(String, String)>,
        json_field: Option<String>,
    },
}

/// How the backend obtains its access token.
enum Credentials {
    ServiceAccount {
        email: String,
        key: aws_lc_rs::rsa::KeyPair,
        token_uri: String,
    },
    AuthorizedUser {
        client_id: String,
        client_secret: String,
        refresh_token: String,
        token_uri: String,
    },
    External {
        audience: String,
        subject_token_type: String,
        token_url: String,
        impersonation_url: Option<String>,
        source: SubjectSource,
    },
    Metadata,
    /// A fixed token (the contract tests).
    Fixed(String),
}

impl Credentials {
    fn kind(&self) -> &'static str {
        match self {
            Credentials::ServiceAccount { .. } => "service account",
            Credentials::AuthorizedUser { .. } => "authorized user",
            Credentials::External { .. } => "workload identity federation",
            Credentials::Metadata => "metadata server",
            Credentials::Fixed(_) => "fixed token",
        }
    }

    /// The credentials of a credentials file's JSON.
    fn from_json(text: &str) -> Result<Self, String> {
        let v: Value = serde_json::from_str(text)
            .map_err(|_| "the credentials file is not JSON".to_string())?;
        let s = |p: &str| field(&v, p).map(str::to_owned);
        match field(&v, "/type") {
            Some("service_account") => {
                let key = jwt::rsa_key(
                    &s("/private_key").ok_or("the service account key has no private_key")?,
                )?;
                Ok(Credentials::ServiceAccount {
                    email: s("/client_email")
                        .ok_or("the service account key has no client_email")?,
                    key,
                    token_uri: s("/token_uri")
                        .unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
                })
            }
            Some("authorized_user") => Ok(Credentials::AuthorizedUser {
                client_id: s("/client_id").ok_or("the authorized user has no client_id")?,
                client_secret: s("/client_secret")
                    .ok_or("the authorized user has no client_secret")?,
                refresh_token: s("/refresh_token")
                    .ok_or("the authorized user has no refresh_token")?,
                token_uri: s("/token_uri")
                    .unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
            }),
            Some("external_account") => {
                let cs = v
                    .get("credential_source")
                    .ok_or("the external account has no credential_source")?;
                if cs.get("environment_id").is_some() {
                    return Err("an AWS-sourced external account is not taken: on AWS, use AWS KMS, or a file- or URL-sourced subject token".into());
                }
                if cs.get("executable").is_some() {
                    return Err("an executable-sourced external account is not taken: the keyring runs no command; use a file- or URL-sourced subject token".into());
                }
                let json_field = match field(cs, "/format/type") {
                    Some("json") => Some(
                        field(cs, "/format/subject_token_field_name")
                            .ok_or("format json needs subject_token_field_name")?
                            .to_owned(),
                    ),
                    Some("text") | None => None,
                    Some(other) => {
                        return Err(format!(
                            "the subject token format {other} is not json or text"
                        ));
                    }
                };
                let source = if let Some(path) = field(cs, "/file") {
                    SubjectSource::File {
                        path: PathBuf::from(path),
                        json_field,
                    }
                } else if let Some(url) = field(cs, "/url") {
                    let headers = cs
                        .get("headers")
                        .and_then(Value::as_object)
                        .map(|h| {
                            h.iter()
                                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                                .collect()
                        })
                        .unwrap_or_default();
                    SubjectSource::Url {
                        url: url.to_owned(),
                        headers,
                        json_field,
                    }
                } else {
                    return Err(
                        "the external account's credential_source has neither file nor url".into(),
                    );
                };
                Ok(Credentials::External {
                    audience: s("/audience").ok_or("the external account has no audience")?,
                    subject_token_type: s("/subject_token_type")
                        .ok_or("the external account has no subject_token_type")?,
                    token_url: s("/token_url")
                        .unwrap_or_else(|| "https://sts.googleapis.com/v1/token".into()),
                    impersonation_url: s("/service_account_impersonation_url"),
                    source,
                })
            }
            other => Err(format!(
                "the credentials file's type {:?} is not service_account, authorized_user or external_account",
                other.unwrap_or("(none)")
            )),
        }
    }
}

/// The Cloud KMS backend.
pub struct GcpKms {
    settings: GcpKmsSettings,
    http: Http,
    credentials: Arc<Credentials>,
    tokens: TokenCache,
    trusted: Vec<String>,
}

impl std::fmt::Debug for GcpKms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpKms")
            .field("key", &self.settings.key)
            .field("credentials", &self.credentials.kind())
            .finish_non_exhaustive()
    }
}

fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

impl GcpKms {
    /// The backend of `settings`; its credentials file is read now.
    pub fn connect(settings: GcpKmsSettings, connect: &Connect) -> Result<Self, BackendError> {
        let http = Http::new(GCP_KMS, connect)?;
        let credentials = match &settings.credentials_file {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|_| {
                    http.refused(&settings.key, format!("{} does not read", path.display()))
                })?;
                Credentials::from_json(&text).map_err(|why| http.refused(&settings.key, why))?
            }
            None => Credentials::Metadata,
        };
        Ok(Self::with(settings, http, credentials))
    }

    /// A backend that sends `token` as its access token (the contract tests
    /// against a recorded API).
    #[doc(hidden)]
    pub fn with_fixed_token(
        settings: GcpKmsSettings,
        connect: &Connect,
        token: &str,
    ) -> Result<Self, BackendError> {
        let http = Http::new(GCP_KMS, connect)?;
        Ok(Self::with(
            settings,
            http,
            Credentials::Fixed(token.to_owned()),
        ))
    }

    fn with(settings: GcpKmsSettings, http: Http, credentials: Credentials) -> Self {
        let mut trusted = settings.previous.clone();
        trusted.push(settings.key.clone());
        Self {
            settings,
            http,
            credentials: Arc::new(credentials),
            tokens: TokenCache::default(),
            trusted,
        }
    }

    async fn token(&self) -> Result<String, BackendError> {
        let key = self.settings.key.clone();
        self.tokens.get(|| self.fetch_token(key)).await
    }

    async fn fetch_token(&self, key: String) -> Result<Token, BackendError> {
        let http = &self.http;
        let token_of = |v: &Value| -> Result<Token, BackendError> {
            let t = field(v, "/access_token")
                .ok_or_else(|| http.refused(&key, "the token answer has no access_token"))?;
            Ok(Token::new(t.to_owned(), expires_in(v)))
        };
        match self.credentials.as_ref() {
            Credentials::Fixed(t) => Ok(Token::new(t.clone(), 3600)),
            Credentials::Metadata => {
                let v = http
                    .json(
                        http.client
                            .get(format!("{METADATA_TOKEN_URL}?scopes={KMS_SCOPE}"))
                            .header("Metadata-Flavor", "Google"),
                        &key,
                    )
                    .await?;
                token_of(&v)
            }
            Credentials::ServiceAccount {
                email,
                key: rsa,
                token_uri,
            } => {
                let now = crate::now();
                let assertion = jwt::sign_rs256(
                    rsa,
                    &json!({"alg": "RS256", "typ": "JWT"}),
                    &json!({"iss": email, "scope": KMS_SCOPE, "aud": token_uri, "iat": now, "exp": now + 3600}),
                )
                .map_err(|why| http.refused(&key, why))?;
                let v = http
                    .json(
                        http.client.post(token_uri).form(&[
                            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                            ("assertion", assertion.as_str()),
                        ]),
                        &key,
                    )
                    .await?;
                token_of(&v)
            }
            Credentials::AuthorizedUser {
                client_id,
                client_secret,
                refresh_token,
                token_uri,
            } => {
                let v = http
                    .json(
                        http.client.post(token_uri).form(&[
                            ("grant_type", "refresh_token"),
                            ("client_id", client_id.as_str()),
                            ("client_secret", client_secret.as_str()),
                            ("refresh_token", refresh_token.as_str()),
                        ]),
                        &key,
                    )
                    .await?;
                token_of(&v)
            }
            Credentials::External {
                audience,
                subject_token_type,
                token_url,
                impersonation_url,
                source,
            } => {
                let subject = self.subject_token(source).await?;
                let scope = if impersonation_url.is_some() {
                    PLATFORM_SCOPE
                } else {
                    KMS_SCOPE
                };
                let v = http
                    .json(
                        http.client.post(token_url).form(&[
                            (
                                "grant_type",
                                "urn:ietf:params:oauth:grant-type:token-exchange",
                            ),
                            ("audience", audience.as_str()),
                            ("scope", scope),
                            (
                                "requested_token_type",
                                "urn:ietf:params:oauth:token-type:access_token",
                            ),
                            ("subject_token", subject.as_str()),
                            ("subject_token_type", subject_token_type.as_str()),
                        ]),
                        &key,
                    )
                    .await?;
                let federated = token_of(&v)?;
                let Some(url) = impersonation_url else {
                    return Ok(federated);
                };
                let v = http
                    .json(
                        http.client
                            .post(url)
                            .bearer_auth(&federated.value)
                            .json(&json!({"scope": [KMS_SCOPE], "lifetime": "3600s"})),
                        &key,
                    )
                    .await?;
                let t = field(&v, "/accessToken").ok_or_else(|| {
                    http.refused(&key, "generateAccessToken returned no accessToken")
                })?;
                Ok(Token::new(t.to_owned(), 3600))
            }
        }
    }

    async fn subject_token(&self, source: &SubjectSource) -> Result<String, BackendError> {
        let key = &self.settings.key;
        let (raw, json_field) = match source {
            SubjectSource::File { path, json_field } => (
                std::fs::read_to_string(path).map_err(|_| {
                    self.http.refused(
                        key,
                        format!("the subject token file {} does not read", path.display()),
                    )
                })?,
                json_field,
            ),
            SubjectSource::Url {
                url,
                headers,
                json_field,
            } => {
                let mut req = self.http.client.get(url);
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                let (status, _, body) = self.http.send(req, key).await?;
                if !status.is_success() {
                    return Err(self.http.status_error(key, status, &body));
                }
                (String::from_utf8_lossy(&body).into_owned(), json_field)
            }
        };
        let token = match json_field {
            Some(name) => serde_json::from_str::<Value>(&raw)
                .ok()
                .and_then(|v| v.get(name).and_then(Value::as_str).map(str::to_owned))
                .ok_or_else(|| {
                    self.http
                        .refused(key, format!("the subject token has no field {name}"))
                })?,
            None => raw.trim().to_owned(),
        };
        if token.is_empty() {
            return Err(self.http.refused(key, "the subject token is empty"));
        }
        Ok(token)
    }

    fn url(&self, name: &str, verb: Option<&str>) -> String {
        match verb {
            Some(v) => format!("{}/v1/{name}:{v}", self.settings.endpoint),
            None => format!("{}/v1/{name}", self.settings.endpoint),
        }
    }

    /// `body` to `name:verb` (POSTed, or sent with `method` when one is
    /// given; no body: a GET), once more with a fresh token when the token
    /// was refused: the status and the body, whatever the status.
    async fn call_raw(
        &self,
        method: Option<reqwest::Method>,
        name: &str,
        verb: Option<&str>,
        body: Option<&Value>,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), BackendError> {
        for attempt in 0..2 {
            let token = self.token().await?;
            let req = match (body, &method) {
                (Some(b), Some(m)) => self
                    .http
                    .client
                    .request(m.clone(), self.url(name, verb))
                    .json(b),
                (Some(b), None) => self.http.client.post(self.url(name, verb)).json(b),
                (None, _) => self.http.client.get(self.url(name, verb)),
            };
            let (status, _, bytes) = self.http.send(req.bearer_auth(&token), name).await?;
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.tokens.clear().await;
                continue;
            }
            return Ok((status, bytes));
        }
        Err(self
            .http
            .refused(name, "the access token was refused twice"))
    }

    /// [`Self::call_raw`] answered with 2xx and JSON.
    async fn call_with(
        &self,
        method: Option<reqwest::Method>,
        name: &str,
        verb: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value, BackendError> {
        let (status, bytes) = self.call_raw(method, name, verb, body).await?;
        if !status.is_success() {
            return Err(self.http.status_error(name, status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| self.http.refused(name, "the answer is not JSON"))
    }

    /// POST `body` to `name:verb` (no body: a GET).
    async fn call(
        &self,
        name: &str,
        verb: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value, BackendError> {
        self.call_with(None, name, verb, body).await
    }

    /// The key ring of the configured key.
    fn key_ring(&self) -> &str {
        self.settings
            .key
            .split_once("/cryptoKeys/")
            .map(|(ring, _)| ring)
            .unwrap_or(&self.settings.key)
    }

    fn check_trusted(&self, key_ref: &str) -> Result<(), BackendError> {
        if self.trusted.iter().any(|t| t == key_ref) {
            return Ok(());
        }
        Err(self.http.refused(
            key_ref,
            format!(
                "the key is neither the configured one ({}) nor listed in BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS",
                self.settings.key
            ),
        ))
    }

    fn crc_field(v: &Value, name: &str) -> Option<u32> {
        match v.get(name) {
            Some(Value::String(s)) => s.parse().ok(),
            Some(Value::Number(n)) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
            _ => None,
        }
    }

    fn decode(&self, key_ref: &str, v: &Value, name: &str) -> Result<Vec<u8>, BackendError> {
        let text = field(v, &format!("/{name}")).ok_or_else(|| {
            self.http
                .refused(key_ref, format!("the answer has no {name}"))
        })?;
        STANDARD.decode(text).map_err(|_| {
            self.http
                .refused(key_ref, format!("the answer's {name} is not base64"))
        })
    }
}

/// The protection of a Cloud KMS protection level.
fn protection_of(level: Option<&str>) -> Protection {
    match level {
        Some("HSM") => Protection::Hsm,
        Some("SOFTWARE") => Protection::Software,
        Some("EXTERNAL") | Some("EXTERNAL_VPC") => Protection::External,
        _ => Protection::Unknown,
    }
}

#[async_trait::async_trait]
impl KeyBackend for GcpKms {
    fn name(&self) -> &str {
        GCP_KMS
    }

    fn default_key_ref(&self) -> Option<String> {
        Some(self.settings.key.clone())
    }

    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        self.check_trusted(key_ref)?;
        let body = json!({
            "plaintext": b64(plaintext),
            "additionalAuthenticatedData": b64(aad),
            "plaintextCrc32c": crc32c(plaintext).to_string(),
            "additionalAuthenticatedDataCrc32c": crc32c(aad).to_string(),
        });
        let v = self.call(key_ref, Some("encrypt"), Some(&body)).await?;
        if v.get("verifiedPlaintextCrc32c") != Some(&Value::Bool(true))
            || v.get("verifiedAdditionalAuthenticatedDataCrc32c") != Some(&Value::Bool(true))
        {
            return Err(self
                .http
                .refused(key_ref, "Cloud KMS did not verify the request's checksums"));
        }
        let blob = self.decode(key_ref, &v, "ciphertext")?;
        if Self::crc_field(&v, "ciphertextCrc32c") != Some(crc32c(&blob)) {
            return Err(self.http.refused(
                key_ref,
                "the ciphertext's checksum does not match (altered on the way)",
            ));
        }
        let version = field(&v, "/name").unwrap_or_default();
        if !version.starts_with(&format!("{key_ref}/cryptoKeyVersions/")) {
            return Err(self.http.refused(
                key_ref,
                format!("encrypt answered for another key ({version})"),
            ));
        }
        Ok(WrappedKey {
            backend: GCP_KMS.into(),
            key_ref: key_ref.to_owned(),
            blob,
        })
    }

    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        let key_ref = &wrapped.key_ref;
        if wrapped.backend != GCP_KMS {
            return Err(self
                .http
                .refused(key_ref, format!("it names the backend {}", wrapped.backend)));
        }
        self.check_trusted(key_ref)?;
        let body = json!({
            "ciphertext": b64(&wrapped.blob),
            "additionalAuthenticatedData": b64(aad),
            "ciphertextCrc32c": crc32c(&wrapped.blob).to_string(),
            "additionalAuthenticatedDataCrc32c": crc32c(aad).to_string(),
        });
        let v = self.call(key_ref, Some("decrypt"), Some(&body)).await?;
        let plain = self.decode(key_ref, &v, "plaintext")?;
        if Self::crc_field(&v, "plaintextCrc32c") != Some(crc32c(&plain)) {
            return Err(self.http.refused(
                key_ref,
                "the plaintext's checksum does not match (altered on the way)",
            ));
        }
        Ok(SecretBytes::new(plain))
    }

    async fn health(&self) -> BackendHealth {
        let key = Some(self.settings.key.clone());
        let v = match self.call(&self.settings.key, None, None).await {
            Ok(v) => v,
            Err(e) => {
                return BackendHealth::unhealthy(GCP_KMS, key, Protection::Unknown, e.to_string());
            }
        };
        let protection = protection_of(field(&v, "/primary/protectionLevel"));
        let mut problems = Vec::new();
        if field(&v, "/purpose") != Some("ENCRYPT_DECRYPT") {
            problems.push(format!(
                "its purpose is {}, not ENCRYPT_DECRYPT",
                field(&v, "/purpose").unwrap_or("unknown")
            ));
        }
        if field(&v, "/primary/state") != Some("ENABLED") {
            problems.push(format!(
                "its primary version is {}",
                field(&v, "/primary/state").unwrap_or("missing")
            ));
        }
        if !problems.is_empty() {
            return BackendHealth::unhealthy(GCP_KMS, key, protection, problems.join("; "));
        }
        match probe_round_trip(self, &self.settings.key).await {
            Ok(()) => BackendHealth::healthy(
                GCP_KMS,
                key,
                protection,
                format!(
                    "ENCRYPT_DECRYPT key, primary version {} enabled ({}), signed in by {}",
                    field(&v, "/primary/name")
                        .and_then(|n| n.rsplit('/').next())
                        .unwrap_or("?"),
                    field(&v, "/primary/protectionLevel").unwrap_or("?"),
                    self.credentials.kind()
                ),
            ),
            Err(e) => BackendHealth::unhealthy(GCP_KMS, key, protection, e.to_string()),
        }
    }

    fn signer(&self) -> Option<&dyn KeySigner> {
        Some(self)
    }

    fn creator(&self) -> Option<&dyn KeyCreator> {
        Some(self)
    }
}

/// How long a created key version may stay `PENDING_GENERATION`.
const GENERATION_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Signing keys are created as CryptoKeys on the key ring of the keyring's
/// key (`ASYMMETRIC_SIGN`, `EC_SIGN_P256_SHA256` or `EC_SIGN_ED25519`),
/// with its protection level (`HSM` or `SOFTWARE`; an `EXTERNAL` keyring
/// key gets `HSM` signing keys, since an external key needs a key the
/// operator made in the external manager). A key's reference names its
/// version 1, once Cloud KMS has generated it. Retiring one disables that
/// version: its public half stays readable, it signs nothing more. Cloud
/// KMS bills each version while it is enabled or disabled.
#[async_trait::async_trait]
impl KeyCreator for GcpKms {
    fn location(&self) -> String {
        format!("Cloud KMS key ring {}", self.key_ring())
    }

    async fn create_signing_key(&self, key: &NewSigningKey) -> Result<PublicKey, BackendError> {
        key.check(GCP_KMS)?;
        let configured = self.call(&self.settings.key, None, None).await?;
        let level = match field(&configured, "/primary/protectionLevel")
            .or_else(|| field(&configured, "/versionTemplate/protectionLevel"))
        {
            Some("SOFTWARE") => "SOFTWARE",
            _ => "HSM",
        };
        let algorithm = match key.algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => "EC_SIGN_P256_SHA256",
            SigningAlgorithm::Ed25519 => "EC_SIGN_ED25519",
        };
        let labels: serde_json::Map<String, Value> = key
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        // A CryptoKey id that exists is refused by Cloud KMS (409).
        let crypto_key = format!("{}/cryptoKeys/{}", self.key_ring(), key.name);
        self.call(
            &format!("{}/cryptoKeys?cryptoKeyId={}", self.key_ring(), key.name),
            None,
            Some(&json!({
                "purpose": "ASYMMETRIC_SIGN",
                "versionTemplate": {"algorithm": algorithm, "protectionLevel": level},
                "labels": labels,
            })),
        )
        .await?;
        let version = format!("{crypto_key}/cryptoKeyVersions/1");
        let deadline = std::time::Instant::now() + GENERATION_WAIT;
        let mut pause = std::time::Duration::from_millis(250);
        loop {
            let v = self.call(&version, None, None).await?;
            match field(&v, "/state") {
                Some("ENABLED") => break,
                Some("PENDING_GENERATION") if std::time::Instant::now() < deadline => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(std::time::Duration::from_secs(4));
                }
                other => {
                    return Err(self.http.refused(
                        &version,
                        format!("the created version is {}", other.unwrap_or("missing")),
                    ));
                }
            }
        }
        let public = self.public_key(&version).await?;
        if public.algorithm != key.algorithm {
            return Err(self
                .http
                .refused(&version, "the created key has another algorithm"));
        }
        Ok(public)
    }

    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError> {
        if !key_ref.contains("/cryptoKeyVersions/") {
            return Err(self.http.refused(key_ref, "not a CryptoKeyVersion"));
        }
        self.call_with(
            Some(reqwest::Method::PATCH),
            &format!("{key_ref}?updateMask=state"),
            None,
            Some(&json!({"state": "DISABLED"})),
        )
        .await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl KeySigner for GcpKms {
    /// `key_ref` is a CryptoKeyVersion (`…/cryptoKeyVersions/<n>`).
    async fn public_key(&self, key_ref: &str) -> Result<PublicKey, BackendError> {
        let v = self
            .call(&format!("{key_ref}/publicKey"), None, None)
            .await?;
        let pem = field(&v, "/pem")
            .ok_or_else(|| self.http.refused(key_ref, "getPublicKey returned no pem"))?;
        if Self::crc_field(&v, "pemCrc32c") != Some(crc32c(pem.as_bytes())) {
            return Err(self
                .http
                .refused(key_ref, "the public key's checksum does not match"));
        }
        let algorithm = match field(&v, "/algorithm") {
            Some("EC_SIGN_P256_SHA256") => SigningAlgorithm::EcdsaP256Sha256,
            Some("EC_SIGN_ED25519") => SigningAlgorithm::Ed25519,
            other => {
                return Err(self.http.refused(
                    key_ref,
                    format!(
                        "the algorithm {other:?} is not EC_SIGN_P256_SHA256 or EC_SIGN_ED25519"
                    ),
                ));
            }
        };
        let spki = jwt::pem_blocks(pem, "PUBLIC KEY")
            .into_iter()
            .next()
            .ok_or_else(|| self.http.refused(key_ref, "the pem holds no PUBLIC KEY"))?;
        if signing::spki_algorithm(&spki) != Some(algorithm) {
            return Err(self
                .http
                .refused(key_ref, "the public key does not match its algorithm"));
        }
        Ok(PublicKey {
            key_ref: key_ref.to_owned(),
            algorithm,
            spki_der: spki,
        })
    }

    async fn sign(
        &self,
        key_ref: &str,
        algorithm: SigningAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let (body, verified) = match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => {
                let digest = crate::crypto::sha256(message);
                (
                    json!({"digest": {"sha256": b64(&digest)}, "digestCrc32c": crc32c(&digest).to_string()}),
                    "verifiedDigestCrc32c",
                )
            }
            SigningAlgorithm::Ed25519 => (
                json!({"data": b64(message), "dataCrc32c": crc32c(message).to_string()}),
                "verifiedDataCrc32c",
            ),
        };
        let v = self
            .call(key_ref, Some("asymmetricSign"), Some(&body))
            .await?;
        if v.get(verified) != Some(&Value::Bool(true)) {
            return Err(self
                .http
                .refused(key_ref, "Cloud KMS did not verify the request's checksum"));
        }
        let sig = self.decode(key_ref, &v, "signature")?;
        if Self::crc_field(&v, "signatureCrc32c") != Some(crc32c(&sig)) {
            return Err(self
                .http
                .refused(key_ref, "the signature's checksum does not match"));
        }
        match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => signing::ecdsa_der_to_fixed(&sig, 32)
                .ok_or_else(|| self.http.refused(key_ref, "the ECDSA signature is not DER")),
            SigningAlgorithm::Ed25519 if sig.len() == 64 => Ok(sig),
            SigningAlgorithm::Ed25519 => Err(self
                .http
                .refused(key_ref, "the Ed25519 signature is not 64 bytes")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_files_are_read_by_type() {
        let ext = r#"{"type":"external_account","audience":"//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/g",
            "subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":"https://sts.googleapis.com/v1/token",
            "credential_source":{"url":"https://token.example/id","headers":{"Authorization":"Bearer x"},
            "format":{"type":"json","subject_token_field_name":"value"}}}"#;
        let c = Credentials::from_json(ext).unwrap();
        assert_eq!(c.kind(), "workload identity federation");
        let Credentials::External {
            source:
                SubjectSource::Url {
                    json_field,
                    headers,
                    ..
                },
            ..
        } = c
        else {
            panic!()
        };
        assert_eq!(json_field.as_deref(), Some("value"));
        assert_eq!(headers.len(), 1);
        for (bad, why) in [
            (
                r#"{"type":"external_account","audience":"a","subject_token_type":"t","credential_source":{"environment_id":"aws1"}}"#,
                "AWS-sourced",
            ),
            (
                r#"{"type":"external_account","audience":"a","subject_token_type":"t","credential_source":{"executable":{"command":"x"}}}"#,
                "executable",
            ),
            (
                r#"{"type":"impersonated_service_account"}"#,
                "is not service_account",
            ),
            ("nope", "not JSON"),
        ] {
            let err = Credentials::from_json(bad).err().unwrap();
            assert!(err.contains(why), "{err}");
        }
        let user =
            r#"{"type":"authorized_user","client_id":"c","client_secret":"s","refresh_token":"r"}"#;
        assert_eq!(
            Credentials::from_json(user).unwrap().kind(),
            "authorized user"
        );
    }

    #[test]
    fn protection_levels_map() {
        assert_eq!(protection_of(Some("HSM")), Protection::Hsm);
        assert_eq!(protection_of(Some("SOFTWARE")), Protection::Software);
        assert_eq!(protection_of(Some("EXTERNAL_VPC")), Protection::External);
        assert_eq!(protection_of(None), Protection::Unknown);
    }
}
