// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Azure Key Vault and Managed HSM: an RSA key wraps the roots with
//! `wrapKey` (RSA-OAEP-256) and unwraps them with `unwrapKey`. The key never
//! leaves the vault; an `RSA-HSM` key (Premium vault, Managed HSM) never
//! leaves its HSM.
//!
//! `wrapKey` binds no additional data, so the value wrapped is
//! `root ‖ SHA-256(aad)` and the unwrap checks the digest: a wrapped root
//! moved to another version's record does not unwrap. RSA-OAEP is
//! non-malleable, so the digest cannot be altered without the key.
//!
//! A key reference is the key's URL with the version `wrapKey` used; the
//! backend trusts every version of the configured key (a rotation in Key
//! Vault makes a new version, and the old one still unwraps) and of the
//! keys listed as previous.
//!
//! The vault's token audience is discovered the way Azure's SDKs do: the
//! first request is unauthenticated, and the vault answers 401 with a
//! `WWW-Authenticate` challenge naming its resource. The resource must be
//! the vault's own domain (or a parent of it), so a vault URL cannot draw a
//! token for another service. Entra ID tokens: a client secret, a client
//! certificate (an RS256 client assertion), a federated token file
//! (workload identity) or the managed identity (App Service and Container
//! Apps through `IDENTITY_ENDPOINT`, elsewhere the instance metadata
//! service).

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::http::{Http, Token, TokenCache, expires_in, field};
use super::uri::AzureKeyId;
use super::{AZURE_KEY_VAULT, AzureCredential, AzureKeyVaultSettings, Connect, jwt};
use crate::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey, probe_round_trip,
};
use crate::secret::SecretBytes;
use crate::signing::{self, KeyCreator, KeySigner, NewSigningKey, PublicKey, SigningAlgorithm};

/// The Key Vault REST API version.
pub const API_VERSION: &str = "7.4";
/// The wrap algorithm.
pub const ALGORITHM: &str = "RSA-OAEP-256";
/// The instance metadata service's token endpoint. Plain HTTP by design:
/// Azure serves IMDS only over HTTP, on the link-local address, from inside the
/// host (the request never leaves it); it has no HTTPS endpoint.
const IMDS_URL: &str = "http://169.254.169.254/metadata/identity/oauth2/token";

/// The value `wrapKey` wraps for `plaintext` bound to `aad`.
pub fn bound_value(plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut v = plaintext.to_vec();
    v.extend_from_slice(&crate::crypto::sha256(aad));
    v
}

/// The plaintext of an unwrapped bound value, if it is bound to `aad`.
pub fn unbind(value: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if value.len() < 32 {
        return None;
    }
    let (plain, digest) = value.split_at(value.len() - 32);
    crate::crypto::equal(digest, &crate::crypto::sha256(aad)).then(|| plain.to_vec())
}

/// The scope a challenge names, if its resource is the vault's own domain
/// or a parent of it. `vault_host` is the host (and port) of the vault URL.
pub fn challenge_scope(challenge: &str, vault_host: &str) -> Option<String> {
    let params = challenge.trim().strip_prefix("Bearer")?.trim();
    let mut found = HashMap::new();
    for part in params.split(',') {
        if let Some((k, v)) = part.trim().split_once('=') {
            found.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').to_owned(),
            );
        }
    }
    let scope = match (found.get("scope"), found.get("resource")) {
        (Some(s), _) => s.clone(),
        (None, Some(r)) => format!("{}/.default", r.trim_end_matches('/')),
        _ => return None,
    };
    let resource = scope.strip_suffix("/.default").unwrap_or(&scope);
    let host = resource
        .strip_prefix("https://")?
        .split('/')
        .next()?
        .to_ascii_lowercase();
    let vault = vault_host.to_ascii_lowercase();
    (!host.is_empty() && (vault == host || vault.ends_with(&format!(".{host}")))).then_some(scope)
}

/// The Azure Key Vault backend.
pub struct AzureKeyVault {
    settings: AzureKeyVaultSettings,
    key: AzureKeyId,
    trusted: Vec<AzureKeyId>,
    http: Http,
    /// The token scope of each vault, from its challenge.
    scopes: tokio::sync::Mutex<HashMap<String, String>>,
    /// The token of each scope.
    tokens: tokio::sync::Mutex<HashMap<String, std::sync::Arc<TokenCache>>>,
}

impl std::fmt::Debug for AzureKeyVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureKeyVault")
            .field("key", &self.key.full())
            .field("credential", &self.settings.credential)
            .finish_non_exhaustive()
    }
}

impl AzureKeyVault {
    /// The backend of `settings`.
    pub fn connect(
        settings: AzureKeyVaultSettings,
        connect: &Connect,
    ) -> Result<Self, BackendError> {
        let http = Http::new(AZURE_KEY_VAULT, connect)?;
        let key = AzureKeyId::parse(&settings.key_id)
            .ok_or_else(|| http.refused(&settings.key_id, "not a key URL"))?;
        let mut trusted: Vec<AzureKeyId> = settings
            .previous
            .iter()
            .filter_map(|p| AzureKeyId::parse(p))
            .collect();
        trusted.push(AzureKeyId {
            version: None,
            ..key.clone()
        });
        Ok(Self {
            settings,
            key,
            trusted,
            http,
            scopes: tokio::sync::Mutex::new(HashMap::new()),
            tokens: tokio::sync::Mutex::new(HashMap::new()),
        })
    }

    fn check_trusted(&self, key_ref: &str) -> Result<AzureKeyId, BackendError> {
        let id = AzureKeyId::parse(key_ref)
            .ok_or_else(|| self.http.refused(key_ref, "not a key URL"))?;
        if self.trusted.iter().any(|t| t.covers(&id)) {
            return Ok(id);
        }
        Err(self.http.refused(
            key_ref,
            format!(
                "the key is neither the configured one ({}) nor listed in BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS",
                self.key.versionless()
            ),
        ))
    }

    /// The token scope of `vault`, from its challenge (asked once).
    async fn scope(&self, id: &AzureKeyId) -> Result<String, BackendError> {
        if let Some(s) = self.scopes.lock().await.get(&id.vault) {
            return Ok(s.clone());
        }
        let probe = format!("{}?api-version={API_VERSION}", id.versionless());
        let (status, challenge, body) = self
            .http
            .send(self.http.client.get(probe), &id.full())
            .await?;
        if status != reqwest::StatusCode::UNAUTHORIZED {
            return Err(self.http.status_error(&id.full(), status, &body));
        }
        let host = id.vault.trim_start_matches("https://");
        let scope = challenge
            .as_deref()
            .and_then(|c| challenge_scope(c, host))
            .ok_or_else(|| {
                self.http.refused(
                    &id.full(),
                    "the vault's authentication challenge names no resource of its own domain",
                )
            })?;
        self.scopes
            .lock()
            .await
            .insert(id.vault.clone(), scope.clone());
        Ok(scope)
    }

    async fn token(&self, scope: &str, key_ref: &str) -> Result<String, BackendError> {
        let cache = self
            .tokens
            .lock()
            .await
            .entry(scope.to_owned())
            .or_insert_with(Default::default)
            .clone();
        cache
            .get(|| self.fetch_token(scope.to_owned(), key_ref.to_owned()))
            .await
    }

    async fn clear_token(&self, scope: &str) {
        if let Some(c) = self.tokens.lock().await.get(scope) {
            c.clear().await;
        }
    }

    async fn fetch_token(&self, scope: String, key_ref: String) -> Result<Token, BackendError> {
        let http = &self.http;
        let authority = &self.settings.authority_host;
        let token_of = |v: &Value| -> Result<Token, BackendError> {
            let t = field(v, "/access_token")
                .ok_or_else(|| http.refused(&key_ref, "the token answer has no access_token"))?;
            Ok(Token::new(t.to_owned(), expires_in(v)))
        };
        let assertion_grant = |tenant: &str, client: &str, assertion: String| {
            http.client
                .post(format!("{authority}/{tenant}/oauth2/v2.0/token"))
                .form(&[
                    ("grant_type", "client_credentials".to_owned()),
                    ("client_id", client.to_owned()),
                    ("scope", scope.clone()),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
                    ),
                    ("client_assertion", assertion),
                ])
        };
        let request = match &self.settings.credential {
            AzureCredential::ClientSecret {
                tenant_id,
                client_id,
                secret,
            } => http
                .client
                .post(format!("{authority}/{tenant_id}/oauth2/v2.0/token"))
                .form(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id.as_str()),
                    ("client_secret", secret.as_str()),
                    ("scope", scope.as_str()),
                ]),
            AzureCredential::ClientCertificate {
                tenant_id,
                client_id,
                file,
            } => {
                let pem = std::fs::read_to_string(file).map_err(|_| {
                    http.refused(&key_ref, format!("{} does not read", file.display()))
                })?;
                let key = jwt::rsa_key(&pem).map_err(|why| http.refused(&key_ref, why))?;
                let cert = jwt::pem_blocks(&pem, "CERTIFICATE")
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        http.refused(&key_ref, "the certificate file holds no CERTIFICATE")
                    })?;
                let now = crate::now();
                let jti: String = crate::secret::random_bytes(16)
                    .map_err(|e| http.refused(&key_ref, e.to_string()))?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let audience = format!("{authority}/{tenant_id}/oauth2/v2.0/token");
                let assertion = jwt::sign_rs256(
                    &key,
                    &json!({"alg": "RS256", "typ": "JWT", "x5t": jwt::x5t_sha1(&cert), "x5t#S256": jwt::x5t_s256(&cert)}),
                    &json!({"aud": audience, "iss": client_id, "sub": client_id, "jti": jti, "nbf": now, "iat": now, "exp": now + 600}),
                )
                .map_err(|why| http.refused(&key_ref, why))?;
                assertion_grant(tenant_id, client_id, assertion)
            }
            AzureCredential::FederatedToken {
                tenant_id,
                client_id,
                file,
            } => {
                let assertion = std::fs::read_to_string(file)
                    .map_err(|_| {
                        http.refused(
                            &key_ref,
                            format!("the federated token file {} does not read", file.display()),
                        )
                    })?
                    .trim()
                    .to_owned();
                assertion_grant(tenant_id, client_id, assertion)
            }
            AzureCredential::ManagedIdentity {
                client_id,
                endpoint,
            } => {
                let resource = scope.strip_suffix("/.default").unwrap_or(&scope).to_owned();
                let mut query = vec![("resource", resource)];
                if let Some(c) = client_id {
                    query.push(("client_id", c.clone()));
                }
                match endpoint {
                    Some((url, header)) => {
                        query.push(("api-version", "2019-08-01".into()));
                        http.client
                            .get(url)
                            .query(&query)
                            .header("X-IDENTITY-HEADER", header)
                    }
                    None => {
                        query.push(("api-version", "2018-02-01".into()));
                        http.client
                            .get(IMDS_URL)
                            .query(&query)
                            .header("Metadata", "true")
                    }
                }
            }
        };
        let v = http.json(request, &key_ref).await?;
        token_of(&v)
    }

    /// A Key Vault call on `id`, authenticated, once more with a fresh
    /// token when the token was refused.
    /// A Key Vault call on `id` (`operation` appended to its path), once
    /// more with a fresh token when the token was refused: the status and
    /// the body, whatever the status. A body is POSTed, or sent with
    /// `method` when one is given.
    async fn call_raw(
        &self,
        method: Option<reqwest::Method>,
        id: &AzureKeyId,
        operation: Option<&str>,
        body: Option<&Value>,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), BackendError> {
        let key_ref = id.full();
        let scope = self.scope(id).await?;
        let url = match operation {
            Some(op) => format!("{}/{op}?api-version={API_VERSION}", id.full()),
            None => format!("{}?api-version={API_VERSION}", id.full()),
        };
        for attempt in 0..2 {
            let token = self.token(&scope, &key_ref).await?;
            let req = match (body, &method) {
                (Some(b), Some(m)) => self.http.client.request(m.clone(), &url).json(b),
                (Some(b), None) => self.http.client.post(&url).json(b),
                (None, _) => self.http.client.get(&url),
            };
            let (status, _, bytes) = self.http.send(req.bearer_auth(&token), &key_ref).await?;
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.clear_token(&scope).await;
                continue;
            }
            return Ok((status, bytes));
        }
        Err(self
            .http
            .refused(&key_ref, "the access token was refused twice"))
    }

    /// [`Self::call_raw`] answered with 2xx and JSON.
    async fn call_with(
        &self,
        method: Option<reqwest::Method>,
        id: &AzureKeyId,
        operation: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value, BackendError> {
        let key_ref = id.full();
        let (status, bytes) = self.call_raw(method, id, operation, body).await?;
        if !status.is_success() {
            return Err(self.http.status_error(&key_ref, status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| self.http.refused(&key_ref, "the answer is not JSON"))
    }

    async fn call(
        &self,
        id: &AzureKeyId,
        operation: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value, BackendError> {
        self.call_with(None, id, operation, body).await
    }

    fn value(&self, key_ref: &str, v: &Value) -> Result<Vec<u8>, BackendError> {
        let text = field(v, "/value")
            .ok_or_else(|| self.http.refused(key_ref, "the answer has no value"))?;
        URL_SAFE_NO_PAD
            .decode(text.trim_end_matches('='))
            .map_err(|_| {
                self.http
                    .refused(key_ref, "the answer's value is not base64url")
            })
    }
}

#[async_trait::async_trait]
impl KeyBackend for AzureKeyVault {
    fn name(&self) -> &str {
        AZURE_KEY_VAULT
    }

    fn default_key_ref(&self) -> Option<String> {
        Some(self.key.full())
    }

    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        let mut id = self.check_trusted(key_ref)?;
        if id.version.is_none() {
            // wrapKey names a key version: the current one, asked for now.
            let current = self.call(&id, None, None).await?;
            let kid = field(&current, "/key/kid")
                .and_then(AzureKeyId::parse)
                .filter(|k| k.version.is_some() && id.covers(k))
                .ok_or_else(|| {
                    self.http
                        .refused(key_ref, "the key's current version is not named")
                })?;
            id = kid;
        }
        let body =
            json!({"alg": ALGORITHM, "value": URL_SAFE_NO_PAD.encode(bound_value(plaintext, aad))});
        let v = self.call(&id, Some("wrapkey"), Some(&body)).await?;
        let used =
            field(&v, "/kid").ok_or_else(|| self.http.refused(key_ref, "wrapKey named no key"))?;
        let used_id = AzureKeyId::parse(used)
            .filter(|u| u.version.is_some() && id.covers(u))
            .ok_or_else(|| {
                self.http
                    .refused(key_ref, format!("wrapKey used another key ({used})"))
            })?;
        Ok(WrappedKey {
            backend: AZURE_KEY_VAULT.into(),
            key_ref: used_id.full(),
            blob: self.value(key_ref, &v)?,
        })
    }

    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        let key_ref = &wrapped.key_ref;
        if wrapped.backend != AZURE_KEY_VAULT {
            return Err(self
                .http
                .refused(key_ref, format!("it names the backend {}", wrapped.backend)));
        }
        let id = self.check_trusted(key_ref)?;
        if id.version.is_none() {
            return Err(self
                .http
                .refused(key_ref, "the key reference names no key version"));
        }
        let body = json!({"alg": ALGORITHM, "value": URL_SAFE_NO_PAD.encode(&wrapped.blob)});
        let v = self.call(&id, Some("unwrapkey"), Some(&body)).await?;
        let value = self.value(key_ref, &v)?;
        unbind(&value, aad).map(SecretBytes::new).ok_or_else(|| {
            self.http.refused(
                key_ref,
                "the unwrapped value is bound to another key id (altered, or moved)",
            )
        })
    }

    async fn health(&self) -> BackendHealth {
        let key = Some(self.key.full());
        let v = match self.call(&self.key, None, None).await {
            Ok(v) => v,
            Err(e) => {
                return BackendHealth::unhealthy(
                    AZURE_KEY_VAULT,
                    key,
                    Protection::Unknown,
                    e.to_string(),
                );
            }
        };
        let kty = field(&v, "/key/kty").unwrap_or("unknown");
        let protection = if kty.ends_with("-HSM") {
            Protection::Hsm
        } else {
            Protection::Software
        };
        let ops: Vec<&str> = v
            .pointer("/key/key_ops")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mut problems = Vec::new();
        if !kty.starts_with("RSA") {
            problems.push(format!("the key type is {kty}, not RSA or RSA-HSM"));
        }
        if !(ops.contains(&"wrapKey") && ops.contains(&"unwrapKey")) {
            problems.push("the key does not permit wrapKey and unwrapKey".to_owned());
        }
        if v.pointer("/attributes/enabled") != Some(&Value::Bool(true)) {
            problems.push("the key is not enabled".to_owned());
        }
        if v.pointer("/attributes/exportable") == Some(&Value::Bool(true)) {
            problems.push("the key is exportable: its material could leave the vault".to_owned());
        }
        if !problems.is_empty() {
            return BackendHealth::unhealthy(AZURE_KEY_VAULT, key, protection, problems.join("; "));
        }
        match probe_round_trip(self, &self.key.full()).await {
            Ok(()) => BackendHealth::healthy(
                AZURE_KEY_VAULT,
                key,
                protection,
                format!(
                    "enabled {kty} key, current version {}, signed in by {}",
                    field(&v, "/key/kid")
                        .and_then(|k| k.rsplit('/').next())
                        .unwrap_or("?"),
                    self.settings.credential.kind()
                ),
            ),
            Err(e) => BackendHealth::unhealthy(AZURE_KEY_VAULT, key, protection, e.to_string()),
        }
    }

    fn signer(&self) -> Option<&dyn KeySigner> {
        Some(self)
    }

    fn creator(&self) -> Option<&dyn KeyCreator> {
        Some(self)
    }
}

/// Signing keys are created in the vault of the keyring's key, P-256 only
/// (Key Vault has no Ed25519), with the keyring key's protection: `EC-HSM`
/// beside an `RSA-HSM` key, `EC` beside an `RSA` one. A key's reference
/// names its version. Retiring one disables that version
/// (`enabled: false`): its public half stays readable, it signs nothing
/// more.
#[async_trait::async_trait]
impl KeyCreator for AzureKeyVault {
    fn location(&self) -> String {
        format!("Azure Key Vault {}", self.key.vault)
    }

    async fn create_signing_key(&self, key: &NewSigningKey) -> Result<PublicKey, BackendError> {
        key.check(AZURE_KEY_VAULT)?;
        if key.algorithm != SigningAlgorithm::EcdsaP256Sha256 {
            return Err(self.http.refused(
                &key.name,
                "Key Vault creates P-256 signing keys only (it has no Ed25519)",
            ));
        }
        let configured = self.call(&self.key, None, None).await?;
        let hsm = field(&configured, "/key/kty").is_some_and(|k| k.ends_with("-HSM"));
        let id = AzureKeyId {
            vault: self.key.vault.clone(),
            name: key.name.clone(),
            version: None,
        };
        // A create of a name that exists makes a new version of that key.
        let (status, bytes) = self.call_raw(None, &id, None, None).await?;
        if status.is_success() {
            return Err(self
                .http
                .refused(&id.full(), "a key of this name exists already"));
        }
        if status != reqwest::StatusCode::NOT_FOUND {
            return Err(self.http.status_error(&id.full(), status, &bytes));
        }
        let tags: serde_json::Map<String, Value> = key
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        let v = self
            .call(
                &id,
                Some("create"),
                Some(&json!({
                    "kty": if hsm { "EC-HSM" } else { "EC" },
                    "crv": "P-256",
                    "key_ops": ["sign", "verify"],
                    "attributes": {"enabled": true},
                    "tags": tags,
                })),
            )
            .await?;
        let kid = field(&v, "/key/kid")
            .ok_or_else(|| self.http.refused(&id.full(), "the created key has no kid"))?
            .to_owned();
        if AzureKeyId::parse(&kid).and_then(|k| k.version).is_none() {
            return Err(self
                .http
                .refused(&kid, "the created key's kid names no version"));
        }
        self.public_key(&kid).await
    }

    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError> {
        let id = AzureKeyId::parse(key_ref)
            .filter(|k| k.version.is_some())
            .ok_or_else(|| self.http.refused(key_ref, "not a key URL with its version"))?;
        self.call_with(
            Some(reqwest::Method::PATCH),
            &id,
            None,
            Some(&json!({"attributes": {"enabled": false}})),
        )
        .await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl KeySigner for AzureKeyVault {
    /// `key_ref` is a key URL with its version; P-256 (`EC`, `EC-HSM`) only:
    /// Key Vault has no Ed25519.
    async fn public_key(&self, key_ref: &str) -> Result<PublicKey, BackendError> {
        let id = AzureKeyId::parse(key_ref)
            .ok_or_else(|| self.http.refused(key_ref, "not a key URL"))?;
        let v = self.call(&id, None, None).await?;
        if !field(&v, "/key/kty").is_some_and(|k| k == "EC" || k == "EC-HSM")
            || field(&v, "/key/crv") != Some("P-256")
        {
            return Err(self.http.refused(key_ref, "the key is not a P-256 EC key"));
        }
        let coord = |name: &str| -> Result<Vec<u8>, BackendError> {
            field(&v, &format!("/key/{name}"))
                .and_then(|t| URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')).ok())
                .filter(|b| b.len() == 32)
                .ok_or_else(|| {
                    self.http
                        .refused(key_ref, format!("the key's {name} is not 32 bytes"))
                })
        };
        let mut point = vec![0x04];
        point.extend(coord("x")?);
        point.extend(coord("y")?);
        let spki = signing::p256_spki(&point)
            .ok_or_else(|| self.http.refused(key_ref, "the point does not encode"))?;
        Ok(PublicKey {
            key_ref: field(&v, "/key/kid").unwrap_or(key_ref).to_owned(),
            algorithm: SigningAlgorithm::EcdsaP256Sha256,
            spki_der: spki,
        })
    }

    async fn sign(
        &self,
        key_ref: &str,
        algorithm: SigningAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        if algorithm != SigningAlgorithm::EcdsaP256Sha256 {
            return Err(self.http.refused(
                key_ref,
                "Key Vault signs with ECDSA P-256 only (it has no Ed25519)",
            ));
        }
        let id = AzureKeyId::parse(key_ref)
            .ok_or_else(|| self.http.refused(key_ref, "not a key URL"))?;
        let digest = crate::crypto::sha256(message);
        let v = self
            .call(
                &id,
                Some("sign"),
                Some(&json!({"alg": "ES256", "value": URL_SAFE_NO_PAD.encode(digest)})),
            )
            .await?;
        let sig = self.value(key_ref, &v)?;
        if sig.len() != 64 {
            return Err(self
                .http
                .refused(key_ref, "the ES256 signature is not 64 bytes"));
        }
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bound_value_carries_the_aad_digest() {
        let v = bound_value(b"root", b"aad-a");
        assert_eq!(v.len(), 4 + 32);
        assert_eq!(unbind(&v, b"aad-a").as_deref(), Some(&b"root"[..]));
        assert!(unbind(&v, b"aad-b").is_none());
        assert!(unbind(&v[..10], b"aad-a").is_none());
    }

    #[test]
    fn challenges_must_name_the_vaults_own_domain() {
        let c = r#"Bearer authorization="https://login.microsoftonline.com/t", resource="https://vault.azure.net""#;
        assert_eq!(
            challenge_scope(c, "brutor.vault.azure.net").as_deref(),
            Some("https://vault.azure.net/.default")
        );
        assert_eq!(challenge_scope(c, "evil.example.net"), None);
        let s = r#"Bearer authorization="https://login.microsoftonline.com/t", scope="https://managedhsm.azure.net/.default""#;
        assert_eq!(
            challenge_scope(s, "h.managedhsm.azure.net").as_deref(),
            Some("https://managedhsm.azure.net/.default")
        );
        assert_eq!(
            challenge_scope(
                r#"Bearer resource="https://localhost:8443""#,
                "localhost:8443"
            )
            .as_deref(),
            Some("https://localhost:8443/.default")
        );
        assert_eq!(challenge_scope(r#"Basic realm="x""#, "localhost"), None);
        assert_eq!(
            challenge_scope(
                r#"Bearer resource="https://vault.azure.net""#,
                "notvault.azure.net"
            ),
            None
        );
    }
}
