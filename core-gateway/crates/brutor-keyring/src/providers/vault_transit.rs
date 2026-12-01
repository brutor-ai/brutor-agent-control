// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! HashiCorp Vault Transit (and OpenBao, its API): a Transit key wraps the
//! roots (`encrypt`) with the root AAD as `associated_data`, and unwraps
//! them (`decrypt`). The key must be an AEAD key (`aes256-gcm96`,
//! `chacha20-poly1305`) that is not exportable: its material never leaves
//! Vault. A Vault Enterprise managed key keeps it in an HSM.
//!
//! The blob is Vault's ciphertext string (`vault:v<n>:…`), which names the
//! key version; a rotation of the Transit key keeps old versions decrypting
//! (down to its `min_decryption_version`), and a re-wrap moves the roots to
//! the latest version.
//!
//! Log-in: a token, a token file (Vault Agent's sink, read on every log-in),
//! AppRole (role id and a secret id file) or Kubernetes (the pod's service
//! account token). A token from a log-in is renewed by logging in again
//! before its lease ends, and once more when Vault refuses it.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::http::{Http, Token, TokenCache, field};
use super::{Connect, VAULT_TRANSIT, VaultAuth, VaultTransitSettings, vault_transit_ref_parts};
use crate::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey, probe_round_trip,
};
use crate::secret::SecretBytes;
use crate::signing::{self, KeyCreator, KeySigner, NewSigningKey, PublicKey, SigningAlgorithm};

/// The key types whose encryption binds associated data.
pub const AEAD_TYPES: [&str; 3] = ["aes256-gcm96", "aes128-gcm96", "chacha20-poly1305"];

/// The Vault Transit backend.
pub struct VaultTransit {
    settings: VaultTransitSettings,
    key_ref: String,
    trusted: Vec<String>,
    http: Http,
    tokens: TokenCache,
    /// The algorithm of each signing key used.
    signing_types: tokio::sync::Mutex<std::collections::HashMap<String, SigningAlgorithm>>,
}

impl std::fmt::Debug for VaultTransit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultTransit")
            .field("key_ref", &self.key_ref)
            .field("auth", &self.settings.auth)
            .finish_non_exhaustive()
    }
}

impl VaultTransit {
    /// The backend of `settings`.
    pub fn connect(
        settings: VaultTransitSettings,
        connect: &Connect,
    ) -> Result<Self, BackendError> {
        let http = Http::new(VAULT_TRANSIT, connect)?;
        let key_ref = format!("{}/keys/{}", settings.mount, settings.key);
        let mut trusted = settings.previous.clone();
        trusted.push(key_ref.clone());
        Ok(Self {
            settings,
            key_ref,
            trusted,
            http,
            tokens: TokenCache::default(),
            signing_types: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v1/{path}", self.settings.addr)
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut req = self.http.client.request(method, self.url(path));
        if let Some(ns) = &self.settings.namespace {
            req = req.header("X-Vault-Namespace", ns);
        }
        req
    }

    fn read_file(&self, path: &std::path::Path, what: &str) -> Result<String, BackendError> {
        let text = std::fs::read_to_string(path).map_err(|_| {
            self.http.refused(
                &self.key_ref,
                format!("the {what} file {} does not read", path.display()),
            )
        })?;
        let text = text.trim().to_owned();
        if text.is_empty() {
            return Err(self.http.refused(
                &self.key_ref,
                format!("the {what} file {} is empty", path.display()),
            ));
        }
        Ok(text)
    }

    async fn token(&self) -> Result<String, BackendError> {
        self.tokens.get(|| self.log_in()).await
    }

    async fn log_in(&self) -> Result<Token, BackendError> {
        let (mount, body) = match &self.settings.auth {
            // A static token is used as it is; Vault says when it expires.
            VaultAuth::Token(t) => return Ok(Token::new(t.clone(), 3600)),
            // Re-read at each log-in: the agent rotates it.
            VaultAuth::TokenFile(path) => {
                return Ok(Token::new(self.read_file(path, "token")?, 60 * 6));
            }
            VaultAuth::AppRole {
                mount,
                role_id,
                secret_id_file,
            } => (
                mount,
                json!({"role_id": role_id, "secret_id": self.read_file(secret_id_file, "AppRole secret id")?}),
            ),
            VaultAuth::Kubernetes {
                mount,
                role,
                token_file,
            } => (
                mount,
                json!({"role": role, "jwt": self.read_file(token_file, "Kubernetes service account token")?}),
            ),
        };
        let v = self
            .http
            .json(
                self.request(reqwest::Method::POST, &format!("auth/{mount}/login"))
                    .json(&body),
                &self.key_ref,
            )
            .await?;
        let token = field(&v, "/auth/client_token").ok_or_else(|| {
            self.http
                .refused(&self.key_ref, "the log-in answer has no client_token")
        })?;
        let lease = v
            .pointer("/auth/lease_duration")
            .and_then(Value::as_u64)
            .unwrap_or(3600);
        // Log in again at two thirds of the lease (the cache refreshes
        // five minutes before the time given here).
        Ok(Token::new(token.to_owned(), (lease * 2 / 3).max(301)))
    }

    /// A Transit call, once more after a fresh log-in when the token was
    /// refused (403 is Vault's answer to an expired or revoked token): the
    /// status and the body, whatever the status.
    async fn call_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), BackendError> {
        for attempt in 0..2 {
            let token = self.token().await?;
            let mut req = self
                .request(method.clone(), path)
                .header("X-Vault-Token", token);
            if let Some(b) = body {
                req = req.json(b);
            }
            let (status, _, bytes) = self.http.send(req, &self.key_ref).await?;
            let renewable = !matches!(self.settings.auth, VaultAuth::Token(_));
            if status == reqwest::StatusCode::FORBIDDEN && attempt == 0 && renewable {
                self.tokens.clear().await;
                continue;
            }
            return Ok((status, bytes));
        }
        Err(self.http.refused(
            &self.key_ref,
            "Vault refused the token after a fresh log-in",
        ))
    }

    /// A Transit call answered with 2xx and JSON (an empty 204 reads as
    /// `null`).
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, BackendError> {
        let (status, bytes) = self.call_raw(method, path, body).await?;
        if !status.is_success() {
            return Err(self.http.status_error(&self.key_ref, status, &bytes));
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| self.http.refused(&self.key_ref, "the answer is not JSON"))
    }

    fn parts<'a>(&self, key_ref: &'a str) -> Result<(&'a str, &'a str), BackendError> {
        if !self.trusted.iter().any(|t| t == key_ref) {
            return Err(self.http.refused(
                key_ref,
                format!(
                    "the key is neither the configured one ({}) nor listed in BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS",
                    self.key_ref
                ),
            ));
        }
        vault_transit_ref_parts(key_ref)
            .ok_or_else(|| self.http.refused(key_ref, "not <mount>/keys/<name>"))
    }
}

#[async_trait::async_trait]
impl KeyBackend for VaultTransit {
    fn name(&self) -> &str {
        VAULT_TRANSIT
    }

    fn default_key_ref(&self) -> Option<String> {
        Some(self.key_ref.clone())
    }

    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        let (mount, name) = self.parts(key_ref)?;
        let v = self
            .call(
                reqwest::Method::POST,
                &format!("{mount}/encrypt/{name}"),
                Some(&json!({"plaintext": STANDARD.encode(plaintext), "associated_data": STANDARD.encode(aad)})),
            )
            .await?;
        let ciphertext = field(&v, "/data/ciphertext")
            .filter(|c| c.starts_with("vault:v"))
            .ok_or_else(|| {
                self.http
                    .refused(key_ref, "encrypt returned no vault:v… ciphertext")
            })?;
        Ok(WrappedKey {
            backend: VAULT_TRANSIT.into(),
            key_ref: key_ref.to_owned(),
            blob: ciphertext.as_bytes().to_vec(),
        })
    }

    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        let key_ref = &wrapped.key_ref;
        if wrapped.backend != VAULT_TRANSIT {
            return Err(self
                .http
                .refused(key_ref, format!("it names the backend {}", wrapped.backend)));
        }
        let (mount, name) = self.parts(key_ref)?;
        let ciphertext = std::str::from_utf8(&wrapped.blob)
            .ok()
            .filter(|c| c.starts_with("vault:v"))
            .ok_or_else(|| {
                self.http
                    .refused(key_ref, "the wrapped root is not a vault:v… ciphertext")
            })?;
        let v = self
            .call(
                reqwest::Method::POST,
                &format!("{mount}/decrypt/{name}"),
                Some(&json!({"ciphertext": ciphertext, "associated_data": STANDARD.encode(aad)})),
            )
            .await?;
        let plain = field(&v, "/data/plaintext")
            .and_then(|p| STANDARD.decode(p).ok())
            .ok_or_else(|| self.http.refused(key_ref, "decrypt returned no plaintext"))?;
        Ok(SecretBytes::new(plain))
    }

    async fn health(&self) -> BackendHealth {
        let key = Some(self.key_ref.clone());
        let path = format!("{}/keys/{}", self.settings.mount, self.settings.key);
        let v = match self.call(reqwest::Method::GET, &path, None).await {
            Ok(v) => v,
            Err(e) => {
                return BackendHealth::unhealthy(
                    VAULT_TRANSIT,
                    key,
                    Protection::Unknown,
                    e.to_string(),
                );
            }
        };
        let kind = field(&v, "/data/type").unwrap_or("unknown");
        let protection = if kind == "managed_key" {
            Protection::Hsm
        } else {
            Protection::Software
        };
        let mut problems = Vec::new();
        if !AEAD_TYPES.contains(&kind) && kind != "managed_key" {
            problems.push(format!(
                "the key type is {kind}, not an AEAD type ({})",
                AEAD_TYPES.join(", ")
            ));
        }
        for flag in ["supports_encryption", "supports_decryption"] {
            if v.pointer(&format!("/data/{flag}")) != Some(&Value::Bool(true)) {
                problems.push(format!("the key does not have {flag}"));
            }
        }
        if v.pointer("/data/exportable") == Some(&Value::Bool(true)) {
            problems.push("the key is exportable: its material could leave Vault".into());
        }
        if !problems.is_empty() {
            return BackendHealth::unhealthy(VAULT_TRANSIT, key, protection, problems.join("; "));
        }
        match probe_round_trip(self, &self.key_ref).await {
            Ok(()) => BackendHealth::healthy(
                VAULT_TRANSIT,
                key,
                protection,
                format!(
                    "{kind} key, latest version {}, minimum decryption version {}, logged in by {}",
                    v.pointer("/data/latest_version")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    v.pointer("/data/min_decryption_version")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    self.settings.auth.kind()
                ),
            ),
            Err(e) => BackendHealth::unhealthy(VAULT_TRANSIT, key, protection, e.to_string()),
        }
    }

    fn signer(&self) -> Option<&dyn KeySigner> {
        Some(self)
    }

    fn creator(&self) -> Option<&dyn KeyCreator> {
        Some(self)
    }
}

/// Signing keys are created on the mount of the keyring's key
/// (`ecdsa-p256` or `ed25519`, not exportable); a key's reference names
/// its version 1. Retiring one rotates the Transit key and raises its
/// `min_encryption_version` to the new version: the retired version signs
/// nothing more, and its public half stays readable. The new version is
/// never used. A Vault Enterprise managed key's HSM is not used for a
/// created key: Transit makes it.
#[async_trait::async_trait]
impl KeyCreator for VaultTransit {
    fn location(&self) -> String {
        format!(
            "Vault Transit at {}, mount {}",
            self.settings.addr, self.settings.mount
        )
    }

    async fn create_signing_key(&self, key: &NewSigningKey) -> Result<PublicKey, BackendError> {
        key.check(VAULT_TRANSIT)?;
        let mount = &self.settings.mount;
        let path = format!("{mount}/keys/{}", key.name);
        let (status, bytes) = self.call_raw(reqwest::Method::GET, &path, None).await?;
        if status.is_success() {
            // Vault answers a create of an existing key with success and
            // leaves the key as it was.
            return Err(self
                .http
                .refused(&path, "a key of this name exists already"));
        }
        if status != reqwest::StatusCode::NOT_FOUND {
            return Err(self.http.status_error(&path, status, &bytes));
        }
        let kind = match key.algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => "ecdsa-p256",
            SigningAlgorithm::Ed25519 => "ed25519",
        };
        self.call(
            reqwest::Method::POST,
            &path,
            Some(&json!({"type": kind, "exportable": false, "allow_plaintext_backup": false})),
        )
        .await?;
        let key_ref = format!("{path}/1");
        let public = self.public_key(&key_ref).await?;
        if public.algorithm != key.algorithm {
            return Err(self
                .http
                .refused(&key_ref, "the created key has another algorithm"));
        }
        Ok(public)
    }

    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError> {
        let (mount, name, version) = signing_parts(key_ref).ok_or_else(|| {
            self.http
                .refused(key_ref, "not <mount>/keys/<name>/<version>")
        })?;
        let v = self
            .call(reqwest::Method::GET, &format!("{mount}/keys/{name}"), None)
            .await?;
        let latest = v
            .pointer("/data/latest_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| self.http.refused(key_ref, "the key has no latest_version"))?;
        let floor = v
            .pointer("/data/min_encryption_version")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if floor > version {
            return Ok(());
        }
        let target = if latest > version {
            latest
        } else {
            self.call(
                reqwest::Method::POST,
                &format!("{mount}/keys/{name}/rotate"),
                None,
            )
            .await?;
            version + 1
        };
        self.call(
            reqwest::Method::POST,
            &format!("{mount}/keys/{name}/config"),
            Some(&json!({"min_encryption_version": target})),
        )
        .await?;
        self.signing_types.lock().await.remove(key_ref);
        Ok(())
    }
}

/// `(mount, name, version)` of a signing key reference
/// `<mount>/keys/<name>/<version>`.
fn signing_parts(key_ref: &str) -> Option<(&str, &str, u64)> {
    let (rest, version) = key_ref.rsplit_once('/')?;
    let (mount, name) = vault_transit_ref_parts(rest)?;
    Some((mount, name, version.parse().ok().filter(|v| *v > 0)?))
}

#[async_trait::async_trait]
impl KeySigner for VaultTransit {
    /// `key_ref` is `<mount>/keys/<name>/<version>`: `ecdsa-p256` or
    /// `ed25519`.
    async fn public_key(&self, key_ref: &str) -> Result<PublicKey, BackendError> {
        let (mount, name, version) = signing_parts(key_ref).ok_or_else(|| {
            self.http
                .refused(key_ref, "not <mount>/keys/<name>/<version>")
        })?;
        let v = self
            .call(reqwest::Method::GET, &format!("{mount}/keys/{name}"), None)
            .await?;
        let public = field(&v, &format!("/data/keys/{version}/public_key")).ok_or_else(|| {
            self.http
                .refused(key_ref, "the key version has no public key")
        })?;
        let (algorithm, spki) = match field(&v, "/data/type") {
            Some("ecdsa-p256") => (
                SigningAlgorithm::EcdsaP256Sha256,
                super::jwt::pem_blocks(public, "PUBLIC KEY")
                    .into_iter()
                    .next(),
            ),
            Some("ed25519") => (
                SigningAlgorithm::Ed25519,
                STANDARD
                    .decode(public)
                    .ok()
                    .and_then(|raw| signing::ed25519_spki(&raw)),
            ),
            other => {
                return Err(self.http.refused(
                    key_ref,
                    format!("the key type {other:?} is not ecdsa-p256 or ed25519"),
                ));
            }
        };
        let spki = spki
            .filter(|s| signing::spki_algorithm(s) == Some(algorithm))
            .ok_or_else(|| self.http.refused(key_ref, "the public key does not decode"))?;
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
        // Vault signs with the key's own algorithm whatever the request
        // says: the key's type is checked first (and remembered).
        let known = self.signing_types.lock().await.get(key_ref).copied();
        let actual = match known {
            Some(a) => a,
            None => {
                let a = self.public_key(key_ref).await?.algorithm;
                self.signing_types
                    .lock()
                    .await
                    .insert(key_ref.to_owned(), a);
                a
            }
        };
        if actual != algorithm {
            return Err(self.http.refused(
                key_ref,
                format!(
                    "the key signs with {}, not {}",
                    actual.as_str(),
                    algorithm.as_str()
                ),
            ));
        }
        let (mount, name, version) = signing_parts(key_ref).ok_or_else(|| {
            self.http
                .refused(key_ref, "not <mount>/keys/<name>/<version>")
        })?;
        let body = match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => json!({
                "input": STANDARD.encode(message), "hash_algorithm": "sha2-256",
                "marshaling_algorithm": "jws", "key_version": version,
            }),
            SigningAlgorithm::Ed25519 => {
                json!({"input": STANDARD.encode(message), "key_version": version})
            }
        };
        let v = self
            .call(
                reqwest::Method::POST,
                &format!("{mount}/sign/{name}"),
                Some(&body),
            )
            .await?;
        let sig = field(&v, "/data/signature")
            .ok_or_else(|| self.http.refused(key_ref, "sign returned no signature"))?;
        let prefix = format!("vault:v{version}:");
        let encoded = sig.strip_prefix(&prefix).ok_or_else(|| {
            self.http
                .refused(key_ref, "the signature is under another key version")
        })?;
        let raw = match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded.trim_end_matches('=')),
            SigningAlgorithm::Ed25519 => STANDARD.decode(encoded),
        }
        .map_err(|_| self.http.refused(key_ref, "the signature does not decode"))?;
        if raw.len() != 64 {
            return Err(self.http.refused(key_ref, "the signature is not 64 bytes"));
        }
        Ok(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_references_name_a_version() {
        assert_eq!(
            signing_parts("transit/keys/evidence/3"),
            Some(("transit", "evidence", 3))
        );
        assert_eq!(signing_parts("transit/keys/evidence"), None);
        assert_eq!(signing_parts("transit/keys/evidence/0"), None);
    }
}
