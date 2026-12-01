// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! AWS KMS: a symmetric KMS key wraps the roots with `Encrypt` and unwraps
//! them with `Decrypt`, the root AAD bound as the encryption context
//! `{"brutor-keyring": base64url(aad)}`. The key never leaves KMS (its
//! HSMs are FIPS 140-3 validated). A `Decrypt` names the key it expects
//! (`KeyId`), so a blob under another key is refused by KMS itself.
//!
//! The credentials are the SDK's chain (environment, profile, web identity
//! (EKS IRSA, EKS Pod Identity), the ECS task role, the EC2 instance role).

use std::collections::HashMap;
use std::sync::Mutex;

use aws_sdk_kms::Client;
use aws_sdk_kms::config::{BehaviorVersion, Region, SharedHttpClient};
use aws_sdk_kms::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{
    KeySpec, KeyState, KeyUsageType, MessageType, OriginType, SigningAlgorithmSpec, Tag,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::{AWS_KMS, AwsKmsSettings};
use crate::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey, probe_round_trip,
};
use crate::secret::SecretBytes;
use crate::signing::{self, KeyCreator, KeySigner, NewSigningKey, PublicKey, SigningAlgorithm};

/// The encryption context's key.
pub const CONTEXT_KEY: &str = "brutor-keyring";

/// The encryption context value of `aad`.
pub fn context_value(aad: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(aad)
}

/// The region of a KMS ARN (`arn:<partition>:kms:<region>:<account>:…`).
pub fn arn_region(arn: &str) -> Option<&str> {
    let mut parts = arn.split(':');
    (parts.next()? == "arn").then_some(())?;
    parts.next()?;
    (parts.next()? == "kms").then_some(())?;
    parts.next().filter(|r| !r.is_empty())
}

/// The SDK's HTTP client trusting the system's roots and `connect`'s extra
/// ones.
pub fn http_client(connect: &super::Connect) -> Result<SharedHttpClient, BackendError> {
    use aws_smithy_http_client::tls;

    let mut store = tls::TrustStore::default().with_native_roots(true);
    if let Some(pem) = &connect.extra_roots_pem {
        store = store.with_pem_certificate(pem.clone());
    }
    let context = tls::TlsContext::builder()
        .with_trust_store(store)
        .build()
        .map_err(|e| refused("", format!("the TLS context does not build: {e}")))?;
    Ok(aws_smithy_http_client::Builder::new()
        .tls_provider(tls::Provider::Rustls(
            tls::rustls_provider::CryptoMode::AwsLc,
        ))
        .tls_context(context)
        .build_https())
}

/// The AWS KMS backend.
pub struct AwsKms {
    settings: AwsKmsSettings,
    sdk: aws_config::SdkConfig,
    /// The configured key's ARN, resolved from an alias at connect.
    key_arn: String,
    /// The ARNs it unwraps under: the configured key and the previous ones.
    trusted: Vec<String>,
    clients: Mutex<HashMap<String, Client>>,
    default_region: String,
}

impl std::fmt::Debug for AwsKms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKms")
            .field("key_arn", &self.key_arn)
            .finish_non_exhaustive()
    }
}

fn refused(key_ref: &str, reason: impl Into<String>) -> BackendError {
    BackendError::Refused {
        backend: AWS_KMS.into(),
        key_ref: key_ref.into(),
        reason: reason.into(),
    }
}

fn unavailable(reason: impl Into<String>) -> BackendError {
    BackendError::Unavailable {
        backend: AWS_KMS.into(),
        reason: reason.into(),
    }
}

/// An SDK error: a service error KMS gave is refused, except throttling and
/// KMS's own unavailability; an error before an answer is unavailable.
fn classify<E: ProvideErrorMetadata + std::error::Error + 'static, R: std::fmt::Debug>(
    key_ref: &str,
    e: SdkError<E, R>,
) -> BackendError {
    match &e {
        SdkError::ServiceError(se) => {
            let code = se.err().code().unwrap_or("unknown");
            let message = se.err().message().unwrap_or("");
            let reason = format!("{code}: {message}");
            match code {
                "ThrottlingException"
                | "KMSInternalException"
                | "DependencyTimeoutException"
                | "KeyUnavailableException"
                | "CustomKeyStoreInvalidStateException" => unavailable(reason),
                _ => refused(key_ref, reason),
            }
        }
        SdkError::TimeoutError(_) => unavailable("it did not answer in time"),
        SdkError::DispatchFailure(d) => unavailable(format!("it could not be reached: {d:?}")),
        other => unavailable(format!("{other}")),
    }
}

impl AwsKms {
    /// Load the SDK's configuration and resolve the configured key to its
    /// ARN (`DescribeKey`): an alias or a bare id is followed once, and the
    /// ARN is what every wrap names. A key that does not resolve is an
    /// error now, at start.
    pub async fn connect(
        settings: AwsKmsSettings,
        http: Option<SharedHttpClient>,
    ) -> Result<Self, BackendError> {
        let mut loader = aws_config::defaults(BehaviorVersion::latest());
        if let Some(region) = settings
            .region
            .clone()
            .or_else(|| arn_region(&settings.key_id).map(str::to_owned))
        {
            loader = loader.region(Region::new(region));
        }
        if let Some(http) = http {
            loader = loader.http_client(http);
        }
        Self::connect_with(settings, loader.load().await).await
    }

    /// [`AwsKms::connect`] with a configuration the caller loaded.
    pub async fn connect_with(
        settings: AwsKmsSettings,
        sdk: aws_config::SdkConfig,
    ) -> Result<Self, BackendError> {
        let default_region = sdk.region().map(|r| r.to_string()).ok_or_else(|| {
            refused(
                &settings.key_id,
                "no region: set BRUTOR_KEYRING_AWS_KMS_REGION or use a key ARN",
            )
        })?;
        let mut backend = Self {
            key_arn: String::new(),
            trusted: settings.previous.clone(),
            settings,
            sdk,
            clients: Mutex::new(HashMap::new()),
            default_region,
        };
        let described = backend
            .client_for(&backend.settings.key_id.clone())
            .describe_key()
            .key_id(&backend.settings.key_id)
            .send()
            .await
            .map_err(|e| classify(&backend.settings.key_id, e))?;
        let arn = described
            .key_metadata()
            .map(|m| m.arn().unwrap_or_default().to_owned())
            .filter(|a| !a.is_empty())
            .ok_or_else(|| refused(&backend.settings.key_id, "DescribeKey named no ARN"))?;
        backend.trusted.push(arn.clone());
        backend.key_arn = arn;
        Ok(backend)
    }

    /// The configured key's ARN.
    pub fn key_arn(&self) -> &str {
        &self.key_arn
    }

    fn client_for(&self, key_ref: &str) -> Client {
        let region = arn_region(key_ref)
            .unwrap_or(&self.default_region)
            .to_owned();
        let mut clients = match self.clients.lock() {
            Ok(c) => c,
            Err(p) => p.into_inner(),
        };
        clients
            .entry(region.clone())
            .or_insert_with(|| {
                let mut b =
                    aws_sdk_kms::config::Builder::from(&self.sdk).region(Region::new(region));
                if let Some(endpoint) = &self.settings.endpoint {
                    b = b.endpoint_url(endpoint);
                }
                Client::from_conf(b.build())
            })
            .clone()
    }

    fn check_trusted(&self, key_ref: &str) -> Result<(), BackendError> {
        if self.trusted.iter().any(|t| t == key_ref) {
            return Ok(());
        }
        Err(refused(
            key_ref,
            format!(
                "the key is neither the configured one ({}) nor listed in BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS",
                self.key_arn
            ),
        ))
    }
}

#[async_trait::async_trait]
impl KeyBackend for AwsKms {
    fn name(&self) -> &str {
        AWS_KMS
    }

    fn default_key_ref(&self) -> Option<String> {
        Some(self.key_arn.clone())
    }

    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        self.check_trusted(key_ref)?;
        let out = self
            .client_for(key_ref)
            .encrypt()
            .key_id(key_ref)
            .plaintext(Blob::new(plaintext))
            .encryption_context(CONTEXT_KEY, context_value(aad))
            .send()
            .await
            .map_err(|e| classify(key_ref, e))?;
        let blob = out
            .ciphertext_blob()
            .map(|b| b.as_ref().to_vec())
            .ok_or_else(|| refused(key_ref, "Encrypt returned no ciphertext"))?;
        let used = out.key_id().unwrap_or(key_ref).to_owned();
        if used != key_ref {
            return Err(refused(
                key_ref,
                format!("Encrypt used another key ({used})"),
            ));
        }
        Ok(WrappedKey {
            backend: AWS_KMS.into(),
            key_ref: used,
            blob,
        })
    }

    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        if wrapped.backend != AWS_KMS {
            return Err(refused(
                &wrapped.key_ref,
                format!("it names the backend {}", wrapped.backend),
            ));
        }
        self.check_trusted(&wrapped.key_ref)?;
        let out = self
            .client_for(&wrapped.key_ref)
            .decrypt()
            .key_id(&wrapped.key_ref)
            .ciphertext_blob(Blob::new(wrapped.blob.clone()))
            .encryption_context(CONTEXT_KEY, context_value(aad))
            .send()
            .await
            .map_err(|e| classify(&wrapped.key_ref, e))?;
        if out.key_id() != Some(wrapped.key_ref.as_str()) {
            return Err(refused(&wrapped.key_ref, "Decrypt used another key"));
        }
        let plain = out
            .plaintext()
            .ok_or_else(|| refused(&wrapped.key_ref, "Decrypt returned no plaintext"))?;
        Ok(SecretBytes::new(plain.as_ref().to_vec()))
    }

    async fn health(&self) -> BackendHealth {
        let key = Some(self.key_arn.clone());
        let described = match self
            .client_for(&self.key_arn)
            .describe_key()
            .key_id(&self.key_arn)
            .send()
            .await
        {
            Ok(d) => d,
            Err(e) => {
                return BackendHealth::unhealthy(
                    AWS_KMS,
                    key,
                    Protection::Unknown,
                    classify(&self.key_arn, e).to_string(),
                );
            }
        };
        let Some(m) = described.key_metadata() else {
            return BackendHealth::unhealthy(
                AWS_KMS,
                key,
                Protection::Unknown,
                "DescribeKey returned no metadata",
            );
        };
        let protection = match m.origin() {
            Some(OriginType::ExternalKeyStore) => Protection::External,
            Some(_) => Protection::Hsm,
            None => Protection::Unknown,
        };
        let mut problems = Vec::new();
        if !m.enabled() || m.key_state() != Some(&KeyState::Enabled) {
            problems.push(format!(
                "the key is {}",
                m.key_state().map(|s| s.as_str()).unwrap_or("not enabled")
            ));
        }
        if m.key_usage() != Some(&KeyUsageType::EncryptDecrypt) {
            problems.push("its usage is not ENCRYPT_DECRYPT".to_owned());
        }
        if m.key_spec() != Some(&KeySpec::SymmetricDefault) {
            problems.push("it is not a SYMMETRIC_DEFAULT key".to_owned());
        }
        if !problems.is_empty() {
            return BackendHealth::unhealthy(AWS_KMS, key, protection, problems.join("; "));
        }
        match probe_round_trip(self, &self.key_arn).await {
            Ok(()) => BackendHealth::healthy(
                AWS_KMS,
                key,
                protection,
                format!(
                    "enabled SYMMETRIC_DEFAULT key, origin {}, rotation by KMS keeps its ARN",
                    m.origin().map(|o| o.as_str()).unwrap_or("unknown")
                ),
            ),
            Err(e) => BackendHealth::unhealthy(AWS_KMS, key, protection, e.to_string()),
        }
    }

    fn signer(&self) -> Option<&dyn KeySigner> {
        Some(self)
    }

    fn creator(&self) -> Option<&dyn KeyCreator> {
        Some(self)
    }
}

/// Signing keys are created in the region of the keyring's key
/// (`CreateKey`, `SIGN_VERIFY`, `ECC_NIST_P256` or
/// `ECC_NIST_EDWARDS25519`, origin `AWS_KMS`: KMS's own HSMs), named by
/// their `Name` tag. Retiring one disables it (`DisableKey`): its public
/// half stays readable, it signs nothing more. Each key is billed by KMS
/// while it exists, disabled or not.
#[async_trait::async_trait]
impl KeyCreator for AwsKms {
    fn location(&self) -> String {
        format!(
            "AWS KMS, region {}",
            arn_region(&self.key_arn).unwrap_or(&self.default_region)
        )
    }

    async fn create_signing_key(&self, key: &NewSigningKey) -> Result<PublicKey, BackendError> {
        key.check(AWS_KMS)?;
        let spec = match key.algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => KeySpec::EccNistP256,
            SigningAlgorithm::Ed25519 => KeySpec::EccNistEdwards25519,
        };
        let tag = |k: &str, v: &str| {
            Tag::builder()
                .tag_key(k)
                .tag_value(v)
                .build()
                .map_err(|e| refused(&key.name, format!("a tag: {e}")))
        };
        let mut request = self
            .client_for(&self.key_arn)
            .create_key()
            .key_usage(KeyUsageType::SignVerify)
            .key_spec(spec)
            .origin(OriginType::AwsKms)
            .description(&key.description)
            .tags(tag("Name", &key.name)?);
        for (k, v) in &key.labels {
            request = request.tags(tag(k, v)?);
        }
        let out = request.send().await.map_err(|e| classify(&key.name, e))?;
        let arn = out
            .key_metadata()
            .and_then(|m| m.arn())
            .filter(|a| !a.is_empty())
            .ok_or_else(|| refused(&key.name, "CreateKey named no ARN"))?
            .to_owned();
        let public = self.public_key(&arn).await?;
        if public.algorithm != key.algorithm {
            return Err(refused(&arn, "the created key has another algorithm"));
        }
        Ok(PublicKey {
            key_ref: arn,
            ..public
        })
    }

    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError> {
        self.client_for(key_ref)
            .disable_key()
            .key_id(key_ref)
            .send()
            .await
            .map_err(|e| classify(key_ref, e))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl KeySigner for AwsKms {
    async fn public_key(&self, key_ref: &str) -> Result<PublicKey, BackendError> {
        let out = self
            .client_for(key_ref)
            .get_public_key()
            .key_id(key_ref)
            .send()
            .await
            .map_err(|e| classify(key_ref, e))?;
        if out.key_usage() != Some(&KeyUsageType::SignVerify) {
            return Err(refused(key_ref, "the key's usage is not SIGN_VERIFY"));
        }
        let spki = out
            .public_key()
            .map(|b| b.as_ref().to_vec())
            .ok_or_else(|| refused(key_ref, "GetPublicKey returned no key"))?;
        let algorithm = match out.key_spec() {
            Some(KeySpec::EccNistP256) => SigningAlgorithm::EcdsaP256Sha256,
            Some(KeySpec::EccNistEdwards25519) => SigningAlgorithm::Ed25519,
            other => {
                return Err(refused(
                    key_ref,
                    format!("the key spec {other:?} is not ECC_NIST_P256 or ECC_NIST_EDWARDS25519"),
                ));
            }
        };
        if signing::spki_algorithm(&spki) != Some(algorithm) {
            return Err(refused(
                key_ref,
                "the public key does not match its key spec",
            ));
        }
        Ok(PublicKey {
            key_ref: out.key_id().unwrap_or(key_ref).to_owned(),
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
        let request = self.client_for(key_ref).sign().key_id(key_ref);
        let request = match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => request
                .message(Blob::new(crate::crypto::sha256(message).to_vec()))
                .message_type(MessageType::Digest)
                .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256),
            SigningAlgorithm::Ed25519 => request
                .message(Blob::new(message))
                .message_type(MessageType::Raw)
                .signing_algorithm(SigningAlgorithmSpec::Ed25519Sha512),
        };
        let out = request.send().await.map_err(|e| classify(key_ref, e))?;
        let sig = out
            .signature()
            .map(|b| b.as_ref().to_vec())
            .ok_or_else(|| refused(key_ref, "Sign returned no signature"))?;
        match algorithm {
            SigningAlgorithm::EcdsaP256Sha256 => signing::ecdsa_der_to_fixed(&sig, 32)
                .ok_or_else(|| refused(key_ref, "the ECDSA signature is not DER")),
            SigningAlgorithm::Ed25519 if sig.len() == 64 => Ok(sig),
            SigningAlgorithm::Ed25519 => {
                Err(refused(key_ref, "the Ed25519 signature is not 64 bytes"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_come_from_arns() {
        assert_eq!(
            arn_region("arn:aws:kms:eu-west-1:123456789012:key/abc"),
            Some("eu-west-1")
        );
        assert_eq!(
            arn_region("arn:aws-us-gov:kms:us-gov-west-1:1:alias/x"),
            Some("us-gov-west-1")
        );
        assert_eq!(arn_region("alias/brutor"), None);
        assert_eq!(arn_region("arn:aws:s3:::bucket"), None);
    }

    #[test]
    fn the_context_is_base64url_of_the_aad() {
        assert_eq!(context_value(&[0xfb, 0xff]), "-_8");
    }
}
