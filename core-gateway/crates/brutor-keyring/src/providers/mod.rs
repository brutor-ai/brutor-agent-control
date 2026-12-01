// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The provider key backends and their configuration.
//!
//! | Backend | Name | Key reference | Blob |
//! |---|---|---|---|
//! | AWS KMS | `aws-kms` | the key's ARN | the `CiphertextBlob` of `Encrypt`, under an encryption context |
//! | Google Cloud KMS | `gcp-kms` | the CryptoKey's resource name | the `ciphertext` of `encrypt`, with the additional authenticated data |
//! | Azure Key Vault, Managed HSM | `azure-key-vault` | the key's URL with its version | the `value` of `wrapKey` (RSA-OAEP-256) |
//! | HashiCorp Vault Transit | `vault-transit` | `<mount>/keys/<name>` | the `vault:v<n>:…` ciphertext of `encrypt`, with associated data |
//! | PKCS#11 | `pkcs11` | a PKCS#11 `pkcs11:` URI | `0x01 ‖ iv ‖ ciphertext ‖ tag` of `CKM_AES_GCM` |
//!
//! Every backend binds the version's additional data (the root AAD, see
//! [`crate::keyring::root_aad`]) the way its API allows: AWS as the
//! encryption context `{"brutor-keyring": base64url(aad)}`, Cloud KMS and
//! Vault as authenticated data, PKCS#11 as the GCM AAD, and Key Vault, whose
//! `wrapKey` takes none, inside the wrapped value: `root ‖ SHA-256(aad)`,
//! checked after the unwrap (RSA-OAEP is non-malleable, so the digest cannot
//! be changed without the key). The Control Plane's keyring
//! (`app/services/keyring/providers/`) writes and reads the same blobs; the
//! published vectors (`vectors/backends-v1.json`) hold both to them.
//!
//! **Which keys a backend trusts.** A backend unwraps only under its
//! configured key and the keys listed as previous (`…_PREVIOUS_KEYS`); a
//! key reference in the key table naming any other key is refused. Someone
//! who can write the key table cannot point a version at a key of their own
//! (whose root they would know). Key Vault trusts every version of a
//! trusted key; the others' keys keep their reference across a rotation.
//!
//! **Configuration.** Each component reads the variables through its own
//! registry and hands a lookup to [`Settings::read`]; the names are
//! [`ENV_NAMES`], the same in every component.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::backend::{BackendError, BackendHealth, Backends, KeyBackend, Protection};

#[cfg(feature = "aws-kms")]
pub mod aws_kms;
#[cfg(feature = "azure-key-vault")]
pub mod azure_kv;
#[cfg(feature = "gcp-kms")]
pub mod gcp_kms;
#[cfg(feature = "http")]
pub(crate) mod http;
#[cfg(any(feature = "azure-key-vault", feature = "gcp-kms"))]
mod jwt;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod uri;
#[cfg(feature = "vault-transit")]
pub mod vault_transit;

pub mod crc32c;

/// The names of the backends.
pub const LOCAL: &str = crate::local::LOCAL;
pub const AWS_KMS: &str = "aws-kms";
pub const GCP_KMS: &str = "gcp-kms";
pub const AZURE_KEY_VAULT: &str = "azure-key-vault";
pub const VAULT_TRANSIT: &str = "vault-transit";
pub const PKCS11: &str = "pkcs11";
/// Every backend name, local first.
pub const NAMES: [&str; 6] = [
    LOCAL,
    AWS_KMS,
    GCP_KMS,
    AZURE_KEY_VAULT,
    VAULT_TRANSIT,
    PKCS11,
];

/// The variables, by name.
pub mod vars {
    pub const BACKEND: &str = "BRUTOR_KEYRING_BACKEND";
    pub const REQUIRE_HSM: &str = "BRUTOR_KEYRING_REQUIRE_HSM_ENABLED";
    pub const HEALTH_SECS: &str = "BRUTOR_KEYRING_BACKEND_HEALTH_SECS";
    pub const AWS_KMS_KEY_ID: &str = "BRUTOR_KEYRING_AWS_KMS_KEY_ID";
    pub const AWS_KMS_REGION: &str = "BRUTOR_KEYRING_AWS_KMS_REGION";
    pub const AWS_KMS_ENDPOINT: &str = "BRUTOR_KEYRING_AWS_KMS_ENDPOINT";
    pub const AWS_KMS_PREVIOUS_KEYS: &str = "BRUTOR_KEYRING_AWS_KMS_PREVIOUS_KEYS";
    pub const GCP_KMS_KEY: &str = "BRUTOR_KEYRING_GCP_KMS_KEY";
    pub const GCP_KMS_ENDPOINT: &str = "BRUTOR_KEYRING_GCP_KMS_ENDPOINT";
    pub const GCP_CREDENTIALS_FILE: &str = "BRUTOR_KEYRING_GCP_CREDENTIALS_FILE";
    pub const GCP_KMS_PREVIOUS_KEYS: &str = "BRUTOR_KEYRING_GCP_KMS_PREVIOUS_KEYS";
    pub const AZURE_KEY_ID: &str = "BRUTOR_KEYRING_AZURE_KEY_ID";
    pub const AZURE_TENANT_ID: &str = "BRUTOR_KEYRING_AZURE_TENANT_ID";
    pub const AZURE_CLIENT_ID: &str = "BRUTOR_KEYRING_AZURE_CLIENT_ID";
    pub const AZURE_CLIENT_SECRET: &str = "BRUTOR_KEYRING_AZURE_CLIENT_SECRET";
    pub const AZURE_CLIENT_CERTIFICATE_FILE: &str = "BRUTOR_KEYRING_AZURE_CLIENT_CERTIFICATE_FILE";
    pub const AZURE_FEDERATED_TOKEN_FILE: &str = "BRUTOR_KEYRING_AZURE_FEDERATED_TOKEN_FILE";
    pub const AZURE_AUTHORITY_HOST: &str = "BRUTOR_KEYRING_AZURE_AUTHORITY_HOST";
    pub const AZURE_PREVIOUS_KEYS: &str = "BRUTOR_KEYRING_AZURE_PREVIOUS_KEYS";
    /// Set by Azure App Service and Container Apps for their managed identity.
    pub const IDENTITY_ENDPOINT: &str = "IDENTITY_ENDPOINT";
    pub const IDENTITY_HEADER: &str = "IDENTITY_HEADER";
    pub const VAULT_ADDR: &str = "BRUTOR_KEYRING_VAULT_ADDR";
    pub const VAULT_NAMESPACE: &str = "BRUTOR_KEYRING_VAULT_NAMESPACE";
    pub const VAULT_TRANSIT_MOUNT: &str = "BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT";
    pub const VAULT_TRANSIT_KEY: &str = "BRUTOR_KEYRING_VAULT_TRANSIT_KEY";
    pub const VAULT_TOKEN: &str = "BRUTOR_KEYRING_VAULT_TOKEN";
    pub const VAULT_TOKEN_FILE: &str = "BRUTOR_KEYRING_VAULT_TOKEN_FILE";
    pub const VAULT_APPROLE_ROLE_ID: &str = "BRUTOR_KEYRING_VAULT_APPROLE_ROLE_ID";
    pub const VAULT_APPROLE_SECRET_ID_FILE: &str = "BRUTOR_KEYRING_VAULT_APPROLE_SECRET_ID_FILE";
    pub const VAULT_KUBERNETES_ROLE: &str = "BRUTOR_KEYRING_VAULT_KUBERNETES_ROLE";
    pub const VAULT_KUBERNETES_TOKEN_FILE: &str = "BRUTOR_KEYRING_VAULT_KUBERNETES_TOKEN_FILE";
    pub const VAULT_AUTH_MOUNT: &str = "BRUTOR_KEYRING_VAULT_AUTH_MOUNT";
    pub const VAULT_PREVIOUS_KEYS: &str = "BRUTOR_KEYRING_VAULT_PREVIOUS_KEYS";
    pub const PKCS11_MODULE: &str = "BRUTOR_KEYRING_PKCS11_MODULE";
    pub const PKCS11_KEY: &str = "BRUTOR_KEYRING_PKCS11_KEY";
    pub const PKCS11_PIN: &str = "BRUTOR_KEYRING_PKCS11_PIN";
    pub const PKCS11_PIN_FILE: &str = "BRUTOR_KEYRING_PKCS11_PIN_FILE";
    pub const PKCS11_PREVIOUS_KEYS: &str = "BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS";
}

/// Every variable [`Settings::read`] reads: each component's registry
/// defines all of them.
pub const ENV_NAMES: &[&str] = &[
    vars::BACKEND,
    vars::REQUIRE_HSM,
    vars::HEALTH_SECS,
    vars::AWS_KMS_KEY_ID,
    vars::AWS_KMS_REGION,
    vars::AWS_KMS_ENDPOINT,
    vars::AWS_KMS_PREVIOUS_KEYS,
    vars::GCP_KMS_KEY,
    vars::GCP_KMS_ENDPOINT,
    vars::GCP_CREDENTIALS_FILE,
    vars::GCP_KMS_PREVIOUS_KEYS,
    vars::AZURE_KEY_ID,
    vars::AZURE_TENANT_ID,
    vars::AZURE_CLIENT_ID,
    vars::AZURE_CLIENT_SECRET,
    vars::AZURE_CLIENT_CERTIFICATE_FILE,
    vars::AZURE_FEDERATED_TOKEN_FILE,
    vars::AZURE_AUTHORITY_HOST,
    vars::AZURE_PREVIOUS_KEYS,
    vars::IDENTITY_ENDPOINT,
    vars::IDENTITY_HEADER,
    vars::VAULT_ADDR,
    vars::VAULT_NAMESPACE,
    vars::VAULT_TRANSIT_MOUNT,
    vars::VAULT_TRANSIT_KEY,
    vars::VAULT_TOKEN,
    vars::VAULT_TOKEN_FILE,
    vars::VAULT_APPROLE_ROLE_ID,
    vars::VAULT_APPROLE_SECRET_ID_FILE,
    vars::VAULT_KUBERNETES_ROLE,
    vars::VAULT_KUBERNETES_TOKEN_FILE,
    vars::VAULT_AUTH_MOUNT,
    vars::VAULT_PREVIOUS_KEYS,
    vars::PKCS11_MODULE,
    vars::PKCS11_KEY,
    vars::PKCS11_PIN,
    vars::PKCS11_PIN_FILE,
    vars::PKCS11_PREVIOUS_KEYS,
];

/// The default interval of the backend health check, and its bounds.
pub const DEFAULT_HEALTH_SECS: u64 = 60;
pub const MIN_HEALTH_SECS: u64 = 10;
pub const MAX_HEALTH_SECS: u64 = 3600;
/// Where a Kubernetes pod finds its service account token.
pub const DEFAULT_KUBERNETES_TOKEN_FILE: &str =
    "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// Why the backend configuration is refused. It names the variable and
/// never carries a secret's value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

fn refuse<T>(why: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(why.into()))
}

/// AWS KMS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwsKmsSettings {
    /// A key ARN, an alias ARN, a key id or `alias/<name>`.
    pub key_id: String,
    pub region: Option<String>,
    pub endpoint: Option<String>,
    pub previous: Vec<String>,
}

/// Google Cloud KMS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpKmsSettings {
    /// `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`.
    pub key: String,
    pub endpoint: String,
    /// A service account key, authorized user or external account
    /// (workload identity federation) file; unset: the metadata server.
    pub credentials_file: Option<PathBuf>,
    pub previous: Vec<String>,
}

/// How the Azure backend obtains its Entra ID token.
#[derive(Clone, PartialEq, Eq)]
pub enum AzureCredential {
    ClientSecret {
        tenant_id: String,
        client_id: String,
        secret: String,
    },
    ClientCertificate {
        tenant_id: String,
        client_id: String,
        file: PathBuf,
    },
    /// Workload identity federation: a token file the platform refreshes
    /// (AKS workload identity, GitHub OIDC).
    FederatedToken {
        tenant_id: String,
        client_id: String,
        file: PathBuf,
    },
    /// The platform's managed identity: App Service and Container Apps
    /// (`IDENTITY_ENDPOINT`), else the instance metadata service. A client
    /// id selects a user-assigned identity.
    ManagedIdentity {
        client_id: Option<String>,
        endpoint: Option<(String, String)>,
    },
}

impl std::fmt::Debug for AzureCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            AzureCredential::ClientSecret { .. } => "ClientSecret",
            AzureCredential::ClientCertificate { .. } => "ClientCertificate",
            AzureCredential::FederatedToken { .. } => "FederatedToken",
            AzureCredential::ManagedIdentity { .. } => "ManagedIdentity",
        })
    }
}

impl AzureCredential {
    /// The credential's kind, in words.
    pub fn kind(&self) -> &'static str {
        match self {
            AzureCredential::ClientSecret { .. } => "client secret",
            AzureCredential::ClientCertificate { .. } => "client certificate",
            AzureCredential::FederatedToken { .. } => "federated token",
            AzureCredential::ManagedIdentity { .. } => "managed identity",
        }
    }
}

/// Azure Key Vault or Managed HSM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AzureKeyVaultSettings {
    /// `https://<vault>/keys/<name>[/<version>]`.
    pub key_id: String,
    pub authority_host: String,
    pub credential: AzureCredential,
    pub previous: Vec<String>,
}

/// How the Vault backend logs in.
#[derive(Clone, PartialEq, Eq)]
pub enum VaultAuth {
    Token(String),
    /// A token file another process keeps current (Vault Agent's sink).
    TokenFile(PathBuf),
    AppRole {
        mount: String,
        role_id: String,
        secret_id_file: PathBuf,
    },
    Kubernetes {
        mount: String,
        role: String,
        token_file: PathBuf,
    },
}

impl std::fmt::Debug for VaultAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind())
    }
}

impl VaultAuth {
    /// The method, in words.
    pub fn kind(&self) -> &'static str {
        match self {
            VaultAuth::Token(_) => "token",
            VaultAuth::TokenFile(_) => "token file",
            VaultAuth::AppRole { .. } => "approle",
            VaultAuth::Kubernetes { .. } => "kubernetes",
        }
    }
}

/// HashiCorp Vault (or OpenBao) Transit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultTransitSettings {
    pub addr: String,
    pub namespace: Option<String>,
    pub mount: String,
    pub key: String,
    pub auth: VaultAuth,
    pub previous: Vec<String>,
}

/// A PKCS#11 token.
#[derive(Clone, PartialEq, Eq)]
pub struct Pkcs11Settings {
    pub module: PathBuf,
    pub key: uri::Pkcs11Uri,
    pub pin: String,
    pub previous: Vec<uri::Pkcs11Uri>,
}

impl std::fmt::Debug for Pkcs11Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Settings")
            .field("module", &self.module)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// The keyring's backend configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The backend new versions and re-wraps go under.
    pub active: String,
    /// Refuse a provider key that is not in an HSM.
    pub require_hsm: bool,
    /// How often the backends are checked.
    pub health_every: Duration,
    pub aws_kms: Option<AwsKmsSettings>,
    pub gcp_kms: Option<GcpKmsSettings>,
    pub azure_key_vault: Option<AzureKeyVaultSettings>,
    pub vault_transit: Option<VaultTransitSettings>,
    pub pkcs11: Option<Pkcs11Settings>,
}

/// A variable's value: the lookup's, trimmed; empty is unset.
type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

fn get(lookup: Lookup<'_>, name: &str) -> Option<String> {
    lookup(name)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn list(lookup: Lookup<'_>, name: &str) -> Vec<String> {
    get(lookup, name)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn https_url(name: &str, value: &str, allow_http: bool) -> Result<String, ConfigError> {
    let lower = value.to_ascii_lowercase();
    let ok = lower.starts_with("https://") || (allow_http && lower.starts_with("http://"));
    if !ok || value.contains(char::is_whitespace) || value.len() < 9 {
        return refuse(format!(
            "{name} is not valid: it must be an {} URL",
            if allow_http {
                "http:// or https://"
            } else {
                "https://"
            }
        ));
    }
    Ok(value.trim_end_matches('/').to_owned())
}

fn read_secret_file(name: &str, path: &PathBuf) -> Result<(), ConfigError> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Ok(()),
        _ => refuse(format!("{name}: {} is not a readable file", path.display())),
    }
}

fn parse_bool(name: &str, raw: &str) -> Result<bool, ConfigError> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => refuse(format!(
            "{name} is not valid: it must be one of true, false, 1, 0, yes, no, on, off"
        )),
    }
}

/// Whether `name` is a well-formed Cloud KMS CryptoKey resource name.
pub fn valid_gcp_key(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    parts.len() == 8
        && parts[0] == "projects"
        && parts[2] == "locations"
        && parts[4] == "keyRings"
        && parts[6] == "cryptoKeys"
        && [1, 3, 5, 7].iter().all(|i| {
            !parts[*i].is_empty()
                && parts[*i]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether `name` is a Vault mount path or key name: letters, digits, `-`,
/// `_`, `.` and (for a mount) `/` between segments.
fn valid_vault_path(name: &str, slashes: bool) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("//")
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') || (slashes && b == b'/')
        })
}

impl Settings {
    /// Read and check the configuration. Every rule is checked here, before
    /// anything is reached over the network: an unknown backend, an active
    /// backend that is not configured, a provider's variables set without
    /// its key, two credentials where one is taken, malformed key names.
    pub fn read(lookup: Lookup<'_>) -> Result<Self, ConfigError> {
        let active = get(lookup, vars::BACKEND).unwrap_or_else(|| LOCAL.to_owned());
        let active = active.to_ascii_lowercase();
        if !NAMES.contains(&active.as_str()) {
            return refuse(format!(
                "{} is not valid: it must be one of {}",
                vars::BACKEND,
                NAMES.join(", ")
            ));
        }
        let require_hsm = match get(lookup, vars::REQUIRE_HSM) {
            Some(raw) => parse_bool(vars::REQUIRE_HSM, &raw)?,
            None => false,
        };
        let health_secs = match get(lookup, vars::HEALTH_SECS) {
            Some(raw) => match raw.parse::<u64>() {
                Ok(n) if (MIN_HEALTH_SECS..=MAX_HEALTH_SECS).contains(&n) => n,
                _ => {
                    return refuse(format!(
                        "{} is not valid: it must be a whole number of seconds, {MIN_HEALTH_SECS} to {MAX_HEALTH_SECS}",
                        vars::HEALTH_SECS
                    ));
                }
            },
            None => DEFAULT_HEALTH_SECS,
        };
        let settings = Settings {
            active,
            require_hsm,
            health_every: Duration::from_secs(health_secs),
            aws_kms: Self::aws(lookup)?,
            gcp_kms: Self::gcp(lookup)?,
            azure_key_vault: Self::azure(lookup)?,
            vault_transit: Self::vault(lookup)?,
            pkcs11: Self::pkcs11(lookup)?,
        };
        if settings.active != LOCAL && !settings.configured().contains(&settings.active.as_str()) {
            return refuse(format!(
                "{} is {}, and that backend is not configured: set its key ({})",
                vars::BACKEND,
                settings.active,
                match settings.active.as_str() {
                    AWS_KMS => vars::AWS_KMS_KEY_ID,
                    GCP_KMS => vars::GCP_KMS_KEY,
                    AZURE_KEY_VAULT => vars::AZURE_KEY_ID,
                    VAULT_TRANSIT => vars::VAULT_TRANSIT_KEY,
                    _ => vars::PKCS11_KEY,
                }
            ));
        }
        if settings.require_hsm && settings.active == LOCAL {
            return refuse(format!(
                "{} is true, and {} is local: the local backend keeps its key in the process",
                vars::REQUIRE_HSM,
                vars::BACKEND
            ));
        }
        Ok(settings)
    }

    /// The provider backends that are configured.
    pub fn configured(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.aws_kms.is_some() {
            out.push(AWS_KMS);
        }
        if self.gcp_kms.is_some() {
            out.push(GCP_KMS);
        }
        if self.azure_key_vault.is_some() {
            out.push(AZURE_KEY_VAULT);
        }
        if self.vault_transit.is_some() {
            out.push(VAULT_TRANSIT);
        }
        if self.pkcs11.is_some() {
            out.push(PKCS11);
        }
        out
    }

    fn stray(lookup: Lookup<'_>, key: &str, others: &[&str]) -> Result<(), ConfigError> {
        for name in others {
            if get(lookup, name).is_some() {
                return refuse(format!(
                    "{name} is set and {key} is not: set {key} too, or unset {name}"
                ));
            }
        }
        Ok(())
    }

    fn aws(lookup: Lookup<'_>) -> Result<Option<AwsKmsSettings>, ConfigError> {
        let Some(key_id) = get(lookup, vars::AWS_KMS_KEY_ID) else {
            Self::stray(
                lookup,
                vars::AWS_KMS_KEY_ID,
                &[
                    vars::AWS_KMS_REGION,
                    vars::AWS_KMS_ENDPOINT,
                    vars::AWS_KMS_PREVIOUS_KEYS,
                ],
            )?;
            return Ok(None);
        };
        let previous = list(lookup, vars::AWS_KMS_PREVIOUS_KEYS);
        for p in &previous {
            if !p.starts_with("arn:") || !p.contains(":key/") {
                return refuse(format!(
                    "{} is not valid: each entry is a key ARN (arn:<partition>:kms:<region>:<account>:key/<id>)",
                    vars::AWS_KMS_PREVIOUS_KEYS
                ));
            }
        }
        Ok(Some(AwsKmsSettings {
            key_id,
            region: get(lookup, vars::AWS_KMS_REGION),
            endpoint: get(lookup, vars::AWS_KMS_ENDPOINT)
                .map(|e| https_url(vars::AWS_KMS_ENDPOINT, &e, true))
                .transpose()?,
            previous,
        }))
    }

    fn gcp(lookup: Lookup<'_>) -> Result<Option<GcpKmsSettings>, ConfigError> {
        let Some(key) = get(lookup, vars::GCP_KMS_KEY) else {
            Self::stray(
                lookup,
                vars::GCP_KMS_KEY,
                &[
                    vars::GCP_KMS_ENDPOINT,
                    vars::GCP_CREDENTIALS_FILE,
                    vars::GCP_KMS_PREVIOUS_KEYS,
                ],
            )?;
            return Ok(None);
        };
        if !valid_gcp_key(&key) {
            return refuse(format!(
                "{} is not valid: it must be projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>",
                vars::GCP_KMS_KEY
            ));
        }
        let previous = list(lookup, vars::GCP_KMS_PREVIOUS_KEYS);
        if let Some(bad) = previous.iter().find(|p| !valid_gcp_key(p)) {
            return refuse(format!(
                "{} is not valid: {bad} is not a CryptoKey resource name",
                vars::GCP_KMS_PREVIOUS_KEYS
            ));
        }
        let credentials_file = get(lookup, vars::GCP_CREDENTIALS_FILE).map(PathBuf::from);
        if let Some(path) = &credentials_file {
            read_secret_file(vars::GCP_CREDENTIALS_FILE, path)?;
        }
        Ok(Some(GcpKmsSettings {
            key,
            endpoint: match get(lookup, vars::GCP_KMS_ENDPOINT) {
                Some(e) => https_url(vars::GCP_KMS_ENDPOINT, &e, true)?,
                None => "https://cloudkms.googleapis.com".to_owned(),
            },
            credentials_file,
            previous,
        }))
    }

    fn azure(lookup: Lookup<'_>) -> Result<Option<AzureKeyVaultSettings>, ConfigError> {
        let names = [
            vars::AZURE_TENANT_ID,
            vars::AZURE_CLIENT_ID,
            vars::AZURE_CLIENT_SECRET,
            vars::AZURE_CLIENT_CERTIFICATE_FILE,
            vars::AZURE_FEDERATED_TOKEN_FILE,
            vars::AZURE_AUTHORITY_HOST,
            vars::AZURE_PREVIOUS_KEYS,
        ];
        let Some(key_id) = get(lookup, vars::AZURE_KEY_ID) else {
            Self::stray(lookup, vars::AZURE_KEY_ID, &names)?;
            return Ok(None);
        };
        let key_id = https_url(vars::AZURE_KEY_ID, &key_id, false)?;
        if uri::AzureKeyId::parse(&key_id).is_none() {
            return refuse(format!(
                "{} is not valid: it must be https://<vault>/keys/<name>, optionally with /<version>",
                vars::AZURE_KEY_ID
            ));
        }
        let previous = list(lookup, vars::AZURE_PREVIOUS_KEYS);
        if let Some(bad) = previous
            .iter()
            .find(|p| uri::AzureKeyId::parse(p).is_none())
        {
            return refuse(format!(
                "{} is not valid: {bad} is not a key URL (https://<vault>/keys/<name>[/<version>])",
                vars::AZURE_PREVIOUS_KEYS
            ));
        }
        let tenant = get(lookup, vars::AZURE_TENANT_ID);
        let client = get(lookup, vars::AZURE_CLIENT_ID);
        let secret = get(lookup, vars::AZURE_CLIENT_SECRET);
        let cert = get(lookup, vars::AZURE_CLIENT_CERTIFICATE_FILE).map(PathBuf::from);
        let federated = get(lookup, vars::AZURE_FEDERATED_TOKEN_FILE).map(PathBuf::from);
        let set = [secret.is_some(), cert.is_some(), federated.is_some()]
            .iter()
            .filter(|b| **b)
            .count();
        if set > 1 {
            return refuse(format!(
                "{}, {} and {} are three ways to sign in: set one",
                vars::AZURE_CLIENT_SECRET,
                vars::AZURE_CLIENT_CERTIFICATE_FILE,
                vars::AZURE_FEDERATED_TOKEN_FILE
            ));
        }
        let need = |what: &str| -> Result<(String, String), ConfigError> {
            match (&tenant, &client) {
                (Some(t), Some(c)) => Ok((t.clone(), c.clone())),
                _ => refuse(format!(
                    "{what} needs {} and {}",
                    vars::AZURE_TENANT_ID,
                    vars::AZURE_CLIENT_ID
                )),
            }
        };
        let credential = if let Some(secret) = secret {
            let (tenant_id, client_id) = need(vars::AZURE_CLIENT_SECRET)?;
            AzureCredential::ClientSecret {
                tenant_id,
                client_id,
                secret,
            }
        } else if let Some(file) = cert {
            let (tenant_id, client_id) = need(vars::AZURE_CLIENT_CERTIFICATE_FILE)?;
            read_secret_file(vars::AZURE_CLIENT_CERTIFICATE_FILE, &file)?;
            AzureCredential::ClientCertificate {
                tenant_id,
                client_id,
                file,
            }
        } else if let Some(file) = federated {
            let (tenant_id, client_id) = need(vars::AZURE_FEDERATED_TOKEN_FILE)?;
            AzureCredential::FederatedToken {
                tenant_id,
                client_id,
                file,
            }
        } else {
            if tenant.is_some() {
                return refuse(format!(
                    "{} is set without a credential: set {}, {} or {} (a managed identity needs no tenant)",
                    vars::AZURE_TENANT_ID,
                    vars::AZURE_CLIENT_SECRET,
                    vars::AZURE_CLIENT_CERTIFICATE_FILE,
                    vars::AZURE_FEDERATED_TOKEN_FILE
                ));
            }
            let endpoint = match (
                get(lookup, vars::IDENTITY_ENDPOINT),
                get(lookup, vars::IDENTITY_HEADER),
            ) {
                (Some(e), Some(h)) => Some((https_url(vars::IDENTITY_ENDPOINT, &e, true)?, h)),
                (None, None) => None,
                _ => {
                    return refuse(format!(
                        "{} and {} are set together (the platform sets both)",
                        vars::IDENTITY_ENDPOINT,
                        vars::IDENTITY_HEADER
                    ));
                }
            };
            AzureCredential::ManagedIdentity {
                client_id: client,
                endpoint,
            }
        };
        Ok(Some(AzureKeyVaultSettings {
            key_id,
            authority_host: match get(lookup, vars::AZURE_AUTHORITY_HOST) {
                Some(h) => https_url(vars::AZURE_AUTHORITY_HOST, &h, false)?,
                None => "https://login.microsoftonline.com".to_owned(),
            },
            credential,
            previous,
        }))
    }

    fn vault(lookup: Lookup<'_>) -> Result<Option<VaultTransitSettings>, ConfigError> {
        let names = [
            vars::VAULT_ADDR,
            vars::VAULT_NAMESPACE,
            vars::VAULT_TRANSIT_MOUNT,
            vars::VAULT_TOKEN,
            vars::VAULT_TOKEN_FILE,
            vars::VAULT_APPROLE_ROLE_ID,
            vars::VAULT_APPROLE_SECRET_ID_FILE,
            vars::VAULT_KUBERNETES_ROLE,
            vars::VAULT_KUBERNETES_TOKEN_FILE,
            vars::VAULT_AUTH_MOUNT,
            vars::VAULT_PREVIOUS_KEYS,
        ];
        let Some(key) = get(lookup, vars::VAULT_TRANSIT_KEY) else {
            Self::stray(lookup, vars::VAULT_TRANSIT_KEY, &names)?;
            return Ok(None);
        };
        let Some(addr) = get(lookup, vars::VAULT_ADDR) else {
            return refuse(format!(
                "{} needs {}",
                vars::VAULT_TRANSIT_KEY,
                vars::VAULT_ADDR
            ));
        };
        let addr = https_url(vars::VAULT_ADDR, &addr, true)?;
        let mount = get(lookup, vars::VAULT_TRANSIT_MOUNT).unwrap_or_else(|| "transit".to_owned());
        if !valid_vault_path(&mount, true) || !valid_vault_path(&key, false) {
            return refuse(format!(
                "{} or {} is not valid: letters, digits, -, _ and . (and / between a mount's segments)",
                vars::VAULT_TRANSIT_MOUNT,
                vars::VAULT_TRANSIT_KEY
            ));
        }
        let previous = list(lookup, vars::VAULT_PREVIOUS_KEYS);
        if let Some(bad) = previous
            .iter()
            .find(|p| vault_transit_ref_parts(p).is_none())
        {
            return refuse(format!(
                "{} is not valid: {bad} is not <mount>/keys/<name>",
                vars::VAULT_PREVIOUS_KEYS
            ));
        }
        let token = get(lookup, vars::VAULT_TOKEN);
        let token_file = get(lookup, vars::VAULT_TOKEN_FILE).map(PathBuf::from);
        let role_id = get(lookup, vars::VAULT_APPROLE_ROLE_ID);
        let k8s_role = get(lookup, vars::VAULT_KUBERNETES_ROLE);
        let methods = [
            token.is_some(),
            token_file.is_some(),
            role_id.is_some(),
            k8s_role.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if methods != 1 {
            return refuse(format!(
                "Vault Transit needs exactly one way to log in: {}, {}, {} (with {}) or {}",
                vars::VAULT_TOKEN,
                vars::VAULT_TOKEN_FILE,
                vars::VAULT_APPROLE_ROLE_ID,
                vars::VAULT_APPROLE_SECRET_ID_FILE,
                vars::VAULT_KUBERNETES_ROLE
            ));
        }
        let auth_mount = get(lookup, vars::VAULT_AUTH_MOUNT);
        if auth_mount
            .as_deref()
            .is_some_and(|m| !valid_vault_path(m, true))
        {
            return refuse(format!(
                "{} is not a valid mount path",
                vars::VAULT_AUTH_MOUNT
            ));
        }
        let auth = if let Some(token) = token {
            VaultAuth::Token(token)
        } else if let Some(file) = token_file {
            VaultAuth::TokenFile(file)
        } else if let Some(role_id) = role_id {
            let Some(file) = get(lookup, vars::VAULT_APPROLE_SECRET_ID_FILE).map(PathBuf::from)
            else {
                return refuse(format!(
                    "{} needs {}",
                    vars::VAULT_APPROLE_ROLE_ID,
                    vars::VAULT_APPROLE_SECRET_ID_FILE
                ));
            };
            read_secret_file(vars::VAULT_APPROLE_SECRET_ID_FILE, &file)?;
            VaultAuth::AppRole {
                mount: auth_mount.unwrap_or_else(|| "approle".to_owned()),
                role_id,
                secret_id_file: file,
            }
        } else {
            VaultAuth::Kubernetes {
                mount: auth_mount.unwrap_or_else(|| "kubernetes".to_owned()),
                role: k8s_role.unwrap_or_default(),
                token_file: get(lookup, vars::VAULT_KUBERNETES_TOKEN_FILE)
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_KUBERNETES_TOKEN_FILE)),
            }
        };
        Ok(Some(VaultTransitSettings {
            addr,
            namespace: get(lookup, vars::VAULT_NAMESPACE),
            mount,
            key,
            auth,
            previous,
        }))
    }

    fn pkcs11(lookup: Lookup<'_>) -> Result<Option<Pkcs11Settings>, ConfigError> {
        let names = [
            vars::PKCS11_MODULE,
            vars::PKCS11_PIN,
            vars::PKCS11_PIN_FILE,
            vars::PKCS11_PREVIOUS_KEYS,
        ];
        let Some(key) = get(lookup, vars::PKCS11_KEY) else {
            Self::stray(lookup, vars::PKCS11_KEY, &names)?;
            return Ok(None);
        };
        let key = uri::Pkcs11Uri::parse(&key)
            .map_err(|why| ConfigError(format!("{} is not valid: {why}", vars::PKCS11_KEY)))?;
        let Some(module) = get(lookup, vars::PKCS11_MODULE).map(PathBuf::from) else {
            return refuse(format!(
                "{} needs {}",
                vars::PKCS11_KEY,
                vars::PKCS11_MODULE
            ));
        };
        read_secret_file(vars::PKCS11_MODULE, &module)?;
        let pin = match (
            get(lookup, vars::PKCS11_PIN),
            get(lookup, vars::PKCS11_PIN_FILE),
        ) {
            (Some(pin), None) => pin,
            (None, Some(file)) => {
                let path = PathBuf::from(file);
                read_secret_file(vars::PKCS11_PIN_FILE, &path)?;
                std::fs::read_to_string(&path)
                    .map_err(|_| {
                        ConfigError(format!("{}: the file does not read", vars::PKCS11_PIN_FILE))
                    })?
                    .trim_end_matches(['\r', '\n'])
                    .to_owned()
            }
            (Some(_), Some(_)) => {
                return refuse(format!(
                    "{} and {} are both set: set one",
                    vars::PKCS11_PIN,
                    vars::PKCS11_PIN_FILE
                ));
            }
            (None, None) => {
                return refuse(format!(
                    "{} needs the user PIN: {} or {}",
                    vars::PKCS11_KEY,
                    vars::PKCS11_PIN,
                    vars::PKCS11_PIN_FILE
                ));
            }
        };
        if pin.is_empty() {
            return refuse(format!(
                "the PKCS#11 user PIN ({}) is empty",
                vars::PKCS11_PIN
            ));
        }
        let mut previous = Vec::new();
        for p in list(lookup, vars::PKCS11_PREVIOUS_KEYS) {
            previous.push(uri::Pkcs11Uri::parse(&p).map_err(|why| {
                ConfigError(format!(
                    "{} is not valid: {why}",
                    vars::PKCS11_PREVIOUS_KEYS
                ))
            })?);
        }
        Ok(Some(Pkcs11Settings {
            module,
            key,
            pin,
            previous,
        }))
    }
}

/// `(mount, name)` of a Vault Transit key reference `<mount>/keys/<name>`.
pub fn vault_transit_ref_parts(key_ref: &str) -> Option<(&str, &str)> {
    let (mount, name) = key_ref.rsplit_once("/keys/")?;
    (valid_vault_path(mount, true) && valid_vault_path(name, false)).then_some((mount, name))
}

/// What a component gives the backends to reach their services.
#[derive(Clone, Default)]
pub struct Connect {
    /// PEM certificates trusted besides the system's roots (the
    /// installation's `BRUTOR_EXTRA_CA_FILE`).
    pub extra_roots_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for Connect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connect")
            .field("extra_roots", &self.extra_roots_pem.is_some())
            .finish_non_exhaustive()
    }
}

/// The configured backends of a process.
#[derive(Clone)]
pub struct ConfiguredBackends {
    settings: Settings,
    providers: Vec<Arc<dyn KeyBackend>>,
}

impl std::fmt::Debug for ConfiguredBackends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfiguredBackends")
            .field("active", &self.settings.active)
            .field(
                "providers",
                &self
                    .providers
                    .iter()
                    .map(|p| p.name().to_owned())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[cfg(not(all(
    feature = "aws-kms",
    feature = "gcp-kms",
    feature = "azure-key-vault",
    feature = "vault-transit",
    feature = "pkcs11"
)))]
fn not_built(name: &str) -> BackendError {
    BackendError::NotConfigured(format!(
        "{name} (this component was built without the {name} backend)"
    ))
}

impl ConfiguredBackends {
    /// Build every configured provider. Nothing is checked over the network
    /// yet ([`ConfiguredBackends::check_at_start`] does).
    pub async fn connect(settings: Settings, connect: &Connect) -> Result<Self, BackendError> {
        let mut providers: Vec<Arc<dyn KeyBackend>> = Vec::new();
        if let Some(s) = &settings.aws_kms {
            #[cfg(feature = "aws-kms")]
            providers.push(Arc::new(
                aws_kms::AwsKms::connect(s.clone(), Some(aws_kms::http_client(connect)?)).await?,
            ));
            #[cfg(not(feature = "aws-kms"))]
            {
                let _ = (s, connect);
                return Err(not_built(AWS_KMS));
            }
        }
        if let Some(s) = &settings.gcp_kms {
            #[cfg(feature = "gcp-kms")]
            providers.push(Arc::new(gcp_kms::GcpKms::connect(s.clone(), connect)?));
            #[cfg(not(feature = "gcp-kms"))]
            {
                let _ = (s, connect);
                return Err(not_built(GCP_KMS));
            }
        }
        if let Some(s) = &settings.azure_key_vault {
            #[cfg(feature = "azure-key-vault")]
            providers.push(Arc::new(azure_kv::AzureKeyVault::connect(
                s.clone(),
                connect,
            )?));
            #[cfg(not(feature = "azure-key-vault"))]
            {
                let _ = (s, connect);
                return Err(not_built(AZURE_KEY_VAULT));
            }
        }
        if let Some(s) = &settings.vault_transit {
            #[cfg(feature = "vault-transit")]
            providers.push(Arc::new(vault_transit::VaultTransit::connect(
                s.clone(),
                connect,
            )?));
            #[cfg(not(feature = "vault-transit"))]
            {
                let _ = (s, connect);
                return Err(not_built(VAULT_TRANSIT));
            }
        }
        if let Some(s) = &settings.pkcs11 {
            #[cfg(feature = "pkcs11")]
            providers.push(Arc::new(pkcs11::Pkcs11::connect(s.clone()).await?));
            #[cfg(not(feature = "pkcs11"))]
            {
                let _ = (s, connect);
                return Err(not_built(PKCS11));
            }
        }
        providers.shrink_to_fit();
        Ok(Self {
            settings,
            providers,
        })
    }

    /// The settings these were built from.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The backend new versions go under.
    pub fn active(&self) -> &str {
        &self.settings.active
    }

    /// The provider backends.
    pub fn providers(&self) -> &[Arc<dyn KeyBackend>] {
        &self.providers
    }

    /// The backends of this process: `local` (always, for the bootstrap
    /// version and versions not yet re-wrapped) and every provider.
    pub fn backends(&self, local: Arc<dyn KeyBackend>) -> Backends {
        self.providers
            .iter()
            .cloned()
            .fold(Backends::new().with(local), |b, p| b.with(p))
    }

    /// Check every provider. Each result is independent; a failure is an
    /// unhealthy result, never an error.
    pub async fn check(&self) -> Vec<BackendHealth> {
        let mut out = Vec::with_capacity(self.providers.len());
        for p in &self.providers {
            out.push(p.health().await);
        }
        out
    }

    /// The checks a start makes: every provider is healthy (it answers, its
    /// key is enabled and fit, a probe wraps and unwraps), and, with
    /// `BRUTOR_KEYRING_REQUIRE_HSM_ENABLED`, every provider's key is in an HSM.
    /// The error names each backend that failed and why.
    pub async fn check_at_start(&self) -> Result<Vec<BackendHealth>, String> {
        let results = self.check().await;
        let mut problems = Vec::new();
        for h in &results {
            if !h.healthy {
                problems.push(format!("{}: {}", h.backend, h.detail));
            } else if self.settings.require_hsm && h.protection != Protection::Hsm {
                problems.push(format!(
                    "{}: the key is protected as {}, and {} is true",
                    h.backend,
                    h.protection.as_str(),
                    vars::REQUIRE_HSM
                ));
            }
        }
        if problems.is_empty() {
            Ok(results)
        } else {
            Err(problems.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn read(pairs: &[(&str, &str)]) -> Result<Settings, ConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Settings::read(&move |name: &str| map.get(name).cloned())
    }

    #[test]
    fn nothing_set_is_the_local_backend() {
        let s = read(&[]).unwrap();
        assert_eq!(s.active, LOCAL);
        assert!(s.configured().is_empty());
        assert_eq!(s.health_every, Duration::from_secs(DEFAULT_HEALTH_SECS));
    }

    #[test]
    fn an_unknown_or_unconfigured_backend_is_refused() {
        assert!(
            read(&[(vars::BACKEND, "kms")])
                .unwrap_err()
                .0
                .contains("one of")
        );
        let e = read(&[(vars::BACKEND, "aws-kms")]).unwrap_err();
        assert!(e.0.contains(vars::AWS_KMS_KEY_ID), "{e}");
        assert!(
            read(&[(vars::REQUIRE_HSM, "true")])
                .unwrap_err()
                .0
                .contains("local")
        );
        assert!(read(&[(vars::HEALTH_SECS, "5")]).is_err());
    }

    #[test]
    fn a_providers_variable_without_its_key_is_refused() {
        let e = read(&[(vars::VAULT_ADDR, "https://vault:8200")]).unwrap_err();
        assert!(e.0.contains(vars::VAULT_TRANSIT_KEY), "{e}");
        let e = read(&[(vars::AZURE_CLIENT_SECRET, "x")]).unwrap_err();
        assert!(e.0.contains(vars::AZURE_KEY_ID), "{e}");
        assert!(
            !e.0.contains("x is"),
            "a secret's value is never echoed: {e}"
        );
    }

    #[test]
    fn aws_and_gcp_keys_are_checked() {
        let s = read(&[
            (vars::BACKEND, "aws-kms"),
            (vars::AWS_KMS_KEY_ID, "alias/brutor"),
            (vars::AWS_KMS_ENDPOINT, "http://localstack:4566/"),
        ])
        .unwrap();
        assert_eq!(
            s.aws_kms.unwrap().endpoint.as_deref(),
            Some("http://localstack:4566")
        );
        assert!(
            read(&[
                (vars::AWS_KMS_KEY_ID, "k"),
                (vars::AWS_KMS_PREVIOUS_KEYS, "alias/x")
            ])
            .is_err()
        );
        assert!(read(&[(vars::GCP_KMS_KEY, "projects/p/keyRings/r")]).is_err());
        let s = read(&[(
            vars::GCP_KMS_KEY,
            "projects/p/locations/global/keyRings/r/cryptoKeys/k",
        )])
        .unwrap();
        assert_eq!(
            s.gcp_kms.unwrap().endpoint,
            "https://cloudkms.googleapis.com"
        );
    }

    #[test]
    fn azure_takes_one_credential() {
        let key = (vars::AZURE_KEY_ID, "https://v.vault.azure.net/keys/k");
        let s = read(&[key]).unwrap();
        assert!(matches!(
            s.azure_key_vault.unwrap().credential,
            AzureCredential::ManagedIdentity {
                client_id: None,
                endpoint: None
            }
        ));
        assert!(
            read(&[key, (vars::AZURE_CLIENT_SECRET, "s")])
                .unwrap_err()
                .0
                .contains(vars::AZURE_TENANT_ID)
        );
        assert!(
            read(&[
                key,
                (vars::AZURE_TENANT_ID, "t"),
                (vars::AZURE_CLIENT_ID, "c"),
                (vars::AZURE_CLIENT_SECRET, "s"),
                (vars::AZURE_FEDERATED_TOKEN_FILE, "/f"),
            ])
            .unwrap_err()
            .0
            .contains("set one")
        );
        assert!(read(&[(vars::AZURE_KEY_ID, "http://v.vault.azure.net/keys/k")]).is_err());
        assert!(read(&[(vars::AZURE_KEY_ID, "https://v.vault.azure.net/secrets/k")]).is_err());
        assert!(read(&[key, (vars::IDENTITY_ENDPOINT, "http://x")]).is_err());
    }

    #[test]
    fn vault_takes_exactly_one_login() {
        let base = [
            (vars::VAULT_TRANSIT_KEY, "brutor"),
            (vars::VAULT_ADDR, "https://vault:8200"),
        ];
        assert!(read(&base).unwrap_err().0.contains("exactly one"));
        let mut both = base.to_vec();
        both.push((vars::VAULT_TOKEN, "t"));
        both.push((vars::VAULT_KUBERNETES_ROLE, "r"));
        assert!(read(&both).is_err());
        let mut k8s = base.to_vec();
        k8s.push((vars::VAULT_KUBERNETES_ROLE, "brutor"));
        let s = read(&k8s).unwrap().vault_transit.unwrap();
        assert_eq!(s.mount, "transit");
        assert!(matches!(&s.auth, VaultAuth::Kubernetes { mount, .. } if mount == "kubernetes"));
        let mut bad = base.to_vec();
        bad.push((vars::VAULT_TOKEN, "t"));
        bad.push((vars::VAULT_TRANSIT_MOUNT, "/transit"));
        assert!(read(&bad).is_err());
        assert_eq!(
            vault_transit_ref_parts("org/transit/keys/k"),
            Some(("org/transit", "k"))
        );
        assert_eq!(vault_transit_ref_parts("transit/k"), None);
    }

    #[test]
    fn every_variable_read_is_listed() {
        let src = include_str!("mod.rs");
        for (line_no, line) in src.lines().enumerate() {
            if let Some(rest) = line.trim().strip_prefix("pub const ")
                && line.contains(": &str = \"")
                && (rest.contains("BRUTOR_KEYRING_") || rest.contains("IDENTITY_"))
            {
                let value = rest.split('"').nth(1).unwrap();
                assert!(
                    ENV_NAMES.contains(&value),
                    "line {}: {value} is not in ENV_NAMES",
                    line_no + 1
                );
            }
        }
    }
}
