// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Google Vertex AI Backend
//!
//! Routes Anthropic Messages format requests to Google Vertex AI.
//! Handles:
//! - `:rawPredict` / `:streamRawPredict` endpoint construction
//! - Google OAuth Bearer token authentication with the row's service account
//!   key (the JWT bearer grant against the account's token endpoint, through
//!   the outbound-policy client; token caching)
//! - Beta header stripping (Vertex rejects unknown beta flags)
//! - Model name mapping for Vertex endpoint format
//!
//! ## Authentication
//!
//! A Vertex AI row is called with the service account the row carries, and
//! with no other identity. The gateway process's
//! own Google identity (`GOOGLE_APPLICATION_CREDENTIALS`, the gcloud
//! configuration, the metadata server of the node it runs on: Application
//! Default Credentials) is the operator's; a row without a credential used
//! it, so any tenant able to create a model row acted as the operator in
//! Google Cloud. Such a row is refused (`provider_credential_missing`) and
//! this module never asks for the ambient identity.
//!
//! The token of each service account is cached and renewed before it
//! expires. It is requested through the outbound-policy client, as every
//! administrator destination is: the account's `token_uri` comes from the
//! row, so it is judged by the outbound policy (the library this replaced
//! sent it, with the signed assertion, to whatever address the row named,
//! on a client of its own that trusted neither BRUTOR_EXTRA_CA_FILE nor
//! went through BRUTOR_OUTBOUND_PROXY).

use std::sync::Arc;

use serde_json::{Value, json};

use super::{BackendAdapter, BetaFilter};
use crate::models::db::LlmModel;

// ---------------------------------------------------------------------------
// Vertex AI token management
// ---------------------------------------------------------------------------

/// The OAuth scope of a Vertex AI call.
const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// How long an assertion is valid (Google takes an hour at most).
const ASSERTION_LIFETIME_SECS: u64 = 3600;
/// A token is renewed this long before it expires.
const RENEW_BEFORE: std::time::Duration = std::time::Duration::from_secs(300);
/// The token request's timeout.
const TOKEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A service account as a row carries it (Google's JSON key file): what the
/// token exchange needs and nothing else. The fields the Control Plane
/// requires when the row is saved (`provider_config.service_account_problem`):
/// `private_key`, `client_email` and `token_uri`, as strings.
#[derive(serde::Deserialize)]
struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    private_key_id: Option<String>,
    token_uri: String,
}

/// How many times a service account was parsed (the tests' count).
#[cfg(test)]
static PARSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A parsed service account: its signing key and the token it last
/// obtained. Its `Debug` shows the account's e-mail only.
struct ServiceAccount {
    email: String,
    key: jsonwebtoken::EncodingKey,
    key_id: Option<String>,
    token_uri: String,
    token: tokio::sync::Mutex<Option<(String, std::time::Instant)>>,
}

impl std::fmt::Debug for ServiceAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccount")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

impl ServiceAccount {
    /// The account a row's JSON describes: an RSA private key in a PEM
    /// `PRIVATE KEY` (PKCS#8) section, the account's e-mail and an http(s)
    /// token endpoint. `None` for anything else.
    fn parse(json: &str) -> Option<Self> {
        #[cfg(test)]
        PARSED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let key: ServiceAccountKey = serde_json::from_str(json).ok()?;
        if !key.private_key.contains("-----BEGIN PRIVATE KEY-----") {
            return None;
        }
        let token_uri = key.token_uri;
        let parsed = reqwest::Url::parse(&token_uri).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return None;
        }
        Some(Self {
            email: key.client_email,
            key: jsonwebtoken::EncodingKey::from_rsa_pem(key.private_key.as_bytes()).ok()?,
            key_id: key.private_key_id,
            token_uri,
            token: tokio::sync::Mutex::new(None),
        })
    }

    /// A Vertex AI access token of the account: the one it holds while it
    /// has more than [`RENEW_BEFORE`] left, else a new one from the
    /// account's token endpoint (the OAuth 2.0 JWT bearer grant),
    /// requested through the outbound-policy client: the endpoint (the
    /// account's own `token_uri`, written by whoever created the row) is
    /// judged by the outbound policy, verified against the installation's
    /// trust, and reached through the egress proxy where one is set. The
    /// error never holds the key, the assertion or the token.
    async fn token(&self) -> Result<String, String> {
        let mut held = self.token.lock().await;
        if let Some((token, expires)) = held.as_ref()
            && *expires > std::time::Instant::now() + RENEW_BEFORE
        {
            return Ok(token.clone());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "the system clock is before 1970".to_string())?
            .as_secs();
        // hyper never resolves an IP literal: the policy judges one here; a
        // name is judged by the client's resolver (or the egress relay).
        crate::services::outbound_policy::check_url(&self.token_uri).map_err(|d| d.to_string())?;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = self.key_id.clone();
        let claims = json!({
            "iss": self.email,
            "scope": CLOUD_PLATFORM_SCOPE,
            "aud": self.token_uri,
            "iat": now,
            "exp": now + ASSERTION_LIFETIME_SECS,
        });
        let assertion = jsonwebtoken::encode(&header, &claims, &self.key)
            .map_err(|_| "the service account's key cannot sign an assertion".to_string())?;
        let response = token_client()?
            .post(&self.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|e| {
                format!(
                    "the token endpoint of the service account could not be reached: {}",
                    error_chain(&e)
                )
            })?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            // Google's error code only (`invalid_grant`), never the rest.
            let code = body
                .get("error")
                .and_then(Value::as_str)
                .filter(|c| c.len() <= 64 && c.bytes().all(|b| b.is_ascii_graphic()))
                .unwrap_or("no error code");
            return Err(format!("the token endpoint answered {status} ({code})"));
        }
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or("the token endpoint answered no access token")?
            .to_string();
        // An endpoint's lifetime is not trusted to be sane: one past an hour
        // is held for an hour (what Google grants), none or a bad one not at
        // all (asked again on the next call).
        let lifetime = body
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(ASSERTION_LIFETIME_SECS);
        let expires = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(lifetime))
            .unwrap_or_else(std::time::Instant::now);
        *held = Some((token.clone(), expires));
        Ok(token)
    }
}

/// `error` and every error under it, displayed: a policy refusal is a
/// cause several levels down.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut said = error.to_string();
    let mut cause = error.source();
    while let Some(e) = cause {
        said.push_str(": ");
        said.push_str(&e.to_string());
        cause = e.source();
    }
    said
}

/// The client of the token endpoints: the outbound-policy client (the
/// policy, the installation's trust, the egress proxy). No redirect is
/// followed with an assertion in the body.
fn token_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = crate::services::outbound_policy::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TOKEN_TIMEOUT)
        .build()
        .map_err(|e| format!("the token client could not be built: {e}"))?;
    Ok(CLIENT.get_or_init(|| client))
}

/// What the gateway keeps per service account, keyed by the SHA-256 of the
/// service-account JSON a row carries.
#[derive(Default)]
struct KnownAccounts {
    /// The parsed accounts, one per credential a token was asked for, each
    /// with the token it holds. There is no entry for the process's own
    /// identity.
    ///
    /// There was one provider for the whole process, the first one built:
    /// every later Vertex row, of any tenant, was
    /// called with the first row's Google access token.
    accounts: std::collections::HashMap<[u8; 32], Arc<ServiceAccount>>,
    /// The accounts the dispatch check has parsed and found to be service
    /// accounts: their hashes, and nothing of the accounts themselves. A
    /// parsed account is kept only once a token is asked for.
    parsed: std::collections::HashSet<[u8; 32]>,
}

/// An account is parsed once for the dispatch check and once for its token,
/// per credential, not on every request. An account that does not parse is
/// not remembered. The lock is never held across an `await`.
static KNOWN_ACCOUNTS: std::sync::LazyLock<std::sync::RwLock<KnownAccounts>> =
    std::sync::LazyLock::new(Default::default);

/// More entries than this, of either kind, and both are emptied: an account
/// is parsed again from the row on its next call.
const MAX_KNOWN_ACCOUNTS: usize = 1024;

impl KnownAccounts {
    fn read() -> std::sync::RwLockReadGuard<'static, KnownAccounts> {
        KNOWN_ACCOUNTS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The map to add an entry to, emptied first when it is full.
    fn write() -> std::sync::RwLockWriteGuard<'static, KnownAccounts> {
        let mut known = KNOWN_ACCOUNTS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if known.accounts.len().max(known.parsed.len()) >= MAX_KNOWN_ACCOUNTS {
            *known = KnownAccounts::default();
        }
        known
    }
}

/// The service account a row carries, as JSON, with its hash:
/// `provider_config`'s `gcp_credentials_json`, and nothing else. `None` for
/// a row that carries none. A row's `api_key` is not read: the base64
/// service account it once carried is not a credential of a Vertex AI row
/// (the same string was sent in an API-key header on
/// the routes the generic forwarder served).
fn row_account(model: &LlmModel) -> Option<([u8; 32], String)> {
    use sha2::{Digest, Sha256};
    let account = model
        .provider_config
        .as_deref()
        .and_then(|json| {
            serde_json::from_str::<crate::services::cloud_auth::ProviderCredentials>(json).ok()
        })
        .and_then(|creds| creds.gcp_credentials_json)?;
    Some((Sha256::digest(account.as_bytes()).into(), account))
}

/// True for a row that carries a service account of its own (the dispatch
/// check). Nothing of the account is kept.
fn row_has_a_service_account(model: &LlmModel) -> bool {
    let Some((key, account)) = row_account(model) else {
        return false;
    };
    {
        let known = KnownAccounts::read();
        if known.parsed.contains(&key) || known.accounts.contains_key(&key) {
            return true;
        }
    }
    if ServiceAccount::parse(&account).is_none() {
        return false;
    }
    KnownAccounts::write().parsed.insert(key);
    true
}

/// The service account a row carries, kept per credential; `None` for a
/// row that carries no service account.
fn row_service_account(model: &LlmModel) -> Option<Arc<ServiceAccount>> {
    let (key, account) = row_account(model)?;
    let cached = KnownAccounts::read().accounts.get(&key).cloned();
    if cached.is_some() {
        return cached;
    }
    let account = Arc::new(ServiceAccount::parse(&account)?);
    KnownAccounts::write().accounts.insert(key, account.clone());
    Some(account)
}

/// The message of a Vertex AI row that carries no service account.
pub(crate) fn missing_credential(model: &LlmModel) -> String {
    format!(
        "provider_credential_missing: model '{}' (provider '{}') has no Google service account \
         of its own. A Vertex AI request is authenticated with the model's own service account \
         (the model's cloud credentials, `gcp_credentials_json`: a service account key with an \
         RSA private key), never with the gateway's own Google identity. \
         Nothing was sent.",
        model.model_name, model.provider
    )
}

/// A Google access token for a Vertex AI row: the token of the service
/// account the row carries. A row that carries none gets an error and no
/// token; there is no other identity to fall back to. Such a row is
/// refused at dispatch (`providers::dispatch_refusal`); this is the same
/// rule where the token is made.
pub async fn get_access_token(model: &LlmModel) -> Result<String, String> {
    let Some(account) = row_service_account(model) else {
        return Err(missing_credential(model));
    };
    account
        .token()
        .await
        .map_err(|e| format!("Failed to get GCP access token: {e}"))
}

// ---------------------------------------------------------------------------
// VertexBackend
// ---------------------------------------------------------------------------

pub struct VertexBackend;

impl VertexBackend {
    /// The location, the project and the Vertex model id of a row:
    /// `provider_config` first, then `model_metadata`. Neither the location
    /// nor the project has a default (a
    /// row that named no location was sent to `us-central1`, and one that
    /// named no project to the project `my-project`, with the row's own
    /// access token).
    pub(crate) fn endpoint_parts(model: &LlmModel) -> (Option<String>, Option<String>, String) {
        // Try provider_config (new UI-based credentials)
        let (pc_project, pc_location) = model
            .provider_config
            .as_deref()
            .and_then(|json| {
                serde_json::from_str::<crate::services::cloud_auth::ProviderCredentials>(json).ok()
            })
            .map(|c| (c.gcp_project_id, c.gcp_location))
            .unwrap_or((None, None));

        let metadata = model.model_metadata.as_ref().and_then(|m| m.as_object());

        let region = pc_location
            .or_else(|| {
                metadata
                    .and_then(|m| m.get("region"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty());

        let project = pc_project
            .or_else(|| {
                metadata
                    .and_then(|m| m.get("project"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());

        let vertex_model = metadata
            .and_then(|m| m.get("vertex_model"))
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| model.model_name.clone());

        (region, project, vertex_model)
    }

    /// The location and the project of a Vertex AI row, as configured
    /// (`provider_config`, then `model_metadata`); `None` for what the row
    /// does not name.
    pub(crate) fn location_and_project(model: &LlmModel) -> (Option<String>, Option<String>) {
        let (location, project, _) = Self::endpoint_parts(model);
        (location, project)
    }

    /// The URL of a publisher model of a Vertex AI row, without the
    /// `:<method>` suffix, built by the one builder of a Vertex host
    /// (`cloud_hosts::vertex_publisher_model_url`) from the row's checked
    /// location and project (a location such as
    /// `x.attacker.example/` put the request, with the Google access token,
    /// on another host). `model_name` is the model as the row names it; the
    /// catalog's `vertex_ai/` prefix is part of no Vertex model id.
    pub(crate) fn publisher_model_url(
        model: &LlmModel,
        publisher: &'static str,
        model_name: &str,
    ) -> Result<String, String> {
        let (location, project) = Self::location_and_project(model);
        let model_name = model_name.strip_prefix("models/").unwrap_or(model_name);
        let model_name = model_name
            .strip_prefix("vertex_ai/")
            .or_else(|| model_name.strip_prefix("vertex/"))
            .unwrap_or(model_name);
        project
            .ok_or_else(|| {
                "the model names no Google Cloud project (set the project in the model's cloud \
                 credentials)"
                    .to_string()
            })
            .and_then(|project| {
                let location = location.ok_or_else(|| {
                    "the model names no Vertex AI location (set gcp_location in the model's \
                     cloud credentials)"
                        .to_string()
                })?;
                crate::services::cloud_hosts::vertex_publisher_model_url(
                    &location, &project, publisher, model_name,
                )
            })
            .map_err(|reason| {
                format!(
                    "provider_endpoint_invalid: the Vertex AI endpoint of model '{}' (provider \
                 '{}') cannot be built: {reason}. Nothing was sent.",
                    model.model_name, model.provider
                )
            })
    }

    /// The context-cache collection URL of a Gemini row's project and
    /// location, and its model's resource name
    /// (`cloud_hosts::vertex_cached_contents`), from the same configuration
    /// and checks as [`Self::publisher_model_url`].
    pub fn cached_contents_target(model: &LlmModel) -> Result<(String, String), String> {
        let (location, project) = Self::location_and_project(model);
        let name = model.model_name.as_str();
        let name = name.strip_prefix("models/").unwrap_or(name);
        let name = name
            .strip_prefix("vertex_ai/")
            .or_else(|| name.strip_prefix("vertex/"))
            .unwrap_or(name);
        let project =
            project.ok_or_else(|| "the model names no Google Cloud project".to_string())?;
        let location =
            location.ok_or_else(|| "the model names no Vertex AI location".to_string())?;
        crate::services::cloud_hosts::vertex_cached_contents(&location, &project, name)
    }

    /// Why a Vertex AI row cannot be sent: it carries no service account of
    /// its own (it was called with the gateway's own Google identity),
    /// or its URL, built from its location and project, cannot be built: one
    /// of them is not a name, or there is no project. `None`
    /// for a row that can be authenticated and sent. A Claude row with an
    /// `api_url` is sent there and builds no host; a Gemini row is always
    /// built.
    pub(crate) fn row_problem(model: &LlmModel) -> Option<(&'static str, String)> {
        if !row_has_a_service_account(model) {
            return Some(("provider_credential_missing", missing_credential(model)));
        }
        let claude = model.model_name.to_ascii_lowercase().contains("claude");
        let built = if claude {
            if model.api_url.as_deref().is_some_and(|u| !u.is_empty()) {
                return None;
            }
            let (_, _, vertex_model) = Self::endpoint_parts(model);
            Self::publisher_model_url(model, "anthropic", &vertex_model)
        } else {
            Self::publisher_model_url(model, "google", &model.model_name)
        };
        built
            .err()
            .map(|reason| ("provider_endpoint_invalid", reason))
    }
}

impl BackendAdapter for VertexBackend {
    fn backend_name(&self) -> &str {
        "vertex"
    }

    fn messages_url(&self, model: &LlmModel, streaming: bool) -> String {
        if let Some(ref url) = model.api_url
            && !url.is_empty()
        {
            let base = url.trim_end_matches('/');
            return if streaming {
                format!("{base}:streamRawPredict")
            } else {
                format!("{base}:rawPredict")
            };
        }

        let (_, _, vertex_model) = Self::endpoint_parts(model);
        // A row whose location or project is not a name is refused at
        // dispatch (`providers::dispatch_refusal`). Should one get here, it
        // gets a URL nothing can be sent to.
        let base =
            Self::publisher_model_url(model, "anthropic", &vertex_model).unwrap_or_else(|_| {
                format!(
                    "{}://vertex_ai/endpoint-invalid",
                    crate::services::providers::NO_UPSTREAM_SCHEME
                )
            });
        if streaming {
            format!("{base}:streamRawPredict")
        } else {
            format!("{base}:rawPredict")
        }
    }

    fn count_tokens_url(&self, _model: &LlmModel) -> Option<String> {
        None
    }

    fn auth_headers(&self, _model: &LlmModel) -> Vec<(String, String)> {
        // Auth headers are computed asynchronously via get_access_token().
        // The orchestrator calls get_access_token() and adds the Bearer header.
        // We can't do async work in a sync trait method, so return empty here.
        //
        // The orchestrator must check if provider == "vertex_ai" and call
        // get_access_token() to add the Authorization header.
        vec![]
    }

    fn filter_beta_headers(&self, beta_value: &str) -> Option<String> {
        BetaFilter::strip_all().filter(beta_value)
    }

    fn transform_request(&self, body: &mut Value, model: &LlmModel) {
        let obj = match body.as_object_mut() {
            Some(o) => o,
            None => return,
        };

        // Set the model name as Vertex expects it
        let (_, _, vertex_model) = Self::endpoint_parts(model);
        obj.insert("model".into(), Value::String(vertex_model));

        // Add anthropic_version to body
        if !obj.contains_key("anthropic_version") {
            obj.insert(
                "anthropic_version".into(),
                Value::String("2023-06-01".into()),
            );
        }

        // Map effort → thinking (same logic as Bedrock)
        if let Some(effort) = obj.remove("effort")
            && let Some(effort_str) = effort.as_str()
        {
            let budget = match effort_str {
                "low" | "minimal" => 1024,
                "medium" => 10000,
                "high" => 15000,
                _ => 10000,
            };
            if !obj.contains_key("thinking") {
                obj.insert(
                    "thinking".into(),
                    json!({
                        "type": "enabled",
                        "budget_tokens": budget
                    }),
                );
            }
        }
    }

    fn native_anthropic_streaming(&self) -> bool {
        // Vertex :streamRawPredict returns SSE-like format.
        // Based on documentation, Vertex wraps Anthropic SSE events similarly to
        // Anthropic Direct, so we treat it as native with minimal conversion needed.
        // If issues arise in testing, switch to false and implement a converter.
        true
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_model(model_name: &str, api_url: Option<&str>, metadata: Option<Value>) -> LlmModel {
        let mut m = crate::services::llm_adapter::make_test_model("vertex_ai", model_name);
        m.api_url = api_url.map(String::from);
        m.model_metadata = metadata;
        m
    }

    #[test]
    fn backend_name() {
        assert_eq!(VertexBackend.backend_name(), "vertex");
    }

    #[test]
    fn messages_url_from_metadata() {
        let model = test_model(
            "claude-sonnet-4-6-20250514",
            None,
            Some(json!({
                "region": "europe-west4",
                "project": "my-gcp-project",
                "vertex_model": "claude-sonnet-4-6@20250514"
            })),
        );
        let url = VertexBackend.messages_url(&model, false);
        assert!(url.contains("europe-west4-aiplatform.googleapis.com"));
        assert!(url.contains("my-gcp-project"));
        assert!(url.contains("claude-sonnet-4-6@20250514"));
        assert!(url.ends_with(":rawPredict"));
    }

    #[test]
    fn messages_url_streaming() {
        let model = test_model(
            "claude-sonnet-4-6-20250514",
            None,
            Some(json!({"region": "us-central1", "project": "p"})),
        );
        let url = VertexBackend.messages_url(&model, true);
        assert!(url.ends_with(":streamRawPredict"));
    }

    #[test]
    fn messages_url_custom_api_url() {
        let model = test_model(
            "claude-sonnet-4-6-20250514",
            Some("https://custom-vertex-endpoint.example.com/v1/model"),
            None,
        );
        let url = VertexBackend.messages_url(&model, false);
        assert_eq!(
            url,
            "https://custom-vertex-endpoint.example.com/v1/model:rawPredict"
        );
    }

    #[test]
    fn count_tokens_not_supported() {
        let model = test_model("claude-sonnet-4-6-20250514", None, None);
        assert!(VertexBackend.count_tokens_url(&model).is_none());
    }

    #[test]
    fn beta_headers_stripped() {
        let result =
            VertexBackend.filter_beta_headers("claude-code-20250219,extended-thinking-2025-01-24");
        assert!(result.is_none());
    }

    #[test]
    fn transform_adds_anthropic_version() {
        let model = test_model("claude-sonnet-4-6-20250514", None, None);
        let mut body = json!({"model": "claude-sonnet-4-6", "messages": []});

        VertexBackend.transform_request(&mut body, &model);
        assert_eq!(body["anthropic_version"], "2023-06-01");
    }

    #[test]
    fn transform_maps_effort() {
        let model = test_model("claude-sonnet-4-6-20250514", None, None);
        let mut body = json!({"model": "claude-sonnet-4-6", "messages": [], "effort": "medium"});

        VertexBackend.transform_request(&mut body, &model);

        assert!(body.get("effort").is_none());
        let thinking = body.get("thinking").unwrap();
        assert_eq!(thinking["type"], "enabled");
        assert_eq!(thinking["budget_tokens"], 10000);
    }

    #[test]
    fn native_streaming_enabled() {
        // Vertex :streamRawPredict is treated as native Anthropic SSE
        assert!(VertexBackend.native_anthropic_streaming());
    }

    // ── provider_config tests ─────────────────────────────────────────

    #[test]
    fn endpoint_parts_from_provider_config() {
        let mut model = test_model("claude-sonnet-4-6-20250514", None, None);
        model.provider_config = Some(
            serde_json::json!({
                "gcp_project_id": "pc-project",
                "gcp_location": "europe-west4"
            })
            .to_string(),
        );

        let (region, project, _vertex_model) = VertexBackend::endpoint_parts(&model);
        assert_eq!(region.as_deref(), Some("europe-west4"));
        assert_eq!(project.as_deref(), Some("pc-project"));
    }

    #[test]
    fn endpoint_parts_provider_config_takes_priority_over_metadata() {
        let mut model = test_model(
            "claude-sonnet-4-6-20250514",
            None,
            Some(json!({
                "region": "us-central1",
                "project": "metadata-project"
            })),
        );
        model.provider_config = Some(
            serde_json::json!({
                "gcp_project_id": "pc-project",
                "gcp_location": "europe-west4"
            })
            .to_string(),
        );

        let (region, project, _) = VertexBackend::endpoint_parts(&model);
        assert_eq!(region.as_deref(), Some("europe-west4"));
        assert_eq!(project.as_deref(), Some("pc-project"));
    }

    #[test]
    fn endpoint_parts_falls_back_to_metadata() {
        let model = test_model(
            "claude-sonnet-4-6-20250514",
            None,
            Some(json!({
                "region": "asia-southeast1",
                "project": "meta-project",
                "vertex_model": "claude-sonnet-4-6@20250514"
            })),
        );
        // No provider_config

        let (region, project, vertex_model) = VertexBackend::endpoint_parts(&model);
        assert_eq!(region.as_deref(), Some("asia-southeast1"));
        assert_eq!(project.as_deref(), Some("meta-project"));
        assert_eq!(vertex_model, "claude-sonnet-4-6@20250514");
    }

    /// A row that names no project has none. It had `my-project`.
    #[test]
    fn endpoint_parts_have_no_default_location_and_no_default_project() {
        let model = test_model("claude-sonnet-4-6-20250514", None, None);

        let (region, project, vertex_model) = VertexBackend::endpoint_parts(&model);
        assert_eq!(region, None, "no default location");
        assert_eq!(project, None);
        assert_eq!(vertex_model, "claude-sonnet-4-6-20250514");
        for blank in ["", "  "] {
            let mut model = test_model("claude-sonnet-4-6-20250514", None, None);
            model.provider_config = Some(json!({"gcp_project_id": blank}).to_string());
            assert_eq!(VertexBackend::endpoint_parts(&model).1, None, "{blank:?}");
        }
        assert!(
            VertexBackend::publisher_model_url(&model, "anthropic", "claude-sonnet-4-6")
                .unwrap_err()
                .starts_with("provider_endpoint_invalid"),
        );
        assert!(
            VertexBackend
                .messages_url(&model, false)
                .starts_with(crate::services::providers::NO_UPSTREAM_SCHEME)
        );
    }

    /// A row with no service account of its own has a problem and
    /// gets no token; nothing here asks for the process's own identity.
    #[tokio::test]
    async fn a_row_without_a_service_account_gets_no_token() {
        let mut model = test_model(
            "claude-sonnet-4-6-20250514",
            Some("http://127.0.0.1:9/v1/model"),
            None,
        );
        model.api_key = None;
        model.provider_config =
            Some(json!({"gcp_project_id": "p", "gcp_location": "global"}).to_string());
        assert_eq!(
            VertexBackend::row_problem(&model).map(|p| p.0),
            Some("provider_credential_missing")
        );
        let refused = get_access_token(&model).await.unwrap_err();
        assert!(
            refused.starts_with("provider_credential_missing"),
            "{refused}"
        );
        // A service account that is not one is none.
        model.provider_config = Some(
            json!({"gcp_project_id": "p", "gcp_credentials_json": "{\"type\": \"nothing\"}"})
                .to_string(),
        );
        assert_eq!(
            VertexBackend::row_problem(&model).map(|p| p.0),
            Some("provider_credential_missing")
        );
    }

    /// A PKCS#8 RSA private key made for this run.
    fn rsa_pem() -> String {
        use aws_lc_rs::encoding::AsDer;
        use base64::Engine as _;
        let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&key).unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            lines.join("\n")
        )
    }

    fn account_json(token_uri: Option<&str>, key: &str) -> String {
        let mut account = json!({
            "type": "service_account",
            "client_email": "vertex@project.iam.gserviceaccount.com",
            "private_key_id": "kid-1",
            "private_key": key,
        });
        if let Some(uri) = token_uri {
            account["token_uri"] = json!(uri);
        }
        account.to_string()
    }

    /// An account is parsed once for the dispatch check and once for its
    /// token provider, per credential: not on every request.
    #[tokio::test]
    async fn a_service_account_is_parsed_once_per_credential_not_per_request() {
        let mut model = test_model("claude-sonnet-4-6-20250514", None, None);
        model.provider_config = Some(
            json!({
                "gcp_project_id": "p",
                "gcp_location": "global",
                "gcp_credentials_json": account_json(Some("https://oauth2.example/token"), &rsa_pem()),
            })
            .to_string(),
        );
        let before = PARSED.load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..21 {
            assert!(row_has_a_service_account(&model));
        }
        for _ in 0..21 {
            assert!(row_service_account(&model).is_some());
        }
        assert_eq!(
            PARSED.load(std::sync::atomic::Ordering::SeqCst) - before,
            2,
            "parsed on every check"
        );
    }

    #[test]
    fn a_service_account_is_an_rsa_key_with_a_token_endpoint() {
        let key = rsa_pem();
        let google = Some("https://oauth2.googleapis.com/token");
        let account = ServiceAccount::parse(&account_json(google, &key)).expect("an account");
        assert!(!format!("{account:?}").contains("PRIVATE"));
        // The fields the Control Plane requires at save are required here.
        assert!(
            ServiceAccount::parse(&account_json(None, &key)).is_none(),
            "no token_uri"
        );
        let pkcs1 = key.replace("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY");
        assert!(ServiceAccount::parse(&account_json(google, &pkcs1)).is_none());
        assert!(
            ServiceAccount::parse(&account_json(Some("https://oauth2.example/token"), &key))
                .is_some()
        );
        assert!(ServiceAccount::parse(&account_json(Some("file:///etc/passwd"), &key)).is_none());
        assert!(ServiceAccount::parse(&account_json(google, "not a key")).is_none());
    }

    /// A row's `token_uri` is an administrator's destination: one the
    /// outbound policy refuses is never contacted, and the error says why
    /// without the key or the assertion.
    #[tokio::test]
    async fn a_token_endpoint_the_policy_refuses_is_never_contacted() {
        let key = rsa_pem();
        for uri in [
            "https://169.254.169.254/computeMetadata/v1/token",
            "https://10.0.0.1/token",
        ] {
            let account = ServiceAccount::parse(&account_json(Some(uri), &key)).unwrap();
            let refused = account.token().await.unwrap_err();
            assert!(refused.contains("refused by policy"), "{uri}: {refused}");
            assert!(
                !refused.contains("PRIVATE") && !refused.contains("eyJ"),
                "{refused}"
            );
        }
    }

    /// The token endpoint behind HTTPS under the installation's CA: the
    /// token is obtained where the case's trust holds the CA (the
    /// outbound-policy client trusts BRUTOR_EXTRA_CA_FILE), refused at the
    /// certificate everywhere else, and held for the next call.
    #[tokio::test]
    async fn the_token_endpoint_is_reached_under_the_installation_trust() {
        let Some(tls) = crate::test_tls::fixture() else {
            return;
        };
        let test = crate::test_tls::test_path(
            module_path!(),
            "the_token_endpoint_is_reached_under_the_installation_trust",
        );
        let Some(case) = crate::test_tls::each_case_in_a_child(&tls, &test, &[]) else {
            return;
        };
        let server = crate::test_tls::https_server(
            &tls,
            r#"{"access_token":"ya29.vertex-test","expires_in":3600,"token_type":"Bearer"}"#,
        );
        let account =
            ServiceAccount::parse(&account_json(Some(&format!("{server}/token")), &rsa_pem()))
                .unwrap();
        match account.token().await {
            Ok(token) => {
                assert!(case.trusted, "{}: trusted ({})", case.name, case.why);
                assert_eq!(token, "ya29.vertex-test");
                assert_eq!(account.token().await.unwrap(), token, "held");
            }
            Err(refused) => {
                assert!(
                    !case.trusted,
                    "{}: refused ({}): {refused}",
                    case.name, case.why
                );
                assert!(refused.contains("certificate"), "{refused}");
            }
        }
    }

    /// A row's `token_uri` at an address the outbound policy refuses (here
    /// loopback, under a policy that allows no private address): the token
    /// endpoint is never contacted.
    #[tokio::test]
    async fn a_refused_token_endpoint_receives_no_connection() {
        if std::env::var_os("BRUTOR_OUTBOUND_ALLOW_HOSTS").is_some() {
            // The suite allows loopback (nextest's setup): the address is
            // not refused there. Run with the variable unset.
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let contacted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = contacted.clone();
        std::thread::spawn(move || {
            for _ in listener.incoming().flatten() {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let mut model = test_model("claude-sonnet-4-6-20250514", None, None);
        model.provider_config = Some(
            json!({
                "gcp_project_id": "p",
                "gcp_location": "global",
                "gcp_credentials_json": account_json(Some(&format!("https://127.0.0.1:{port}/token")), &rsa_pem()),
            })
            .to_string(),
        );
        let refused = get_access_token(&model).await.unwrap_err();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(
            contacted.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the token endpoint was contacted: {refused}"
        );
    }

    #[test]
    fn endpoint_parts_partial_provider_config() {
        let mut model = test_model(
            "claude-sonnet-4-6-20250514",
            None,
            Some(json!({"region": "us-central1", "project": "meta-proj"})),
        );
        // provider_config with only location, no project
        model.provider_config = Some(serde_json::json!({"gcp_location": "me-west1"}).to_string());

        let (region, project, _) = VertexBackend::endpoint_parts(&model);
        assert_eq!(region.as_deref(), Some("me-west1")); // from provider_config
        assert_eq!(project.as_deref(), Some("meta-proj")); // falls back to metadata
    }

    #[test]
    fn messages_url_from_provider_config() {
        let mut model = test_model("claude-sonnet-4-6-20250514", None, None);
        model.provider_config = Some(
            serde_json::json!({
                "gcp_project_id": "my-pc-project",
                "gcp_location": "europe-west1"
            })
            .to_string(),
        );

        let url = VertexBackend.messages_url(&model, false);
        assert!(url.contains("europe-west1-aiplatform.googleapis.com"));
        assert!(url.contains("my-pc-project"));
        assert!(url.ends_with(":rawPredict"));
    }
}
