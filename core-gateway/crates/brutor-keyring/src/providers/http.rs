// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The HTTP side of the REST backends (Cloud KMS, Key Vault, Vault): one
//! client per backend, the installation's roots, no redirects, bounded
//! time; an answer classified as unavailable (retry may help) or refused;
//! and the cache of an access token.

use std::time::{Duration, Instant};

use reqwest::StatusCode;

use super::Connect;
use crate::backend::BackendError;

/// How long one call may take.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// A token this close to its expiry is fetched again.
pub(crate) const REFRESH_BEFORE: Duration = Duration::from_secs(300);
/// The most of a provider's error message an error carries.
const MESSAGE_MAX: usize = 300;

/// A backend's HTTP client.
#[derive(Clone)]
pub(crate) struct Http {
    pub client: reqwest::Client,
    pub backend: &'static str,
}

impl Http {
    /// The client of `backend`: the system's roots and the installation's
    /// extra ones, the system proxy, no redirect (a KMS never redirects; a
    /// redirect would carry the bearer token elsewhere), bounded time.
    pub fn new(backend: &'static str, connect: &Connect) -> Result<Self, BackendError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .https_only(false);
        if let Some(pem) = &connect.extra_roots_pem {
            let certs =
                reqwest::Certificate::from_pem_bundle(pem).map_err(|e| BackendError::Refused {
                    backend: backend.into(),
                    key_ref: String::new(),
                    reason: format!("the extra CA bundle does not parse: {e}"),
                })?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(|e| BackendError::Refused {
            backend: backend.into(),
            key_ref: String::new(),
            reason: format!("the HTTP client does not build: {e}"),
        })?;
        Ok(Self { client, backend })
    }

    /// Send `request`; the status, the `WWW-Authenticate` header and the
    /// body. A request that does not complete is unavailable.
    pub async fn send(
        &self,
        request: reqwest::RequestBuilder,
        key_ref: &str,
    ) -> Result<(StatusCode, Option<String>, Vec<u8>), BackendError> {
        let response = request
            .send()
            .await
            .map_err(|e| self.unavailable(key_ref, describe(&e)))?;
        let status = response.status();
        let challenge = response
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = response
            .bytes()
            .await
            .map_err(|e| self.unavailable(key_ref, describe(&e)))?;
        Ok((status, challenge, body.to_vec()))
    }

    /// Send `request` and read a JSON answer of 2xx; any other status is an
    /// error ([`Http::status_error`]).
    pub async fn json(
        &self,
        request: reqwest::RequestBuilder,
        key_ref: &str,
    ) -> Result<serde_json::Value, BackendError> {
        let (status, _, body) = self.send(request, key_ref).await?;
        if !status.is_success() {
            return Err(self.status_error(key_ref, status, &body));
        }
        serde_json::from_slice(&body).map_err(|_| self.refused(key_ref, "the answer is not JSON"))
    }

    pub fn unavailable(&self, key_ref: &str, reason: impl Into<String>) -> BackendError {
        let _ = key_ref;
        BackendError::Unavailable {
            backend: self.backend.into(),
            reason: reason.into(),
        }
    }

    pub fn refused(&self, key_ref: &str, reason: impl Into<String>) -> BackendError {
        BackendError::Refused {
            backend: self.backend.into(),
            key_ref: key_ref.into(),
            reason: reason.into(),
        }
    }

    /// A non-2xx answer: 408, 429 and 5xx are unavailable (a retry may
    /// help), the rest refused. The provider's message is kept (bounded);
    /// none of these APIs echoes a plaintext.
    pub fn status_error(&self, key_ref: &str, status: StatusCode, body: &[u8]) -> BackendError {
        let message = provider_message(body);
        let reason = if message.is_empty() {
            format!("HTTP {}", status.as_u16())
        } else {
            format!("HTTP {}: {message}", status.as_u16())
        };
        if status == StatusCode::REQUEST_TIMEOUT
            || status == StatusCode::TOO_MANY_REQUESTS
            || status.is_server_error()
        {
            self.unavailable(key_ref, reason)
        } else {
            self.refused(key_ref, reason)
        }
    }
}

fn describe(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "it did not answer in time".into()
    } else if e.is_connect() {
        "it could not be reached".into()
    } else {
        let mut text = e.to_string();
        let mut source = std::error::Error::source(e);
        while let Some(s) = source {
            text.push_str(": ");
            text.push_str(&s.to_string());
            source = s.source();
        }
        text
    }
}

/// The message of a provider's error body: Google's and Azure's
/// `{"error": {"message"}}`, an OAuth `error_description`, Vault's
/// `{"errors": [..]}`.
pub(crate) fn provider_message(body: &[u8]) -> String {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        return String::new();
    };
    let text = v
        .pointer("/error/message")
        .and_then(|m| m.as_str())
        .map(str::to_owned)
        .or_else(|| {
            v.get("error_description")
                .and_then(|m| m.as_str())
                .map(str::to_owned)
        })
        .or_else(|| {
            v.get("errors").and_then(|e| e.as_array()).map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            })
        })
        .or_else(|| v.get("error").and_then(|m| m.as_str()).map(str::to_owned))
        .unwrap_or_default();
    let mut text: String = text.chars().filter(|c| !c.is_control()).collect();
    if text.len() > MESSAGE_MAX {
        let mut cut = MESSAGE_MAX;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push('…');
    }
    text
}

/// An access token and when it stops being good.
pub(crate) struct Token {
    pub value: String,
    pub expires_at: Instant,
}

impl Token {
    /// A token good for `expires_in` seconds from now.
    pub fn new(value: String, expires_in: u64) -> Self {
        Self {
            value,
            expires_at: Instant::now() + Duration::from_secs(expires_in),
        }
    }
}

/// A cached access token, fetched again before it expires. One fetch at a
/// time: concurrent callers wait for it.
#[derive(Default)]
pub(crate) struct TokenCache {
    slot: tokio::sync::Mutex<Option<Token>>,
}

impl TokenCache {
    /// The cached token, or a fresh one from `fetch`.
    pub async fn get<F, Fut>(&self, fetch: F) -> Result<String, BackendError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Token, BackendError>>,
    {
        let mut slot = self.slot.lock().await;
        if let Some(t) = slot.as_ref()
            && t.expires_at > Instant::now() + REFRESH_BEFORE
        {
            return Ok(t.value.clone());
        }
        let token = fetch().await?;
        let value = token.value.clone();
        *slot = Some(token);
        Ok(value)
    }

    /// Forget the token (the service refused it).
    pub async fn clear(&self) {
        *self.slot.lock().await = None;
    }
}

/// Read a JSON field as a string.
pub(crate) fn field<'a>(v: &'a serde_json::Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(|x| x.as_str())
}

/// A token answer's lifetime: `expires_in` as a number or a string; one hour
/// when the answer gives none.
pub(crate) fn expires_in(v: &serde_json::Value) -> u64 {
    match v.get("expires_in") {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(3600),
        Some(serde_json::Value::String(s)) => s.parse().unwrap_or(3600),
        _ => 3600,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_messages_are_found_and_bounded() {
        assert_eq!(
            provider_message(br#"{"error":{"code":403,"message":"Permission denied"}}"#),
            "Permission denied"
        );
        assert_eq!(
            provider_message(br#"{"errors":["permission denied","x"]}"#),
            "permission denied; x"
        );
        assert_eq!(
            provider_message(br#"{"error":"invalid_client","error_description":"AADSTS7000215"}"#),
            "AADSTS7000215"
        );
        assert_eq!(provider_message(b"not json"), "");
        let long = format!(r#"{{"error":{{"message":"{}"}}}}"#, "é".repeat(400));
        assert!(provider_message(long.as_bytes()).chars().count() <= MESSAGE_MAX / 2 + 2);
    }

    #[tokio::test]
    async fn the_token_cache_refetches_near_expiry() {
        let cache = TokenCache::default();
        let a = cache
            .get(|| async { Ok(Token::new("a".into(), 3600)) })
            .await
            .unwrap();
        let b = cache
            .get(|| async { Ok(Token::new("b".into(), 3600)) })
            .await
            .unwrap();
        assert_eq!((a.as_str(), b.as_str()), ("a", "a"));
        cache.clear().await;
        let c = cache
            .get(|| async { Ok(Token::new("c".into(), 60)) })
            .await
            .unwrap();
        let d = cache
            .get(|| async { Ok(Token::new("d".into(), 3600)) })
            .await
            .unwrap();
        assert_eq!((c.as_str(), d.as_str()), ("c", "d"));
    }
}
