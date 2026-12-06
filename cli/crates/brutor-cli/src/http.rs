// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The HTTP transport of the generated client: TLS by rustls (the OS roots
//! and a profile's `ca_file`), the credential, the user agent and the
//! `X-Brutor-Client` label, retries decided by [`Retrier`] within the call's
//! time budget, and a request log for `--verbose`.
//!
//! Credentials go in a header only: `Authorization: Bearer` for the control
//! plane, `X-API-Key` for the gateway. Redirects are never followed (a
//! credential must not travel to an address the profile does not name). The
//! log never holds a credential: the transport records the header's name
//! and a placeholder, and [`crate::output::Output::log_request`] redacts
//! every credential header again when it writes.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use brutor_api::{Body, Request, Response, Transport, TransportError};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::client_id::{CLIENT_HEADER, ClientIdentity};
use crate::credentials::Secret;
use crate::error::TransportFailure;
use crate::redact::REDACTED;
use crate::retry::{Failure, Idempotency, Retrier, RetryPolicy, parse_retry_after};

/// The response headers kept for the caller.
const KEPT_HEADERS: &[&str] = &[
    "retry-after",
    "x-request-id",
    "location",
    "etag",
    "www-authenticate",
    // An exported skill's digests (`brutor skills export`).
    "x-brutor-bundle-digest",
    "x-brutor-content-hash",
];

/// How a request authenticates.
#[derive(Clone)]
pub enum Credential {
    /// None (a public endpoint).
    None,
    /// `Authorization: Bearer <token>` (the control plane).
    Bearer(Secret),
    /// `X-API-Key: <key>` (the gateway's runtime key).
    ApiKey(Secret),
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Credential::None => "Credential::None",
            Credential::Bearer(_) => "Credential::Bearer(<redacted>)",
            Credential::ApiKey(_) => "Credential::ApiKey(<redacted>)",
        })
    }
}

/// One entry of the request log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    /// A request was sent.
    Request {
        /// Its method.
        method: String,
        /// Its URL.
        url: String,
        /// Its headers (a credential's value is never here).
        headers: Vec<(String, String)>,
    },
    /// An answer arrived.
    Response {
        /// Its status.
        status: u16,
        /// Its headers.
        headers: Vec<(String, String)>,
    },
    /// A decision of the transport (a retry, a give-up).
    Note(String),
}

/// The log a transport appends to and the command drains.
pub type Log = Arc<Mutex<Vec<LogEvent>>>;

/// Why a request got no answer.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct HttpFailure {
    /// The kind of failure.
    pub failure: TransportFailure,
    /// What happened (never a credential: URLs carry none).
    pub message: String,
}

/// What a transport is built from.
#[derive(Debug, Clone)]
pub struct HttpConfig {
    /// The server's base URL (no trailing slash).
    pub base: String,
    /// The credential.
    pub credential: Credential,
    /// Who the CLI says it is.
    pub identity: ClientIdentity,
    /// The time budget of one call, retries included.
    pub timeout: Duration,
    /// Extra CA certificates (PEM).
    pub ca_pem: Option<Vec<u8>>,
    /// The retry backoff.
    pub policy: RetryPolicy,
}

/// The transport.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
    base: String,
    credential: Credential,
    label: String,
    timeout: Duration,
    policy: RetryPolicy,
    log: Log,
    step_up: Option<Secret>,
}

/// The header a decision's fresh second-factor code travels in.
pub const STEP_UP_HEADER: &str = "X-Brutor-Step-Up";

impl HttpTransport {
    /// This transport, every request of which also carries
    /// `X-Brutor-Step-Up: totp=<code>` (a credential: logged redacted).
    #[must_use]
    pub fn with_step_up(&self, code: &Secret) -> Self {
        let mut t = self.clone();
        t.step_up = Some(code.clone());
        t
    }

    /// A transport for `config`, logging to `log`.
    pub fn new(config: HttpConfig, log: Log) -> Result<Self, HttpFailure> {
        let label = config.identity.label();
        let mut builder = reqwest::Client::builder()
            .user_agent(label.clone())
            .redirect(reqwest::redirect::Policy::none())
            .https_only(false)
            .connect_timeout(config.timeout.min(Duration::from_secs(30)));
        if let Some(pem) = &config.ca_pem {
            let certs = reqwest::Certificate::from_pem_bundle(pem).map_err(|e| HttpFailure {
                failure: TransportFailure::Tls,
                message: format!("the CA file is not a PEM bundle of certificates: {e}"),
            })?;
            if certs.is_empty() {
                return Err(HttpFailure {
                    failure: TransportFailure::Tls,
                    message: "the CA file holds no certificate".to_owned(),
                });
            }
            for c in certs {
                builder = builder.add_root_certificate(c);
            }
        }
        let client = builder.build().map_err(|e| HttpFailure {
            failure: TransportFailure::Tls,
            message: format!("cannot set up TLS: {e}"),
        })?;
        Ok(Self {
            client,
            base: config.base.trim_end_matches('/').to_owned(),
            credential: config.credential,
            label,
            timeout: config.timeout,
            policy: config.policy,
            log,
            step_up: None,
        })
    }

    /// The base URL.
    pub fn base(&self) -> &str {
        &self.base
    }

    fn record(&self, event: LogEvent) {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
    }

    fn headers(
        &self,
        request: &Request,
    ) -> Result<(HeaderMap, Vec<(String, String)>), HttpFailure> {
        let mut map = HeaderMap::new();
        let mut logged = Vec::new();
        let bad = |name: &str| HttpFailure {
            failure: TransportFailure::Connect,
            message: format!("the header {name} cannot be sent"),
        };
        let mut put = |name: &str, value: &str, secret: bool| -> Result<(), HttpFailure> {
            let n = HeaderName::from_bytes(name.as_bytes()).map_err(|_| bad(name))?;
            let mut v = HeaderValue::from_str(value).map_err(|_| bad(name))?;
            v.set_sensitive(secret);
            map.insert(n, v);
            logged.push((
                name.to_owned(),
                if secret {
                    REDACTED.to_owned()
                } else {
                    value.to_owned()
                },
            ));
            Ok(())
        };
        put("Accept", request.accept, false)?;
        put(CLIENT_HEADER, &self.label, false)?;
        for (name, value) in &request.headers {
            put(name, value, false)?;
        }
        match &self.credential {
            Credential::None => {}
            Credential::Bearer(s) => put("Authorization", &format!("Bearer {}", s.expose()), true)?,
            Credential::ApiKey(s) => put("X-API-Key", s.expose(), true)?,
        }
        if let Some(code) = &self.step_up {
            put(STEP_UP_HEADER, &format!("totp={}", code.expose()), true)?;
        }
        Ok((map, logged))
    }

    fn build(
        &self,
        request: &Request,
        url: &str,
        headers: HeaderMap,
        timeout: Duration,
    ) -> Result<reqwest::RequestBuilder, HttpFailure> {
        let method =
            reqwest::Method::from_bytes(request.method().as_bytes()).map_err(|_| HttpFailure {
                failure: TransportFailure::Connect,
                message: format!("unknown method {}", request.method()),
            })?;
        let mut b = self
            .client
            .request(method, url)
            .headers(headers)
            .timeout(timeout);
        b = match &request.body {
            Body::Empty => b,
            Body::Json(bytes) => b
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes.clone()),
            Body::Form(pairs) => {
                let text = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs)
                    .finish();
                b.header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(text)
            }
            Body::Multipart(m) => {
                let mut form = reqwest::multipart::Form::new();
                for p in &m.parts {
                    let mut part = reqwest::multipart::Part::bytes(p.data.clone());
                    if let Some(f) = &p.filename {
                        part = part.file_name(f.clone());
                    }
                    if let Some(ct) = &p.content_type {
                        part = part.mime_str(ct).map_err(|_| HttpFailure {
                            failure: TransportFailure::Connect,
                            message: format!("invalid media type {ct:?}"),
                        })?;
                    }
                    form = form.part(p.name.clone(), part);
                }
                b.multipart(form)
            }
            Body::Bytes(u) => b
                .header(reqwest::header::CONTENT_TYPE, u.content_type.clone())
                .body(u.data.clone()),
        };
        Ok(b)
    }

    /// One attempt: the answer, or how it failed.
    async fn attempt(&self, request: &Request, deadline: Instant) -> Result<Response, HttpFailure> {
        let url = format!("{}{}", self.base, request.path_and_query());
        let (headers, logged) = self.headers(request)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| HttpFailure {
                failure: TransportFailure::Timeout,
                message: "the time budget ran out".to_owned(),
            })?;
        self.record(LogEvent::Request {
            method: request.method().to_owned(),
            url: url.clone(),
            headers: logged,
        });
        let answer = self
            .build(request, &url, headers, remaining)?
            .send()
            .await
            .map_err(classify)?;
        let status = answer.status().as_u16();
        let all: Vec<(String, String)> = answer
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_owned(),
                    v.to_str().unwrap_or("<binary>").to_owned(),
                )
            })
            .collect();
        self.record(LogEvent::Response {
            status,
            headers: all.clone(),
        });
        let content_type = answer
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let headers = all
            .into_iter()
            .filter(|(n, _)| KEPT_HEADERS.contains(&n.as_str()))
            .collect();
        let body = answer.bytes().await.map_err(classify)?.to_vec();
        Ok(Response {
            status,
            content_type,
            headers,
            body,
        })
    }

    async fn send_with_retries(&self, request: Request) -> Result<Response, HttpFailure> {
        let idempotency = Idempotency::of(request.method(), request.operation.is_idempotent());
        let deadline = Instant::now() + self.timeout;
        let mut retrier = Retrier::new(self.policy, idempotency, deadline);
        let mut refused: Option<String> = None;
        loop {
            let result = settled(self.attempt(&request, deadline).await, &mut refused);
            let failure = match &result {
                Ok(r) => Failure::Status {
                    status: r.status,
                    retry_after: r
                        .header("retry-after")
                        .and_then(|v| parse_retry_after(v, SystemTime::now())),
                },
                Err(e) if e.failure == TransportFailure::Tls => Failure::Permanent,
                Err(_) => Failure::Connection,
            };
            if result
                .as_ref()
                .is_ok_and(|r| !failure.is_transient() || r.status < 400)
            {
                return result;
            }
            match retrier.next_delay(failure, Instant::now()) {
                Some(delay) => {
                    self.record(LogEvent::Note(format!(
                        "retrying {} {} in {} ms (attempt {})",
                        request.method(),
                        request.operation.path,
                        delay.as_millis(),
                        retrier.attempts()
                    )));
                    tokio::time::sleep(delay).await;
                }
                None => return result,
            }
        }
    }
}

/// One attempt's result, as the request's failure so far. A connection the
/// server refused (`refused` keeps its message) stays the reason when a later
/// attempt only runs out of the time budget: the server could not be reached
/// (`network`), it did not fail to answer in time. A timeout with no refusal
/// before it stays a timeout.
fn settled(
    result: Result<Response, HttpFailure>,
    refused: &mut Option<String>,
) -> Result<Response, HttpFailure> {
    match result {
        Err(e) if e.failure == TransportFailure::Connect => {
            *refused = Some(e.message.clone());
            Err(e)
        }
        Err(e) if e.failure == TransportFailure::Timeout => match refused {
            Some(first) => Err(HttpFailure {
                failure: TransportFailure::Connect,
                message: format!("{first} (then the time budget ran out while retrying)"),
            }),
            None => Err(e),
        },
        other => other,
    }
}

fn classify(e: reqwest::Error) -> HttpFailure {
    // The error's text, without the URL (the profile's, but kept out of
    // messages that a person may paste somewhere).
    let e = e.without_url();
    let mut chain = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        chain.push_str(": ");
        chain.push_str(&s.to_string());
        source = s.source();
    }
    let lower = chain.to_ascii_lowercase();
    let failure = if e.is_timeout() {
        TransportFailure::Timeout
    } else if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("handshake")
        || lower.contains("invalid peer")
    {
        TransportFailure::Tls
    } else {
        TransportFailure::Connect
    };
    HttpFailure {
        failure,
        message: chain,
    }
}

impl Transport for HttpTransport {
    async fn send(&self, request: Request) -> Result<Response, TransportError> {
        self.send_with_retries(request)
            .await
            .map_err(|e| Box::new(e) as TransportError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_never_renders() {
        let s = Secret::new("bcs_supersecretvalue_123").unwrap();
        let text = format!(
            "{:?} {:?}",
            Credential::Bearer(s.clone()),
            Credential::ApiKey(s)
        );
        assert!(!text.contains("supersecret"), "{text}");
    }

    fn failed(failure: TransportFailure, message: &str) -> Result<Response, HttpFailure> {
        Err(HttpFailure {
            failure,
            message: message.to_owned(),
        })
    }

    #[test]
    fn a_refused_server_stays_unreachable_when_a_retry_runs_out_of_time() {
        // Windows takes about two seconds to report a refused loopback
        // connection: the retry after a refusal can end on the budget.
        let mut refused = None;
        let first = settled(
            failed(TransportFailure::Connect, "connection refused"),
            &mut refused,
        );
        assert_eq!(first.unwrap_err().failure, TransportFailure::Connect);
        let last = settled(
            failed(TransportFailure::Timeout, "operation timed out"),
            &mut refused,
        )
        .unwrap_err();
        assert_eq!(last.failure, TransportFailure::Connect);
        assert!(last.message.starts_with("connection refused"), "{last}");
        // A server that never answered, with no refusal before: a timeout.
        let mut none = None;
        let only = settled(
            failed(TransportFailure::Timeout, "operation timed out"),
            &mut none,
        );
        assert_eq!(only.unwrap_err().failure, TransportFailure::Timeout);
        // TLS failures are their own.
        let tls = settled(
            failed(TransportFailure::Tls, "bad certificate"),
            &mut refused,
        );
        assert_eq!(tls.unwrap_err().failure, TransportFailure::Tls);
    }

    #[test]
    fn an_empty_ca_file_is_refused() {
        let cfg = HttpConfig {
            base: "https://x".into(),
            credential: Credential::None,
            identity: ClientIdentity::detect(&crate::env::MapEnv::new()),
            timeout: Duration::from_secs(1),
            ca_pem: Some(b"not a certificate".to_vec()),
            policy: RetryPolicy::default(),
        };
        let e = HttpTransport::new(cfg, Log::default()).unwrap_err();
        assert_eq!(e.failure, TransportFailure::Tls);
    }
}
