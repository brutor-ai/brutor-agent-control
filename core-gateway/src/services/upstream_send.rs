// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The one final send to an LLM provider.
//!
//! Every request the gateway sends with a model's credential, whatever
//! route or worker makes it (chat, responses, completions, the native Gemini
//! and Anthropic surfaces, embeddings and the other non-chat routes, images,
//! speech, transcription, video, the catalog probe, Enterprise batch and
//! prompt cache), is sent by [`send`], and by nothing else
//! (`tests/upstream_send_guard.rs` enumerates the callers and refuses any
//! other send in a provider file). [`send`] is the only place that:
//!
//! - attaches the provider's authentication. The caller declares WHICH
//!   authentication ([`ProviderAuth`]: the adapter's headers, a bearer key,
//!   a scheme such as fal.ai's `Key`, a key header, a SigV4 header set
//!   already computed over the body); no caller sets an authentication
//!   header itself, and a caller's own header that names one is refused,
//!   nothing sent;
//! - attaches the model's `extra_headers`, filtered through the provider
//!   layer's deny-list (`providers::extra_headers`), and the request's
//!   call-chain headers (`call_chain::current_outbound_headers`). The
//!   authentication is attached last and replaces any header of the same
//!   name, so nothing before it can override it;
//! - reports every response to the request's run
//!   (`run_end::record_upstream_response`: the provider's request id, and a
//!   2xx turns the call's hold into spend);
//! - is where the attempt's upstream quota is to be reserved
//!   (the quota domains of the credential's Upstream Account) before the
//!   request leaves, and releases it when nothing was sent.
//!
//! It sends on a [`ProviderClient`], the one client type it takes: built
//! through the outbound policy with the gateway's connection settings, and
//! following NO redirect. Every request it sends carries a credential, and
//! a provider does not redirect an inference call: following one would carry
//! the credential to wherever the redirect points (a same-origin hop kept
//! it; reqwest drops `Authorization` on a cross-host hop but forwards
//! `x-api-key`, `api-key` and `x-goog-api-key`). A `3xx` answer is an error
//! that names the target ([`UpstreamSendError::Redirect`]); nothing is
//! followed.
//!
//! What it does not do: choose the model, retry or fall over (the router
//! and the routes do), or fetch a token (the token endpoints of Microsoft
//! Entra ID, Google OAuth and AWS STS mint the credential a send then
//! declares; they are not inference sends).

use std::time::Duration;

use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::models::db::LlmModel;
use crate::services::outbound_policy::PolicyClient;
use crate::services::providers;

/// The client of every send to an LLM provider, held in the application
/// state (`AppState::provider_client`) and taken by [`send`] alone. It
/// follows no redirect: there is no way to build one that does.
#[derive(Clone)]
pub struct ProviderClient {
    inner: std::sync::Arc<PolicyClient>,
}

impl ProviderClient {
    /// The client under the process-wide outbound policy. One that cannot
    /// be built refuses the start (`GatewayBuilder`).
    pub fn under_process_policy() -> Result<Self, reqwest::Error> {
        Self::with_policy(crate::services::outbound_policy::policy().clone())
    }

    /// The client under `policy`: the outbound policy's destination checks
    /// and the gateway's connection settings
    /// (`outbound_policy::with_gateway_settings`).
    pub fn with_policy(
        policy: crate::services::outbound_policy::OutboundPolicy,
    ) -> Result<Self, reqwest::Error> {
        Self::from_policy_builder(crate::services::outbound_policy::with_gateway_settings(
            crate::services::outbound_policy::client_builder_with(policy),
        ))
    }

    /// The client from `builder`, which comes from the outbound policy
    /// (`outbound_policy::client_builder*`: `tests/outbound_client_guard.rs`
    /// holds that every builder does). Production code builds through
    /// [`ProviderClient::under_process_policy`]; a test that routes the client through its
    /// own recorder uses this.
    pub fn from_policy_builder(builder: reqwest::ClientBuilder) -> Result<Self, reqwest::Error> {
        // Last, so that nothing the builder was given replaces it.
        let shared = builder
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            inner: std::sync::Arc::new(PolicyClient::with_shared(
                Some(crate::services::tenant_networks::Purpose::Models),
                shared,
                |builder| {
                    crate::services::outbound_policy::with_gateway_settings(builder)
                        .redirect(reqwest::redirect::Policy::none())
                },
            )),
        })
    }

    /// A client whose policy also allows loopback (`localhost`,
    /// `127.0.0.0/8`, `::1`): the upstream of a test is a local mock.
    pub fn for_local_upstreams() -> Result<Self, reqwest::Error> {
        let policy = crate::services::outbound_policy::OutboundPolicy::with_allowed(&[
            "localhost",
            "127.0.0.0/8",
            "::1",
        ])
        .expect("a fixed allow-list reads");
        Self::with_policy(policy)
    }

    /// For the token endpoint of the identity platform a provider credential
    /// is minted from (Microsoft Entra ID: `providers::authorize`). Never for
    /// a send to the provider itself, which is [`send`]'s
    /// (`tests/upstream_send_guard.rs` names the callers).
    pub fn token_client(&self) -> reqwest::Client {
        self.inner.now()
    }
}

/// How a send authenticates to the provider. The caller declares it; only
/// [`send`] turns it into headers.
pub enum ProviderAuth<'a> {
    /// The provider adapter's headers for this model and endpoint
    /// (`providers::auth_headers`: `Authorization: Bearer`,
    /// `x-api-key` with `anthropic-version`, `api-key`, an Entra token, …).
    Adapter {
        model: &'a LlmModel,
        endpoint: &'a str,
    },
    /// `Authorization: Bearer <token>`.
    Bearer(&'a str),
    /// `Authorization: <scheme> <credential>`: fal.ai's `Key`, Deepgram's
    /// and Replicate's `Token`.
    Scheme {
        scheme: &'static str,
        credential: &'a str,
    },
    /// `Authorization: <key>` with no scheme (AssemblyAI).
    Raw(&'a str),
    /// The key in a header of the provider's own (`x-api-key`,
    /// `xi-api-key`, `x-goog-api-key`).
    KeyHeader { name: &'static str, key: &'a str },
    /// Headers computed over the exact body bytes (SigV4:
    /// `bedrock_runtime::signed_call`), attached as they are.
    Signed(&'a [(String, String)]),
    /// The model has no credential (a self-hosted endpoint without one).
    None,
}

impl ProviderAuth<'_> {
    fn headers(&self) -> Vec<(String, String)> {
        match self {
            ProviderAuth::Adapter { model, endpoint } => providers::auth_headers(model, endpoint),
            ProviderAuth::Bearer(token) => {
                vec![("authorization".into(), format!("Bearer {token}"))]
            }
            ProviderAuth::Scheme { scheme, credential } => {
                vec![("authorization".into(), format!("{scheme} {credential}"))]
            }
            ProviderAuth::Raw(key) => vec![("authorization".into(), (*key).to_string())],
            ProviderAuth::KeyHeader { name, key } => {
                vec![((*name).to_string(), (*key).to_string())]
            }
            ProviderAuth::Signed(headers) => headers.to_vec(),
            ProviderAuth::None => Vec::new(),
        }
    }
}

/// The model row a request's credential is of: whose extra headers go with
/// it.
#[derive(Clone, Copy)]
pub enum Row<'a> {
    /// A model row as the gateway reads it.
    Model(&'a LlmModel),
    /// The columns of a row a caller read itself (the video pipeline).
    Columns {
        id: &'a str,
        provider: &'a str,
        extra_headers: Option<&'a serde_json::Value>,
    },
    /// No model row: the catalog probe, which checks a provider's listing
    /// with a key before any model uses it.
    None,
}

impl<'a> From<&'a LlmModel> for Row<'a> {
    fn from(model: &'a LlmModel) -> Self {
        Row::Model(model)
    }
}

/// The body of an upstream request.
enum Body {
    Empty,
    Bytes(Vec<u8>),
    Multipart(reqwest::multipart::Form),
}

/// One request to a provider, as its caller declares it. Built here and
/// consumed by [`send`]; it owns everything, so a caller can build one per
/// attempt.
pub struct UpstreamRequest {
    method: Method,
    url: String,
    auth: Vec<(String, String)>,
    extra: Vec<(String, String)>,
    headers: Vec<(&'static str, String)>,
    query: Vec<(String, String)>,
    body: Body,
    timeout: Option<Duration>,
    /// The model row whose credential the request carries (`None` for a
    /// send of no model row), reported with the provider's answer.
    model_id: Option<String>,
    /// Why the request may not be sent, found while it was built.
    refused: Option<String>,
}

impl UpstreamRequest {
    /// A request to `url` with the credential `auth`. `row` is the model the
    /// credential is of: its `extra_headers` (filtered) go with the request,
    /// except on a row of a cloud provider, whose requests are signed or
    /// carry a Google token and never take extra headers.
    pub fn new<'m>(
        method: Method,
        url: impl Into<String>,
        row: impl Into<Row<'m>>,
        auth: ProviderAuth<'_>,
    ) -> Self {
        let row = row.into();
        let model_id = match row {
            Row::Model(model) => Some(model.id.clone()),
            Row::Columns { id, .. } => Some(id.to_string()),
            Row::None => None,
        };
        let extra = match row {
            Row::Model(model) if !providers::is_cloud_provider(&model.provider) => {
                providers::extra_headers(model)
            }
            Row::Columns {
                id,
                provider,
                extra_headers,
            } if !providers::is_cloud_provider(provider) => {
                providers::extra_headers_of(id, extra_headers)
            }
            _ => Vec::new(),
        };
        Self {
            method,
            url: url.into(),
            auth: auth.headers(),
            extra,
            headers: Vec::new(),
            query: Vec::new(),
            body: Body::Empty,
            timeout: None,
            model_id,
            refused: None,
        }
    }

    /// [`UpstreamRequest::new`] with `POST`.
    pub fn post<'m>(
        url: impl Into<String>,
        row: impl Into<Row<'m>>,
        auth: ProviderAuth<'_>,
    ) -> Self {
        Self::new(Method::POST, url, row, auth)
    }

    /// [`UpstreamRequest::new`] with `GET`.
    pub fn get<'m>(
        url: impl Into<String>,
        row: impl Into<Row<'m>>,
        auth: ProviderAuth<'_>,
    ) -> Self {
        Self::new(Method::GET, url, row, auth)
    }

    /// [`UpstreamRequest::new`] with `DELETE`.
    pub fn delete<'m>(
        url: impl Into<String>,
        row: impl Into<Row<'m>>,
        auth: ProviderAuth<'_>,
    ) -> Self {
        Self::new(Method::DELETE, url, row, auth)
    }

    /// A header of the request itself (`content-type`, `accept`,
    /// `anthropic-version`, `anthropic-beta`). A header the provider layer's
    /// deny-list names (a credential, the billing identity, framing,
    /// hop-by-hop, `x-amz-*`, `x-brutor-*`) is not the caller's to set: the
    /// request is refused and nothing is sent.
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        if providers::extra_header_denied(name) {
            self.refuse(format!(
                "the header '{name}' is attached by the final send, not by its caller"
            ));
        }
        self.headers.push((name, value.into()));
        self
    }

    /// Query parameters, after any the URL has.
    pub fn query(mut self, pairs: &[(&str, &str)]) -> Self {
        self.query.extend(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
        );
        self
    }

    /// A JSON body, with `content-type: application/json` unless a header
    /// set it.
    pub fn json<T: serde::Serialize + ?Sized>(mut self, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(bytes) => {
                if !self
                    .headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
                {
                    self.headers
                        .push(("content-type", "application/json".into()));
                }
                self.body = Body::Bytes(bytes);
            }
            Err(e) => self.refuse(format!("the request body is not JSON: {e}")),
        }
        self
    }

    /// These exact bytes as the body (a signed body is the bytes its
    /// signature covers).
    pub fn body(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.body = Body::Bytes(bytes.into());
        self
    }

    /// A `multipart/form-data` body (audio transcription, batch files).
    pub fn multipart(mut self, form: reqwest::multipart::Form) -> Self {
        self.body = Body::Multipart(form);
        self
    }

    /// A bound on the whole request (connect, send, the provider's work).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The URL the request goes to (for a log line or an audit row).
    pub fn url(&self) -> &str {
        &self.url
    }

    fn refuse(&mut self, reason: String) {
        if self.refused.is_none() {
            self.refused = Some(reason);
        }
    }

    /// Every header of the request, in the order of precedence: the
    /// caller's own, the model's extra headers, the call-chain headers, then
    /// the authentication, which replaces any header of the same name
    /// before it. A name or value no header can hold refuses the request,
    /// naming the header, never the value.
    fn header_map(&self) -> Result<HeaderMap, UpstreamSendError> {
        fn pair(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), UpstreamSendError> {
            let header = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| {
                UpstreamSendError::NotSent(format!("'{name}' is not a header name"))
            })?;
            let value = HeaderValue::from_str(value).map_err(|_| {
                UpstreamSendError::NotSent(format!(
                    "the value of the header '{name}' is not one a header can hold"
                ))
            })?;
            Ok((header, value))
        }
        let mut map = HeaderMap::new();
        for (name, value) in &self.headers {
            let (n, v) = pair(name, value)?;
            map.append(n, v);
        }
        for (name, value) in &self.extra {
            let (n, v) = pair(name, value)?;
            map.append(n, v);
        }
        if let Some(chain) = crate::services::call_chain::current_outbound_headers() {
            for (name, value) in chain {
                let (n, v) = pair(name, &value)?;
                map.insert(n, v);
            }
        }
        let mut auth = HeaderMap::new();
        for (name, value) in &self.auth {
            let (n, mut v) = pair(name, value)?;
            v.set_sensitive(true);
            auth.append(n, v);
        }
        for name in auth.keys() {
            map.remove(name);
        }
        for (name, value) in auth {
            if let Some(name) = name {
                map.insert(name, value);
            }
        }
        Ok(map)
    }
}

/// Why [`send`] has no response for its caller.
#[derive(Debug)]
pub enum UpstreamSendError {
    /// Nothing was sent: the request as declared may not be sent (a header
    /// its caller may not set, a value no header can hold, a body that is
    /// not JSON).
    NotSent(String),
    /// The transport failed: before the request reached the provider
    /// (connect), or after (a timeout or a lost connection: the provider
    /// may have processed it).
    Transport(reqwest::Error),
    /// The provider answered with a redirect (`3xx`), which a request with a
    /// credential does not follow: nothing was followed. `target` is where
    /// it pointed (scheme, host, port and path; no query), or that it named
    /// no place.
    Redirect { status: u16, target: String },
}

impl UpstreamSendError {
    /// The request may have reached the provider and been processed: a
    /// timeout or a transport failure after the connection was made. Not a
    /// connect failure, and not a request that was never sent.
    pub fn possibly_processed(&self) -> bool {
        match self {
            UpstreamSendError::Transport(e) => !e.is_connect(),
            // The provider answered: with a redirect, not with a completion.
            UpstreamSendError::NotSent(_) | UpstreamSendError::Redirect { .. } => false,
        }
    }

    /// The transport timed out.
    pub fn is_timeout(&self) -> bool {
        matches!(self, UpstreamSendError::Transport(e) if e.is_timeout())
    }

    /// The connection to the provider was never made.
    pub fn is_connect(&self) -> bool {
        matches!(self, UpstreamSendError::Transport(e) if e.is_connect())
    }

    /// A stable code for an audit row or an error body: `timeout`,
    /// `connect_refused`, `not_sent`, `redirect_refused`, `decode_error`,
    /// `body_error` or `transport`.
    pub fn code(&self) -> &'static str {
        match self {
            UpstreamSendError::NotSent(_) => "not_sent",
            UpstreamSendError::Redirect { .. } => "redirect_refused",
            UpstreamSendError::Transport(e) if e.is_timeout() => "timeout",
            UpstreamSendError::Transport(e) if e.is_connect() => "connect_refused",
            UpstreamSendError::Transport(e) if e.is_decode() => "decode_error",
            UpstreamSendError::Transport(e) if e.is_body() => "body_error",
            UpstreamSendError::Transport(_) => "transport",
        }
    }
}

impl std::fmt::Display for UpstreamSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamSendError::NotSent(reason) => {
                write!(f, "the request to the provider was not sent: {reason}")
            }
            // Without the URL: a provider URL may carry a credential in its
            // query.
            UpstreamSendError::Transport(e) => {
                write!(f, "{}", RedactedTransport(e))
            }
            UpstreamSendError::Redirect { status, target } => write!(
                f,
                "the provider answered HTTP {status} with a redirect to {target}: a request that \
                 carries a credential follows no redirect, and nothing was followed"
            ),
        }
    }
}

struct RedactedTransport<'a>(&'a reqwest::Error);

impl std::fmt::Display for RedactedTransport<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut text = self.0.to_string();
        if let Some(url) = self.0.url() {
            text = text.replace(url.as_str(), &origin_and_path(url));
        }
        let mut source = std::error::Error::source(self.0);
        while let Some(cause) = source {
            text.push_str(": ");
            text.push_str(&cause.to_string());
            source = cause.source();
        }
        f.write_str(&text)
    }
}

impl std::error::Error for UpstreamSendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UpstreamSendError::Transport(e) => Some(e),
            UpstreamSendError::NotSent(_) | UpstreamSendError::Redirect { .. } => None,
        }
    }
}

/// `scheme://host[:port]/path` of `url`: no user information, no query, no
/// fragment, any of which may carry a credential.
pub fn origin_and_path(url: &reqwest::Url) -> String {
    format!("{}{}", url.origin().ascii_serialization(), url.path())
}

/// Send `request` to the provider on `client`: THE final send (module
/// documentation). Every response is reported to the request's run
/// (`run_end::record_upstream_response`) before the caller sees it.
///
/// The attempt's upstream quota domains are to be reserved here,
/// before the request leaves, and releases the hold when nothing was sent.
pub async fn send(
    client: &ProviderClient,
    request: UpstreamRequest,
) -> Result<reqwest::Response, UpstreamSendError> {
    if let Some(reason) = request.refused {
        tracing::error!(reason = %reason, "upstream request refused before it was sent");
        return Err(UpstreamSendError::NotSent(reason));
    }
    let headers = request.header_map()?;
    crate::services::governed_calls::passed_on();
    let mut builder = client
        .inner
        .now()
        .request(request.method, &request.url)
        .headers(headers);
    if !request.query.is_empty() {
        builder = builder.query(&request.query);
    }
    if let Some(timeout) = request.timeout {
        builder = builder.timeout(timeout);
    }
    builder = match request.body {
        Body::Empty => builder,
        Body::Bytes(bytes) => builder.body(bytes),
        Body::Multipart(form) => builder.multipart(form),
    };
    let response = builder.send().await.map_err(|error| {
        UpstreamSendError::Transport(crate::services::outbound_policy::told(error))
    })?;
    crate::middleware::run_end::record_upstream_response(
        response.status().as_u16(),
        response.headers(),
        request.model_id.as_deref(),
    );
    if response.status().is_redirection() {
        let target = redirect_target(response.url(), response.headers());
        tracing::warn!(
            status = response.status().as_u16(),
            target = %target,
            "a provider answered with a redirect: not followed, a request with a credential follows none"
        );
        return Err(UpstreamSendError::Redirect {
            status: response.status().as_u16(),
            target,
        });
    }
    Ok(response)
}

/// Where a redirect answer to a request to `from` points: its `Location`
/// resolved against `from`, as scheme, host, port and path (no user
/// information, query or fragment, which may carry a credential).
fn redirect_target(from: &reqwest::Url, headers: &HeaderMap) -> String {
    let Some(location) = headers
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
    else {
        return "no place (the answer has no Location)".to_string();
    };
    match from.join(location) {
        Ok(url) => origin_and_path(&url),
        Err(_) => "a Location that is not a URL".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client() -> ProviderClient {
        ProviderClient::for_local_upstreams().expect("a provider client")
    }

    fn model(provider: &str, key: Option<&str>, extra: serde_json::Value) -> LlmModel {
        let mut m = crate::services::llm_adapter::make_test_model(provider, "m-1");
        m.api_key = key.map(str::to_string);
        m.extra_headers = Some(extra);
        m
    }

    async fn only_request(server: &MockServer) -> wiremock::Request {
        let mut seen = server.received_requests().await.expect("recording");
        assert_eq!(seen.len(), 1, "{seen:?}");
        seen.remove(0)
    }

    fn values<'a>(req: &'a wiremock::Request, name: &str) -> Vec<&'a str> {
        req.headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }

    /// The model's credential is the one that is sent: an extra header that
    /// names a credential or the billing identity is dropped, the others go.
    #[tokio::test]
    async fn the_credential_is_attached_once_and_no_extra_header_replaces_it() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let m = model(
            "openai",
            Some("sk-the-models-key"),
            serde_json::json!({
                "Authorization": "Bearer sk-someone-elses",
                "OpenAI-Organization": "org-other",
                "x-amz-security-token": "tok",
                "X-Tag": "kept",
            }),
        );
        let req = UpstreamRequest::post(
            format!("{}/v1/chat/completions", server.uri()),
            &m,
            ProviderAuth::Adapter {
                model: &m,
                endpoint: "/chat/completions",
            },
        )
        .json(&serde_json::json!({"model": "m-1"}));
        let resp = send(&client(), req).await.expect("sent");
        assert_eq!(resp.status(), 200);
        let seen = only_request(&server).await;
        assert_eq!(
            values(&seen, "authorization"),
            vec!["Bearer sk-the-models-key"]
        );
        assert!(values(&seen, "openai-organization").is_empty());
        assert!(values(&seen, "x-amz-security-token").is_empty());
        assert_eq!(values(&seen, "x-tag"), vec!["kept"]);
        assert_eq!(values(&seen, "content-type"), vec!["application/json"]);
    }

    /// A row of a cloud provider takes no extra header: its requests are
    /// signed (or carry a Google token).
    #[tokio::test]
    async fn a_cloud_rows_request_carries_no_extra_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let m = model("bedrock", None, serde_json::json!({"X-Tag": "v"}));
        let signed = vec![(
            "authorization".to_string(),
            "AWS4-HMAC-SHA256 sig".to_string(),
        )];
        let req = UpstreamRequest::post(server.uri(), &m, ProviderAuth::Signed(&signed))
            .body(b"{}".to_vec());
        send(&client(), req).await.expect("sent");
        let seen = only_request(&server).await;
        assert!(values(&seen, "x-tag").is_empty());
        assert_eq!(values(&seen, "authorization"), vec!["AWS4-HMAC-SHA256 sig"]);
    }

    /// Each scheme a site declares becomes its header, and only here.
    #[tokio::test]
    async fn each_declared_scheme_is_attached() {
        for (auth, name, want) in [
            (ProviderAuth::Bearer("k"), "authorization", "Bearer k"),
            (
                ProviderAuth::Scheme {
                    scheme: "Key",
                    credential: "k",
                },
                "authorization",
                "Key k",
            ),
            (ProviderAuth::Raw("k"), "authorization", "k"),
            (
                ProviderAuth::KeyHeader {
                    name: "xi-api-key",
                    key: "k",
                },
                "xi-api-key",
                "k",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            send(
                &client(),
                UpstreamRequest::get(server.uri(), Row::None, auth),
            )
            .await
            .expect("sent");
            let seen = only_request(&server).await;
            assert_eq!(values(&seen, name), vec![want], "{name}");
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        send(
            &client(),
            UpstreamRequest::get(server.uri(), Row::None, ProviderAuth::None),
        )
        .await
        .expect("sent");
        assert!(values(&only_request(&server).await, "authorization").is_empty());
    }

    /// The model's extra headers, filtered, go on every send with its
    /// credential, whichever authentication the site declares (the chat and
    /// native routes' adapter headers, the bearer of images and audio, fal's
    /// `Key`, a raw `Authorization`, a key header). A denied one goes on none.
    #[tokio::test]
    async fn the_filtered_extra_headers_go_on_every_credentialed_send() {
        let m = model(
            "openai",
            Some("sk-k"),
            serde_json::json!({"X-Tag": "kept", "OpenAI-Project": "proj-other", "Cookie": "c"}),
        );
        for (what, auth) in [
            (
                "adapter",
                ProviderAuth::Adapter {
                    model: &m,
                    endpoint: "/chat/completions",
                },
            ),
            ("bearer", ProviderAuth::Bearer("sk-k")),
            (
                "scheme",
                ProviderAuth::Scheme {
                    scheme: "Key",
                    credential: "sk-k",
                },
            ),
            ("raw", ProviderAuth::Raw("sk-k")),
            (
                "key header",
                ProviderAuth::KeyHeader {
                    name: "xi-api-key",
                    key: "sk-k",
                },
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;
            send(
                &client(),
                UpstreamRequest::post(server.uri(), &m, auth).body(b"{}".to_vec()),
            )
            .await
            .expect("sent");
            let seen = only_request(&server).await;
            assert_eq!(values(&seen, "x-tag"), vec!["kept"], "{what}");
            assert!(values(&seen, "openai-project").is_empty(), "{what}");
            assert!(values(&seen, "cookie").is_empty(), "{what}");
        }
    }

    /// A caller that sets an authentication header itself is refused, and
    /// nothing is sent.
    #[tokio::test]
    async fn a_caller_header_that_names_a_credential_is_refused_and_nothing_is_sent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        for name in [
            "authorization",
            "Authorization",
            "x-api-key",
            "x-goog-api-key",
            "x-amz-date",
            "host",
        ] {
            let req = UpstreamRequest::post(server.uri(), Row::None, ProviderAuth::None)
                .header(name, "sk-secret");
            let err = send(&client(), req).await.unwrap_err();
            assert!(
                matches!(err, UpstreamSendError::NotSent(_)),
                "{name}: {err}"
            );
            assert!(!err.possibly_processed());
            assert_eq!(err.code(), "not_sent");
            assert!(!err.to_string().contains("sk-secret"), "{err}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// The request's call-chain headers go with it; an extra header cannot
    /// set one.
    #[tokio::test]
    async fn the_call_chain_headers_are_attached() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let m = model(
            "openai",
            Some("k"),
            serde_json::json!({"x-brutor-delegation-root": "forged"}),
        );
        let req = UpstreamRequest::post(server.uri(), &m, ProviderAuth::Bearer("k"));
        crate::services::call_chain::OUTBOUND_CHAIN_HEADERS
            .scope(
                vec![("x-brutor-delegation-root", "task-1".to_string())],
                send(&client(), req),
            )
            .await
            .expect("sent");
        let seen = only_request(&server).await;
        assert_eq!(values(&seen, "x-brutor-delegation-root"), vec!["task-1"]);
    }

    /// A multipart body (audio transcription, batch files) is sent whole.
    #[tokio::test]
    async fn a_multipart_body_is_sent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/audio/transcriptions"))
            .and(header("authorization", "Bearer k"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let form = reqwest::multipart::Form::new()
            .text("model", "whisper-1")
            .part(
                "file",
                reqwest::multipart::Part::bytes(b"RIFF-audio".to_vec()).file_name("a.wav"),
            );
        let req = UpstreamRequest::post(
            format!("{}/v1/audio/transcriptions", server.uri()),
            Row::None,
            ProviderAuth::Bearer("k"),
        )
        .multipart(form);
        send(&client(), req).await.expect("sent");
        let seen = only_request(&server).await;
        let ct = values(&seen, "content-type").join("");
        assert!(ct.starts_with("multipart/form-data; boundary="), "{ct}");
        let body = String::from_utf8_lossy(&seen.body);
        assert!(
            body.contains("whisper-1") && body.contains("RIFF-audio"),
            "{body}"
        );
    }

    /// A redirect is not followed, to the same origin or another: the
    /// target receives nothing, the error names it, and the credential is
    /// not moved.
    #[tokio::test]
    async fn a_redirect_is_not_followed_and_the_error_names_its_target() {
        let other = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&other)
            .await;
        let origin = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "/elsewhere/chat?key=sk-in-the-location"),
            )
            .mount(&origin)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/cross"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/stolen", other.uri()).as_str()),
            )
            .mount(&origin)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&origin)
            .await;

        for (route, status, target) in [
            (
                "/v1/chat/completions",
                302,
                format!("{}/elsewhere/chat", origin.uri()),
            ),
            ("/v1/cross", 307, format!("{}/stolen", other.uri())),
        ] {
            let req = UpstreamRequest::post(
                format!("{}{route}", origin.uri()),
                Row::None,
                ProviderAuth::KeyHeader {
                    name: "x-api-key",
                    key: "sk-the-models-key",
                },
            )
            .json(&serde_json::json!({}));
            let err = send(&client(), req).await.unwrap_err();
            match &err {
                UpstreamSendError::Redirect {
                    status: s,
                    target: t,
                } => {
                    assert_eq!((*s, t.as_str()), (status, target.as_str()), "{route}");
                }
                other => panic!("{route}: {other}"),
            }
            assert_eq!(err.code(), "redirect_refused");
            assert!(!err.possibly_processed());
            let text = err.to_string();
            assert!(text.contains(&target), "{text}");
            assert!(!text.contains("sk-"), "no credential, no query: {text}");
        }
        // One request each reached the origin; nothing reached a target.
        let seen: Vec<String> = origin
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(seen, ["/v1/chat/completions", "/v1/cross"]);
        assert!(other.received_requests().await.unwrap().is_empty());
    }

    /// The router turns a redirect into a provider error (502 class) and
    /// sends nothing more.
    #[tokio::test]
    async fn the_router_answers_a_redirect_with_a_provider_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(301)
                    .insert_header("location", "https://elsewhere.example/v1"),
            )
            .mount(&server)
            .await;
        let mut m = model("openai", Some("sk-k"), serde_json::json!({}));
        m.api_url = Some(format!("{}/v1", server.uri()));
        let request: crate::models::proxy::ChatCompletionRequest =
            serde_json::from_value(serde_json::json!({
                "model": "m-1",
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .unwrap();
        let router_state = crate::services::router_state::RouterState::new(None);
        let err = crate::services::llm_router::forward_chat_completion(
            &client(),
            &m,
            &request,
            false,
            &router_state,
        )
        .await
        .unwrap_err();
        match err {
            crate::services::llm_router::LlmRouterError::UpstreamError(msg) => {
                assert!(
                    msg.contains("redirect to https://elsewhere.example/v1"),
                    "{msg}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// A transport error names no query (a key some providers once took in
    /// the URL) and is classified.
    #[tokio::test]
    async fn a_transport_error_is_classified_and_names_no_query() {
        let req = UpstreamRequest::get(
            "http://127.0.0.1:1/v1/models?key=sk-in-the-url",
            Row::None,
            ProviderAuth::None,
        )
        .timeout(Duration::from_secs(5));
        let err = send(&client(), req).await.unwrap_err();
        assert_eq!(err.code(), "connect_refused", "{err}");
        assert!(err.is_connect() && !err.possibly_processed());
        let text = err.to_string();
        assert!(!text.contains("sk-in-the-url"), "{text}");
    }
}
