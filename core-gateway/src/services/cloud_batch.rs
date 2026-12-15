// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What a batch job of a cloud model needs from the gateway: Amazon Bedrock
//! batch inference and Vertex AI batch prediction.
//!
//! Both read their input from, and write their output to, the customer's
//! object storage, never the gateway's. A model row names, in its
//! `provider_config`, where (`aws_batch_input_s3_uri` and
//! `aws_batch_output_s3_uri` with the IAM service role Bedrock assumes,
//! `aws_batch_role_arn`; `gcp_batch_input_gcs_uri` and
//! `gcp_batch_output_gcs_uri`). The gateway writes the input with the row's
//! own credential, reads the output with it and deletes both when the
//! results are stored.
//!
//! Each request of a job becomes one line in the provider's own request
//! shape, translated from the OpenAI chat body the way the chat route
//! translates it: a parameter the model cannot take refuses that line (and
//! only that line), never a silent drop.
//!
//! The batch jobs themselves are an Enterprise feature: this module holds
//! the parts that sit on the gateway's provider code (translation, SigV4,
//! the Google token, the staging) so the Enterprise adapters need no copy of
//! it.

use std::sync::{LazyLock, RwLock};

use serde_json::{Value, json};

use crate::models::db::LlmModel;
use crate::services::anthropic_adapter::backend::{bedrock, vertex};
use crate::services::cloud_auth::ProviderCredentials;

/// The error type of a cloud row that cannot run batch jobs as configured.
pub const BATCH_CONFIG_MISSING: &str = "provider_batch_config_missing";

fn creds(model: &LlmModel) -> ProviderCredentials {
    model
        .provider_config
        .as_deref()
        .and_then(|c| serde_json::from_str(c).ok())
        .unwrap_or_default()
}

fn nonempty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn refuse(model: &LlmModel, what: impl std::fmt::Display) -> String {
    format!(
        "{BATCH_CONFIG_MISSING}: model '{}' (provider '{}') cannot run batch jobs: {what}. \
         Nothing was sent.",
        model.model_name, model.provider
    )
}

// ---------------------------------------------------------------------------
// Object locations
// ---------------------------------------------------------------------------

/// A bucket and a key prefix (no leading or trailing `/`; empty for the
/// bucket's root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectLocation {
    pub bucket: String,
    pub prefix: String,
}

impl ObjectLocation {
    /// `<scheme>://bucket[/prefix]`, the bucket a DNS-style name of 3 to 63
    /// of `a-z 0-9 . - _`, the prefix printable and without `..`.
    fn parse(uri: &str, scheme: &str) -> Option<Self> {
        let rest = uri.trim().strip_prefix(scheme)?.strip_prefix("://")?;
        let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        let bucket_ok = (3..=63).contains(&bucket.len())
            && bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._".contains(&b))
            && bucket.as_bytes()[0].is_ascii_alphanumeric();
        let prefix = prefix.trim_matches('/');
        let prefix_ok = prefix.len() <= 512
            && !prefix.split('/').any(|seg| seg == ".." || seg == ".")
            && prefix
                .chars()
                .all(|c| !c.is_control() && c != '\\' && c != '?' && c != '#');
        (bucket_ok && prefix_ok).then(|| Self {
            bucket: bucket.to_string(),
            prefix: prefix.to_string(),
        })
    }

    /// The key `name` under the prefix.
    pub fn key(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            name.to_string()
        } else {
            format!("{}/{name}", self.prefix)
        }
    }

    /// `<scheme>://bucket/<key>`.
    pub fn uri(&self, scheme: &str, key: &str) -> String {
        format!("{scheme}://{}/{key}", self.bucket)
    }
}

/// The gateway's prefix for one job, under a configured location.
pub fn job_prefix(location: &ObjectLocation, job_id: &str) -> String {
    location.key(&format!("brutor-batch/{job_id}"))
}

// ---------------------------------------------------------------------------
// Amazon Bedrock
// ---------------------------------------------------------------------------

/// How a Bedrock batch line is shaped (`modelInvocationType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BedrockInvocation {
    /// The model's own InvokeModel body: Claude's Messages body.
    InvokeModel,
    /// The Converse body: Nova, Mistral, DeepSeek.
    Converse,
}

impl BedrockInvocation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvokeModel => "InvokeModel",
            Self::Converse => "Converse",
        }
    }
}

/// A Bedrock row's batch configuration, checked.
#[derive(Debug, Clone)]
pub struct BedrockBatch {
    pub region: String,
    pub role_arn: String,
    pub input: ObjectLocation,
    pub output: ObjectLocation,
    pub output_kms_key_id: Option<String>,
    pub invocation: BedrockInvocation,
    /// The model id the job names (`modelId`).
    pub model_id: String,
}

/// An IAM role ARN in any partition: `arn:<partition>:iam::<12 digits>:role/<path and name>`.
fn is_role_arn(arn: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(partition), Some("iam"), Some(""), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    partition.starts_with("aws")
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && resource.starts_with("role/")
        && resource.len() > 5
        && resource.len() <= 512
        && resource
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b))
}

/// The batch configuration of a Bedrock row; `Err` says what is missing or
/// wrong. The row's credential and region are the dispatch check's
/// (`dispatch_refusal`).
pub fn bedrock_batch(model: &LlmModel) -> Result<BedrockBatch, String> {
    let invocation = if crate::services::anthropic_adapter::should_route_via_openai_surface(model) {
        BedrockInvocation::InvokeModel
    } else if crate::services::bedrock_runtime::serves_chat(model) {
        BedrockInvocation::Converse
    } else {
        return Err(refuse(
            model,
            "batch inference is implemented for the chat models the gateway serves on Bedrock \
             (Anthropic Claude through InvokeModel; Amazon Nova, Mistral and DeepSeek through \
             Converse)",
        ));
    };
    let c = creds(model);
    let role_arn = nonempty(c.aws_batch_role_arn).ok_or_else(|| {
        refuse(
            model,
            "it names no IAM service role for Bedrock to read the input and write the output \
             (aws_batch_role_arn)",
        )
    })?;
    if !is_role_arn(&role_arn) {
        return Err(refuse(
            model,
            "its aws_batch_role_arn is not an IAM role ARN (arn:aws:iam::<account>:role/<name>)",
        ));
    }
    let location = |uri: Option<String>, field: &str| {
        let uri = nonempty(uri).ok_or_else(|| refuse(model, format!("it names no {field}")))?;
        ObjectLocation::parse(&uri, "s3").ok_or_else(|| {
            refuse(
                model,
                format!("its {field} is not an S3 location (s3://bucket/prefix)"),
            )
        })
    };
    let input = location(c.aws_batch_input_s3_uri, "aws_batch_input_s3_uri")?;
    let output = location(c.aws_batch_output_s3_uri, "aws_batch_output_s3_uri")?;
    let region = bedrock::BedrockBackend::checked_region(model)?;
    let model_id = match invocation {
        BedrockInvocation::InvokeModel => {
            bedrock::BedrockBackend::bedrock_model_id(&model.model_name)
        }
        BedrockInvocation::Converse => {
            crate::services::bedrock_runtime::model_id(model).to_string()
        }
    };
    Ok(BedrockBatch {
        region,
        role_arn,
        input,
        output,
        output_kms_key_id: nonempty(c.aws_batch_output_kms_key_id),
        invocation,
        model_id,
    })
}

/// One request of a job as its Bedrock `modelInput`: the Claude Messages
/// body (InvokeModel) or the Converse body, from the OpenAI chat body.
/// `Err` is why this request cannot be sent (the caller's parameter the model
/// cannot take): the request fails, the job goes on.
pub fn bedrock_model_input(
    openai_body: &Value,
    model: &LlmModel,
    invocation: BedrockInvocation,
) -> Result<Value, String> {
    let mut body = openai_body.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("stream");
        obj.remove("stream_options");
    }
    match invocation {
        BedrockInvocation::InvokeModel => {
            let mut body =
                crate::services::anthropic_adapter::translate_openai_to_anthropic(body, model)
                    .map_err(|e| e.to_string())?;
            if let Some(obj) = body.as_object_mut() {
                // The model is the job's; Bedrock's InvokeModel names the
                // API version in the body.
                obj.remove("model");
                obj.insert(
                    "anthropic_version".into(),
                    Value::String("bedrock-2023-05-31".into()),
                );
            }
            Ok(body)
        }
        BedrockInvocation::Converse => {
            crate::services::bedrock_runtime::converse::to_converse(&body, model, false)
                .map_err(|e| e.to_string())
        }
    }
}

/// The Bedrock control-plane URL of `path` for a row's region
/// (`https://bedrock.<region>.amazonaws.com<path>`), checked by the outbound
/// policy.
pub fn bedrock_control_url(region: &str, path: &str) -> Result<String, String> {
    let base = match endpoints().bedrock {
        Some(base) => base,
        None => crate::services::cloud_hosts::aws_service_base("bedrock", region)?,
    };
    crate::services::outbound_policy::check_url(&base).map_err(|d| d.to_string())?;
    Ok(format!("{}{path}", base.trim_end_matches('/')))
}

/// The SigV4 headers of a Bedrock control-plane request of the row: its own
/// credential, the service `bedrock`.
pub fn sign_bedrock(
    model: &LlmModel,
    region: &str,
    method: &str,
    url: &str,
    body: &[u8],
) -> Result<Vec<(String, String)>, String> {
    let creds = bedrock::AwsCredentials::from_model(model)
        .ok_or_else(|| bedrock::missing_credential(model))?;
    bedrock::sigv4_headers_for_method(
        &creds,
        region,
        "bedrock",
        method,
        url,
        body,
        brutor_time::UtcDateTime::now(),
    )
    .ok_or_else(|| "the Bedrock URL cannot be signed".to_string())
}

// ---------------------------------------------------------------------------
// Amazon S3: the staging of a Bedrock batch job
// ---------------------------------------------------------------------------

/// One Amazon S3 operation on the staging of a Bedrock batch job.
pub enum S3Op<'a> {
    /// `PutObject` of the job's input (JSON Lines).
    Put { key: &'a str, body: Vec<u8> },
    /// `GetObject`.
    Get { key: &'a str },
    /// `DeleteObject`.
    Delete { key: &'a str },
    /// `ListObjectsV2` of the keys under `prefix`, from `continuation`.
    List {
        prefix: &'a str,
        continuation: Option<&'a str>,
    },
}

/// `key` as an S3 path: each segment [`bedrock::uri_encode`]d, the `/`
/// between them kept. S3 signs the path as it is sent.
fn s3_key_path(key: &str) -> String {
    key.split('/')
        .map(bedrock::uri_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// The request of `op` on `bucket`, in the row's region, signed with the
/// row's own credential (SigV4, service `s3`), for the final send
/// (`upstream_send::send`): the staging of a batch job is a send with the
/// model's credential like any other, on the provider client (no redirect
/// followed) and reported to the run. The bucket is addressed on its own
/// host when it can be, in the path otherwise (and always on a test
/// endpoint); the URL is checked by the outbound policy.
pub fn s3_request(
    model: &LlmModel,
    region: &str,
    bucket: &str,
    op: S3Op<'_>,
) -> Result<crate::services::upstream_send::UpstreamRequest, String> {
    use crate::services::upstream_send::{ProviderAuth, UpstreamRequest};
    let creds = bedrock::AwsCredentials::from_model(model)
        .ok_or_else(|| bedrock::missing_credential(model))?;
    let (origin, bucket_in_path) = match endpoints().s3 {
        Some(endpoint) => (endpoint.trim_end_matches('/').to_string(), true),
        None => crate::services::cloud_hosts::aws_s3_bucket_base(bucket, region)?,
    };
    let base = if bucket_in_path {
        format!("{origin}/{}", bedrock::uri_encode(bucket))
    } else {
        origin
    };
    let (method, url, content_type, body) = match op {
        S3Op::Put { key, body } => (
            reqwest::Method::PUT,
            format!("{base}/{}", s3_key_path(key)),
            Some("application/jsonl"),
            body,
        ),
        S3Op::Get { key } => (
            reqwest::Method::GET,
            format!("{base}/{}", s3_key_path(key)),
            None,
            Vec::new(),
        ),
        S3Op::Delete { key } => (
            reqwest::Method::DELETE,
            format!("{base}/{}", s3_key_path(key)),
            None,
            Vec::new(),
        ),
        S3Op::List {
            prefix,
            continuation,
        } => {
            let mut query = Vec::new();
            if let Some(token) = continuation {
                query.push(format!("continuation-token={}", bedrock::uri_encode(token)));
            }
            query.push("list-type=2".to_string());
            query.push(format!("prefix={}", bedrock::uri_encode(prefix)));
            let path = if bucket_in_path { "" } else { "/" };
            (
                reqwest::Method::GET,
                format!("{base}{path}?{}", query.join("&")),
                None,
                Vec::new(),
            )
        }
    };
    crate::services::outbound_policy::check_url(&url).map_err(|d| d.to_string())?;
    let headers = bedrock::sigv4_headers_s3(
        &creds,
        region,
        method.as_str(),
        &url,
        content_type,
        &body,
        brutor_time::UtcDateTime::now(),
    )
    .ok_or_else(|| "the Amazon S3 URL cannot be signed".to_string())?;
    let mut request = UpstreamRequest::new(method, url, model, ProviderAuth::Signed(&headers));
    if let Some(ct) = content_type {
        request = request.header("content-type", ct);
    }
    if !body.is_empty() {
        request = request.body(body);
    }
    Ok(request)
}

/// One page of a `ListObjectsV2` answer: its keys, and the token of the next
/// page when the listing is truncated.
#[derive(Debug, PartialEq, Eq)]
pub struct S3ListPage {
    pub keys: Vec<String>,
    pub next: Option<String>,
}

/// The `ListObjectsV2` answer `xml`: every `<Key>` (only an object's
/// `<Contents>` holds one), and `<NextContinuationToken>` when
/// `<IsTruncated>` is `true`. XML's escapes are undone; an answer that is
/// truncated but names no next page, or holds an escape that is not one, is
/// refused rather than read short.
pub fn s3_list_page(xml: &str) -> Result<S3ListPage, String> {
    fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
        let (open, close) = (format!("<{name}>"), format!("</{name}>"));
        let mut out = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find(&open) {
            let after = &rest[start + open.len()..];
            let Some(end) = after.find(&close) else { break };
            out.push(&after[..end]);
            rest = &after[end + close.len()..];
        }
        out
    }
    let keys = elements(xml, "Key")
        .into_iter()
        .map(xml_unescape)
        .collect::<Result<Vec<_>, _>>()?;
    let truncated = elements(xml, "IsTruncated").first().map(|v| v.trim()) == Some("true");
    let next = if truncated {
        let token = elements(xml, "NextContinuationToken")
            .first()
            .map(|t| xml_unescape(t))
            .transpose()?
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                "Amazon S3 answered a truncated listing with no next page".to_string()
            })?;
        Some(token)
    } else {
        None
    };
    Ok(S3ListPage { keys, next })
}

/// The `<Code>` and `<Message>` of an S3 error answer, for the error the
/// caller sees (the body itself otherwise, shortened).
pub fn s3_error_text(xml: &str) -> String {
    let field = |name: &str| {
        let (open, close) = (format!("<{name}>"), format!("</{name}>"));
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        xml_unescape(&xml[start..end]).ok()
    };
    match (field("Code"), field("Message")) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (Some(code), None) => code,
        _ => xml.chars().take(300).collect(),
    }
}

/// XML's five named escapes and its character references undone.
fn xml_unescape(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let end = after
            .find(';')
            .ok_or_else(|| "an XML escape with no end".to_string())?;
        let entity = &after[..end];
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32)
                    .ok_or_else(|| format!("'&{entity};' is not an XML escape"))?
            }
        };
        out.push(c);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Vertex AI
// ---------------------------------------------------------------------------

/// The publisher of a Vertex model the gateway runs batch prediction for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VertexPublisher {
    Google,
    Anthropic,
}

/// A Vertex row's batch configuration, checked.
#[derive(Debug, Clone)]
pub struct VertexBatch {
    pub location: String,
    pub project: String,
    pub input: ObjectLocation,
    pub output: ObjectLocation,
    pub publisher: VertexPublisher,
    /// `publishers/<publisher>/models/<model>`.
    pub model_resource: String,
}

impl VertexBatch {
    /// `https://<host>` of the location, checked by the outbound policy.
    pub fn api_base(&self) -> Result<String, String> {
        let base = match endpoints().vertex {
            Some(base) => base,
            None => format!(
                "https://{}",
                crate::services::cloud_hosts::vertex_host(&self.location)?
            ),
        };
        crate::services::outbound_policy::check_url(&base).map_err(|d| d.to_string())?;
        Ok(base.trim_end_matches('/').to_string())
    }

    /// `projects/<project>/locations/<location>`: the parent of the jobs.
    pub fn parent(&self) -> Result<String, String> {
        Ok(format!(
            "projects/{}/locations/{}",
            crate::services::cloud_hosts::gcp_project(&self.project)?,
            self.location
        ))
    }
}

/// `text` percent-encoded as one URL path segment or query value.
pub fn encode_component(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// The batch configuration of a Vertex row.
pub fn vertex_batch(model: &LlmModel) -> Result<VertexBatch, String> {
    let claude = crate::services::anthropic_adapter::should_route_via_openai_surface(model);
    let gemini = model.model_name.to_ascii_lowercase().contains("gemini");
    let publisher = match (claude, gemini) {
        (true, _) => VertexPublisher::Anthropic,
        (false, true) => VertexPublisher::Google,
        (false, false) => {
            return Err(refuse(
                model,
                "batch prediction is implemented for Gemini and Anthropic Claude models on \
                 Vertex AI",
            ));
        }
    };
    let c = creds(model);
    let location = |uri: Option<String>, field: &str| {
        let uri = nonempty(uri).ok_or_else(|| refuse(model, format!("it names no {field}")))?;
        ObjectLocation::parse(&uri, "gs").ok_or_else(|| {
            refuse(
                model,
                format!("its {field} is not a Cloud Storage location (gs://bucket/prefix)"),
            )
        })
    };
    let input = location(c.gcp_batch_input_gcs_uri, "gcp_batch_input_gcs_uri")?;
    let output = location(c.gcp_batch_output_gcs_uri, "gcp_batch_output_gcs_uri")?;
    let (location, project) = vertex::VertexBackend::location_and_project(model);
    let vertex_model = model.model_name.as_str();
    let (Some(location), Some(project)) = (location, project) else {
        return Err(refuse(
            model,
            "it names no Google Cloud project and location (gcp_project_id, gcp_location)",
        ));
    };
    crate::services::cloud_hosts::gcp_location(&location)?;
    crate::services::cloud_hosts::gcp_project(&project)?;
    let publisher_name = match publisher {
        VertexPublisher::Google => "google",
        VertexPublisher::Anthropic => "anthropic",
    };
    if vertex_model.is_empty()
        || !vertex_model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._@".contains(&b))
    {
        return Err(refuse(model, "its model name is not a Vertex AI model id"));
    }
    Ok(VertexBatch {
        location,
        project,
        input,
        output,
        publisher,
        model_resource: format!("publishers/{publisher_name}/models/{vertex_model}"),
    })
}

/// The label that carries a request's key through a Gemini batch: the
/// output echoes the request, labels included.
pub const VERTEX_KEY_LABEL: &str = "brutor_request";

/// One request of a job as a Vertex batch line, from the OpenAI chat body:
/// `{"request": <GenerateContentRequest>}` for Gemini, the key in the
/// request's labels; `{"custom_id": <key>, "request": <Messages body>}` for
/// Claude. `Err` as [`bedrock_model_input`].
pub fn vertex_line(
    openai_body: &Value,
    model: &LlmModel,
    publisher: VertexPublisher,
    key: &str,
) -> Result<Value, String> {
    let mut body = openai_body.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("stream");
        obj.remove("stream_options");
    }
    match publisher {
        VertexPublisher::Google => {
            crate::services::providers::prepare_request(&mut body, model)
                .map_err(|e| e.to_string())?;
            if let Some(obj) = body.as_object_mut() {
                obj.remove("model");
                obj.remove("stream");
                let labels = obj.entry("labels").or_insert_with(|| json!({}));
                if let Some(labels) = labels.as_object_mut() {
                    labels.insert(VERTEX_KEY_LABEL.into(), Value::String(key.to_string()));
                }
            }
            Ok(json!({ "request": body }))
        }
        VertexPublisher::Anthropic => {
            let mut body =
                crate::services::anthropic_adapter::translate_openai_to_anthropic(body, model)
                    .map_err(|e| e.to_string())?;
            if let Some(obj) = body.as_object_mut() {
                obj.remove("model");
                obj.insert(
                    "anthropic_version".into(),
                    Value::String("vertex-2023-10-16".into()),
                );
            }
            Ok(json!({ "custom_id": key, "request": body }))
        }
    }
}

/// The row's Google access token (its own service account).
pub async fn vertex_token(model: &LlmModel) -> Result<String, String> {
    vertex::get_access_token(model).await
}

/// The Cloud Storage JSON API base (`https://storage.googleapis.com`).
pub fn gcs_base() -> String {
    endpoints()
        .gcs
        .unwrap_or_else(|| "https://storage.googleapis.com".to_string())
}

// ---------------------------------------------------------------------------
// Test endpoints
// ---------------------------------------------------------------------------

/// Endpoints the tests point at a mock server.
#[derive(Clone, Default)]
pub struct Endpoints {
    pub bedrock: Option<String>,
    pub s3: Option<String>,
    pub vertex: Option<String>,
    pub gcs: Option<String>,
}

static TEST_ENDPOINTS: LazyLock<RwLock<Endpoints>> =
    LazyLock::new(|| RwLock::new(Endpoints::default()));

/// Point the Bedrock control plane, S3, Vertex AI and Cloud Storage at mock
/// servers. Tests only.
#[cfg(any(test, feature = "db-tests"))]
pub fn set_endpoints_for_tests(endpoints: Endpoints) {
    *TEST_ENDPOINTS.write().unwrap_or_else(|e| e.into_inner()) = endpoints;
}

fn endpoints() -> Endpoints {
    TEST_ENDPOINTS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::llm_adapter::make_test_model;

    fn bedrock_row(name: &str, config: Value) -> LlmModel {
        let mut m = make_test_model("bedrock", name);
        m.api_key = None;
        m.auth_type = Some("aws_iam".into());
        let mut c = json!({
            "aws_access_key_id": "AKIATEST", "aws_secret_access_key": "secret",
            "aws_region": "eu-west-1"
        });
        for (k, v) in config.as_object().unwrap() {
            c[k] = v.clone();
        }
        m.provider_config = Some(c.to_string());
        m
    }

    fn bedrock_batch_config() -> Value {
        json!({
            "aws_batch_role_arn": "arn:aws:iam::123456789012:role/brutor-batch",
            "aws_batch_input_s3_uri": "s3://brutor-in/jobs",
            "aws_batch_output_s3_uri": "s3://brutor-out/"
        })
    }

    #[test]
    fn locations_are_parsed_and_checked() {
        let l = ObjectLocation::parse("s3://my-bucket/a/b/", "s3").unwrap();
        assert_eq!((l.bucket.as_str(), l.prefix.as_str()), ("my-bucket", "a/b"));
        assert_eq!(l.key("x.jsonl"), "a/b/x.jsonl");
        assert_eq!(job_prefix(&l, "btj-1"), "a/b/brutor-batch/btj-1");
        assert!(
            ObjectLocation::parse("s3://my-bucket", "s3")
                .unwrap()
                .prefix
                .is_empty()
        );
        for bad in [
            "gs://my-bucket/a",
            "s3://My_Bucket",
            "s3://ab",
            "s3://b/../x",
            "s3:/b/x",
            "s3://bucket/a?b",
        ] {
            assert!(ObjectLocation::parse(bad, "s3").is_none(), "{bad}");
        }
    }

    #[test]
    fn a_bedrock_row_needs_its_role_and_both_locations() {
        let claude = "bedrock/global.anthropic.claude-sonnet-5-5";
        let ok = bedrock_batch(&bedrock_row(claude, bedrock_batch_config())).unwrap();
        assert_eq!(ok.invocation, BedrockInvocation::InvokeModel);
        assert_eq!(ok.region, "eu-west-1");
        assert_eq!(ok.output.prefix, "");
        let mut no_role = bedrock_batch_config();
        no_role
            .as_object_mut()
            .unwrap()
            .remove("aws_batch_role_arn");
        let reason = bedrock_batch(&bedrock_row(claude, no_role)).unwrap_err();
        assert!(
            reason.starts_with(BATCH_CONFIG_MISSING) && reason.contains("aws_batch_role_arn"),
            "{reason}"
        );
        let mut bad = bedrock_batch_config();
        bad["aws_batch_role_arn"] = json!("arn:aws:iam::12:user/x");
        assert!(bedrock_batch(&bedrock_row(claude, bad)).is_err());
        let mut bad = bedrock_batch_config();
        bad["aws_batch_output_s3_uri"] = json!("https://bucket/x");
        assert!(
            bedrock_batch(&bedrock_row(claude, bad))
                .unwrap_err()
                .contains("aws_batch_output_s3_uri")
        );
        let nova = bedrock_batch(&bedrock_row(
            "bedrock/converse/amazon.nova-pro-v1:0",
            bedrock_batch_config(),
        ))
        .unwrap();
        assert_eq!(nova.invocation, BedrockInvocation::Converse);
        assert_eq!(nova.model_id, "amazon.nova-pro-v1:0");
        let titan = bedrock_batch(&bedrock_row(
            "amazon.titan-embed-text-v2:0",
            bedrock_batch_config(),
        ));
        assert!(titan.unwrap_err().contains("chat models"));
    }

    #[test]
    fn a_claude_line_is_the_bedrock_messages_body() {
        let row = bedrock_row(
            "bedrock/global.anthropic.claude-sonnet-5-5",
            bedrock_batch_config(),
        );
        let body = json!({"messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "hi"}], "max_tokens": 20, "stream": true});
        let input = bedrock_model_input(&body, &row, BedrockInvocation::InvokeModel).unwrap();
        assert_eq!(input["anthropic_version"], "bedrock-2023-05-31");
        assert!(input.get("model").is_none() && input.get("stream").is_none());
        assert_eq!(input["max_tokens"], 20);
        assert_eq!(input["messages"][0]["role"], "user");
        assert!(input.get("system").is_some());
    }

    #[test]
    fn a_converse_line_is_the_converse_body() {
        let row = bedrock_row(
            "bedrock/converse/amazon.nova-pro-v1:0",
            bedrock_batch_config(),
        );
        let body = json!({"messages": [{"role": "user", "content": "hi"}], "max_tokens": 20});
        let input = bedrock_model_input(&body, &row, BedrockInvocation::Converse).unwrap();
        assert_eq!(input["messages"][0]["content"][0]["text"], "hi");
        assert_eq!(input["inferenceConfig"]["maxTokens"], 20);
    }

    fn vertex_row(name: &str) -> LlmModel {
        let mut m = make_test_model("vertex_ai", name);
        m.api_key = None;
        m.auth_type = Some("gcp_service_account".into());
        m.provider_config = Some(
            json!({
                "gcp_project_id": "proj-1", "gcp_location": "europe-west4",
                "gcp_credentials_json": "{}",
                "gcp_batch_input_gcs_uri": "gs://brutor-in/x",
                "gcp_batch_output_gcs_uri": "gs://brutor-out/y"
            })
            .to_string(),
        );
        m
    }

    #[test]
    fn a_gemini_line_carries_its_key_in_the_labels() {
        let row = vertex_row("gemini-2.5-flash");
        let cfg = vertex_batch(&row).unwrap();
        assert_eq!(cfg.publisher, VertexPublisher::Google);
        assert_eq!(
            cfg.model_resource,
            "publishers/google/models/gemini-2.5-flash"
        );
        let line = vertex_line(
            &json!({"messages": [{"role": "user", "content": "hi"}]}),
            &row,
            cfg.publisher,
            "r0000000001",
        )
        .unwrap();
        assert_eq!(line["request"]["contents"][0]["parts"][0]["text"], "hi");
        assert_eq!(line["request"]["labels"][VERTEX_KEY_LABEL], "r0000000001");
        assert!(line["request"].get("model").is_none());
    }

    #[test]
    fn a_claude_line_on_vertex_has_its_custom_id() {
        let row = vertex_row("claude-sonnet-5-5");
        let cfg = vertex_batch(&row).unwrap();
        assert_eq!(cfg.publisher, VertexPublisher::Anthropic);
        let line = vertex_line(
            &json!({"messages": [{"role": "user", "content": "hi"}], "max_tokens": 9}),
            &row,
            cfg.publisher,
            "r0000000002",
        )
        .unwrap();
        assert_eq!(line["custom_id"], "r0000000002");
        assert_eq!(line["request"]["anthropic_version"], "vertex-2023-10-16");
        assert_eq!(line["request"]["max_tokens"], 9);
    }

    /// A bucket is addressed on its own host when its name is a DNS label,
    /// in the path otherwise; a key is encoded once per segment, a listing
    /// carries its query in signing order.
    #[test]
    fn an_s3_request_is_addressed_as_the_bucket_name_allows() {
        let row = bedrock_row("m", bedrock_batch_config());
        let url = |bucket: &str, op: S3Op<'_>| {
            s3_request(&row, "eu-west-1", bucket, op)
                .unwrap()
                .url()
                .to_string()
        };
        assert_eq!(
            url(
                "brutor-in",
                S3Op::Put {
                    key: "jobs/brutor-batch/btj 1/input.jsonl",
                    body: b"{}".to_vec()
                }
            ),
            "https://brutor-in.s3.eu-west-1.amazonaws.com/jobs/brutor-batch/btj%201/input.jsonl"
        );
        assert_eq!(
            url("my.bucket", S3Op::Get { key: "a:b" }),
            "https://s3.eu-west-1.amazonaws.com/my.bucket/a%3Ab"
        );
        assert_eq!(
            url(
                "brutor-out",
                S3Op::List {
                    prefix: "brutor-batch/btj-1/",
                    continuation: Some("1x+/=")
                }
            ),
            "https://brutor-out.s3.eu-west-1.amazonaws.com/?continuation-token=1x%2B%2F%3D&list-type=2&prefix=brutor-batch%2Fbtj-1%2F"
        );
        assert!(s3_request(&row, "eu-west-1/../x", "brutor-in", S3Op::Get { key: "k" }).is_err());
        let mut keyless = row.clone();
        keyless.provider_config = None;
        assert!(s3_request(&keyless, "eu-west-1", "brutor-in", S3Op::Get { key: "k" }).is_err());
        for bucket in ["my_bucket", "-ab", "ab-", "ab"] {
            assert!(
                url(bucket, S3Op::Get { key: "k" })
                    .starts_with("https://s3.eu-west-1.amazonaws.com/"),
                "{bucket}"
            );
        }
    }

    /// The staging request goes through the final send, signed for S3 over
    /// the exact bytes it carries, with the row's credential.
    #[tokio::test]
    async fn an_s3_request_is_signed_for_s3_and_sent_by_the_final_send() {
        use sha2::Digest;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/brutor-in/jobs/input.jsonl"))
            .and(header("content-type", "application/jsonl"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        set_endpoints_for_tests(Endpoints {
            s3: Some(server.uri()),
            ..Default::default()
        });
        let row = bedrock_row("m", bedrock_batch_config());
        let body = b"{\"recordId\":\"R0000000000\"}\n".to_vec();
        let request = s3_request(
            &row,
            "eu-west-1",
            "brutor-in",
            S3Op::Put {
                key: "jobs/input.jsonl",
                body: body.clone(),
            },
        )
        .unwrap();
        let client = crate::services::upstream_send::ProviderClient::for_local_upstreams().unwrap();
        let answer = crate::services::upstream_send::send(&client, request)
            .await
            .unwrap();
        set_endpoints_for_tests(Endpoints::default());
        assert_eq!(answer.status(), 200);
        let seen = &server.received_requests().await.unwrap()[0];
        let auth = seen.headers.get("authorization").unwrap().to_str().unwrap();
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIATEST/")
                && auth.contains("/eu-west-1/s3/aws4_request"),
            "{auth}"
        );
        assert_eq!(
            seen.headers
                .get("x-amz-content-sha256")
                .unwrap()
                .to_str()
                .unwrap(),
            hex::encode(sha2::Sha256::digest(&body))
        );
        assert_eq!(seen.body, body);
    }

    /// A listing's keys, escapes undone, and its next page; a truncated
    /// listing with no next page, or an escape that is not one, is refused.
    #[test]
    fn an_s3_listing_is_read_whole_or_refused() {
        let page = s3_list_page(
            "<?xml version=\"1.0\"?><ListBucketResult><Name>b</Name><IsTruncated>true</IsTruncated>\
             <Contents><Key>a/x&amp;y.out</Key></Contents><Contents><Key>a/m&#x20;n&#47;.out</Key></Contents>\
             <NextContinuationToken>tok&lt;1</NextContinuationToken></ListBucketResult>",
        )
        .unwrap();
        assert_eq!(page.keys, ["a/x&y.out", "a/m n/.out"]);
        assert_eq!(page.next.as_deref(), Some("tok<1"));
        let last = s3_list_page(
            "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key></Contents></ListBucketResult>",
        )
        .unwrap();
        assert_eq!((last.keys, last.next), (vec!["k".to_string()], None));
        assert!(
            s3_list_page("<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>")
                .is_err()
        );
        assert!(
            s3_list_page(
                "<ListBucketResult><Contents><Key>a&bogus;</Key></Contents></ListBucketResult>"
            )
            .is_err()
        );
        assert_eq!(
            s3_error_text(
                "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"
            ),
            "AccessDenied: Access Denied"
        );
    }
}
