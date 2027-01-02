// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The error of a command: what the error document (`kind: Error`) carries,
//! and the exit code it ends `brutor` with.
//!
//! `code` is the server's refusal code when it sends one, else one of the
//! CLI's codes ([`CliCode`], a closed, documented list). A refusal from a
//! server is read by [`CliError::from_response`], whatever shape its body
//! has: the control plane's `{"detail": ...}` (a string, an object with a
//! `code`, or the list of a validation failure), the gateway's
//! `{"error": {"code", "message"}}` or `{"error": "..."}`, OAuth's
//! `{"error", "error_description"}`, or an RFC 9457 problem document.

use serde_json::{Map, Value};

use crate::exit::Exit;

/// The CLI's own error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CliCode {
    /// A bug, or a failure the CLI did not expect.
    Unexpected,
    /// The server answered something the CLI cannot interpret.
    InvalidResponse,
    /// Writing the output failed.
    OutputFailed,
    /// Bad flags or arguments.
    Usage,
    /// Input is needed and the CLI may not prompt for it.
    InputRequired,
    /// A file cannot be read or is invalid.
    InvalidFile,
    /// The server refused the credential (401).
    NotAuthenticated,
    /// No credential for the profile.
    NoCredential,
    /// No OS keychain to keep a credential in, and no file storage asked for.
    KeychainUnavailable,
    /// The server refused the action (403).
    PermissionDenied,
    /// The server has no such resource (404, 410).
    NotFound,
    /// The server refused because of the resource's state (409).
    Conflict,
    /// The server refused the request's content (400, 422).
    Invalid,
    /// `diff --exit-code` found changes.
    ChangesPresent,
    /// A gate failed.
    GateFailed,
    /// Accepted, not complete.
    Pending,
    /// A check could not look at everything.
    Incomplete,
    /// The request's time budget (`--timeout`) ran out.
    Timeout,
    /// `--wait` ran out before the server completed.
    WaitTimeout,
    /// The server could not be reached.
    Network,
    /// The TLS handshake or the server's certificate failed.
    Tls,
    /// The server failed (5xx but 501).
    ServerError,
    /// Rate-limited (429) after the retry budget.
    RateLimited,
    /// The feature or operation is not available on this server.
    NotAvailable,
    /// Interrupted (Ctrl-C).
    Interrupted,
    /// A secret field holds a value: configuration files name secrets by `secretRef` (env or file) only.
    SecretLiteral,
    /// A document's kind is neither this server's nor an installed configuration provider's.
    KindNotAvailable,
    /// No JSON Schema of a kind is available offline: `brutor diff` against the server caches them.
    SchemaUnavailable,
    /// A registered configuration provider has no executable brutor-<name> on PATH.
    ProviderNotInstalled,
    /// A configuration provider cannot be reached.
    ProviderUnavailable,
    /// A configuration provider does not keep the provider contract (its description or an answer).
    ProviderContract,
    /// A provider's expansion generated a document of a provider kind or an unknown kind.
    ExpandKindNotAllowed,
    /// A generated document lacks its `ai.brutor/generated-by` label or names a stack the expansion did not declare, or sets another reserved label.
    ExpandLabelMissing,
    /// A provider's expansion answered for other documents than sent, or with an `outputDigest` that is not its documents'.
    ExpandDigestMismatch,
    /// A generated document is the same resource (kind, scope and name) as a hand-written one or another provider's.
    GeneratedConflict,
    /// What a saved plan was made against has changed (here: a provider's expansion): plan again.
    StalePlan,
    /// A saved plan is past its `expires_at`: plan again.
    PlanExpired,
    /// A saved plan file was changed or is not a saved plan.
    PlanInvalid,
    /// No stack owns the resource: `brutor delete` deletes what a stack owns only.
    NotOwned,
}

impl CliCode {
    /// Every CLI code.
    pub const ALL: [CliCode; 39] = [
        CliCode::Unexpected,
        CliCode::InvalidResponse,
        CliCode::OutputFailed,
        CliCode::Usage,
        CliCode::InputRequired,
        CliCode::InvalidFile,
        CliCode::NotAuthenticated,
        CliCode::NoCredential,
        CliCode::KeychainUnavailable,
        CliCode::PermissionDenied,
        CliCode::NotFound,
        CliCode::Conflict,
        CliCode::Invalid,
        CliCode::ChangesPresent,
        CliCode::GateFailed,
        CliCode::Pending,
        CliCode::Incomplete,
        CliCode::Timeout,
        CliCode::WaitTimeout,
        CliCode::Network,
        CliCode::Tls,
        CliCode::ServerError,
        CliCode::RateLimited,
        CliCode::NotAvailable,
        CliCode::Interrupted,
        CliCode::SecretLiteral,
        CliCode::KindNotAvailable,
        CliCode::SchemaUnavailable,
        CliCode::ProviderNotInstalled,
        CliCode::ProviderUnavailable,
        CliCode::ProviderContract,
        CliCode::ExpandKindNotAllowed,
        CliCode::ExpandLabelMissing,
        CliCode::ExpandDigestMismatch,
        CliCode::GeneratedConflict,
        CliCode::StalePlan,
        CliCode::PlanExpired,
        CliCode::PlanInvalid,
        CliCode::NotOwned,
    ];

    /// Its stable name, the `code` of the error document.
    pub const fn name(self) -> &'static str {
        match self {
            CliCode::Unexpected => "unexpected",
            CliCode::InvalidResponse => "invalid_response",
            CliCode::OutputFailed => "output_failed",
            CliCode::Usage => "usage",
            CliCode::InputRequired => "input_required",
            CliCode::InvalidFile => "invalid_file",
            CliCode::NotAuthenticated => "not_authenticated",
            CliCode::NoCredential => "no_credential",
            CliCode::KeychainUnavailable => "keychain_unavailable",
            CliCode::PermissionDenied => "permission_denied",
            CliCode::NotFound => "not_found",
            CliCode::Conflict => "conflict",
            CliCode::Invalid => "invalid",
            CliCode::ChangesPresent => "changes_present",
            CliCode::GateFailed => "gate_failed",
            CliCode::Pending => "pending",
            CliCode::Incomplete => "incomplete",
            CliCode::Timeout => "timeout",
            CliCode::WaitTimeout => "wait_timeout",
            CliCode::Network => "network",
            CliCode::Tls => "tls",
            CliCode::ServerError => "server_error",
            CliCode::RateLimited => "rate_limited",
            CliCode::NotAvailable => "not_available",
            CliCode::Interrupted => "interrupted",
            CliCode::SecretLiteral => "secret_literal",
            CliCode::KindNotAvailable => "kind_not_available",
            CliCode::SchemaUnavailable => "schema_unavailable",
            CliCode::ProviderNotInstalled => "provider_not_installed",
            CliCode::ProviderUnavailable => "provider_unavailable",
            CliCode::ProviderContract => "provider_contract",
            CliCode::ExpandKindNotAllowed => "expand_kind_not_allowed",
            CliCode::ExpandLabelMissing => "expand_label_missing",
            CliCode::ExpandDigestMismatch => "expand_digest_mismatch",
            CliCode::GeneratedConflict => "generated_conflict",
            CliCode::StalePlan => "stale_plan",
            CliCode::PlanExpired => "plan_expired",
            CliCode::PlanInvalid => "plan_invalid",
            CliCode::NotOwned => "not_owned",
        }
    }

    /// The exit code it ends `brutor` with.
    pub const fn exit(self) -> Exit {
        match self {
            CliCode::Unexpected | CliCode::InvalidResponse | CliCode::OutputFailed => {
                Exit::Unexpected
            }
            CliCode::Usage
            | CliCode::InputRequired
            | CliCode::InvalidFile
            | CliCode::KeychainUnavailable => Exit::Usage,
            CliCode::NotAuthenticated | CliCode::NoCredential => Exit::NotAuthenticated,
            CliCode::PermissionDenied => Exit::PermissionDenied,
            CliCode::NotFound => Exit::NotFound,
            CliCode::Conflict => Exit::Conflict,
            CliCode::Invalid => Exit::Refused,
            CliCode::ChangesPresent => Exit::Changes,
            CliCode::GateFailed => Exit::GateFailed,
            CliCode::Incomplete => Exit::Incomplete,
            CliCode::Pending | CliCode::WaitTimeout => Exit::Pending,
            CliCode::Timeout
            | CliCode::Network
            | CliCode::Tls
            | CliCode::ServerError
            | CliCode::RateLimited => Exit::Unavailable,
            CliCode::NotAvailable => Exit::NotAvailable,
            CliCode::Interrupted => Exit::Interrupted,
            CliCode::SecretLiteral => Exit::Usage,
            CliCode::KindNotAvailable => Exit::NotAvailable,
            CliCode::SchemaUnavailable => Exit::NotAvailable,
            CliCode::ProviderNotInstalled => Exit::NotAvailable,
            CliCode::ProviderUnavailable => Exit::Unavailable,
            CliCode::ProviderContract => Exit::NotAvailable,
            CliCode::ExpandKindNotAllowed => Exit::Refused,
            CliCode::ExpandLabelMissing => Exit::Refused,
            CliCode::ExpandDigestMismatch => Exit::Unexpected,
            CliCode::GeneratedConflict => Exit::Conflict,
            CliCode::StalePlan => Exit::Conflict,
            CliCode::PlanExpired => Exit::Conflict,
            CliCode::PlanInvalid => Exit::Refused,
            CliCode::NotOwned => Exit::Conflict,
        }
    }

    /// What it means (the documentation's list).
    pub const fn meaning(self) -> &'static str {
        match self {
            CliCode::Unexpected => "A failure the CLI did not expect (a bug: please report it)",
            CliCode::InvalidResponse => "The server's answer is not what the operation documents",
            CliCode::OutputFailed => "The output could not be written (a closed pipe, a full disk)",
            CliCode::Usage => "Bad flags or arguments",
            CliCode::InputRequired => {
                "Input is needed and the CLI may not prompt: pass the flag or variable the message names"
            }
            CliCode::InvalidFile => "A file cannot be read, or is not a valid document",
            CliCode::NotAuthenticated => "The server refused the credential, or the session ended",
            CliCode::NoCredential => "The profile has no credential: sign in",
            CliCode::KeychainUnavailable => {
                "No OS keychain is reachable to keep the credential: use BRUTOR_TOKEN, or --insecure-file-storage"
            }
            CliCode::PermissionDenied => {
                "The server refused the action for this principal (no refusal code given)"
            }
            CliCode::NotFound => "The server has no such resource, or it expired",
            CliCode::Conflict => "The resource's state does not allow it (no refusal code given)",
            CliCode::Invalid => "The server refused the request's content",
            CliCode::ChangesPresent => "`diff --exit-code` found changes",
            CliCode::GateFailed => "A gate failed",
            CliCode::Pending => "Accepted, not complete yet",
            CliCode::Incomplete => "A check could not look at everything",
            CliCode::Timeout => "The request's time budget (`--timeout`) ran out before an answer",
            CliCode::WaitTimeout => "`--wait` ran out before the server completed",
            CliCode::Network => "The server could not be reached",
            CliCode::Tls => "The TLS handshake or the server's certificate failed",
            CliCode::ServerError => "The server failed (5xx but 501)",
            CliCode::RateLimited => "Rate-limited (429) after the retry budget",
            CliCode::NotAvailable => {
                "The feature or operation is not available on this server or not licensed"
            }
            CliCode::Interrupted => "Interrupted (Ctrl-C)",
            CliCode::SecretLiteral => {
                "A secret is written as a value where only a `secretRef` (env or file) is allowed"
            }
            CliCode::KindNotAvailable => {
                "A document's kind is neither this server's nor an installed configuration provider's"
            }
            CliCode::SchemaUnavailable => "No JSON Schema of a kind is available offline",
            CliCode::ProviderNotInstalled => {
                "A registered configuration provider has no executable brutor-<name> on PATH"
            }
            CliCode::ProviderUnavailable => "A configuration provider cannot be reached",
            CliCode::ProviderContract => {
                "A configuration provider does not keep the provider contract (its description or an answer)"
            }
            CliCode::ExpandKindNotAllowed => {
                "A provider's expansion generated a document of a provider kind or an unknown kind"
            }
            CliCode::ExpandLabelMissing => {
                "A generated document lacks its `ai.brutor/generated-by` label, names a stack the expansion did not declare, or sets another reserved label"
            }
            CliCode::ExpandDigestMismatch => {
                "A provider's expansion answered for other documents than sent, or an `outputDigest` that is not its documents'"
            }
            CliCode::GeneratedConflict => {
                "A generated document is the same resource (kind, scope and name) as a hand-written one or another provider's"
            }
            CliCode::StalePlan => {
                "What a saved plan was made against has changed (a provider's expansion): plan again"
            }
            CliCode::PlanExpired => "A saved plan is past its `expires_at`: plan again",
            CliCode::PlanInvalid => "A saved plan file was changed, or is not a saved plan",
            CliCode::NotOwned => {
                "No stack owns the resource: `brutor delete` deletes only what a stack owns"
            }
        }
    }

    /// The code for an HTTP refusal status the server sent no code with.
    pub const fn for_status(status: u16) -> CliCode {
        match status {
            401 | 407 => CliCode::NotAuthenticated,
            403 => CliCode::PermissionDenied,
            404 | 410 => CliCode::NotFound,
            409 | 412 => CliCode::Conflict,
            400 | 413 | 415 | 422 => CliCode::Invalid,
            405 | 501 => CliCode::NotAvailable,
            408 => CliCode::Timeout,
            429 => CliCode::RateLimited,
            500..=599 => CliCode::ServerError,
            _ => CliCode::UNKNOWN_STATUS,
        }
    }

    /// The code of a status [`CliCode::for_status`] names no code for: a
    /// refusal the CLI does not know.
    pub const UNKNOWN_STATUS: CliCode = CliCode::InvalidResponse;
}

/// Server refusal codes whose exit code is not the one their HTTP status
/// gives: the server's code wins over its status. The Enterprise control
/// plane answers `403` for a feature the licence or the tenant does not
/// have, which is "not available here" (12), not "permission denied" (4).
pub const REFUSAL_EXITS: &[(&str, Exit)] = &[
    ("feature_not_licensed", Exit::NotAvailable),
    ("feature_not_enabled_for_tenant", Exit::NotAvailable),
    ("licence_not_valid", Exit::NotAvailable),
    // A decision made with a CLI session: a fresh second-factor code is owed.
    ("step_up_required", Exit::NotAuthenticated),
    // A provider's apply that changes a prod-class environment: the typed
    // confirmation is owed (`--confirm STACK`, or typed at a terminal).
    ("confirmation_required", Exit::Usage),
    // The password sign-in of an administrator whose CLI session comes from
    // the device sign-in only (a system administrator's): sign in again,
    // the other way.
    ("device_sign_in_required", Exit::NotAuthenticated),
];

/// Whether `code` is a refusal code (`snake_case`, at most 64 characters).
pub fn is_refusal_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code.starts_with(|c: char| c.is_ascii_lowercase())
        && code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// How a request failed before an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailure {
    /// No connection: refused, reset, DNS.
    Connect,
    /// The TLS handshake or the certificate failed.
    Tls,
    /// The time budget ran out.
    Timeout,
}

/// An HTTP refusal, as the transport hands it over.
#[derive(Debug, Clone, Copy)]
pub struct HttpRefusal<'a> {
    /// The status.
    pub status: u16,
    /// The body (possibly empty).
    pub body: &'a [u8],
    /// The `X-Request-ID` the server answered with.
    pub request_id: Option<&'a str>,
    /// The operation, `METHOD /path/template`.
    pub operation: Option<&'a str>,
}

/// The longest message kept from a body that is not a document.
const MAX_TEXT_MESSAGE: usize = 300;

/// A command's error (boxed: it travels in every `Result` of the CLI).
#[derive(Debug, Clone, PartialEq)]
pub struct CliError(Box<ErrorData>);

impl std::ops::Deref for CliError {
    type Target = ErrorData;
    fn deref(&self) -> &ErrorData {
        &self.0
    }
}

impl std::ops::DerefMut for CliError {
    fn deref_mut(&mut self) -> &mut ErrorData {
        &mut self.0
    }
}

/// What a [`CliError`] carries.
#[derive(Debug, Clone, PartialEq)]
pub struct ErrorData {
    /// The refusal or CLI code.
    pub code: String,
    /// The message for a person.
    pub message: String,
    /// The exit code.
    pub exit: Exit,
    /// The HTTP status, when a server refused.
    pub http_status: Option<u16>,
    /// The server's request id.
    pub request_id: Option<String>,
    /// The operation, `METHOD /path/template`.
    pub operation: Option<String>,
    /// Anything else the server said (or the CLI knows), as an object.
    pub details: Map<String, Value>,
    /// What to do about it, when the CLI knows.
    pub hint: Option<String>,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl CliError {
    /// An error with one of the CLI's codes.
    pub fn new(code: CliCode, message: impl Into<String>) -> Self {
        Self(Box::new(ErrorData {
            code: code.name().to_owned(),
            message: message.into(),
            exit: code.exit(),
            http_status: None,
            request_id: None,
            operation: None,
            details: Map::new(),
            hint: None,
        }))
    }

    /// Bad usage (exit 2).
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(CliCode::Usage, message)
    }

    /// A bug (exit 1).
    pub fn unexpected(message: impl Into<String>) -> Self {
        Self::new(CliCode::Unexpected, message)
    }

    /// With a hint.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// With a detail.
    #[must_use]
    pub fn with_detail(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_owned(), value.into());
        self
    }

    /// With the operation it concerns.
    #[must_use]
    pub fn with_operation(mut self, operation: impl Into<String>) -> Self {
        self.operation = Some(operation.into());
        self
    }

    /// A request that got no answer.
    pub fn transport(failure: TransportFailure, message: impl Into<String>) -> Self {
        let code = match failure {
            TransportFailure::Connect => CliCode::Network,
            TransportFailure::Tls => CliCode::Tls,
            TransportFailure::Timeout => CliCode::Timeout,
        };
        let mut e = Self::new(code, message);
        e.hint = Some(
            match failure {
                TransportFailure::Connect => {
                    "check the URL of the profile and that the server runs"
                }
                TransportFailure::Tls => {
                    "a corporate CA? set the profile's ca_file; `brutor doctor` checks the chain"
                }
                TransportFailure::Timeout => "raise --timeout, or check the server's health",
            }
            .to_owned(),
        );
        e
    }

    /// The error a server's refusal means.
    pub fn from_response(r: HttpRefusal<'_>) -> Self {
        let fallback = CliCode::for_status(r.status);
        let parsed = serde_json::from_slice::<Value>(r.body).ok();
        let read = parsed.as_ref().map(read_body).unwrap_or_default();
        let code = read
            .code
            .filter(|c| is_refusal_code(c))
            .unwrap_or_else(|| fallback.name().to_owned());
        let message = read
            .message
            .or_else(|| {
                // A body that is not a document: its text, short.
                let text = String::from_utf8_lossy(r.body);
                let text = text.trim();
                (parsed.is_none() && !text.is_empty() && !text.starts_with('<'))
                    .then(|| truncate(text, MAX_TEXT_MESSAGE))
            })
            .unwrap_or_else(|| format!("the server answered {}", status_text(r.status)));
        let exit = REFUSAL_EXITS
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, e)| *e)
            .or_else(|| Exit::from_http_status(r.status))
            .unwrap_or(Exit::Unexpected);
        let hint = hint_for(exit, &code);
        Self(Box::new(ErrorData {
            code,
            message,
            exit,
            http_status: Some(r.status),
            request_id: r.request_id.map(str::to_owned).or(read.request_id),
            operation: r.operation.map(str::to_owned),
            details: read.details,
            hint,
        }))
    }

    /// The error's `error` object (before redaction), as the `Error` kind's schema has it.
    pub fn to_value(&self) -> Value {
        let body = crate::output::kinds::ErrorBody {
            code: self.code.clone(),
            message: self.message.clone(),
            exit_code: self.exit,
            http_status: self.http_status,
            request_id: self.request_id.clone(),
            operation: self.operation.clone(),
            details: self.details.clone(),
            hint: self.hint.clone(),
        };
        // A struct of strings, numbers and a JSON object always serialises.
        serde_json::to_value(body).unwrap_or(Value::Null)
    }
}

fn hint_for(exit: Exit, code: &str) -> Option<String> {
    Some(
        match (exit, code) {
            (Exit::NotAuthenticated, _) => "sign in again: `brutor login`",
            (Exit::NotAvailable, _) => {
                "`brutor version` shows the server's edition and what it offers"
            }
            (Exit::Unavailable, "rate_limited") => "wait and retry; the server limits this caller",
            (Exit::Unavailable, _) => "retry later; `brutor doctor` checks the connection",
            _ => return None,
        }
        .to_owned(),
    )
}

fn status_text(status: u16) -> String {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => return format!("HTTP {status}"),
    };
    format!("HTTP {status} {reason}")
}

fn truncate(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &text[..i]),
        None => text.to_owned(),
    }
}

#[derive(Default)]
struct Read {
    code: Option<String>,
    message: Option<String>,
    request_id: Option<String>,
    details: Map<String, Value>,
}

/// The fields of an object other than the ones read into the error.
fn rest(obj: &Map<String, Value>, taken: &[&str]) -> Map<String, Value> {
    obj.iter()
        .filter(|(k, _)| !taken.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn string(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Read a refusal body: every shape the Brutor servers send.
fn read_body(body: &Value) -> Read {
    let Some(obj) = body.as_object() else {
        return Read {
            message: string(Some(body)),
            ..Read::default()
        };
    };
    let request_id = string(obj.get("request_id"));
    // The control plane: {"detail": ...}.
    if let Some(detail) = obj.get("detail")
        && !obj.contains_key("title")
    {
        let mut read = match detail {
            Value::String(s) => Read {
                message: Some(s.clone()),
                details: rest(obj, &["detail", "request_id"]),
                ..Read::default()
            },
            Value::Object(d) => Read {
                code: string(d.get("code")).or_else(|| string(d.get("error"))),
                message: string(d.get("message"))
                    .or_else(|| string(d.get("detail")))
                    .or_else(|| string(d.get("error_description"))),
                details: rest(d, &["code", "message", "error", "detail"]),
                ..Read::default()
            },
            Value::Array(errors) => Read {
                code: Some(CliCode::Invalid.name().to_owned()),
                message: Some(validation_message(errors)),
                details: Map::from_iter([("errors".to_owned(), detail.clone())]),
                ..Read::default()
            },
            _ => Read::default(),
        };
        read.request_id = request_id;
        return read;
    }
    // The gateway: {"error": {"code", "message", "type"}} or {"error": "..."};
    // OAuth: {"error": "invalid_grant", "error_description": "..."}.
    if let Some(error) = obj.get("error") {
        let mut read = match error {
            // The Agent Runtime's document nests its details and names
            // the status and request id in camelCase beside them.
            Value::Object(e) => {
                let mut details = rest(
                    e,
                    &["code", "message", "details", "httpStatus", "requestId"],
                );
                match e.get("details") {
                    Some(Value::Object(d)) => {
                        details.extend(d.iter().map(|(k, v)| (k.clone(), v.clone())));
                    }
                    Some(other) if !other.is_null() => {
                        details.insert("details".to_owned(), other.clone());
                    }
                    _ => {}
                }
                Read {
                    code: string(e.get("code")).or_else(|| string(e.get("type"))),
                    message: string(e.get("message")),
                    details,
                    request_id: string(e.get("requestId")),
                }
            }
            Value::String(s) if obj.contains_key("error_description") => Read {
                code: Some(s.clone()),
                message: string(obj.get("error_description")),
                details: rest(obj, &["error", "error_description", "request_id"]),
                ..Read::default()
            },
            Value::String(s) => Read {
                code: string(obj.get("code")),
                message: Some(s.clone()),
                details: rest(obj, &["error", "code", "request_id"]),
                ..Read::default()
            },
            _ => Read::default(),
        };
        read.request_id = request_id.or(read.request_id);
        return read;
    }
    // RFC 9457: {"type", "title", "status", "detail", "code"?}.
    Read {
        code: string(obj.get("code")),
        message: string(obj.get("detail"))
            .or_else(|| string(obj.get("message")))
            .or_else(|| string(obj.get("title"))),
        request_id,
        details: rest(
            obj,
            &["code", "detail", "message", "title", "status", "request_id"],
        ),
    }
}

/// One line for a validation failure: its first error, and how many more.
fn validation_message(errors: &[Value]) -> String {
    let describe = |e: &Value| {
        let loc = e
            .get("loc")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .filter(|p| p.as_str() != Some("body"))
                    .map(|p| match p {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .unwrap_or_default();
        let msg = e.get("msg").and_then(Value::as_str).unwrap_or("invalid");
        if loc.is_empty() {
            msg.to_owned()
        } else {
            format!("{loc}: {msg}")
        }
    };
    match errors {
        [] => "the server refused the request's content".to_owned(),
        [one] => describe(one),
        [first, more @ ..] => format!("{} (and {} more)", describe(first), more.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn refusal(status: u16, body: &Value) -> CliError {
        let bytes = serde_json::to_vec(body).unwrap();
        CliError::from_response(HttpRefusal {
            status,
            body: &bytes,
            request_id: Some("req_1"),
            operation: Some("POST /v1/admin/approvals/{approval_id}/approve"),
        })
    }

    #[test]
    fn cli_codes_are_unique_and_valid() {
        let mut names: Vec<&str> = CliCode::ALL.iter().map(|c| c.name()).collect();
        assert!(names.iter().all(|n| is_refusal_code(n)));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CliCode::ALL.len());
    }

    #[test]
    fn every_exit_code_but_success_has_a_cli_code() {
        for e in Exit::ALL {
            let has = CliCode::ALL.iter().any(|c| c.exit() == e);
            assert_eq!(has, e != Exit::Ok, "{e}");
        }
    }

    #[test]
    fn the_control_planes_string_detail() {
        let e = refusal(403, &json!({"detail": "You raised this request"}));
        assert_eq!(e.code, "permission_denied");
        assert_eq!(e.exit, Exit::PermissionDenied);
        assert_eq!(e.message, "You raised this request");
        assert_eq!(e.http_status, Some(403));
        assert_eq!(e.request_id.as_deref(), Some("req_1"));
        assert!(e.details.is_empty());
    }

    #[test]
    fn the_agent_runtimes_document_and_its_typed_confirmation() {
        let e = refusal(
            428,
            &json!({"error": {"code": "confirmation_required",
                "message": "a config.prod change needs its typed confirmation: X-Brutor-Confirm: agents",
                "httpStatus": 428, "requestId": "req_rt",
                "details": {"header": "X-Brutor-Confirm", "object": "agents", "class": "config.prod", "presented": false}}}),
        );
        assert_eq!(e.code, "confirmation_required");
        // Input is owed: `--confirm STACK`, or typed at a terminal.
        assert_eq!(e.exit, Exit::Usage);
        assert_eq!(
            e.details,
            json!({"header": "X-Brutor-Confirm", "object": "agents", "class": "config.prod", "presented": false})
                .as_object()
                .cloned()
                .unwrap()
        );
        let bytes = serde_json::to_vec(
            &json!({"error": {"code": "not_found", "message": "no", "requestId": "req_rt"}}),
        )
        .unwrap();
        let e = CliError::from_response(HttpRefusal {
            status: 404,
            body: &bytes,
            request_id: None,
            operation: None,
        });
        assert_eq!(e.request_id.as_deref(), Some("req_rt"));
        assert!(e.details.is_empty());
    }

    #[test]
    fn the_control_planes_coded_detail() {
        let e = refusal(
            403,
            &json!({"detail": {"code": "self_approval_refused", "message": "You raised it", "approval_id": "a1"}}),
        );
        assert_eq!(e.code, "self_approval_refused");
        assert_eq!(e.exit, Exit::PermissionDenied);
        assert_eq!(e.message, "You raised it");
        assert_eq!(
            e.details,
            json!({"approval_id": "a1"}).as_object().cloned().unwrap()
        );
    }

    #[test]
    fn a_validation_failure() {
        let e = refusal(
            422,
            &json!({"detail": [
                {"loc": ["body", "name"], "msg": "Field required", "type": "missing"},
                {"loc": ["body", "limits", 0], "msg": "too big", "type": "x"}
            ]}),
        );
        assert_eq!(e.code, "invalid");
        assert_eq!(e.exit, Exit::Refused);
        assert_eq!(e.message, "name: Field required (and 1 more)");
        assert_eq!(e.details["errors"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn the_gateways_envelopes() {
        let e = refusal(
            429,
            &json!({"error": {"code": "rate_limit_exceeded", "message": "slow down", "type": "rate"}}),
        );
        assert_eq!(
            (e.code.as_str(), e.exit),
            ("rate_limit_exceeded", Exit::Unavailable)
        );
        assert_eq!(
            e.details,
            json!({"type": "rate"}).as_object().cloned().unwrap()
        );
        let e = refusal(404, &json!({"error": "no such server"}));
        assert_eq!(
            (e.code.as_str(), e.message.as_str()),
            ("not_found", "no such server")
        );
        let e = refusal(
            400,
            &json!({"error": "invalid_grant", "error_description": "expired code"}),
        );
        assert_eq!(
            (e.code.as_str(), e.message.as_str()),
            ("invalid_grant", "expired code")
        );
        assert_eq!(e.exit, Exit::Refused);
    }

    #[test]
    fn a_problem_document() {
        let e = refusal(
            409,
            &json!({"type": "about:blank", "title": "Conflict", "status": 409, "detail": "stale", "code": "stale_plan", "plan": "p1"}),
        );
        assert_eq!((e.code.as_str(), e.exit), ("stale_plan", Exit::Conflict));
        assert_eq!(e.message, "stale");
        assert_eq!(
            e.details,
            json!({"type": "about:blank", "plan": "p1"})
                .as_object()
                .cloned()
                .unwrap()
        );
    }

    #[test]
    fn a_refusal_code_wins_over_the_status() {
        for code in [
            "feature_not_licensed",
            "feature_not_enabled_for_tenant",
            "licence_not_valid",
        ] {
            let e = refusal(403, &json!({"detail": {"code": code, "message": "x"}}));
            assert_eq!(e.exit, Exit::NotAvailable, "{code}");
            assert!(e.hint.is_some());
        }
        // A licence count limit refuses this request: the feature is there.
        let e = refusal(
            403,
            &json!({"detail": {"code": "licence_limit_reached", "message": "x"}}),
        );
        assert_eq!(e.exit, Exit::PermissionDenied);
    }

    #[test]
    fn a_code_that_is_not_a_refusal_code_is_replaced() {
        let e = refusal(
            409,
            &json!({"detail": {"code": "Not A Code!", "message": "x"}}),
        );
        assert_eq!(e.code, "conflict");
        let e = refusal(409, &json!({"detail": {"code": 17, "message": "x"}}));
        assert_eq!(e.code, "conflict");
    }

    #[test]
    fn bodies_that_are_not_documents() {
        let e = CliError::from_response(HttpRefusal {
            status: 502,
            body: b"<html>bad gateway</html>",
            request_id: None,
            operation: None,
        });
        assert_eq!(e.code, "server_error");
        assert_eq!(e.message, "the server answered HTTP 502 Bad Gateway");
        assert_eq!(e.exit, Exit::Unavailable);
        let e = CliError::from_response(HttpRefusal {
            status: 503,
            body: b"upstream down",
            request_id: None,
            operation: None,
        });
        assert_eq!(e.message, "upstream down");
        let long = "x".repeat(1000);
        let e = CliError::from_response(HttpRefusal {
            status: 500,
            body: long.as_bytes(),
            request_id: None,
            operation: None,
        });
        assert_eq!(e.message.chars().count(), MAX_TEXT_MESSAGE + 1);
        let e = CliError::from_response(HttpRefusal {
            status: 418,
            body: b"",
            request_id: None,
            operation: None,
        });
        assert_eq!(
            (e.code.as_str(), e.exit),
            ("invalid_response", Exit::Unexpected)
        );
        assert_eq!(e.message, "the server answered HTTP 418");
    }

    #[test]
    fn the_request_id_of_the_body_is_used_without_a_header() {
        let bytes = br#"{"detail": "x", "request_id": "req_body"}"#;
        let e = CliError::from_response(HttpRefusal {
            status: 404,
            body: bytes,
            request_id: None,
            operation: None,
        });
        assert_eq!(e.request_id.as_deref(), Some("req_body"));
    }

    #[test]
    fn every_status_maps_to_the_exit_of_its_code() {
        for status in 400..=599 {
            let code = CliCode::for_status(status);
            let exit = Exit::from_http_status(status).unwrap();
            assert_eq!(code.exit(), exit, "{status}");
        }
    }

    #[test]
    fn transport_failures_are_unavailable() {
        for f in [
            TransportFailure::Connect,
            TransportFailure::Tls,
            TransportFailure::Timeout,
        ] {
            let e = CliError::transport(f, "x");
            assert_eq!(e.exit, Exit::Unavailable);
            assert!(e.hint.is_some());
        }
    }

    #[test]
    fn the_value_has_every_field() {
        let v = CliError::usage("bad").with_hint("h").to_value();
        assert_eq!(
            v,
            json!({"code": "usage", "message": "bad", "exit_code": 2, "http_status": null,
                   "request_id": null, "operation": null, "details": {}, "hint": "h"})
        );
    }
}
